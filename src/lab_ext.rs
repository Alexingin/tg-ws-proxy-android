//! Расширенные проверки лаборатории: поиск любых живых путей.
//!
//!  - scan: какие адреса Telegram вообще открыты в этой сети (IPv4 и IPv6);
//!  - domains: каждый прокси-домен из списка по TLS и по HTTP;
//!  - tls: приёмы ByeDPI без root (разбиение, disorder, OOB), другие порты
//!    Cloudflare и проверка, что именно режут — имя или адрес;
//!  - flow: обрыв после 16 КБ на том же домене и порту, что у прокси;
//!  - hosting: площадки, где можно поднять свою пересылку, если Cloudflare
//!    закроют;
//!  - udp: режут весь UDP или только STUN, помогает ли смена порта.

use crate::cfproxy::resolve_doh;
use crate::config::{FRONTING_SNI, WS_PATH};
use crate::lab::*;
use rand::RngCore;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const TCP_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_TIMEOUT: Duration = Duration::from_secs(7);

// ---------------------------------------------------------------------------
// Приёмы для ClientHello
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Trick {
    Plain,
    /// Две TLS-записи, разрез посередине имени.
    Record,
    /// Три TCP-сегмента с паузами.
    Segments,
    /// Первая половина уходит с TTL=1 и не доходит; фильтр видит сначала
    /// вторую половину, а первую ядро телефона досылает само.
    Disorder,
    /// Лишний «срочный» байт посередине имени: сервер его выбрасывает.
    Oob,
    /// Две TLS-записи + disorder.
    RecordDisorder,
}

impl Trick {
    pub(crate) const ALL: [(Trick, &'static str, &'static str); 5] = [
        (Trick::Record, "record", "две TLS-записи"),
        (Trick::Segments, "segments", "три TCP-сегмента"),
        (Trick::Disorder, "disorder", "обратный порядок (disorder)"),
        (Trick::Oob, "oob", "срочный байт (OOB)"),
        (Trick::RecordDisorder, "record_disorder", "TLS-записи + disorder"),
    ];
}

/// Позиция середины имени в пакете.
fn name_middle(data: &[u8], host: &str) -> Option<usize> {
    let h = host.as_bytes();
    if h.len() < 2 {
        return None;
    }
    data.windows(h.len()).position(|w| w == h).map(|p| p + h.len() / 2)
}

/// Режет TLS-запись (ClientHello) на две посередине имени.
/// Возвращает байты и позицию начала второй записи.
fn split_record(buf: &[u8], host: &str) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 6 || buf[0] != 0x16 {
        return None;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return None;
    }
    let body = &buf[5..5 + len];
    let at = name_middle(body, host)?;
    let mut out = Vec::with_capacity(buf.len() + 5);
    for part in [&body[..at], &body[at..]] {
        out.extend_from_slice(&buf[..3]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&buf[5 + len..]);
    Some((out, 5 + at))
}

async fn send_disordered(tcp: &mut TcpStream, first: &[u8], rest: &[u8]) -> std::io::Result<()> {
    let ttl = tcp.ttl()?;
    tcp.set_ttl(1)?;
    let sent = tcp.write_all(first).await;
    // Пакет должен уйти с TTL=1 раньше, чем вернём обычный.
    tokio::time::sleep(Duration::from_millis(3)).await;
    tcp.set_ttl(ttl)?;
    sent?;
    tcp.write_all(rest).await
}

async fn send_hello(tcp: &mut TcpStream, hello: &[u8], host: &str, trick: Trick) -> std::io::Result<()> {
    let Some(mid) = name_middle(hello, host) else {
        return tcp.write_all(hello).await;
    };
    let gap = Duration::from_millis(40);
    match trick {
        Trick::Plain => tcp.write_all(hello).await,
        Trick::Record => match split_record(hello, host) {
            Some((v, _)) => tcp.write_all(&v).await,
            None => tcp.write_all(hello).await,
        },
        Trick::Segments => {
            tcp.write_all(&hello[..1]).await?;
            tokio::time::sleep(gap).await;
            tcp.write_all(&hello[1..mid]).await?;
            tokio::time::sleep(gap).await;
            tcp.write_all(&hello[mid..]).await
        }
        Trick::Disorder => send_disordered(tcp, &hello[..mid], &hello[mid..]).await,
        Trick::Oob => {
            let mut first = hello[..mid].to_vec();
            first.push(b'a');
            let n = socket2::SockRef::from(&*tcp).send_out_of_band(&first)?;
            if n != first.len() {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            tokio::time::sleep(gap).await;
            tcp.write_all(&hello[mid..]).await
        }
        Trick::RecordDisorder => match split_record(hello, host) {
            Some((v, at)) => send_disordered(tcp, &v[..at], &v[at..]).await,
            None => tcp.write_all(hello).await,
        },
    }
}

/// Поток, который первую порцию (ClientHello) отправляет выбранным приёмом,
/// а дальше просто пересылает байты.
fn tricky_stream(mut tcp: TcpStream, host: String, trick: Trick) -> tokio::io::DuplexStream {
    let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let n = match theirs.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        if send_hello(&mut tcp, &buf[..n], &host, trick).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut theirs, &mut tcp).await;
    });
    ours
}

/// Чем кончилось рукопожатие TLS.
enum Hello {
    Ok(Box<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>),
    /// Сервер ответил отказом (alert) — значит, запрос до него дошёл.
    Refused(String),
    /// Тишина или обрыв — похоже на фильтр.
    Blocked(String),
}

async fn tls_hello(tcp: TcpStream, sni: &str, trick: Trick) -> Hello {
    let name = match rustls_pki_types::ServerName::try_from(sni.to_string()) {
        Ok(n) => n,
        Err(_) => return Hello::Blocked("неверное имя".into()),
    };
    let stream = tricky_stream(tcp, sni.to_string(), trick);
    let connector = tokio_rustls::TlsConnector::from(crate::ws::tls_client_config());
    match tokio::time::timeout(TLS_TIMEOUT, connector.connect(name, stream)).await {
        Ok(Ok(t)) => Hello::Ok(Box::new(t)),
        Ok(Err(e)) => match e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
            Some(rustls::Error::AlertReceived(a)) => Hello::Refused(format!("{a:?}")),
            _ => Hello::Blocked("соединение оборвано".into()),
        },
        Err(_) => Hello::Blocked("таймаут рукопожатия".into()),
    }
}

/// TCP к имени: IPv4 первым (disorder работает с TTL именно IPv4).
async fn dial_host(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut addrs: Vec<SocketAddr> =
        match tokio::time::timeout(TCP_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(it)) => it.collect(),
            _ => Vec::new(),
        };
    if addrs.is_empty() {
        if let Some(ip) = resolve_doh(host).await.and_then(|s| s.parse::<IpAddr>().ok()) {
            addrs.push(SocketAddr::new(ip, port));
        }
    }
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut last = "имя не найдено в DNS".to_string();
    let v6 = addrs.iter().position(|a| a.is_ipv6());
    let mut tries: Vec<SocketAddr> = addrs.first().copied().into_iter().collect();
    if let Some(i) = v6 {
        if i > 0 {
            tries.push(addrs[i]);
        }
    }
    for a in tries {
        match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last = format!("TCP: {e}"),
            Err(_) => last = "TCP: таймаут подключения".into(),
        }
    }
    Err(last)
}

/// TLS к Cloudflare с заданным именем и приёмом, затем запрос WebSocket.
/// Успех — ответ 101: маршрут до Telegram открыт.
pub(crate) async fn trick_probe(domain: String, sni: String, port: u16, trick: Trick) -> Outcome {
    let t0 = Instant::now();
    let tcp = match dial_host(&domain, port).await {
        Ok(s) => s,
        Err(e) => return (false, e),
    };
    let mut tls = match tls_hello(tcp, &sni, trick).await {
        Hello::Ok(t) => t,
        Hello::Refused(a) => return (false, format!("TLS дошёл, но сервер отказал ({a})")),
        Hello::Blocked(e) => return (false, format!("TLS: {e}")),
    };
    let ms = t0.elapsed().as_millis();
    let req = format!(
        "GET {WS_PATH} HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: binary\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).await.is_err() || tls.flush().await.is_err() {
        return (false, format!("TLS прошёл за {ms} мс, но запрос не ушёл"));
    }
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(6), tls.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let code = http_code(&buf[..n]);
            (code == 101, format!("TLS прошёл за {ms} мс; ответ HTTP {code}"))
        }
        _ => (false, format!("TLS прошёл за {ms} мс, но ответа нет")),
    }
}

fn http_code(b: &[u8]) -> u16 {
    String::from_utf8_lossy(&b[..b.len().min(64)])
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Режут ли само имя: TLS с этим SNI на адрес Cloudflare. Любой ответ
/// сервера, даже отказ, значит, что фильтр имя пропустил.
pub(crate) async fn sni_probe(dial: String, sni: &'static str) -> Outcome {
    let t0 = Instant::now();
    let tcp = match dial_host(&dial, 443).await {
        Ok(s) => s,
        Err(e) => return (false, e),
    };
    match tls_hello(tcp, sni, Trick::Plain).await {
        Hello::Ok(_) => (true, format!("имя пропускают, TLS за {} мс", t0.elapsed().as_millis())),
        Hello::Refused(a) => (true, format!("имя пропускают (сервер ответил {a})")),
        Hello::Blocked(e) => (false, format!("имя, похоже, режут: {e}")),
    }
}

/// Другие порты Cloudflare для того же домена.
pub(crate) async fn alt_ports_probe(domain: String, tls: bool) -> Outcome {
    let ports: &[u16] = if tls {
        &[2053, 2083, 2087, 2096, 8443]
    } else {
        &[8080, 8880, 2052, 2082, 2086, 2095]
    };
    let mut set = tokio::task::JoinSet::new();
    for &port in ports {
        let domain = domain.clone();
        set.spawn(async move {
            let r = match dial_host(&domain, port).await {
                Err(e) => Err(e),
                Ok(tcp) if tls => match tls_hello(tcp, &domain, Trick::Plain).await {
                    Hello::Blocked(e) => Err(e),
                    _ => Ok(()),
                },
                Ok(mut tcp) => {
                    let req = format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
                    let mut b = [0u8; 64];
                    let _ = tcp.write_all(req.as_bytes()).await;
                    match tokio::time::timeout(TCP_TIMEOUT, tcp.read(&mut b)).await {
                        Ok(Ok(n)) if n > 0 => Ok(()),
                        _ => Err("ответа нет".into()),
                    }
                }
            };
            (port, r)
        });
    }
    let mut good = Vec::new();
    let mut bad = Vec::new();
    while let Some(Ok((port, r))) = set.join_next().await {
        match r {
            Ok(()) => good.push(port),
            Err(_) => bad.push(port),
        }
    }
    good.sort_unstable();
    bad.sort_unstable();
    (!good.is_empty(), format!("работают: {}; молчат: {}", join(&good), join(&bad)))
}

fn join<T: ToString>(v: &[T]) -> String {
    if v.is_empty() {
        "—".into()
    } else {
        v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
    }
}

// ---------------------------------------------------------------------------
// Прокси-домены
// ---------------------------------------------------------------------------

/// Один домен из списка: HTTP:80 настоящим запросом к Telegram и TLS.
pub(crate) async fn domain_probe(base: String) -> Outcome {
    let host = format!("kws2.{base}");
    let http = mtproto_probe(open_cf(&host, false), 2);
    let tls = async {
        match dial_host(&host, 443).await {
            Err(e) => (false, e),
            Ok(tcp) => match tls_hello(tcp, &host, Trick::Plain).await {
                Hello::Blocked(e) => (false, e),
                _ => (true, "проходит".into()),
            },
        }
    };
    let ((h_ok, h), (t_ok, t)) = tokio::join!(http, tls);
    (
        h_ok || t_ok,
        format!("HTTP {} {h}; TLS {} {t}", mark(h_ok), mark(t_ok)),
    )
}

fn mark(ok: bool) -> &'static str {
    if ok {
        "✓"
    } else {
        "✗"
    }
}

// ---------------------------------------------------------------------------
// Поток: обрыв после 16 КБ
// ---------------------------------------------------------------------------

/// Служебный файл, который Cloudflare отдаёт на любом своём домене (~24 КБ).
const FLOW_PATH: &str = "/cdn-cgi/styles/cf.errors.css";
const FLOW_ROUNDS: usize = 4;
/// Довесок к запросу: фильтр считает байты в обе стороны.
const FLOW_PAD: usize = 6 * 1024;

/// Файл с того же домена и порта, по которым ходит прокси, — до четырёх раз
/// в одном соединении.
pub(crate) async fn file_flow(domain: String, port: u16) -> Outcome {
    match dial_host(&domain, port).await {
        Ok(tcp) => file_flow_on(tcp, &domain).await,
        Err(e) => (false, e),
    }
}

async fn file_flow_on(mut tcp: TcpStream, domain: &str) -> Outcome {
    let t0 = Instant::now();
    let req = format!(
        "GET {FLOW_PATH} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: Mozilla/5.0\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(FLOW_PAD)
    );
    let mut total = 0usize;
    let mut rounds = 0;
    let mut why = "";
    let mut buf = vec![0u8; 16384];
    'rounds: while rounds < FLOW_ROUNDS {
        if tcp.write_all(req.as_bytes()).await.is_err() {
            why = "сервер закрыл соединение";
            break;
        }
        let mut data: Vec<u8> = Vec::new();
        let mut need: Option<usize> = None;
        while need.map(|n| data.len() < n).unwrap_or(true) {
            match tokio::time::timeout(Duration::from_secs(7), tcp.read(&mut buf)).await {
                Err(_) => {
                    why = "тишина";
                    break 'rounds;
                }
                Ok(Ok(0)) | Ok(Err(_)) => {
                    why = "соединение закрыто";
                    break 'rounds;
                }
                Ok(Ok(n)) => {
                    data.extend_from_slice(&buf[..n]);
                    total += n;
                }
            }
            if need.is_none() {
                if let Some(h) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let code = http_code(&data);
                    let head = String::from_utf8_lossy(&data[..h]).to_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok());
                    match len {
                        Some(l) if code == 200 => need = Some(h + 4 + l),
                        _ => return (false, format!("проверить не на чем: HTTP {code}")),
                    }
                }
            }
        }
        rounds += 1;
    }
    let kb = total as f64 / 1024.0;
    let ms = t0.elapsed().as_millis();
    if rounds == FLOW_ROUNDS {
        (true, format!("{kb:.1} КБ за {ms} мс — без обрыва"))
    } else if rounds > 0 && why != "тишина" {
        // Файл пришёл целиком, а закрыл соединение уже сам сервер.
        (true, format!("{kb:.1} КБ за {ms} мс, файл пришёл целиком — лимит 16 КБ пройден"))
    } else if total > 0 {
        (false, format!("ОБРЫВ на {kb:.1} КБ ({why})"))
    } else {
        (false, format!("ни одного байта ({why})"))
    }
}

// ---------------------------------------------------------------------------
// Адреса Telegram
// ---------------------------------------------------------------------------

/// Адреса из официальных клиентов (tdlib) и известные адреса тех же сетей.
const TG_V4: &[(&str, i32)] = &[
    ("149.154.175.50", 1), ("149.154.175.53", 1), ("149.154.175.54", 1), ("149.154.175.55", 1), ("149.154.175.10", 1),
    ("149.154.167.35", 2), ("149.154.167.40", 2), ("149.154.167.41", 2), ("149.154.167.50", 2), ("149.154.167.51", 2),
    ("149.154.167.99", 2), ("149.154.167.151", 2), ("149.154.167.220", 2), ("149.154.167.222", 2), ("95.161.76.100", 2),
    ("149.154.162.123", 2), ("149.154.175.100", 3), ("149.154.175.102", 3), ("149.154.175.117", 3),
    ("149.154.167.91", 4), ("149.154.167.92", 4), ("149.154.164.250", 4), ("149.154.165.96", 4), ("149.154.165.111", 4),
    ("149.154.165.120", 4), ("149.154.166.110", 4), ("149.154.166.111", 4), ("149.154.166.120", 4), ("91.108.4.151", 4),
    ("91.108.4.166", 4), ("91.108.4.204", 4), ("149.154.171.5", 5), ("91.108.56.100", 5), ("91.108.56.102", 5),
    ("91.108.56.116", 5), ("91.108.56.126", 5), ("91.108.56.128", 5), ("91.108.56.130", 5), ("91.108.56.149", 5),
    ("91.108.56.151", 5), ("91.108.56.165", 5), ("91.108.56.180", 5), ("91.108.56.190", 5), ("91.105.192.100", 203),
];

const TG_V6: &[(&str, i32)] = &[
    ("2001:b28:f23d:f001::a", 1), ("2001:67c:4e8:f002::a", 2), ("2001:b28:f23d:f003::a", 3),
    ("2001:67c:4e8:f004::a", 4), ("2001:b28:f23f:f005::a", 5), ("2001:67c:4e8:f004::9", 4),
];

pub(crate) async fn scan_probe(v6: bool, port: u16) -> Outcome {
    let list: Vec<(IpAddr, i32)> = if v6 { TG_V6 } else { TG_V4 }
        .iter()
        .filter_map(|(ip, dc)| ip.parse().ok().map(|i| (i, *dc)))
        .collect();
    if v6 && !has_ipv6().await {
        return (false, "в этой сети нет IPv6".into());
    }
    let total = list.len();
    let open = tcp_open(list, port).await;
    if open.is_empty() {
        return (false, format!("закрыты все {total}"));
    }
    // Открытые проверяем настоящим запросом к Telegram.
    let mut set = tokio::task::JoinSet::new();
    let n_open = open.len();
    for (ip, dc) in open {
        set.spawn(async move {
            let host = if v6 { format!("[{ip}]") } else { ip.to_string() };
            let tcp = mtproto_probe(open_tcp(&host, port), dc).await.0;
            let mut ws = false;
            if port == 443 && dc <= 5 {
                let domain = format!("kws{dc}.web.telegram.org");
                ws = mtproto_probe(open_ws(&host, &domain, WS_PATH, None, true), dc).await.0
                    || mtproto_probe(open_ws(&host, &domain, WS_PATH, Some(FRONTING_SNI), true), dc).await.0;
            }
            (ip, dc, tcp, ws)
        });
    }
    let (mut both, mut silent) = (Vec::new(), Vec::new());
    while let Some(Ok((ip, dc, tcp, ws))) = set.join_next().await {
        let how = match (tcp, ws) {
            (true, true) => "TCP и WS",
            (true, false) => "TCP",
            (false, true) => "WS",
            (false, false) => {
                silent.push(ip.to_string());
                continue;
            }
        };
        both.push(format!("{ip} (DC{dc}, {how})"));
    }
    both.sort();
    silent.sort();
    (
        !both.is_empty(),
        format!(
            "открыто {n_open} из {total}; Telegram отвечает: {}; порт открыт, но ответа нет: {}",
            join(&both),
            join(&silent)
        ),
    )
}

async fn has_ipv6() -> bool {
    match UdpSocket::bind("[::]:0").await {
        // connect для UDP ничего не отправляет — только ищет маршрут.
        Ok(s) => s.connect("[2606:4700:4700::1111]:53").await.is_ok(),
        Err(_) => false,
    }
}

async fn tcp_open(list: Vec<(IpAddr, i32)>, port: u16) -> Vec<(IpAddr, i32)> {
    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut set = tokio::task::JoinSet::new();
    for (ip, dc) in list {
        let sem = sem.clone();
        set.spawn(async move {
            let _p = sem.acquire_owned().await.ok();
            let ok = matches!(
                tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(SocketAddr::new(ip, port))).await,
                Ok(Ok(_))
            );
            (ip, dc, ok)
        });
    }
    let mut open = Vec::new();
    while let Some(Ok((ip, dc, ok))) = set.join_next().await {
        if ok {
            open.push((ip, dc));
        }
    }
    open.sort();
    open
}

// ---------------------------------------------------------------------------
// Площадки и свой сервер
// ---------------------------------------------------------------------------

pub(crate) const HOSTINGS: &[(&str, &str)] = &[
    ("Deno Deploy", "fresh.deno.dev"),
    ("Vercel", "hello.vercel.app"),
    ("Netlify", "hello.netlify.app"),
    ("Render", "hello.onrender.com"),
    ("Fly.io", "fly.io"),
    ("Railway", "railway.com"),
    ("Hugging Face", "huggingface.co"),
    ("Google Firebase", "hello.web.app"),
    ("GitHub Pages", "hello.github.io"),
    ("GitLab Pages", "hello.gitlab.io"),
    ("Amazon CloudFront", "aws.amazon.com"),
    ("Microsoft Azure", "azure.microsoft.com"),
    ("Fastly", "www.fastly.com"),
    ("Akamai", "www.akamai.com"),
    ("Bunny CDN", "bunny.net"),
    ("Gcore", "gcore.com"),
];

/// Площадка доступна, если TLS прошёл и пришёл любой HTTP-ответ без обрыва.
pub(crate) async fn hosting_probe(host: &'static str) -> Outcome {
    let tcp = match dial_host(host, 443).await {
        Ok(s) => s,
        Err(e) => return (false, e),
    };
    let ip = tcp.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let (_, d) = https_get(tcp, host, "/").await;
    let ok = d.contains("; HTTP ") && !d.contains("ОБРЫВ");
    (ok, format!("{ip}; {d}"))
}

/// Свой сервер: «домен», «домен:порт» или «адрес:порт».
pub(crate) async fn server_probe(target: String) -> Outcome {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse::<u16>() {
            Ok(p) => (h.to_string(), p),
            Err(_) => return (false, "порт не похож на число".into()),
        },
        _ => (target.clone(), 443),
    };
    let t0 = Instant::now();
    let mut tcp = match dial_host(&host, port).await {
        Ok(s) => s,
        Err(e) => return (false, e),
    };
    let ms = t0.elapsed().as_millis();
    if port == 443 && host.parse::<IpAddr>().is_err() {
        let (_, d) = https_get(tcp, &host, "/").await;
        return (d.contains("; HTTP ") && !d.contains("ОБРЫВ"), format!("TCP {ms} мс; {d}"));
    }
    let mut b = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut b)).await {
        Ok(Ok(n)) if n > 0 => (true, format!("TCP {ms} мс, сервер прислал {n} Б — данные проходят")),
        Ok(Ok(_)) | Ok(Err(_)) => (false, format!("TCP {ms} мс, но соединение сразу закрылось")),
        Err(_) => (true, format!("TCP {ms} мс, порт открыт (сервер молчит)")),
    }
}

// ---------------------------------------------------------------------------
// UDP
// ---------------------------------------------------------------------------

/// Серия STUN с новым локальным портом каждые `per_port` пакетов и, если
/// задано, с мусорным пакетом перед первым настоящим.
pub(crate) async fn stun_series(server: &'static str, count: usize, per_port: usize, junk: bool) -> Outcome {
    for target in udp_targets(server).await {
        let (n, first_lost) = stun_series_to(target, count, per_port, junk).await;
        if n > 0 {
            let lost = first_lost.map(|i| format!("; первый потерянный — №{}", i + 1)).unwrap_or_default();
            return (n * 10 >= count * 8, format!("ответов {n} из {count}{lost}"));
        }
    }
    (false, "ответов нет".into())
}

async fn stun_series_to(target: SocketAddr, count: usize, per_port: usize, junk: bool) -> (usize, Option<usize>) {
    let mut readers = Vec::new();
    let mut idx = 0;
    while idx < count {
        let n = per_port.min(count - idx);
        let Ok(sock) = udp_socket_for(&target).await.map(Arc::new) else { break };
        if junk {
            let mut j = [0u8; 48];
            rand::thread_rng().fill_bytes(&mut j);
            j[0] |= 0x40; // не похоже ни на STUN, ни на DTLS
            let _ = sock.send_to(&j, target).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let rx = sock.clone();
        let base = idx;
        let (tx_ids, mut rx_ids) = tokio::sync::mpsc::unbounded_channel::<[u8; 12]>();
        readers.push(tokio::spawn(async move {
            let mut ids: Vec<[u8; 12]> = Vec::new();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 1500];
            while let Ok(Ok((len, _))) =
                tokio::time::timeout(Duration::from_secs(3), rx.recv_from(&mut buf)).await
            {
                while let Ok(id) = rx_ids.try_recv() {
                    ids.push(id);
                }
                if len >= 20 {
                    if let Some(i) = ids.iter().position(|t| t[..] == buf[8..20]) {
                        got.push(base + i);
                    }
                }
                if got.len() >= n {
                    break;
                }
            }
            got
        }));
        for _ in 0..n {
            let (req, tid) = stun_request();
            let _ = tx_ids.send(tid);
            let _ = sock.send_to(&req, target).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        idx += n;
    }
    let mut got: Vec<usize> = Vec::new();
    for r in readers {
        got.extend(r.await.unwrap_or_default());
    }
    got.sort_unstable();
    got.dedup();
    let first_lost = (0..count).find(|i| got.binary_search(i).is_err());
    (got.len(), first_lost)
}

/// Серия обычных DNS-запросов одним UDP-потоком: если она проходит, а STUN
/// обрывается, режут именно звонки, а не весь UDP.
pub(crate) async fn udp_dns_series(server: &'static str, count: usize) -> Outcome {
    let Ok(target) = server.parse::<SocketAddr>() else { return (false, "адрес".into()) };
    let sock = match udp_socket_for(&target).await {
        Ok(s) => s,
        Err(e) => return (false, e.to_string()),
    };
    let mut got = vec![false; count];
    let mut buf = vec![0u8; 1500];
    for i in 0..count {
        let _ = sock.send_to(&dns_query("example.com", 1000 + i as u16), target).await;
        let until = Instant::now() + Duration::from_millis(60);
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(until.saturating_duration_since(Instant::now()), sock.recv_from(&mut buf)).await
        {
            mark_dns(&buf[..n], &mut got);
        }
    }
    while got.iter().any(|g| !g) {
        match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => mark_dns(&buf[..n], &mut got),
            _ => break,
        }
    }
    let n = got.iter().filter(|g| **g).count();
    let lost = got.iter().position(|g| !g).map(|i| format!("; первый потерянный — №{}", i + 1)).unwrap_or_default();
    (n * 10 >= count * 8, format!("ответов {n} из {count}{lost}"))
}

fn mark_dns(b: &[u8], got: &mut [bool]) {
    if b.len() >= 2 {
        let i = u16::from_be_bytes([b[0], b[1]]).wrapping_sub(1000) as usize;
        if let Some(g) = got.get_mut(i) {
            *g = true;
        }
    }
}

/// QUIC-пакет неизвестной версии: живой сервер обязан ответить Version
/// Negotiation. Показывает, проходит ли UDP на порт 443.
pub(crate) async fn quic_probe(server: &'static str) -> Outcome {
    for target in udp_targets(server).await {
        let Ok(sock) = udp_socket_for(&target).await else { continue };
        for _ in 0..2 {
            let mut p = vec![0u8; 1200];
            p[0] = 0xc0;
            p[1..5].copy_from_slice(&0x1a2a3a4au32.to_be_bytes());
            p[5] = 8;
            rand::thread_rng().fill_bytes(&mut p[6..14]);
            p[14] = 8;
            rand::thread_rng().fill_bytes(&mut p[15..23]);
            let t0 = Instant::now();
            let _ = sock.send_to(&p, target).await;
            let mut b = [0u8; 1500];
            if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut b)).await {
                if n >= 7 && b[0] & 0x80 != 0 && b[1..5] == [0, 0, 0, 0] {
                    return (true, format!("ответ за {} мс", t0.elapsed().as_millis()));
                }
            }
        }
    }
    (false, "ответа нет".into())
}

// ---------------------------------------------------------------------------
// Выводы
// ---------------------------------------------------------------------------

pub(crate) fn summarize_ext(results: &[ProbeResult]) -> Vec<String> {
    let mut out = Vec::new();
    let get = |id: &str| results.iter().find(|r| r.id == id);
    let group = |g: &str| results.iter().filter(|r| r.group == g).collect::<Vec<_>>();

    let scans: Vec<_> = group("scan").into_iter().filter(|r| r.ok).collect();
    if !scans.is_empty() {
        out.push("→ Нашлись открытые адреса Telegram — см. раздел «Адреса Telegram».".into());
    } else if !group("scan").is_empty() {
        out.push("✗ Открытых адресов Telegram не нашлось.".into());
    }

    let doms = group("domains");
    if !doms.is_empty() {
        let http = doms.iter().filter(|r| r.detail.starts_with("HTTP ✓")).count();
        let tls = doms.iter().filter(|r| r.detail.contains("; TLS ✓")).count();
        out.push(format!("Прокси-домены: по HTTP:80 живы {http} из {}, по TLS — {tls}.", doms.len()));
    }

    let tricks: Vec<&str> = Trick::ALL
        .iter()
        .filter(|(_, id, _)| results.iter().any(|r| r.ok && r.group == "tls" && r.id.ends_with(&format!(".{id}"))))
        .map(|(_, _, name)| *name)
        .collect();
    // Если TLS проходит и без приёмов, говорить о них незачем.
    let plain_ok = get("tls.own_sni").map(|r| r.ok).unwrap_or(false);
    if plain_ok {
    } else if !tricks.is_empty() {
        out.push(format!("→ TLS к прокси-доменам оживает так: {}.", tricks.join("; ")));
    } else if results.iter().any(|r| r.group == "tls" && r.id.ends_with(".record")) {
        out.push("✗ Приёмы ByeDPI для TLS не помогли.".into());
    }
    if let (Some(name), Some(own)) = (get("tls.foreign_sni"), get("tls.own_sni")) {
        if name.detail.contains("TLS прошёл") && !own.detail.contains("TLS прошёл") {
            out.push("→ Режут имя прокси-домена, а не адрес Cloudflare: свой домен или worker может пройти по TLS.".into());
        }
    }
    if let Some(w) = get("tls.name.workers") {
        out.push(format!("{} Имена *.workers.dev: {}.", mark(w.ok), w.detail));
    }
    for r in group("flow") {
        out.push(format!("{} {}: {}.", mark(r.ok), r.title, r.detail));
    }

    let hosts = group("hosting");
    if !hosts.is_empty() {
        let ok: Vec<&str> = hosts.iter().filter(|r| r.ok).map(|r| r.title.as_str()).collect();
        out.push(format!("Площадки для пересылки доступны {} из {}: {}.", ok.len(), hosts.len(), join(&ok)));
    }

    if let (Some(dns), Some(stun)) = (get("udp.dns_series"), get("udp.stun_series")) {
        let hop = get("udp.stun_hop").map(|r| r.ok).unwrap_or(false);
        let junk = get("udp.stun_junk").map(|r| r.ok).unwrap_or(false);
        out.push(match (dns.ok, stun.ok) {
            (_, true) => "✓ Серия STUN проходит целиком — звонкам фильтр UDP не мешает.".into(),
            (true, false) if junk => "→ Обрывают только STUN, но мусорный пакет в начале это обходит.".into(),
            (true, false) if hop => "→ Обрывают только STUN, смена порта каждые 4 пакета это обходит.".into(),
            (true, false) => "~ Обрывают именно STUN, другой UDP проходит.".into(),
            (false, false) => "✗ Обрывают любой длинный UDP-поток — звонкам нужен туннель по TCP.".to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn acceptor(name: &str) -> tokio_rustls::TlsAcceptor {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    }

    #[test]
    fn record_is_split_in_the_middle_of_the_name() {
        let host = "kws2.example.com";
        let mut body = vec![1u8; 40];
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&[2u8; 30]);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        let (out, at) = split_record(&rec, host).unwrap();
        assert_eq!(at, 5 + 40 + host.len() / 2);
        assert_eq!(&out[at..at + 3], &[0x16, 3, 1]);
        let mut joined = out[5..at].to_vec();
        joined.extend_from_slice(&out[at + 5..]);
        assert_eq!(joined, body);
        assert!(split_record(&rec, "other.host").is_none());
    }

    /// Каждый приём обязан оставлять рукопожатие рабочим для обычного сервера.
    #[tokio::test]
    async fn every_trick_completes_a_real_handshake() {
        let host = "kws2.example.com";
        let acc = acceptor(host);
        for trick in [
            Trick::Plain,
            Trick::Record,
            Trick::Segments,
            Trick::Disorder,
            Trick::Oob,
            Trick::RecordDisorder,
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let acc = acc.clone();
            let srv = tokio::spawn(async move {
                let (s, _) = l.accept().await.unwrap();
                let mut t = acc.accept(s).await.unwrap();
                let mut b = [0u8; 4];
                t.read_exact(&mut b).await.unwrap();
                b
            });
            let tcp = TcpStream::connect(addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let Hello::Ok(mut t) = tls_hello(tcp, host, trick).await else {
                panic!("{trick:?}: рукопожатие не прошло");
            };
            t.write_all(b"ping").await.unwrap();
            t.flush().await.unwrap();
            assert_eq!(&srv.await.unwrap(), b"ping", "{trick:?}");
        }
    }

    #[tokio::test]
    async fn refusal_is_not_taken_for_a_block() {
        // Сервер без подходящих протоколов отвечает alert.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 2048];
            let _ = s.read(&mut b).await;
            // fatal handshake_failure
            let _ = s.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(matches!(tls_hello(tcp, "a.example", Trick::Plain).await, Hello::Refused(_)));
    }

    /// Отдаёт файл на 24 КБ, но замолкает после `limit` байт; `rounds` —
    /// сколько запросов обслужить до закрытия.
    async fn file_server(limit: usize, rounds: usize) -> TcpStream {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut left = limit;
            for _ in 0..rounds {
                let mut seen = Vec::new();
                let mut b = [0u8; 4096];
                while !seen.ends_with(b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => seen.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 24000\r\n\r\n".to_vec();
                resp.extend_from_slice(&[b'x'; 24000]);
                let n = resp.len().min(left);
                left -= n;
                let _ = s.write_all(&resp[..n]).await;
                if left == 0 {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                }
            }
        });
        TcpStream::connect(addr).await.unwrap()
    }

    #[tokio::test]
    async fn file_flow_sees_a_16kb_cut_but_forgives_a_polite_close() {
        let (ok, d) = file_flow_on(file_server(usize::MAX, 4).await, "h").await;
        assert!(ok && d.contains("без обрыва"), "{d}");
        let (ok, d) = file_flow_on(file_server(usize::MAX, 1).await, "h").await;
        assert!(ok && d.contains("пройден"), "{d}");
        let (ok, d) = file_flow_on(file_server(16 * 1024, 4).await, "h").await;
        assert!(!ok && d.contains("ОБРЫВ на 16"), "{d}");
    }

    /// STUN-сервер, который отвечает только на первые `limit` пакетов с порта.
    async fn stun_server(limit: usize, need_junk: bool) -> SocketAddr {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut seen: std::collections::HashMap<SocketAddr, (usize, bool)> = Default::default();
            let mut b = [0u8; 256];
            while let Ok((n, from)) = srv.recv_from(&mut b).await {
                let e = seen.entry(from).or_insert((0, false));
                if b[0] != 0 {
                    e.1 = true;
                    continue;
                }
                e.0 += 1;
                if e.0 > limit && !(need_junk && e.1) {
                    continue;
                }
                b[0] = 1;
                b[1] = 1;
                let _ = srv.send_to(&b[..n], from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn stun_series_shows_what_helps_against_a_packet_limit() {
        let a = stun_server(5, true).await;
        assert_eq!(stun_series_to(a, 12, 12, false).await, (5, Some(5)));
        assert_eq!(stun_series_to(a, 12, 4, false).await, (12, None));
        assert_eq!(stun_series_to(a, 12, 12, true).await, (12, None));
    }

    #[tokio::test]
    async fn dns_series_counts_answers() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr: &'static str = Box::leak(srv.local_addr().unwrap().to_string().into_boxed_str());
        tokio::spawn(async move {
            let mut b = [0u8; 256];
            for _ in 0..9 {
                let (n, from) = srv.recv_from(&mut b).await.unwrap();
                srv.send_to(&b[..n], from).await.unwrap();
            }
        });
        let (ok, d) = udp_dns_series(addr, 20).await;
        assert!(!ok && d.contains("9 из 20") && d.contains("№10"), "{d}");
    }

    #[test]
    fn telegram_addresses_are_valid() {
        for (ip, _) in TG_V4.iter().chain(TG_V6) {
            assert!(ip.parse::<IpAddr>().is_ok(), "{ip}");
        }
    }
}
