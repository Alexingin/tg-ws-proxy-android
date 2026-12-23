//! Лаборатория соединений.
//!
//! Прогоняет набор проверок с телефона на текущей сети и собирает отчёт:
//!  - маршруты до Telegram: прямой TCP, прямой WebSocket (обычный и с
//!    подменой SNI), прокси-домены Cloudflare по TLS и по HTTP, CF worker.
//!    Проверка настоящая: шлём MTProto-запрос req_pq_multi и ждём resPQ.
//!    На WebSocket-маршрутах ещё и «поток»: ~28 КБ ping-кадров, которые сервер
//!    возвращает в pong, — чтобы поймать обрыв после 16 КБ. (Повторять
//!    req_pq_multi нельзя: Telegram отвечает на 2–3 запроса и замолкает.)
//!  - обход блокировки TLS к Cloudflare: SNI базового домена и разбиение
//!    ClientHello на две TLS-записи;
//!  - мини-приложения: telegram.org, t.me и типичные хостинги — напрямую и
//!    через CF worker (worker открывает TCP к любому хосту на порт 443,
//!    TLS остаётся сквозным);
//!  - DNS: системный против DoH и UDP-DNS разных резолверов;
//!  - UDP для звонков: STUN и серия STUN-запросов.
//!
//! Используется только в отдельной сборке «Лаборатория» (пакет .lab).
//! Основное приложение эти функции не вызывает.

use crate::config::*;
use crate::crypto::{new_aes_ctr, TrackedStream};
use crate::ws::{ws_connect_full_opts, RawWebSocket, WsError};
use byteorder::{ByteOrder, LittleEndian};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::future::Future;
use std::os::raw::{c_char, c_int};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

const PROBE_TIMEOUT: Duration = Duration::from_secs(25);
const PARALLEL: usize = 6;
const CONNECT_TIMEOUT: f64 = 6.0;
const RTT_TIMEOUT: Duration = Duration::from_secs(6);
const FLOW_PINGS: usize = 240;
const FLOW_PING_SIZE: usize = 120;
const FLOW_BATCH: usize = 24;
const FLOW_IDLE: Duration = Duration::from_secs(5);
/// Меньше этого — похоже на лимит самого сервера, а не на обрыв фильтром.
const FLOW_CURTAIN_MIN: usize = 10 * 1024;
const HTTP_IDLE: Duration = Duration::from_secs(8);
const HTTP_MAX_BYTES: usize = 300 * 1024;
const DIRECT_WS_IP: &str = "149.154.167.220";

#[derive(Serialize, Clone, Debug)]
pub struct ProbeResult {
    pub group: String,
    pub id: String,
    pub title: String,
    pub ok: bool,
    pub ms: u64,
    pub detail: String,
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct LabConfig {
    /// CF worker домены через запятую или с новой строки.
    pub worker_domains: String,
    /// Свой CF-домен (если есть) — проверяется первым.
    pub cf_domain: String,
    pub cache_dir: String,
    /// Отдаётся обратно в отчёт как есть (сеть, оператор, версия).
    pub meta: serde_json::Value,
}

#[derive(Serialize, Default)]
struct LabState {
    running: bool,
    total: usize,
    done: usize,
    started_unix: u64,
    duration_ms: u64,
    results: Vec<ProbeResult>,
    summary: Vec<String>,
    meta: serde_json::Value,
}

static STATE: Lazy<Mutex<LabState>> = Lazy::new(|| Mutex::new(LabState::default()));
static CANCEL: Lazy<Mutex<Option<CancellationToken>>> = Lazy::new(|| Mutex::new(None));

type Outcome = (bool, String);
type ProbeFut = Pin<Box<dyn Future<Output = Outcome> + Send>>;

struct Probe {
    group: &'static str,
    id: String,
    title: String,
    fut: ProbeFut,
}

fn probe(group: &'static str, id: impl Into<String>, title: impl Into<String>, fut: impl Future<Output = Outcome> + Send + 'static) -> Probe {
    Probe {
        group,
        id: id.into(),
        title: title.into(),
        fut: Box::pin(fut),
    }
}

// ---------------------------------------------------------------------------
// Экспорт для Kotlin (JNA)
// ---------------------------------------------------------------------------

/// Запустить проверку. 0 — запущена, 1 — уже идёт, -1 — неверный конфиг.
///
/// # Safety
/// `c_config` — валидная C-строка (JSON) или null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LabStart(c_config: *const c_char) -> c_int {
    let raw = if c_config.is_null() {
        String::new()
    } else {
        CStr::from_ptr(c_config).to_string_lossy().into_owned()
    };
    let cfg: LabConfig = if raw.trim().is_empty() {
        LabConfig::default()
    } else {
        match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(_) => return -1,
        }
    };
    {
        let mut st = STATE.lock();
        if st.running {
            return 1;
        }
        *st = LabState {
            running: true,
            started_unix: now_unix(),
            meta: cfg.meta.clone(),
            ..Default::default()
        };
    }
    let token = CancellationToken::new();
    *CANCEL.lock() = Some(token.clone());
    std::thread::spawn(move || {
        let started = Instant::now();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(run_lab(cfg, token));
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        let mut st = STATE.lock();
        st.summary = summarize(&st.results);
        st.duration_ms = started.elapsed().as_millis() as u64;
        st.running = false;
    });
    0
}

/// Текущее состояние (JSON). Строку освободить через FreeString.
#[unsafe(no_mangle)]
pub extern "C" fn LabPoll() -> *mut c_char {
    let json = {
        let st = STATE.lock();
        serde_json::to_string(&*st).unwrap_or_else(|_| "{}".to_string())
    };
    CString::new(json).unwrap_or_default().into_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn LabCancel() {
    if let Some(t) = CANCEL.lock().as_ref() {
        t.cancel();
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push_result(r: ProbeResult) {
    let mut st = STATE.lock();
    st.done += 1;
    st.results.push(r);
}

fn add_total(n: usize) {
    STATE.lock().total += n;
}

// ---------------------------------------------------------------------------
// План проверок
// ---------------------------------------------------------------------------

fn split_domains(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in s.split(|c: char| c == ',' || c == '\n' || c == ' ' || c == ';') {
        let d = part
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_lowercase();
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

async fn run_probes(probes: Vec<Probe>, cancel: &CancellationToken) {
    add_total(probes.len());
    let sem = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let mut set = tokio::task::JoinSet::new();
    for p in probes {
        let sem = sem.clone();
        let cancel = cancel.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let start = Instant::now();
            let (ok, detail) = tokio::select! {
                _ = cancel.cancelled() => (false, "отменено".to_string()),
                r = tokio::time::timeout(PROBE_TIMEOUT, p.fut) => match r {
                    Ok(v) => v,
                    Err(_) => (false, format!("не уложилось в {} с", PROBE_TIMEOUT.as_secs())),
                },
            };
            push_result(ProbeResult {
                group: p.group.to_string(),
                id: p.id,
                title: p.title,
                ok,
                ms: start.elapsed().as_millis() as u64,
                detail,
            });
        });
    }
    while set.join_next().await.is_some() {}
}

async fn run_lab(cfg: LabConfig, cancel: CancellationToken) {
    let workers = split_domains(&cfg.worker_domains);

    // Этап 1: список CF-доменов (нужен для остальных проверок).
    let cf_domains = prepare_cf_domains(&cfg).await;
    if cancel.is_cancelled() {
        return;
    }

    let mut probes: Vec<Probe> = Vec::new();

    // --- Telegram: основные DC (2 и 4) — полная матрица ---
    for dc in [2, 4] {
        let ip = DC_DEFAULT_IPS.get(&dc).copied().unwrap_or("").to_string();
        let ipc = ip.clone();
        probes.push(probe(
            "telegram",
            format!("dc{dc}.tcp443"),
            format!("DC{dc} · прямой TCP {ip}:443 (MTProto)"),
            async move { mtproto_probe(open_tcp(&ipc, 443), dc, false).await },
        ));
        for port in [80u16, 5222] {
            let ipc = ip.clone();
            probes.push(probe(
                "telegram",
                format!("dc{dc}.tcp{port}"),
                format!("DC{dc} · прямой TCP {ip}:{port} (MTProto)"),
                async move { mtproto_probe(open_tcp(&ipc, port), dc, false).await },
            ));
        }
        probes.push(probe(
            "telegram",
            format!("dc{dc}.ws"),
            format!("DC{dc} · прямой WebSocket kws{dc}.web.telegram.org"),
            async move {
                let domain = format!("kws{dc}.web.telegram.org");
                mtproto_probe(open_ws(DIRECT_WS_IP, &domain, WS_PATH, None, true), dc, true).await
            },
        ));
        probes.push(probe(
            "telegram",
            format!("dc{dc}.ws_front"),
            format!("DC{dc} · прямой WebSocket с подменой SNI ({FRONTING_SNI})"),
            async move {
                let domain = format!("kws{dc}.web.telegram.org");
                mtproto_probe(open_ws(DIRECT_WS_IP, &domain, WS_PATH, Some(FRONTING_SNI), true), dc, false).await
            },
        ));
        for (i, base) in cf_domains.iter().take(3).enumerate() {
            for tls in [true, false] {
                let domain = format!("kws{dc}.{base}");
                let flow = i == 0;
                probes.push(probe(
                    "telegram",
                    format!("dc{dc}.cf{i}.{}", mode_id(tls)),
                    format!("DC{dc} · Cloudflare {} ({})", mask_domain(base), mode_name(tls)),
                    async move { mtproto_probe(open_cf(&domain, tls), dc, flow).await },
                ));
            }
        }
        for w in workers.iter() {
            for tls in [true, false] {
                let w = w.clone();
                let ipc = ip.clone();
                probes.push(probe(
                    "telegram",
                    format!("dc{dc}.worker.{}", mode_id(tls)),
                    format!("DC{dc} · CF worker {} ({})", mask_domain(&w), mode_name(tls)),
                    async move {
                        let path = format!("/apiws?dst={}&dc={}", ipc, dc);
                        mtproto_probe(open_ws(&w, &w, &path, None, tls), dc, true).await
                    },
                ));
            }
        }
    }

    // --- Обход блокировки TLS к Cloudflare (идеи из форков) ---
    for (i, base) in cf_domains.iter().take(2).enumerate() {
        let domain = format!("kws2.{base}");
        for (id, name, sni, split) in [
            ("sni_base", "SNI базового домена", base.clone(), false),
            ("split", "разбиение ClientHello", domain.clone(), true),
            ("sni_base_split", "SNI базового домена + разбиение", base.clone(), true),
        ] {
            let domain = domain.clone();
            probes.push(probe(
                "tls",
                format!("tls{i}.{id}"),
                format!("Cloudflare {} — {name}", mask_domain(base)),
                async move { tls_trick_probe(domain, sni, split).await },
            ));
        }
    }

    // --- Telegram: остальные DC — короче ---
    for dc in [1, 3, 5] {
        probes.push(probe(
            "telegram",
            format!("dc{dc}.ws"),
            format!("DC{dc} · прямой WebSocket kws{dc}.web.telegram.org"),
            async move {
                let domain = format!("kws{dc}.web.telegram.org");
                mtproto_probe(open_ws(DIRECT_WS_IP, &domain, WS_PATH, None, true), dc, false).await
            },
        ));
        if let Some(base) = cf_domains.first() {
            for tls in [true, false] {
                let domain = format!("kws{dc}.{base}");
                probes.push(probe(
                    "telegram",
                    format!("dc{dc}.cf0.{}", mode_id(tls)),
                    format!("DC{dc} · Cloudflare {} ({})", mask_domain(base), mode_name(tls)),
                    async move { mtproto_probe(open_cf(&domain, tls), dc, false).await },
                ));
            }
        }
    }

    // --- Мини-приложения ---
    let hosts: [(&str, &str, &str, bool); 6] = [
        ("telegram.org", "/js/telegram-web-app.js", "скрипт мини-приложений", true),
        ("t.me", "/", "t.me", true),
        ("web.telegram.org", "/k/", "веб-версия Telegram", true),
        ("vercel.com", "/", "хостинг Vercel", true),
        ("pages.github.com", "/", "GitHub Pages", true),
        ("speed.cloudflare.com", "/__down?bytes=100000", "Cloudflare, 100 КБ", false),
    ];
    for (host, path, label, via_worker) in hosts {
        probes.push(probe(
            "miniapps",
            format!("{host}.direct"),
            format!("{label} — напрямую ({host})"),
            async move { http_probe_direct(host, path).await },
        ));
        if via_worker {
            for w in workers.iter().take(1) {
                let w = w.clone();
                probes.push(probe(
                    "miniapps",
                    format!("{host}.worker"),
                    format!("{label} — через CF worker"),
                    async move { http_probe_worker(&w, host, path).await },
                ));
            }
        }
    }

    // --- DNS ---
    for host in ["telegram.org", "t.me", "web.telegram.org", "kws2.web.telegram.org"] {
        probes.push(probe(
            "dns",
            format!("dns.{host}"),
            format!("{host}: системный DNS и DoH"),
            async move { dns_compare(host).await },
        ));
    }
    for (server, name) in [
        ("1.1.1.1:53", "Cloudflare 1.1.1.1"),
        ("8.8.8.8:53", "Google 8.8.8.8"),
        ("77.88.8.8:53", "Яндекс 77.88.8.8"),
    ] {
        probes.push(probe(
            "dns",
            format!("udpdns.{server}"),
            format!("UDP DNS {name}: telegram.org"),
            async move { udp_dns_probe(server, "telegram.org").await },
        ));
    }

    // --- UDP / звонки ---
    for (server, name) in [
        ("stun.l.google.com:19302", "STUN Google"),
        ("stun.cloudflare.com:3478", "STUN Cloudflare"),
    ] {
        probes.push(probe(
            "udp",
            format!("stun.{server}"),
            name.to_string(),
            async move { stun_probe(server).await },
        ));
    }
    probes.push(probe(
        "udp",
        "stun.burst",
        "Серия из 50 STUN-запросов",
        async move { stun_burst(&["stun.cloudflare.com:3478", "stun.l.google.com:19302"], 50).await },
    ));

    run_probes(probes, &cancel).await;
}

fn mode_id(tls: bool) -> &'static str {
    if tls {
        "tls"
    } else {
        "http"
    }
}

fn mode_name(tls: bool) -> &'static str {
    if tls {
        "TLS:443"
    } else {
        "HTTP:80"
    }
}

/// Домены воркеров и CF в отчёте сокращаем: отчёт отправляют другим людям.
fn mask_domain(d: &str) -> String {
    let parts: Vec<&str> = d.split('.').collect();
    if parts.len() <= 2 {
        return d.to_string();
    }
    let first = parts[0];
    let short = if first.len() > 4 {
        format!("{}…", &first[..first.char_indices().nth(3).map(|(i, _)| i).unwrap_or(first.len())])
    } else {
        first.to_string()
    };
    format!("{}.{}", short, parts[1..].join("."))
}

async fn prepare_cf_domains(cfg: &LabConfig) -> Vec<String> {
    {
        let mut c = CFPROXY.write();
        c.cache_dir = cfg.cache_dir.clone();
        c.user_domain = crate::cfproxy::normalize_cf_domain(&cfg.cf_domain);
    }
    crate::cfproxy::init_cfproxy_domains();
    add_total(1);
    let start = Instant::now();
    let refreshed = tokio::time::timeout(
        Duration::from_secs(15),
        crate::cfproxy::try_refresh_cfproxy_domains(),
    )
    .await
    .unwrap_or(false);
    let domains = CFPROXY.read().domains.clone();
    push_result(ProbeResult {
        group: "telegram".into(),
        id: "cf.list".into(),
        title: "Список прокси-доменов Cloudflare".into(),
        ok: !domains.is_empty(),
        ms: start.elapsed().as_millis() as u64,
        detail: format!(
            "{} шт.; {}",
            domains.len(),
            if refreshed {
                "список обновлён"
            } else {
                "обновить не удалось — встроенный/кеш"
            }
        ),
    });
    domains
}

// ---------------------------------------------------------------------------
// Транспорт для MTProto-проверок
// ---------------------------------------------------------------------------

enum Pipe {
    Tcp(TcpStream),
    Ws(RawWebSocket),
}

impl Pipe {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Pipe::Tcp(s) => s.write_all(data).await.map_err(|e| e.to_string()),
            Pipe::Ws(w) => w.send(data).await.map_err(|e| e.compact()),
        }
    }

    /// Следующая порция байт. Ok(None) — тишина дольше `idle`.
    async fn recv(&mut self, idle: Duration) -> Result<Option<Vec<u8>>, String> {
        match self {
            Pipe::Tcp(s) => {
                let mut buf = vec![0u8; 16384];
                match tokio::time::timeout(idle, s.read(&mut buf)).await {
                    Err(_) => Ok(None),
                    Ok(Ok(0)) => Err("соединение закрыто".into()),
                    Ok(Ok(n)) => {
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                    Ok(Err(e)) => Err(e.to_string()),
                }
            }
            Pipe::Ws(w) => match w.recv_with_timeout(idle).await {
                Ok(d) => Ok(Some(d)),
                Err(WsError::Timeout) => Ok(None),
                Err(e) => Err(format!("соединение закрыто ({})", e.compact())),
            },
        }
    }

    async fn close(self) {
        match self {
            Pipe::Tcp(mut s) => {
                let _ = s.shutdown().await;
            }
            Pipe::Ws(w) => w.close().await,
        }
    }
}

type PipeFut = Pin<Box<dyn Future<Output = Result<(Pipe, String), String>> + Send>>;

fn open_tcp(ip: &str, port: u16) -> PipeFut {
    let addr = format!("{ip}:{port}");
    Box::pin(async move {
        match tokio::time::timeout(Duration::from_secs_f64(CONNECT_TIMEOUT), TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                Ok((Pipe::Tcp(s), String::new()))
            }
            Ok(Err(e)) => Err(format!("TCP: {}", e)),
            Err(_) => Err("TCP: таймаут подключения".into()),
        }
    })
}

fn open_ws(dial: &str, domain: &str, path: &str, sni: Option<&'static str>, tls: bool) -> PipeFut {
    let (dial, domain, path) = (dial.to_string(), domain.to_string(), path.to_string());
    Box::pin(async move {
        match ws_connect_full_opts(&dial, &domain, &path, CONNECT_TIMEOUT, sni, Some(tls)).await {
            Ok(ws) => Ok((Pipe::Ws(ws), String::new())),
            Err(e) => Err(format!("WebSocket: {}", describe_ws_error(&e))),
        }
    })
}

fn open_cf(domain: &str, tls: bool) -> PipeFut {
    let domain = domain.to_string();
    Box::pin(async move {
        let (ws, ip, err) = crate::cfproxy::cf_connect_domain(&domain, WS_PATH, CONNECT_TIMEOUT, tls).await;
        match (ws, err) {
            (Some(ws), _) => Ok((
                Pipe::Ws(ws),
                if ip.is_empty() {
                    String::new()
                } else {
                    format!("через DoH-адрес {ip}")
                },
            )),
            (None, Some(e)) => Err(format!("WebSocket: {}", describe_ws_error(&e))),
            (None, None) => Err("WebSocket: нет соединения".into()),
        }
    })
}

fn describe_ws_error(e: &WsError) -> String {
    match e {
        WsError::Handshake(h) => format!("ответ HTTP {}", h.status_code),
        WsError::Timeout => "таймаут".into(),
        WsError::Io(io) => match io.kind() {
            std::io::ErrorKind::ConnectionReset => "соединение сброшено (RST)".into(),
            std::io::ErrorKind::ConnectionRefused => "в подключении отказано".into(),
            std::io::ErrorKind::TimedOut => "таймаут".into(),
            std::io::ErrorKind::UnexpectedEof => "соединение оборвано".into(),
            _ => io.to_string(),
        },
        other => other.compact(),
    }
}

// ---------------------------------------------------------------------------
// MTProto: obfuscated2 + intermediate, req_pq_multi → resPQ
// ---------------------------------------------------------------------------

const REQ_PQ_MULTI: u32 = 0xbe7e8ef1;
const RES_PQ: u32 = 0x05162463;
const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];

struct Mtp {
    enc: TrackedStream,
    dec: TrackedStream,
    rx: Vec<u8>,
    last_msg_id: u64,
    first_chunk: bool,
}

impl Mtp {
    /// 64 байта инициализации (как relay_init в proxy.rs) и шифры.
    fn new(dc: i32) -> (Vec<u8>, Mtp) {
        let mut init = [0u8; 64];
        loop {
            rand::thread_rng().fill_bytes(&mut init);
            if init[0] == RESERVED_FIRST_BYTE || is_reserved_start(&init[..4]) {
                continue;
            }
            if init[4..8] == [0, 0, 0, 0] {
                continue;
            }
            break;
        }
        let mut rev = [0u8; 48];
        for i in 0..48 {
            rev[i] = init[8 + 47 - i];
        }
        let mut enc = new_aes_ctr(&init[8..40], &init[40..56]);
        let dec = new_aes_ctr(&rev[..32], &rev[32..]);
        let mut tail = [0u8; 8];
        tail[..4].copy_from_slice(&PROTO_TAG_INTERMEDIATE);
        LittleEndian::write_i16(&mut tail[4..6], dc as i16);
        rand::thread_rng().fill_bytes(&mut tail[6..8]);
        let mut encrypted = init;
        enc.xor(&mut encrypted);
        for i in 0..8 {
            let ks = encrypted[56 + i] ^ init[56 + i];
            init[56 + i] = tail[i] ^ ks;
        }
        (
            init.to_vec(),
            Mtp {
                enc,
                dec,
                rx: Vec::new(),
                last_msg_id: 0,
                first_chunk: true,
            },
        )
    }

    fn next_msg_id(&mut self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut id = (now.as_secs() << 32) | ((now.subsec_nanos() as u64) << 2 & 0xffff_fffc);
        id &= !3;
        if id <= self.last_msg_id {
            id = self.last_msg_id + 4;
        }
        self.last_msg_id = id;
        id
    }

    /// Зашифрованные кадры с `count` запросами req_pq_multi.
    fn req_pq_frames(&mut self, count: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(count * 44);
        for _ in 0..count {
            let mut frame = [0u8; 44];
            LittleEndian::write_u32(&mut frame[0..4], 40);
            // auth_key_id = 0 (байты 4..12 уже нули)
            let id = self.next_msg_id();
            LittleEndian::write_u64(&mut frame[12..20], id);
            LittleEndian::write_u32(&mut frame[20..24], 20);
            LittleEndian::write_u32(&mut frame[24..28], REQ_PQ_MULTI);
            rand::thread_rng().fill_bytes(&mut frame[28..44]);
            out.extend_from_slice(&frame);
        }
        self.enc.xor(&mut out);
        out
    }

    /// Разбирает принятое. Возвращает (ответов resPQ, код ошибки если был).
    fn feed(&mut self, mut data: Vec<u8>) -> Result<usize, String> {
        // Первые байты открытым текстом «HTTP/» — ответил не Telegram
        // (заглушка провайдера, прозрачный прокси, страница блокировки).
        if self.first_chunk {
            self.first_chunk = false;
            if data.starts_with(b"HTTP/") {
                let line = String::from_utf8_lossy(&data[..data.len().min(40)])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                return Err(format!("ответил не Telegram: «{line}»"));
            }
        }
        self.dec.xor(&mut data);
        self.rx.extend_from_slice(&data);
        let mut got = 0;
        loop {
            if self.rx.len() < 4 {
                break;
            }
            let len = LittleEndian::read_u32(&self.rx[0..4]) as usize;
            if len == 0 || len > 1 << 20 {
                return Err(format!("ответ не похож на Telegram (длина кадра {len})"));
            }
            if self.rx.len() < 4 + len {
                break;
            }
            let pkt: Vec<u8> = self.rx.drain(..4 + len).skip(4).collect();
            if len == 4 {
                let code = LittleEndian::read_i32(&pkt[0..4]);
                return Err(format!("сервер ответил ошибкой {code}"));
            }
            if pkt.len() >= 24 && LittleEndian::read_u32(&pkt[20..24]) == RES_PQ {
                got += 1;
            }
        }
        Ok(got)
    }
}

/// Поток через ping/pong. Возвращает (получено байт, причина остановки).
async fn ping_flow(ws: Arc<RawWebSocket>) -> (usize, Option<String>) {
    use std::sync::atomic::Ordering::Relaxed;
    let reader = {
        let ws = ws.clone();
        tokio::spawn(async move {
            // Pong-кадры recv_with_timeout считает сам и ждёт дальше.
            loop {
                match ws.recv_with_timeout(FLOW_IDLE).await {
                    Ok(_) => continue,
                    Err(WsError::Timeout) => return "тишина",
                    Err(_) => return "соединение закрыто",
                }
            }
        })
    };
    let total = FLOW_PINGS * FLOW_PING_SIZE;
    let payload = [0x5au8; FLOW_PING_SIZE];
    let mut sent = 0usize;
    let mut why = None;
    'send: while sent < FLOW_PINGS {
        for _ in 0..FLOW_BATCH.min(FLOW_PINGS - sent) {
            if let Err(e) = ws.send_ping_payload(&payload).await {
                why = Some(format!("отправка оборвалась: {}", e.compact()));
                break 'send;
            }
            sent += 1;
        }
        // Ждём, пока сервер вернёт всё, кроме последней порции.
        while ws.pong_bytes.load(Relaxed) + FLOW_BATCH * FLOW_PING_SIZE < sent * FLOW_PING_SIZE {
            if reader.is_finished() {
                break 'send;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    while why.is_none() && !reader.is_finished() && ws.pong_bytes.load(Relaxed) < total {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let got = ws.pong_bytes.load(Relaxed);
    if got < total && why.is_none() {
        why = Some(match reader.await {
            Ok(r) => r.to_string(),
            Err(_) => "сбой чтения".to_string(),
        });
    } else {
        reader.abort();
    }
    (got, why)
}

/// (маршрут годен, текст для отчёта)
fn describe_flow(got: usize, why: Option<String>, ms: u128) -> Outcome {
    let kb = got as f64 / 1024.0;
    let total_kb = (FLOW_PINGS * FLOW_PING_SIZE) as f64 / 1024.0;
    match why {
        None => (true, format!("; поток {kb:.1} КБ за {ms} мс — без обрыва")),
        Some(_) if got == 0 => (true, "; поток не проверен: сервер не отвечает на ping".into()),
        Some(w) if got < FLOW_CURTAIN_MIN => (
            true,
            format!("; поток: пришло {kb:.1} из {total_kb:.1} КБ ({w}) — слишком мало для вывода, возможно лимит сервера"),
        ),
        Some(w) => (false, format!("; ПОТОК ОБОРВАЛСЯ на {kb:.1} из {total_kb:.1} КБ ({w})")),
    }
}

async fn mtproto_probe(open: PipeFut, dc: i32, flow: bool) -> Outcome {
    let t0 = Instant::now();
    let (mut pipe, note) = match open.await {
        Ok(v) => v,
        Err(e) => return (false, e),
    };
    let connect_ms = t0.elapsed().as_millis();
    let (init, mut mtp) = Mtp::new(dc);
    let first = mtp.req_pq_frames(1);
    let mut payload = init;
    payload.extend_from_slice(&first);
    let t1 = Instant::now();
    if let Err(e) = pipe.send(&payload).await {
        pipe.close().await;
        return (false, format!("подключение {connect_ms} мс, отправка не удалась: {e}"));
    }
    // Ждём первый resPQ.
    let deadline = Instant::now() + RTT_TIMEOUT;
    let mut got = 0;
    while got == 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            pipe.close().await;
            return (false, format!("подключение {connect_ms} мс, но Telegram не ответил за {} с", RTT_TIMEOUT.as_secs()));
        }
        match pipe.recv(left).await {
            Ok(Some(d)) => match mtp.feed(d) {
                Ok(n) => got += n,
                Err(e) => {
                    pipe.close().await;
                    return (false, format!("подключение {connect_ms} мс; {e}"));
                }
            },
            Ok(None) => continue,
            Err(e) => {
                pipe.close().await;
                return (false, format!("подключение {connect_ms} мс; {e} до ответа"));
            }
        }
    }
    let rtt = t1.elapsed().as_millis();
    let mut detail = format!("подключение {connect_ms} мс, ответ Telegram {rtt} мс");
    if !note.is_empty() {
        detail.push_str(&format!(" ({note})"));
    }
    let ws = match pipe {
        Pipe::Ws(ws) if flow => Arc::new(ws),
        other => {
            other.close().await;
            return (true, detail);
        }
    };
    let flow_start = Instant::now();
    let (got, why) = ping_flow(ws.clone()).await;
    ws.close().await;
    let (ok, text) = describe_flow(got, why, flow_start.elapsed().as_millis());
    detail.push_str(&text);
    (ok, detail)
}

// ---------------------------------------------------------------------------
// Обход блокировки TLS к Cloudflare
// ---------------------------------------------------------------------------

/// Режет первую TLS-запись (ClientHello) на две посередине имени сервера.
struct SplitHello<S> {
    inner: S,
    host: Vec<u8>,
    done: bool,
    pending: Vec<u8>,
    pos: usize,
    report: usize,
}

impl<S> SplitHello<S> {
    fn new(inner: S, host: &str) -> Self {
        SplitHello { inner, host: host.as_bytes().to_vec(), done: false, pending: Vec::new(), pos: 0, report: 0 }
    }
}

/// None — это не целая запись ClientHello или имя в ней не нашлось.
fn split_hello_record(buf: &[u8], host: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 6 || buf[0] != 0x16 || host.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return None;
    }
    let body = &buf[5..5 + len];
    let at = body.windows(host.len()).position(|w| w == host)? + host.len() / 2;
    let mut out = Vec::with_capacity(buf.len() + 5);
    for part in [&body[..at], &body[at..]] {
        out.extend_from_slice(&buf[..3]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&buf[5 + len..]);
    Some(out)
}

impl<S: AsyncRead + Unpin> AsyncRead for SplitHello<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SplitHello<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = &mut *self;
        if !me.done && me.pending.is_empty() {
            match split_hello_record(buf, &me.host) {
                Some(v) => {
                    me.pending = v;
                    me.report = buf.len();
                }
                None => me.done = true,
            }
        }
        if me.done {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        while me.pos < me.pending.len() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.pending[me.pos..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()))
                }
                std::task::Poll::Ready(Ok(n)) => me.pos += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        me.done = true;
        std::task::Poll::Ready(Ok(me.report))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// TLS к Cloudflare с заданным SNI (и разбиением) → запрос WebSocket.
/// Успех — ответ 101: значит, TLS дошёл и маршрут до Telegram открыт.
async fn tls_trick_probe(domain: String, sni: String, split: bool) -> Outcome {
    let t0 = Instant::now();
    let tcp = match tokio::time::timeout(
        Duration::from_secs_f64(CONNECT_TIMEOUT),
        TcpStream::connect((domain.as_str(), 443)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (false, format!("TCP: {e}")),
        Err(_) => return (false, "TCP: таймаут подключения".into()),
    };
    let _ = tcp.set_nodelay(true);
    let tcp_ms = t0.elapsed().as_millis();
    let name = match rustls_pki_types::ServerName::try_from(sni.clone()) {
        Ok(n) => n,
        Err(_) => return (false, "неверное имя".into()),
    };
    // Без разбиения имя-пустышка не найдётся в ClientHello — запись уйдёт целой.
    let stream = SplitHello::new(tcp, if split { &sni } else { "" });
    let connector = tokio_rustls::TlsConnector::from(crate::ws::tls_client_config());
    let mut tls = match tokio::time::timeout(Duration::from_secs(8), connector.connect(name, stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return (false, format!("TCP {tcp_ms} мс; TLS: {e}")),
        Err(_) => return (false, format!("TCP {tcp_ms} мс; TLS: таймаут рукопожатия")),
    };
    let tls_ms = t0.elapsed().as_millis() - tcp_ms;
    let req = format!(
        "GET {WS_PATH} HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: binary\r\n\r\n"
    );
    if let Err(e) = tls.write_all(req.as_bytes()).await {
        return (false, format!("TLS {tls_ms} мс; запрос не ушёл: {e}"));
    }
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(6), tls.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            let code = head.split_whitespace().nth(1).unwrap_or("?").to_string();
            (
                code == "101",
                format!("TCP {tcp_ms} мс, TLS {tls_ms} мс; ответ HTTP {code}"),
            )
        }
        Ok(Ok(_)) => (false, format!("TLS {tls_ms} мс; соединение закрыто без ответа")),
        Ok(Err(e)) => (false, format!("TLS {tls_ms} мс; ответа нет: {e}")),
        Err(_) => (false, format!("TLS {tls_ms} мс; ответа нет 6 с")),
    }
}

// ---------------------------------------------------------------------------
// HTTPS для мини-приложений
// ---------------------------------------------------------------------------

async fn http_probe_direct(host: &'static str, path: &'static str) -> Outcome {
    let t0 = Instant::now();
    let tcp = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host, 443))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (false, format!("TCP: {e}")),
        Err(_) => return (false, "TCP: таймаут подключения".into()),
    };
    let ip = tcp.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let connect_ms = t0.elapsed().as_millis();
    let (ok, detail) = https_get(tcp, host, path).await;
    (ok, format!("{ip}, TCP {connect_ms} мс; {detail}"))
}

async fn http_probe_worker(worker: &str, host: &'static str, path: &'static str) -> Outcome {
    let t0 = Instant::now();
    let ws_path = format!("/apiws?dst={host}&dc=0");
    let mut last_err = String::new();
    for tls in [true, false] {
        match ws_connect_full_opts(worker, worker, &ws_path, CONNECT_TIMEOUT, None, Some(tls)).await {
            Ok(ws) => {
                let connect_ms = t0.elapsed().as_millis();
                let (stream, ws) = ws_duplex(ws);
                let (ok, detail) = https_get(stream, host, path).await;
                ws.close().await;
                return (ok, format!("worker {} за {connect_ms} мс; {detail}", mode_name(tls)));
            }
            Err(e) => {
                last_err = format!("worker {}: {}", mode_name(tls), describe_ws_error(&e));
            }
        }
    }
    (false, last_err)
}

/// WebSocket как обычный поток байт (для TLS поверх worker).
fn ws_duplex(ws: RawWebSocket) -> (tokio::io::DuplexStream, Arc<RawWebSocket>) {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let ws = Arc::new(ws);
    let (mut rd, mut wr) = tokio::io::split(theirs);
    let up = ws.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if up.send(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let down = ws.clone();
    tokio::spawn(async move {
        loop {
            match down.recv_with_timeout(Duration::from_secs(30)).await {
                Ok(d) => {
                    if wr.write_all(&d).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = wr.shutdown().await;
    });
    (ours, ws)
}

async fn https_get<S>(stream: S, host: &str, path: &str) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let t0 = Instant::now();
    let connector = tokio_rustls::TlsConnector::from(crate::ws::tls_client_config());
    let name = match rustls_pki_types::ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(_) => return (false, "неверное имя".into()),
    };
    let mut tls = match tokio::time::timeout(Duration::from_secs(8), connector.connect(name, stream)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            let what = match e.kind() {
                std::io::ErrorKind::ConnectionReset => "сброшен (RST)".to_string(),
                std::io::ErrorKind::UnexpectedEof => "оборван".to_string(),
                _ => e.to_string(),
            };
            return (false, format!("TLS {what}"));
        }
        Err(_) => return (false, "TLS: таймаут рукопожатия".into()),
    };
    let tls_ms = t0.elapsed().as_millis();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) TgWsProxyLab\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tls.write_all(req.as_bytes()).await {
        return (false, format!("TLS {tls_ms} мс; запрос не ушёл: {e}"));
    }
    let mut data: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 16384];
    let mut stalled = false;
    let mut eof = false;
    loop {
        match tokio::time::timeout(HTTP_IDLE, tls.read(&mut buf)).await {
            Err(_) => {
                stalled = true;
                break;
            }
            Ok(Ok(0)) => {
                eof = true;
                break;
            }
            Ok(Ok(n)) => {
                data.extend_from_slice(&buf[..n]);
                if data.len() >= HTTP_MAX_BYTES {
                    eof = true;
                    break;
                }
            }
            Ok(Err(e)) => {
                // Многие серверы закрывают TLS без close_notify — это норма.
                if e.kind() == std::io::ErrorKind::UnexpectedEof && !data.is_empty() {
                    eof = true;
                } else if data.is_empty() {
                    return (false, format!("TLS {tls_ms} мс; ответа нет: {e}"));
                } else {
                    stalled = true;
                }
                break;
            }
        }
    }
    let total_ms = t0.elapsed().as_millis();
    let header_end = data.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
    let status = std::str::from_utf8(&data[..data.len().min(64)])
        .ok()
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = header_end.map(|h| data.len() - h).unwrap_or(0);
    let content_len = header_end.and_then(|h| {
        let head = String::from_utf8_lossy(&data[..h]).to_lowercase();
        head.lines()
            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string()))
            .and_then(|v| v.parse::<usize>().ok())
    });
    let kb = body as f64 / 1024.0;
    if status == 0 {
        return (
            false,
            format!("TLS {tls_ms} мс; HTTP-ответа нет (получено {} Б)", data.len()),
        );
    }
    let complete = match content_len {
        Some(cl) => body >= cl,
        None => eof,
    };
    if stalled && !complete {
        return (
            false,
            format!(
                "TLS {tls_ms} мс; HTTP {status}, ОБРЫВ после {:.1} КБ{} (нет данных {} с)",
                kb,
                content_len.map(|c| format!(" из {:.1}", c as f64 / 1024.0)).unwrap_or_default(),
                HTTP_IDLE.as_secs()
            ),
        );
    }
    let ok = (200..400).contains(&status);
    (
        ok,
        format!("TLS {tls_ms} мс; HTTP {status}, {:.1} КБ за {total_ms} мс", kb),
    )
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

async fn dns_compare(host: &'static str) -> Outcome {
    let sys = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::net::lookup_host((host, 443)),
    )
    .await;
    let sys_ips: Vec<String> = match sys {
        Ok(Ok(it)) => {
            let mut v: Vec<String> = it.map(|a| a.ip().to_string()).collect();
            v.dedup();
            v
        }
        Ok(Err(e)) => vec![format!("ошибка: {e}")],
        Err(_) => vec!["таймаут".to_string()],
    };
    let doh = tokio::time::timeout(Duration::from_secs(8), crate::cfproxy::resolve_doh(host))
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let sys_ok = sys_ips.iter().any(|s| s.parse::<std::net::IpAddr>().is_ok());
    let detail = format!(
        "система: {}; DoH: {}",
        sys_ips.join(", "),
        if doh.is_empty() { "нет ответа" } else { &doh }
    );
    let mismatch = sys_ok && !doh.is_empty() && !sys_ips.contains(&doh);
    if mismatch {
        return (true, format!("{detail} — адреса различаются"));
    }
    (sys_ok || !doh.is_empty(), detail)
}

fn dns_query(host: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]);
    q
}

fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

fn parse_dns_a(p: &[u8]) -> Option<Vec<String>> {
    if p.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let an = u16::from_be_bytes([p[6], p[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(p, i)? + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        i = skip_name(p, i)?;
        let typ = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
        let rdlen = u16::from_be_bytes([*p.get(i + 8)?, *p.get(i + 9)?]) as usize;
        let rd = p.get(i + 10..i + 10 + rdlen)?;
        if typ == 1 && rdlen == 4 {
            ips.push(format!("{}.{}.{}.{}", rd[0], rd[1], rd[2], rd[3]));
        }
        i += 10 + rdlen;
    }
    Some(ips)
}

async fn udp_dns_probe(server: &'static str, host: &'static str) -> Outcome {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return (false, e.to_string()),
    };
    let id: u16 = rand::random();
    let q = dns_query(host, id);
    let t0 = Instant::now();
    for _ in 0..2 {
        if let Err(e) = sock.send_to(&q, server).await {
            return (false, format!("отправка: {e}"));
        }
        let mut buf = vec![0u8; 1500];
        match tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                let ips = parse_dns_a(&buf[..n]).unwrap_or_default();
                return (
                    true,
                    format!(
                        "ответ за {} мс: {}",
                        t0.elapsed().as_millis(),
                        if ips.is_empty() { "без A-записей".to_string() } else { ips.join(", ") }
                    ),
                );
            }
            Ok(Err(e)) => return (false, e.to_string()),
            Err(_) => continue,
        }
    }
    (false, "UDP-ответа нет (2 попытки по 3 с)".into())
}

// ---------------------------------------------------------------------------
// STUN (UDP для звонков)
// ---------------------------------------------------------------------------

const STUN_MAGIC: u32 = 0x2112A442;

fn stun_request() -> ([u8; 20], [u8; 12]) {
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
    let mut tid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tid);
    req[8..20].copy_from_slice(&tid);
    (req, tid)
}

/// Внешний адрес из XOR-MAPPED-ADDRESS.
fn stun_mapped(resp: &[u8]) -> Option<String> {
    if resp.len() < 20 || u16::from_be_bytes([resp[0], resp[1]]) != 0x0101 {
        return None;
    }
    let mut i = 20;
    while i + 4 <= resp.len() {
        let typ = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let len = u16::from_be_bytes([resp[i + 2], resp[i + 3]]) as usize;
        let v = resp.get(i + 4..i + 4 + len)?;
        if typ == 0x0020 && len >= 8 && v[1] == 1 {
            let port = u16::from_be_bytes([v[2], v[3]]) ^ (STUN_MAGIC >> 16) as u16;
            let m = STUN_MAGIC.to_be_bytes();
            return Some(format!(
                "{}.{}.{}.{}:{}",
                v[4] ^ m[0],
                v[5] ^ m[1],
                v[6] ^ m[2],
                v[7] ^ m[3],
                port
            ));
        }
        i += 4 + ((len + 3) & !3);
    }
    Some("адрес не указан".into())
}

/// По одному адресу каждого семейства, IPv4 первым. Сокет открывается под
/// семейство адреса: у МегаФона DNS первым отдаёт IPv6, и отправка из
/// IPv4-сокета падала с os error 97.
async fn udp_targets(server: &str) -> Vec<std::net::SocketAddr> {
    let all: Vec<std::net::SocketAddr> = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host(server),
    )
    .await
    {
        Ok(Ok(it)) => it.collect(),
        _ => Vec::new(),
    };
    let v4 = all.iter().find(|a| a.is_ipv4()).copied();
    let v6 = all.iter().find(|a| a.is_ipv6()).copied();
    v4.into_iter().chain(v6).collect()
}

async fn udp_socket_for(target: &std::net::SocketAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await
}

async fn stun_once(target: std::net::SocketAddr) -> Outcome {
    let sock = match udp_socket_for(&target).await {
        Ok(s) => s,
        Err(e) => return (false, e.to_string()),
    };
    for _ in 0..3 {
        let (req, tid) = stun_request();
        let t0 = Instant::now();
        if let Err(e) = sock.send_to(&req, target).await {
            return (false, format!("отправка: {e}"));
        }
        let mut buf = vec![0u8; 1500];
        match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n >= 20 && buf[8..20] == tid => {
                let mapped = stun_mapped(&buf[..n]).unwrap_or_else(|| "?".into());
                return (true, format!("{} мс, внешний адрес {mapped}", t0.elapsed().as_millis()));
            }
            Ok(Err(e)) => return (false, e.to_string()),
            _ => continue,
        }
    }
    (false, "ответа нет (3 попытки по 2 с)".into())
}

async fn stun_probe(server: &'static str) -> Outcome {
    let targets = udp_targets(server).await;
    if targets.is_empty() {
        return (false, "не удалось найти адрес сервера".into());
    }
    let mut ok = false;
    let mut parts = Vec::new();
    for t in targets {
        let (good, d) = stun_once(t).await;
        ok |= good;
        parts.push(format!("{}: {d}", if t.is_ipv4() { "IPv4" } else { "IPv6" }));
    }
    (ok, parts.join("; "))
}

/// Серия к первому серверу, который вообще отвечает (Google бывает закрыт).
async fn stun_burst(servers: &[&'static str], count: usize) -> Outcome {
    for server in servers {
        for target in udp_targets(server).await {
            if stun_once(target).await.0 {
                let (ok, d) = stun_burst_to(target, count).await;
                return (ok, format!("{server}: {d}"));
            }
        }
    }
    (false, "ни один STUN-сервер не ответил — серию проверить не на чем".into())
}

async fn stun_burst_to(target: std::net::SocketAddr, count: usize) -> Outcome {
    let sock = match udp_socket_for(&target).await {
        Ok(s) => Arc::new(s),
        Err(e) => return (false, e.to_string()),
    };
    let tids: Arc<Mutex<std::collections::HashSet<[u8; 12]>>> = Arc::new(Mutex::new(Default::default()));
    let reader = {
        let (sock, tids) = (sock.clone(), tids.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
            {
                if n >= 20 {
                    let mut tid = [0u8; 12];
                    tid.copy_from_slice(&buf[8..20]);
                    tids.lock().remove(&tid);
                }
            }
        })
    };
    let mut order: Vec<[u8; 12]> = Vec::with_capacity(count);
    for _ in 0..count {
        let (req, tid) = stun_request();
        tids.lock().insert(tid);
        order.push(tid);
        let _ = sock.send_to(&req, target).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let _ = reader.await;
    let left = tids.lock();
    let n = count - left.len();
    let detail = match order.iter().position(|t| left.contains(t)) {
        None => format!("ответы на все {count}"),
        Some(i) => format!("ответов {n} из {count}; первый потерянный — №{}", i + 1),
    };
    (n * 10 >= count * 8, detail)
}

// ---------------------------------------------------------------------------
// Выводы
// ---------------------------------------------------------------------------

fn summarize(results: &[ProbeResult]) -> Vec<String> {
    let mut out = Vec::new();
    let find = |pred: &dyn Fn(&ProbeResult) -> bool| -> Vec<&ProbeResult> {
        results.iter().filter(|r| pred(r)).collect()
    };
    let ratio = |v: &[&ProbeResult]| -> (usize, usize) { (v.iter().filter(|r| r.ok).count(), v.len()) };
    let curtain = |v: &[&ProbeResult]| v.iter().any(|r| r.detail.contains("ОБОРВАЛСЯ") || r.detail.contains("ОБРЫВ"));

    let direct_ws = find(&|r| r.id.ends_with(".ws"));
    let tcp443 = find(&|r| r.id.ends_with(".tcp443"));
    let front = find(&|r| r.id.ends_with(".ws_front"));
    let cf_tls = find(&|r| r.id.contains(".cf") && r.id.ends_with(".tls"));
    let cf_http = find(&|r| r.id.contains(".cf") && r.id.ends_with(".http"));
    let w_tls = find(&|r| r.id.contains(".worker.tls"));
    let w_http = find(&|r| r.id.contains(".worker.http"));

    let line = |name: &str, v: &[&ProbeResult]| -> Option<String> {
        if v.is_empty() {
            return None;
        }
        let (ok, n) = ratio(v);
        let mark = if ok == n {
            "✓"
        } else if ok == 0 {
            "✗"
        } else {
            "~"
        };
        let mut s = format!("{mark} {name}: {ok} из {n}");
        if curtain(v) {
            s.push_str(" — есть обрыв потока");
        }
        Some(s)
    };
    for l in [
        line("Прямой WebSocket к Telegram", &direct_ws),
        line("Прямой TCP к Telegram (443)", &tcp443),
        line("WebSocket с подменой SNI", &front),
        line("Cloudflare по TLS:443", &cf_tls),
        line("Cloudflare по HTTP:80", &cf_http),
        line("CF worker по TLS:443", &w_tls),
        line("CF worker по HTTP:80", &w_http),
    ]
    .into_iter()
    .flatten()
    {
        out.push(l);
    }

    let (cft, cftn) = ratio(&cf_tls);
    let (cfh, cfhn) = ratio(&cf_http);
    if cftn > 0 && cfhn > 0 {
        if cft > cfh {
            out.push("→ Cloudflare: лучше TLS — прокси 1.3.1 выберет его сам.".into());
        } else if cfh > cft {
            out.push("→ Cloudflare: TLS режут, работает HTTP:80 — прокси 1.3.1 переключится сам, H2 для медиа здесь не заработает.".into());
        }
    }

    let tricks = find(&|r| r.group == "tls");
    let worked: Vec<&str> = [
        (".sni_base", "SNI базового домена"),
        (".split", "разбиение ClientHello"),
        (".sni_base_split", "SNI базового домена + разбиение"),
    ]
    .iter()
    .filter(|(id, _)| tricks.iter().any(|r| r.ok && r.id.ends_with(id)))
    .map(|(_, name)| *name)
    .collect();
    if !tricks.is_empty() && cftn > 0 && cft == 0 {
        out.push(if worked.is_empty() {
            "✗ Обойти блокировку TLS не удалось ни одним способом — остаётся HTTP:80.".into()
        } else {
            format!("→ TLS к Cloudflare оживает так: {}.", worked.join("; "))
        });
    }

    let tg_direct = find(&|r| r.id == "telegram.org.direct");
    let tg_worker = find(&|r| r.id == "telegram.org.worker");
    match (tg_direct.first(), tg_worker.first()) {
        (Some(d), Some(w)) if !d.ok && w.ok => out.push(
            "→ Мини-приложения: telegram.org напрямую недоступен, а через worker открывается — туннель для мини-приложений поможет.".into(),
        ),
        (Some(d), Some(w)) if !d.ok && !w.ok => out.push(
            "→ Мини-приложения: telegram.org недоступен ни напрямую, ни через worker.".into(),
        ),
        (Some(d), None) if !d.ok => out.push(
            "→ Мини-приложения: telegram.org напрямую недоступен. Укажи CF worker, чтобы проверить обход.".into(),
        ),
        (Some(d), _) if d.ok => out.push("✓ telegram.org открывается напрямую.".into()),
        _ => {}
    }
    let cf_speed = find(&|r| r.id == "speed.cloudflare.com.direct");
    if let Some(r) = cf_speed.first() {
        if !r.ok && r.detail.contains("ОБРЫВ") {
            out.push("→ Сайты на Cloudflare здесь режут после ~16 КБ.".into());
        }
    }

    let stun = find(&|r| r.group == "udp" && r.id != "stun.burst");
    let (st_ok, st_n) = ratio(&stun);
    if st_n > 0 {
        if st_ok == 0 {
            out.push("✗ Ни один STUN-сервер не ответил по UDP — звонкам, скорее всего, нужен туннель.".into());
        } else if let Some(b) = find(&|r| r.id == "stun.burst").first() {
            if !b.ok {
                out.push(format!("~ UDP проходит, но серия с потерями: {}", b.detail));
            } else {
                out.push("✓ UDP (STUN) проходит.".into());
            }
        }
    }
    let dns_diff = find(&|r| r.group == "dns" && r.detail.contains("различаются"));
    if !dns_diff.is_empty() {
        out.push(format!(
            "~ DNS: системный и DoH дают разные адреса для {} шт. (не всегда подмена — у CDN адреса меняются)",
            dns_diff.len()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_verdicts_do_not_blame_the_filter_for_server_limits() {
        assert!(describe_flow(FLOW_PINGS * FLOW_PING_SIZE, None, 100).0);
        assert!(describe_flow(0, Some("тишина".into()), 5000).0);
        let (ok, d) = describe_flow(240, Some("тишина".into()), 5000);
        assert!(ok && !d.contains("ОБОРВАЛСЯ"));
        let (ok, d) = describe_flow(16 * 1024, Some("тишина".into()), 5000);
        assert!(!ok && d.contains("ОБОРВАЛСЯ"));
    }

    /// WebSocket-сервер, который возвращает pong, но замолкает после `limit` байт.
    async fn pong_server(limit: usize) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (mut rd, mut wr) = s.into_split();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                rd.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            wr.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await
                .unwrap();
            let mut sent = 0;
            loop {
                let mut h = [0u8; 2];
                if rd.read_exact(&mut h).await.is_err() {
                    break;
                }
                let n = (h[1] & 0x7f) as usize;
                let mut rest = vec![0u8; 4 + n];
                if n > 125 || rd.read_exact(&mut rest).await.is_err() {
                    break;
                }
                if h[0] & 0x0f != 9 || sent + n > limit {
                    continue;
                }
                let mut f = vec![0x8a, n as u8];
                f.extend((0..n).map(|i| rest[4 + i] ^ rest[i % 4]));
                sent += n;
                if wr.write_all(&f).await.is_err() {
                    break;
                }
            }
        });
        addr
    }

    async fn flow_against(limit: usize) -> (usize, Option<String>) {
        let addr = pong_server(limit).await;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let ws = crate::ws::ws_over_plain(tcp, "localhost", WS_PATH, Duration::from_secs(3))
            .await
            .unwrap();
        ping_flow(Arc::new(ws)).await
    }

    #[tokio::test]
    async fn ping_flow_completes_and_detects_a_16kb_cut() {
        let total = FLOW_PINGS * FLOW_PING_SIZE;
        let (got, why) = flow_against(usize::MAX).await;
        assert_eq!((got, why), (total, None));
        let (got, why) = flow_against(16 * 1024).await;
        assert!(got > FLOW_CURTAIN_MIN && got <= 16 * 1024);
        assert!(!describe_flow(got, why, 1).0);
    }

    #[test]
    fn hello_is_split_in_the_middle_of_the_name() {
        let host = b"kws2.example.com";
        let mut body = vec![1u8; 40];
        body.extend_from_slice(host);
        body.extend_from_slice(&[2u8; 30]);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        let out = split_hello_record(&rec, host).unwrap();
        let l1 = u16::from_be_bytes([out[3], out[4]]) as usize;
        assert_eq!(l1, 40 + host.len() / 2);
        let second = &out[5 + l1..];
        assert_eq!(&second[..3], &[0x16, 3, 1]);
        let mut joined = out[5..5 + l1].to_vec();
        joined.extend_from_slice(&second[5..]);
        assert_eq!(joined, body);
        assert!(split_hello_record(&rec, b"other.host").is_none());
        assert!(split_hello_record(&rec, b"").is_none());
    }

    #[tokio::test]
    async fn split_hello_still_completes_a_real_tls_handshake() {
        let cert = rcgen::generate_simple_self_signed(vec!["kws2.example.com".to_string()]).unwrap();
        let key = rustls_pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let (a, b) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut t = acceptor.accept(b).await.unwrap();
            let mut buf = [0u8; 4];
            t.read_exact(&mut buf).await.unwrap();
            buf
        });
        let host = "kws2.example.com";
        let mut t = tokio_rustls::TlsConnector::from(crate::ws::tls_client_config())
            .connect(
                rustls_pki_types::ServerName::try_from(host.to_string()).unwrap(),
                SplitHello::new(a, host),
            )
            .await
            .unwrap();
        assert!(t.get_ref().0.report > 0, "ClientHello должен был разделиться");
        t.write_all(b"ping").await.unwrap();
        t.flush().await.unwrap();
        assert_eq!(&server.await.unwrap(), b"ping");
    }

    #[tokio::test]
    async fn stun_works_over_both_families() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(srv) = UdpSocket::bind(bind).await else { continue };
            let addr = srv.local_addr().unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    let Ok((n, from)) = srv.recv_from(&mut b).await else { break };
                    let mut r = b[..n].to_vec();
                    r[0] = 1;
                    r[1] = 1;
                    let _ = srv.send_to(&r, from).await;
                }
            });
            assert!(stun_once(addr).await.0, "{bind}");
            assert!(stun_burst_to(addr, 5).await.0, "{bind}");
        }
    }

    #[test]
    fn mtp_init_has_protocol_tag_after_decrypt() {
        let (init, _) = Mtp::new(2);
        let mut enc = new_aes_ctr(&init[8..40], &init[40..56]);
        let mut copy = init.clone();
        enc.xor(&mut copy);
        assert_eq!(&copy[56..60], &PROTO_TAG_INTERMEDIATE);
        assert_eq!(LittleEndian::read_i16(&copy[60..62]), 2);
    }

    #[test]
    fn req_pq_frames_have_expected_layout() {
        let (init, mut m) = Mtp::new(4);
        let frames = m.req_pq_frames(2);
        assert_eq!(frames.len(), 88);
        // Расшифровываем тем же потоком, что увидит сервер.
        let mut srv = new_aes_ctr(&init[8..40], &init[40..56]);
        let mut all = init.clone();
        all.extend_from_slice(&frames);
        srv.xor(&mut all);
        let f = &all[64..];
        assert_eq!(LittleEndian::read_u32(&f[0..4]), 40);
        assert_eq!(LittleEndian::read_u64(&f[4..12]), 0);
        assert_eq!(LittleEndian::read_u32(&f[24..28]), REQ_PQ_MULTI);
        let id1 = LittleEndian::read_u64(&f[12..20]);
        let id2 = LittleEndian::read_u64(&f[44 + 12..44 + 20]);
        assert!(id2 > id1 && id1 % 4 == 0 && id2 % 4 == 0);
    }

    #[test]
    fn feed_counts_respq_and_errors() {
        let (init, mut m) = Mtp::new(2);
        // «Сервер» шифрует ответ ключом, обратным клиентскому.
        let mut rev = [0u8; 48];
        for i in 0..48 {
            rev[i] = init[8 + 47 - i];
        }
        let mut srv_enc = new_aes_ctr(&rev[..32], &rev[32..]);
        let mut pkt = vec![0u8; 4 + 84];
        LittleEndian::write_u32(&mut pkt[0..4], 84);
        LittleEndian::write_u32(&mut pkt[4 + 20..4 + 24], RES_PQ);
        let mut two = pkt.clone();
        two.extend_from_slice(&pkt);
        srv_enc.xor(&mut two);
        assert_eq!(m.feed(two[..50].to_vec()).unwrap(), 0);
        assert_eq!(m.feed(two[50..].to_vec()).unwrap(), 2);
        let mut err = vec![0u8; 8];
        LittleEndian::write_u32(&mut err[0..4], 4);
        LittleEndian::write_i32(&mut err[4..8], -404);
        srv_enc.xor(&mut err);
        assert!(m.feed(err).unwrap_err().contains("-404"));
    }

    #[test]
    fn dns_roundtrip_parse() {
        let q = dns_query("telegram.org", 0x1234);
        // Ответ: заголовок с 1 вопросом и 1 ответом (сжатое имя).
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 149, 154, 167, 99]);
        assert_eq!(parse_dns_a(&r).unwrap(), vec!["149.154.167.99".to_string()]);
    }

    #[test]
    fn stun_xor_mapped_address() {
        let mut resp = vec![0u8; 32];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
        resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[25] = 1;
        let port = 40000u16 ^ (STUN_MAGIC >> 16) as u16;
        resp[26..28].copy_from_slice(&port.to_be_bytes());
        let m = STUN_MAGIC.to_be_bytes();
        let ip = [93u8, 184, 216, 34];
        for i in 0..4 {
            resp[28 + i] = ip[i] ^ m[i];
        }
        assert_eq!(stun_mapped(&resp).unwrap(), "93.184.216.34:40000");
    }

    #[test]
    fn domains_are_split_and_masked() {
        assert_eq!(
            split_domains("https://a.b.workers.dev/, c.d.workers.dev\nA.B.WORKERS.DEV"),
            vec!["a.b.workers.dev".to_string(), "c.d.workers.dev".to_string()]
        );
        assert_eq!(mask_domain("random-123.user.workers.dev"), "ran….user.workers.dev");
        assert_eq!(mask_domain("example.com"), "example.com");
    }

    #[tokio::test]
    async fn https_get_detects_stall_against_local_server() {
        // Локальный TCP-сервер, который не говорит TLS: проверка должна
        // честно провалиться, а не зависнуть.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let _ = s.write_all(b"not tls at all").await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        let s = TcpStream::connect(addr).await.unwrap();
        let (ok, detail) = https_get(s, "example.com", "/").await;
        assert!(!ok, "{detail}");
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Живая проверка против настоящего Telegram: cargo test --lib live -- --ignored
    #[tokio::test]
    #[ignore]
    async fn live_mtproto_tcp() {
        let (ok, d) = mtproto_probe(open_tcp("149.154.167.51", 443), 2, true).await;
        println!("tcp443: ok={ok} {d}");
        let (ok2, d2) = mtproto_probe(
            open_ws(DIRECT_WS_IP, "kws2.web.telegram.org", WS_PATH, None, true),
            2,
            true,
        )
        .await;
        println!("ws: ok={ok2} {d2}");
        let (ok3, d3) = http_probe_direct("telegram.org", "/js/telegram-web-app.js").await;
        println!("http: ok={ok3} {d3}");
        let (ok4, d4) = stun_probe("stun.l.google.com:19302").await;
        println!("stun: ok={ok4} {d4}");
    }
}
