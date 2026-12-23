//! Память о сетях: что в этой сети работает, а что нет.
//!
//! На мобильном интернете РФ адреса Telegram часто закрыты по IP, а TLS к
//! Cloudflare зависает. Раньше прокси выяснял это заново после каждой смены
//! сети и пробуждения телефона, теряя секунды и батарею. Теперь:
//!  - если прямой путь падает (не меньше [DIRECT_FAILS] раз и дольше
//!    [DIRECT_FAIL_SPAN]), а Cloudflare при этом работает, прямой путь в этой
//!    сети отключается: клиенты сразу идут через Cloudflare, пул не
//!    пополняется. Раз в 5–60 минут одна фоновая проверка смотрит, не ожил ли он;
//!  - если TLS к Cloudflare в этой сети не сработал ни разу, а HTTP:80
//!    работает, в следующий раз начинаем сразу с HTTP. Раз в сутки TLS
//!    проверяется заново.
//!
//! Ключ сети присылает Android (оператор или отпечаток Wi-Fi). Состояние
//! лежит в кеше приложения, поэтому переживает выгрузку процесса прошивкой.

use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::CFPROXY;
use crate::linfo;

pub const DIRECT_FAILS: u32 = 3;
pub const DIRECT_FAIL_SPAN: Duration = Duration::from_secs(20);
const PROBE_FIRST: Duration = Duration::from_secs(300);
const PROBE_MAX: Duration = Duration::from_secs(3600);
/// Столько помним выводы о сети, потом проверяем с нуля.
const TTL_SECS: u64 = 24 * 3600;
const PLAIN_CONFIRM: u32 = 3;
const FRONT_FAILS: u32 = 3;
const MAX_NETWORKS: usize = 32;
const FILE: &str = "net_state.json";

#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
#[serde(default)]
struct Saved {
    /// С какого времени (unix) TLS считается неработающим; 0 — нет данных.
    plain_since: u64,
    /// С какого времени прямой путь считается мёртвым; 0 — нет данных.
    direct_dead_since: u64,
}

impl Saved {
    fn expire(mut self, now: u64) -> Saved {
        let old = |t: u64| t > now || now - t >= TTL_SECS;
        if old(self.plain_since) {
            self.plain_since = 0;
        }
        if old(self.direct_dead_since) {
            self.direct_dead_since = 0;
        }
        self
    }
    fn is_empty(&self) -> bool {
        self.plain_since == 0 && self.direct_dead_since == 0
    }
}

struct Net {
    key: String,
    saved: Saved,
    direct_fails: u32,
    first_fail: Option<Instant>,
    next_probe: Instant,
    probe_delay: Duration,
    tls_ok: bool,
    plain_ok: u32,
    front_fails: u32,
}

impl Net {
    fn new(key: String, saved: Saved) -> Net {
        Net {
            key,
            saved,
            direct_fails: 0,
            first_fail: None,
            next_probe: Instant::now() + PROBE_FIRST,
            probe_delay: PROBE_FIRST,
            tls_ok: false,
            plain_ok: 0,
            front_fails: 0,
        }
    }

    fn direct_dead(&self) -> bool {
        self.saved.direct_dead_since != 0
    }

    fn direct_failed(&mut self, now: Instant) {
        self.direct_fails = self.direct_fails.saturating_add(1);
        self.first_fail.get_or_insert(now);
    }

    /// true — прямой путь ожил (до этого был отключён).
    fn direct_ok(&mut self) -> bool {
        self.direct_fails = 0;
        self.first_fail = None;
        std::mem::take(&mut self.saved.direct_dead_since) != 0
    }

    /// Cloudflare (или worker) подключился: интернет есть, значит неудачи
    /// прямого пути — не общий обрыв. true — прямой путь отключён сейчас.
    fn relay_ok(&mut self, now: Instant, unix: u64) -> bool {
        let long_enough = self
            .first_fail
            .map(|t| now.duration_since(t) >= DIRECT_FAIL_SPAN)
            .unwrap_or(false);
        if self.direct_dead() || self.direct_fails < DIRECT_FAILS || !long_enough {
            return false;
        }
        self.saved.direct_dead_since = unix;
        self.probe_delay = PROBE_FIRST;
        self.next_probe = now + PROBE_FIRST;
        true
    }

    /// true — вывод о TLS изменился.
    fn cf_ok(&mut self, tls: bool, unix: u64) -> bool {
        if tls {
            self.tls_ok = true;
            return std::mem::take(&mut self.saved.plain_since) != 0;
        }
        self.plain_ok = self.plain_ok.saturating_add(1);
        if !self.tls_ok && self.saved.plain_since == 0 && self.plain_ok >= PLAIN_CONFIRM {
            self.saved.plain_since = unix;
            return true;
        }
        false
    }

    fn take_probe(&mut self, now: Instant) -> bool {
        if !self.direct_dead() || now < self.next_probe {
            return false;
        }
        self.probe_delay = (self.probe_delay * 2).min(PROBE_MAX);
        self.next_probe = now + self.probe_delay;
        true
    }
}

struct State {
    net: Net,
    all: HashMap<String, Saved>,
    loaded_from: Option<String>,
    /// Ключ новой сети ждёт activate(): до него выводы относятся к старой.
    pending_key: Option<String>,
}

static STATE: Lazy<Mutex<State>> = Lazy::new(|| {
    Mutex::new(State {
        net: Net::new(String::new(), Saved::default()),
        all: HashMap::new(),
        loaded_from: None,
        pending_key: None,
    })
});

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cache_file() -> Option<std::path::PathBuf> {
    let dir = CFPROXY.read().cache_dir.trim().to_string();
    if dir.is_empty() {
        None
    } else {
        Some(std::path::Path::new(&dir).join(FILE))
    }
}

impl State {
    fn load_file(&mut self) {
        let Some(path) = cache_file() else { return };
        let name = path.to_string_lossy().into_owned();
        if self.loaded_from.as_deref() == Some(name.as_str()) {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(map) = serde_json::from_str::<HashMap<String, Saved>>(&text) {
                self.all = map;
            }
        }
        self.loaded_from = Some(name);
    }

    fn save(&mut self) {
        if self.net.key.is_empty() {
            return;
        }
        let now = unix_now();
        self.all.insert(self.net.key.clone(), self.net.saved.clone());
        self.all.retain(|_, s| {
            *s = s.clone().expire(now);
            !s.is_empty()
        });
        while self.all.len() > MAX_NETWORKS {
            let oldest = self
                .all
                .iter()
                .min_by_key(|(_, s)| s.plain_since.max(s.direct_dead_since))
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.all.remove(&k),
                None => break,
            };
        }
        if let (Some(path), Ok(text)) = (cache_file(), serde_json::to_string(&self.all)) {
            let _ = std::fs::write(path, text);
        }
    }
}

/// Android сообщил, в какой сети телефон (пустая строка — неизвестно).
/// Сами выводы подхватит ближайший [activate].
pub fn set_network(key: &str) {
    STATE.lock().pending_key = Some(key.trim().to_string());
}

/// Старт прокси, смена сети или пробуждение: подхватить то, что известно.
pub fn activate() {
    let mut st = STATE.lock();
    st.load_file();
    let key = st.pending_key.take().unwrap_or_else(|| st.net.key.clone());
    let saved = st
        .all
        .get(&key)
        .cloned()
        .unwrap_or_default()
        .expire(unix_now());
    if !saved.is_empty() {
        linfo!(
            "Сеть знакома: прямой путь {}, Cloudflare начинаем с {}",
            if saved.direct_dead_since != 0 { "отключён (не работал)" } else { "включён" },
            if saved.plain_since != 0 { "HTTP:80" } else { "TLS:443" }
        );
    }
    st.net = Net::new(key, saved);
}

/// Всё падает подряд — выводам об этой сети верить нельзя.
pub fn forget_current() {
    let mut st = STATE.lock();
    let key = st.net.key.clone();
    st.net = Net::new(key, Saved::default());
    st.save();
}

pub fn direct_is_dead() -> bool {
    STATE.lock().net.direct_dead()
}

pub fn prefers_plain() -> bool {
    STATE.lock().net.saved.plain_since != 0
}

pub fn direct_failed() {
    STATE.lock().net.direct_failed(Instant::now());
}

pub fn direct_ok() {
    let mut st = STATE.lock();
    if st.net.direct_ok() {
        linfo!("Прямой путь к Telegram снова работает — включён");
        st.save();
    }
}

fn relay_ok_locked(st: &mut State) -> bool {
    let changed = st.net.relay_ok(Instant::now(), unix_now());
    if changed {
        linfo!(
            "Прямой путь к Telegram в этой сети не работает — отключён, сразу идём через Cloudflare (проверка в фоне раз в 5–60 минут)"
        );
    }
    changed
}

/// Подключился CF worker.
pub fn relay_ok() {
    let mut st = STATE.lock();
    if relay_ok_locked(&mut st) {
        st.save();
    }
}

/// Подключился CF-домен в режиме TLS или HTTP.
pub fn cf_ok(tls: bool) {
    let mut st = STATE.lock();
    let a = relay_ok_locked(&mut st);
    let b = st.net.cf_ok(tls, unix_now());
    if a || b {
        st.save();
    }
}

/// Пора ли проверить отключённый прямой путь (не чаще графика).
pub fn take_direct_probe() -> bool {
    STATE.lock().net.take_probe(Instant::now())
}

/// Подмена SNI: после нескольких неудач подряд в этой сети не пробуем.
pub fn fronting_allowed() -> bool {
    STATE.lock().net.front_fails < FRONT_FAILS
}

pub fn fronting_result(ok: bool) {
    let mut st = STATE.lock();
    st.net.front_fails = if ok { 0 } else { st.net.front_fails.saturating_add(1) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Net {
        Net::new("cell:25002".into(), Saved::default())
    }

    #[test]
    fn direct_is_disabled_only_when_relay_works_and_failures_last() {
        let t0 = Instant::now();
        let mut n = net();
        // Разовый обрыв: много неудач сразу — ещё не повод.
        for _ in 0..10 {
            n.direct_failed(t0);
        }
        assert!(!n.relay_ok(t0 + Duration::from_secs(2), 1000));
        // Без работающего Cloudflare вывод не делается вовсе.
        assert!(!n.direct_dead());
        assert!(n.relay_ok(t0 + DIRECT_FAIL_SPAN, 1000));
        assert!(n.direct_dead());
        // Ожил — включаем обратно.
        assert!(n.direct_ok());
        assert!(!n.direct_dead());
        assert!(!n.relay_ok(t0 + DIRECT_FAIL_SPAN * 5, 1000));
    }

    #[test]
    fn success_in_between_resets_the_streak() {
        let t0 = Instant::now();
        let mut n = net();
        n.direct_failed(t0);
        n.direct_failed(t0);
        n.direct_ok();
        n.direct_failed(t0 + Duration::from_secs(60));
        assert!(!n.relay_ok(t0 + Duration::from_secs(120), 1));
    }

    #[test]
    fn probes_get_rarer_up_to_an_hour() {
        let t0 = Instant::now();
        let mut n = Net::new("x".into(), Saved { direct_dead_since: 1, plain_since: 0 });
        assert!(!n.take_probe(t0));
        let t1 = t0 + PROBE_FIRST + Duration::from_secs(1);
        assert!(n.take_probe(t1));
        assert!(!n.take_probe(t1 + PROBE_FIRST));
        assert!(n.take_probe(t1 + PROBE_FIRST * 2));
        for _ in 0..10 {
            n.take_probe(n.next_probe);
        }
        assert_eq!(n.probe_delay, PROBE_MAX);
    }

    #[test]
    fn plain_is_remembered_only_if_tls_never_worked() {
        let mut n = net();
        assert!(!n.cf_ok(false, 5));
        assert!(!n.cf_ok(false, 5));
        assert!(n.cf_ok(false, 5));
        assert_eq!(n.saved.plain_since, 5);
        // TLS ожил — забываем.
        assert!(n.cf_ok(true, 6));
        assert_eq!(n.saved.plain_since, 0);
        for _ in 0..5 {
            assert!(!n.cf_ok(false, 7));
        }
    }

    #[test]
    fn state_survives_a_process_restart() {
        let dir = std::env::temp_dir().join(format!("netstate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = std::mem::replace(
            &mut CFPROXY.write().cache_dir,
            dir.to_string_lossy().into_owned(),
        );
        let fresh = |key: &str| State {
            net: Net::new(key.into(), Saved::default()),
            all: HashMap::new(),
            loaded_from: None,
            pending_key: None,
        };
        let now = unix_now();
        let mut a = fresh("cell:25020");
        a.net.saved.direct_dead_since = now;
        a.save();
        let mut b = fresh("");
        b.load_file();
        assert_eq!(b.all.get("cell:25020").unwrap().direct_dead_since, now);
        // Вывод отменён — запись исчезает.
        a.net.saved.direct_dead_since = 0;
        a.save();
        let mut c = fresh("");
        c.load_file();
        assert!(c.all.is_empty());
        CFPROXY.write().cache_dir = old;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn saved_state_expires_in_a_day() {
        let s = Saved { plain_since: 1000, direct_dead_since: 1000 + TTL_SECS };
        let e = s.clone().expire(1000 + TTL_SECS);
        assert_eq!(e.plain_since, 0);
        assert_eq!(e.direct_dead_since, 1000 + TTL_SECS);
        // Часы перевели назад — не верим записи из будущего.
        assert!(s.expire(500).is_empty());
    }
}
