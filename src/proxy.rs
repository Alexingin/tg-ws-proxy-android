use crate::cfproxy::*;
use crate::config::*;
use crate::crypto::*;
use crate::faketls;
use crate::ws::*;
use crate::{ldebug, linfo, lwarn};
use byteorder::{ByteOrder, LittleEndian};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Fronting flag — proxy/pool.py::_WsPool.try_fronting_first (начинается false)
// ---------------------------------------------------------------------------

static TRY_FRONTING_FIRST: AtomicBool = AtomicBool::new(false);

pub fn ws_pool_fronting_first() -> bool {
    TRY_FRONTING_FIRST.load(Ordering::Relaxed)
}

pub fn set_ws_pool_fronting_first(v: bool) {
    TRY_FRONTING_FIRST.store(v, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

pub fn resolve_configured_target(dc: i32, is_media: bool) -> Option<String> {
    let map = DC_OPT.read();
    if is_media {
        if let Some(t) = map.get(&(-dc)) {
            if !t.is_empty() {
                return Some(t.clone());
            }
        }
    }
    if let Some(t) = map.get(&dc) {
        if !t.is_empty() {
            return Some(t.clone());
        }
    }
    None
}

pub fn resolve_fallback_target(dc: i32, _is_media: bool, is_test: bool) -> String {
    if is_test {
        DC_TEST_IPS
            .get(&dc)
            .map(|s| s.to_string())
            .unwrap_or_default()
    } else {
        DC_DEFAULT_IPS
            .get(&dc)
            .map(|s| s.to_string())
            .unwrap_or_default()
    }
}

pub fn ws_domains(dc: i32, is_media: bool) -> Vec<String> {
    let mut effective_dc = dc;
    if let Some(o) = DC_OVERRIDES.get(&dc) {
        effective_dc = *o;
    }
    if is_media {
        vec![
            format!("kws{}-1.web.telegram.org", effective_dc),
            format!("kws{}.web.telegram.org", effective_dc),
        ]
    } else {
        // Оригинал (50c980e): для не-медиа только основной домен,
        // kwsN-1 для них бесполезен и лишь удлинял перебор при сбоях.
        vec![format!("kws{}.web.telegram.org", effective_dc)]
    }
}

pub fn ws_path_for(is_test: bool) -> &'static str {
    if is_test {
        WS_PATH_TEST
    } else {
        WS_PATH
    }
}

pub fn media_tag(is_media: bool) -> &'static str {
    if is_media {
        " media"
    } else {
        ""
    }
}

pub fn is_media_int(b: bool) -> i32 {
    if b {
        1
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// WsPool — порт proxy/pool.py::_WsPool
// refilling-backoff (1s..3600s), rotation протухших, fronting-first.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DcSlot {
    pub dc: i32,
    pub is_media: i32,
}

pub struct PoolEntry {
    pub ws: RawWebSocket,
    pub created: f64, // monotonic, как time.monotonic() в оригинале
}

struct SlotState {
    queue: Mutex<VecDeque<PoolEntry>>,
    refilling: AtomicI32,
}

pub struct WsPool {
    slots: Mutex<HashMap<DcSlot, Arc<SlotState>>>,
    rotating: Mutex<HashSet<DcSlot>>,
    refill_failures: Mutex<HashMap<DcSlot, (u32, f64)>>,
    cancel_token: CancellationToken,
}

impl WsPool {
    pub fn new(cancel_token: CancellationToken) -> WsPool {
        WsPool {
            slots: Mutex::new(HashMap::new()),
            rotating: Mutex::new(HashSet::new()),
            refill_failures: Mutex::new(HashMap::new()),
            cancel_token,
        }
    }

    async fn get_slot(&self, slot: DcSlot) -> Arc<SlotState> {
        let mut map = self.slots.lock().await;
        map.entry(slot)
            .or_insert_with(|| {
                Arc::new(SlotState {
                    queue: Mutex::new(VecDeque::with_capacity(16)),
                    refilling: AtomicI32::new(0),
                })
            })
            .clone()
    }

    pub async fn get(
        self: &Arc<Self>,
        dc: i32,
        is_media: bool,
        target_ip: String,
        domains: Vec<String>,
    ) -> Option<RawWebSocket> {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        let state = self.get_slot(slot).await;
        let now = now_monotonic();

        let mut ws: Option<RawWebSocket> = None;
        {
            let mut q = state.queue.lock().await;
            while let Some(entry) = q.pop_front() {
                let age = now - entry.created;
                if age > WS_POOL_REUSE_MAX_AGE || entry.ws.is_stale() {
                    let e = entry;
                    tokio::spawn(async move {
                        e.ws.close().await;
                    });
                    continue;
                }
                STATS.pool_hits.fetch_add(1, Ordering::Relaxed);
                ldebug!(
                    "WS pool hit DC{}{} (age={:.1}s, left={})",
                    dc,
                    if is_media { "m" } else { "" },
                    age,
                    q.len()
                );
                ws = Some(entry.ws);
                break;
            }
            if ws.is_none() {
                STATS.pool_misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        if ws.is_some() {
            self.report_success(dc, is_media).await;
        }
        self.schedule_refill(slot, target_ip, domains).await;
        ws
    }

    async fn schedule_refill(
        self: &Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
    ) {
        // Backoff как в оригинале: не раньше _refill_after.
        {
            let failures = self.refill_failures.lock().await;
            if let Some((_, after)) = failures.get(&slot) {
                if now_monotonic() < *after {
                    return;
                }
            }
        }
        let state = self.get_slot(slot).await;
        if state
            .refilling
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        // pool_size <= 0 — преконнект отключён (как pool_size=0 в оригинале).
        if POOL_SIZE.load(Ordering::Relaxed) <= 0 {
            state.refilling.store(0, Ordering::SeqCst);
            return;
        }
        let pool = self.clone();
        spawn_refill_task(pool, slot, state, target_ip, domains);
    }

    async fn refill(
        self: Arc<Self>,
        slot: DcSlot,
        state: Arc<SlotState>,
        target_ip: String,
        domains: Vec<String>,
    ) {
        let _guard = RefillGuard {
            state: state.clone(),
        };
        // Пул «спит» — не тратим батарею на соединения, которые никто не возьмёт.
        // Прямой путь в этой сети отключён — тоже незачем.
        if pool_is_idle() || crate::netstate::direct_is_dead() {
            return;
        }
        let cur_len = state.queue.lock().await.len();
        let pool_sz = POOL_SIZE.load(Ordering::Relaxed).max(0) as usize;
        if cur_len >= pool_sz || pool_sz == 0 {
            return;
        }
        let needed = pool_sz - cur_len;

        let mut handles = Vec::new();
        for _ in 0..needed {
            let target_ip = target_ip.clone();
            let domains = domains.clone();
            let cancel = self.cancel_token.clone();
            handles.push(tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => None,
                    r = connect_one_ws(&target_ip, &domains) => r,
                }
            }));
        }

        let mut connected = 0;
        for h in handles {
            if let Ok(Some(ws)) = h.await {
                let now = now_monotonic();
                let mut q = state.queue.lock().await;
                if q.len() < 16 {
                    q.push_back(PoolEntry { ws, created: now });
                    connected += 1;
                } else {
                    drop(q);
                    tokio::spawn(async move {
                        ws.close().await;
                    });
                }
            }
        }

        if connected > 0 {
            self.report_success(slot.dc, slot.is_media != 0).await;
        } else {
            // Экспоненциальный backoff 1s..60s (в оригинале до 3600s, но на
            // мобильной сети неудачи почти всегда временные).
            let mut failures = self.refill_failures.lock().await;
            let count = failures.get(&slot).map(|(c, _)| *c).unwrap_or(0) + 1;
            let shift = (count - 1).min(12);
            let delay = (WS_POOL_REFILL_BACKOFF_INITIAL * (2u64.pow(shift) as f64))
                .min(WS_POOL_REFILL_BACKOFF_MAX);
            failures.insert(slot, (count, now_monotonic() + delay));
            drop(failures);
            linfo!(
                "WS pool refill failed for DC{}{}, retry in {:.0}s",
                slot.dc,
                if slot.is_media != 0 { "m" } else { "" },
                delay
            );
        }
        ldebug!(
            "WS pool refilled DC{}{}: {} ready",
            slot.dc,
            if slot.is_media != 0 { "m" } else { "" },
            state.queue.lock().await.len()
        );
        // Ротатор нужен и после неудачи: он повторит пополнение по окончании backoff.
        self.schedule_rotation(slot, target_ip, domains).await;
    }

    pub async fn report_success(&self, dc: i32, is_media: bool) {
        let slot = DcSlot {
            dc,
            is_media: is_media_int(is_media),
        };
        self.refill_failures.lock().await.remove(&slot);
    }

    async fn schedule_rotation(
        self: &Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
    ) {
        {
            let mut rotating = self.rotating.lock().await;
            if rotating.contains(&slot) {
                return;
            }
            rotating.insert(slot);
        }
        let pool = self.clone();
        let cancel = self.cancel_token.clone();
        spawn_rotate_task(pool, slot, target_ip, domains, cancel);
    }

    // Порт актуального proxy/pool.py::_rotate. Отличия от старой версии форка:
    //  * задача НЕ завершается, когда пул опустел (раньше после того, как все
    //    соединения протухали разом, пул больше никто не пополнял);
    //  * пополнение запускается после каждой ротации, если соединений меньше
    //    pool_size (оригинал, коммит "refill pool after rotating expired connections");
    //  * просыпаемся к моменту окончания backoff, чтобы сразу повторить пополнение.
    async fn rotate(
        self: Arc<Self>,
        slot: DcSlot,
        target_ip: String,
        domains: Vec<String>,
        cancel: CancellationToken,
    ) {
        loop {
            if cancel.is_cancelled() || POOL_SIZE.load(Ordering::Relaxed) <= 0 {
                break;
            }
            let state = {
                let map = self.slots.lock().await;
                match map.get(&slot) {
                    Some(s) => s.clone(),
                    None => break,
                }
            };

            let now = now_monotonic();
            let (expired_count, ready_count, min_expires) = {
                let mut q = state.queue.lock().await;
                let mut ready = VecDeque::with_capacity(q.len());
                let mut expired = Vec::new();
                while let Some(e) = q.pop_front() {
                    if now - e.created >= WS_POOL_REUSE_MAX_AGE || e.ws.is_stale() {
                        expired.push(e.ws);
                    } else {
                        ready.push_back(e);
                    }
                }
                let min_expires = ready
                    .iter()
                    .map(|e| e.created + WS_POOL_REUSE_MAX_AGE)
                    .fold(f64::INFINITY, f64::min);
                *q = ready;
                let cnt = expired.len();
                for ws in expired {
                    tokio::spawn(async move {
                        ws.close().await;
                    });
                }
                (cnt, q.len(), min_expires)
            };
            if expired_count > 0 {
                ldebug!(
                    "WS pool rotated DC{}{}: {} stale, {} ready",
                    slot.dc,
                    if slot.is_media != 0 { "m" } else { "" },
                    expired_count,
                    ready_count
                );
            }

            let idle = pool_is_idle() || crate::netstate::direct_is_dead();
            if idle && ready_count == 0 {
                // Telegram давно не подключался и пул пуст — засыпаем.
                // Разбудит следующий get() (schedule_refill -> refill -> rotation).
                ldebug!(
                    "WS pool DC{}{} idle, rotation paused",
                    slot.dc,
                    if slot.is_media != 0 { "m" } else { "" }
                );
                break;
            }
            let pool_sz = POOL_SIZE.load(Ordering::Relaxed).max(0) as usize;
            if !idle && ready_count < pool_sz {
                self.schedule_refill(slot, target_ip.clone(), domains.clone())
                    .await;
            }

            // Когда проснуться: не реже CHECK_INTERVAL, к ближайшему протуханию
            // и к концу backoff пополнения.
            let mut wake_at = now + WS_POOL_CHECK_INTERVAL;
            if min_expires.is_finite() {
                wake_at = wake_at.min(min_expires);
            }
            if state.refilling.load(Ordering::SeqCst) == 0 {
                if let Some((_, after)) = self.refill_failures.lock().await.get(&slot) {
                    if *after > now {
                        wake_at = wake_at.min(*after);
                    }
                }
            }
            let sleep_dur = (wake_at - now_monotonic()).max(0.05);
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs_f64(sleep_dur)) => {}
            }
        }
        self.rotating.lock().await.remove(&slot);
    }

    /// Сброс после смены сети / пробуждения: закрывает все простаивающие
    /// соединения (они могли остаться привязанными к старой сети), сбрасывает
    /// backoff пополнения и сразу заново греет пул. Задачи ротации не трогаем.
    pub async fn flush_and_rewarm(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        let mut closed = 0usize;
        {
            let map = self.slots.lock().await;
            for s in map.values() {
                let mut q = s.queue.lock().await;
                for e in q.drain(..) {
                    closed += 1;
                    tokio::spawn(async move {
                        e.ws.close().await;
                    });
                }
            }
        }
        self.refill_failures.lock().await.clear();
        if pool_is_idle() {
            linfo!("WS pool flushed ({} idle closed), pool sleeping", closed);
        } else {
            linfo!("WS pool flushed ({} idle closed), rewarming", closed);
            self.warmup(dc_opt_map).await;
        }
    }

    pub async fn warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        let mut ndcs = 0;
        for (dc, target_ip) in dc_opt_map {
            if target_ip.is_empty() {
                continue;
            }
            ndcs += 1;
            // Медиа-слоты греются по требованию (первая загрузка медиа),
            // чтобы не держать вдвое больше фоновых соединений.
            for is_media in [false] {
                let domains = ws_domains(*dc, is_media);
                let slot = DcSlot {
                    dc: *dc,
                    is_media: is_media_int(is_media),
                };
                self.schedule_refill(slot, target_ip.clone(), domains.clone())
                    .await;
                // Ротатор живёт постоянно и сам дотягивает пул до pool_size
                // (в т.ч. после неудачного первого пополнения).
                if POOL_SIZE.load(Ordering::Relaxed) > 0 {
                    self.schedule_rotation(slot, target_ip.clone(), domains).await;
                }
            }
        }
        linfo!("WS pool warmup started for {} DC(s)", ndcs);
    }

    pub async fn idle_count(&self) -> usize {
        let map = self.slots.lock().await;
        let mut count = 0;
        for s in map.values() {
            count += s.queue.lock().await.len();
        }
        count
    }

    pub async fn close_all(&self) {
        let map = self.slots.lock().await;
        for s in map.values() {
            let mut q = s.queue.lock().await;
            for e in q.drain(..) {
                tokio::spawn(async move {
                    e.ws.close().await;
                });
            }
        }
    }

    pub async fn reset(&self) {
        self.close_all().await;
        self.slots.lock().await.clear();
        self.rotating.lock().await.clear();
        self.refill_failures.lock().await.clear();
        set_ws_pool_fronting_first(false);
    }
}

// RefillGuard снимает флаг refilling при выходе (аналог finally: discard).
struct RefillGuard {
    state: Arc<SlotState>,
}
impl Drop for RefillGuard {
    fn drop(&mut self) {
        self.state.refilling.store(0, Ordering::SeqCst);
    }
}

// Синхронные спавн-хелперы: разрывают цикл типов async-future
// (schedule_refill → refill → schedule_rotation → rotate → schedule_refill),
// о который спотыкается rustc (E0391). Sync-fn не вкладывает future одной
// async-функции в другую — внутри только JoinHandle.
fn spawn_refill_task(
    pool: Arc<WsPool>,
    slot: DcSlot,
    state: Arc<SlotState>,
    target_ip: String,
    domains: Vec<String>,
) {
    tokio::spawn(async move {
        pool.refill(slot, state, target_ip, domains).await;
    });
}

fn spawn_rotate_task(
    pool: Arc<WsPool>,
    slot: DcSlot,
    target_ip: String,
    domains: Vec<String>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        pool.rotate(slot, target_ip, domains, cancel).await;
    });
}

// ---------------------------------------------------------------------------
// CfWorkerPool — порт proxy/pool.py::_CfWorkerPool
// ---------------------------------------------------------------------------

pub struct CfWorkerEntry {
    pub ws: RawWebSocket,
    pub created: f64,
    pub worker_domain: String,
}

pub struct CfWorkerPool {
    idle: Mutex<HashMap<i32, VecDeque<CfWorkerEntry>>>,
    refilling: Mutex<HashSet<i32>>,
    // Оригинал (#1517): ротация протухших и backoff неудачных пополнений.
    rotating: Mutex<HashSet<i32>>,
    refill_failures: Mutex<HashMap<i32, (u32, f64)>>,
    // Время now_monotonic(), до которого воркер не используется.
    exhausted_until: Mutex<HashMap<String, f64>>,
    // Оригинал 1.12.0: какой режим (TLS/HTTP) пробовать первым.
    try_secure_first: AtomicBool,
    cancel_token: CancellationToken,
}

const CF_WORKER_POOL_CHECK_INTERVAL: f64 = 5.0;
const CF_WORKER_REFILL_BACKOFF_INITIAL: f64 = 1.0;
// В оригинале 3600с; на телефоне, как и для WS-пула, держим не больше минуты.
const CF_WORKER_REFILL_BACKOFF_MAX: f64 = 60.0;
// Оригинал (#1633): упавший воркер (таймаут, сеть, HTTP 5xx) — пауза.
const CF_WORKER_FAILURE_COOLDOWN: f64 = 60.0;

fn cf_worker_target_size() -> usize {
    CF_WORKER_PER_DC_LIMIT.min(POOL_SIZE.load(Ordering::Relaxed).max(0) as usize)
}

fn spawn_cf_rotate_task(
    pool: Arc<CfWorkerPool>,
    dc: i32,
    fallback_dst: String,
    worker_domains: Vec<String>,
) {
    tokio::spawn(async move {
        pool.rotate(dc, fallback_dst, worker_domains).await;
    });
}

impl CfWorkerPool {
    pub fn new(cancel_token: CancellationToken) -> CfWorkerPool {
        CfWorkerPool {
            idle: Mutex::new(HashMap::new()),
            refilling: Mutex::new(HashSet::new()),
            rotating: Mutex::new(HashSet::new()),
            refill_failures: Mutex::new(HashMap::new()),
            exhausted_until: Mutex::new(HashMap::new()),
            try_secure_first: AtomicBool::new(true),
            cancel_token,
        }
    }

    pub async fn get(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) -> Option<(RawWebSocket, String)> {
        if POOL_SIZE.load(Ordering::Relaxed) <= 0 || worker_domains.is_empty() {
            return None;
        }
        let now = now_monotonic();
        let entry = {
            let mut map = self.idle.lock().await;
            let bucket = map.entry(dc).or_insert_with(VecDeque::new);
            let mut hit = None;
            while let Some(e) = bucket.pop_front() {
                if now - e.created > CF_WORKER_POOL_MAX_AGE || e.ws.is_stale() {
                    let ws = e.ws;
                    tokio::spawn(async move {
                        ws.close().await;
                    });
                    continue;
                }
                hit = Some(e);
                break;
            }
            hit
        };
        match entry {
            Some(e) => {
                STATS.cf_pool_hits.fetch_add(1, Ordering::Relaxed);
                ldebug!(
                    "CF worker pool hit DC{} via {} (age={:.1}s)",
                    dc,
                    e.worker_domain,
                    now - e.created
                );
                self.schedule_refill(dc, fallback_dst, worker_domains).await;
                Some((e.ws, e.worker_domain))
            }
            None => {
                STATS.cf_pool_misses.fetch_add(1, Ordering::Relaxed);
                // Оригинал (#1517): пополняем и при промахе, а не только после попадания.
                self.schedule_refill(dc, fallback_dst, worker_domains).await;
                None
            }
        }
    }

    // Раньше здесь dc помечался как «пополняется», но задача пополнения не
    // запускалась — после первого попадания в пул CF worker он больше никогда
    // не пополнялся. Теперь честно запускаем пополнение.
    async fn schedule_refill(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) {
        if pool_is_idle() || POOL_SIZE.load(Ordering::Relaxed) <= 0 || worker_domains.is_empty() {
            return;
        }
        self.schedule_rotation(dc, fallback_dst.clone(), worker_domains.clone())
            .await;
        if self.defer_if_all_workers_paused(dc, &worker_domains).await {
            return;
        }
        if let Some((_, after)) = self.refill_failures.lock().await.get(&dc) {
            if now_monotonic() < *after {
                return;
            }
        }
        self.refill_now(dc, fallback_dst, worker_domains).await;
    }

    async fn schedule_rotation(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) {
        if !self.rotating.lock().await.insert(dc) {
            return;
        }
        spawn_cf_rotate_task(self.clone(), dc, fallback_dst, worker_domains);
    }

    /// Порт _CfWorkerPool._rotate: выкидывает протухшие и дотягивает пул.
    /// Как и WS-пул, засыпает, когда Telegram давно не подключался.
    async fn rotate(self: Arc<Self>, dc: i32, fallback_dst: String, worker_domains: Vec<String>) {
        loop {
            if self.cancel_token.is_cancelled() || POOL_SIZE.load(Ordering::Relaxed) <= 0 {
                break;
            }
            let now = now_monotonic();
            let (ready, min_expires) = {
                let mut map = self.idle.lock().await;
                let bucket = map.entry(dc).or_insert_with(VecDeque::new);
                let mut keep = VecDeque::with_capacity(bucket.len());
                let mut expired = 0usize;
                while let Some(e) = bucket.pop_front() {
                    if now - e.created >= CF_WORKER_POOL_MAX_AGE || e.ws.is_stale() {
                        expired += 1;
                        let ws = e.ws;
                        tokio::spawn(async move {
                            ws.close().await;
                        });
                    } else {
                        keep.push_back(e);
                    }
                }
                let min_expires = keep
                    .iter()
                    .map(|e| e.created + CF_WORKER_POOL_MAX_AGE)
                    .fold(f64::INFINITY, f64::min);
                *bucket = keep;
                if expired > 0 {
                    ldebug!(
                        "CF worker pool rotated DC{}: {} stale, {} ready",
                        dc,
                        expired,
                        bucket.len()
                    );
                }
                (bucket.len(), min_expires)
            };
            let idle = pool_is_idle();
            if idle && ready == 0 {
                break;
            }
            if !idle && ready < cf_worker_target_size() {
                let backoff_over = self
                    .refill_failures
                    .lock()
                    .await
                    .get(&dc)
                    .map(|(_, after)| now >= *after)
                    .unwrap_or(true);
                if backoff_over {
                    self.refill_now(dc, fallback_dst.clone(), worker_domains.clone())
                        .await;
                }
            }
            let mut wake_at = now + CF_WORKER_POOL_CHECK_INTERVAL;
            if min_expires.is_finite() {
                wake_at = wake_at.min(min_expires);
            }
            if let Some((_, after)) = self.refill_failures.lock().await.get(&dc) {
                if *after > now {
                    wake_at = wake_at.min(*after);
                }
            }
            let sleep_dur = (wake_at - now_monotonic()).max(0.05);
            tokio::select! {
                _ = self.cancel_token.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs_f64(sleep_dur)) => {}
            }
        }
        self.rotating.lock().await.remove(&dc);
    }

    pub async fn refill_now(
        self: &Arc<Self>,
        dc: i32,
        fallback_dst: String,
        worker_domains: Vec<String>,
    ) {
        let should = {
            let mut r = self.refilling.lock().await;
            if r.contains(&dc) {
                false
            } else {
                r.insert(dc);
                true
            }
        };
        if !should {
            return;
        }
        let pool = self.clone();
        let cancel = self.cancel_token.clone();
        tokio::spawn(async move {
            {
                let map = pool.idle.lock().await;
                let cur = map.get(&dc).map(|b| b.len()).unwrap_or(0);
                if cur >= cf_worker_target_size() {
                    pool.refilling.lock().await.remove(&dc);
                    return;
                }
            }
            let connected = tokio::select! {
                _ = cancel.cancelled() => None,
                r = pool.connect_one(worker_domains.clone(), fallback_dst.clone(), dc, 8.0) => r,
            };
            if let Some((ws, domain)) = connected {
                // Оригинал (#1411): прокси успели остановить, пока шло
                // подключение, — не кладём соединение в уже закрытый пул.
                if cancel.is_cancelled() {
                    ws.close().await;
                    pool.refilling.lock().await.remove(&dc);
                    return;
                }
                let mut map = pool.idle.lock().await;
                map.entry(dc)
                    .or_insert_with(VecDeque::new)
                    .push_back(CfWorkerEntry {
                        ws,
                        created: now_monotonic(),
                        worker_domain: domain,
                    });
                ldebug!("CF worker pool refilled DC{}: ready", dc);
                drop(map);
                pool.refill_failures.lock().await.remove(&dc);
            } else if !cancel.is_cancelled()
                && pool.defer_if_all_workers_paused(dc, &worker_domains).await
            {
                // Оригинал (324f69f): все воркеры на паузе — ждём ровно до
                // конца паузы, а не по экспоненте.
            } else if !cancel.is_cancelled() {
                // Оригинал (#1517): экспоненциальный backoff пополнения.
                let mut f = pool.refill_failures.lock().await;
                let count = f.get(&dc).map(|(c, _)| *c).unwrap_or(0) + 1;
                let delay = (CF_WORKER_REFILL_BACKOFF_INITIAL * 2f64.powi((count - 1).min(12) as i32))
                    .min(CF_WORKER_REFILL_BACKOFF_MAX);
                f.insert(dc, (count, now_monotonic() + delay));
                linfo!("CF worker pool refill failed for DC{}, retry in {:.0}s", dc, delay);
            }
            pool.refilling.lock().await.remove(&dc);
        });
    }

    /// Порт _CfWorkerPool.connect_one (1.12.0): у каждого воркера сначала
    /// режим, который сработал в прошлый раз (TLS или HTTP), при таймауте
    /// или сбросе — второй режим; не вышло — воркер на паузу.
    pub async fn connect_one(
        &self,
        worker_domains: Vec<String>,
        fallback_dst: String,
        dc: i32,
        timeout: f64,
    ) -> Option<(RawWebSocket, String)> {
        let query = format!("dst={}&dc={}", fallback_dst, dc);
        let path = format!("/apiws?{}", query);
        let modes: Vec<bool> = if DISABLE_SECURE.load(Ordering::Relaxed) {
            vec![false]
        } else {
            let first = self.try_secure_first.load(Ordering::Relaxed);
            vec![first, !first]
        };
        for worker_domain in self.available_domains(worker_domains).await {
            for (attempt, secure) in modes.iter().copied().enumerate() {
                match ws_connect_full_opts(&worker_domain, &worker_domain, &path, timeout, None, Some(secure))
                    .await
                {
                    Ok(ws) => {
                        crate::netstate::relay_ok();
                        self.try_secure_first.store(secure, Ordering::Relaxed);
                        return Some((ws, worker_domain));
                    }
                    Err(exc) => {
                        // Оригинал (dcd9535).
                        ldebug!(
                            "CF worker connect DC{} via {} for {} failed (tls={}): {}",
                            dc, worker_domain, fallback_dst, secure, exc.compact()
                        );
                        if attempt + 1 < modes.len() && crate::cf_tls::should_switch_mode(&exc) {
                            continue;
                        }
                        self.report_failure(&worker_domain, &exc).await;
                        break;
                    }
                }
            }
        }
        None
    }

    /// Все воркеры на паузе — следующее пополнение ровно после паузы.
    async fn defer_if_all_workers_paused(&self, dc: i32, worker_domains: &[String]) -> bool {
        if worker_domains.is_empty() {
            return false;
        }
        let now = now_monotonic();
        let first_available = {
            let exhausted = self.exhausted_until.lock().await;
            worker_domains
                .iter()
                .map(|d| exhausted.get(d).copied().unwrap_or(now))
                .fold(f64::INFINITY, f64::min)
        };
        if first_available <= now {
            return false;
        }
        let mut f = self.refill_failures.lock().await;
        let count = f.get(&dc).map(|(c, _)| *c).unwrap_or(0);
        f.insert(dc, (count, first_available));
        true
    }

    pub async fn available_domains(&self, worker_domains: Vec<String>) -> Vec<String> {
        let now = now_monotonic();
        let mut exhausted = self.exhausted_until.lock().await;
        let mut domains = Vec::new();
        let mut seen = HashSet::new();
        for domain in worker_domains {
            if !seen.insert(domain.clone()) {
                continue;
            }
            if let Some(until) = exhausted.get(&domain) {
                if *until > now {
                    continue;
                }
            }
            exhausted.remove(&domain);
            domains.push(domain);
        }
        drop(exhausted);
        // random.shuffle как в оригинале.
        {
            use rand::seq::SliceRandom;
            let mut rng = rand::thread_rng();
            domains.shuffle(&mut rng);
        }
        domains
    }

    /// Порт report_failure (#1633, 1.12.0):
    ///  - HTTP 429 — исчерпан дневной лимит бесплатного Workers, пауза до
    ///    полуночи UTC (тогда лимит сбрасывается);
    ///  - HTTP 5xx, таймаут, ошибка сети — пауза 60 секунд;
    ///  - прочие ответы (проверка Cloudflare, неверный путь) воркер не выключают.
    pub async fn report_failure(&self, worker_domain: &str, exc: &WsError) {
        let now = now_monotonic();
        let mut exhausted = self.exhausted_until.lock().await;
        if exhausted.get(worker_domain).copied().unwrap_or(0.0) > now {
            return;
        }
        let (pause, reason) = match exc {
            WsError::Handshake(h) if h.status_code == 429 => {
                let wall = now_unix_f64();
                (86400.0 - wall % 86400.0, "дневной лимит запросов".to_string())
            }
            WsError::Handshake(h) if h.status_code >= 500 => {
                (CF_WORKER_FAILURE_COOLDOWN, format!("HTTP {}", h.status_code))
            }
            WsError::Handshake(_) => return,
            WsError::Timeout | WsError::Io(_) => (CF_WORKER_FAILURE_COOLDOWN, exc.compact()),
            _ => return,
        };
        exhausted.insert(worker_domain.to_string(), now + pause);
        lwarn!(
            "CF worker {} отключён на {} с: {}",
            worker_domain,
            pause.max(1.0) as u64,
            reason
        );
    }

    pub async fn warmup(self: &Arc<Self>, dc_opt_map: &HashMap<i32, String>) {
        let worker_domains = CF_WORKER_DOMAINS.read().clone();
        if worker_domains.is_empty() || POOL_SIZE.load(Ordering::Relaxed) <= 0 {
            return;
        }
        // CF worker греем только для DC, которых НЕТ в прямых редиректах.
        let fallbacks: Vec<(i32, String)> = DC_DEFAULT_IPS
            .iter()
            .filter(|(dc, _)| !dc_opt_map.contains_key(dc))
            .map(|(dc, ip)| (*dc, ip.to_string()))
            .collect();
        if fallbacks.is_empty() {
            return;
        }
        for (dc, fallback_dst) in &fallbacks {
            self.refill_now(*dc, fallback_dst.clone(), worker_domains.clone())
                .await;
        }
        linfo!("CF worker pool warmup started for {} DC(s)", fallbacks.len());
    }

    pub async fn close_all(&self) {
        let mut map = self.idle.lock().await;
        for bucket in map.values_mut() {
            for e in bucket.drain(..) {
                tokio::spawn(async move {
                    e.ws.close().await;
                });
            }
        }
    }

    pub async fn reset(&self) {
        self.close_all().await;
        self.idle.lock().await.clear();
        self.refilling.lock().await.clear();
        self.rotating.lock().await.clear();
        self.refill_failures.lock().await.clear();
        self.exhausted_until.lock().await.clear();
        self.try_secure_first.store(true, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Shared pools (WS + CF worker) — один Arc на соединение.
// ---------------------------------------------------------------------------

pub struct ProxyPools {
    pub ws: Arc<WsPool>,
    pub cf_worker: Arc<CfWorkerPool>,
}

impl ProxyPools {
    pub fn new(cancel_token: CancellationToken) -> Self {
        ProxyPools {
            ws: Arc::new(WsPool::new(cancel_token.clone())),
            cf_worker: Arc::new(CfWorkerPool::new(cancel_token)),
        }
    }

    pub async fn warmup(&self, dc_opt_map: &HashMap<i32, String>) {
        self.ws.warmup(dc_opt_map).await;
        self.cf_worker.warmup(dc_opt_map).await;
    }

    pub async fn close_all(&self) {
        self.ws.close_all().await;
        self.cf_worker.close_all().await;
    }

    pub async fn reset(&self) {
        self.ws.reset().await;
        self.cf_worker.reset().await;
    }

    /// Вызывается из Android при смене сети / выходе из сна.
    /// Снимает все накопленные блокировки (они почти всегда — следствие
    /// того, что сети просто не было), выкидывает простаивающие соединения
    /// и заново греет пулы. Активные соединения Telegram не трогаем.
    pub async fn on_network_change(&self, dc_opt_map: &HashMap<i32, String>) {
        let (bl, dcf, ipf) = (
            WS_BLACKLIST.read().len(),
            DC_FAIL_UNTIL.read().len(),
            IP_FAIL_UNTIL.read().len(),
        );
        WS_BLACKLIST.write().clear();
        DC_FAIL_UNTIL.write().clear();
        IP_FAIL_UNTIL.write().clear();
        clear_cfproxy_429_cooldowns();
        clear_doh_cache();
        reset_tcp_backoff();
        // Другая сеть — другой провайдер: берём то, что о ней известно.
        crate::netstate::activate();
        crate::cf_tls::reset();
        crate::cf_h2::CF_H2_POOL.reset();
        linfo!(
            "Network changed: cleared blacklist={} dc_fail={} ip_fail={}",
            bl, dcf, ipf
        );
        self.ws.flush_and_rewarm(dc_opt_map).await;
        self.cf_worker.reset().await;
        self.cf_worker.warmup(dc_opt_map).await;
    }
}

// ---------------------------------------------------------------------------
// HTTP transport detection
// ---------------------------------------------------------------------------

pub fn is_http_transport(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    &data[..4] == b"POST"
        || &data[..3] == b"GET"
        || &data[..4] == b"HEAD"
        || (data.len() >= 7 && &data[..7] == b"OPTIONS")
}

// ---------------------------------------------------------------------------
// Bridge WS — generic core + TcpStream wrapper.
// Сессионная статистика как в bridge_ws_reencrypt оригинала.
// ---------------------------------------------------------------------------

pub async fn bridge_ws<R, W>(
    conn_read: R,
    conn_write: W,
    ws: RawWebSocket,
    label: String,
    dc: i32,
    is_media: bool,
    mut splitter: Option<MsgSplitter>,
    mut clt_dec: TrackedStream,
    mut clt_enc: TrackedStream,
    mut tg_enc: TrackedStream,
    mut tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let dc_tag = format!("DC{}{}", dc, if is_media { "m" } else { "" });
    let ws = Arc::new(ws);
    let last_activity = Arc::new(Mutex::new(std::time::Instant::now()));
    let cancel = Arc::new(tokio::sync::Notify::new());
    let start = now_monotonic();

    let mut conn_read = conn_read;
    let mut conn_write = conn_write;

    // ping keepalive (мобильное улучшение поверх оригинала).
    let ws_ping = ws.clone();
    let la_ping = last_activity.clone();
    let cancel_ping = cancel.clone();
    let cancel_token_ping = cancel_token.clone();
    let ping_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(BRIDGE_PING_INTERVAL);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel_token_ping.cancelled() => return,
                _ = cancel_ping.notified() => return,
                _ = interval.tick() => {
                    let idle = la_ping.lock().await.elapsed();
                    if idle > BRIDGE_PING_INTERVAL {
                        if ws_ping.send_ping().await.is_err() {
                            cancel_ping.notify_waiters();
                            return;
                        }
                    }
                }
            }
        }
    });

    // up: client -> ws
    let ws_up = ws.clone();
    let la_up = last_activity.clone();
    let cancel_up = cancel.clone();
    let cancel_token_up = cancel_token.clone();
    let up_bytes = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let up_packets = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let up_bytes_c = up_bytes.clone();
    let up_packets_c = up_packets.clone();
    let close_reason_up = Arc::new(Mutex::new(String::new()));
    let close_reason_up_c = close_reason_up.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; WS_BRIDGE_CHUNK_SIZE];
        loop {
            let read_res = tokio::select! {
                _ = cancel_token_up.cancelled() => break,
                _ = cancel_up.notified() => break,
                r = tokio::time::timeout(BRIDGE_READ_TIMEOUT, conn_read.read(&mut buf)) => r,
            };
            let n = match read_res {
                Ok(Ok(0)) => {
                    // EOF: flush splitter tail
                    if let Some(sp) = splitter.as_mut() {
                        let tail = sp.flush();
                        if !tail.is_empty() {
                            let r = if tail.len() > 1 {
                                ws_up.send_batch(&tail).await
                            } else {
                                ws_up.send(&tail[0]).await
                            };
                            if r.is_err() {
                                *close_reason_up_c.lock().await =
                                    "upstream: send_failed".to_string();
                                break;
                            }
                        }
                    }
                    break;
                }
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    *close_reason_up_c.lock().await =
                        format!("client: {}", e.kind());
                    break;
                }
                Err(_) => {
                    *close_reason_up_c.lock().await = "client: timeout".to_string();
                    break;
                }
            };

            let chunk = &mut buf[..n];
            STATS.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            up_bytes_c.fetch_add(n as i64, Ordering::Relaxed);
            up_packets_c.fetch_add(1, Ordering::Relaxed);
            *la_up.lock().await = std::time::Instant::now();

            clt_dec.xor(chunk);
            tg_enc.xor(chunk);

            let send_err = {
                if let Some(sp) = splitter.as_mut() {
                    let parts = sp.split(chunk);
                    if parts.len() > 1 {
                        ws_up.send_batch(&parts).await.is_err()
                    } else if parts.len() == 1 {
                        ws_up.send(&parts[0]).await.is_err()
                    } else {
                        false
                    }
                } else {
                    ws_up.send(chunk).await.is_err()
                }
            };
            if send_err {
                *close_reason_up_c.lock().await = "upstream: send_failed".to_string();
                break;
            }
        }
        cancel_up.notify_waiters();
    });

    // down: ws -> client
    let ws_down = ws.clone();
    let la_down = last_activity.clone();
    let cancel_down = cancel.clone();
    let cancel_token_down = cancel_token.clone();
    let down_bytes = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let down_packets = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let down_bytes_c = down_bytes.clone();
    let down_packets_c = down_packets.clone();
    let close_reason_down = Arc::new(Mutex::new(String::new()));
    let close_reason_down_c = close_reason_down.clone();
    let down_task = tokio::spawn(async move {
        loop {
            let recv_res = tokio::select! {
                _ = cancel_token_down.cancelled() => break,
                _ = cancel_down.notified() => break,
                r = ws_down.recv_with_timeout(BRIDGE_READ_TIMEOUT) => r,
            };
            let mut data = match recv_res {
                Ok(d) => d,
                Err(WsError::Timeout) => {
                    *close_reason_down_c.lock().await =
                        "upstream: timeout".to_string();
                    break;
                }
                Err(_) => {
                    let cur = close_reason_down_c.lock().await.clone();
                    if cur.is_empty() {
                        *close_reason_down_c.lock().await =
                            "upstream: ws_close".to_string();
                    }
                    break;
                }
            };
            let n = data.len();
            STATS.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
            down_bytes_c.fetch_add(n as i64, Ordering::Relaxed);
            down_packets_c.fetch_add(1, Ordering::Relaxed);
            *la_down.lock().await = std::time::Instant::now();

            tg_dec.xor(&mut data);
            clt_enc.xor(&mut data);
            if conn_write.write_all(&data).await.is_err() {
                *close_reason_down_c.lock().await = "client: write_failed".to_string();
                break;
            }
        }
        cancel_down.notify_waiters();
    });

    let _ = up_task.await;
    let _ = down_task.await;
    cancel.notify_waiters();
    ping_task.abort();

    let close_reason = {
        let up_r = close_reason_up.lock().await.clone();
        let down_r = close_reason_down.lock().await.clone();
        if !down_r.is_empty() {
            down_r
        } else if !up_r.is_empty() {
            up_r
        } else {
            "normal".to_string()
        }
    };
    let elapsed = now_monotonic() - start;
    linfo!(
        "[{}] {} WS session closed ({}): ^{}{} ({} pkts) v{}{} ({} pkts) in {:.1}s",
        label,
        dc_tag,
        close_reason,
        human_bytes(up_bytes.load(Ordering::Relaxed)),
        "",
        up_packets.load(Ordering::Relaxed),
        human_bytes(down_bytes.load(Ordering::Relaxed)),
        "",
        down_packets.load(Ordering::Relaxed),
        elapsed
    );

    ws.close().await;
}

/// Совместимость: bridge по TcpStream (разрезаем внутри).
pub async fn bridge_ws_stream(
    conn: TcpStream,
    ws: RawWebSocket,
    label: String,
    dc: i32,
    is_media: bool,
    splitter: Option<MsgSplitter>,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) {
    let (conn_read, conn_write) = tokio::io::split(conn);
    bridge_ws(
        conn_read,
        conn_write,
        ws,
        label,
        dc,
        is_media,
        splitter,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Bridge TCP — generic core + wrapper.
// ---------------------------------------------------------------------------

pub async fn bridge_tcp<CR, CW>(
    mut c_read: CR,
    mut c_write: CW,
    mut remote: TcpStream,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) where
    CR: AsyncReadExt + Unpin + Send + 'static,
    CW: AsyncWriteExt + Unpin + Send + 'static,
{
    let (mut r_read, mut r_write) = remote.split();

    let clt_dec = Arc::new(Mutex::new(clt_dec));
    let clt_enc = Arc::new(Mutex::new(clt_enc));
    let tg_enc = Arc::new(Mutex::new(tg_enc));
    let tg_dec = Arc::new(Mutex::new(tg_dec));

    let cancel = Arc::new(tokio::sync::Notify::new());

    let cancel_up = cancel.clone();
    let cancel_token_up = cancel_token.clone();
    let clt_dec_up = clt_dec.clone();
    let tg_enc_up = tg_enc.clone();
    let up = async move {
        let mut buf = vec![0u8; 131072];
        loop {
            let n = tokio::select! {
                _ = cancel_token_up.cancelled() => break,
                _ = cancel_up.notified() => break,
                r = tokio::time::timeout(BRIDGE_READ_TIMEOUT, c_read.read(&mut buf)) => match r {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    _ => break,
                },
            };
            let chunk = &mut buf[..n];
            STATS.bytes_up.fetch_add(n as i64, Ordering::Relaxed);
            clt_dec_up.lock().await.xor(chunk);
            tg_enc_up.lock().await.xor(chunk);
            if r_write.write_all(chunk).await.is_err() {
                break;
            }
        }
        cancel_up.notify_waiters();
    };

    let cancel_down = cancel.clone();
    let cancel_token_down = cancel_token.clone();
    let tg_dec_down = tg_dec.clone();
    let clt_enc_down = clt_enc.clone();
    let down = async move {
        let mut buf = vec![0u8; 131072];
        loop {
            let n = tokio::select! {
                _ = cancel_token_down.cancelled() => break,
                _ = cancel_down.notified() => break,
                r = tokio::time::timeout(BRIDGE_READ_TIMEOUT, r_read.read(&mut buf)) => match r {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    _ => break,
                },
            };
            let chunk = &mut buf[..n];
            STATS.bytes_down.fetch_add(n as i64, Ordering::Relaxed);
            tg_dec_down.lock().await.xor(chunk);
            clt_enc_down.lock().await.xor(chunk);
            if c_write.write_all(chunk).await.is_err() {
                break;
            }
        }
        cancel_down.notify_waiters();
    };

    tokio::join!(up, down);
    let _ = (clt_dec, clt_enc, tg_enc, tg_dec);
}

pub async fn bridge_tcp_stream(
    client: TcpStream,
    remote: TcpStream,
    clt_dec: TrackedStream,
    clt_enc: TrackedStream,
    tg_enc: TrackedStream,
    tg_dec: TrackedStream,
    cancel_token: CancellationToken,
) {
    let (c_read, c_write) = tokio::io::split(client);
    bridge_tcp(
        c_read,
        c_write,
        remote,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Самовосстановление: если несколько подключений подряд не нашли ни одного
// рабочего маршрута, делаем то же, что и при смене сети (снимаем блокировки,
// сбрасываем пул). Раньше в такой ситуации помогал только ручной перезапуск.
// ---------------------------------------------------------------------------

static FAIL_STREAK: AtomicI32 = AtomicI32::new(0);
static LAST_AUTO_RESET_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN / 2);
const AUTO_RESET_FAIL_STREAK: i32 = 4;
const AUTO_RESET_MIN_INTERVAL_MS: i64 = 60_000;

fn note_connection_success() {
    FAIL_STREAK.store(0, Ordering::Relaxed);
}

async fn note_connection_failure(pools: &ProxyPools) {
    let streak = FAIL_STREAK.fetch_add(1, Ordering::Relaxed) + 1;
    if streak < AUTO_RESET_FAIL_STREAK {
        return;
    }
    let now_ms = (now_monotonic() * 1000.0) as i64;
    let last = LAST_AUTO_RESET_MS.load(Ordering::Relaxed);
    if now_ms - last < AUTO_RESET_MIN_INTERVAL_MS {
        return;
    }
    if LAST_AUTO_RESET_MS
        .compare_exchange(last, now_ms, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    FAIL_STREAK.store(0, Ordering::Relaxed);
    lwarn!("{} connections in a row failed -> auto reset of routes", streak);
    crate::netstate::forget_current();
    let map = DC_OPT.read().clone();
    pools.on_network_change(&map).await;
}

// ---------------------------------------------------------------------------
// TCP fallback — порт bridge._tcp_fallback
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TcpBackoffState {
    failures: HashMap<String, u32>,
    retry_after: HashMap<String, f64>,
    connecting: HashSet<String>,
}

pub static TCP_BACKOFF: once_cell::sync::Lazy<parking_lot::Mutex<TcpBackoffState>> =
    once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(TcpBackoffState::default()));

/// proxy/bridge.py::reset_tcp_backoff
pub fn reset_tcp_backoff() {
    let mut st = TCP_BACKOFF.lock();
    st.failures.clear();
    st.retry_after.clear();
    st.connecting.clear();
}

pub async fn tcp_fallback<R, W>(
    conn_read: R,
    conn_write: W,
    dst: &str,
    port: u16,
    init: &[u8],
    label: String,
    ctx_streams: (TrackedStream, TrackedStream, TrackedStream, TrackedStream),
    cancel_token: CancellationToken,
) -> bool
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // Оригинал (50c980e): backoff для TCP fallback. Прямой TCP до DC в РФ
    // почти всегда заблокирован, и каждая попытка стоила 10с ожидания.
    let key = format!("{}:{}", dst, port);
    {
        let now = now_monotonic();
        let mut st = TCP_BACKOFF.lock();
        if st.connecting.contains(&key) || now < st.retry_after.get(&key).copied().unwrap_or(0.0) {
            ldebug!("[{}] TCP fallback to {} skipped (backoff or connecting)", label, key);
            return false;
        }
        st.connecting.insert(key.clone());
    }
    linfo!("[{}] TCP fallback to {}", label, key);
    let connect_res: Result<TcpStream, String> = async {
        let mut remote =
            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&key)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => return Err("timeout".to_string()),
            };
        let _ = remote.set_nodelay(true);
        remote.write_all(init).await.map_err(|e| e.to_string())?;
        Ok(remote)
    }
    .await;
    let remote = {
        let mut st = TCP_BACKOFF.lock();
        st.connecting.remove(&key);
        match connect_res {
            Ok(r) => {
                st.failures.remove(&key);
                st.retry_after.remove(&key);
                r
            }
            Err(e) => {
                let failures = st.failures.get(&key).copied().unwrap_or(0) + 1;
                st.failures.insert(key.clone(), failures);
                let delay = (TCP_BACKOFF_INITIAL * 2f64.powi((failures - 1).min(7) as i32))
                    .min(TCP_BACKOFF_MAX);
                st.retry_after.insert(key.clone(), now_monotonic() + delay);
                lwarn!(
                    "[{}] TCP fallback to {} failed: {}; retry in {:.0}s",
                    label, key, e, delay
                );
                return false;
            }
        }
    };

    STATS.connections_tcp_fallback.fetch_add(1, Ordering::Relaxed);
    let (clt_dec, clt_enc, tg_enc, tg_dec) = ctx_streams;
    bridge_tcp(
        conn_read,
        conn_write,
        remote,
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
        cancel_token,
    )
    .await;
    true
}

// ---------------------------------------------------------------------------
// Cfproxy fallback — мобильная версия (параллель + 429 cooldown + DoH),
// путь и secure как в оригинале.
// ---------------------------------------------------------------------------

async fn try_cfproxy_base_domain(
    dc: i32,
    base_domain: &str,
    ws_path: &str,
) -> (Option<RawWebSocket>, String) {
    let base_domain = normalize_cf_domain(base_domain);
    if base_domain.is_empty() {
        return (None, String::new());
    }
    let remaining = cfproxy_429_cooldown_remaining(&base_domain);
    if remaining > Duration::ZERO {
        ldebug!(
            " CF skip {}: 429 cooldown {:.0}s",
            base_domain,
            remaining.as_secs_f64().ceil()
        );
        return (None, String::new());
    }
    let _permit = match acquire_cfproxy_attempt_slot().await {
        Some(p) => p,
        None => return (None, String::new()),
    };

    let domain = format!("kws{}.{}", dc, base_domain);

    // Оригинал 1.12.0 (cf_websocket.py): сначала режим, который чаще
    // срабатывал (TLS:443 или HTTP:80); завис или сброшен — сразу другой,
    // а зависший режим этого домена отложен на 30 секунд.
    for tls in crate::cf_tls::modes() {
        let attempt = match crate::cf_tls::begin(&base_domain, tls) {
            Some(a) => a,
            None => {
                ldebug!(" CF skip {} ({}): недавно завис", domain, cf_mode_name(tls));
                continue;
            }
        };
        ldebug!(" CF try {} ({})", domain, cf_mode_name(tls));
        let (ws, resolved_ip, err) = cf_connect_domain(&domain, ws_path, 5.0, tls).await;
        let e = match err {
            None => {
                attempt.succeeded();
                clear_cfproxy_429_cooldown(&base_domain);
                if !resolved_ip.is_empty() {
                    ldebug!(" CF ok {} ({}) via {}", domain, cf_mode_name(tls), resolved_ip);
                } else {
                    ldebug!(" CF ok {} ({}) via hostname", domain, cf_mode_name(tls));
                }
                return (ws, base_domain);
            }
            Some(e) => e,
        };
        let switch = attempt.failed(&e);
        // Cooldown 429 ставим ТОЛЬКО при HTTP 429, иначе любой reset/timeout
        // выжигал бы домены и плодил лавину cooldown.
        if is_http_status_error(&e, 429) {
            mark_cfproxy_429_cooldown(&base_domain, &e);
        }
        let via = if resolved_ip.is_empty() {
            String::new()
        } else {
            format!(" via {}", resolved_ip)
        };
        if switch {
            lwarn!(
                " CF {} ({}){}: {} — пробую {} (этот режим отложен на {}с)",
                domain,
                cf_mode_name(tls),
                via,
                e.compact(),
                cf_mode_name(!tls),
                crate::cf_tls::CF_TIMEOUT_COOLDOWN.as_secs()
            );
            continue;
        }
        log_cf_conn_error(
            &format!(" CF fail {} ({}){}: {}", domain, cf_mode_name(tls), via, e.compact()),
            &e,
        );
        return (None, String::new());
    }
    (None, String::new())
}

fn cf_mode_name(tls: bool) -> &'static str {
    if tls {
        "TLS:443"
    } else {
        "HTTP:80"
    }
}

// Только устанавливает WS-соединение через CF, НЕ трогая conn.
async fn cfproxy_acquire_ws(
    dc: i32,
    is_media: bool,
    ws_path: &str,
    cancel_token: &CancellationToken,
) -> Option<(RawWebSocket, String)> {
    let (enabled, domains) = {
        let cfg = CFPROXY.read();
        (
            CFPROXY_ENABLED.load(Ordering::Relaxed),
            cfg.domains.clone(),
        )
    };
    if !enabled || domains.is_empty() {
        return None;
    }

    let ordered = crate::balancer::BALANCER.read().get_domains_for_dc(dc);
    if ordered.is_empty() {
        return None;
    }

    let m_tag = if is_media { " media" } else { "" };
    ldebug!(" CF fallback DC{}{}: {} домен(ов)", dc, m_tag, ordered.len());

    let mut ws: Option<RawWebSocket> = None;
    let mut chosen_domain = String::new();

    if !ordered.is_empty() && !ordered[0].is_empty() {
        let (w, d) = try_cfproxy_base_domain(dc, &ordered[0], ws_path).await;
        ws = w;
        chosen_domain = d;
    }

    if ws.is_none() && ordered.len() > 1 {
        let remaining_domains: Vec<String> = ordered[1..].to_vec();
        let sem = Arc::new(tokio::sync::Semaphore::new(CFPROXY_FALLBACK_PARALLEL));
        let mut handles = Vec::new();
        for bd in remaining_domains {
            let sem = sem.clone();
            let cancel = cancel_token.clone();
            let ws_path = ws_path.to_string();
            handles.push(tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => None,
                    r = async {
                        let _p = sem.acquire().await.ok()?;
                        let (w, d) = try_cfproxy_base_domain(dc, &bd, &ws_path).await;
                        w.map(|ws| (ws, d))
                    } => r,
                }
            }));
        }
        for h in handles {
            if let Ok(Some((w, d))) = h.await {
                if ws.is_none() {
                    ws = Some(w);
                    chosen_domain = d;
                } else {
                    tokio::spawn(async move {
                        w.close().await;
                    });
                }
            }
        }
    }

    match ws {
        Some(w) => {
            if !chosen_domain.is_empty() {
                if crate::balancer::BALANCER.write().update_domain_for_dc(dc, &chosen_domain) {
                    linfo!(" CF домен для DC{} -> {}", dc, chosen_domain);
                }
            }
            Some((w, chosen_domain))
        }
        None => {
            lwarn!(" CF fallback DC{}{}: все CF домены недоступны", dc, m_tag);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// doFallback — порт bridge.do_fallback: cf_worker -> cf -> tcp.
// CF не "съедает" conn при провале: тот же conn уходит в TCP fallback.
// halves передаются дальше только в успешную ветвь: worker-ws и cf-ws
// добываются БЕЗ halves, затем halves уходят в bridge/tcp.
// ---------------------------------------------------------------------------

pub async fn do_fallback<R, W>(
    pools: &ProxyPools,
    conn_read: R,
    conn_write: W,
    relay_init: &[u8],
    label: String,
    dc: i32,
    is_test: bool,
    is_media: bool,
    splitter: Option<MsgSplitter>,
    clt_dec: &TrackedStream,
    clt_enc: &TrackedStream,
    tg_enc: &TrackedStream,
    tg_dec: &TrackedStream,
    cancel_token: CancellationToken,
    proto: u32,
) -> bool
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let m_tag = if is_media { " media" } else { "" };
    let fallback_dst = resolve_fallback_target(dc, is_media, is_test);
    let use_cf = CFPROXY_ENABLED.load(Ordering::Relaxed) && !is_test;
    let worker_domains = CF_WORKER_DOMAINS.read().clone();
    let ws_path = ws_path_for(is_test);
    // Как в оригинале: TCP fallback всегда на 443 (раньше при --no-secure
    // уходил на 80, а DC Telegram там отвечают не везде).
    let secure_port = 443;
    let use_worker = !worker_domains.is_empty() && !fallback_dst.is_empty() && !is_test;

    // Шаг 1: worker-ws (без halves) — порт _cfproxy_worker_fallback.
    if use_worker {
        let pooled = pools
            .cf_worker
            .get(dc, fallback_dst.clone(), worker_domains.clone())
            .await;
        let worker_ws = if let Some((ws, worker_domain)) = pooled {
            linfo!(
                "[{}] DC{}{} -> CF worker pool hit via {} for {}",
                label, dc, m_tag, worker_domain, fallback_dst
            );
            Some(ws)
        } else {
            // Оригинал 1.12.0: один общий connect_one с переключением TLS/HTTP
            // и паузой для упавших воркеров (report_failure).
            linfo!(
                "[{}] DC{}{} -> trying CF worker for {}",
                label, dc, m_tag, fallback_dst
            );
            match pools
                .cf_worker
                .connect_one(worker_domains.clone(), fallback_dst.clone(), dc, 10.0)
                .await
            {
                Some((ws, worker_domain)) => {
                    linfo!(
                        "[{}] DC{}{} -> CF worker {} for {}",
                        label, dc, m_tag, worker_domain, fallback_dst
                    );
                    Some(ws)
                }
                None => None,
            }
        };
        if let Some(ws) = worker_ws {
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            if ws.send(relay_init).await.is_ok() {
                bridge_ws(
                    conn_read,
                    conn_write,
                    ws,
                    label,
                    dc,
                    is_media,
                    None, // оригинал: splitter=None для worker
                    clt_dec.clone_state(),
                    clt_enc.clone_state(),
                    tg_enc.clone_state(),
                    tg_dec.clone_state(),
                cancel_token,
                )
                .await;
                return true;
            }
            ws.close().await;
            // send failed — падаем сквозь к CF/TCP на тех же halves.
        }
    }

    // Шаг 2a: медиа через CF по HTTP/2 (оригинал: cf_h2, 48954ff).
    // Если H2 не поднялся — halves не тронуты, идём в обычный CF WS.
    // Оригинал 1.12.0: H2 работает поверх TLS, поэтому только когда TLS
    // к Cloudflare сейчас проходит не хуже обычного HTTP.
    if use_cf && is_media && crate::cf_h2::h2_enabled() && crate::cf_tls::prefers_tls() {
        if let Some(ch) = crate::cf_h2::CF_H2_POOL.open(dc, &label).await {
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            crate::cf_h2::bridge_h2(
                conn_read,
                conn_write,
                ch,
                clt_dec.clone_state(),
                clt_enc.clone_state(),
                proto,
                cancel_token,
            )
            .await;
            return true;
        }
    }

    // Шаг 2: cf-ws (без halves).
    if use_cf {
        if let Some((ws, _chosen_domain)) =
            cfproxy_acquire_ws(dc, is_media, ws_path, &cancel_token).await
        {
            STATS.connections_cfproxy.fetch_add(1, Ordering::Relaxed);
            linfo!(" DC{}{} подключен через CF", dc, m_tag);

            if ws.send(relay_init).await.is_ok() {
                bridge_ws(
                    conn_read,
                    conn_write,
                    ws,
                    label,
                    dc,
                    is_media,
                    splitter,
                    clt_dec.clone_state(),
                    clt_enc.clone_state(),
                    tg_enc.clone_state(),
                    tg_dec.clone_state(),
                    cancel_token,
                )
                .await;
                return true;
            }
            ws.close().await;
            // CF умер сразу после хендшейка — пробуем TCP на том же conn.
        }
        // CF не дал ws — halves НЕ тронуты, идём в TCP fallback ниже.
    }

    // Шаг 3: tcp.
    if !fallback_dst.is_empty() {
        linfo!(
            "[{}] DC{}{} -> TCP fallback to {}:{}",
            label, dc, m_tag, fallback_dst, secure_port
        );
        return tcp_fallback(
            conn_read,
            conn_write,
            &fallback_dst,
            secure_port,
            relay_init,
            label,
            (
                clt_dec.clone_state(),
                clt_enc.clone_state(),
                tg_enc.clone_state(),
                tg_dec.clone_state(),
            ),
            cancel_token,
        )
        .await;
    }

    false
}

// ---------------------------------------------------------------------------
// Client serving — порт tg_ws_proxy._handle_client (dd + ee/FakeTLS).
// ---------------------------------------------------------------------------

async fn read_proxy_protocol_line(conn: &mut TcpStream) -> Option<String> {
    let mut line = Vec::with_capacity(108);
    let mut byte = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = conn.read(&mut byte).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if line.len() > 108 {
                break;
            }
        }
        Ok::<(), ()>(())
    })
    .await;
    match res {
        Ok(Ok(())) => Some(String::from_utf8_lossy(&line).to_string()),
        _ => None,
    }
}

/// Сколько секунд после подключения следить, не ушёл ли Telegram,
/// пока мы ещё дозваниваемся до Telegram/Cloudflare.
const CLIENT_SETUP_WATCH: Duration = Duration::from_secs(25);

/// Порт client_setup из оригинала (13d764f «Socket occupation fix»):
/// Telegram часто бросает соединение, не дождавшись ответа (переключил
/// сеть, открыл другое). Раньше мы всё равно дозванивались до CF/worker/TCP
/// и держали сокеты зря. Теперь, если клиент закрыл соединение в первые
/// [CLIENT_SETUP_WATCH] секунд, `gone` срабатывает и подключение
/// отменяется. Слежение событийное (epoll RDHUP), без опроса — батарею не ест.
#[cfg(unix)]
fn spawn_client_watch(conn: &TcpStream, gone: CancellationToken, stop: CancellationToken) {
    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;
    let dup = match socket2::SockRef::from(conn).try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    tokio::spawn(async move {
        let afd = match AsyncFd::with_interest(dup, Interest::READABLE) {
            Ok(a) => a,
            Err(_) => return,
        };
        let deadline = tokio::time::sleep(CLIENT_SETUP_WATCH);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = &mut deadline => return,
                r = afd.readable() => {
                    let mut guard = match r {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if guard.ready().is_read_closed() {
                        gone.cancel();
                        return;
                    }
                    guard.clear_ready();
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_client_watch(_conn: &TcpStream, _gone: CancellationToken, _stop: CancellationToken) {}

pub async fn handle_client(
    pools: Arc<ProxyPools>,
    conn: TcpStream,
    cancel_token: CancellationToken,
) {
    let gone = CancellationToken::new();
    let watch_stop = CancellationToken::new();
    spawn_client_watch(&conn, gone.clone(), watch_stop.clone());
    let _watch_guard = watch_stop.drop_guard();
    let session = cancel_token.clone();
    tokio::select! {
        _ = handle_client_inner(pools, conn, cancel_token) => {}
        _ = gone.cancelled() => {
            session.cancel();
            STATS.client_gone_during_setup.fetch_add(1, Ordering::Relaxed);
            ldebug!("клиент закрыл соединение до готовности маршрута — подключение отменено");
        }
    }
}

async fn handle_client_inner(
    pools: Arc<ProxyPools>,
    mut conn: TcpStream,
    cancel_token: CancellationToken,
) {
    STATS.connections_total.fetch_add(1, Ordering::Relaxed);
    STATS.connections_active.fetch_add(1, Ordering::Relaxed);
    struct ActiveGuard;
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            if STATS.connections_active.load(Ordering::Relaxed) > 0 {
                STATS.connections_active.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    let _guard = ActiveGuard;

    let peer = conn
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut label = peer;

    let _ = conn.set_nodelay(true);

    let current_secret = PROXY_SECRET.read().clone();
    let secret_bytes = hex::decode(&current_secret).unwrap_or_default();

    // PROXY protocol (proxy_config.proxy_protocol в оригинале).
    if PROXY_PROTOCOL.load(Ordering::Relaxed) {
        match read_proxy_protocol_line(&mut conn).await {
            Some(line) => {
                let text = line.trim().to_string();
                if text.starts_with("PROXY ") {
                    let parts: Vec<&str> = text.split_whitespace().collect();
                    if parts.len() >= 6 {
                        label = format!("{}:{}", parts[2], parts[4]);
                    }
                    ldebug!("[{}] PROXY protocol: {}", label, text);
                } else {
                    ldebug!("[{}] expected PROXY header, got: {:?}", label, &text[..text.len().min(60)]);
                }
            }
            None => {
                ldebug!("[{}] disconnected during PROXY header", label);
                return;
            }
        }
    }

    // FakeTLS (ee-secret): первый байт решает всё — как _read_client_init.
    let masking = FAKE_TLS_DOMAIN.read().clone();
    if !masking.is_empty() {
        let mut first = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut first)).await
        {
            Ok(Ok(_)) => {}
            _ => {
                ldebug!("[{}] client disconnected before handshake", label);
                return;
            }
        }
        if first[0] == faketls::TLS_RECORD_HANDSHAKE {
            match faketls::server_handshake(conn, first[0], &secret_bytes, &masking, &label).await
            {
                Some(plain) => {
                    serve_core(
                        &pools,
                        plain.read,
                        plain.write,
                        label,
                        secret_bytes,
                        cancel_token,
                    )
                    .await;
                }
                None => {}
            }
            return;
        } else {
            ldebug!("[{}] non-TLS byte 0x{:02X} -> HTTP redirect", label, first[0]);
            let redirect = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                masking
            );
            let _ = conn.write_all(redirect.as_bytes()).await;
            return;
        }
    }

    let (conn_read, conn_write) = tokio::io::split(conn);
    serve_core(
        &pools,
        conn_read,
        conn_write,
        label,
        secret_bytes,
        cancel_token,
    )
    .await;
}

/// Ядро обслуживания соединения: 64-байтный handshake → маршрут → bridge.
/// Generic над транспортом (TcpStream-halves или FakeTLS-duplex-halves).
async fn serve_core<R, W>(
    pools: &ProxyPools,
    mut conn_read: R,
    mut conn_write: W,
    label: String,
    secret_bytes: Vec<u8>,
    cancel_token: CancellationToken,
) where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // 64-байтный handshake
    let mut handshake = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(10), conn_read.read_exact(&mut handshake)).await
    {
        Ok(Ok(_)) => {}
        _ => {
            ldebug!("[{}] client disconnected before handshake", label);
            return;
        }
    }

    if is_http_transport(&handshake) {
        STATS.connections_http_reject.fetch_add(1, Ordering::Relaxed);
        let _ = conn_write
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            .await;
        let _ = conn_write.shutdown().await;
        return;
    }

    // _try_handshake: key = SHA256(prekey + secret).
    let clt_dec_prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let clt_dec_iv = &handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let mut hash_dec = Sha256::new();
    hash_dec.update(clt_dec_prekey);
    hash_dec.update(&secret_bytes);
    let mut clt_decryptor = new_aes_ctr(&hash_dec.finalize(), clt_dec_iv);

    let mut decrypted = handshake;
    clt_decryptor.xor(&mut decrypted);

    let proto_tag = &decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4];
    let proto = LittleEndian::read_u32(proto_tag);
    if !valid_proto(proto) {
        STATS.connections_bad.fetch_add(1, Ordering::Relaxed);
        lwarn!("[{}] bad handshake (wrong secret or proto)", label);
        // Оригинал (#1517): дочитываем немного данных (до 64 КБ / 10 с), а не
        // рвём соединение сразу. Telegram со старым ключом тогда не долбит
        // прокси новыми подключениями в бесконечном цикле.
        let _ = tokio::time::timeout(BAD_HANDSHAKE_DRAIN_TIMEOUT, async {
            let mut buf = [0u8; 4096];
            let mut remaining = BAD_HANDSHAKE_DRAIN_LIMIT;
            while remaining > 0 {
                let n = match conn_read.read(&mut buf[..remaining.min(4096)]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                remaining -= n;
            }
        })
        .await;
        let _ = conn_write.shutdown().await;
        return;
    }

    let dc_raw = LittleEndian::read_u16(&decrypted[DC_IDX_POS..DC_IDX_POS + 2]) as i16;
    let mut dc = dc_raw as i32;
    if dc < 0 {
        dc = -dc;
    }
    let is_media = dc_raw < 0;

    // Test DC: proxy_config.force_test_dc или dc >= 10000.
    let mut is_test_dc = FORCE_TEST_DC.load(Ordering::Relaxed) || dc >= 10000;
    if dc >= 10000 {
        linfo!("[{}] test DC{} -> DC{}", label, dc, dc - 10000);
        dc -= 10000;
    }
    // force_test_dc тянет весь трафик на тестовые IP/путь.
    if FORCE_TEST_DC.load(Ordering::Relaxed) {
        is_test_dc = true;
    }
    let m_tag = if is_media { " media" } else { "" };

    let proto_int = proto; // u32 tag; MsgSplitter маппит через proto_tag_to_type
    let dc_idx = if is_media { -dc } else { dc };

    ldebug!(
        "[{}] handshake ok: DC{}{} proto=0x{:08X}{}",
        label,
        dc,
        m_tag,
        proto_int,
        if is_test_dc { " test" } else { "" }
    );

    // relayInit генерация (1-в-1 c Go + RESERVED из utils.py).
    let mut relay_init = [0u8; 64];
    loop {
        rand::thread_rng().fill_bytes(&mut relay_init);
        if relay_init[0] == RESERVED_FIRST_BYTE {
            continue;
        }
        if is_reserved_start(&relay_init[..4]) {
            continue;
        }
        if relay_init[4] == 0 && relay_init[5] == 0 && relay_init[6] == 0 && relay_init[7] == 0 {
            continue;
        }
        break;
    }

    let mut tg_dec_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        tg_dec_prekey_and_iv[i] = relay_init[8 + 47 - i];
    }

    let mut tg_encryptor = new_aes_ctr(&relay_init[8..40], &relay_init[40..56]);
    let tg_decryptor = new_aes_ctr(&tg_dec_prekey_and_iv[..32], &tg_dec_prekey_and_iv[32..]);

    let mut dc_bytes = [0u8; 2];
    LittleEndian::write_u16(&mut dc_bytes, dc_idx as u16);

    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(proto_tag);
    tail_plain[4..6].copy_from_slice(&dc_bytes);
    rand::thread_rng().fill_bytes(&mut tail_plain[6..8]);

    let mut encrypted_full = relay_init;
    tg_encryptor.xor(&mut encrypted_full);

    let mut keystream_tail = [0u8; 8];
    for i in 0..8 {
        keystream_tail[i] = encrypted_full[56 + i] ^ relay_init[56 + i];
        relay_init[56 + i] = tail_plain[i] ^ keystream_tail[i];
    }

    // clt_encryptor: prekey/iv = reverse(client_dec_prekey_iv), key=SHA256+secret.
    let mut clt_enc_prekey_and_iv = [0u8; 48];
    for i in 0..48 {
        clt_enc_prekey_and_iv[i] = handshake[8 + 47 - i];
    }
    let mut hash_enc = Sha256::new();
    hash_enc.update(&clt_enc_prekey_and_iv[..32]);
    hash_enc.update(&secret_bytes);
    let clt_encryptor = new_aes_ctr(&hash_enc.finalize(), &clt_enc_prekey_and_iv[32..]);

    let dc_key = DcKey::new(dc, is_media, is_test_dc);
    let now = now_monotonic();
    let ws_path = ws_path_for(is_test_dc);

    let target_opt = resolve_configured_target(dc, is_media);
    let dc_configured = target_opt.is_some();
    let target = target_opt.unwrap_or_default();

    let blacklisted = WS_BLACKLIST
        .read()
        .get(&dc_key)
        .map(|until| now < *until)
        .unwrap_or(false);
    let ip_cooldown_active = if target.is_empty() {
        false
    } else {
        IP_FAIL_UNTIL.read().get(&target).map(|until| now < *until).unwrap_or(false)
    };
    let is_any_cf_fallback =
        CFPROXY_ENABLED.load(Ordering::Relaxed) || !CF_WORKER_DOMAINS.read().is_empty();

    // Fallback если DC нет в конфиге, WS в чёрном списке или IP на cooldown —
    // порт ветки из _handle_client оригинала.
    let mut pooled_ws: Option<RawWebSocket> = None;
    let mut use_pooled_direct = false;
    // Прямой путь в этой сети не работает — сразу Cloudflare, а не ожил ли он,
    // изредка проверяем в фоне, не задерживая Telegram.
    let direct_dead = is_any_cf_fallback && !is_test_dc && crate::netstate::direct_is_dead();
    if direct_dead && dc_configured && crate::netstate::take_direct_probe() {
        let (ip, doms) = (target.clone(), ws_domains(dc, is_media));
        tokio::spawn(async move {
            ldebug!("проверка в фоне: не ожил ли прямой путь через {}", ip);
            if let Some(ws) = crate::ws::connect_one_ws(&ip, &doms).await {
                ws.close().await;
            }
        });
    }
    if !dc_configured || blacklisted || direct_dead || (ip_cooldown_active && is_any_cf_fallback) {
        if !dc_configured {
            linfo!("[{}] DC{} not in config -> fallback", label, dc);
        } else if direct_dead {
            ldebug!("[{}] DC{}{} прямой путь отключён -> fallback", label, dc, m_tag);
        } else if blacklisted {
            linfo!("[{}] DC{}{} WS blacklisted -> fallback", label, dc, m_tag);
        } else {
            // Шанс пулу при случайном таймауте: пробуем забрать готовый WS.
            if !is_test_dc {
                let domains = ws_domains(dc, is_media);
                pooled_ws = pools
                    .ws
                    .get(dc, is_media, target.clone(), domains)
                    .await;
            }
            if pooled_ws.is_none() {
                linfo!(
                    "[{}] DC{}{} WS connect to {} was timed out -> fallback",
                    label, dc, m_tag, target
                );
            } else {
                linfo!(
                    "[{}] DC{}{} WS connect to {} was timed out, but pool hit -> using WS",
                    label, dc, m_tag, target
                );
                use_pooled_direct = true;
            }
        }

        if !use_pooled_direct {
            let splitter = MsgSplitter::new(&relay_init, proto_int);
            let ok = do_fallback(
                pools,
                conn_read,
                conn_write,
                &relay_init,
                label.clone(),
                dc,
                is_test_dc,
                is_media,
                splitter,
                &clt_decryptor,
                &clt_encryptor,
                &tg_encryptor,
                &tg_decryptor,
                cancel_token,
                proto_int,
            )
            .await;
            if !ok {
                lwarn!("[{}] DC{}{} no fallback available", label, dc, m_tag);
                note_connection_failure(pools).await;
            } else {
                note_connection_success();
            }
            return;
        }
    }

    let fail_until = DC_FAIL_UNTIL.read().get(&dc_key).copied().unwrap_or(0.0);
    let ws_timeout = if now < fail_until {
        WS_FAIL_TIMEOUT
    } else {
        WS_DIRECT_TIMEOUT
    };

    let domains = ws_domains(dc, is_media);
    // pooled_ws уже может держать WS из cooldown-ветки.
    let mut ws_opt = pooled_ws;
    let mut ws_failed_redirect = false;
    let mut ws_timed_out = false;
    let mut all_redirects = true;

    if ws_opt.is_none() && !is_test_dc {
        ws_opt = pools
            .ws
            .get(dc, is_media, target.clone(), domains.clone())
            .await;
        if ws_opt.is_some() {
            linfo!("[{}] DC{}{} -> pool hit via {}", label, dc, m_tag, target);
        }
    }

    if ws_opt.is_none() {
        for domain in &domains {
            let url = format!("wss://{}{} via {}", domain, ws_path, target);
            linfo!("[{}] DC{}{} -> {}", label, dc, m_tag, url);
            match ws_connect_full_opts(&target, domain, ws_path, ws_timeout, None, None).await {
                Ok(ws) => {
                    crate::netstate::direct_ok();
                    all_redirects = false;
                    ws_opt = Some(ws);
                    break;
                }
                Err(WsError::Handshake(h)) if h.is_redirect() => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    ws_failed_redirect = true;
                    lwarn!(
                        "[{}] DC{}{} got {} from {} -> {}",
                        label,
                        dc,
                        m_tag,
                        h.status_code,
                        domain,
                        if h.location.is_empty() { "?" } else { &h.location }
                    );
                    continue;
                }
                Err(WsError::Handshake(h)) => {
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    all_redirects = false;
                    lwarn!(
                        "[{}] DC{}{} WS handshake: {}",
                        label, dc, m_tag, h.status_line
                    );
                    continue;
                }
                Err(WsError::Timeout) => {
                    crate::netstate::direct_failed();
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    ws_timed_out = true;
                    lwarn!(
                        "[{}] DC{}{} WS connect timed out via {}",
                        label, dc, m_tag, domain
                    );
                    break;
                }
                Err(exc) => {
                    if matches!(exc, WsError::Io(_)) {
                        crate::netstate::direct_failed();
                    }
                    STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                    all_redirects = false;
                    lwarn!(
                        "[{}] DC{}{} WS connect failed: {}",
                        label, dc, m_tag, exc.compact()
                    );
                    continue;
                }
            }
        }
    } else {
        all_redirects = false;
    }

    // WS failed -> fallback (порт оригинала 1-в-1).
    if ws_opt.is_none() {
        if ws_timed_out && !target.is_empty() {
            IP_FAIL_UNTIL
                .write()
                .insert(target.clone(), now + IP_FAIL_COOLDOWN);
            linfo!(
                "[{}] DC{}{} WS connect to {} timed out, cooldown for {}s",
                label, dc, m_tag, target, IP_FAIL_COOLDOWN as i64
            );
        }

        if ws_failed_redirect && all_redirects {
            WS_BLACKLIST.write().insert(dc_key, now_monotonic() + WS_BLACKLIST_TTL);
            lwarn!("[{}] DC{}{} blacklisted for WS (all 302)", label, dc, m_tag);
        } else if ws_failed_redirect {
            DC_FAIL_UNTIL.write().insert(dc_key, now + DC_FAIL_COOLDOWN);
        } else {
            DC_FAIL_UNTIL.write().insert(dc_key, now + DC_FAIL_COOLDOWN);
            linfo!(
                "[{}] DC{}{} WS failed for {}s",
                label, dc, m_tag, DC_FAIL_COOLDOWN as i64
            );
        }

        let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
        let ok = do_fallback(
            pools,
            conn_read,
            conn_write,
            &relay_init,
            label.clone(),
            dc,
            is_test_dc,
            is_media,
            splitter_fb,
            &clt_decryptor,
            &clt_encryptor,
            &tg_encryptor,
            &tg_decryptor,
            cancel_token,
            proto_int,
        )
        .await;
        if ok {
            linfo!("[{}] DC{}{} fallback closed", label, dc, m_tag);
            note_connection_success();
        } else {
            lwarn!("[{}] DC{}{} no fallback available", label, dc, m_tag);
            note_connection_failure(pools).await;
        }
        return;
    }

    if !target.is_empty() {
        IP_FAIL_UNTIL.write().remove(&target);
    }
    pools.ws.report_success(dc, is_media).await;
    STATS.connections_ws.fetch_add(1, Ordering::Relaxed);
    note_connection_success();

    let splitter = MsgSplitter::new(&relay_init, proto_int);
    if splitter.is_some() {
        ldebug!(
            "[{}] MsgSplitter activated for proto 0x{:08X}",
            label, proto_int
        );
    }

    // send direct init (с retry на свежий WS как мобильное улучшение).
    let mut ws = ws_opt.take().unwrap();
    let mut send_ok = ws.send(&relay_init).await.is_ok();
    if send_ok {
        ldebug!(" direct relayInit sent DC{}{}", dc, m_tag);
    } else {
        lwarn!(" direct relayInit write fail DC{}{}: closed", dc, m_tag);
        ws.close().await;

        DC_FAIL_UNTIL.write().insert(dc_key, now + DC_FAIL_COOLDOWN);

        lwarn!(" direct retry fresh ws DC{}{}", dc, m_tag);
        let (retry_ws, retry_failed_redirect, retry_all_redirects) =
            connect_direct_ws(&target, &domains, ws_timeout, ws_path).await;
        match retry_ws {
            None => {
                if retry_failed_redirect && retry_all_redirects {
                    WS_BLACKLIST.write().insert(dc_key, now_monotonic() + WS_BLACKLIST_TTL);
                    lwarn!(" DC{}{} заблокирован (302)", dc, m_tag);
                }
                lwarn!(" direct fallback DC{}{}", dc, m_tag);
                let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
                do_fallback(
                    pools,
                    conn_read,
                    conn_write,
                    &relay_init,
                    label,
                    dc,
                    is_test_dc,
                    is_media,
                    splitter_fb,
                    &clt_decryptor,
                    &clt_encryptor,
                    &tg_encryptor,
                    &tg_decryptor,
                    cancel_token,
                    proto_int,
                )
                .await;
                return;
            }
            Some(rws) => {
                if rws.send(&relay_init).await.is_err() {
                    lwarn!(" direct relayInit write fail DC{}{}: closed", dc, m_tag);
                    rws.close().await;
                    lwarn!(" direct fallback DC{}{}", dc, m_tag);
                    let splitter_fb = MsgSplitter::new(&relay_init, proto_int);
                    do_fallback(
                        pools,
                        conn_read,
                        conn_write,
                        &relay_init,
                        label,
                        dc,
                        is_test_dc,
                        is_media,
                        splitter_fb,
                        &clt_decryptor,
                        &clt_encryptor,
                        &tg_encryptor,
                        &tg_decryptor,
                        cancel_token,
                        proto_int,
                    )
                    .await;
                    return;
                }
                ws = rws;
                send_ok = true;
            }
        }
    }
    let _ = send_ok;

    DC_FAIL_UNTIL.write().remove(&dc_key);
    bridge_ws(
        conn_read,
        conn_write,
        ws,
        label,
        dc,
        is_media,
        splitter,
        clt_decryptor,
        clt_encryptor,
        tg_encryptor,
        tg_decryptor,
        cancel_token,
    )
    .await;
}

// connectDirectWS — прямой перебор доменов (тихий, для retry-пути).
pub async fn connect_direct_ws(
    target: &str,
    domains: &[String],
    timeout: f64,
    ws_path: &str,
) -> (Option<RawWebSocket>, bool, bool) {
    if domains.is_empty() {
        return (None, false, false);
    }
    let mut ws_failed_redirect = false;
    let mut all_redirects = true;

    for dom in domains {
        match ws_connect_full_opts(target, dom, ws_path, timeout, None, None).await {
            Ok(ws) => return (Some(ws), ws_failed_redirect, false),
            Err(WsError::Handshake(h)) => {
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                if h.is_redirect() {
                    ws_failed_redirect = true;
                } else {
                    all_redirects = false;
                }
            }
            Err(WsError::Timeout) => {
                // Как в оригинале: таймаут прерывает перебор, all_redirects не трогаем.
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                break;
            }
            Err(_) => {
                STATS.ws_errors.fetch_add(1, Ordering::Relaxed);
                all_redirects = false;
            }
        }
    }
    (None, ws_failed_redirect, all_redirects)
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub async fn run_proxy(
    pools: Arc<ProxyPools>,
    host: String,
    port: u16,
    dc_opt_map: HashMap<i32, String>,
    cancel_root: CancellationToken,
    listener: TcpListener,
) -> std::io::Result<()> {
    {
        let mut m = DC_OPT.write();
        *m = dc_opt_map.clone();
    }

    start_cfproxy_refresh();
    reset_tcp_backoff();
    crate::netstate::activate();
    crate::cf_tls::reset();
    // Первые WS_POOL_IDLE_AFTER секунд после старта пул прогрет и пополняется.
    mark_client_activity();

    {
        let p = pools.clone();
        let map = dc_opt_map.clone();
        tokio::spawn(async move {
            p.warmup(&map).await;
        });
    }

    linfo!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    linfo!("  TG WS Proxy запущен");
    linfo!("  Адрес: {}:{}", host, port);
    linfo!("  Target DC IPs:");
    let mut dcs: Vec<i32> = dc_opt_map.keys().copied().collect();
    dcs.sort();
    for dc in dcs {
        if let Some(ip) = dc_opt_map.get(&dc) {
            linfo!("    DC{}: {}", dc, ip);
        }
    }
    if CFPROXY_ENABLED.load(Ordering::Relaxed) {
        linfo!("  CF proxy:      enabled");
    }
    if !CF_WORKER_DOMAINS.read().is_empty() {
        linfo!(
            "  CF worker:     enabled ({})",
            CF_WORKER_DOMAINS.read().join(", ")
        );
    }
    if DISABLE_SECURE.load(Ordering::Relaxed) {
        linfo!("  No secure:     enabled (port 80 for CF proxy/worker)");
    }
    if !FAKE_TLS_DOMAIN.read().is_empty() {
        linfo!("  Fake TLS:      {}", FAKE_TLS_DOMAIN.read().clone());
    }

    let cancel_stats = cancel_root.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = cancel_stats.cancelled() => return,
                _ = interval.tick() => {
                    linfo!(" {}", STATS.summary_ru());
                }
            }
        }
    });

    // Раньше ошибка accept() просто игнорировалась через `continue`: если
    // слушающий сокет ломался, цикл крутился вхолостую, а Telegram больше не
    // мог подключиться до ручного перезапуска. Теперь — пауза и, если ошибки
    // идут подряд, пересоздание сокета (аналог listener watchdog в оригинале).
    let mut listener = listener;
    let mut accept_errors: u32 = 0;
    loop {
        tokio::select! {
            _ = cancel_root.cancelled() => {
                break;
            }
            accept = listener.accept() => {
                match accept {
                    Ok((conn, _)) => {
                        accept_errors = 0;
                        mark_client_activity();
                        let p = pools.clone();
                        let cancel = cancel_root.child_token();
                        tokio::spawn(async move {
                            handle_client(p, conn, cancel).await;
                        });
                    }
                    Err(e) => {
                        accept_errors += 1;
                        if accept_errors == 1 || accept_errors % 20 == 0 {
                            lwarn!("accept error #{}: {}", accept_errors, e);
                        }
                        tokio::select! {
                            _ = cancel_root.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                        }
                        if accept_errors >= 10 {
                            let addr = format!("{}:{}", host, port);
                            drop(listener);
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            loop {
                                match TcpListener::bind(&addr).await {
                                    Ok(l) => {
                                        lwarn!("Listening socket restored on {}", addr);
                                        listener = l;
                                        accept_errors = 0;
                                        break;
                                    }
                                    Err(be) => {
                                        lwarn!("Re-bind {} failed: {}, retry in 2s", addr, be);
                                        tokio::select! {
                                            _ = cancel_root.cancelled() => {
                                                pools.close_all().await;
                                                return Ok(());
                                            }
                                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    drop(listener);
    cancel_root.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    pools.close_all().await;
    Ok(())
}

pub fn parse_cidr_pool(cidrs_str: &str) -> HashMap<i32, String> {
    let mut result = HashMap::new();
    if cidrs_str.trim().is_empty() {
        return result;
    }
    for pair in cidrs_str.split(',') {
        let parts: Vec<&str> = pair.split(':').collect();
        if parts.len() == 2 {
            let dc_raw = parts[0].trim();
            let ip_raw = parts[1].trim();
            if let Ok(dc) = dc_raw.parse::<i32>() {
                if !ip_raw.is_empty() {
                    if let Ok(ip) = ip_raw.parse::<std::net::IpAddr>() {
                        result.insert(dc, ip.to_string());
                    }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod setup_tests {
    use super::*;
    use tokio::net::TcpListener;

    fn handshake_err(code: i32) -> WsError {
        WsError::Handshake(crate::ws::WsHandshakeError {
            status_code: code,
            status_line: format!("HTTP/1.1 {}", code),
            headers: HashMap::new(),
            location: String::new(),
        })
    }

    #[tokio::test]
    async fn client_watch_fires_when_client_leaves() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let gone = CancellationToken::new();
        let stop = CancellationToken::new();
        spawn_client_watch(&server, gone.clone(), stop.clone());
        // Клиент прислал данные и жив — сигнала нет.
        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!gone.is_cancelled());
        // Клиент закрыл соединение, хотя непрочитанные данные остались.
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), gone.cancelled())
            .await
            .expect("watch must notice a closed client");
        drop(server);
    }

    #[tokio::test]
    async fn client_watch_stops_quietly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let gone = CancellationToken::new();
        let stop = CancellationToken::new();
        spawn_client_watch(&server, gone.clone(), stop.clone());
        stop.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(client);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!gone.is_cancelled(), "after stop the watch must not fire");
    }

    #[tokio::test]
    async fn worker_failures_pause_domain_by_kind() {
        let pool = CfWorkerPool::new(CancellationToken::new());
        let doms = vec!["a.workers.dev".to_string(), "b.workers.dev".to_string()];
        // 403 (проверка Cloudflare и т.п.) воркер не выключает.
        pool.report_failure("a.workers.dev", &handshake_err(403)).await;
        assert_eq!(pool.available_domains(doms.clone()).await.len(), 2);
        // 503 и таймаут — пауза.
        pool.report_failure("a.workers.dev", &handshake_err(503)).await;
        let left = pool.available_domains(doms.clone()).await;
        assert_eq!(left, vec!["b.workers.dev".to_string()]);
        pool.report_failure("b.workers.dev", &WsError::Timeout).await;
        assert!(pool.available_domains(doms.clone()).await.is_empty());
        // Все на паузе — пополнение отложено до конца паузы.
        assert!(pool.defer_if_all_workers_paused(2, &doms).await);
        let after = pool.refill_failures.lock().await.get(&2).map(|(_, a)| *a).unwrap();
        assert!(after > now_monotonic() + 30.0);
        // 429 — до полуночи UTC (дольше обычной паузы почти всегда).
        let pool2 = CfWorkerPool::new(CancellationToken::new());
        pool2.report_failure("a.workers.dev", &handshake_err(429)).await;
        let until = *pool2.exhausted_until.lock().await.get("a.workers.dev").unwrap();
        let secs = until - now_monotonic();
        assert!(secs > 0.0 && secs <= 86400.0);
        pool.reset().await;
        assert_eq!(pool.available_domains(doms).await.len(), 2);
    }
}
