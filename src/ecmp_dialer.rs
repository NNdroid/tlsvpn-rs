use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

pub const ECMP_MODE_HYBRID: &str = "hybrid";
pub const ECMP_MODE_RACE: &str = "race";
pub const ECMP_MODE_POOL: &str = "pool";

pub const ECMP_DEFAULT_PORT_MIN: i32 = 32768;
pub const ECMP_DEFAULT_PORT_MAX: i32 = 60999;
pub const ECMP_DEFAULT_RACE_COUNT: i32 = 4;
pub const ECMP_DEFAULT_POOL_SIZE: i32 = 16;
pub const ECMP_DEFAULT_PROBE_TIMEOUT_MS: i32 = 500;
pub const ECMP_DEFAULT_PROBE_INTERVAL_MS: i32 = 250;
pub const ECMP_DEFAULT_MAX_CONCURRENCY: i32 = 2;
pub const ECMP_DEFAULT_COOLDOWN_SEC: i32 = 125;
pub const ECMP_DEFAULT_QUALITY_TTL_MIN: i32 = 60;
pub const ECMP_DEFAULT_AUTO_REDIAL_RATIO: f64 = 1.5;
pub const ECMP_DEFAULT_AUTO_REDIAL_MIN_EXCESS_MS: i32 = 5;
pub const ECMP_DEFAULT_AUTO_REDIAL_HOLD_SEC: i32 = 30;
pub const ECMP_DEFAULT_AUTO_REDIAL_COOLDOWN_SEC: i32 = 180;

const ECMP_MAX_TARGET_SAMPLES: usize = 64;
const ECMP_MAX_CONTROL_SAMPLES: usize = 32;
const ECMP_MAX_POOL_ATTEMPTS: usize = 3;

/// Client-side ECMP source-port dialing and optional degraded-connection
/// auto-redial configuration. Matches Go `ECMPConfig` field-for-field.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct EcmpConfig {
    pub enabled: bool,
    pub mode: String,
    pub port_min: i32,
    pub port_max: i32,
    pub race_count: i32,
    pub pool_size: i32,
    pub probe_timeout_ms: i32,
    pub probe_interval_ms: i32,
    pub max_concurrency: i32,
    pub cooldown_sec: i32,
    pub quality_ttl_min: i32,
    pub min_gain_us: i32,
    pub auto_redial: bool,
    pub auto_redial_ratio: f64,
    pub auto_redial_min_excess_ms: i32,
    pub auto_redial_hold_sec: i32,
    pub auto_redial_cooldown_sec: i32,
}

impl Default for EcmpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ECMP_MODE_HYBRID.into(),
            port_min: ECMP_DEFAULT_PORT_MIN,
            port_max: ECMP_DEFAULT_PORT_MAX,
            race_count: ECMP_DEFAULT_RACE_COUNT,
            pool_size: ECMP_DEFAULT_POOL_SIZE,
            probe_timeout_ms: ECMP_DEFAULT_PROBE_TIMEOUT_MS,
            probe_interval_ms: ECMP_DEFAULT_PROBE_INTERVAL_MS,
            max_concurrency: ECMP_DEFAULT_MAX_CONCURRENCY,
            cooldown_sec: ECMP_DEFAULT_COOLDOWN_SEC,
            quality_ttl_min: ECMP_DEFAULT_QUALITY_TTL_MIN,
            min_gain_us: 0,
            auto_redial: false,
            auto_redial_ratio: ECMP_DEFAULT_AUTO_REDIAL_RATIO,
            auto_redial_min_excess_ms: ECMP_DEFAULT_AUTO_REDIAL_MIN_EXCESS_MS,
            auto_redial_hold_sec: ECMP_DEFAULT_AUTO_REDIAL_HOLD_SEC,
            auto_redial_cooldown_sec: ECMP_DEFAULT_AUTO_REDIAL_COOLDOWN_SEC,
        }
    }
}

impl EcmpConfig {
    pub fn apply_defaults(&mut self) {
        if self.mode.is_empty() {
            self.mode = ECMP_MODE_HYBRID.into();
        }
        if self.port_min == 0 {
            self.port_min = ECMP_DEFAULT_PORT_MIN;
        }
        if self.port_max == 0 {
            self.port_max = ECMP_DEFAULT_PORT_MAX;
        }
        if self.race_count == 0 {
            self.race_count = ECMP_DEFAULT_RACE_COUNT;
        }
        if self.pool_size == 0 {
            self.pool_size = ECMP_DEFAULT_POOL_SIZE;
        }
        if self.probe_timeout_ms == 0 {
            self.probe_timeout_ms = ECMP_DEFAULT_PROBE_TIMEOUT_MS;
        }
        if self.probe_interval_ms == 0 {
            self.probe_interval_ms = ECMP_DEFAULT_PROBE_INTERVAL_MS;
        }
        if self.max_concurrency == 0 {
            self.max_concurrency = ECMP_DEFAULT_MAX_CONCURRENCY;
        }
        if self.cooldown_sec == 0 {
            self.cooldown_sec = ECMP_DEFAULT_COOLDOWN_SEC;
        }
        if self.quality_ttl_min == 0 {
            self.quality_ttl_min = ECMP_DEFAULT_QUALITY_TTL_MIN;
        }
        if self.auto_redial_ratio == 0.0 {
            self.auto_redial_ratio = ECMP_DEFAULT_AUTO_REDIAL_RATIO;
        }
        if self.auto_redial_min_excess_ms == 0 {
            self.auto_redial_min_excess_ms = ECMP_DEFAULT_AUTO_REDIAL_MIN_EXCESS_MS;
        }
        if self.auto_redial_hold_sec == 0 {
            self.auto_redial_hold_sec = ECMP_DEFAULT_AUTO_REDIAL_HOLD_SEC;
        }
        if self.auto_redial_cooldown_sec == 0 {
            self.auto_redial_cooldown_sec = ECMP_DEFAULT_AUTO_REDIAL_COOLDOWN_SEC;
        }
    }

    pub fn validate(&self, conns: i32) -> Result<(), String> {
        let mut cfg = self.clone();
        cfg.apply_defaults();
        match cfg.mode.as_str() {
            ECMP_MODE_HYBRID | ECMP_MODE_RACE | ECMP_MODE_POOL => {}
            other => {
                return Err(format!(
                    "invalid client.ecmp.mode {:?} (want hybrid, race or pool)",
                    other
                ));
            }
        }
        if !(1024..=65535).contains(&cfg.port_min) {
            return Err(format!(
                "client.ecmp.port_min {} must be in [1024, 65535]",
                cfg.port_min
            ));
        }
        if !(1024..=65535).contains(&cfg.port_max) {
            return Err(format!(
                "client.ecmp.port_max {} must be in [1024, 65535]",
                cfg.port_max
            ));
        }
        if cfg.port_min > cfg.port_max {
            return Err(format!(
                "client.ecmp.port_min {} must be <= port_max {}",
                cfg.port_min, cfg.port_max
            ));
        }
        if !(1..=16).contains(&cfg.race_count) {
            return Err(format!(
                "client.ecmp.race_count {} must be in [1, 16]",
                cfg.race_count
            ));
        }
        if !(1..=256).contains(&cfg.pool_size) {
            return Err(format!(
                "client.ecmp.pool_size {} must be in [1, 256]",
                cfg.pool_size
            ));
        }
        if !(50..=10_000).contains(&cfg.probe_timeout_ms) {
            return Err(format!(
                "client.ecmp.probe_timeout_ms {} must be in [50, 10000]",
                cfg.probe_timeout_ms
            ));
        }
        if !(50..=60_000).contains(&cfg.probe_interval_ms) {
            return Err(format!(
                "client.ecmp.probe_interval_ms {} must be in [50, 60000]",
                cfg.probe_interval_ms
            ));
        }
        if !(1..=8).contains(&cfg.max_concurrency) {
            return Err(format!(
                "client.ecmp.max_concurrency {} must be in [1, 8]",
                cfg.max_concurrency
            ));
        }
        if !(1..=3600).contains(&cfg.cooldown_sec) {
            return Err(format!(
                "client.ecmp.cooldown_sec {} must be in [1, 3600]",
                cfg.cooldown_sec
            ));
        }
        if !(1..=1440).contains(&cfg.quality_ttl_min) {
            return Err(format!(
                "client.ecmp.quality_ttl_min {} must be in [1, 1440]",
                cfg.quality_ttl_min
            ));
        }
        if !(0..=5_000_000).contains(&cfg.min_gain_us) {
            return Err(format!(
                "client.ecmp.min_gain_us {} must be in [0, 5000000]",
                cfg.min_gain_us
            ));
        }
        if !(1.05..=20.0).contains(&cfg.auto_redial_ratio) {
            return Err(format!(
                "client.ecmp.auto_redial_ratio {:.2} must be in [1.05, 20.0]",
                cfg.auto_redial_ratio
            ));
        }
        if !(1..=5000).contains(&cfg.auto_redial_min_excess_ms) {
            return Err(format!(
                "client.ecmp.auto_redial_min_excess_ms {} must be in [1, 5000]",
                cfg.auto_redial_min_excess_ms
            ));
        }
        if !(5..=3600).contains(&cfg.auto_redial_hold_sec) {
            return Err(format!(
                "client.ecmp.auto_redial_hold_sec {} must be in [5, 3600]",
                cfg.auto_redial_hold_sec
            ));
        }
        if !(10..=86400).contains(&cfg.auto_redial_cooldown_sec) {
            return Err(format!(
                "client.ecmp.auto_redial_cooldown_sec {} must be in [10, 86400]",
                cfg.auto_redial_cooldown_sec
            ));
        }
        if cfg.enabled {
            let need = conns.max(cfg.race_count);
            let span = cfg.port_max - cfg.port_min + 1;
            if span < need {
                return Err(format!(
                    "client.ecmp port range [{}, {}] (span {}) must cover at least {} ports",
                    cfg.port_min, cfg.port_max, span, need
                ));
            }
        }
        Ok(())
    }

    pub fn is_non_default(&self) -> bool {
        let mut norm = self.clone();
        norm.apply_defaults();
        norm.enabled
            || norm.auto_redial
            || norm.mode != ECMP_MODE_HYBRID
            || norm.port_min != ECMP_DEFAULT_PORT_MIN
            || norm.port_max != ECMP_DEFAULT_PORT_MAX
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct EcmpSnapshot {
    pub enabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bypassed_reason: String,
    pub pool_size: usize,
    pub in_use_ports: usize,
    pub cooldown_ports: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub target_median_us: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub control_median_us: u64,
    pub pool_hits: u64,
    pub race_wins: u64,
    pub fallbacks: u64,
    pub probes: u64,
    pub probe_errors: u64,
    pub auto_redials: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

pub struct EcmpDialResult {
    pub stream: TcpStream,
    pub local_addr: String,
    pub src_port: u16,
    pub source: &'static str, // "pool" | "race" | "fallback" | "off"
    pub probe_rtt_us: u64,
}

#[derive(Clone, Default)]
struct PortEntry {
    port: u16,
    in_use: bool,
    cooldown_until: Option<Instant>,
    last_rtt_us: u64,
    qualified: bool,
    qualified_at: Option<Instant>,
    failures: u32,
}

#[derive(Default)]
struct TargetState {
    ports: HashMap<u16, PortEntry>,
    target_samples: Vec<u64>,
    control_samples: Vec<u64>,
    probe_seq: u64,
    backoff_level: u32,
    next_probe_at: Option<Instant>,
}

type DialFn = Arc<dyn Fn(&str, Option<u16>, Option<Duration>) -> std::io::Result<TcpStream> + Send + Sync>;

pub struct EcmpDialer {
    pub cfg: EcmpConfig,
    socks5_bypassed: bool,
    dial_fn: DialFn,
    rng_state: AtomicU64,
    targets: Mutex<HashMap<String, TargetState>>,
    pool_hits: AtomicU64,
    race_wins: AtomicU64,
    fallbacks: AtomicU64,
    probes: AtomicU64,
    probe_errors: AtomicU64,
    auto_redials: AtomicU64,
}

fn append_bounded_sample(buf: &mut Vec<u64>, v: u64, limit: usize) {
    if v == 0 {
        return;
    }
    if buf.len() >= limit {
        buf.remove(0);
    }
    buf.push(v);
}

fn median_u64(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut tmp = samples.to_vec();
    tmp.sort_unstable();
    let n = tmp.len();
    if n % 2 == 1 {
        tmp[n / 2]
    } else {
        (tmp[n / 2 - 1] + tmp[n / 2]) / 2
    }
}

fn local_addr_and_port(stream: &TcpStream) -> (String, u16) {
    match stream.local_addr() {
        Ok(addr) => (addr.to_string(), addr.port()),
        Err(_) => (String::new(), 0),
    }
}

impl EcmpDialer {
    pub fn new(mut cfg: EcmpConfig, fwmark: i32, socks5_enabled: bool) -> Arc<Self> {
        cfg.apply_defaults();
        let dial_fn: DialFn = Arc::new(move |target: &str, src_port: Option<u16>, timeout: Option<Duration>| {
            let (host, port) = crate::socks5::split_host_port(target);
            crate::net::dial_with_mark_from(&host, port, fwmark, src_port, timeout)
        });
        Self::with_dial_fn(cfg, socks5_enabled, dial_fn)
    }

    pub fn with_dial_fn(mut cfg: EcmpConfig, socks5_enabled: bool, dial_fn: DialFn) -> Arc<Self> {
        cfg.apply_defaults();
        let mut seed = [0u8; 8];
        let _ = getrandom::getrandom(&mut seed);
        let init_seed = u64::from_le_bytes(seed) | 1;
        Arc::new(Self {
            cfg,
            socks5_bypassed: socks5_enabled,
            dial_fn,
            rng_state: AtomicU64::new(init_seed),
            targets: Mutex::new(HashMap::new()),
            pool_hits: AtomicU64::new(0),
            race_wins: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
            probes: AtomicU64::new(0),
            probe_errors: AtomicU64::new(0),
            auto_redials: AtomicU64::new(0),
        })
    }

    pub fn active(&self) -> bool {
        self.cfg.enabled && !self.socks5_bypassed
    }

    fn next_rand_usize(&self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        // Lock-free xorshift64* for random port candidate selection.
        let mut x = self.rng_state.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state.store(x, Ordering::Relaxed);
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) as usize) % upper
    }

    fn soft_refresh_ttl(&self) -> Duration {
        Duration::from_secs(self.cfg.quality_ttl_min.max(1) as u64 * 45)
    }

    fn hard_ttl(&self) -> Duration {
        Duration::from_secs(self.cfg.quality_ttl_min.max(1) as u64 * 60)
    }

    fn cooldown_dur(&self) -> Duration {
        Duration::from_secs(self.cfg.cooldown_sec.max(1) as u64)
    }

    fn qualifies(&self, st: &TargetState, rtt_us: u64) -> bool {
        if rtt_us == 0 {
            return false;
        }
        let gain = self.cfg.min_gain_us.max(0) as u64;
        let t_med = median_u64(&st.target_samples);
        let c_med = median_u64(&st.control_samples);
        if t_med == 0 && c_med == 0 {
            return true;
        }
        if t_med > 0 && rtt_us > t_med.saturating_sub(gain) {
            return false;
        }
        if c_med > 0 && rtt_us > c_med.saturating_sub(gain) {
            return false;
        }
        true
    }

    fn record_sample(
        &self,
        st: &mut TargetState,
        port: u16,
        rtt_us: u64,
        is_control: bool,
        now: Instant,
    ) {
        if rtt_us == 0 {
            return;
        }
        if is_control {
            append_bounded_sample(&mut st.control_samples, rtt_us, ECMP_MAX_CONTROL_SAMPLES);
        } else {
            append_bounded_sample(&mut st.target_samples, rtt_us, ECMP_MAX_TARGET_SAMPLES);
        }
        if port == 0 {
            return;
        }
        let qualifies = self.qualifies(st, rtt_us);
        let entry = st.ports.entry(port).or_insert(PortEntry {
            port,
            in_use: false,
            cooldown_until: None,
            last_rtt_us: 0,
            qualified: false,
            qualified_at: None,
            failures: 0,
        });
        entry.last_rtt_us = rtt_us;
        if qualifies {
            entry.qualified = true;
            entry.qualified_at = Some(now);
            entry.failures = 0;
        } else {
            entry.qualified = false;
        }
    }

    fn pick_pool_candidates(&self, target: &str, max_n: usize) -> Vec<PortEntry> {
        let now = Instant::now();
        let hard = self.hard_ttl();
        let mut map = self.targets.lock();
        let st = map.entry(target.to_string()).or_default();
        let mut out = Vec::new();
        for e in st.ports.values_mut() {
            if e.in_use || !e.qualified {
                continue;
            }
            if e.cooldown_until.map(|until| now < until).unwrap_or(false) {
                continue;
            }
            if e.qualified_at
                .map(|qa| now.saturating_duration_since(qa) >= hard)
                .unwrap_or(false)
            {
                e.qualified = false;
                continue;
            }
            out.push(e.clone());
        }
        out.sort_by_key(|e| (e.last_rtt_us, e.port));
        out.truncate(max_n);
        for c in &out {
            if let Some(e) = st.ports.get_mut(&c.port) {
                e.in_use = true;
            }
        }
        out
    }

    fn unreserve_unused(&self, target: &str, unused: &[PortEntry]) {
        if unused.is_empty() {
            return;
        }
        let mut map = self.targets.lock();
        if let Some(st) = map.get_mut(target) {
            for c in unused {
                if let Some(e) = st.ports.get_mut(&c.port) {
                    e.in_use = false;
                }
            }
        }
    }

    fn reserve_random_ports(&self, target: &str, count: usize) -> Vec<u16> {
        if count == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let min_p = self.cfg.port_min.max(1024) as u16;
        let max_p = self.cfg.port_max.max(min_p as i32) as u16;
        let span = (max_p - min_p) as usize + 1;

        let mut map = self.targets.lock();
        let st = map.entry(target.to_string()).or_default();
        let mut chosen = Vec::with_capacity(count);
        let mut seen = HashSet::with_capacity(count);
        let mut try_reserve = |port: u16| -> bool {
            if !seen.insert(port) {
                return false;
            }
            let e = st.ports.entry(port).or_insert(PortEntry {
                port,
                in_use: false,
                cooldown_until: None,
                last_rtt_us: 0,
                qualified: false,
                qualified_at: None,
                failures: 0,
            });
            if e.in_use || e.cooldown_until.map(|u| now < u).unwrap_or(false) {
                return false;
            }
            e.in_use = true;
            true
        };
        for _ in 0..(count * 16) {
            if chosen.len() >= count {
                break;
            }
            let p = min_p + self.next_rand_usize(span) as u16;
            if try_reserve(p) {
                chosen.push(p);
            }
        }
        if chosen.len() < count {
            let start = self.next_rand_usize(span);
            for i in 0..span {
                if chosen.len() >= count {
                    break;
                }
                let p = min_p + ((start + i) % span) as u16;
                if try_reserve(p) {
                    chosen.push(p);
                }
            }
        }
        chosen
    }

    pub fn release(&self, target: &str, src_port: u16, failed_fast: bool) {
        if src_port == 0 {
            return;
        }
        let now = Instant::now();
        let until = now + self.cooldown_dur();
        let mut map = self.targets.lock();
        let st = map.entry(target.to_string()).or_default();
        let e = st.ports.entry(src_port).or_insert(PortEntry {
            port: src_port,
            in_use: false,
            cooldown_until: None,
            last_rtt_us: 0,
            qualified: false,
            qualified_at: None,
            failures: 0,
        });
        e.in_use = false;
        e.cooldown_until = Some(until);
        if failed_fast {
            e.qualified = false;
            e.failures = e.failures.saturating_add(1);
        }
    }

    pub fn renew(&self, target: &str, src_port: u16, rtt_us: u64) {
        if !self.active() || src_port == 0 || rtt_us == 0 {
            return;
        }
        let now = Instant::now();
        let mut map = self.targets.lock();
        let st = map.entry(target.to_string()).or_default();
        let qualifies = self.qualifies(st, rtt_us);
        let e = st.ports.entry(src_port).or_insert(PortEntry {
            port: src_port,
            in_use: false,
            cooldown_until: None,
            last_rtt_us: 0,
            qualified: false,
            qualified_at: None,
            failures: 0,
        });
        e.last_rtt_us = rtt_us;
        if qualifies {
            e.qualified = true;
            e.qualified_at = Some(now);
            e.failures = 0;
        }
    }

    pub fn record_auto_redial(&self) {
        self.auto_redials.fetch_add(1, Ordering::Relaxed);
    }

    pub fn target_baseline_us(&self, target: &str) -> u64 {
        if !self.active() {
            return 0;
        }
        let map = self.targets.lock();
        map.get(target)
            .map(|st| median_u64(&st.target_samples))
            .unwrap_or(0)
    }

    pub fn has_better_pool_port(&self, target: &str, current_rtt_us: u64) -> bool {
        if !self.active() || current_rtt_us == 0 {
            return false;
        }
        let now = Instant::now();
        let hard = self.hard_ttl();
        let map = self.targets.lock();
        let Some(st) = map.get(target) else {
            return false;
        };
        st.ports.values().any(|e| {
            !e.in_use
                && e.qualified
                && e.cooldown_until.map(|u| now >= u).unwrap_or(true)
                && e.qualified_at
                    .map(|qa| now.saturating_duration_since(qa) < hard)
                    .unwrap_or(true)
                && e.last_rtt_us > 0
                && e.last_rtt_us < current_rtt_us
        })
    }

    pub fn dial(&self, target: &str) -> std::io::Result<EcmpDialResult> {
        if !self.active() {
            let stream = (self.dial_fn)(target, None, Some(Duration::from_secs(5)))?;
            let (local_addr, src_port) = local_addr_and_port(&stream);
            return Ok(EcmpDialResult {
                stream,
                local_addr,
                src_port,
                source: "off",
                probe_rtt_us: 0,
            });
        }

        // 1. Pool / hybrid: try best vetted source ports first.
        if self.cfg.mode == ECMP_MODE_POOL || self.cfg.mode == ECMP_MODE_HYBRID {
            let cands = self.pick_pool_candidates(target, ECMP_MAX_POOL_ATTEMPTS);
            for (i, c) in cands.iter().enumerate() {
                match (self.dial_fn)(target, Some(c.port), Some(Duration::from_secs(5))) {
                    Ok(stream) => {
                        self.unreserve_unused(target, &cands[i + 1..]);
                        self.pool_hits.fetch_add(1, Ordering::Relaxed);
                        let (local_addr, real_port) = local_addr_and_port(&stream);
                        let src_port = if real_port > 0 { real_port } else { c.port };
                        return Ok(EcmpDialResult {
                            stream,
                            local_addr,
                            src_port,
                            source: "pool",
                            probe_rtt_us: c.last_rtt_us,
                        });
                    }
                    Err(_) => {
                        self.release(target, c.port, true);
                    }
                }
            }
        }

        // 2. Race / hybrid fallback: bounded concurrent dial, keep first connected socket.
        if self.cfg.mode == ECMP_MODE_RACE || self.cfg.mode == ECMP_MODE_HYBRID {
            if let Some(res) = self.dial_race(target) {
                self.race_wins.fetch_add(1, Ordering::Relaxed);
                return Ok(res);
            }
        }

        // 3. Final non-blocking fallback to OS-assigned ephemeral port.
        let stream = (self.dial_fn)(target, None, Some(Duration::from_secs(5)))?;
        self.fallbacks.fetch_add(1, Ordering::Relaxed);
        let (local_addr, src_port) = local_addr_and_port(&stream);
        Ok(EcmpDialResult {
            stream,
            local_addr,
            src_port,
            source: "fallback",
            probe_rtt_us: 0,
        })
    }

    fn dial_race(&self, target: &str) -> Option<EcmpDialResult> {
        let ports = self.reserve_random_ports(target, self.cfg.race_count.max(1) as usize);
        if ports.is_empty() {
            return None;
        }
        let timeout_ms = (self.cfg.probe_timeout_ms.max(50) as u64 * 3).clamp(1500, 5000);
        let timeout = Duration::from_millis(timeout_ms);
        let (tx, rx) = crossbeam_channel::bounded(ports.len());
        let expected = ports.len();
        for port in ports {
            let dial_fn = self.dial_fn.clone();
            let target_owned = target.to_string();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let start = Instant::now();
                let res = dial_fn(&target_owned, Some(port), Some(timeout));
                let rtt_us = (start.elapsed().as_micros() as u64).max(1);
                let _ = tx.send((port, rtt_us, res));
            });
        }
        drop(tx);

        let mut winner: Option<(u16, u64, TcpStream)> = None;
        for _ in 0..expected {
            let Ok((port, rtt_us, res)) = rx.recv() else {
                break;
            };
            match res {
                Ok(stream) if winner.is_none() => {
                    let now = Instant::now();
                    let mut map = self.targets.lock();
                    let st = map.entry(target.to_string()).or_default();
                    self.record_sample(st, port, rtt_us, false, now);
                    winner = Some((port, rtt_us, stream));
                }
                Ok(stream) => {
                    drop(stream);
                    self.release(target, port, false);
                }
                Err(_) => {
                    self.release(target, port, winner.is_none());
                }
            }
        }
        let (port, rtt_us, stream) = winner?;
        let (local_addr, real_port) = local_addr_and_port(&stream);
        let src_port = if real_port > 0 { real_port } else { port };
        Some(EcmpDialResult {
            stream,
            local_addr,
            src_port,
            source: "race",
            probe_rtt_us: rtt_us,
        })
    }

    pub fn target_needs_probe(&self, target: &str) -> Option<bool> {
        if !self.active() {
            return None;
        }
        let now = Instant::now();
        let soft = self.soft_refresh_ttl();
        let hard = self.hard_ttl();
        let mut map = self.targets.lock();
        let st = map.entry(target.to_string()).or_default();
        if st.next_probe_at.map(|at| now < at).unwrap_or(false) {
            return None;
        }
        let mut usable = 0usize;
        let mut needs_refresh = false;
        st.ports.retain(|_, e| {
            if e.qualified
                && e.qualified_at
                    .map(|qa| now.saturating_duration_since(qa) >= hard)
                    .unwrap_or(false)
            {
                e.qualified = false;
            }
            if !e.qualified {
                let cooling = e.cooldown_until.map(|until| now < until).unwrap_or(false);
                return e.in_use || cooling;
            }
            usable += 1;
            if e.qualified_at
                .map(|qa| now.saturating_duration_since(qa) >= soft)
                .unwrap_or(false)
            {
                needs_refresh = true;
            }
            true
        });
        if usable < self.cfg.pool_size.max(1) as usize
            || needs_refresh
            || st.control_samples.is_empty()
        {
            st.probe_seq += 1;
            let is_control = st.control_samples.is_empty() || st.probe_seq % 4 == 0;
            return Some(is_control);
        }
        None
    }

    pub fn probe_once(&self, target: &str, is_control: bool) -> bool {
        if !self.active() {
            return false;
        }
        let ports = self.reserve_random_ports(target, 1);
        let Some(&port) = ports.first() else {
            return false;
        };
        let timeout = Duration::from_millis(self.cfg.probe_timeout_ms.max(50) as u64);
        self.probes.fetch_add(1, Ordering::Relaxed);
        let start = Instant::now();
        let res = (self.dial_fn)(target, Some(port), Some(timeout));
        let rtt_us = (start.elapsed().as_micros() as u64).max(1);
        let now = Instant::now();
        match res {
            Ok(stream) => {
                drop(stream);
                let mut map = self.targets.lock();
                let st = map.entry(target.to_string()).or_default();
                st.backoff_level = 0;
                st.next_probe_at =
                    Some(now + Duration::from_millis(self.cfg.probe_interval_ms.max(50) as u64));
                self.record_sample(st, port, rtt_us, is_control, now);
                drop(map);
                self.release(target, port, false);
                true
            }
            Err(_) => {
                self.probe_errors.fetch_add(1, Ordering::Relaxed);
                let mut map = self.targets.lock();
                let st = map.entry(target.to_string()).or_default();
                st.backoff_level = (st.backoff_level + 1).min(6);
                let gap_ms = (self.cfg.probe_interval_ms.max(50) as u64)
                    .saturating_mul(1u64 << st.backoff_level)
                    .min(30_000);
                st.next_probe_at = Some(now + Duration::from_millis(gap_ms));
                drop(map);
                self.release(target, port, true);
                false
            }
        }
    }

    pub fn snapshot(&self) -> EcmpSnapshot {
        let now = Instant::now();
        let hard = self.hard_ttl();
        let mut snap = EcmpSnapshot {
            enabled: self.cfg.enabled,
            mode: self.cfg.mode.clone(),
            bypassed_reason: if self.cfg.enabled && self.socks5_bypassed {
                "socks5".into()
            } else {
                String::new()
            },
            pool_hits: self.pool_hits.load(Ordering::Relaxed),
            race_wins: self.race_wins.load(Ordering::Relaxed),
            fallbacks: self.fallbacks.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            probe_errors: self.probe_errors.load(Ordering::Relaxed),
            auto_redials: self.auto_redials.load(Ordering::Relaxed),
            ..Default::default()
        };
        let map = self.targets.lock();
        let mut t_meds = Vec::new();
        let mut c_meds = Vec::new();
        for st in map.values() {
            for e in st.ports.values() {
                if e.in_use {
                    snap.in_use_ports += 1;
                }
                if e.cooldown_until.map(|u| now < u).unwrap_or(false) {
                    snap.cooldown_ports += 1;
                }
                if e.qualified
                    && e.qualified_at
                        .map(|qa| now.saturating_duration_since(qa) < hard)
                        .unwrap_or(true)
                {
                    snap.pool_size += 1;
                }
            }
            let tm = median_u64(&st.target_samples);
            if tm > 0 {
                t_meds.push(tm);
            }
            let cm = median_u64(&st.control_samples);
            if cm > 0 {
                c_meds.push(cm);
            }
        }
        snap.target_median_us = median_u64(&t_meds);
        snap.control_median_us = median_u64(&c_meds);
        snap
    }
}

/// Format a SocketAddr-compatible unspecified bind address matching target family.
pub fn unspecified_bind_addr(target: SocketAddr, src_port: u16) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], src_port)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], src_port)),
    }
}

#[derive(Clone, Debug)]
pub struct EcmpConnHealth {
    pub index: usize,
    pub target: String,
    pub rtt_us: u64,
    pub age_sec: u64,
    pub up: bool,
    pub src_port: u16,
}

impl EcmpDialer {
    /// Select at most one persistently degraded connection whose RTT exceeds
    /// both baseline*ratio and baseline+min_excess_us for >= hold_dur.
    pub fn pick_auto_redial_slot(
        &self,
        conns: &[EcmpConnHealth],
        degraded_since: &mut HashMap<usize, Instant>,
        last_redial_at: Option<Instant>,
        now: Instant,
    ) -> Option<usize> {
        if !self.active() || !self.cfg.auto_redial {
            return None;
        }
        let cooldown = Duration::from_secs(self.cfg.auto_redial_cooldown_sec.max(10) as u64);
        if last_redial_at
            .map(|t| now.saturating_duration_since(t) < cooldown)
            .unwrap_or(false)
        {
            return None;
        }
        let min_excess_us = self.cfg.auto_redial_min_excess_ms.max(1) as u64 * 1000;
        let hold_dur = Duration::from_secs(self.cfg.auto_redial_hold_sec.max(5) as u64);

        let mut peer_samples: HashMap<&str, Vec<u64>> = HashMap::new();
        for c in conns {
            if c.up && c.age_sec >= 10 && c.rtt_us > 0 {
                peer_samples
                    .entry(c.target.as_str())
                    .or_default()
                    .push(c.rtt_us);
            }
        }

        let mut best: Option<(usize, u64)> = None;
        for c in conns {
            if !c.up || c.age_sec < 10 || c.rtt_us == 0 {
                degraded_since.remove(&c.index);
                continue;
            }
            let mut baseline = self.target_baseline_us(&c.target);
            if baseline == 0 {
                if let Some(samples) = peer_samples.get(c.target.as_str()) {
                    if samples.len() >= 2 {
                        baseline = median_u64(samples);
                    }
                }
            }
            if baseline == 0 {
                degraded_since.remove(&c.index);
                continue;
            }
            let ratio_limit = (baseline as f64 * self.cfg.auto_redial_ratio) as u64;
            if c.rtt_us <= ratio_limit || c.rtt_us < baseline.saturating_add(min_excess_us) {
                degraded_since.remove(&c.index);
                continue;
            }
            let Some(&since) = degraded_since.get(&c.index) else {
                degraded_since.insert(c.index, now);
                continue;
            };
            if now.saturating_duration_since(since) < hold_dur {
                continue;
            }
            if self.cfg.mode == ECMP_MODE_POOL && !self.has_better_pool_port(&c.target, c.rtt_us) {
                continue;
            }
            let excess = c.rtt_us.saturating_sub(baseline);
            if best.map(|(_, b)| excess > b).unwrap_or(true) {
                best = Some((c.index, excess));
            }
        }
        best.map(|(idx, _)| idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn ecmp_config_defaults_and_validation_match_go() {
        let mut cfg = EcmpConfig::default();
        cfg.apply_defaults();
        assert_eq!(cfg.mode, "hybrid");
        assert_eq!(cfg.port_min, 32768);
        assert_eq!(cfg.port_max, 60999);
        assert_eq!(cfg.cooldown_sec, 125);
        assert!(cfg.validate(4).is_ok());

        cfg.enabled = true;
        cfg.port_min = 40000;
        cfg.port_max = 40001;
        cfg.race_count = 4;
        assert!(cfg.validate(2).unwrap_err().contains("port range"));

        cfg.port_max = 40010;
        cfg.mode = "invalid".into();
        assert!(cfg.validate(2).unwrap_err().contains("mode"));
    }

    #[test]
    fn ecmp_dialer_cooldown_and_uniqueness() {
        let cfg = EcmpConfig {
            enabled: true,
            port_min: 40000,
            port_max: 40003,
            race_count: 2,
            cooldown_sec: 125,
            ..Default::default()
        };
        let d = EcmpDialer::new(cfg, 0, false);
        let p1 = d.reserve_random_ports("127.0.0.1:4000", 2);
        assert_eq!(p1.len(), 2);
        assert_ne!(p1[0], p1[1]);
        let p2 = d.reserve_random_ports("127.0.0.1:4000", 2);
        assert_eq!(p2.len(), 2);
        for p in &p2 {
            assert!(!p1.contains(p));
        }
        assert!(d.reserve_random_ports("127.0.0.1:4000", 1).is_empty());
        // Released port enters 125s cooldown and is not immediately reused.
        d.release("127.0.0.1:4000", p1[0], false);
        assert!(d.reserve_random_ports("127.0.0.1:4000", 1).is_empty());
    }

    #[test]
    fn ecmp_dialer_race_and_pool_hit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((s, _)) = listener.accept() {
                    drop(s);
                }
            }
        });

        let cfg = EcmpConfig {
            enabled: true,
            mode: "hybrid".into(),
            port_min: 41000,
            port_max: 41100,
            race_count: 2,
            pool_size: 4,
            cooldown_sec: 125,
            ..Default::default()
        };
        let dial_fn: DialFn = Arc::new(|target, _src_port, timeout| {
            let addr: SocketAddr = target.parse().unwrap();
            match timeout {
                Some(t) => TcpStream::connect_timeout(&addr, t),
                None => TcpStream::connect(addr),
            }
        });
        let d = EcmpDialer::with_dial_fn(cfg, false, dial_fn);
        let res = d.dial(&addr).unwrap();
        assert_eq!(res.source, "race");
        drop(res.stream);
        assert_eq!(d.snapshot().race_wins, 1);

        // Manually simulate a cooled-down qualified pool port and confirm pool hit.
        {
            let mut map = d.targets.lock();
            let st = map.entry(addr.clone()).or_default();
            st.ports.insert(
                41055,
                PortEntry {
                    port: 41055,
                    in_use: false,
                    cooldown_until: None,
                    last_rtt_us: 1000,
                    qualified: true,
                    qualified_at: Some(Instant::now()),
                    failures: 0,
                },
            );
        }
        let res2 = d.dial(&addr).unwrap();
        assert_eq!(res2.source, "pool");
        assert_eq!(d.snapshot().pool_hits, 1);
        drop(res2.stream);
        let _ = srv.join();
    }

    #[test]
    fn ecmp_dialer_socks5_bypasses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let cfg = EcmpConfig {
            enabled: true,
            ..Default::default()
        };
        let d = EcmpDialer::new(cfg, 0, true);
        assert!(!d.active());
        assert_eq!(d.snapshot().bypassed_reason, "socks5");
        let res = d.dial(&addr).unwrap();
        assert_eq!(res.source, "off");
        drop(res.stream);
        let _ = srv.join();
    }

    #[test]
    fn ecmp_auto_redial_hysteresis_and_cooldown() {
        let t0 = Instant::now();
        let cfg = EcmpConfig {
            enabled: true,
            mode: "hybrid".into(),
            auto_redial: true,
            auto_redial_ratio: 1.5,
            auto_redial_min_excess_ms: 5,
            auto_redial_hold_sec: 30,
            auto_redial_cooldown_sec: 180,
            ..Default::default()
        };
        let d = EcmpDialer::new(cfg, 0, false);
        {
            let mut map = d.targets.lock();
            let st = map.entry("1.2.3.4:4000".into()).or_default();
            st.target_samples = vec![10_000, 10_000, 10_000];
        }
        let conns = vec![
            EcmpConnHealth {
                index: 0,
                target: "1.2.3.4:4000".into(),
                rtt_us: 10_000,
                age_sec: 60,
                up: true,
                src_port: 40001,
            },
            EcmpConnHealth {
                index: 1,
                target: "1.2.3.4:4000".into(),
                rtt_us: 25_000,
                age_sec: 60,
                up: true,
                src_port: 40002,
            },
        ];
        let mut degraded = HashMap::new();
        assert_eq!(d.pick_auto_redial_slot(&conns, &mut degraded, None, t0), None);
        assert_eq!(
            d.pick_auto_redial_slot(&conns, &mut degraded, None, t0 + Duration::from_secs(20)),
            None
        );
        assert_eq!(
            d.pick_auto_redial_slot(&conns, &mut degraded, None, t0 + Duration::from_secs(31)),
            Some(1)
        );
        assert_eq!(
            d.pick_auto_redial_slot(
                &conns,
                &mut degraded,
                Some(t0 + Duration::from_secs(31)),
                t0 + Duration::from_secs(60)
            ),
            None
        );
    }

    #[test]
    fn ecmp_config_json_roundtrip_and_deny_unknown() {
        let raw = r#"{
            "enabled": true,
            "mode": "hybrid",
            "port_min": 32768,
            "port_max": 60999,
            "race_count": 4,
            "pool_size": 16,
            "probe_timeout_ms": 500,
            "probe_interval_ms": 250,
            "max_concurrency": 2,
            "cooldown_sec": 125,
            "quality_ttl_min": 60,
            "min_gain_us": 0,
            "auto_redial": true,
            "auto_redial_ratio": 1.5,
            "auto_redial_min_excess_ms": 5,
            "auto_redial_hold_sec": 30,
            "auto_redial_cooldown_sec": 180
        }"#;
        let parsed: EcmpConfig = serde_json::from_str(raw).unwrap();
        assert!(parsed.validate(4).is_ok());
        assert!(serde_json::from_str::<EcmpConfig>(r#"{"unknown_field": 1}"#).is_err());
    }

    #[test]
    fn ecmp_prunes_expired_and_dead_port_entries() {
        let mut cfg = EcmpConfig::default();
        cfg.enabled = true;
        cfg.mode = "hybrid".into();
        cfg.pool_size = 4;
        cfg.quality_ttl_min = 10;
        cfg.cooldown_sec = 120;
        let d = EcmpDialer::new(cfg, 0, false);
        let t0 = Instant::now();
        {
            let mut map = d.targets.lock();
            let st = map.entry("1.2.3.4:4000".into()).or_default();
            // 1) Dead unqualified port (past cooldown, not in use) -> pruned.
            st.ports.insert(40001, PortEntry {
                cooldown_until: t0.checked_sub(Duration::from_secs(1)),
                ..Default::default()
            });
            // 2) Expired qualified port (past hard_ttl, not in use, not cooling) -> pruned.
            st.ports.insert(40002, PortEntry {
                qualified: true,
                qualified_at: t0.checked_sub(Duration::from_secs(11 * 60)),
                cooldown_until: t0.checked_sub(Duration::from_secs(1)),
                ..Default::default()
            });
            // 3) In-use port -> kept.
            st.ports.insert(40003, PortEntry {
                in_use: true,
                ..Default::default()
            });
            // 4) Cooling port -> kept.
            st.ports.insert(40004, PortEntry {
                cooldown_until: Some(t0 + Duration::from_secs(30)),
                ..Default::default()
            });
            // 5) Fresh qualified port -> kept.
            st.ports.insert(40005, PortEntry {
                qualified: true,
                qualified_at: t0.checked_sub(Duration::from_secs(120)),
                ..Default::default()
            });
        }

        let _ = d.target_needs_probe("1.2.3.4:4000");

        let map = d.targets.lock();
        let st = map.get("1.2.3.4:4000").unwrap();
        assert!(!st.ports.contains_key(&40001), "dead unqualified port 40001 must be pruned");
        assert!(!st.ports.contains_key(&40002), "expired qualified port 40002 must be pruned");
        assert!(st.ports.contains_key(&40003), "in-use port 40003 must be kept");
        assert!(st.ports.contains_key(&40004), "cooling port 40004 must be kept");
        assert!(st.ports.contains_key(&40005), "qualified port 40005 must be kept");
    }
}
