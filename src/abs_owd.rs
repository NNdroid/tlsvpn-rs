//! Calibrated absolute one-way delay measurement frames (negotiated on v7 via
//! handshake flag `abs_owd`). Separate from monotonic 0x08/0x09 frames so RTT,
//! jitter, and loss remain immune to wall-clock steps.

use crate::protocol::{CONTROL_KIND_ABS_OWD_PROBE, CONTROL_KIND_ABS_OWD_REPLY};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const ABS_OWD_WIRE_LEN: usize = 42;
pub const ABS_OWD_OFF_KIND: usize = 0;
pub const ABS_OWD_OFF_FLAGS: usize = 1;
pub const ABS_OWD_OFF_EPOCH: usize = 2;
pub const ABS_OWD_OFF_SEQUENCE: usize = 6;
pub const ABS_OWD_OFF_SEND_WALL_NS: usize = 10;
pub const ABS_OWD_OFF_PEER_RECV_WALL_NS: usize = 18;
pub const ABS_OWD_OFF_PEER_SEND_WALL_NS: usize = 26;
pub const ABS_OWD_OFF_PEER_MAX_ERR_US: usize = 34;
pub const ABS_OWD_OFF_RESERVED: usize = 38;

pub const ABS_OWD_FLAG_PEER_UNSYNCED: u8 = 0x01;

pub const DEFAULT_CLOCK_MAX_ERROR_US: u32 = 5000;
pub const MIN_CLOCK_MAX_ERROR_US: u32 = 100;
pub const MAX_CLOCK_MAX_ERROR_US: u32 = 1_000_000;
pub const ABS_OWD_STALE_AFTER_MS: u64 = 30_000;
const CLOCK_CALIB_CACHE_TTL: Duration = Duration::from_secs(2);

pub const CLOCK_STATE_UNAVAILABLE: &str = "unavailable";
pub const CLOCK_STATE_DISABLED: &str = "disabled";
pub const CLOCK_STATE_PEER_UNSUP: &str = "peer_unsupported";
pub const CLOCK_STATE_UNSUPPORTED_OS: &str = "unsupported_os";
pub const CLOCK_STATE_UNSYNCED: &str = "unsynced";
pub const CLOCK_STATE_ERR_BOUND: &str = "error_bound_exceeded";
pub const CLOCK_STATE_WAITING: &str = "waiting";
pub const CLOCK_STATE_CALIBRATED: &str = "calibrated";

const CODE_UNAVAILABLE: u8 = 0;
const CODE_DISABLED: u8 = 1;
const CODE_PEER_UNSUP: u8 = 2;
const CODE_UNSUPPORTED_OS: u8 = 3;
const CODE_UNSYNCED: u8 = 4;
const CODE_ERR_BOUND: u8 = 5;
const CODE_WAITING: u8 = 6;
const CODE_CALIBRATED: u8 = 7;

fn state_to_code(s: &str) -> u8 {
    match s {
        CLOCK_STATE_DISABLED => CODE_DISABLED,
        CLOCK_STATE_PEER_UNSUP => CODE_PEER_UNSUP,
        CLOCK_STATE_UNSUPPORTED_OS => CODE_UNSUPPORTED_OS,
        CLOCK_STATE_UNSYNCED => CODE_UNSYNCED,
        CLOCK_STATE_ERR_BOUND => CODE_ERR_BOUND,
        CLOCK_STATE_WAITING => CODE_WAITING,
        CLOCK_STATE_CALIBRATED => CODE_CALIBRATED,
        _ => CODE_UNAVAILABLE,
    }
}

fn code_to_state(c: u8) -> &'static str {
    match c {
        CODE_DISABLED => CLOCK_STATE_DISABLED,
        CODE_PEER_UNSUP => CLOCK_STATE_PEER_UNSUP,
        CODE_UNSUPPORTED_OS => CLOCK_STATE_UNSUPPORTED_OS,
        CODE_UNSYNCED => CLOCK_STATE_UNSYNCED,
        CODE_ERR_BOUND => CLOCK_STATE_ERR_BOUND,
        CODE_WAITING => CLOCK_STATE_WAITING,
        CODE_CALIBRATED => CLOCK_STATE_CALIBRATED,
        _ => CLOCK_STATE_UNAVAILABLE,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClockCalibration {
    pub synced: bool,
    pub max_error_us: u64,
    pub est_error_us: u64,
    pub state: &'static str,
    pub source: &'static str,
}

#[cfg(target_os = "linux")]
pub fn read_system_clock_calibration() -> ClockCalibration {
    // Linux adjtimex STA_UNSYNC bit (include/uapi/linux/timex.h).
    const LINUX_STA_UNSYNC: i32 = 0x0040;
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::adjtimex(&mut tx) };
    if rc < 0 {
        return ClockCalibration {
            state: CLOCK_STATE_UNSUPPORTED_OS,
            ..Default::default()
        };
    }
    if (tx.status & LINUX_STA_UNSYNC) != 0 || tx.maxerror < 0 {
        return ClockCalibration {
            state: CLOCK_STATE_UNSYNCED,
            ..Default::default()
        };
    }
    let est = if tx.esterror > 0 {
        tx.esterror as u64
    } else {
        0
    };
    ClockCalibration {
        synced: true,
        max_error_us: tx.maxerror as u64,
        est_error_us: est,
        state: CLOCK_STATE_CALIBRATED,
        source: "adjtimex",
    }
}

#[cfg(not(target_os = "linux"))]
pub fn read_system_clock_calibration() -> ClockCalibration {
    ClockCalibration {
        state: CLOCK_STATE_UNSUPPORTED_OS,
        ..Default::default()
    }
}

struct CachedClockCalibInner {
    at: Option<Instant>,
    calib: ClockCalibration,
}

pub fn get_cached_clock_calibration() -> ClockCalibration {
    static CACHE: OnceLock<Mutex<CachedClockCalibInner>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        Mutex::new(CachedClockCalibInner {
            at: None,
            calib: ClockCalibration {
                state: CLOCK_STATE_UNAVAILABLE,
                ..Default::default()
            },
        })
    });
    let mut guard = cache.lock();
    let now = Instant::now();
    if let Some(prev) = guard.at {
        if now.saturating_duration_since(prev) < CLOCK_CALIB_CACHE_TTL {
            return guard.calib;
        }
    }
    let cal = read_system_clock_calibration();
    guard.at = Some(now);
    guard.calib = cal;
    cal
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbsOwdFrame {
    pub kind: u8,
    pub flags: u8,
    pub epoch: u32,
    pub sequence: u32,
    pub send_wall_ns: u64,
    pub peer_recv_wall_ns: u64,
    pub peer_send_wall_ns: u64,
    pub peer_max_err_us: u32,
}

pub fn append_abs_owd_probe_frame(dst: &mut Vec<u8>, epoch: u32, seq: u32) {
    let start = dst.len();
    dst.resize(start + ABS_OWD_WIRE_LEN, 0);
    dst[start + ABS_OWD_OFF_KIND] = CONTROL_KIND_ABS_OWD_PROBE;
    dst[start + ABS_OWD_OFF_EPOCH..start + ABS_OWD_OFF_EPOCH + 4]
        .copy_from_slice(&epoch.to_be_bytes());
    dst[start + ABS_OWD_OFF_SEQUENCE..start + ABS_OWD_OFF_SEQUENCE + 4]
        .copy_from_slice(&seq.to_be_bytes());
}

pub fn append_abs_owd_reply_frame(
    dst: &mut Vec<u8>,
    flags: u8,
    epoch: u32,
    seq: u32,
    send_wall_ns: u64,
    peer_recv_wall_ns: u64,
    peer_max_err_us: u32,
) {
    let start = dst.len();
    dst.resize(start + ABS_OWD_WIRE_LEN, 0);
    dst[start + ABS_OWD_OFF_KIND] = CONTROL_KIND_ABS_OWD_REPLY;
    dst[start + ABS_OWD_OFF_FLAGS] = flags;
    dst[start + ABS_OWD_OFF_EPOCH..start + ABS_OWD_OFF_EPOCH + 4]
        .copy_from_slice(&epoch.to_be_bytes());
    dst[start + ABS_OWD_OFF_SEQUENCE..start + ABS_OWD_OFF_SEQUENCE + 4]
        .copy_from_slice(&seq.to_be_bytes());
    dst[start + ABS_OWD_OFF_SEND_WALL_NS..start + ABS_OWD_OFF_SEND_WALL_NS + 8]
        .copy_from_slice(&send_wall_ns.to_be_bytes());
    dst[start + ABS_OWD_OFF_PEER_RECV_WALL_NS..start + ABS_OWD_OFF_PEER_RECV_WALL_NS + 8]
        .copy_from_slice(&peer_recv_wall_ns.to_be_bytes());
    dst[start + ABS_OWD_OFF_PEER_MAX_ERR_US..start + ABS_OWD_OFF_PEER_MAX_ERR_US + 4]
        .copy_from_slice(&peer_max_err_us.to_be_bytes());
}

pub fn parse_abs_owd_frame(payload: &[u8]) -> Result<AbsOwdFrame, &'static str> {
    if payload.len() != ABS_OWD_WIRE_LEN {
        return Err("malformed abs_owd frame");
    }
    let kind = payload[ABS_OWD_OFF_KIND];
    let flags = payload[ABS_OWD_OFF_FLAGS];
    if kind != CONTROL_KIND_ABS_OWD_PROBE && kind != CONTROL_KIND_ABS_OWD_REPLY {
        return Err("malformed abs_owd frame");
    }
    if kind == CONTROL_KIND_ABS_OWD_PROBE && flags != 0 {
        return Err("malformed abs_owd frame");
    }
    if kind == CONTROL_KIND_ABS_OWD_REPLY && (flags & !ABS_OWD_FLAG_PEER_UNSYNCED) != 0 {
        return Err("malformed abs_owd frame");
    }
    let reserved = u32::from_be_bytes(
        payload[ABS_OWD_OFF_RESERVED..ABS_OWD_OFF_RESERVED + 4]
            .try_into()
            .unwrap(),
    );
    if reserved != 0 {
        return Err("malformed abs_owd frame");
    }
    let fr = AbsOwdFrame {
        kind,
        flags,
        epoch: u32::from_be_bytes(
            payload[ABS_OWD_OFF_EPOCH..ABS_OWD_OFF_EPOCH + 4]
                .try_into()
                .unwrap(),
        ),
        sequence: u32::from_be_bytes(
            payload[ABS_OWD_OFF_SEQUENCE..ABS_OWD_OFF_SEQUENCE + 4]
                .try_into()
                .unwrap(),
        ),
        send_wall_ns: u64::from_be_bytes(
            payload[ABS_OWD_OFF_SEND_WALL_NS..ABS_OWD_OFF_SEND_WALL_NS + 8]
                .try_into()
                .unwrap(),
        ),
        peer_recv_wall_ns: u64::from_be_bytes(
            payload[ABS_OWD_OFF_PEER_RECV_WALL_NS..ABS_OWD_OFF_PEER_RECV_WALL_NS + 8]
                .try_into()
                .unwrap(),
        ),
        peer_send_wall_ns: u64::from_be_bytes(
            payload[ABS_OWD_OFF_PEER_SEND_WALL_NS..ABS_OWD_OFF_PEER_SEND_WALL_NS + 8]
                .try_into()
                .unwrap(),
        ),
        peer_max_err_us: u32::from_be_bytes(
            payload[ABS_OWD_OFF_PEER_MAX_ERR_US..ABS_OWD_OFF_PEER_MAX_ERR_US + 4]
                .try_into()
                .unwrap(),
        ),
    };
    if fr.epoch == 0 || fr.sequence == 0 || fr.send_wall_ns == 0 {
        return Err("malformed abs_owd frame");
    }
    if kind == CONTROL_KIND_ABS_OWD_PROBE
        && (fr.peer_recv_wall_ns != 0 || fr.peer_send_wall_ns != 0 || fr.peer_max_err_us != 0)
    {
        return Err("malformed abs_owd frame");
    }
    if kind == CONTROL_KIND_ABS_OWD_REPLY {
        if fr.peer_recv_wall_ns == 0 || fr.peer_send_wall_ns == 0 {
            return Err("malformed abs_owd frame");
        }
        if (flags & ABS_OWD_FLAG_PEER_UNSYNCED) != 0 && fr.peer_max_err_us != 0 {
            return Err("malformed abs_owd frame");
        }
    }
    Ok(fr)
}

pub fn is_abs_owd_frame(payload: &[u8]) -> bool {
    parse_abs_owd_frame(payload).is_ok()
}

pub fn patch_abs_owd_send_wall_ts_at(send_buffer: &mut [u8], frame_start: usize, wall_ns: u64) {
    let off = frame_start + 10 + ABS_OWD_OFF_SEND_WALL_NS;
    if off + 8 <= send_buffer.len() {
        send_buffer[off..off + 8].copy_from_slice(&wall_ns.to_be_bytes());
    }
}

pub fn patch_abs_owd_reply_wall_ts_at(send_buffer: &mut [u8], frame_start: usize, wall_ns: u64) {
    let off = frame_start + 10 + ABS_OWD_OFF_PEER_SEND_WALL_NS;
    if off + 8 <= send_buffer.len() {
        send_buffer[off..off + 8].copy_from_slice(&wall_ns.to_be_bytes());
    }
}

pub fn effective_abs_owd_max_err_us(a: u32, b: u32) -> u32 {
    let a = if a == 0 { DEFAULT_CLOCK_MAX_ERROR_US } else { a };
    let b = if b == 0 { DEFAULT_CLOCK_MAX_ERROR_US } else { b };
    a.min(b)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbsOwdSample {
    pub ok: bool,
    pub state: &'static str,
    pub fwd_us: u64,
    pub ret_us: u64,
    pub uncertainty_us: u64,
}

/// Validates a 4-wall-timestamp sample against independent kernel error bounds.
/// Rejects unsynced clocks, excessive error bounds, clock steps, and physically
/// inconsistent sums.
#[allow(clippy::too_many_arguments)]
pub fn eval_abs_owd_sample(
    local_synced: bool,
    local_max_err_us: u64,
    peer_synced: bool,
    peer_max_err_us: u64,
    max_bound_us: u64,
    send_wall_ns: u64,
    peer_recv_wall_ns: u64,
    peer_send_wall_ns: u64,
    local_recv_wall_ns: u64,
) -> AbsOwdSample {
    if !local_synced || !peer_synced {
        return AbsOwdSample {
            ok: false,
            state: CLOCK_STATE_UNSYNCED,
            fwd_us: 0,
            ret_us: 0,
            uncertainty_us: 0,
        };
    }
    let unc_us = local_max_err_us.saturating_add(peer_max_err_us);
    let max_bound_us = if max_bound_us == 0 {
        DEFAULT_CLOCK_MAX_ERROR_US as u64
    } else {
        max_bound_us
    };
    if local_max_err_us > max_bound_us || peer_max_err_us > max_bound_us || unc_us > max_bound_us {
        return AbsOwdSample {
            ok: false,
            state: CLOCK_STATE_ERR_BOUND,
            fwd_us: 0,
            ret_us: 0,
            uncertainty_us: unc_us,
        };
    }
    let fwd_ns = (peer_recv_wall_ns as i128) - (send_wall_ns as i128);
    let ret_ns = (local_recv_wall_ns as i128) - (peer_send_wall_ns as i128);
    let rtt_ns = (local_recv_wall_ns as i128) - (send_wall_ns as i128);
    let unc_ns = (unc_us as i128) * 1000;
    if rtt_ns < 0 || fwd_ns < -unc_ns || ret_ns < -unc_ns || fwd_ns + ret_ns > rtt_ns + unc_ns {
        return AbsOwdSample {
            ok: false,
            state: CLOCK_STATE_UNSYNCED,
            fwd_us: 0,
            ret_us: 0,
            uncertainty_us: unc_us,
        };
    }
    let fwd_ns = fwd_ns.max(0);
    let ret_ns = ret_ns.max(0);
    AbsOwdSample {
        ok: true,
        state: CLOCK_STATE_CALIBRATED,
        fwd_us: (fwd_ns / 1000) as u64,
        ret_us: (ret_ns / 1000) as u64,
        uncertainty_us: unc_us,
    }
}

/// Per-backend calibrated absolute one-way delay state.
#[derive(Debug)]
pub struct AbsOwdState {
    enabled: AtomicBool,
    max_bound_us: AtomicU32,
    available: AtomicBool,
    state_code: AtomicU8,
    fwd_us: AtomicU64,
    ret_us: AtomicU64,
    unc_us: AtomicU64,
    updated_ms: AtomicU64,
}

impl Default for AbsOwdState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            max_bound_us: AtomicU32::new(DEFAULT_CLOCK_MAX_ERROR_US),
            available: AtomicBool::new(false),
            state_code: AtomicU8::new(CODE_UNAVAILABLE),
            fwd_us: AtomicU64::new(0),
            ret_us: AtomicU64::new(0),
            unc_us: AtomicU64::new(0),
            updated_ms: AtomicU64::new(0),
        }
    }
}

impl AbsOwdState {
    pub fn configure(&self, enabled: bool, max_bound_us: u32) {
        self.enabled.store(enabled, Ordering::Relaxed);
        let max_bound_us = if max_bound_us == 0 {
            DEFAULT_CLOCK_MAX_ERROR_US
        } else {
            max_bound_us
        };
        self.max_bound_us.store(max_bound_us, Ordering::Relaxed);
        if !enabled {
            self.available.store(false, Ordering::Relaxed);
            self.state_code.store(CODE_DISABLED, Ordering::Relaxed);
        } else if !self.available.load(Ordering::Relaxed) {
            self.state_code.store(CODE_WAITING, Ordering::Relaxed);
        }
    }

    pub fn record(&self, sample: AbsOwdSample, now_ms: u64) {
        self.state_code
            .store(state_to_code(sample.state), Ordering::Relaxed);
        self.unc_us.store(sample.uncertainty_us, Ordering::Relaxed);
        if sample.ok {
            self.fwd_us.store(sample.fwd_us, Ordering::Relaxed);
            self.ret_us.store(sample.ret_us, Ordering::Relaxed);
            self.updated_ms.store(now_ms, Ordering::Relaxed);
            self.available.store(true, Ordering::Relaxed);
        } else {
            self.available.store(false, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self, now_ms: u64) -> (bool, &'static str, u64, u64, u64) {
        if !self.enabled.load(Ordering::Relaxed) {
            return (false, CLOCK_STATE_UNAVAILABLE, 0, 0, 0);
        }
        let code = self.state_code.load(Ordering::Relaxed);
        let state = if code == CODE_UNAVAILABLE {
            CLOCK_STATE_WAITING
        } else {
            code_to_state(code)
        };
        let unc_us = self.unc_us.load(Ordering::Relaxed);
        if !self.available.load(Ordering::Relaxed) {
            return (false, state, 0, 0, unc_us);
        }
        let updated = self.updated_ms.load(Ordering::Relaxed);
        if updated == 0 || now_ms > updated.saturating_add(ABS_OWD_STALE_AFTER_MS) {
            return (false, CLOCK_STATE_WAITING, 0, 0, unc_us);
        }
        (
            true,
            CLOCK_STATE_CALIBRATED,
            self.fwd_us.load(Ordering::Relaxed),
            self.ret_us.load(Ordering::Relaxed),
            unc_us,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abs_owd_wire_layout_matches_go_golden_vectors() {
        let mut probe = vec![0u8; 10];
        append_abs_owd_probe_frame(&mut probe, 0x0102_0304, 0x0506_0708);
        patch_abs_owd_send_wall_ts_at(&mut probe, 0, 0x1112_1314_1516_1718);
        const WANT_PROBE: &str = "0a0001020304050607081112131415161718000000000000000000000000000000000000000000000000";
        assert_eq!(hex::encode(&probe[10..]), WANT_PROBE);
        let fr = parse_abs_owd_frame(&probe[10..]).unwrap();
        assert_eq!(fr.kind, CONTROL_KIND_ABS_OWD_PROBE);
        assert_eq!(fr.flags, 0);
        assert_eq!(fr.epoch, 0x0102_0304);
        assert_eq!(fr.sequence, 0x0506_0708);
        assert_eq!(fr.send_wall_ns, 0x1112_1314_1516_1718);

        let mut reply = vec![0u8; 10];
        append_abs_owd_reply_frame(
            &mut reply,
            0,
            0x0102_0304,
            0x0506_0708,
            0x1112_1314_1516_1718,
            0x191a_1b1c_1d1e_1f20,
            1200,
        );
        patch_abs_owd_reply_wall_ts_at(&mut reply, 0, 0x2122_2324_2526_2728);
        const WANT_REPLY: &str = "0b0001020304050607081112131415161718191a1b1c1d1e1f202122232425262728000004b000000000";
        assert_eq!(hex::encode(&reply[10..]), WANT_REPLY);
        let rfr = parse_abs_owd_frame(&reply[10..]).unwrap();
        assert_eq!(rfr.kind, CONTROL_KIND_ABS_OWD_REPLY);
        assert_eq!(rfr.flags, 0);
        assert_eq!(rfr.epoch, 0x0102_0304);
        assert_eq!(rfr.sequence, 0x0506_0708);
        assert_eq!(rfr.peer_max_err_us, 1200);
        assert_eq!(rfr.peer_send_wall_ns, 0x2122_2324_2526_2728);

        // Unsynced reply uses flags=0x01 and peer_max_err_us=0 (no magic sentinel).
        let mut unsync = vec![0u8; 10];
        append_abs_owd_reply_frame(
            &mut unsync,
            ABS_OWD_FLAG_PEER_UNSYNCED,
            0x0102_0304,
            0x0506_0708,
            0x1112_1314_1516_1718,
            0x191a_1b1c_1d1e_1f20,
            0,
        );
        patch_abs_owd_reply_wall_ts_at(&mut unsync, 0, 0x2122_2324_2526_2728);
        const WANT_UNSYNC: &str = "0b0101020304050607081112131415161718191a1b1c1d1e1f2021222324252627280000000000000000";
        assert_eq!(hex::encode(&unsync[10..]), WANT_UNSYNC);
        let ufr = parse_abs_owd_frame(&unsync[10..]).unwrap();
        assert_eq!(ufr.flags, ABS_OWD_FLAG_PEER_UNSYNCED);
        assert_eq!(ufr.peer_max_err_us, 0);

        // Malformed checks: short frame, zero epoch, probe flags, unknown reply flag,
        // unsynced flag with nonzero peer_max_err_us, nonzero reserved.
        assert!(parse_abs_owd_frame(&probe[10..probe.len() - 1]).is_err());
        let mut zero_epoch = probe[10..].to_vec();
        zero_epoch[ABS_OWD_OFF_EPOCH..ABS_OWD_OFF_EPOCH + 4].fill(0);
        assert!(parse_abs_owd_frame(&zero_epoch).is_err());
        let mut bad_probe_flags = probe[10..].to_vec();
        bad_probe_flags[ABS_OWD_OFF_FLAGS] = ABS_OWD_FLAG_PEER_UNSYNCED;
        assert!(parse_abs_owd_frame(&bad_probe_flags).is_err());
        let mut bad_reply_flags = reply[10..].to_vec();
        bad_reply_flags[ABS_OWD_OFF_FLAGS] = 0x02;
        assert!(parse_abs_owd_frame(&bad_reply_flags).is_err());
        let mut bad_unsync = reply[10..].to_vec();
        bad_unsync[ABS_OWD_OFF_FLAGS] = ABS_OWD_FLAG_PEER_UNSYNCED;
        assert!(parse_abs_owd_frame(&bad_unsync).is_err());
        let mut bad_res = reply[10..].to_vec();
        bad_res[ABS_OWD_OFF_RESERVED + 3] = 1;
        assert!(parse_abs_owd_frame(&bad_res).is_err());
    }

    #[test]
    fn eval_abs_owd_sample_and_bounds() {
        let base = 1_700_000_000_000_000_000u64;
        let s = eval_abs_owd_sample(
            true,
            1500,
            true,
            1200,
            5000,
            base,
            base + 30_000_000,
            base + 31_000_000,
            base + 51_000_000,
        );
        assert!(s.ok);
        assert_eq!(s.state, CLOCK_STATE_CALIBRATED);
        assert_eq!(s.fwd_us, 30_000);
        assert_eq!(s.ret_us, 20_000);
        assert_eq!(s.uncertainty_us, 2700);

        let unsynced = eval_abs_owd_sample(
            true,
            1000,
            false,
            1000,
            5000,
            base,
            base + 10_000_000,
            base + 11_000_000,
            base + 21_000_000,
        );
        assert!(!unsynced.ok);
        assert_eq!(unsynced.state, CLOCK_STATE_UNSYNCED);

        let bound = eval_abs_owd_sample(
            true,
            3000,
            true,
            3000,
            5000,
            base,
            base + 10_000_000,
            base + 11_000_000,
            base + 21_000_000,
        );
        assert!(!bound.ok);
        assert_eq!(bound.state, CLOCK_STATE_ERR_BOUND);

        let step = eval_abs_owd_sample(
            true,
            1000,
            true,
            1000,
            5000,
            base + 10_000_000,
            base,
            base + 1_000_000,
            base + 20_000_000,
        );
        assert!(!step.ok);
        assert_eq!(step.state, CLOCK_STATE_UNSYNCED);

        let clamped = eval_abs_owd_sample(
            true,
            1000,
            true,
            1000,
            5000,
            base + 500_000,
            base,
            base + 1_000_000,
            base + 5_000_000,
        );
        assert!(clamped.ok);
        assert_eq!(clamped.fwd_us, 0);
    }

    #[test]
    fn abs_owd_state_staleness() {
        let a = AbsOwdState::default();
        a.configure(true, 5000);
        let now = 1_700_000_000_000u64;
        a.record(
            AbsOwdSample {
                ok: true,
                state: CLOCK_STATE_CALIBRATED,
                fwd_us: 12_000,
                ret_us: 8_000,
                uncertainty_us: 1_500,
            },
            now,
        );
        let (avail, st, f, r, u) = a.snapshot(now + 1000);
        assert!(avail);
        assert_eq!(st, CLOCK_STATE_CALIBRATED);
        assert_eq!((f, r, u), (12_000, 8_000, 1_500));

        let (avail, st, _, _, _) = a.snapshot(now + ABS_OWD_STALE_AFTER_MS + 1);
        assert!(!avail);
        assert_eq!(st, CLOCK_STATE_WAITING);
    }
}
