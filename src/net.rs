use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use crossbeam_queue::ArrayQueue;
use dashmap::{mapref::entry::Entry, DashMap};
use mio;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use tracing::{debug, info, warn};

use crate::adaptive_multipath::{
    AdaptiveBackend, AdaptivePortState, SchedulerBackendState, SchedulerSnapshot,
};
use crate::buffer::{release_frame_vec, release_shared_frame};
use crate::crypto::*;
use crate::fec::FecEncoder;
use crate::frame::{FramePayload, VPNFrame, VPNFrameBatch};
use crate::protocol::{FecModeControl, FecTxModeState};
use crate::utils::*;

const H2_403_RESPONSE: &[u8] = &[
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01, 0x08, 0x03, b'4', b'0', b'3',
];

/// 本机 TAP 在交换机上的端口名（对齐 Go tapPortID）。网关侧端口，可信：
/// 源 MAC 校验按"未注册端口"放行，洪泛预算豁免
pub const TAP_PORT_ID: &str = "TAP_LOCAL";

pub fn serve_fallback_http<W: Write>(mut writer: W, is_h2: bool) {
    if is_h2 {
        let _ = writer.write_all(H2_403_RESPONSE);
    } else {
        let body = "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>";
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Server: nginx\r\n\
             Content-Type: text/html\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {}",
            body.len(),
            body
        );
        let _ = writer.write_all(response.as_bytes());
    }
    let _ = writer.flush();
    // 稍微停顿，让内核有时间把 403 报文推送到对端，而不是触发 RST
    std::thread::sleep(Duration::from_millis(50));
}

// 模拟慢速探测阻力 (焦油坑)，防止主动探测扫描。
// 对齐 Go camouflageProbe：先读一次（10s 超时），再循环发送随机垃圾。
pub fn camouflage_probe(mut stream: std::net::TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut junk = vec![0u8; 512];
    loop {
        match std::io::Read::read(&mut stream, &mut junk) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        std::thread::sleep(Duration::from_millis(
            RNG.with(|rng| rng.borrow_mut().gen_range(50, 200)) as u64,
        ));
        let len = RNG.with(|rng| rng.borrow_mut().gen_range(100, 400));
        junk[0] = 0x00;
        junk[1] = len as u8;
        RNG.with(|rng| rng.borrow_mut().fill(&mut junk[2..len + 2]));
        if stream.write_all(&junk[..len + 2]).is_err() {
            break;
        }
        let _ = stream.flush();
    }
}

pub const MAX_BRUTAL_RATE_MBPS: u64 = 1_000_000;
#[cfg(target_os = "linux")]
const TCP_BRUTAL_PARAMS: i32 = 23301;
#[cfg(target_os = "linux")]
const TCP_BRUTAL_VERSION: i32 = 23302;
#[cfg(any(target_os = "linux", test))]
const BRUTAL_V2_VERSION: u32 = 0x020000;
#[cfg(any(target_os = "linux", test))]
const BRUTAL_CWND_GAIN: u32 = 20;

#[derive(Clone, Debug, Default)]
pub struct BrutalApplyResult {
    pub attempted: bool,
    pub applied: bool,
    pub rule_managed: bool,
    pub version: u32,
    pub rate_bps: u64,
    pub rate_mbps: u64,
    pub cwnd_gain: u32,
    pub group_id: u64,
    pub error: String,
}

#[derive(Debug)]
#[cfg(any(target_os = "linux", test))]
enum BrutalSockError {
    Locked,
    NoVersion,
    // 载荷经派生 Debug 进入 TCP_CONGESTION 错误串（"…failed: Other(\"…\")"），
    // dead_code 分析不把 Debug 视作读取，这里显式豁免。
    Other(#[allow(dead_code)] String),
}

#[cfg(any(target_os = "linux", test))]
trait BrutalSocketOps {
    fn set_congestion(&mut self, algo: &str) -> Result<(), BrutalSockError>;
    fn get_congestion(&mut self) -> Result<String, BrutalSockError>;
    fn get_version(&mut self) -> Result<u32, BrutalSockError>;
    fn set_params(&mut self, params: &[u8]) -> Result<(), BrutalSockError>;
    fn get_params(&mut self, size: usize) -> Result<Vec<u8>, BrutalSockError>;
}

pub fn split_legacy_brutal_rate(total: u64, conns: usize, index: usize) -> u64 {
    if total == 0 || conns == 0 || index >= conns {
        return 0;
    }
    total / conns as u64 + u64::from((index as u64) < total % conns as u64)
}

pub fn split_legacy_brutal_rate_bps(total_mbps: u64, conns: usize, index: usize) -> u64 {
    if total_mbps == 0 || conns == 0 || index >= conns {
        return 0;
    }
    let total_bps = total_mbps * 1_000_000 / 8;
    total_bps / conns as u64 + u64::from((index as u64) < total_bps % conns as u64)
}

pub fn brutal_group_id(domain: &str, identity: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(b"tlsvpn/brutal/");
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(identity.as_bytes());
    let digest = h.finalize();
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&digest[..8]);
    let id = u64::from_le_bytes(raw);
    if id == 0 {
        1
    } else {
        id
    }
}

#[cfg(any(target_os = "linux", test))]
fn encode_brutal_params_bps(
    rate_bps: u64,
    gain: u32,
    group_id: Option<u64>,
) -> Result<Vec<u8>, String> {
    if rate_bps == 0 || rate_bps > MAX_BRUTAL_RATE_MBPS * 1_000_000 / 8 {
        return Err(format!(
            "TCP Brutal byte rate {} is outside the supported range",
            rate_bps
        ));
    }
    let mut out = vec![0u8; if group_id.is_some() { 20 } else { 12 }];
    out[..8].copy_from_slice(&rate_bps.to_le_bytes());
    out[8..12].copy_from_slice(&gain.to_le_bytes());
    if let Some(group) = group_id {
        out[12..20].copy_from_slice(&group.to_le_bytes());
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn decode_brutal_params_bps(params: &[u8]) -> Result<(u64, u32, u64), String> {
    if params.len() != 12 && params.len() != 20 {
        return Err(format!("invalid TCP_BRUTAL_PARAMS length {}", params.len()));
    }
    let rate_bps = u64::from_le_bytes(params[..8].try_into().unwrap());
    let gain = u32::from_le_bytes(params[8..12].try_into().unwrap());
    let group = if params.len() == 20 {
        u64::from_le_bytes(params[12..20].try_into().unwrap())
    } else {
        0
    };
    Ok((rate_bps, gain, group))
}

#[cfg(any(target_os = "linux", test))]
fn configure_tcp_brutal<O: BrutalSocketOps>(
    ops: &mut O,
    total_rate: u64,
    legacy_rate_bps: u64,
    group_id: u64,
) -> BrutalApplyResult {
    let mut result = BrutalApplyResult {
        attempted: true,
        cwnd_gain: BRUTAL_CWND_GAIN,
        ..Default::default()
    };
    if total_rate == 0 || total_rate > MAX_BRUTAL_RATE_MBPS {
        result.error = format!(
            "TCP Brutal rate {} Mbps is outside [1, {}]",
            total_rate, MAX_BRUTAL_RATE_MBPS
        );
        return result;
    }
    let previous = ops.get_congestion().unwrap_or_default();
    match ops.set_congestion("brutal") {
        Ok(()) => {}
        Err(BrutalSockError::Locked) => {
            if ops.get_congestion().unwrap_or_default() != "brutal" {
                result.error =
                    "TCP_CONGESTION is rule-locked but current algorithm is not brutal".into();
                return result;
            }
            result.rule_managed = true;
        }
        Err(e) => {
            result.error = format!("TCP_CONGESTION=brutal failed: {:?}", e);
            return result;
        }
    }
    let version = match ops.get_version() {
        Ok(v) => v,
        Err(BrutalSockError::NoVersion) => 0,
        Err(e) => {
            if !previous.is_empty() && previous != "brutal" {
                let _ = ops.set_congestion(&previous);
            }
            result.error = format!("TCP_BRUTAL_VERSION failed: {:?}", e);
            return result;
        }
    };
    result.version = version;
    let use_group = version >= BRUTAL_V2_VERSION && group_id != 0;
    let rate_bps = if use_group {
        total_rate * 1_000_000 / 8
    } else {
        legacy_rate_bps
    };
    if rate_bps == 0 {
        if !previous.is_empty() && previous != "brutal" {
            let _ = ops.set_congestion(&previous);
        }
        result.error = "TCP Brutal legacy share is 0 Mbps; connection left unshaped to preserve the total limit".into();
        return result;
    }
    let params = match encode_brutal_params_bps(
        rate_bps,
        BRUTAL_CWND_GAIN,
        if use_group { Some(group_id) } else { None },
    ) {
        Ok(v) => v,
        Err(e) => {
            result.error = e;
            return result;
        }
    };
    match ops.set_params(&params) {
        Ok(()) => {}
        Err(BrutalSockError::Locked) => result.rule_managed = true,
        Err(e) => {
            if !previous.is_empty() && previous != "brutal" {
                let _ = ops.set_congestion(&previous);
            }
            result.error = format!("TCP_BRUTAL_PARAMS failed: {:?}", e);
            return result;
        }
    }
    let read_size = if version >= BRUTAL_V2_VERSION { 20 } else { 12 };
    match ops
        .get_params(read_size)
        .and_then(|p| decode_brutal_params_bps(&p).map_err(BrutalSockError::Other))
    {
        Ok(actual) => {
            result.rate_bps = actual.0;
            result.rate_mbps = actual.0 * 8 / 1_000_000;
            result.cwnd_gain = actual.1;
            result.group_id = actual.2;
        }
        Err(BrutalSockError::Locked) if result.rule_managed => {
            // 锁定规则允许内核拒绝 TCP_BRUTAL_PARAMS 读写。算法确实已启用，
            // 但用户请求值不是内核实际值，不能伪装成已读回的限速。
            result.rate_bps = 0;
            result.rate_mbps = 0;
            result.group_id = 0;
            result.error =
                "TCP Brutal is active under a locked rule; actual rate and group are unavailable"
                    .into();
        }
        Err(e) => {
            // 参数已经成功写入；读回失败只影响可观测性，不应把连接降级成未启用。
            result.rate_bps = rate_bps;
            result.rate_mbps = rate_bps * 8 / 1_000_000;
            result.group_id = if use_group { group_id } else { 0 };
            result.error = format!("TCP Brutal applied but parameter readback failed: {:?}", e);
        }
    }
    result.applied = true;
    result
}

#[cfg(target_os = "linux")]
struct LinuxBrutalSocket {
    fd: i32,
}

#[cfg(target_os = "linux")]
fn brutal_errno() -> BrutalSockError {
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EPERM) {
        BrutalSockError::Locked
    } else {
        BrutalSockError::Other(e.to_string())
    }
}

#[cfg(target_os = "linux")]
impl BrutalSocketOps for LinuxBrutalSocket {
    fn set_congestion(&mut self, algo: &str) -> Result<(), BrutalSockError> {
        let mut value = algo.as_bytes().to_vec();
        value.push(0);
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                value.as_ptr() as *const _,
                value.len() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(brutal_errno())
        }
    }
    fn get_congestion(&mut self) -> Result<String, BrutalSockError> {
        let mut value = [0u8; 32];
        let mut len = value.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                self.fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                value.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(brutal_errno());
        }
        let end = value.iter().position(|b| *b == 0).unwrap_or(len as usize);
        Ok(String::from_utf8_lossy(&value[..end]).to_string())
    }
    fn get_version(&mut self) -> Result<u32, BrutalSockError> {
        let mut value = 0u32;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                self.fd,
                libc::IPPROTO_TCP,
                TCP_BRUTAL_VERSION,
                &mut value as *mut _ as *mut _,
                &mut len,
            )
        };
        if rc == 0 {
            return Ok(value);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOPROTOOPT) {
            Err(BrutalSockError::NoVersion)
        } else {
            Err(BrutalSockError::Other(e.to_string()))
        }
    }
    fn set_params(&mut self, params: &[u8]) -> Result<(), BrutalSockError> {
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::IPPROTO_TCP,
                TCP_BRUTAL_PARAMS,
                params.as_ptr() as *const _,
                params.len() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(brutal_errno())
        }
    }
    fn get_params(&mut self, size: usize) -> Result<Vec<u8>, BrutalSockError> {
        let mut value = vec![0u8; size];
        let mut len = size as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                self.fd,
                libc::IPPROTO_TCP,
                TCP_BRUTAL_PARAMS,
                value.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(brutal_errno());
        }
        value.truncate(len as usize);
        Ok(value)
    }
}

#[cfg(target_os = "linux")]
pub fn apply_tcp_brutal<S: AsRawFd>(
    stream: &S,
    total_rate: u64,
    legacy_rate: u64,
    group_id: u64,
) -> BrutalApplyResult {
    let mut ops = LinuxBrutalSocket {
        fd: stream.as_raw_fd(),
    };
    let result = configure_tcp_brutal(&mut ops, total_rate, legacy_rate, group_id);
    if result.applied && result.error.is_empty() {
        debug!("Applied TCP Brutal: {:?}", result);
    } else if result.applied {
        warn!(
            "TCP Brutal is active with limited observability: {}",
            result.error
        );
    } else {
        warn!("TCP Brutal not applied: {}", result.error);
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn apply_tcp_brutal<S: AsRawFd>(
    _stream: &S,
    _total_rate: u64,
    _legacy_rate: u64,
    _group_id: u64,
) -> BrutalApplyResult {
    BrutalApplyResult {
        attempted: true,
        error: "TCP Brutal is only supported on Linux".into(),
        ..Default::default()
    }
}

#[cfg(target_os = "linux")]
pub fn apply_tcp_keepalive<S: AsRawFd>(stream: &S) {
    let fd = stream.as_raw_fd();
    unsafe {
        // 开启 SO_KEEPALIVE
        let optval: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &optval as *const _ as *const _,
            std::mem::size_of_val(&optval) as libc::socklen_t,
        );

        // 设置 TCP_KEEPIDLE 为 15 秒 (与 Go 保持一致)
        let idle: libc::c_int = 15;
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            &idle as *const _ as *const _,
            std::mem::size_of_val(&idle) as libc::socklen_t,
        );

        // 设置探测间隔 TCP_KEEPINTVL 为 5 秒
        let intvl: libc::c_int = 5;
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            &intvl as *const _ as *const _,
            std::mem::size_of_val(&intvl) as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_tcp_keepalive<S: AsRawFd>(_stream: &S) {
    // 非 Linux 平台暂不处理或使用其他方案
}

#[cfg(target_os = "linux")]
pub fn get_tcp_mss<S: AsRawFd>(stream: &S) -> usize {
    let fd = stream.as_raw_fd();
    let mut mss: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&mss) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            &mut mss as *mut _ as *mut _,
            &mut len,
        )
    };
    if rc == 0 && mss > 0 {
        mss as usize
    } else {
        0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn get_tcp_mss<S>(_stream: &S) -> usize {
    0
}

#[cfg(target_os = "linux")]
pub fn get_tcp_rtt<S: AsRawFd>(stream: &S) -> std::io::Result<u32> {
    let fd = stream.as_raw_fd();
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut _,
            &mut len,
        )
    };
    if rc == 0 {
        Ok(info.tcpi_rtt)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// 内核 `struct tcp_info` 的前缀（linux/tcp.h UAPI，稳定 ABI：字段只追加、不重排）。
/// libc 0.2.186 的 gnu `tcp_info` 只到 tcpi_total_retrans，未暴露 tcpi_min_rtt
/// （内核 ≥4.9 才有，位于 4×u64 + 3×u32 之后）。这里本地复刻到 tcpi_min_rtt，
/// 布局与 musl 的 libc tcp_info 及内核一致，保证 getsockopt 读到的偏移正确。
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelTcpInfoPrefix {
    // 8 字节 u8 区：state/ca/retransmits/probes/backoff/options + snd_rcv_wscale
    // + delivery_fastopen（旧内核是填充字节，必须占位以对齐到 u32）。
    tcpi_state: u8,
    tcpi_ca_state: u8,
    tcpi_retransmits: u8,
    tcpi_probes: u8,
    tcpi_backoff: u8,
    tcpi_options: u8,
    tcpi_snd_rcv_wscale: u8,
    tcpi_delivery_fastopen: u8,
    // u32 区（24 个）：rto … total_retrans。
    tcpi_rto: u32,
    tcpi_ato: u32,
    tcpi_snd_mss: u32,
    tcpi_rcv_mss: u32,
    tcpi_unacked: u32,
    tcpi_sacked: u32,
    tcpi_lost: u32,
    tcpi_retrans: u32,
    tcpi_fackets: u32,
    tcpi_last_data_sent: u32,
    tcpi_last_ack_sent: u32,
    tcpi_last_data_recv: u32,
    tcpi_last_ack_recv: u32,
    tcpi_pmtu: u32,
    tcpi_rcv_ssthresh: u32,
    tcpi_rtt: u32,
    tcpi_rttvar: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_advmss: u32,
    tcpi_reordering: u32,
    tcpi_rcv_rtt: u32,
    tcpi_rcv_space: u32,
    tcpi_total_retrans: u32,
    // u64 区（4 个）：pacing_rate … bytes_received。
    tcpi_pacing_rate: u64,
    tcpi_max_pacing_rate: u64,
    tcpi_bytes_acked: u64,
    tcpi_bytes_received: u64,
    // u32 区（3 个）：segs_out / segs_in / notsent_bytes，然后 tcpi_min_rtt。
    tcpi_segs_out: u32,
    tcpi_segs_in: u32,
    tcpi_notsent_bytes: u32,
    tcpi_min_rtt: u32,
}

/// 一次 getsockopt 同时取 SRTT（tcpi_rtt）、内核 min_rtt（tcpi_min_rtt，µs）、
/// 连接生命周期累计重传段数（tcpi_total_retrans，单调递增，调用方按 200ms 采样
/// 窗做差）、拥塞窗口（tcpi_snd_cwnd）与发送端 MSS（tcpi_snd_mss）。
/// snd_cwnd/snd_mss 供非饱和窗的 BDP 容量下界估计（cwnd×mss/srtt，对齐 Go
/// getTCPRTTAndMinRTT 的五元组返回）。仅 Linux。
#[cfg(target_os = "linux")]
pub fn get_tcp_rtt_and_min<S: AsRawFd>(
    stream: &S,
) -> std::io::Result<(u32, u32, u32, u32, u32)> {
    let fd = stream.as_raw_fd();
    let mut info: KernelTcpInfoPrefix = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<KernelTcpInfoPrefix>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut _,
            &mut len,
        )
    };
    if rc == 0 {
        Ok((
            info.tcpi_rtt,
            info.tcpi_min_rtt,
            info.tcpi_total_retrans,
            info.tcpi_snd_cwnd,
            info.tcpi_snd_mss,
        ))
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// 非 Linux：min_rtt 无法测量，返回 (UNKNOWN_RTT_US, 0)（0 = 未知）；重传/容量
/// 量全 0（对齐 Go 非 Linux 分支不采样）。
#[cfg(not(target_os = "linux"))]
pub fn get_tcp_rtt_and_min<S>(_stream: &S) -> std::io::Result<(u32, u32, u32, u32, u32)> {
    Ok((crate::adaptive_multipath::UNKNOWN_RTT_US, 0, 0, 0, 0))
}

#[cfg(not(target_os = "linux"))]
pub fn get_tcp_rtt<S: AsRawFd>(_stream: &S) -> std::io::Result<u32> {
    // 非 Linux 无法测量 TCP RTT。返回 Ok(UNKNOWN_RTT_US) 而非 Err：等效 Go 的
    // 非 Linux startRTTPoller 不采样（永不失败），避免 RTT 失败计数误伤 stalled。
    Ok(crate::adaptive_multipath::UNKNOWN_RTT_US)
}

/// 直连拨号前打 SO_MARK（对齐 Go socketMarkControl：mark 影响连接时的
/// 路由查找，必须在 connect 之前设置）。仅 Linux 实现。
#[cfg(target_os = "linux")]
pub fn dial_with_mark(host: &str, port: u16, mark: i32) -> std::io::Result<std::net::TcpStream> {
    dial_with_mark_from(host, port, mark, None, None)
}

/// 直连拨号：依次设置 SO_MARK、可选 bind(src_port) 和可选 connect 超时。
#[cfg(target_os = "linux")]
pub fn dial_with_mark_from(
    host: &str,
    port: u16,
    mark: i32,
    src_port: Option<u16>,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<std::net::TcpStream> {
    use std::net::ToSocketAddrs;
    use std::os::unix::io::FromRawFd;

    if mark <= 0 && src_port.unwrap_or(0) == 0 && timeout.is_none() {
        return std::net::TcpStream::connect((host, port));
    }
    let addrs: Vec<_> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = std::io::Error::new(std::io::ErrorKind::Other, "no addresses");
    for addr in addrs {
        unsafe {
            let fd = libc::socket(
                if addr.is_ipv4() {
                    libc::AF_INET
                } else {
                    libc::AF_INET6
                },
                libc::SOCK_STREAM,
                0,
            );
            if fd < 0 {
                last_err = std::io::Error::last_os_error();
                continue;
            }
            if mark > 0 {
                let mark_val: libc::c_int = mark;
                if libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mark_val as *const _ as *const _,
                    std::mem::size_of_val(&mark_val) as libc::socklen_t,
                ) != 0
                {
                    libc::close(fd);
                    last_err = std::io::Error::last_os_error();
                    continue;
                }
            }
            if let Some(sp) = src_port.filter(|&p| p > 0) {
                let bind_addr = crate::ecmp_dialer::unspecified_bind_addr(addr, sp);
                let (bsa, bsa_len) = sockaddr_of(bind_addr);
                if libc::bind(fd, &bsa as *const _ as *const _, bsa_len) != 0 {
                    libc::close(fd);
                    last_err = std::io::Error::last_os_error();
                    continue;
                }
            }
            if let Some(t) = timeout {
                let flags = libc::fcntl(fd, libc::F_GETFL, 0);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let (sa, sa_len) = sockaddr_of(addr);
                let rc = libc::connect(fd, &sa as *const _ as *const _, sa_len);
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EINPROGRESS) {
                        libc::close(fd);
                        last_err = err;
                        continue;
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ms = t.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                    let prc = libc::poll(&mut pfd, 1, ms);
                    if prc <= 0 {
                        libc::close(fd);
                        last_err = if prc == 0 {
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout")
                        } else {
                            std::io::Error::last_os_error()
                        };
                        continue;
                    }
                    let mut so_err: libc::c_int = 0;
                    let mut so_len = std::mem::size_of_val(&so_err) as libc::socklen_t;
                    if libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        &mut so_err as *mut _ as *mut _,
                        &mut so_len,
                    ) != 0
                        || so_err != 0
                    {
                        libc::close(fd);
                        last_err = if so_err != 0 {
                            std::io::Error::from_raw_os_error(so_err)
                        } else {
                            std::io::Error::last_os_error()
                        };
                        continue;
                    }
                }
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, flags);
                }
            } else {
                let (sa, sa_len) = sockaddr_of(addr);
                if libc::connect(fd, &sa as *const _ as *const _, sa_len) != 0 {
                    libc::close(fd);
                    last_err = std::io::Error::last_os_error();
                    continue;
                }
            }
            return Ok(std::net::TcpStream::from_raw_fd(fd));
        }
    }
    Err(last_err)
}

#[cfg(target_os = "linux")]
fn sockaddr_of(addr: std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    use std::net::SocketAddr;
    let mut sa: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len;
    match addr {
        SocketAddr::V4(v4) => {
            let sin: *mut libc::sockaddr_in = &mut sa as *mut _ as *mut _;
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = v4.port().to_be();
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            }
            len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        }
        SocketAddr::V6(v6) => {
            let sin6: *mut libc::sockaddr_in6 = &mut sa as *mut _ as *mut _;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = v6.port().to_be();
                (*sin6).sin6_addr.s6_addr = v6.ip().octets();
            }
            len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        }
    }
    (sa, len)
}

#[cfg(not(target_os = "linux"))]
pub fn dial_with_mark(host: &str, port: u16, _mark: i32) -> std::io::Result<std::net::TcpStream> {
    std::net::TcpStream::connect((host, port))
}

#[cfg(not(target_os = "linux"))]
pub fn dial_with_mark_from(
    host: &str,
    port: u16,
    _mark: i32,
    _src_port: Option<u16>,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<std::net::TcpStream> {
    use std::net::ToSocketAddrs;
    if let Some(t) = timeout {
        let addrs: Vec<_> = (host, port).to_socket_addrs()?.collect();
        let mut last_err = std::io::Error::new(std::io::ErrorKind::Other, "no addresses");
        for addr in addrs {
            match std::net::TcpStream::connect_timeout(&addr, t) {
                Ok(s) => return Ok(s),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }
    std::net::TcpStream::connect((host, port))
}

/// 策略路由一次安装所需的全部信息；退出清理复用同一个值，避免两处漂移。
///
/// 路由表号恒等于 fwmark：内核按 fwmark 命中规则后查 table，用同一个数字表示两者，
/// 配置里就只有一个需要填的值。
#[derive(Clone, Debug, Default)]
pub struct PolicyRoutingSpec {
    pub mark: i32,
    /// 0 = 交给内核自动分配（iproute2 的保留值）
    pub priority: i64,
    pub tap_name: String,
    /// 空串 = 服务端未下发该族网关，跳过
    pub gw_v4: String,
    pub gw_v6: String,
    /// iproute2 序列化语法，例如 "fd99:10:5:8::/64 dev tap0"
    pub extra_routes: Vec<String>,
    /// 按源地址前缀的规则，与 fwmark 相互独立
    pub source_rules: Vec<SourceRule>,
}

/// 一条按源地址前缀匹配的策略路由规则：`ip rule from <from> table <table>`。
///
/// 它和 fwmark 匹配的东西根本不同：fwmark 走 SO_MARK，只标记本进程自己写的包；
/// 这里匹配包上的源地址，内核转发的流量同样命中。转发包没有任何 socket，
/// SO_MARK 碰不到它，所以"给 socket 打 mark"对转发流量不适用。
///
/// 典型用途是 NPT 网关的回程路由：NPT 把内网地址翻译成公网前缀后，回程包的源
/// 地址就落在该公网前缀里（conntrack 的反向 NAT 在 PREROUTING 完成，早于路由
/// 决策），按源前缀即可把回程精确导向承载该前缀的接口。
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct SourceRule {
    /// 源地址前缀；缺掩码按主机路由补全（/32 或 /128）
    pub from: String,
    /// 路由表号，必须显式给出：fwmark 的表号等于 mark 值，这里没有可推导来源
    pub table: u16,
    /// 规则优先级；0 = 交给内核自动分配
    #[serde(default)]
    pub priority: u32,
    /// 该表里除默认路由外的额外路由，语法同 extra_routes
    #[serde(default)]
    pub routes: Vec<String>,
}

impl PolicyRoutingSpec {
    pub fn enabled(&self) -> bool {
        self.mark > 0 || !self.source_rules.is_empty()
    }

    /// 日志/面板展示用：0 显示为 auto
    pub fn priority_label(&self) -> String {
        if self.priority > 0 {
            self.priority.to_string()
        } else {
            "auto".to_string()
        }
    }

    /// fwmark + table 两段的规则参数。删除规则时故意不带 priority：与 Go
    /// removePolicyRules 一致，按 mark+table 定位才不会漏删（优先级被改过之后
    /// 旧值已经不在配置里）。
    fn mark_table_args(&self) -> Vec<String> {
        let m = self.mark.to_string();
        vec!["fwmark".into(), m.clone(), "table".into(), m]
    }
}

/// "ip <family> rule <action> [priority N] fwmark M table M"
fn rule_cmd(
    spec: &PolicyRoutingSpec,
    family: &str,
    action: &str,
    with_priority: bool,
) -> Vec<String> {
    let mut cmd = vec![family.to_string(), "rule".into(), action.to_string()];
    if with_priority && spec.priority > 0 {
        cmd.push("priority".into());
        cmd.push(spec.priority.to_string());
    }
    cmd.extend(spec.mark_table_args());
    cmd
}

/// "ip <family> rule <action> [priority N] from <prefix> table <table>"
fn source_rule_cmd(
    rule: &SourceRule,
    family: &str,
    action: &str,
    with_priority: bool,
) -> Vec<String> {
    let mut cmd = vec![family.to_string(), "rule".into(), action.to_string()];
    if with_priority && rule.priority > 0 {
        cmd.push("priority".into());
        cmd.push(rule.priority.to_string());
    }
    cmd.push("from".into());
    cmd.push(rule.from.clone());
    cmd.push("table".into());
    cmd.push(rule.table.to_string());
    cmd
}

/// "ip <family> route replace default via <gw> dev <tap> table <table>"
fn default_route_cmd(family: &str, tap: &str, gateway: &str, table: i32) -> Option<Vec<String>> {
    if gateway.is_empty() {
        return None;
    }
    Some(vec![
        family.to_string(),
        "route".into(),
        "replace".into(),
        "default".into(),
        "via".into(),
        gateway.to_string(),
        "dev".into(),
        tap.to_string(),
        "table".into(),
        table.to_string(),
    ])
}

/// "ip route replace <prefix> dev <dev> table <table>"。地址族由前缀自动判定，不写 -4/-6。
fn extra_route_cmd(tap_name: &str, table: i32, raw: &str) -> Result<Vec<String>, String> {
    let (prefix, dev) = parse_route_spec(raw)?;
    let mut cmd = vec!["route".into(), "replace".into(), prefix];
    cmd.push("dev".into());
    cmd.push(if dev.is_empty() {
        tap_name.to_string()
    } else {
        dev
    });
    cmd.push("table".into());
    cmd.push(table.to_string());
    Ok(cmd)
}

/// "ip <family> route del <prefix> dev <tap> table <table>"
fn route_del_cmd(family: &str, prefix: &str, tap: &str, table: i32) -> Vec<String> {
    vec![
        family.to_string(),
        "route".into(),
        "del".into(),
        prefix.to_string(),
        "dev".into(),
        tap.to_string(),
        "table".into(),
        table.to_string(),
    ]
}

/// 把 "fd99:10:5:8::/64 dev tap0" 这类 iproute2 序列化写法拆成前缀和出接口。
///
/// 只覆盖本项目需要的最小集合：单个前缀 + 至多一个 dev，且 dev 必须紧跟前缀。
/// 多段或带 src/mtu/weight 等选项的写法一律按非法处理——配置期报错永远好过静默配错。
/// 缺掩码的裸地址按主机路由补全（/32 或 /128），与 ip route 的推断一致。
fn parse_route_spec(raw: &str) -> Result<(String, String), String> {
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.is_empty() {
        return Err("entry must not be empty".into());
    }
    // 先校验前缀：写 "dev tap0" 这种漏前缀的串要报"前缀非法"，不是 unsupported option
    let prefix = normalize_prefix(fields[0])?;
    let mut dev = String::new();
    let mut rest = &fields[1..];
    while !rest.is_empty() {
        if rest[0] == "dev" {
            if !dev.is_empty() {
                return Err("duplicate \"dev\" option".into());
            }
            if rest.len() < 2 {
                return Err("\"dev\" requires an interface name".into());
            }
            dev = rest[1].to_string();
            rest = &rest[2..];
            continue;
        }
        return Err(format!("unsupported option {:?}", rest[0]));
    }
    Ok((prefix, dev))
}

/// 带掩码时校验 IP 与掩码位数后原样返回；裸地址补全成主机路由。
fn normalize_prefix(first: &str) -> Result<String, String> {
    let invalid = || format!("invalid prefix {:?}", first);
    if let Some((addr, len_s)) = first.split_once('/') {
        let addr: std::net::IpAddr = addr.parse().map_err(|_| invalid())?;
        let max = if addr.is_ipv4() { 32u32 } else { 128u32 };
        let len: u32 = len_s.parse().map_err(|_| invalid())?;
        if len > max {
            return Err(invalid());
        }
        return Ok(first.to_string());
    }
    let addr: std::net::IpAddr = first.parse().map_err(|_| invalid())?;
    // IPv4-mapped（::ffff:a.b.c.d）按主机路由补 /32，与 Go 侧 net.IP.To4() 一致。
    // segments() 是网络字节序，0xffff 在第 6 段（下标 5）。
    let bits = match &addr {
        std::net::IpAddr::V6(v6) => {
            if v6.segments()[5] == 0xffff {
                32
            } else {
                128
            }
        }
        _ => 32,
    };
    Ok(format!("{}/{}", addr, bits))
}

/// 配置加载期就校验 extra_routes，把解析错误挡在隧道握手之前。
pub fn validate_extra_routes(routes: &[String]) -> Result<(), String> {
    for raw in routes {
        parse_route_spec(raw).map_err(|e| format!("client.extra_routes {:?}: {}", raw, e))?;
    }
    Ok(())
}

/// 配置加载期就校验 source_rules。表号保留值 253/254/255 是内核自己的
/// default/main/local 表，写进去等于往内核表里塞东西，必须拒绝。
///
/// from 会就地补全成带掩码的形式（裸地址按主机路由），让后续构造命令不再需要
/// 自己推断地址族。取 &mut 是因为要写回规范化结果，和 Go 侧语义一致。
pub fn validate_source_rules(rules: &mut [SourceRule]) -> Result<(), String> {
    for (i, r) in rules.iter_mut().enumerate() {
        let trimmed = r.from.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "client.source_rules[{}].from: prefix must not be empty",
                i
            ));
        }
        let Ok((prefix, dev)) = parse_route_spec(trimmed) else {
            return Err(format!(
                "client.source_rules[{}].from: invalid prefix {:?}",
                i, r.from
            ));
        };
        if !dev.is_empty() {
            return Err(format!(
                "client.source_rules[{}].from: expected a bare prefix, found dev {:?}",
                i, dev
            ));
        }
        r.from = prefix;
        if r.table == 0 || r.table == 253 || r.table == 254 || r.table == 255 {
            return Err(format!(
                "client.source_rules[{}].table {} must be in [1, 65535] and not the reserved 253/254/255",
                i, r.table
            ));
        }
        for raw in &r.routes {
            parse_route_spec(raw)
                .map_err(|e| format!("client.source_rules[{}].routes {:?}: {}", i, raw, e))?;
        }
    }
    Ok(())
}

/// 额外路由的删除命令；解析失败（已在配置加载期拦下）静默跳过。
/// iproute2 命令前缀。前缀里没有冒号就是 IPv4；映射地址（::ffff:a.b.c.d）仍按
/// IPv6 处理，与 `std::net::IpAddr::is_ipv4()` 的判定一致。
fn prefix_family(prefix: &str) -> &'static str {
    if prefix.contains(':') {
        "-6"
    } else {
        "-4"
    }
}

fn extra_route_del_cmd(tap_name: &str, table: i32, raw: &str) -> Option<Vec<String>> {
    let (prefix, dev) = parse_route_spec(raw).ok()?;
    Some(route_del_cmd(
        prefix_family(&prefix),
        &prefix,
        &if dev.is_empty() {
            tap_name.to_string()
        } else {
            dev
        },
        table,
    ))
}

/// 为指定表号的两族默认路由生成命令；网关为空表示服务端未下发该族，跳过。
fn default_routes(tap_name: &str, gw_v4: &str, gw_v6: &str, table: i32) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if !gw_v4.is_empty() {
        out.push(default_route_cmd("-4", tap_name, gw_v4, table).expect("gw_v4 非空"));
    }
    if !gw_v6.is_empty() {
        out.push(default_route_cmd("-6", tap_name, gw_v6, table).expect("gw_v6 非空"));
    }
    out
}

/// 安装策略路由需要的命令，分两阶段：
///
/// * `pre` —— 按 mark+table（或 from+table）清掉本进程上次留下的旧规则。
///   幂等操作，失败是常态（第一次安装时根本没有旧规则），不计为错误。
/// * `install` —— 真正生效的规则与路由，必须全部成功，否则整体失败。
///
/// 两类规则独立安装：fwmark 表号等于 mark 值，source_rules 的表号由配置给出。
pub fn policy_routing_cmds(
    spec: &PolicyRoutingSpec,
) -> Result<(Vec<Vec<String>>, Vec<Vec<String>>), String> {
    let (mut pre, mut install) = (Vec::new(), Vec::new());
    if !spec.enabled() {
        return Ok((pre, install));
    }
    if spec.mark > 0 {
        for family in ["-4", "-6"] {
            pre.push(rule_cmd(spec, family, "del", false));
            install.push(rule_cmd(spec, family, "add", true));
        }
        install.extend(default_routes(
            &spec.tap_name,
            &spec.gw_v4,
            &spec.gw_v6,
            spec.mark,
        ));
        for raw in &spec.extra_routes {
            install.push(extra_route_cmd(&spec.tap_name, spec.mark, raw)?);
        }
    }
    for (i, rule) in spec.source_rules.iter().enumerate() {
        // 规则只装到 from 自己的地址族：iproute2 会拒绝 -4 命令里出现 IPv6 前缀。
        // 清理路径同样按前缀判族，两边必须一致，否则会装出一条删不掉的规则。
        let fam = prefix_family(&rule.from);
        let gateway = if fam == "-6" {
            &spec.gw_v6
        } else {
            &spec.gw_v4
        };
        // 缺网关时整条规则命中后查不到默认路由、流量只会落回主表。报出来而不是
        // 静默跳过，否则用户以为配了、实际完全没生效。
        if gateway.is_empty() {
            return Err(format!(
                "client.source_rules[{}].from {} table {}: 服务端未下发 {} 网关",
                i,
                rule.from,
                rule.table,
                if fam == "-6" { "IPv6" } else { "IPv4" }
            ));
        }
        pre.push(source_rule_cmd(rule, fam, "del", false));
        install.push(source_rule_cmd(rule, fam, "add", true));
        if let Some(cmd) = default_route_cmd(fam, &spec.tap_name, gateway, rule.table as i32) {
            install.push(cmd);
        }
        for raw in &rule.routes {
            install.push(extra_route_cmd(&spec.tap_name, rule.table as i32, raw)?);
        }
    }
    Ok((pre, install))
}

/// 退出清理的命令序列。顺序与安装相反：先撤规则（流量立刻回默认表），
/// 再删路由，避免"规则在但表是空的"的中间态把流量黑洞掉。
///
/// extra_routes 已在配置加载期校验过，这里解析失败静默跳过。
pub fn clean_policy_routing_cmds(spec: &PolicyRoutingSpec) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if !spec.enabled() {
        return out;
    }
    if spec.mark > 0 {
        for family in ["-4", "-6"] {
            out.push(rule_cmd(spec, family, "del", false));
        }
        for raw in &spec.extra_routes {
            if let Some(cmd) = extra_route_del_cmd(&spec.tap_name, spec.mark, raw) {
                out.push(cmd);
            }
        }
        if !spec.gw_v4.is_empty() {
            out.push(route_del_cmd("-4", "default", &spec.tap_name, spec.mark));
        }
        if !spec.gw_v6.is_empty() {
            out.push(route_del_cmd("-6", "default", &spec.tap_name, spec.mark));
        }
    }
    for rule in &spec.source_rules {
        // 只删自己装的那条：安装时规则按 from 的地址族走
        let fam = prefix_family(&rule.from);
        out.push(source_rule_cmd(rule, fam, "del", false));
        for raw in &rule.routes {
            if let Some(cmd) = extra_route_del_cmd(&spec.tap_name, rule.table as i32, raw) {
                out.push(cmd);
            }
        }
        let gateway = if fam == "-6" {
            &spec.gw_v6
        } else {
            &spec.gw_v4
        };
        if !gateway.is_empty() {
            out.push(route_del_cmd(
                fam,
                "default",
                &spec.tap_name,
                rule.table as i32,
            ));
        }
    }
    out
}

/// 执行一条 `ip` 命令。成功返回 true；失败把命令原文和 stderr 记进 errs。
/// 不 panic、不上抛——策略路由的每一步都可能撞 "No such ..."（幂等删除），
/// 全部收集完再由调用方决定要不要报错。
#[cfg(target_os = "linux")]
fn run_ip(args: &[String], errs: &mut Vec<String>) -> bool {
    match Command::new("ip").args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stderr);
            let detail = if detail.trim().is_empty() {
                String::from_utf8_lossy(&o.stdout).into_owned()
            } else {
                detail.into_owned()
            };
            errs.push(format!("ip {}: {}", args.join(" "), detail.trim()));
            false
        }
        Err(e) => {
            errs.push(format!("ip {}: {}", args.join(" "), e));
            false
        }
    }
}

/// 安装策略路由。路由表号恒等于 fwmark。
///
/// 失败会把 `ip` 的 stderr 原文带上抛，不再静默吞掉——半装状态（有规则没路由、
/// 有路由没规则）比明确报错更糟。
#[cfg(target_os = "linux")]
pub fn setup_policy_routing(spec: &PolicyRoutingSpec) -> Result<(), String> {
    if !spec.enabled() {
        return Ok(());
    }
    // 不等待接口就绪：TAP 是本进程自己建的，晚到的接口下次重拨自会重试
    // （对齐 Go 的 client.setupInterface，两侧都不轮询）。
    let (pre, install) = policy_routing_cmds(spec)?;
    info!(
        "🔀 Configuring Policy Routing (fwmark {} table {} priority {}, {} extra routes; {} source rules)",
        spec.mark,
        spec.mark,
        spec.priority_label(),
        spec.extra_routes.len(),
        spec.source_rules.len()
    );
    let mut errs = Vec::new();
    for cmd in &pre {
        // 幂等删除：目标不存在就是常态，丢弃该步的错误
        let mut discarded = Vec::new();
        run_ip(cmd, &mut discarded);
    }
    for cmd in &install {
        if !run_ip(cmd, &mut errs) {
            warn!("policy routing: {}", errs.last().unwrap_or(&String::new()));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

/// 非 Linux 没有网络命名空间。这里报错而不是静默返回 Ok——面板需要区分
/// "没配 fwmark" 和 "配了但当前平台无法生效"（对齐 Go tap_other.go）。
#[cfg(not(target_os = "linux"))]
pub fn setup_policy_routing(spec: &PolicyRoutingSpec) -> Result<(), String> {
    if spec.enabled() {
        Err("tunnel interface configuration is only supported on Linux".into())
    } else {
        Ok(())
    }
}

/// 退出时清理策略路由（对齐 Go cleanPolicyRouting：仅告警，不上抛）。
#[cfg(target_os = "linux")]
pub fn clean_policy_routing(spec: &PolicyRoutingSpec) -> Vec<String> {
    if !spec.enabled() {
        return Vec::new();
    }
    let mut errs = Vec::new();
    for cmd in clean_policy_routing_cmds(spec) {
        if !run_ip(&cmd, &mut errs) {
            warn!(
                "policy routing cleanup: {}",
                errs.last().unwrap_or(&String::new())
            );
        }
    }
    errs
}

/// 非 Linux：没有规则可清。
#[cfg(not(target_os = "linux"))]
pub fn clean_policy_routing(_spec: &PolicyRoutingSpec) -> Vec<String> {
    Vec::new()
}

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(not(target_os = "linux"))]
pub trait AsRawFd {}
#[cfg(not(target_os = "linux"))]
impl<T> AsRawFd for T {}

/// 后端就绪通知：端口投递帧成功后唤醒对应 poller（mio Waker 事件驱动），
/// 消除轮询。dirty 队列携带具体 Token，让事件循环精准冲刷对应会话。
pub struct BackendNotify {
    waker: Arc<mio::Waker>,
    dirty: Arc<ArrayQueue<mio::Token>>,
    token: mio::Token,
    // 同一 backend 只允许一个未消费的 wake。高吞吐时几十个连续 frame
    // 合并成一次 poll 唤醒，避免每包 eventfd/write syscall。
    pending: AtomicBool,
}

impl BackendNotify {
    pub fn new(
        waker: Arc<mio::Waker>,
        dirty: Arc<ArrayQueue<mio::Token>>,
        token: mio::Token,
    ) -> Self {
        Self {
            waker,
            dirty,
            token,
            pending: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn wake(&self) {
        #[cfg(feature = "alloc-profile")]
        crate::alloc_profile::WAKE_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        if self
            .pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            // dirty 队列满时 poller 通常已经被其它 backend 唤醒；即使 token
            // 没排进去，周期巡检仍会 drain。不能在这里阻塞数据面。
            #[cfg(feature = "alloc-profile")]
            crate::alloc_profile::WAKE_SYSCALLS.fetch_add(1, Ordering::Relaxed);
            let _ = self.dirty.push(self.token);
            let _ = self.waker.wake();
        }
    }

    /// consumer 在开始 drain 前清 pending。之后若生产者又入队，它会重新
    /// 触发 wake，因此不存在“清标志后新帧被吞掉”的 lost-wakeup 窗口。
    #[inline]
    pub fn consume_wake(&self) {
        self.pending.store(false, Ordering::Release);
    }

    /// 是否有尚未被 consumer 消费的唤醒（定时扫描的 flush gate 用）。
    #[inline]
    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
}

const OWNED_BATCH_MAX_FRAMES: usize = 8;
pub fn tx_batch_size() -> usize {
    static SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| match std::env::var("TLSVPN_TX_BATCH_SIZE").ok().and_then(|s| s.parse().ok()) {
        Some(n @ (8 | 16 | 32)) => n,
        _ => OWNED_BATCH_MAX_FRAMES,
    })
}
const OWNED_BATCH_MAX_BYTES: u64 = 8 * 1024;
// Conservative framing allowance: 10-byte TLSVPN header + up to a 16-byte
// inner AEAD tag, rounded up so a batch accepted under the budget cannot push
// the rustls plaintext buffer past its hard record limit.
const OWNED_BATCH_WIRE_OVERHEAD_PER_FRAME: usize = 32;

struct OwnedBatchQueueInner {
    batches: VecDeque<VPNFrameBatch>,
    frames: usize,
}

/// Bounded ownership queue used by real TLS backends. Producers append a frame
/// to the current tail batch when possible; the TLS writer atomically takes a
/// complete batch. Capacity is still expressed in frames to preserve the old
/// channel backpressure semantics seen by the adaptive scheduler.
pub struct OwnedBatchQueue {
    inner: Mutex<OwnedBatchQueueInner>,
    // 与 inner.frames 同点维护的免锁近似值，供热路径健康检查读取
    // （backend_score 每帧都要看队列水位，不值得为此抢一次 mutex）。
    frames_hint: AtomicUsize,
    capacity_frames: usize,
    max_batch_frames: usize,
}

impl OwnedBatchQueue {
    pub fn new(capacity_frames: usize) -> Self {
        Self {
            inner: Mutex::new(OwnedBatchQueueInner {
                batches: VecDeque::new(),
                frames: 0,
            }),
            frames_hint: AtomicUsize::new(0),
            capacity_frames: capacity_frames.max(1),
            max_batch_frames: tx_batch_size(),
        }
    }

    #[inline]
    pub fn len_hint(&self) -> usize {
        self.frames_hint.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn try_push(&self, frame: VPNFrame, bytes: u64) -> Result<(), VPNFrame> {
        let mut inner = self.inner.lock();
        if inner.frames >= self.capacity_frames {
            return Err(frame);
        }
        Self::push_locked(&mut inner, frame, bytes, self.max_batch_frames);
        self.frames_hint.store(inner.frames, Ordering::Relaxed);
        Ok(())
    }

    fn push_locked(inner: &mut OwnedBatchQueueInner, frame: VPNFrame, bytes: u64, max_frames: usize) {
        let can_append = inner
            .batches
            .back()
            .map(|batch| {
                batch.frames.len() < max_frames
                    && batch.bytes.saturating_add(bytes) <= OWNED_BATCH_MAX_BYTES
            })
            .unwrap_or(false);
        if can_append {
            inner.batches.back_mut().unwrap().push(frame, bytes);
        } else {
            inner
                .batches
                .push_back(VPNFrameBatch::from_frame(frame, bytes));
        }
        inner.frames += 1;
        #[cfg(feature = "alloc-profile")]
        crate::alloc_profile::QUEUE_PEAK.fetch_max(inner.frames as u64, Ordering::Relaxed);
    }

    /// Accept a FIFO prefix under one lock; unaccepted frames retain ownership.
    pub fn try_push_batch(&self, input: &mut Vec<VPNFrame>) -> (usize, u64) {
        let mut inner = self.inner.lock();
        let count = input.len().min(self.capacity_frames.saturating_sub(inner.frames));
        let mut bytes = 0;
        for frame in input.drain(..count) {
            let n = frame.data.len() as u64;
            bytes += n;
            Self::push_locked(&mut inner, frame, n, self.max_batch_frames);
        }
        self.frames_hint.store(inner.frames, Ordering::Relaxed);
        (count, bytes)
    }

    #[inline]
    pub fn try_pop_fitting(&self, wire_budget: usize) -> Option<VPNFrameBatch> {
        let mut inner = self.inner.lock();
        let front = inner.batches.front()?;
        let estimated_wire = (front.bytes as usize).saturating_add(
            front
                .frames
                .len()
                .saturating_mul(OWNED_BATCH_WIRE_OVERHEAD_PER_FRAME),
        );
        if estimated_wire > wire_budget {
            return None;
        }
        let batch = inner.batches.pop_front()?;
        #[cfg(feature = "alloc-profile")]
        crate::alloc_profile::popped(batch.frames.len(), batch.queued_at.elapsed());
        inner.frames = inner.frames.saturating_sub(batch.frames.len());
        self.frames_hint.store(inner.frames, Ordering::Relaxed);
        Some(batch)
    }

    #[inline]
    pub fn len_frames(&self) -> usize {
        self.inner.lock().frames
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.lock().frames == 0
    }

    #[inline]
    pub fn capacity_frames(&self) -> usize {
        self.capacity_frames
    }
}

/// Receive one ownership batch from a real backend; legacy/test backends are
/// wrapped as a one-frame batch so cold-path tests keep their existing channel.
#[inline]
pub fn try_recv_backend_batch(
    backend: Option<&Backend>,
    legacy_rx: &Receiver<VPNFrame>,
    wire_budget: usize,
) -> Option<VPNFrameBatch> {
    if let Some(queue) = backend.and_then(|b| b.owned_batches.as_deref()) {
        return queue.try_pop_fitting(wire_budget);
    }
    let frame = legacy_rx.try_recv().ok()?;
    let bytes = frame.data.as_slice().len() as u64;
    Some(VPNFrameBatch::from_frame(frame, bytes))
}

#[inline]
pub fn backend_tx_is_empty(backend: Option<&Backend>, legacy_rx: &Receiver<VPNFrame>) -> bool {
    if let Some(queue) = backend.and_then(|b| b.owned_batches.as_deref()) {
        return queue.is_empty();
    }
    legacy_rx.is_empty()
}

pub struct Backend {
    pub fec_fence_gen: AtomicU64,
    pub ch: Sender<VPNFrame>,
    pub owned_batches: Option<Arc<OwnedBatchQueue>>,
    pub conn_id: Arc<Mutex<String>>,
    pub rtt_cache: Arc<AtomicU32>,
    pub notify: Option<Arc<BackendNotify>>,
    pub scheduler: Arc<SchedulerBackendState>,
    /// 跨路径探针/回包投递通道（cap 33）。发送循环排空，
    /// 读循环经 on_frame 投递回调度器。None = 探针未接线（该连接不参与探针）。
    /// Mutex 包裹以允许 Arc<Backend> 后的延迟设置（服务端握手时才有 connIndex）。
    pub probe_ch: Mutex<Option<Sender<Vec<u8>>>>,
    /// 本后端所属的物理连接槽位编号（握手 BrutalConnIndex，两端同槽位编号）。
    /// 0x07 active-paths 位图据此构造：bit i = connIndex i 的 Backend 活跃。
    /// usize::MAX = 未注册（本机 TAP 等无槽位语义路径），注册时写入
    /// （对齐 Go Backend.connIndex，-1 表示无槽位）。
    pub conn_index: AtomicUsize,
    /// peer_active_at 最近一次收到对端 0x07 active-paths 帧且本槽位在其活跃
    /// 位图中的时刻（unix ns；0=从未）。快照按窗口判过期。挂在 Backend 上，
    /// 服务端 conn_registry（index→Backend）据此刷新（对齐 Go connInfo.peerActiveAt）。
    pub peer_active_at: AtomicU64,
}

impl Backend {
    /// 读取 connIndex；未注册返回 None。
    #[inline]
    pub fn conn_index(&self) -> Option<usize> {
        let idx = self.conn_index.load(Ordering::Relaxed);
        if idx == usize::MAX {
            None
        } else {
            Some(idx)
        }
    }

    #[inline]
    pub fn set_conn_index(&self, idx: usize) {
        self.conn_index.store(idx, Ordering::Relaxed);
    }
}

impl AdaptiveBackend for Backend {
    #[inline]
    fn scheduler_state(&self) -> &SchedulerBackendState {
        &self.scheduler
    }
    #[inline]
    fn scheduler_rtt_us(&self) -> u32 {
        self.rtt_cache.load(Ordering::Relaxed)
    }
    #[inline]
    fn scheduler_queue_len(&self) -> usize {
        self.owned_batches
            .as_deref()
            .map(OwnedBatchQueue::len_frames)
            .unwrap_or_else(|| self.ch.len())
    }
    #[inline]
    fn scheduler_queue_capacity(&self) -> usize {
        self.owned_batches
            .as_deref()
            .map(OwnedBatchQueue::capacity_frames)
            .unwrap_or_else(|| self.ch.capacity().unwrap_or(4096))
    }
}

/// 探针调度器的目标抽象实现：Backend 提供 probe_ch 投递与单向时延发布。
impl crate::probe_scheduler::ProbeTarget for Backend {
    #[inline]
    fn scheduler_state(&self) -> &SchedulerBackendState {
        &self.scheduler
    }

    #[inline]
    fn push_probe(&self, payload: Vec<u8>) -> bool {
        let ok = match self.probe_ch.lock().as_ref() {
            Some(tx) => tx.try_send(payload).is_ok(),
            None => false,
        };
        if ok {
            // Wake the owning mio event loop immediately so idle backends do not
            // trap RTT/measurement probes in probe_ch until unrelated data arrives.
            if let Some(n) = &self.notify {
                n.wake();
            }
        }
        ok
    }

    #[inline]
    fn publish_one_way(
        &self,
        fwd: Option<(u64, u64)>, // (选路 rank 编码, 显示 µs)
        ret: Option<(u64, u64)>,
        ret_congest_us: Option<i64>,
        updated_ms: u64,
    ) {
        let st = &self.scheduler;
        if let Some((rank, display)) = fwd {
            st.fwd_rank_us.store(rank, Ordering::Relaxed);
            st.fwd_one_way_us.store(display, Ordering::Relaxed);
        }
        if let Some((rank, display)) = ret {
            st.ret_rank_us.store(rank, Ordering::Relaxed);
            st.ret_one_way_us.store(display, Ordering::Relaxed);
        }
        if let Some(congest) = ret_congest_us {
            st.ret_congest_us.store(congest, Ordering::Relaxed);
        }
        st.probe_updated_at.store(updated_ms, Ordering::Relaxed);
    }

    #[inline]
    fn note_probe_timeout(&self) {
        self.scheduler.probe_timeout_streak.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn note_probe_reply(&self) {
        self.scheduler.probe_timeout_streak.store(0, Ordering::Relaxed);
    }
}

/// 异步聚合端口，分发行为对齐 Go AsyncPort.dispatchBatch：
/// - 挂载 XOR FEC 编码器时：数据帧 MinRTT 单路发送，校验帧只发一份并在健康连接间轮转；
/// - 普通模式：MinRTT 单路发送。
pub struct AsyncPort {
    pub id: String,
    tx_seq: AtomicU32,
    backends: RwLock<Vec<Arc<Backend>>>,
    // 后端列表在读锁保护期间索引稳定；用原子索引代替每包
    // Mutex<Weak<Backend>> + upgrade/Arc 比较。
    preferred: AtomicUsize,
    adaptive: AdaptivePortState,
    parity_cursor: AtomicUsize,
    encoder: Mutex<Option<FecEncoder>>,
    fec_mode: Mutex<FecTxModeState>,
    encoder_enabled: AtomicBool,
    // parity 分发策略码（0=auto, 1=near，对齐 Go fecStrategy）与 near 窗口（µs，
    // 对齐 Go fecNearWindowUS）。set_fec_strategy 热更，pick 每帧读取。
    fec_strategy: AtomicI32,
    fec_near_window_us: AtomicU64,
    dropped: AtomicU64,
    parity_sent: AtomicU64,
    sequence_exhausted: AtomicBool,
    // dispatch 模式（enable_dispatch）：生产者只做有界入队，seq 分配/成批/
    // 自适应选路/唤醒全部移到端口自己的 dispatch 线程——对齐 Go AsyncPort.run，
    // 把这些每帧成本从共享的 TAP 读线程上摘掉并按批摊薄。
    dispatch_tx: std::sync::OnceLock<Sender<FramePayload>>,
}

/// TLSVPN_PORT_DISPATCH=1 启用端口级 dispatch 线程（候选旗标，ABBA 证据出来前默认关）。
pub fn port_dispatch_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("TLSVPN_PORT_DISPATCH").as_deref() == Ok("1"))
}

const DISPATCH_QUEUE_FRAMES: usize = 4096;
// 对齐 Go streamTLSBatchSoftLimit 的单批字节上限。
const DISPATCH_BATCH_MAX_BYTES: u64 = 12 * 1024;
// Go：交互突发给一次极短合批机会；持续满载时队列非空，热路径不睡眠。
const DISPATCH_COALESCE_US: u64 = 150;
// Go waitForBackendSlot 的拥塞等待步长。
const DISPATCH_SLOT_WAIT_US: u64 = 50;

impl AsyncPort {
    pub fn new(id: String) -> Self {
        Self {
            id,
            tx_seq: AtomicU32::new(0),
            backends: RwLock::new(Vec::new()),
            preferred: AtomicUsize::new(usize::MAX),
            adaptive: AdaptivePortState::default(),
            parity_cursor: AtomicUsize::new(0),
            encoder: Mutex::new(None),
            fec_mode: Mutex::new(FecTxModeState::default()),
            encoder_enabled: AtomicBool::new(false),
            fec_strategy: AtomicI32::new(0),
            fec_near_window_us: AtomicU64::new(
                (crate::fec::FEC_NEAR_WINDOW_DEFAULT_MS as u64) * 1000,
            ),
            dropped: AtomicU64::new(0),
            parity_sent: AtomicU64::new(0),
            sequence_exhausted: AtomicBool::new(false),
            dispatch_tx: std::sync::OnceLock::new(),
        }
    }

    /// 热更 routing_algo（对齐 Go AsyncPort.routingAlgo 的原子 store；pick 每批
    /// 读取，配置变更即生效）。未知值归一化为 auto。
    pub fn set_routing_algo(&self, algo: &str) {
        self.adaptive.set_routing_algo(algo);
    }

    /// 设定路径健康罚时单位值（µs，对齐 Go SetSchedHealthPenaltyUs）：每次探针
    /// 连续超时/每个 200ms 窗重传段在排名键上加的微秒数。0=禁用。调度器每批读取。
    pub fn set_sched_health_penalty_us(&self, us: i64) {
        self.adaptive.set_sched_health_penalty_us(us);
    }

    /// 热更资格门准入窗口（ms，对齐 Go SetSchedEnvelopeMs）。rttMode 回程拥塞
    /// 门按此窗口判定。
    pub fn set_sched_envelope_ms(&self, ms: i64) {
        self.adaptive.set_sched_envelope_ms(ms);
    }

    /// 热更 FEC parity 分发策略 + near 窗口（对齐 Go AsyncPort.SetFecStrategy/窗口
    /// 的原子 store；pick 每帧读取，配置变更即生效）。窗口夹取到 [1,100]ms。
    pub fn set_fec_strategy(&self, strategy: &str, near_window_ms: i64) {
        self.fec_strategy
            .store(crate::fec::fec_strategy_code(strategy), Ordering::Relaxed);
        let ms = near_window_ms.clamp(
            crate::fec::FEC_NEAR_WINDOW_MIN_MS,
            crate::fec::FEC_NEAR_WINDOW_MAX_MS,
        );
        self.fec_near_window_us
            .store((ms as u64) * 1000, Ordering::Relaxed);
    }

    /// 启用端口级 dispatch 线程（冷路径，每端口最多一次）。
    ///
    /// 线程持有 Weak：端口销毁时 input Sender 随之释放，recv 断开即退出，
    /// 不会把端口生命周期钉在线程上。
    pub fn enable_dispatch(port: &Arc<AsyncPort>) {
        let (tx, rx) = bounded::<FramePayload>(DISPATCH_QUEUE_FRAMES);
        if port.dispatch_tx.set(tx).is_err() {
            return;
        }
        let weak = Arc::downgrade(port);
        let name = format!("port-dispatch-{}", port.id);
        std::thread::Builder::new()
            .name(name)
            .spawn(move || dispatch_loop(weak, rx))
            .expect("spawn port dispatch thread");
    }

    #[inline]
    fn dispatch_enqueued(&self, payload: FramePayload) {
        match self.dispatch_tx.get() {
            Some(tx) => match tx.try_send(payload) {
                Ok(()) => {}
                Err(TrySendError::Full(p)) | Err(TrySendError::Disconnected(p)) => {
                    self.drop_n(1);
                    p.release();
                }
            },
            None => self.write_payload(payload),
        }
    }

    /// 挂载 XOR FEC 编码器（须在数据流开始前调用一次）
    pub fn attach_encoder(&self, k: usize, ic: Option<Arc<InnerCipher>>) {
        *self.encoder.lock() = Some(FecEncoder::new(k, ic));
        self.encoder_enabled.store(true, Ordering::Release);
    }

    pub fn reset_epoch(&self, k: usize, ic: Option<Arc<InnerCipher>>) {
        self.tx_seq.store(0, Ordering::Release);
        self.sequence_exhausted.store(false, Ordering::Release);
        self.parity_cursor.store(0, Ordering::Release);
        self.fec_mode.lock().reset();
        for backend in self.backends.read().iter() {
            backend.fec_fence_gen.store(0, Ordering::Release);
        }
        let enabled = k >= crate::fec::FEC_MIN_GROUP;
        if !enabled {
            self.encoder_enabled.store(false, Ordering::Release);
        }
        *self.encoder.lock() = if enabled {
            Some(FecEncoder::new(k, ic))
        } else {
            None
        };
        if enabled {
            self.encoder_enabled.store(true, Ordering::Release);
        }
    }

    pub fn is_sequence_exhausted(&self) -> bool {
        self.sequence_exhausted.load(Ordering::Acquire)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn parity_sent(&self) -> u64 {
        self.parity_sent.load(Ordering::Relaxed)
    }

    pub fn fec_tx_armed(&self) -> bool {
        if !self.encoder_enabled.load(Ordering::Acquire) {
            return false;
        }
        self.encoder
            .lock()
            .as_ref()
            .map(|enc| enc.armed())
            .unwrap_or(false)
    }

    pub fn scheduler_paths(&self) -> Vec<(u32, SchedulerSnapshot)> {
        self.backends
            .read()
            .iter()
            .map(|b| (b.rtt_cache.load(Ordering::Relaxed), b.scheduler.snapshot()))
            .collect()
    }

    pub fn diagnostic_paths(&self) -> Vec<(String, u32, SchedulerSnapshot)> {
        self.backends
            .read()
            .iter()
            .map(|b| {
                (
                    b.conn_id.lock().clone(),
                    b.rtt_cache.load(Ordering::Relaxed),
                    b.scheduler.snapshot(),
                )
            })
            .collect()
    }

    pub fn register_backend(&self, backend: Arc<Backend>) {
        self.backends.write().push(backend);
    }
    pub fn unregister_backend(&self, ch_to_remove: &Sender<VPNFrame>) {
        self.backends
            .write()
            .retain(|b| !b.ch.same_channel(ch_to_remove));
        // 后端删除会改变 Vec 索引；这是冷路径，直接让下一帧重新评分。
        self.preferred.store(usize::MAX, Ordering::Release);
    }

    /// 0x07 active-paths 广播器只读快照：当前后端表克隆（持锁期间复制 Arc）。
    /// 广播是 500ms 周期旁路信号，非热路径，锁成本可忽略。
    pub fn backend_snapshot(&self) -> Vec<Arc<Backend>> {
        self.backends.read().clone()
    }

    /// 0x07 广播器的 preferred 回落：返回当前首选后端的 connIndex（无则 None）。
    /// preferred 存的是 backends 数组索引（对齐 Go preferred *Backend），
    /// 索引可能过期（后端被摘除后 CAS 清成 MAX），需回表校验。
    pub fn preferred_conn_index(&self) -> Option<usize> {
        let idx = self.preferred.load(Ordering::Acquire);
        if idx == usize::MAX {
            return None;
        }
        self.backends
            .read()
            .get(idx)
            .and_then(|b| b.conn_index())
    }

    fn drop_n(&self, n: u64) {
        if n > 0 {
            self.dropped.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// 尝试把 payload 所有权直接投递给单个后端。Owned(Vec) 与
    /// Shared(Arc<Vec>) 都会在 TrySendError 时原样返回，因此 fallback
    /// 到其它物理路径不需要复制 payload。
    #[inline]
    fn try_send_payload_to(
        &self,
        b: &Backend,
        seq: u32,
        data: FramePayload,
    ) -> Result<(), FramePayload> {
        let bytes = data.as_slice().len() as u64;
        b.scheduler.add_queued(bytes);
        if let Some(queue) = &b.owned_batches {
            return match queue.try_push(VPNFrame { seq, data }, bytes) {
                Ok(()) => {
                    if let Some(n) = &b.notify {
                        n.wake();
                    }
                    Ok(())
                }
                Err(frame) => {
                    b.scheduler.complete_queued(bytes);
                    Err(frame.data)
                }
            };
        }
        match b.ch.try_send(VPNFrame { seq, data }) {
            Ok(()) => {
                if let Some(n) = &b.notify {
                    n.wake();
                }
                Ok(())
            }
            Err(TrySendError::Full(frame)) | Err(TrySendError::Disconnected(frame)) => {
                b.scheduler.complete_queued(bytes);
                Err(frame.data)
            }
        }
    }

    fn try_send_payload_to_fenced(
        &self,
        b: &Backend,
        seq: u32,
        data: FramePayload,
        control: Option<FecModeControl>,
    ) -> Result<(), FramePayload> {
        if let Some(control) = control {
            if b.fec_fence_gen.load(Ordering::Acquire) < control.generation {
                let control_payload = FramePayload::Owned(control.encode().to_vec());
                if let Err(returned) = self.try_send_payload_to(b, 0, control_payload) {
                    returned.release();
                    return Err(data);
                }
                // Channel enqueue completed before publication. Any thread that
                // observes this generation can only enqueue governed data after
                // the control record already exists in this backend FIFO.
                b.fec_fence_gen.store(control.generation, Ordering::Release);
            }
        }
        self.try_send_payload_to(b, seq, data)
    }

    fn send_payload_to(&self, b: &Backend, seq: u32, data: FramePayload) -> u64 {
        match self.try_send_payload_to(b, seq, data) {
            Ok(()) => 0,
            Err(data) => {
                self.drop_n(1);
                data.release();
                1
            }
        }
    }

    /// 数据面投递：优先 selected path；若选择与 enqueue 之间该队列瞬时塞满，
    /// 从 TrySendError 取回同一个 Owned/Shared payload，再 move 到其它健康路径。
    fn send_data_payload_to_any(
        &self,
        backends: &[Arc<Backend>],
        preferred_idx: Option<usize>,
        seq: u32,
        data: FramePayload,
        control: Option<FecModeControl>,
    ) -> Option<usize> {
        let bytes = data.as_slice().len() as u64;
        let mut data = data;

        if let Some(idx) = preferred_idx {
            if idx < backends.len() {
                match self.try_send_payload_to_fenced(&backends[idx], seq, data, control) {
                    Ok(()) => {
                        backends[idx].scheduler.note_assigned(bytes);
                        return Some(idx);
                    }
                    Err(returned) => data = returned,
                }
            }
        }

        for (idx, b) in backends.iter().enumerate() {
            if Some(idx) == preferred_idx || Self::backend_score(b).is_none() {
                continue;
            }
            match self.try_send_payload_to_fenced(b, seq, data, control) {
                Ok(()) => {
                    b.scheduler.note_assigned(bytes);
                    return Some(idx);
                }
                Err(returned) => data = returned,
            }
        }

        self.drop_n(1);
        data.release();
        None
    }

    fn backend_has_capacity(b: &Backend, required_frames: usize) -> bool {
        let (q_len, capacity) = if let Some(queue) = b.owned_batches.as_deref() {
            (queue.len_hint(), queue.capacity_frames())
        } else {
            (b.ch.len(), b.ch.capacity().unwrap_or(4096))
        };
        // Preserve the two-slot reserve and require room for the entire batch.
        capacity.saturating_sub(q_len) > required_frames.saturating_add(1)
    }

    fn backend_score(b: &Backend) -> Option<u32> {
        if !Self::backend_has_capacity(b, 1) {
            return None;
        }
        let q_len = b
            .owned_batches
            .as_deref()
            .map(|queue| queue.len_hint())
            .unwrap_or_else(|| b.ch.len());
        let rtt = b.rtt_cache.load(Ordering::Relaxed);
        let mut penalty = if q_len > 10 {
            (q_len as u64 - 10) * 1000
        } else {
            0
        };
        // TCP 重传惩罚（对齐 Go backendScore + retransPenaltyUS）：丢包路径的
        // 时延地板对丢包不敏感，兜底选择与 parity 轮转要能避开正在丢段的路径。
        penalty += b.scheduler.retrans_delta.load(Ordering::Relaxed) as u64
            * crate::adaptive_multipath::RETRANS_PENALTY_US;
        Some((rtt as u64 + penalty).min(u32::MAX as u64) as u32)
    }

    /// Adaptive byte-aware data-path selection. Parity keeps the legacy health picker.
    fn selected_data_backend_index(
        &self,
        backends: &[Arc<Backend>],
        incoming_bytes: u64,
    ) -> Option<usize> {
        let current = self.preferred.load(Ordering::Relaxed);
        let preferred = (current < backends.len()).then_some(current);
        let picked = self
            .adaptive
            .pick_with_min_queue_slots(backends, preferred, incoming_bytes, 1);
        if let Some(idx) = picked {
            self.preferred.store(idx, Ordering::Relaxed);
        }
        picked
    }

    /// parity 只需被会话级 decoder 收到一份。多连接时从轮转游标开始，
    /// 优先选择与当前 data path 不同且队列健康的后端，兼顾路径分散和 1/K 带宽。
    /// near 策略（fec_strategy=near）额外要求候选去程单程时延 ≤ 数据路径 fwd +
    /// 窗口；全部后端都不合格时返回 None，由调用方抑制本次 parity（对齐 Go
    /// pickParityBackend）。
    fn parity_backend_index(
        &self,
        backends: &[Arc<Backend>],
        data_idx: Option<usize>,
    ) -> Option<usize> {
        if backends.is_empty() {
            return None;
        }
        let near_only = self.fec_strategy.load(Ordering::Relaxed) == 1;
        let window_us = self.fec_near_window_us.load(Ordering::Relaxed);
        let start = self.parity_cursor.fetch_add(1, Ordering::Relaxed) % backends.len();
        let data = data_idx.and_then(|i| backends.get(i));
        if backends.len() > 1 {
            for offset in 0..backends.len() {
                let idx = (start + offset) % backends.len();
                if Some(idx) == data_idx {
                    continue;
                }
                if near_only && !Self::parity_near_eligible(&backends[idx], data, window_us) {
                    continue;
                }
                if Self::backend_score(&backends[idx]).is_some() {
                    return Some(idx);
                }
            }
        }
        if let Some(idx) = data_idx {
            if idx < backends.len() && Self::backend_score(&backends[idx]).is_some() {
                return Some(idx);
            }
        }
        for offset in 0..backends.len() {
            let idx = (start + offset) % backends.len();
            if near_only && !Self::parity_near_eligible(&backends[idx], data, window_us) {
                continue;
            }
            if Self::backend_score(&backends[idx]).is_some() {
                return Some(idx);
            }
        }
        // 全部后端都不合格（stalled/队满，或 near 下全部窗口外）：抑制 parity。
        // 原实现无条件返回 Some(start)，是 near 语义的违例出口，且大概率入队失败丢帧。
        None
    }

    /// near 窗口资格：候选去程单程时延 ≤ 数据路径 fwd + 窗口。任一侧探针未收敛
    /// 时宽松返回 true（对齐 Go parityNearEligible：跨尺度比较会把未收敛候选
    /// 系统性排除在窗口外，bootstrap 期 parity 全部退化到数据路径）。
    fn parity_near_eligible(
        b: &Arc<Backend>,
        data: Option<&Arc<Backend>>,
        window_us: u64,
    ) -> bool {
        let Some(data) = data else {
            return false;
        };
        if b.scheduler_one_way_converged().is_none()
            || data.scheduler_one_way_converged().is_none()
        {
            return true;
        }
        let b_us = crate::adaptive_multipath::AdaptivePortState::backend_one_way_us(
            b.as_ref(),
        );
        let d_us = crate::adaptive_multipath::AdaptivePortState::backend_one_way_us(
            data.as_ref(),
        );
        b_us <= d_us + window_us as i64
    }

    /// VSwitch/reorder 入口：上游确实共享时保留 Arc；若当前已是唯一 owner，
    /// 立即 try_unwrap 回 pooled Vec，让 backend/TLS 热路径不再承担 Arc 生命周期。
    pub fn write_frame(&self, frame: Arc<Vec<u8>>) {
        self.write_owned_payload(FramePayload::from_shared(frame));
    }

    /// Client TAP 等天然唯一 owner 的入口：直接移动 pooled Vec，避免每个以太帧
    /// 都为 Arc 控制块做一次 heap allocation/free。
    pub fn write_owned_frame(&self, frame: Vec<u8>) {
        self.write_owned_payload(FramePayload::Owned(frame));
    }

    /// write_frame/write_owned_frame 的统一入口：dispatch 模式下只做有界入队
    /// （seq/选路/成批移交给 dispatch 线程），否则维持原直发语义。
    pub fn write_owned_payload(&self, payload: FramePayload) {
        if payload.is_empty() {
            payload.release();
            return;
        }
        self.dispatch_enqueued(payload);
    }

    pub fn write_payload_batch(&self, frames: &mut Vec<FramePayload>) {
        if self.dispatch_tx.get().is_some() {
            for data in frames.drain(..) {
                self.write_owned_payload(data);
            }
            return;
        }
        let backends = self.backends.read();
        let queue = if backends.len() == 1 && !self.encoder_enabled.load(Ordering::Acquire) {
            backends[0].owned_batches.as_deref()
        } else { None };
        let Some(queue) = queue else {
            drop(backends);
            for frame in frames.drain(..) { self.write_payload(frame); }
            return;
        };
        let b = &backends[0];
        let mut inner = queue.inner.lock();
        let mut accepted = 0;
        let mut accepted_bytes = 0;
        for data in frames.drain(..) {
            if data.is_empty() { data.release(); continue; }
            if inner.frames >= queue.capacity_frames.saturating_sub(2) {
                self.drop_n(1); data.release(); continue;
            }
            let Some(seq) = self.next_seq() else {
                self.drop_n(1); data.release(); continue;
            };
            let bytes = data.len() as u64;
            b.scheduler.add_queued(bytes);
            OwnedBatchQueue::push_locked(&mut inner, VPNFrame { seq, data }, bytes, queue.max_batch_frames);
            accepted += 1;
            accepted_bytes += bytes;
        }
        b.scheduler.note_assigned(accepted_bytes);
        drop(inner);
        if accepted != 0 {
            if let Some(n) = &b.notify { n.wake(); }
        }
    }

    fn write_payload(&self, frame: FramePayload) {
        if frame.is_empty() {
            frame.release();
            return;
        }
        let incoming_bytes = frame.as_slice().len() as u64;
        let backends = self.backends.read();
        if backends.is_empty() {
            self.drop_n(1);
            frame.release();
            return;
        }

        // 所有后端都达到高水位时，在消耗线路 seq/FEC 槽位之前直接丢弃。
        if !backends.iter().any(|b| Self::backend_score(b).is_some()) {
            self.drop_n(1);
            frame.release();
            return;
        }

        let Some(seq) = self.next_seq() else {
            self.drop_n(1);
            frame.release();
            return;
        };

        // FEC-enabled dispatch serializes topology observation, encoder state and
        // fence publication. The control itself is sent only on the backend that
        // actually accepts governed data after scheduler fallback.
        let (parity, current_control) = if self.encoder_enabled.load(Ordering::Relaxed) {
            let mut mode = self.fec_mode.lock();
            let mut encoder = self.encoder.lock();
            if let Some(enc) = encoder.as_mut() {
                enc.set_physical_path_count(backends.len());
                let _ = mode.observe(backends.len(), seq, enc.group_size());
                let control = mode.current();
                (enc.add(seq, frame.as_slice()), control)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let selected_idx = self.selected_data_backend_index(&backends, incoming_bytes);
        let data_idx =
            self.send_data_payload_to_any(&backends, selected_idx, seq, frame, current_control);

        if let Some(par) = parity {
            if backends.len() < 2 {
                release_frame_vec(par);
                return;
            }
            self.parity_sent.fetch_add(1, Ordering::Relaxed);
            let parity_bytes = par.len() as u64;
            let par = FramePayload::Owned(par);
            if let Some(idx) = self.parity_backend_index(&backends, data_idx) {
                let dropped = self.send_payload_to(&backends[idx], 0, par);
                if dropped == 0 {
                    backends[idx].scheduler.note_fec_assigned(parity_bytes);
                }
            } else {
                self.drop_n(1);
                par.release();
            }
        }
    }

    fn next_seq(&self) -> Option<u32> {
        loop {
            let current = self.tx_seq.load(Ordering::Acquire);
            if current == u32::MAX {
                self.sequence_exhausted.store(true, Ordering::Release);
                return None;
            }
            if self
                .tx_seq
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(current + 1);
            }
        }
    }

    /// Wait until one backend can accept the complete upcoming batch while
    /// retaining the two reserved queue slots. The dispatch thread is the sole
    /// batch producer, so the queue cannot become fuller before enqueue.
    fn wait_backend_slots(&self, required_frames: usize) -> bool {
        loop {
            let backends = self.backends.read();
            if backends.is_empty() {
                return false;
            }
            let ready = backends
                .iter()
                .any(|b| Self::backend_has_capacity(b, required_frames));
            drop(backends);
            if ready {
                return true;
            }
            if crate::client::EXIT.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::sleep(Duration::from_micros(DISPATCH_SLOT_WAIT_US));
        }
    }

    /// dispatch 线程的成批下发：每批一次自适应选路（Go 语义，按批字节计费）、
    /// 一次批量入队、一次唤醒。FEC 挂载时退回逐帧 write_payload，保持
    /// fence/parity 的既有语义不变。
    fn dispatch_owned_batch(&self, batch: &mut Vec<FramePayload>, batch_bytes: u64) {
        if batch.is_empty() {
            return;
        }
        if self.encoder_enabled.load(Ordering::Relaxed) {
            for f in batch.drain(..) {
                self.write_payload(f);
            }
            return;
        }
        let total_frames = batch.len() as u64;
        let backends = self.backends.read();
        if backends.is_empty() {
            drop(backends);
            self.drop_n(total_frames);
            for f in batch.drain(..) {
                f.release();
            }
            return;
        }
        let current = self.preferred.load(Ordering::Relaxed);
        let preferred = (current < backends.len()).then_some(current);
        let picked = self.adaptive.pick_with_min_queue_slots(
            &backends,
            preferred,
            batch_bytes,
            batch.len(),
        );
        if let Some(idx) = picked {
            self.preferred.store(idx, Ordering::Relaxed);
        }
        let Some(mut idx) = picked else {
            drop(backends);
            self.drop_n(total_frames);
            for f in batch.drain(..) {
                f.release();
            }
            return;
        };

        // seq 在等待空位之后分配：溢出时帧直接归池，不占用序号。
        let mut frames: Vec<VPNFrame> = Vec::with_capacity(batch.len());
        let mut seq_bytes = 0u64;
        for f in batch.drain(..) {
            match self.next_seq() {
                Some(seq) => {
                    seq_bytes += f.len() as u64;
                    frames.push(VPNFrame { seq, data: f });
                }
                None => {
                    self.drop_n(1);
                    f.release();
                }
            }
        }
        if frames.is_empty() {
            return;
        }

        // FIFO 前缀批量入队；等待空位 + 本线程是唯一生产者保证首选后端
        // 足以容纳整批，fallback 循环只是防御（后端在等待期被注销等冷路径）。
        let mut remaining_bytes = seq_bytes;
        let mut attempts = 0usize;
        loop {
            if frames.is_empty() || attempts > backends.len() {
                break;
            }
            attempts += 1;
            let Some(b) = backends.get(idx) else {
                break;
            };
            match b.owned_batches.as_deref() {
                Some(queue) => {
                    b.scheduler.add_queued(remaining_bytes);
                    let (count, accepted_bytes) = queue.try_push_batch(&mut frames);
                    if accepted_bytes < remaining_bytes {
                        b.scheduler.complete_queued(remaining_bytes - accepted_bytes);
                    }
                    remaining_bytes = remaining_bytes.saturating_sub(accepted_bytes);
                    if count != 0 {
                        b.scheduler.note_assigned(accepted_bytes);
                        if let Some(n) = &b.notify {
                            n.wake();
                        }
                    }
                    if frames.is_empty() {
                        break;
                    }
                }
                None => {
                    // legacy 通道后端（TAP 汇聚/测试）：逐帧 send_payload_to。
                    for f in frames.drain(..) {
                        let bytes = f.data.len() as u64;
                        let dropped = self.send_payload_to(b, f.seq, f.data);
                        if dropped == 0 {
                            b.scheduler.note_assigned(bytes);
                        }
                    }
                    break;
                }
            }
            // 换下一个健康后端继续收尾；全满则丢剩余帧（seq 已分配，
            // 与 send_data_payload_to_any 的 fallback 语义一致）。
            let next = (0..backends.len())
                .find(|&i| i != idx && Self::backend_score(&backends[i]).is_some());
            match next {
                Some(i) => idx = i,
                None => break,
            }
        }
        let leftover = frames.len() as u64;
        if leftover != 0 {
            self.drop_n(leftover);
            for f in frames.drain(..) {
                f.data.release();
            }
        }
    }
}

/// 端口 dispatch 线程主循环（对齐 Go AsyncPort.run 的数据分支）：
/// 阻塞收帧 → 等待后端空位 → 成批（12KiB 上限，队列瞬时为空时给一次
/// 150µs 合批机会）→ 每批一次选路 + 一次入队 + 一次唤醒。
fn dispatch_loop(port: std::sync::Weak<AsyncPort>, rx: Receiver<FramePayload>) {
    let mut batch: Vec<FramePayload> = Vec::with_capacity(16);
    loop {
        // 全部 Sender 释放（端口销毁）→ 退出。Weak 让端口不被线程钉住。
        let Ok(frame) = rx.recv() else {
            return;
        };
        let Some(p) = port.upgrade() else {
            frame.release();
            return;
        };
        if frame.is_empty() {
            frame.release();
            continue;
        }
        let mut batch_bytes = frame.len() as u64;
        batch.push(frame);
        if rx.is_empty() && batch_bytes < DISPATCH_BATCH_MAX_BYTES {
            // Give a sparse burst one bounded coalescing opportunity without
            // imposing a fixed sleep on sustained traffic. A producer that
            // supplies the next frame wakes this wait immediately; only an
            // actually idle queue pays the full coalescing timeout.
            if let Ok(f) = rx.recv_timeout(Duration::from_micros(DISPATCH_COALESCE_US)) {
                if f.is_empty() {
                    f.release();
                } else {
                    batch_bytes += f.len() as u64;
                    batch.push(f);
                }
            }
        }
        while batch_bytes < DISPATCH_BATCH_MAX_BYTES {
            match rx.try_recv() {
                Ok(f) => {
                    if f.is_empty() {
                        f.release();
                        continue;
                    }
                    batch_bytes += f.len() as u64;
                    batch.push(f);
                }
                Err(_) => break,
            }
        }
        if !p.wait_backend_slots(batch.len()) {
            let dropped = batch.len() as u64;
            for frame in batch.drain(..) {
                frame.release();
            }
            p.drop_n(dropped);
            continue;
        }
        p.dispatch_owned_batch(&mut batch, batch_bytes);
    }
}

struct MacEntry {
    port_id: String,
    // 已解析目标端口。命中单播时省掉第二次 ports DashMap 查找和 String clone。
    // Arc 由 MAC entry 持有到 remove_port/老化删除，生命周期天然安全。
    port: Option<Arc<AsyncPort>>,
    updated_at: Instant,
    static_entry: bool,
}

pub struct VSwitch {
    ports: DashMap<String, Arc<AsyncPort>>,
    mac_table: DashMap<[u8; 6], MacEntry>,
    // 源 MAC 归属校验（None = 不过滤）：会话端口只允许声明本会话注册的 MAC。
    // 共享 PSK 的多客户端场景下，恶意客户端可以声明他人的 srcMAC 把受害者的
    // 表项学习到自己的端口，劫持其下行单播流量（学习表翻转攻击）。
    validate_mac: RwLock<Option<Arc<dyn Fn(&str, &[u8; 6]) -> bool + Send + Sync>>>,
    spoof_drops: AtomicU64,

    // 广播/未知单播洪泛的每端口令牌桶：恶意客户端可以线速广播，洪泛会被
    // 复制到所有端口放大 N 倍。合法 ARP/mDNS 远低于该预算；超预算的帧直接
    // 丢弃（单播不受影响）。
    flood_mu: Mutex<HashMap<String, FloodBudget>>,
    flood_burst: f64,        // 桶容量（突发预算）
    flood_rate_per_sec: f64, // 每秒补充令牌数
    flood_drops: AtomicU64,
    // 豁免洪泛预算的端口（本机 TAP）：网关自己发起的广播不受限
    trusted_port: String,
}

/// 每源端口的洪泛预算（对齐 Go floodBudget）：令牌按时间线性回充
struct FloodBudget {
    tokens: f64,
    last: Instant,
}

impl VSwitch {
    fn with_flood_budgets(burst: f64, rate_per_sec: f64) -> Arc<Self> {
        let vs = Arc::new(Self {
            ports: DashMap::new(),
            mac_table: DashMap::new(),
            validate_mac: RwLock::new(None),
            spoof_drops: AtomicU64::new(0),
            flood_mu: Mutex::new(HashMap::new()),
            // 默认预算覆盖 ~180 Mbps 的纯洪泛流量（1400B 帧）且从不误伤学习
            // 后的单播；线速广播攻击（10 万+ fps）仍被削掉 90% 以上。
            flood_burst: burst,
            flood_rate_per_sec: rate_per_sec,
            flood_drops: AtomicU64::new(0),
            trusted_port: TAP_PORT_ID.to_string(),
        });

        // 垃圾回收协程
        let vs_clone = vs.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(300));
            vs_clone.mac_table.retain(|_, entry| {
                entry.static_entry || entry.updated_at.elapsed() < Duration::from_secs(1800)
            });
        });

        vs
    }

    /// 默认洪泛预算：突发 8192 帧、每秒回充 16384（对齐 Go NewVSwitch）
    pub fn new() -> Arc<Self> {
        Self::with_flood_budgets(8192.0, 16384.0)
    }

    pub fn add_port(&self, id: String, port: Arc<AsyncPort>) {
        self.ports.insert(id, port);
    }

    /// 已认证 session 的注册 MAC 在握手期固定到端口。static entry 生命周期
    /// 与端口一致，因此数据热路径无需每帧 DashMap 源查找/Instant::elapsed/
    /// validate_mac 回调。
    pub fn add_static_mac(&self, port_id: String, mac: [u8; 6]) {
        if mac == [0u8; 6] {
            return;
        }
        // 先解析端口再写 MAC 表，避免在 mac_table shard guard 内再进入 ports
        // DashMap。未注册/测试端口允许 None，转发时回退旧 lookup。
        let port = self.ports.get(&port_id).map(|p| p.value().clone());
        self.mac_table.insert(
            mac,
            MacEntry {
                port_id,
                port,
                updated_at: Instant::now(),
                static_entry: true,
            },
        );
    }

    pub fn remove_port(&self, id: &str) {
        self.ports.remove(id);
        // 回收洪泛预算槽位，否则长期运行下 map 会随断开的会话无限增长
        self.flood_mu.lock().remove(id);
        self.mac_table.retain(|_, entry| entry.port_id != id);
    }

    /// 注入源 MAC 归属校验回调（对齐 Go validateMAC）。
    ///
    /// 注入方应捕获 `Weak<ServerCore>` 而不是 `Arc`——VSwitch 由 ServerCore
    /// 持有，直接捕获 `Arc` 会构成引用环，进程存活期内两者都无法释放。
    pub fn set_validate_mac(&self, f: Arc<dyn Fn(&str, &[u8; 6]) -> bool + Send + Sync>) {
        *self.validate_mac.write() = Some(f);
    }

    /// 冒充他人源 MAC 被整帧丢弃的计数（对齐 Go 的
    /// tlsvpn_spoofed_src_dropped_frames_total）
    pub fn spoof_drops(&self) -> u64 {
        self.spoof_drops.load(Ordering::Relaxed)
    }

    /// 超出每端口洪泛预算被丢弃的广播帧计数（对齐 Go 的
    /// tlsvpn_broadcast_dropped_frames_total）
    pub fn flood_drops(&self) -> u64 {
        self.flood_drops.load(Ordering::Relaxed)
    }

    /// 查询某 MAC 当前的表项归属（测试用：确认冒充帧没有改写受害者表项）
    #[cfg(test)]
    fn mac_port(&self, mac: &[u8; 6]) -> Option<String> {
        self.mac_table.get(mac).map(|e| e.port_id.clone())
    }

    /// MAC 表快照（面板展示，对齐 Go MACSnapshot）
    pub fn mac_snapshot(&self) -> Vec<(String, String, u64)> {
        self.mac_table
            .iter()
            .map(|e| {
                let m = e.key();
                (
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        m[0], m[1], m[2], m[3], m[4], m[5]
                    ),
                    e.value().port_id.clone(),
                    if e.value().static_entry {
                        0
                    } else {
                        e.value().updated_at.elapsed().as_secs()
                    },
                )
            })
            .collect()
    }

    pub fn process_frame(&self, src_port_id: &str, frame: Arc<Vec<u8>>) {
        self.process_frame_inner(src_port_id, None, FramePayload::from_shared(frame));
    }

    /// 天然唯一 owner 的入口（本机 TAP 读线程）：直接移交 pooled Vec，
    /// 免掉 Arc::new + try_unwrap 的每帧控制块分配/释放（对齐 Go ProcessOwnedFrame）。
    pub fn process_owned_frame(&self, src_port_id: &str, frame: Vec<u8>) {
        self.process_frame_inner(src_port_id, None, FramePayload::Owned(frame));
    }

    /// 已认证 session 热路径：registered_mac 在握手期已经固定并写入 static
    /// MAC 表项。每包只比较 6 字节，不再查询源 MAC DashMap 或 sessions 锁。
    pub fn process_session_frame(
        &self,
        src_port_id: &str,
        registered_mac: [u8; 6],
        frame: Arc<Vec<u8>>,
    ) {
        self.process_frame_inner(src_port_id, Some(registered_mac), FramePayload::from_shared(frame));
    }

    /// Only contiguous authenticated unicast runs are grouped. Keep the shard
    /// guard through enqueue, as in the scalar path, so removal cannot send to
    /// a detached port. Broadcast, unknown destinations and spoofing stay scalar.
    pub fn process_session_batch(
        &self, src_port_id: &str, registered_mac: [u8; 6], frames: &mut Vec<Arc<Vec<u8>>>,
    ) {
        let mut input = frames.drain(..).peekable();
        let mut payloads = Vec::with_capacity(8);
        while let Some(frame) = input.next() {
            if registered_mac != [0; 6] && frame.len() >= 14
                && frame[6..12] == registered_mac && frame[0] & 1 == 0 {
                let mut dst = [0; 6];
                dst.copy_from_slice(&frame[..6]);
                if let Some(entry) = self.mac_table.get(&dst) {
                    if entry.port_id != src_port_id {
                        if let Some(port) = entry.port.as_ref() {
                            payloads.push(FramePayload::from_shared(frame));
                            while input.peek().map(|next| next.len() >= 14
                                && next[..6] == dst && next[6..12] == registered_mac).unwrap_or(false) {
                                payloads.push(FramePayload::from_shared(input.next().unwrap()));
                            }
                            port.write_payload_batch(&mut payloads);
                            continue;
                        }
                    }
                }
            }
            self.process_session_frame(src_port_id, registered_mac, frame);
        }
    }

    fn process_frame_inner(
        &self,
        src_port_id: &str,
        registered_mac: Option<[u8; 6]>,
        frame: FramePayload,
    ) {
        if frame.len() < 14 {
            frame.release();
            return;
        }
        tracing::trace!(
            "VSWITCH in: src={} len={} ports={}",
            src_port_id,
            frame.len(),
            self.ports.len()
        );
        let mut dst_mac = [0u8; 6];
        dst_mac.copy_from_slice(&frame[0..6]);
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&frame[6..12]);

        if let Some(registered) = registered_mac.filter(|m| *m != [0u8; 6]) {
            if src_mac != registered {
                self.spoof_drops.fetch_add(1, Ordering::Relaxed);
                frame.release();
                return;
            }
        } else {
            // TAP / legacy-no-MAC 仍走动态学习。static session entry 不可被其它
            // 动态端口覆盖；可信 TAP 可携带相同源 MAC 转发，但不会改写映射。
            let (need_update, static_elsewhere) = match self.mac_table.get(&src_mac) {
                Some(e) if e.static_entry => (false, e.port_id != src_port_id),
                Some(e) => (
                    e.port_id != src_port_id || e.updated_at.elapsed() > Duration::from_secs(5),
                    false,
                ),
                None => (true, false),
            };

            if static_elsewhere && src_port_id != self.trusted_port {
                self.spoof_drops.fetch_add(1, Ordering::Relaxed);
                frame.release();
                return;
            }

            if need_update {
                if let Some(f) = self.validate_mac.read().as_ref() {
                    if !f(src_port_id, &src_mac) {
                        self.spoof_drops.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(
                            "VSWITCH drop spoofed srcMAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} from port {}",
                            src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5],
                            src_port_id
                        );
                        frame.release();
                        return;
                    }
                }

                // 统一锁顺序为 ports -> mac_table。remove_port() 也是先删 ports
                // 再 retain mac_table；如果在 entry shard guard 内再 ports.get()，
                // 会形成 mac -> ports / ports -> mac 的反向锁序并存在死锁风险。
                let learned_port = self.ports.get(src_port_id).map(|p| p.value().clone());

                // entry() 把“检查是否刚被固定”为 static 和更新放进同一 shard lock，
                // 避免握手线程与动态学习线程竞态时覆盖 static mapping。
                match self.mac_table.entry(src_mac) {
                    Entry::Occupied(mut occupied) => {
                        let was_static = occupied.get().static_entry;
                        let different_port = occupied.get().port_id != src_port_id;
                        if was_static && different_port {
                            if src_port_id != self.trusted_port {
                                self.spoof_drops.fetch_add(1, Ordering::Relaxed);
                                frame.release();
                                return;
                            }
                        } else {
                            occupied.insert(MacEntry {
                                port_id: src_port_id.to_string(),
                                port: learned_port.clone(),
                                updated_at: Instant::now(),
                                static_entry: was_static,
                            });
                        }
                    }
                    Entry::Vacant(vacant) => {
                        vacant.insert(MacEntry {
                            port_id: src_port_id.to_string(),
                            port: learned_port,
                            updated_at: Instant::now(),
                            static_entry: false,
                        });
                    }
                }
            }
        }

        let mut fallback_target = None;
        if (dst_mac[0] & 1) == 0 {
            if let Some(entry) = self.mac_table.get(&dst_mac) {
                if entry.port_id == src_port_id {
                    frame.release();
                    return;
                }
                if let Some(port) = entry.port.as_ref() {
                    // write_frame 是有界非阻塞入队；持 mac_table shard 读 guard 到
                    // 本次发送完成，使 remove_port/retain 等待这一小段临界区。
                    port.write_owned_payload(frame);
                    return;
                }
                // 兼容历史/测试 entry：只有没缓存端口时才 clone id + 二次 lookup。
                fallback_target = Some(entry.port_id.clone());
            }
        }

        if let Some(target) = fallback_target {
            if let Some(port) = self.ports.get(&target) {
                port.write_owned_payload(frame);
            } else {
                frame.release();
            }
        } else {
            self.flood(src_port_id, frame);
        }
    }

    /// 洪泛到所有其他端口，但每源端口有独立的广播预算：线速广播会被复制
    /// 到所有端口放大 N 倍，超预算的帧在这里整帧丢弃（单播不受影响——见
    /// process_frame 的分支顺序：只有查不到目标才走到这里）。
    ///
    /// 豁免端口（本机 TAP）不受预算限制：网关自己发起的 ARP/mDNS 不应被
    /// 自己削掉。
    fn flood(&self, exclude_port_id: &str, frame: FramePayload) {
        if exclude_port_id != self.trusted_port && !self.allow_flood(exclude_port_id) {
            self.flood_drops.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                "VSWITCH drop flooded frame over budget from port {}",
                exclude_port_id
            );
            frame.release();
            return;
        }
        // 洪泛需要多端口共享：owned 缓冲只升级一次 Arc，各端口 clone 引用，
        // 最后一份归还热帧池。
        let shared = match frame {
            FramePayload::Owned(buf) => Arc::new(buf),
            FramePayload::Shared(arc) => arc,
        };
        for ref_multi in self.ports.iter() {
            if *ref_multi.key() != exclude_port_id {
                ref_multi.value().write_frame(shared.clone());
            }
        }
        release_shared_frame(shared);
    }

    /// 消耗一个洪泛令牌；令牌按时间线性回充，容量 flood_burst。
    ///
    /// 首次为端口建桶时即消耗一枚——桶满意味着"从此刻起还有 burst 枚预算"，
    /// 若建桶时给满额又直接放行，预算会恒定多出一枚。
    fn allow_flood(&self, src_port_id: &str) -> bool {
        let mut budgets = self.flood_mu.lock();
        let now = Instant::now();
        match budgets.get_mut(src_port_id) {
            None => {
                budgets.insert(
                    src_port_id.to_string(),
                    FloodBudget {
                        tokens: self.flood_burst - 1.0,
                        last: now,
                    },
                );
                true
            }
            Some(b) => {
                let elapsed = now.duration_since(b.last).as_secs_f64();
                if elapsed > 0.0 {
                    b.tokens = (b.tokens + elapsed * self.flood_rate_per_sec).min(self.flood_burst);
                    b.last = now;
                }
                if b.tokens < 1.0 {
                    return false;
                }
                b.tokens -= 1.0;
                true
            }
        }
    }
}

// AtomicBool 保留给会话保活标记使用
pub type SharedFlag = Arc<AtomicBool>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::acquire_frame_vec_overwrite;
    use std::sync::atomic::AtomicU32;

    fn owned_test_frame(seq: u32, bytes: usize) -> VPNFrame {
        VPNFrame {
            seq,
            data: FramePayload::Owned(vec![seq as u8; bytes]),
        }
    }

    #[test]
    fn queue_batch_accepts_fifo_prefix_without_losing_rejected_storage() {
        let queue = OwnedBatchQueue::new(2);
        let mut input = vec![owned_test_frame(1, 60), owned_test_frame(2, 70), owned_test_frame(3, 80)];
        let ptr = input[2].data.data_ptr();
        assert_eq!(queue.try_push_batch(&mut input), (2, 130));
        assert_eq!(input.len(), 1);
        assert_eq!(input[0].data.data_ptr(), ptr);
        let batch = queue.try_pop_fitting(1024).unwrap();
        assert_eq!(batch.frames.iter().map(|f| f.seq).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(batch.bytes, 130);
        assert!(queue.is_empty());
    }

    #[test]
    fn port_batch_preserves_owned_buffers_accounting_headroom_and_sequence_limit() {
        let port = AsyncPort::new("batch-test".into());
        let (mut backend, _rx) = make_backend();
        let queue = Arc::new(OwnedBatchQueue::new(4));
        Arc::get_mut(&mut backend).unwrap().owned_batches = Some(queue.clone());
        port.register_backend(backend.clone());
        let first = vec![7; 64];
        let ptr = first.as_ptr();
        let mut input = vec![FramePayload::Owned(first), FramePayload::Owned(vec![8; 65]), FramePayload::Owned(vec![9; 66])];
        port.write_payload_batch(&mut input);
        assert!(input.is_empty());
        assert_eq!(queue.len_frames(), 2);
        assert_eq!(port.tx_seq.load(Ordering::Relaxed), 2);
        assert_eq!(port.dropped.load(Ordering::Relaxed), 1);
        let batch = queue.try_pop_fitting(1024).unwrap();
        assert_eq!(batch.frames[0].data.data_ptr(), ptr);
        assert_eq!(batch.bytes, 129);
        assert_eq!(batch.frames.iter().map(|f| f.seq).collect::<Vec<_>>(), [1, 2]);
        backend.scheduler.complete_queued(batch.bytes);
        assert_eq!(backend.scheduler.snapshot().queued_bytes, 0);
        port.tx_seq.store(u32::MAX - 1, Ordering::Release);
        port.write_payload_batch(&mut vec![FramePayload::Owned(vec![1]), FramePayload::Owned(vec![2])]);
        assert!(port.is_sequence_exhausted());
        assert_eq!(queue.try_pop_fitting(1024).unwrap().frames[0].seq, u32::MAX);
        assert!(queue.is_empty());
    }

    #[test]
    fn session_switch_batch_keeps_order_and_rejects_spoofed_frames() {
        let vs = VSwitch::new();
        let port = Arc::new(AsyncPort::new("B".into()));
        let (backend, rx) = make_backend();
        port.register_backend(backend);
        vs.add_port("B".into(), port);
        let src = [2, 0, 0, 0, 0, 1];
        let dst = [2, 0, 0, 0, 0, 2];
        vs.add_static_mac("B".into(), dst);
        let mut input = vec![eth_frame(&dst, &src, &[1]), eth_frame(&dst, &src, &[2]),
            eth_frame(&dst, &[2, 0, 0, 0, 0, 3], &[99]), eth_frame(&dst, &src, &[3])];
        vs.process_session_batch("A", src, &mut input);
        assert!(input.is_empty());
        assert_eq!(drained_last_byte(&rx), [1, 2, 3]);
        assert_eq!(vs.spoof_drops.load(Ordering::Relaxed), 1);
        vs.remove_port("B");
        let mut input = vec![eth_frame(&dst, &src, &[4])];
        vs.process_session_batch("A", src, &mut input);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn owned_batch_queue_coalesces_and_preserves_accounting() {
        let queue = OwnedBatchQueue::new(16);
        assert!(queue.try_push(owned_test_frame(1, 1200), 1200).is_ok());
        assert!(queue.try_push(owned_test_frame(2, 1300), 1300).is_ok());
        assert_eq!(queue.len_frames(), 2);

        let batch = queue.try_pop_fitting(4096).expect("batch must fit");
        assert_eq!(batch.frames.len(), 2);
        assert_eq!(batch.bytes, 2500);
        assert_eq!(batch.frames[0].seq, 1);
        assert_eq!(batch.frames[1].seq, 2);
        assert!(queue.is_empty());
    }

    #[test]
    fn owned_batch_queue_keeps_front_when_wire_budget_is_too_small() {
        let queue = OwnedBatchQueue::new(16);
        assert!(queue.try_push(owned_test_frame(7, 1400), 1400).is_ok());
        assert!(queue.try_push(owned_test_frame(8, 1400), 1400).is_ok());

        assert!(queue.try_pop_fitting(2800).is_none());
        assert_eq!(
            queue.len_frames(),
            2,
            "failed fit must not consume ownership"
        );

        let batch = queue
            .try_pop_fitting(4096)
            .expect("larger budget must drain");
        assert_eq!(batch.frames.len(), 2);
        assert_eq!(batch.bytes, 2800);
    }

    #[test]
    fn owned_batch_queue_capacity_remains_frame_based() {
        let queue = OwnedBatchQueue::new(2);
        assert!(queue.try_push(owned_test_frame(1, 64), 64).is_ok());
        assert!(queue.try_push(owned_test_frame(2, 64), 64).is_ok());
        let rejected = queue
            .try_push(owned_test_frame(3, 64), 64)
            .expect_err("third frame must hit frame capacity");
        assert_eq!(rejected.seq, 3);
        rejected.data.release();
        assert_eq!(queue.len_frames(), 2);
    }

    /// 端口后端 + 它的收帧端：测试需要从这一侧把交换机投来的帧取走
    type TestBackend = (Arc<Backend>, crossbeam_channel::Receiver<VPNFrame>);

    fn make_backend() -> TestBackend {
        let (tx, rx) = crossbeam_channel::bounded(256);
        (
            Arc::new(Backend {
                fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
                scheduler: Arc::new(crate::adaptive_multipath::SchedulerBackendState::default()),
                ch: tx,
                owned_batches: None,
                conn_id: Arc::new(Mutex::new(String::new())),
                rtt_cache: Arc::new(AtomicU32::new(50000)),
                notify: None,
                probe_ch: Mutex::new(None),
                conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
                peer_active_at: std::sync::atomic::AtomicU64::new(0),
            }),
            rx,
        )
    }

    fn make_owned_backend(rtt_us: u32) -> (Arc<Backend>, Receiver<VPNFrame>) {
        let (tx, rx) = bounded(1024);
        (
            Arc::new(Backend {
                fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
                scheduler: Arc::new(crate::adaptive_multipath::SchedulerBackendState::default()),
                ch: tx,
                owned_batches: Some(Arc::new(OwnedBatchQueue::new(1024))),
                conn_id: Arc::new(Mutex::new(String::new())),
                rtt_cache: Arc::new(AtomicU32::new(rtt_us)),
                notify: None,
                probe_ch: Mutex::new(None),
                conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
                peer_active_at: std::sync::atomic::AtomicU64::new(0),
            }),
            rx,
        )
    }

    /// 从后端队列搬空所有帧到 `out`，返回本次搬出的帧数。
    fn drain_backend(b: &Backend, legacy_rx: &Receiver<VPNFrame>, out: &mut Vec<VPNFrame>) -> usize {
        let mut n = 0;
        loop {
            let Some(batch) = try_recv_backend_batch(Some(b), legacy_rx, usize::MAX) else {
                break;
            };
            n += batch.frames.len();
            out.extend(batch.frames);
        }
        n
    }

    #[test]
    fn dispatch_mode_delivers_all_frames_in_order_single_backend() {
        let port = Arc::new(AsyncPort::new("dispatch-single".into()));
        AsyncPort::enable_dispatch(&port);
        let (b, rx) = make_owned_backend(50_000);
        port.register_backend(b);

        const N: usize = 200;
        for i in 0..N {
            let mut f = vec![0u8; 1400];
            f[0] = (i & 0xff) as u8;
            port.write_owned_frame(f);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut got = Vec::new();
        while got.len() < N && Instant::now() < deadline {
            drain_backend(&port.backends.read()[0], &rx, &mut got);
            if got.len() < N {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got.len(), N, "all frames must be delivered");
        let seqs: Vec<u32> = got.iter().map(|f| f.seq).collect();
        let expected: Vec<u32> = (1..=N as u32).collect();
        assert_eq!(seqs, expected, "FIFO order and sequence numbering preserved");
        for f in got {
            f.data.release();
        }
        assert_eq!(port.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn dispatch_mode_assigns_unique_sequences_across_backends() {
        let port = Arc::new(AsyncPort::new("dispatch-multi".into()));
        AsyncPort::enable_dispatch(&port);
        let mut rxs = Vec::new();
        for (i, rtt) in [20_000u32, 21_000, 22_000, 23_000].into_iter().enumerate() {
            let (b, rx) = make_owned_backend(rtt);
            let _ = i;
            port.register_backend(b);
            rxs.push(rx);
        }

        const N: usize = 400;
        for i in 0..N {
            let mut f = vec![0u8; 1400];
            f[0] = (i & 0xff) as u8;
            port.write_owned_frame(f);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seqs = Vec::new();
        while seqs.len() < N && Instant::now() < deadline {
            let backends = port.backends.read();
            for (idx, b) in backends.iter().enumerate() {
                let mut out = Vec::new();
                drain_backend(b, &rxs[idx], &mut out);
                seqs.extend(out.iter().map(|f| f.seq));
                for f in out {
                    f.data.release();
                }
            }
            if seqs.len() < N {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(seqs.len(), N, "all frames delivered across 4 backends");
        seqs.sort_unstable();
        let expected: Vec<u32> = (1..=N as u32).collect();
        assert_eq!(seqs, expected, "sequences unique, dense and in-range");
        assert_eq!(port.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn dispatch_mode_without_backends_drops_before_sequence() {
        let port = Arc::new(AsyncPort::new("dispatch-nobackend".into()));
        AsyncPort::enable_dispatch(&port);
        for _ in 0..8 {
            port.write_owned_frame(vec![0x5a; 1400]);
        }
        // 无后端：帧在 input 队列入口被丢（等待函数立即失败），不消耗线路 seq。
        let deadline = Instant::now() + Duration::from_secs(5);
        while port.dropped.load(Ordering::Relaxed) < 8 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(port.dropped.load(Ordering::Relaxed), 8);
        assert_eq!(port.tx_seq.load(Ordering::Acquire), 0);
    }

    #[test]
    fn process_owned_frame_unicast_and_flood_reach_ports() {
        let vs = VSwitch::new();
        let port = Arc::new(AsyncPort::new("owned-unicast".into()));
        let (b, rx) = make_owned_backend(50_000);
        port.register_backend(b);
        vs.add_port("P1".into(), port.clone());
        let dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        vs.add_static_mac("P1".into(), dst_mac);

        // 单播：owned Vec 直接移交目标端口，不经过 Arc。
        let mut frame = vec![0u8; 1400];
        frame[..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        vs.process_owned_frame(crate::net::TAP_PORT_ID, frame);

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while got.is_empty() && Instant::now() < deadline {
            drain_backend(&port.backends.read()[0], &rx, &mut got);
            if got.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got.len(), 1, "unicast owned frame reaches the port");
        assert_eq!(got[0].seq, 1);
        for f in got {
            f.data.release();
        }

        // 洪泛：owned 缓冲升级成 Arc 一次，广播到其它端口。
        let flood_port = Arc::new(AsyncPort::new("owned-flood-target".into()));
        let (fb, frx) = make_owned_backend(50_000);
        flood_port.register_backend(fb);
        vs.add_port("P2".into(), flood_port.clone());
        let mut frame = vec![0u8; 1400];
        frame[..6].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        vs.process_owned_frame(crate::net::TAP_PORT_ID, frame);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got_flood = Vec::new();
        while got_flood.is_empty() && Instant::now() < deadline {
            drain_backend(&flood_port.backends.read()[0], &frx, &mut got_flood);
            if got_flood.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got_flood.len(), 1, "flooded owned frame reaches other ports");
        for f in got_flood {
            f.data.release();
        }
    }

    /// 端口 dispatch 路径微基准（ABBA 由外部进程按 TLSVPN_PORT_DISPATCH 驱动）。
    ///
    /// 生产者线程模拟本机 TAP 读线程逐帧 process_owned_frame；每后端一个
    /// 消费者线程模拟 TLS writer 批量拉取。直接模式（旗标关）在同一生产者
    /// 线程里逐帧走 write_payload 全流程；dispatch 模式（旗标开）经 input
    /// 队列 + dispatch 线程。输出 PORT_DISPATCH_BENCH 行供脚本汇总。
    #[test]
    #[ignore]
    fn bench_port_dispatch() {
        let frames: usize = std::env::var("TLSVPN_DISPATCH_BENCH_FRAMES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100_000);
        let rounds: usize = std::env::var("TLSVPN_DISPATCH_BENCH_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let conns: usize = std::env::var("TLSVPN_DISPATCH_BENCH_CONNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| (1..=8).contains(n))
            .unwrap_or(4);
        let mode = if port_dispatch_enabled() {
            "dispatch"
        } else {
            "direct"
        };

        let mut poll = mio::Poll::new().expect("bench poll");
        let waker = Arc::new(
            mio::Waker::new(poll.registry(), mio::Token(9_999)).expect("bench waker"),
        );

        for round in 1..=rounds {
            let vs = VSwitch::new();
            let port = Arc::new(AsyncPort::new("bench-port".into()));
            if port_dispatch_enabled() {
                AsyncPort::enable_dispatch(&port);
            }
            let dirty: Arc<ArrayQueue<mio::Token>> = Arc::new(ArrayQueue::new(4096));
            let mut rxs = Vec::new();
            for i in 0..conns {
                let (tx, rx) = bounded(1024);
                port.register_backend(Arc::new(Backend {
                    fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
                    scheduler: Arc::new(
                        crate::adaptive_multipath::SchedulerBackendState::default(),
                    ),
                    ch: tx,
                    owned_batches: Some(Arc::new(OwnedBatchQueue::new(1024))),
                    conn_id: Arc::new(Mutex::new(String::new())),
                    rtt_cache: Arc::new(AtomicU32::new(20_000 + i as u32 * 1_000)),
                    notify: Some(Arc::new(BackendNotify::new(
                        waker.clone(),
                        dirty.clone(),
                        mio::Token(10_000 + i),
                    ))),
                    probe_ch: Mutex::new(None),
                    conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
                    peer_active_at: std::sync::atomic::AtomicU64::new(0),
                }));
                rxs.push(rx);
            }
            vs.add_port("bench-port".into(), port.clone());
            let dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            vs.add_static_mac("bench-port".into(), dst_mac);

            let delivered = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let mut consumers = Vec::new();
            for (i, rx) in rxs.into_iter().enumerate() {
                let port = port.clone();
                let delivered = delivered.clone();
                let stop = stop.clone();
                consumers.push(std::thread::spawn(move || {
                    let b = port.backends.read()[i].clone();
                    let mut out: Vec<VPNFrame> = Vec::with_capacity(64);
                    while !stop.load(Ordering::Relaxed) {
                        out.clear();
                        let n = drain_backend(&b, &rx, &mut out);
                        if n == 0 {
                            std::thread::sleep(Duration::from_micros(100));
                            continue;
                        }
                        delivered.fetch_add(n, Ordering::Relaxed);
                        for f in out.drain(..) {
                            f.data.release();
                        }
                    }
                    // 收尾再搬一轮，确保统计完整。
                    out.clear();
                    let n = drain_backend(&b, &rx, &mut out);
                    delivered.fetch_add(n, Ordering::Relaxed);
                    for f in out {
                        f.data.release();
                    }
                }));
            }

            let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
            let start = Instant::now();
            for i in 0..frames {
                let mut frame = acquire_frame_vec_overwrite(1500);
                frame[..6].copy_from_slice(&dst_mac);
                frame[6..12].copy_from_slice(&src_mac);
                if i % 1024 == 0 {
                    // 排空 bench 侧唤醒管道，避免 waker/dirty 队列无界积压。
                    let mut events = mio::Events::with_capacity(16);
                    let _ = poll.poll(&mut events, Some(Duration::ZERO));
                    while dirty.pop().is_some() {}
                }
                vs.process_owned_frame(crate::net::TAP_PORT_ID, frame);
            }
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut done = delivered.load(Ordering::Relaxed);
            let mut dropped = port.dropped.load(Ordering::Relaxed) as usize;
            while done + dropped < frames && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
                done = delivered.load(Ordering::Relaxed);
                dropped = port.dropped.load(Ordering::Relaxed) as usize;
            }
            let elapsed = start.elapsed();
            stop.store(true, Ordering::Relaxed);
            for c in consumers {
                let _ = c.join();
            }
            done = delivered.load(Ordering::Relaxed);
            dropped = port.dropped.load(Ordering::Relaxed) as usize;
            let pps = done as f64 / elapsed.as_secs_f64();
            let mbps = pps * 1400.0 * 8.0 / 1_000_000.0;
            println!(
                "PORT_DISPATCH_BENCH mode={} conns={} round={} delivered={} dropped={} elapsed_ms={} pps={:.0} mbps={:.1}",
                mode,
                conns,
                round,
                done,
                dropped,
                elapsed.as_millis(),
                pps,
                mbps
            );
            assert_eq!(
                done + dropped,
                frames,
                "every frame must be delivered or explicitly dropped"
            );
        }
    }


    #[test]
    fn async_port_sequence_stops_before_wrap() {
        let port = AsyncPort::new("sequence-test".into());
        port.tx_seq.store(u32::MAX - 1, Ordering::Release);
        assert_eq!(port.next_seq(), Some(u32::MAX));
        assert_eq!(port.next_seq(), None);
        assert_eq!(port.next_seq(), None);
        assert!(port.is_sequence_exhausted());
        port.reset_epoch(0, None);
        assert_eq!(port.next_seq(), Some(1));
        assert!(!port.is_sequence_exhausted());
    }

    #[test]
    fn saturated_backends_do_not_consume_sequence() {
        let port = AsyncPort::new("pre-seq-backpressure".into());
        let (tx, rx) = crossbeam_channel::bounded(4);
        let backend = Arc::new(Backend {
            fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
            scheduler: Arc::new(crate::adaptive_multipath::SchedulerBackendState::default()),
            ch: tx.clone(),
            owned_batches: None,
            conn_id: Arc::new(Mutex::new(String::new())),
            rtt_cache: Arc::new(AtomicU32::new(1_000)),
            notify: None,
            probe_ch: Mutex::new(None),
            conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
            peer_active_at: std::sync::atomic::AtomicU64::new(0),
        });
        // backend_score reserves two slots as the high-water mark.
        tx.try_send(VPNFrame {
            seq: 0,
            data: FramePayload::Owned(vec![1]),
        })
        .unwrap();
        tx.try_send(VPNFrame {
            seq: 0,
            data: FramePayload::Owned(vec![2]),
        })
        .unwrap();
        port.register_backend(backend);

        port.write_frame(Arc::new(vec![0x5a; 1400]));
        assert_eq!(
            port.tx_seq.load(Ordering::Acquire),
            0,
            "saturated backend must drop before consuming a wire sequence"
        );

        let _ = rx.try_recv();
        port.write_frame(Arc::new(vec![0x6b; 1400]));
        assert_eq!(port.tx_seq.load(Ordering::Acquire), 1);
        let sent = rx
            .try_iter()
            .find(|f| f.seq != 0)
            .expect("frame should dispatch once backend has capacity");
        assert_eq!(sent.seq, 1);
        sent.data.release();
        for f in rx.try_iter() {
            f.data.release();
        }
    }

    #[test]
    fn owned_payload_falls_back_without_payload_copy() {
        let port = AsyncPort::new("owned-fallback".into());

        let (tx0, rx0) = crossbeam_channel::bounded(4);
        let b0 = Arc::new(Backend {
            fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
            scheduler: Arc::new(crate::adaptive_multipath::SchedulerBackendState::default()),
            ch: tx0.clone(),
            owned_batches: None,
            conn_id: Arc::new(Mutex::new(String::new())),
            rtt_cache: Arc::new(AtomicU32::new(1_000)),
            notify: None,
            probe_ch: Mutex::new(None),
            conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
            peer_active_at: std::sync::atomic::AtomicU64::new(0),
        });
        let (tx1, rx1) = crossbeam_channel::bounded(8);
        let b1 = Arc::new(Backend {
            fec_fence_gen: std::sync::atomic::AtomicU64::new(0),
            scheduler: Arc::new(crate::adaptive_multipath::SchedulerBackendState::default()),
            ch: tx1,
            owned_batches: None,
            conn_id: Arc::new(Mutex::new(String::new())),
            rtt_cache: Arc::new(AtomicU32::new(2_000)),
            notify: None,
            probe_ch: Mutex::new(None),
            conn_index: std::sync::atomic::AtomicUsize::new(usize::MAX),
            peer_active_at: std::sync::atomic::AtomicU64::new(0),
        });
        port.register_backend(b0);
        port.register_backend(b1);

        // backend_score reserves two slots, so two queued items make b0 unavailable.
        tx0.try_send(VPNFrame {
            seq: 0,
            data: FramePayload::Owned(vec![1]),
        })
        .unwrap();
        tx0.try_send(VPNFrame {
            seq: 0,
            data: FramePayload::Owned(vec![2]),
        })
        .unwrap();

        let data = vec![0x5a; 1400];
        let ptr = data.as_ptr();
        port.write_owned_frame(data);

        let sent = rx1
            .try_iter()
            .find(|f| f.seq != 0)
            .expect("frame must fall back to second backend");
        assert_eq!(
            sent.data.data_ptr(),
            ptr,
            "fallback must keep the same payload buffer"
        );
        assert_eq!(sent.seq, 1);
        sent.data.release();

        for f in rx0.try_iter() {
            f.data.release();
        }
        for f in rx1.try_iter() {
            f.data.release();
        }
    }

    #[test]
    fn async_port_stripes_only_under_sustained_backend_pressure() {
        let port = AsyncPort::new("bulk-stripe".into());
        let (b0, r0) = make_backend();
        let (b1, r1) = make_backend();
        let (b2, r2) = make_backend();
        b0.rtt_cache.store(20_000, Ordering::Relaxed);
        b1.rtt_cache.store(21_000, Ordering::Relaxed);
        b2.rtt_cache.store(22_000, Ordering::Relaxed);
        port.register_backend(b0.clone());
        port.register_backend(b1.clone());
        port.register_backend(b2.clone());

        // 低负载应保持 sticky MinRTT，不主动制造跨 TCP 乱序。
        for _ in 0..12 {
            port.write_frame(Arc::new(vec![0x11; 1400]));
        }
        assert!(r0.len() > 0);
        assert_eq!(r1.len(), 0);
        assert_eq!(r2.len(), 0);
        while let Ok(f) = r0.try_recv() {
            f.data.release();
        }
        b0.scheduler.complete_queued(12 * 1400);

        // 新调度器按 queued bytes + 输入速率扩 active-set，而不是按 channel
        // 里的 frame 数判断 bulk。给三条相近 RTT 路径制造相同 byte pressure，
        // 要求 active-set 扩到 3 路，并让后续真实 frame 在多路径间公平推进。
        let synthetic = crate::adaptive_multipath::ACTIVE3_PRESSURE / 3 + 4096;
        for b in [&b0, &b1, &b2] {
            b.scheduler.add_queued(synthetic);
        }
        let before = [r0.len(), r1.len(), r2.len()];
        for _ in 0..24 {
            port.write_frame(Arc::new(vec![0x22; 1400]));
        }
        let after = [r0.len(), r1.len(), r2.len()];
        let used = (0..3).filter(|&i| after[i] > before[i]).count();
        assert_eq!(
            port.adaptive.active_paths.load(Ordering::Relaxed),
            3,
            "adaptive pressure should expand to all three eligible paths"
        );
        assert!(
            used >= 2,
            "adaptive byte pressure should use multiple comparable paths: before={before:?} after={after:?}"
        );
        for b in [&b0, &b1, &b2] {
            b.scheduler.complete_queued(synthetic);
        }

        for rx in [&r0, &r1, &r2] {
            while let Ok(f) = rx.try_recv() {
                f.data.release();
            }
        }
    }

    #[test]
    fn backend_notify_coalesces_until_consumed() {
        let mut poll = mio::Poll::new().unwrap();
        let dirty = Arc::new(ArrayQueue::new(8));
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(99)).unwrap());
        let notify = BackendNotify::new(waker, dirty.clone(), mio::Token(7));

        notify.wake();
        notify.wake();
        notify.wake();
        assert_eq!(
            dirty.len(),
            1,
            "multiple producer frames must coalesce to one dirty token"
        );
        assert_eq!(dirty.pop(), Some(mio::Token(7)));

        notify.consume_wake();
        notify.wake();
        assert_eq!(
            dirty.len(),
            1,
            "consumer re-arm must allow the next batch to wake"
        );
        assert_eq!(dirty.pop(), Some(mio::Token(7)));

        // Keep poll mutable/live so the Waker remains valid for the whole test.
        let mut events = mio::Events::with_capacity(4);
        let _ = poll.poll(&mut events, Some(Duration::from_millis(0)));
    }

    #[test]
    fn fec_parity_is_suppressed_until_second_path_exists() {
        let port = AsyncPort::new("single-path-no-parity".into());
        let (b0, r0) = make_backend();
        b0.rtt_cache.store(1_000, Ordering::Relaxed);
        port.register_backend(b0);
        port.reset_epoch(2, None);

        port.write_frame(Arc::new(vec![0x11; 1400]));
        port.write_frame(Arc::new(vec![0x22; 1400]));

        let mut data = 0usize;
        let mut parity = 0usize;
        while let Ok(f) = r0.try_recv() {
            if f.seq == 0 {
                parity += 1;
            } else {
                data += 1;
            }
            f.data.release();
        }
        assert_eq!(data, 2);
        assert_eq!(parity, 0);
        assert_eq!(port.parity_sent(), 0);

        let (b1, r1) = make_backend();
        b1.rtt_cache.store(2_000, Ordering::Relaxed);
        port.register_backend(b1);
        port.write_frame(Arc::new(vec![0x33; 1400]));
        port.write_frame(Arc::new(vec![0x44; 1400]));

        parity = 0;
        for rx in [&r0, &r1] {
            while let Ok(f) = rx.try_recv() {
                if f.seq == 0 {
                    parity += 1;
                }
                f.data.release();
            }
        }
        assert_eq!(parity, 1);
        assert_eq!(port.parity_sent(), 1);
    }

    #[test]
    fn dynamic_fec_fence_follows_actual_fallback_backend() {
        let port = AsyncPort::new("dynamic-fence-fallback".into());
        port.reset_epoch(4, None);
        let (preferred, preferred_rx) = make_backend();
        let (fallback, fallback_rx) = make_backend();

        preferred.fec_fence_gen.store(0, Ordering::Release);
        fallback.fec_fence_gen.store(0, Ordering::Release);

        // Publish a sender-authoritative SUSPEND without relying on scheduler
        // topology transitions; this isolates the actual-backend fencing rule.
        let control = FecModeControl {
            generation: 1,
            op: crate::protocol::FEC_MODE_SUSPEND,
            boundary: 5,
        };

        while preferred.ch.len() < preferred.ch.capacity().unwrap() {
            preferred
                .ch
                .try_send(VPNFrame {
                    seq: 99,
                    data: FramePayload::Owned(vec![0]),
                })
                .unwrap();
        }

        let backends = vec![preferred.clone(), fallback.clone()];
        assert_eq!(
            port.send_data_payload_to_any(
                &backends,
                Some(0),
                5,
                FramePayload::Owned(vec![0x5a]),
                Some(control),
            ),
            Some(1)
        );
        assert_eq!(preferred.fec_fence_gen.load(Ordering::Acquire), 0);
        assert_eq!(fallback.fec_fence_gen.load(Ordering::Acquire), 1);

        let fence = fallback_rx.try_recv().expect("fallback fence");
        assert_eq!(fence.seq, 0);
        assert_eq!(fence.data.as_slice(), control.encode());
        fence.data.release();
        let data = fallback_rx.try_recv().expect("governed fallback data");
        assert_eq!(data.seq, 5);
        data.data.release();

        for frame in preferred_rx.try_iter() {
            frame.data.release();
        }
    }

    #[test]
    fn dynamic_fec_fence_is_sent_once_per_backend_generation() {
        let port = AsyncPort::new("dynamic-fence-once".into());
        let (backend, rx) = make_backend();
        let backends = vec![backend.clone()];
        let control = FecModeControl {
            generation: 7,
            op: crate::protocol::FEC_MODE_RESUME,
            boundary: 9,
        };

        for seq in [9, 10] {
            assert_eq!(
                port.send_data_payload_to_any(
                    &backends,
                    Some(0),
                    seq,
                    FramePayload::Owned(vec![seq as u8]),
                    Some(control),
                ),
                Some(0)
            );
        }

        let frames: Vec<_> = rx.try_iter().collect();
        assert_eq!(
            frames.iter().map(|frame| frame.seq).collect::<Vec<_>>(),
            vec![0, 9, 10]
        );
        assert_eq!(backend.fec_fence_gen.load(Ordering::Acquire), 7);
        for frame in frames {
            frame.data.release();
        }
    }

    #[test]
    fn dynamic_fec_epoch_reset_clears_backend_fence_generation() {
        let port = AsyncPort::new("dynamic-fence-reset".into());
        let (backend, _rx) = make_backend();
        backend.fec_fence_gen.store(9, Ordering::Release);
        port.register_backend(backend.clone());
        port.reset_epoch(4, None);
        assert_eq!(backend.fec_fence_gen.load(Ordering::Acquire), 0);
    }

    #[test]
    fn dynamic_fec_topology_emits_suspend_then_resume_boundaries() {
        let port = AsyncPort::new("dynamic-topology".into());
        let (backend0, rx0) = make_backend();
        let (backend1, rx1) = make_backend();
        backend0.rtt_cache.store(1_000, Ordering::Relaxed);
        backend1.rtt_cache.store(2_000, Ordering::Relaxed);
        port.register_backend(backend0.clone());
        port.register_backend(backend1.clone());
        port.reset_epoch(4, None);

        // Complete group 1..4 and leave group 5..8 partial under multipath.
        for seq in 1..=6u8 {
            port.write_frame(Arc::new(vec![seq]));
        }
        for rx in [&rx0, &rx1] {
            for frame in rx.try_iter() {
                frame.data.release();
            }
        }

        port.unregister_backend(&backend1.ch);
        port.write_frame(Arc::new(vec![7]));
        let phase1: Vec<_> = rx0.try_iter().collect();
        let suspend = phase1
            .iter()
            .find(|frame| {
                frame.seq == 0
                    && frame.data.as_slice().first()
                        == Some(&crate::protocol::CONTROL_KIND_FEC_MODE)
            })
            .map(|frame| FecModeControl::parse(frame.data.as_slice()).unwrap())
            .expect("2->1 must emit FEC_MODE SUSPEND");
        assert_eq!(suspend.generation, 1);
        assert_eq!(suspend.op, crate::protocol::FEC_MODE_SUSPEND);
        assert_eq!(suspend.boundary, 5);
        for frame in phase1 {
            frame.data.release();
        }

        let (backend2, rx2) = make_backend();
        backend2.rtt_cache.store(1_500, Ordering::Relaxed);
        port.register_backend(backend2);
        port.write_frame(Arc::new(vec![8]));
        let mut phase2: Vec<_> = rx0.try_iter().collect();
        phase2.extend(rx2.try_iter());
        let resume = phase2
            .iter()
            .find(|frame| {
                frame.seq == 0
                    && frame.data.as_slice().first()
                        == Some(&crate::protocol::CONTROL_KIND_FEC_MODE)
            })
            .map(|frame| FecModeControl::parse(frame.data.as_slice()).unwrap())
            .expect("1->2 must emit FEC_MODE RESUME");
        assert_eq!(resume.generation, 2);
        assert_eq!(resume.op, crate::protocol::FEC_MODE_RESUME);
        assert_eq!(resume.boundary, 9);
        for frame in phase2 {
            frame.data.release();
        }
    }

    #[test]
    fn fec_parity_is_sent_once_across_multiple_backends() {
        let port = AsyncPort::new("single-parity".into());
        let (b0, r0) = make_backend();
        let (b1, r1) = make_backend();
        let (b2, r2) = make_backend();
        b0.rtt_cache.store(1_000, Ordering::Relaxed);
        b1.rtt_cache.store(2_000, Ordering::Relaxed);
        b2.rtt_cache.store(3_000, Ordering::Relaxed);
        port.register_backend(b0);
        port.register_backend(b1);
        port.register_backend(b2);
        port.reset_epoch(2, None);

        port.write_frame(Arc::new(vec![0x11; 1400]));
        port.write_frame(Arc::new(vec![0x22; 1400]));

        let mut data = 0usize;
        let mut parity = 0usize;
        for rx in [&r0, &r1, &r2] {
            while let Ok(f) = rx.try_recv() {
                if f.seq == 0 {
                    parity += 1;
                } else {
                    data += 1;
                }
                f.data.release();
            }
        }
        assert_eq!(data, 2);
        assert_eq!(parity, 1, "one FEC group must emit exactly one parity copy");
    }

    #[test]
    fn fec_near_eligibility_filters_by_window() {
        // 数据路径 fwd = 1ms；near 候选 = 2ms（窗口内）；far 候选 = 20ms（窗口外）。
        let b_data = make_backend();
        let b_near = make_backend();
        let b_far = make_backend();
        let enc = |raw: i64| crate::routing_policy::one_way_rank_encode(raw);
        b_data.0.scheduler.fwd_rank_us.store(enc(1000), Ordering::Relaxed);
        b_near.0.scheduler.fwd_rank_us.store(enc(2000), Ordering::Relaxed);
        b_far.0.scheduler.fwd_rank_us.store(enc(20000), Ordering::Relaxed);
        let window_us = 10_000u64; // 10ms
        assert!(AsyncPort::parity_near_eligible(&b_near.0, Some(&b_data.0), window_us));
        assert!(
            !AsyncPort::parity_near_eligible(&b_far.0, Some(&b_data.0), window_us),
            "20ms 候选在 1ms 数据路径 + 10ms 窗口之外，必须排除"
        );
        // 未收敛任一侧：宽松 true（bootstrap 期不误排）。
        let b_unknown = make_backend();
        assert!(AsyncPort::parity_near_eligible(&b_unknown.0, Some(&b_data.0), window_us));
        // 无数据路径基准：不可判定，返回 false。
        assert!(!AsyncPort::parity_near_eligible(&b_near.0, None, window_us));
    }

    #[test]
    fn parity_counter_survives_epoch_reset() {
        let port = AsyncPort::new("parity".into());
        let (backend0, _rx0) = make_backend();
        let (backend1, _rx1) = make_backend();
        port.register_backend(backend0);
        port.register_backend(backend1);
        port.reset_epoch(4, None);
        for i in 0..4 {
            port.write_frame(Arc::new(vec![i]));
        }
        assert_eq!(port.parity_sent(), 1);
        port.reset_epoch(4, None);
        for i in 0..4 {
            port.write_frame(Arc::new(vec![i]));
        }
        assert_eq!(port.parity_sent(), 2);
    }

    /// 从收帧端取走当前所有帧的载荷末字节（测试断言顺序与内容用）
    fn drained_last_byte(rx: &crossbeam_channel::Receiver<VPNFrame>) -> Vec<u8> {
        let mut out = Vec::new();
        while let Ok(f) = rx.try_recv() {
            out.push(f.data[f.data.len() - 1]);
            f.data.release();
        }
        out
    }

    /// 最小合法以太帧（dst 6 + src 6 + ethertype 2 + 载荷）
    fn eth_frame(dst: &[u8; 6], src: &[u8; 6], payload: &[u8]) -> Arc<Vec<u8>> {
        let mut f = Vec::with_capacity(14 + payload.len());
        f.extend_from_slice(dst);
        f.extend_from_slice(src);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(payload);
        Arc::new(f)
    }

    /// 与 server.rs 的 src_mac_allowed 同形的回调：注册表里没有条目
    /// （本机 TAP 等非会话端口）或条目是全零 MAC（未上报）时放行。
    fn ownership_callback(
        reg: std::collections::HashMap<String, [u8; 6]>,
    ) -> Arc<dyn Fn(&str, &[u8; 6]) -> bool + Send + Sync> {
        Arc::new(move |port_id, mac| match reg.get(port_id) {
            Some(r) if r != &[0u8; 6] => r == mac,
            _ => true,
        })
    }

    #[test]
    fn cached_destination_port_is_used_and_removed_with_mac_entry() {
        let vs = VSwitch::new();
        let (backend_a, _rx_a) = make_backend();
        let (backend_b, rx_b) = make_backend();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let port_b = Arc::new(AsyncPort::new("B".into()));
        port_a.register_backend(backend_a);
        port_b.register_backend(backend_b);
        vs.add_port("A".into(), port_a.clone());
        vs.add_port("B".into(), port_b.clone());

        let mac_a = [0x02, 0, 0, 0, 0, 0x51];
        let mac_b = [0x02, 0, 0, 0, 0, 0x52];
        vs.add_static_mac("A".into(), mac_a);
        vs.add_static_mac("B".into(), mac_b);

        {
            let entry = vs.mac_table.get(&mac_b).expect("destination MAC entry");
            let cached = entry.port.as_ref().expect("cached destination port");
            assert!(
                Arc::ptr_eq(cached, &port_b),
                "MAC entry must retain the registered AsyncPort"
            );
        }

        vs.process_session_frame("A", mac_a, eth_frame(&mac_b, &mac_a, &[0x5a]));
        let delivered = rx_b.try_recv().expect("cached unicast must reach B");
        assert_eq!(delivered.data[delivered.data.len() - 1], 0x5a);
        delivered.data.release();

        vs.remove_port("B");
        assert!(
            vs.mac_table.get(&mac_b).is_none(),
            "remove_port must remove cached destination entry"
        );
    }

    #[test]
    fn static_session_mac_fast_path_skips_validator_and_aging() {
        let vs = VSwitch::new();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let (backend_a, _rx_a) = make_backend();
        port_a.register_backend(backend_a);
        vs.add_port("A".into(), port_a);

        let mac_a = [0x02, 0, 0, 0, 0, 0x11];
        vs.add_static_mac("A".into(), mac_a);

        let calls = Arc::new(AtomicU64::new(0));
        let calls_cb = calls.clone();
        vs.set_validate_mac(Arc::new(move |_, _| {
            calls_cb.fetch_add(1, Ordering::Relaxed);
            false
        }));

        vs.process_session_frame("A", mac_a, eth_frame(&mac_a, &mac_a, &[0x01]));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(vs.spoof_drops(), 0);

        let entry = vs.mac_table.get(&mac_a).expect("static MAC entry");
        assert_eq!(entry.port_id, "A");
        assert!(entry.static_entry);
        drop(entry);

        // static mapping 不参与动态 aging；快照年龄固定为 0。
        {
            let mut entry = vs.mac_table.get_mut(&mac_a).unwrap();
            entry.updated_at = Instant::now() - Duration::from_secs(7200);
        }
        vs.mac_table.retain(|_, entry| {
            entry.static_entry || entry.updated_at.elapsed() < Duration::from_secs(1800)
        });
        assert_eq!(vs.mac_port(&mac_a), Some("A".to_string()));
        let snap = vs.mac_snapshot();
        let row = snap.iter().find(|(m, _, _)| m.ends_with(":11")).unwrap();
        assert_eq!(row.2, 0);

        let spoof = [0x02, 0, 0, 0, 0, 0x22];
        vs.process_session_frame("A", mac_a, eth_frame(&mac_a, &spoof, &[0x02]));
        assert_eq!(vs.spoof_drops(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn dynamic_port_cannot_overwrite_static_session_mac() {
        let vs = VSwitch::new();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let port_legacy = Arc::new(AsyncPort::new("LEGACY".into()));
        let port_tap = Arc::new(AsyncPort::new(TAP_PORT_ID.into()));
        let (backend_a, rx_a) = make_backend();
        port_a.register_backend(backend_a);
        vs.add_port("A".into(), port_a);
        vs.add_port("LEGACY".into(), port_legacy);
        vs.add_port(TAP_PORT_ID.into(), port_tap);

        let mac_a = [0x02, 0, 0, 0, 0, 0x41];
        vs.add_static_mac("A".into(), mac_a);
        vs.set_validate_mac(Arc::new(|port, _| port == "LEGACY" || port == TAP_PORT_ID));

        // legacy/no-MAC 端口即使 validate 回调放行，也不能抢走 pinned mapping。
        vs.process_frame("LEGACY", eth_frame(&mac_a, &mac_a, &[0x01]));
        assert_eq!(vs.spoof_drops(), 1);
        assert_eq!(vs.mac_port(&mac_a), Some("A".to_string()));
        assert!(rx_a.try_recv().is_err(), "legacy spoof must be dropped");

        // trusted TAP 可发送同源 MAC，但 mapping 仍保持指向 authenticated session。
        vs.process_frame(TAP_PORT_ID, eth_frame(&mac_a, &mac_a, &[0x02]));
        assert_eq!(vs.spoof_drops(), 1);
        assert_eq!(vs.mac_port(&mac_a), Some("A".to_string()));
        let delivered = rx_a.try_recv().expect("trusted TAP frame should forward");
        delivered.data.release();
    }

    #[test]
    fn src_mac_ownership_blocks_impersonation() {
        let vs = VSwitch::new();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let port_b = Arc::new(AsyncPort::new("B".into()));
        let (backend_a, rx_a) = make_backend();
        let (backend_b, rx_b) = make_backend();
        port_a.register_backend(backend_a);
        port_b.register_backend(backend_b);
        vs.add_port("A".into(), port_a);
        vs.add_port("B".into(), port_b);

        let mac_a = [0xAA, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0xBB, 0x00, 0x00, 0x00, 0x00, 0x02];
        vs.set_validate_mac(ownership_callback(std::collections::HashMap::from([
            ("A".to_string(), mac_a),
            ("B".to_string(), mac_b),
        ])));

        // 合法路径：两个端口各自声明自己的 MAC，被学习并正常互达
        vs.process_frame("A", eth_frame(&[0, 0, 0, 0, 0, 0], &mac_a, &[0x01]));
        vs.process_frame("B", eth_frame(&[0, 0, 0, 0, 0, 0], &mac_b, &[0x02]));
        assert_eq!(
            vs.mac_port(&mac_a),
            Some("A".to_string()),
            "A 的 MAC 表项必须指向端口 A"
        );
        assert_eq!(vs.mac_port(&mac_b), Some("B".to_string()));
        assert_eq!(drained_last_byte(&rx_b), vec![0x01], "合法帧必须照常投递");
        assert_eq!(drained_last_byte(&rx_a), vec![0x02], "合法帧必须照常投递");
        assert_eq!(vs.spoof_drops(), 0);

        // 冒充：B 声明 A 的 MAC 想抢走 A 的表项 —— 整帧丢弃
        vs.process_frame("B", eth_frame(&[0, 0, 0, 0, 0, 0], &mac_a, &[0xAA]));
        assert_eq!(vs.spoof_drops(), 1, "冒充源 MAC 的帧必须被计数");
        assert_eq!(
            vs.mac_port(&mac_a),
            Some("A".to_string()),
            "冒充帧不得改写受害者 MAC 的表项"
        );
        assert_eq!(
            drained_last_byte(&rx_b),
            Vec::<u8>::new(),
            "冒充帧被丢在交换机内，不得再洪泛一次"
        );

        // 表项没被污染：正常单播仍可达 A，攻击者自己的流量不受影响
        vs.process_frame("B", eth_frame(&mac_a, &mac_b, &[0x03]));
        assert_eq!(
            drained_last_byte(&rx_a),
            vec![0x03],
            "单播必须继续按受害者表项投递"
        );

        // 未注册的端口（本机 TAP）声明任意 MAC 放行
        vs.process_frame(TAP_PORT_ID, eth_frame(&mac_a, &[0x42; 6], &[0x04]));
        assert_eq!(
            vs.mac_port(&[0x42; 6]),
            Some(TAP_PORT_ID.to_string()),
            "本机 TAP 端口声明的 MAC 必须放行"
        );
        assert_eq!(drained_last_byte(&rx_a), vec![0x04]);

        // 未上报 MAC 的会话（全零注册值）放行，保持与旧客户端兼容
        let vs2 = VSwitch::new();
        vs2.set_validate_mac(ownership_callback(std::collections::HashMap::from([(
            "C".to_string(),
            [0u8; 6],
        )])));
        vs2.process_frame("C", eth_frame(&[0, 0, 0, 0, 0, 0], &[0x07; 6], &[0x05]));
        assert_eq!(
            vs2.mac_port(&[0x07; 6]),
            Some("C".to_string()),
            "空 MAC 会话必须放行"
        );
    }

    #[test]
    fn broadcast_from_exempt_port_is_delivered() {
        // 本机 TAP 端口不在会话注册表里，校验放行：广播照旧洪泛到所有其他端口，
        // 并按正常路径学习（对齐 Go——TAP 侧本来就是多 MAC）。
        let vs = VSwitch::new();
        let (backend_a, rx_a) = make_backend();
        let (backend_b, rx_b) = make_backend();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let port_b = Arc::new(AsyncPort::new("B".into()));
        port_a.register_backend(backend_a);
        port_b.register_backend(backend_b);
        vs.add_port("A".into(), port_a);
        vs.add_port("B".into(), port_b);
        vs.set_validate_mac(ownership_callback(std::collections::HashMap::from([
            ("A".to_string(), [0xAA; 6]),
            ("B".to_string(), [0xBB; 6]),
        ])));

        vs.process_frame(TAP_PORT_ID, eth_frame(&[0xff; 6], &[0xEE; 6], &[0x01]));
        assert_eq!(
            drained_last_byte(&rx_a),
            vec![0x01],
            "广播帧必须投递到所有其他端口"
        );
        assert_eq!(
            drained_last_byte(&rx_b),
            vec![0x01],
            "广播帧必须投递到所有其他端口"
        );
        assert_eq!(vs.spoof_drops(), 0, "豁免端口的广播不得计入冒充丢弃");
        assert_eq!(
            vs.mac_port(&[0xEE; 6]),
            Some(TAP_PORT_ID.to_string()),
            "豁免端口按正常路径学习"
        );
    }

    #[test]
    fn illegal_src_mac_broadcast_is_also_dropped() {
        // 校验失败是整帧丢弃，广播也不例外：否则冒充者可以用广播绕过归属校验
        // 把流量注入所有客户端（对齐 Go needUpdate 内的 return）。
        let vs = VSwitch::new();
        let (backend_a, rx_a) = make_backend();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        port_a.register_backend(backend_a);
        vs.add_port("A".into(), port_a);
        vs.set_validate_mac(ownership_callback(std::collections::HashMap::from([(
            "A".to_string(),
            [0xAA; 6],
        )])));

        vs.process_frame("A", eth_frame(&[0xff; 6], &[0xDD; 6], &[0x01]));
        assert_eq!(vs.spoof_drops(), 1, "冒充广播必须被计数");
        assert_eq!(
            drained_last_byte(&rx_a),
            Vec::<u8>::new(),
            "冒充广播必须整帧丢弃"
        );
        assert_eq!(vs.mac_port(&[0xDD; 6]), None, "冒充广播不得进入学习表");
    }

    #[test]
    fn no_callback_keeps_learning_unrestricted() {
        // 未注入回调（对齐 Go validateMAC == nil）时保持原行为：任意端口可学习
        let vs = VSwitch::new();
        let mac = [0xCD; 6];
        let empty = [0u8; 6];
        vs.process_frame("A", eth_frame(&empty, &mac, &[0x01]));
        assert_eq!(vs.mac_port(&mac), Some("A".to_string()));
        vs.process_frame("B", eth_frame(&empty, &mac, &[0x02]));
        assert_eq!(vs.mac_port(&mac), Some("B".to_string()));
        assert_eq!(vs.spoof_drops(), 0);
    }

    // ---------- 广播/洪泛预算（档 G） ----------

    #[test]
    fn flood_budget_consumes_a_token_on_bucket_creation() {
        // 建桶即消耗一枚：满桶意味着"从此刻起还有 burst 枚预算"。若建桶给满额
        // 又直接放行，预算会恒定多出一枚。
        let vs = VSwitch::with_flood_budgets(3.0, 0.0);
        let allowed = (0..6).take_while(|_| vs.allow_flood("A")).count();
        assert_eq!(allowed, 3, "恰好 burst 枚预算");
    }

    #[test]
    fn flood_defaults_match_go() {
        // 默认值必须有真流量意义：突发 8192 帧按 1400B 帧约 9.1MB 缓冲，
        // 回充 16384/秒约等于 180 Mbps 纯洪泛流量
        let vs = VSwitch::new();
        assert_eq!(vs.flood_burst, 8192.0, "对齐 Go NewVSwitch 的 floodBurst");
        assert_eq!(
            vs.flood_rate_per_sec, 16384.0,
            "对齐 Go NewVSwitch 的 floodRatePerSec"
        );
        assert_eq!(vs.trusted_port, TAP_PORT_ID, "本机 TAP 豁免洪泛预算");

        // 预算内的满量洪泛一帧都不能丢。回充只会增加预算，所以这条断言不会因
        // 时钟漂移误报；反方向（何时开始丢）交给小桶测试验证
        for _ in 0..8192 {
            vs.process_frame("A", eth_frame(&[0xff; 6], &[0xDD; 6], &[1]));
        }
        assert_eq!(vs.flood_drops(), 0, "8192 帧洪泛必须全部通过");
    }

    #[test]
    fn flood_budget_refills_and_caps_at_burst() {
        let vs = VSwitch::with_flood_budgets(2.0, 1000.0);
        for _ in 0..4 {
            if !vs.allow_flood("A") {
                break;
            }
        }
        assert!(!vs.allow_flood("A"), "排空后必须拒发");

        // 10ms × 1000 枚/秒 = 10 枚，回充不得越过桶容量
        std::thread::sleep(Duration::from_millis(10));
        let allowed = (0..6).take_while(|_| vs.allow_flood("A")).count();
        assert_eq!(allowed, 2, "回充必须封顶在 burst");
    }

    #[test]
    fn over_budget_broadcast_is_dropped_whole() {
        // 超预算的洪泛帧整帧丢弃：既不学习表项也不投给任何其他端口。
        // 单播不受预算影响——预算只作用于"查不到目标"的洪泛分支。
        let vs = VSwitch::with_flood_budgets(2.0, 0.0);
        let (backend_b, rx_b) = make_backend();
        let port_a = Arc::new(AsyncPort::new("A".into()));
        let port_b = Arc::new(AsyncPort::new("B".into()));
        port_b.register_backend(backend_b);
        vs.add_port("A".into(), port_a);
        vs.add_port("B".into(), port_b);

        // 单播用的 MAC：首字节 bit0 必须为 0，否则会被当成广播走洪泛分支
        let mac_b = [0xBA, 0x00, 0x00, 0x00, 0x00, 0x01];
        // B 先学习一个 MAC，好让后面的单播断言有目标
        vs.process_frame("B", eth_frame(&[0, 0, 0, 0, 0, 0], &mac_b, &[0x00]));

        for i in [1u8, 2] {
            vs.process_frame("A", eth_frame(&[0xff; 6], &[0xDD; 6], &[i]));
        }
        assert_eq!(vs.flood_drops(), 0, "预算内不得丢帧");

        vs.process_frame("A", eth_frame(&[0xff; 6], &[0xDD; 6], &[0xFF]));
        assert_eq!(vs.flood_drops(), 1, "超预算必须整帧丢弃并计数");

        vs.process_frame("A", eth_frame(&mac_b, &[0xDD; 6], &[0x09]));
        assert_eq!(
            drained_last_byte(&rx_b),
            vec![0x01, 0x02, 0x09],
            "预算内 2 帧 + 超预算广播丢弃 + 单播不受限"
        );
    }

    #[test]
    fn trusted_port_is_exempt_from_flood_budget() {
        // 本机 TAP 豁免洪泛预算：网关自己发起的 ARP/mDNS 不应被自己削掉
        let vs = VSwitch::with_flood_budgets(1.0, 0.0);
        let (backend_b, rx_b) = make_backend();
        let port_b = Arc::new(AsyncPort::new("B".into()));
        port_b.register_backend(backend_b);
        vs.add_port("B".into(), port_b);

        for i in 0..10u8 {
            vs.process_frame(TAP_PORT_ID, eth_frame(&[0xff; 6], &[0xEE; 6], &[i]));
        }
        assert_eq!(vs.flood_drops(), 0, "本机 TAP 的洪泛不得计入预算丢弃");
        assert_eq!(
            drained_last_byte(&rx_b).len(),
            10,
            "豁免端口的洪泛必须全部投递"
        );
    }

    #[test]
    fn remove_port_reclaims_flood_budget_slot() {
        // 端口销毁后必须回收预算槽位：否则 map 随断开会话无限增长，重连的端口
        // 还会继承上一个会话用尽的预算
        let vs = VSwitch::with_flood_budgets(1.0, 0.0);
        assert!(vs.allow_flood("A"), "建桶即消耗唯一一枚");
        assert!(!vs.allow_flood("A"), "单枚预算必须被耗尽");

        vs.remove_port("A");
        assert!(
            vs.allow_flood("A"),
            "端口移除后预算必须清零重建，而不是继承耗尽状态"
        );
        assert!(!vs.allow_flood("A"));
    }

    struct FakeBrutalSocket {
        congestion: String,
        version: Result<u32, BrutalSockError>,
        set_algo_locked: bool,
        set_params_locked: bool,
        get_params_locked: bool,
        fail_params: bool,
        params: Vec<u8>,
        algo_calls: Vec<String>,
    }

    impl FakeBrutalSocket {
        fn v2() -> Self {
            Self {
                congestion: "cubic".into(),
                version: Ok(BRUTAL_V2_VERSION),
                set_algo_locked: false,
                set_params_locked: false,
                get_params_locked: false,
                fail_params: false,
                params: Vec::new(),
                algo_calls: Vec::new(),
            }
        }
    }

    impl BrutalSocketOps for FakeBrutalSocket {
        fn set_congestion(&mut self, algo: &str) -> Result<(), BrutalSockError> {
            self.algo_calls.push(algo.to_string());
            if self.set_algo_locked && algo == "brutal" {
                return Err(BrutalSockError::Locked);
            }
            self.congestion = algo.to_string();
            Ok(())
        }
        fn get_congestion(&mut self) -> Result<String, BrutalSockError> {
            Ok(self.congestion.clone())
        }
        fn get_version(&mut self) -> Result<u32, BrutalSockError> {
            match &self.version {
                Ok(v) => Ok(*v),
                Err(BrutalSockError::NoVersion) => Err(BrutalSockError::NoVersion),
                Err(BrutalSockError::Locked) => Err(BrutalSockError::Locked),
                Err(BrutalSockError::Other(e)) => Err(BrutalSockError::Other(e.clone())),
            }
        }
        fn set_params(&mut self, params: &[u8]) -> Result<(), BrutalSockError> {
            if self.set_params_locked {
                return Err(BrutalSockError::Locked);
            }
            if self.fail_params {
                return Err(BrutalSockError::Other("bad params".into()));
            }
            self.params = params.to_vec();
            Ok(())
        }
        fn get_params(&mut self, size: usize) -> Result<Vec<u8>, BrutalSockError> {
            if self.get_params_locked {
                return Err(BrutalSockError::Locked);
            }
            if self.params.len() == size {
                Ok(self.params.clone())
            } else {
                Err(BrutalSockError::Other("no params".into()))
            }
        }
    }

    #[test]
    fn brutal_v2_group_and_v1_fallback_use_correct_abi() {
        let mut v2 = FakeBrutalSocket::v2();
        let legacy_8mbps = 8 * 1_000_000 / 8;
        let got = configure_tcp_brutal(&mut v2, 30, legacy_8mbps, 42);
        assert!(got.applied);
        assert_eq!((got.rate_mbps, got.group_id, v2.params.len()), (30, 42, 20));

        let mut v1 = FakeBrutalSocket::v2();
        v1.version = Err(BrutalSockError::NoVersion);
        let got = configure_tcp_brutal(&mut v1, 30, legacy_8mbps, 42);
        assert!(got.applied);
        assert_eq!((got.rate_mbps, got.group_id, v1.params.len()), (8, 0, 12));
    }

    #[test]
    fn brutal_locked_rule_is_active_and_param_failure_rolls_back() {
        let mut locked = FakeBrutalSocket::v2();
        locked.congestion = "brutal".into();
        locked.set_algo_locked = true;
        locked.set_params_locked = true;
        locked.params = encode_brutal_params_bps(125 * 1_000_000 / 8, 15, Some(7)).unwrap();
        let legacy_8mbps = 8 * 1_000_000 / 8;
        let got = configure_tcp_brutal(&mut locked, 30, legacy_8mbps, 42);
        assert!(got.applied && got.rule_managed);
        assert_eq!((got.rate_mbps, got.cwnd_gain, got.group_id), (125, 15, 7));

        let mut unreadable = FakeBrutalSocket::v2();
        unreadable.congestion = "brutal".into();
        unreadable.set_algo_locked = true;
        unreadable.set_params_locked = true;
        unreadable.get_params_locked = true;
        let got = configure_tcp_brutal(&mut unreadable, 30, legacy_8mbps, 42);
        assert!(got.applied && got.rule_managed);
        assert_eq!((got.rate_bps, got.rate_mbps, got.group_id), (0, 0, 0));
        assert!(got.error.contains("actual rate and group are unavailable"));

        let mut failed = FakeBrutalSocket::v2();
        failed.fail_params = true;
        let got = configure_tcp_brutal(&mut failed, 30, legacy_8mbps, 42);
        assert!(!got.applied);
        assert_eq!(failed.congestion, "cubic");
        assert_eq!(failed.algo_calls, vec!["brutal", "cubic"]);
    }

    #[test]
    fn brutal_legacy_distribution_preserves_total_and_groups_are_domain_separated() {
        for (total, conns) in [(30, 4), (2, 4), (101, 8)] {
            let sum: u64 = (0..conns)
                .map(|i| split_legacy_brutal_rate(total, conns, i))
                .sum();
            assert_eq!(sum, total);
        }
        assert_eq!(split_legacy_brutal_rate(2, 4, 2), 0);
        let bps_sum: u64 = (0..4).map(|i| split_legacy_brutal_rate_bps(2, 4, i)).sum();
        assert_eq!(bps_sum, 2 * 1_000_000 / 8);
        let client = brutal_group_id("client", "same");
        let server = brutal_group_id("server", "same");
        assert_ne!(client, 0);
        assert_ne!(client, server);
        assert_eq!(client, brutal_group_id("client", "same"));
    }

    fn policy_spec() -> PolicyRoutingSpec {
        PolicyRoutingSpec {
            mark: 0x100,
            priority: 1000,
            tap_name: "tap0".into(),
            gw_v4: "203.0.113.1".into(),
            gw_v6: "fd99:10:5:8::1".into(),
            extra_routes: vec!["fd99:10:5:8::/64".into(), "192.0.2.0/24 dev eth1".into()],
            source_rules: vec![],
        }
    }

    fn policy_spec_with_source_rules() -> PolicyRoutingSpec {
        PolicyRoutingSpec {
            mark: 0,
            priority: 0,
            tap_name: "tap0".into(),
            gw_v4: "203.0.113.1".into(),
            gw_v6: "fd99:10:5:8::1".into(),
            extra_routes: vec![],
            source_rules: vec![SourceRule {
                from: "2001:db8::1/128".into(),
                table: 100,
                priority: 700,
                routes: vec!["fd99:10:5:8::/64 dev tap0".into()],
            }],
        }
    }

    #[test]
    fn parse_route_spec_splits_prefix_and_dev() {
        let ok = [
            ("fd99:10:5:8::/64 dev tap0", ("fd99:10:5:8::/64", "tap0")),
            ("203.0.113.0/24", ("203.0.113.0/24", "")),
            ("203.0.113.7", ("203.0.113.7/32", "")),
            ("fd00::7", ("fd00::7/128", "")),
            ("::ffff:203.0.113.9", ("::ffff:203.0.113.9/32", "")),
            ("\t10.0.0.0/8\tdev\tnet0", ("10.0.0.0/8", "net0")),
        ];
        for (raw, want) in ok {
            assert_eq!(
                parse_route_spec(raw).unwrap(),
                (want.0.to_string(), want.1.to_string()),
                "{raw}"
            );
        }
        let bad = [
            ("", "entry must not be empty"),
            ("dev tap0", "invalid prefix"),
            ("banana", "invalid prefix"),
            ("10.0.0.0/33", "invalid prefix"),
            ("10.0.0.0/", "invalid prefix"),
            ("10.0.0.0/8 dev", "\"dev\" requires an interface name"),
            ("10.0.0.0/8 dev a dev b", "duplicate \"dev\" option"),
            ("10.0.0.0/8 src 10.0.0.1", "unsupported option"),
        ];
        for (raw, msg) in bad {
            let err = parse_route_spec(raw).unwrap_err();
            assert!(err.contains(msg), "{raw:?} -> {err}");
        }
    }

    #[test]
    fn validate_extra_routes_reports_the_offending_entry() {
        assert!(validate_extra_routes(&[]).is_ok());
        assert!(validate_extra_routes(&["10.0.0.0/8 dev tap0".into()]).is_ok());
        let err = validate_extra_routes(&["banana".into()]).unwrap_err();
        assert!(
            err.starts_with("client.extra_routes \"banana\": "),
            "error must name the entry, not just say parsing failed: {err}"
        );
        assert!(err.contains("invalid prefix"));
    }

    #[test]
    fn validate_source_rules_normalizes_prefix_and_rejects_bad_entries() {
        assert!(validate_source_rules(&mut Vec::new()).is_ok());

        // 裸地址就地补全成主机路由，安装逻辑因此不用自己推断地址族
        let mut rules = vec![SourceRule {
            from: "2001:db8::1".into(),
            table: 100,
            routes: vec!["fd99:10:5:8::/64 dev tap0".into()],
            ..SourceRule::default()
        }];
        assert!(validate_source_rules(&mut rules).is_ok());
        assert_eq!(rules[0].from, "2001:db8::1/128");

        for (from, table, priority) in [
            ("2600:70ff:f0a1::/48", 100u16, 1000u32),
            ("203.0.113.0/24", 1u16, 0u32),
            ("203.0.113.7", 65535u16, 0u32),
        ] {
            let mut one = vec![SourceRule {
                from: from.into(),
                table,
                priority,
                ..SourceRule::default()
            }];
            let err = validate_source_rules(&mut one);
            assert!(err.is_ok(), "合法条目 {from} table={table} 应通过: {err:?}");
        }

        let bad = [
            (
                SourceRule {
                    from: "".into(),
                    table: 100,
                    ..SourceRule::default()
                },
                "prefix must not be empty",
            ),
            (
                SourceRule {
                    from: "banana".into(),
                    table: 100,
                    ..SourceRule::default()
                },
                "invalid prefix",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/33".into(),
                    table: 100,
                    ..SourceRule::default()
                },
                "invalid prefix",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/8 dev tap0".into(),
                    table: 100,
                    ..SourceRule::default()
                },
                "expected a bare prefix",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/24".into(),
                    table: 0,
                    ..SourceRule::default()
                },
                "must be in [1, 65535]",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/24".into(),
                    table: 253,
                    ..SourceRule::default()
                },
                "must be in [1, 65535]",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/24".into(),
                    table: 255,
                    ..SourceRule::default()
                },
                "must be in [1, 65535]",
            ),
            (
                SourceRule {
                    from: "203.0.113.0/24".into(),
                    table: 100,
                    routes: vec!["banana".into()],
                    ..SourceRule::default()
                },
                "client.source_rules[0].routes",
            ),
        ];
        for (rule, msg) in bad {
            let mut one = vec![rule];
            let err = validate_source_rules(&mut one).unwrap_err();
            assert!(err.contains(msg), "{:?} -> {err}", one[0]);
        }
    }

    #[test]
    fn policy_routing_cmds_scopes_families_and_uses_configured_priority() {
        let (pre, install) = policy_routing_cmds(&policy_spec()).unwrap();
        assert_eq!(
            pre,
            vec![
                vec!["-4", "rule", "del", "fwmark", "256", "table", "256"],
                vec!["-6", "rule", "del", "fwmark", "256", "table", "256"],
            ]
        );
        assert_eq!(
            install,
            vec![
                vec!["-4", "rule", "add", "priority", "1000", "fwmark", "256", "table", "256"],
                vec!["-6", "rule", "add", "priority", "1000", "fwmark", "256", "table", "256"],
                vec![
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "203.0.113.1",
                    "dev",
                    "tap0",
                    "table",
                    "256"
                ],
                vec![
                    "-6",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "fd99:10:5:8::1",
                    "dev",
                    "tap0",
                    "table",
                    "256"
                ],
                vec![
                    "route",
                    "replace",
                    "fd99:10:5:8::/64",
                    "dev",
                    "tap0",
                    "table",
                    "256"
                ],
                vec![
                    "route",
                    "replace",
                    "192.0.2.0/24",
                    "dev",
                    "eth1",
                    "table",
                    "256"
                ],
            ]
        );
        // 删规则的参数里不能出现 priority：优先级被改过之后旧值已不在配置里，
        // 带 priority 会删不到旧规则。
        for cmd in &pre {
            assert!(!cmd.iter().any(|a| a == "priority"), "{cmd:?}");
        }
    }

    #[test]
    fn policy_routing_cmds_omits_unoffered_families_and_priority() {
        let mut s = policy_spec();
        s.priority = 0;
        s.gw_v6 = String::new();
        s.extra_routes.clear();
        let (_, install) = policy_routing_cmds(&s).unwrap();
        assert_eq!(
            install,
            vec![
                vec!["-4", "rule", "add", "fwmark", "256", "table", "256"],
                vec!["-6", "rule", "add", "fwmark", "256", "table", "256"],
                vec![
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "203.0.113.1",
                    "dev",
                    "tap0",
                    "table",
                    "256"
                ],
            ]
        );
    }

    #[test]
    fn policy_routing_cmds_installs_source_rules_without_fwmark() {
        let s = policy_spec_with_source_rules();
        // 只配 source_rules、fwmark 为 0 时策略路由仍要生效（转发流量的唯一手段）
        assert!(s.enabled());
        let (pre, install) = policy_routing_cmds(&s).unwrap();
        assert_eq!(
            pre,
            vec![vec![
                "-6",
                "rule",
                "del",
                "from",
                "2001:db8::1/128",
                "table",
                "100"
            ]]
        );
        assert_eq!(
            install,
            vec![
                vec![
                    "-6",
                    "rule",
                    "add",
                    "priority",
                    "700",
                    "from",
                    "2001:db8::1/128",
                    "table",
                    "100"
                ],
                vec![
                    "-6",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "fd99:10:5:8::1",
                    "dev",
                    "tap0",
                    "table",
                    "100"
                ],
                vec![
                    "route",
                    "replace",
                    "fd99:10:5:8::/64",
                    "dev",
                    "tap0",
                    "table",
                    "100"
                ],
            ]
        );
        // 规则只能落在 from 自己的地址族：iproute2 会拒绝 -4 命令里出现 IPv6 前缀
        assert!(install.iter().all(|c| c[0] != "-4"), "{install:?}");
        // 表号由配置给出，不能因为 fwmark 为 0 而被顶成 0
        for cmd in &install {
            assert!(!cmd.iter().any(|a| a == "0"), "{cmd:?}");
        }
    }

    #[test]
    fn policy_routing_cmds_uses_the_prefix_family_for_v4_source_rules() {
        let mut s = policy_spec_with_source_rules();
        s.source_rules[0].from = "192.0.2.0/24".into();
        s.source_rules[0].routes = vec!["10.0.0.0/8 dev eth1".into()];
        let (pre, install) = policy_routing_cmds(&s).unwrap();
        assert_eq!(
            pre,
            vec![vec![
                "-4",
                "rule",
                "del",
                "from",
                "192.0.2.0/24",
                "table",
                "100"
            ]]
        );
        assert_eq!(
            install,
            vec![
                vec![
                    "-4",
                    "rule",
                    "add",
                    "priority",
                    "700",
                    "from",
                    "192.0.2.0/24",
                    "table",
                    "100"
                ],
                vec![
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "203.0.113.1",
                    "dev",
                    "tap0",
                    "table",
                    "100"
                ],
                vec![
                    "route",
                    "replace",
                    "10.0.0.0/8",
                    "dev",
                    "eth1",
                    "table",
                    "100"
                ],
            ]
        );
        assert!(install.iter().all(|c| c[0] != "-6"), "{install:?}");
    }

    #[test]
    fn policy_routing_cmds_rejects_source_rule_without_a_matching_gateway() {
        // 服务端没下发 IPv6 网关时，v6 的 from 规则命中后表里查不到默认路由，
        // 流量只会落回主表。报出来而不是静默跳过：否则整条规则失效而用户毫无察觉。
        let mut s = policy_spec_with_source_rules();
        s.gw_v6 = String::new();
        let err = policy_routing_cmds(&s).unwrap_err();
        assert!(err.contains("未下发 IPv6 网关"), "{err}");
    }

    #[test]
    fn policy_routing_cmds_keeps_source_rule_priority_optional() {
        let mut s = policy_spec_with_source_rules();
        s.source_rules[0].priority = 0;
        let (_, install) = policy_routing_cmds(&s).unwrap();
        let rule_adds: Vec<&Vec<String>> = install.iter().filter(|c| c[1] == "rule").collect();
        assert_eq!(rule_adds.len(), 1);
        // 0 是"交给内核分配"的保留值，不能下发给 ip route
        for cmd in rule_adds {
            assert!(!cmd.iter().any(|a| a == "priority"), "{cmd:?}");
        }
    }

    #[test]
    fn policy_routing_cmds_keeps_mark_and_source_tables_separate() {
        let mut s = policy_spec_with_source_rules();
        s.mark = 0x100;
        s.priority = 1000;
        let (pre, install) = policy_routing_cmds(&s).unwrap();
        let fwmark_rules: Vec<&Vec<String>> = install
            .iter()
            .filter(|c| c.iter().any(|a| a == "fwmark"))
            .collect();
        let from_rules: Vec<&Vec<String>> = install
            .iter()
            .filter(|c| c.iter().any(|a| a == "from"))
            .collect();
        assert_eq!(fwmark_rules.len(), 2);
        assert_eq!(from_rules.len(), 1);
        // 两套规则各自落到自己的表，不能串
        for cmd in fwmark_rules {
            assert!(cmd.iter().any(|a| a == "256"), "{cmd:?}");
            assert!(!cmd.iter().any(|a| a == "100"), "{cmd:?}");
        }
        for cmd in from_rules {
            assert!(cmd.iter().any(|a| a == "100"), "{cmd:?}");
            assert!(!cmd.iter().any(|a| a == "256"), "{cmd:?}");
        }
        // 两类的幂等删除都在场：fwmark 两个地址族各一条，source rule 只按自己的族一条
        assert_eq!(pre.len(), 3);
    }

    #[test]
    fn policy_routing_cmds_rejects_bad_extra_route() {
        let mut s = policy_spec();
        s.extra_routes = vec!["banana".into()];
        let err = policy_routing_cmds(&s).unwrap_err();
        assert!(err.contains("invalid prefix"), "{err}");
    }

    #[test]
    fn clean_policy_routing_cmds_removes_rules_before_routes() {
        let out = clean_policy_routing_cmds(&policy_spec());
        assert_eq!(
            out,
            vec![
                vec!["-4", "rule", "del", "fwmark", "256", "table", "256"],
                vec!["-6", "rule", "del", "fwmark", "256", "table", "256"],
                vec![
                    "-6",
                    "route",
                    "del",
                    "fd99:10:5:8::/64",
                    "dev",
                    "tap0",
                    "table",
                    "256"
                ],
                vec![
                    "-4",
                    "route",
                    "del",
                    "192.0.2.0/24",
                    "dev",
                    "eth1",
                    "table",
                    "256"
                ],
                vec!["-4", "route", "del", "default", "dev", "tap0", "table", "256"],
                vec!["-6", "route", "del", "default", "dev", "tap0", "table", "256"],
            ]
        );
    }

    #[test]
    fn clean_policy_routing_cmds_removes_source_rules() {
        let out = clean_policy_routing_cmds(&policy_spec_with_source_rules());
        assert_eq!(
            out,
            vec![
                vec![
                    "-6",
                    "rule",
                    "del",
                    "from",
                    "2001:db8::1/128",
                    "table",
                    "100"
                ],
                vec![
                    "-6",
                    "route",
                    "del",
                    "fd99:10:5:8::/64",
                    "dev",
                    "tap0",
                    "table",
                    "100"
                ],
                vec!["-6", "route", "del", "default", "dev", "tap0", "table", "100"],
            ]
        );
    }

    #[test]
    fn policy_routing_is_a_noop_when_fwmark_is_zero() {
        let s = PolicyRoutingSpec {
            mark: 0,
            ..policy_spec()
        };
        assert!(!s.enabled());
        assert_eq!(policy_routing_cmds(&s).unwrap(), (Vec::new(), Vec::new()));
        assert!(clean_policy_routing_cmds(&s).is_empty());
        assert_eq!(PolicyRoutingSpec::default().priority_label(), "auto");
        assert_eq!(policy_spec().priority_label(), "1000");
    }

    #[test]
    fn push_probe_wakes_owning_notify_poller() {
        use crate::probe_scheduler::ProbeTarget;

        let poll = mio::Poll::new().unwrap();
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(99)).unwrap());
        let dirty = Arc::new(ArrayQueue::new(4));
        let token = mio::Token(7);
        let notify = Arc::new(BackendNotify::new(waker, dirty.clone(), token));
        let (tx, _rx) = crossbeam_channel::bounded(1);
        let (probe_tx, probe_rx) = crossbeam_channel::bounded(4);
        let backend = Backend {
            fec_fence_gen: AtomicU64::new(0),
            ch: tx,
            owned_batches: None,
            conn_id: Arc::new(Mutex::new("test-conn".into())),
            rtt_cache: Arc::new(AtomicU32::new(0)),
            notify: Some(notify.clone()),
            scheduler: Arc::new(SchedulerBackendState::default()),
            probe_ch: Mutex::new(Some(probe_tx)),
            conn_index: AtomicUsize::new(0),
            peer_active_at: AtomicU64::new(0),
        };

        assert!(!notify.pending());
        assert!(backend.push_probe(vec![1, 2, 3]));
        assert!(notify.pending(), "push_probe must wake idle backend poller");
        assert_eq!(dirty.pop(), Some(token));
        assert_eq!(probe_rx.try_recv().unwrap(), vec![1, 2, 3]);
    }
}
