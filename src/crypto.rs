use chacha20poly1305::{
    aead::{AeadInPlace as _, KeyInit as _},
    ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::aead::{self, Aad, LessSafeKey, Nonce as RingNonce, Tag as RingTag, UnboundKey};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::utils::*;

// 与 Go 端 crypto.go 对齐的算法常量。2 保持既有 AES-256-GCM wire 语义；
// 3 曾被历史 GCM-v2 占用，新的显式 AES-128-GCM 使用 4。
pub const ENC_ALGO_NONE: i64 = 0;
pub const ENC_ALGO_GCM: i64 = 2;
pub const ENC_ALGO_GCM128: i64 = 4;
pub const ENC_ALGO_CHACHA20: i64 = 5;
pub const ENC_ALGO_XCHACHA20: i64 = 6;
pub const GCM_TAG_SIZE: usize = 16;
pub const GCM_NONCE_SIZE: usize = 12;
pub const XCHACHA_NONCE_SIZE: usize = 24;
pub const ENC_SALT_SIZE: usize = 8;

// 兼容旧调用的默认算法；实际客户端握手由配置 enc_algo 显式选择。
pub const CLIENT_ENC_ALGO_SUPPORT: i64 = ENC_ALGO_GCM;

type HmacSha256 = Hmac<Sha256>;

pub fn hash_psk(psk: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(psk.as_bytes());
    hex::encode(hasher.finalize())
}

// ======================= 握手 PSK 证明 =======================
//
// 协议 v3 及以前，握手"证明"就是静态的 sha256(PSK) 本身：拿到一次握手明文
// （harvest-now-decrypt-later / CA 失陷）即可在其他连接上永久重放该 hash。
// v4 把证明绑定到当前 TLS 连接的 exporter 密钥材料（RFC 5705）：同一连接两端
// 导出相同值，不同连接（包括录制的旧握手）导出值必然不同，静态凭据重放被消除。
// hashPSK 仍保留用于会话复活时校验"同一 PSK 创建的会话"（对齐 Go crypto.go）。

/// 握手 PSK 证明的 TLS exporter label，两端硬编码一致。
pub const PSK_PROOF_LABEL: &[u8] = b"tlsvpn psk proof v1";

/// exporter 导出长度（字节）。
pub const PSK_PROOF_LEN: usize = 32;

/// Dedicated TLS exporter label for authenticating successful HandshakeResp messages.
pub const SERVER_RESPONSE_PROOF_LABEL: &[u8] = b"tlsvpn server response proof v1";

const SERVER_RESPONSE_PROOF_DOMAIN: &[u8] = b"tlsvpn handshake response authentication v1\x00";

/// Compute HMAC-SHA256 over the exact unsigned response JSON bytes.
pub fn server_response_proof_hex(unsigned_json: &[u8], exporter: &[u8]) -> Result<String, String> {
    if exporter.len() != PSK_PROOF_LEN {
        return Err(format!("invalid server response exporter length {}", exporter.len()));
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(exporter)
        .map_err(|e| format!("initialize server response HMAC: {}", e))?;
    mac.update(SERVER_RESPONSE_PROOF_DOMAIN);
    mac.update(unsigned_json);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Skip JSON whitespace at the current cursor.
fn skip_json_ws(raw: &[u8], cursor: &mut usize) {
    while *cursor < raw.len() && matches!(raw[*cursor], b' ' | b'\n' | b'\r' | b'\t') {
        *cursor += 1;
    }
}

/// Parse one JSON string, returning its decoded value and the byte after it.
fn parse_json_string(raw: &[u8], start: usize) -> Option<(String, usize)> {
    if raw.get(start) != Some(&b'"') {
        return None;
    }
    let mut cursor = start + 1;
    let mut escaped = false;
    while cursor < raw.len() {
        let byte = raw[cursor];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            let end = cursor + 1;
            let value = serde_json::from_slice::<String>(&raw[start..end]).ok()?;
            return Some((value, end));
        } else if byte < 0x20 {
            return None;
        }
        cursor += 1;
    }
    None
}

/// Parse one JSON value and return the first byte after it. Object keys are
/// decoded before duplicate detection, so escaped spellings cannot bypass it.
fn parse_json_value_end(raw: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    skip_json_ws(raw, &mut cursor);
    match *raw.get(cursor)? {
        b'"' => parse_json_string(raw, cursor).map(|(_, end)| end),
        b'{' => {
            cursor += 1;
            skip_json_ws(raw, &mut cursor);
            if raw.get(cursor) == Some(&b'}') {
                return Some(cursor + 1);
            }
            let mut keys = std::collections::HashSet::new();
            loop {
                let (key, after_key) = parse_json_string(raw, cursor)?;
                if !keys.insert(key) {
                    return None;
                }
                cursor = after_key;
                skip_json_ws(raw, &mut cursor);
                if raw.get(cursor) != Some(&b':') {
                    return None;
                }
                cursor += 1;
                cursor = parse_json_value_end(raw, cursor)?;
                skip_json_ws(raw, &mut cursor);
                match raw.get(cursor)? {
                    b',' => {
                        cursor += 1;
                        skip_json_ws(raw, &mut cursor);
                    }
                    b'}' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            cursor += 1;
            skip_json_ws(raw, &mut cursor);
            if raw.get(cursor) == Some(&b']') {
                return Some(cursor + 1);
            }
            loop {
                cursor = parse_json_value_end(raw, cursor)?;
                skip_json_ws(raw, &mut cursor);
                match raw.get(cursor)? {
                    b',' => {
                        cursor += 1;
                        skip_json_ws(raw, &mut cursor);
                    }
                    b']' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        _ => {
            let value_start = cursor;
            while cursor < raw.len()
                && !matches!(raw[cursor], b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t')
            {
                cursor += 1;
            }
            if value_start == cursor {
                return None;
            }
            serde_json::from_slice::<serde_json::Value>(&raw[value_start..cursor]).ok()?;
            Some(cursor)
        }
    }
}

/// Locate exactly one top-level server_proof field, replacing only its JSON
/// value with an empty string while preserving every other wire byte.
fn unsigned_server_response_json(raw_json: &[u8], expected_proof: &str) -> Option<Vec<u8>> {
    let mut cursor = 0;
    skip_json_ws(raw_json, &mut cursor);
    if raw_json.get(cursor) != Some(&b'{') {
        return None;
    }
    cursor += 1;
    skip_json_ws(raw_json, &mut cursor);
    let mut keys = std::collections::HashSet::new();
    let mut proof_value_range = None;
    if raw_json.get(cursor) != Some(&b'}') {
        loop {
            let (key, after_key) = parse_json_string(raw_json, cursor)?;
            if !keys.insert(key.clone()) {
                return None;
            }
            cursor = after_key;
            skip_json_ws(raw_json, &mut cursor);
            if raw_json.get(cursor) != Some(&b':') {
                return None;
            }
            cursor += 1;
            skip_json_ws(raw_json, &mut cursor);
            let value_start = cursor;
            let value_end = parse_json_value_end(raw_json, value_start)?;
            if key == "server_proof" {
                let value = serde_json::from_slice::<String>(&raw_json[value_start..value_end]).ok()?;
                if value != expected_proof || proof_value_range.is_some() {
                    return None;
                }
                proof_value_range = Some((value_start, value_end));
            }
            cursor = value_end;
            skip_json_ws(raw_json, &mut cursor);
            match raw_json.get(cursor)? {
                b',' => {
                    cursor += 1;
                    skip_json_ws(raw_json, &mut cursor);
                }
                b'}' => {
                    cursor += 1;
                    break;
                }
                _ => return None,
            }
        }
    } else {
        cursor += 1;
    }
    skip_json_ws(raw_json, &mut cursor);
    if cursor != raw_json.len() {
        return None;
    }
    let (value_start, value_end) = proof_value_range?;
    let mut unsigned = Vec::with_capacity(raw_json.len() - (value_end - value_start) + 2);
    unsigned.extend_from_slice(&raw_json[..value_start]);
    unsigned.extend_from_slice(b"\\"\\"");
    unsigned.extend_from_slice(&raw_json[value_end..]);
    Some(unsigned)
}

/// Verify the proof against the exact received JSON bytes. The JSON scanner
/// rejects duplicate keys at every object depth and accepts insignificant
/// whitespace / escaped key spellings without re-serializing the payload.
pub fn verify_server_response_proof(proof_hex: &str, raw_json: &[u8], exporter: &[u8]) -> bool {
    if exporter.len() != PSK_PROOF_LEN || proof_hex.len() != 64 {
        return false;
    }
    let proof = match hex::decode(proof_hex) {
        Ok(v) if v.len() == 32 && hex::encode(&v) == proof_hex => v,
        _ => return false,
    };
    let unsigned = match unsigned_server_response_json(raw_json, proof_hex) {
        Some(value) => value,
        None => return false,
    };
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(exporter) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(SERVER_RESPONSE_PROOF_DOMAIN);
    mac.update(&unsigned);
    mac.verify_slice(&proof).is_ok()
}

#[cfg(test)]
mod server_response_proof_tests {
    use super::*;

    #[test]
    fn response_proof_binds_exact_wire_json_and_exporter() {
        let exporter = [0x42u8; PSK_PROOF_LEN];
        let unsigned = br#"{"server_proof":"","protocol_version":6,"success":true,"ipv4":"10.0.0.2"}"#;
        let proof = server_response_proof_hex(unsigned, &exporter).unwrap();
        let raw = format!(
            r#"{{"server_proof":"{}","protocol_version":6,"success":true,"ipv4":"10.0.0.2"}}"#,
            proof
        );
        assert!(verify_server_response_proof(&proof, raw.as_bytes(), &exporter));

        let tampered = raw.replace("10.0.0.2", "10.0.0.99");
        assert!(!verify_server_response_proof(&proof, tampered.as_bytes(), &exporter));

        let mut wrong_exporter = exporter;
        wrong_exporter[0] ^= 0xff;
        assert!(!verify_server_response_proof(&proof, raw.as_bytes(), &wrong_exporter));
    }

    #[test]
    fn response_proof_accepts_whitespace_and_escaped_key_without_reserialization() {
        let exporter = [0x31u8; PSK_PROOF_LEN];
        let unsigned = br#"{ "server_proof" : "", "protocol_version" : 6, "success" : true }"#;
        let proof = server_response_proof_hex(unsigned, &exporter).unwrap();
        let raw = format!(
            r#"{{ "server_proof" : "{}", "protocol_version" : 6, "success" : true }}"#,
            proof
        );
        assert!(verify_server_response_proof(&proof, raw.as_bytes(), &exporter));

        let escaped_unsigned = br#"{ "\u0073erver_proof" : "", "protocol_version" : 6, "success" : true }"#;
        let escaped_proof = server_response_proof_hex(escaped_unsigned, &exporter).unwrap();
        let escaped_raw = format!(
            r#"{{ "\u0073erver_proof" : "{}", "protocol_version" : 6, "success" : true }}"#,
            escaped_proof
        );
        assert!(verify_server_response_proof(
            &escaped_proof,
            escaped_raw.as_bytes(),
            &exporter
        ));
    }

    #[test]
    fn response_proof_rejects_duplicate_keys_at_every_depth() {
        let exporter = [0x73u8; PSK_PROOF_LEN];
        let unsigned_top = br#"{"server_proof":"","protocol_version":6,"success":true}"#;
        let top_proof = server_response_proof_hex(unsigned_top, &exporter).unwrap();
        let duplicate_top = format!(
            r#"{{"server_proof":"{}","\u0073erver_proof":"ignored","protocol_version":6,"success":true}}"#,
            top_proof
        );
        assert!(!verify_server_response_proof(
            &top_proof,
            duplicate_top.as_bytes(),
            &exporter
        ));

        let unsigned_nested = br#"{"server_proof":"","protocol_version":6,"success":true,"meta":{"x":1}}"#;
        let nested_proof = server_response_proof_hex(unsigned_nested, &exporter).unwrap();
        let duplicate_nested = format!(
            r#"{{"server_proof":"{}","protocol_version":6,"success":true,"meta":{{"x":1,"x":2}}}}"#,
            nested_proof
        );
        assert!(!verify_server_response_proof(
            &nested_proof,
            duplicate_nested.as_bytes(),
            &exporter
        ));
    }
}

/// 计算握手 PSK 证明：hex(HMAC-SHA256(key=sha256(psk), msg=exporter))。
/// exporter 由调用方从各自 TLS 连接上导出（两端同连接同值）。
/// 对齐 Go pskProofHex（crypto.go:368）。
pub fn psk_proof(psk: &str, exporter: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&psk_key(psk)).expect("HMAC accepts any key length");
    mac.update(exporter);
    hex::encode(mac.finalize().into_bytes())
}

/// 常量时间比较（对齐 Go hmac.Equal / subtle.ConstantTimeCompare）。
///
/// PSK 哈希与会话复活分支的 MAC 都是对端可控的等长秘密（pskHash 本身就是握手
/// 凭据）。字符串 `!=` 逐字节短路，响应时延会泄露匹配前缀长度：那是远程时序
/// 预言机，攻击者可逐字节重建 pskHash 而无需知道 PSK 本身。
/// 长度不等直接 false——长度本身是公开的（两侧均为 64 位 hex），不是秘密。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// PSK 派生的 32 字节密钥材料（hash_psk 的二进制形式，对齐 Go pskKey）
fn psk_key(psk: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(psk.as_bytes());
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn session_token_mac(psk: &str, session_id: &str) -> HmacSha256 {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&psk_key(psk)).expect("HMAC accepts any key length");
    mac.update(b"session-token-v1");
    mac.update(session_id.as_bytes());
    mac
}

/// 会话令牌 = hex(HMAC-SHA256(key = sha256(psk), msg = "session-token-v1" ‖ sessionID))
///
/// 身份伪造的根因是"共享 PSK + 自报 MAC"：client_id 完全由 (mac, psk) 推导，
/// 任何持密者只要知道目标 MAC 就能算出对方 client_id，触发会话复活分支接管
/// 其隧道流量。令牌只在受害者的 TLS 会话内下发一次，重连时必须回带——
/// 第三方从未见过它，因此无法冒充既有会话。首次接入仍走 PSK 校验。
pub fn compute_session_token(psk: &str, session_id: &str) -> String {
    hex::encode(session_token_mac(psk, session_id).finalize().into_bytes())
}

/// 常量时间比较令牌（对齐 Go verifySessionToken 的 hmac.Equal）。
/// 非 32 字节的 hex 直接判失败，不 panic。
pub fn verify_session_token(psk: &str, session_id: &str, want: &str) -> bool {
    let want_tag = match hex::decode(want) {
        Ok(b) if b.len() == 32 => b,
        _ => return false,
    };
    session_token_mac(psk, session_id)
        .verify_slice(&want_tag)
        .is_ok()
}

pub fn new_session_token() -> Result<String, String> {
    let mut token = [0u8; 32];
    getrandom::getrandom(&mut token).map_err(|e| format!("generate session token: {}", e))?;
    Ok(hex::encode(token))
}

pub fn verify_random_session_token(stored: &str, want: &str) -> bool {
    stored.len() == 64 && want.len() == 64 && constant_time_eq(stored.as_bytes(), want.as_bytes())
}

pub fn generate_padding(min: usize, max: usize) -> String {
    let len = RNG.with(|rng| rng.borrow_mut().gen_range(min, max + 1));
    let mut buf = vec![0u8; len];
    RNG.with(|rng| rng.borrow_mut().fill(&mut buf));
    hex::encode(buf)
}

/// 混淆填充策略（对齐 Go frame.go 的 padCode*）。
/// 发送路径按整数码分派，接收路径完全不看它——pad_len 在帧头里自带。
pub const PAD_OFF: u8 = 0;
pub const PAD_BUCKET: u8 = 1;

pub const PAD_MODE_OFF: &str = "off";
pub const PAD_MODE_BUCKET: &str = "bucket";

/// 进程初值就是 bucket（对齐 Go 的 init()）：配置加载前也按同一策略发包，
/// 不会出现一段窗口按别的策略。
static PAD_MODE_CODE: AtomicU8 = AtomicU8::new(PAD_BUCKET);

// pad_mode 是进程级全局状态。Rust 测试默认并行，改它的用例必须串行；
// 这里只放锁，策略分派不持锁，避免发送热路径出现同步开销。
#[cfg(test)]
pub static PAD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 小帧填充目标桶（覆盖 MTU 1500 常见帧及其含标签长度）
const PAD_BUCKETS: [usize; 10] = [128, 256, 384, 512, 768, 1024, 1280, 1600, 2048, 4096];

/// 1500 MTU 下 IPv6/TCP 的保守 MSS；TCP_MAXSEG 不可读时使用。
pub const FALLBACK_TCP_MSS: usize = 1440;
/// 为 TLS record header + AEAD expansion 预留空间。32B 覆盖 TLS 1.2
/// AES-GCM (~29B) 和 TLS 1.3 AEAD (~22B) 的常见开销。
pub const TLS_RECORD_OVERHEAD_RESERVE: usize = 32;

pub fn mss_padding_record_limit(mss: usize) -> usize {
    let effective = if mss < 256 { FALLBACK_TCP_MSS } else { mss };
    effective
        .saturating_sub(TLS_RECORD_OVERHEAD_RESERVE)
        .max(128)
}

/// 切换填充策略（非法值回落 bucket），返回实际生效的策略名。
/// 空串也算非法 → bucket；配置层的"空串即 bucket"改写必须在此之前完成。
pub fn set_pad_mode(mode: &str) -> String {
    match mode {
        PAD_MODE_OFF => PAD_MODE_CODE.store(PAD_OFF, Ordering::Relaxed),
        _ => {
            PAD_MODE_CODE.store(PAD_BUCKET, Ordering::Relaxed);
            return PAD_MODE_BUCKET.to_string();
        }
    }
    mode.to_string()
}

pub fn pad_mode_name() -> String {
    if PAD_MODE_CODE.load(Ordering::Relaxed) == PAD_OFF {
        PAD_MODE_OFF.to_string()
    } else {
        PAD_MODE_BUCKET.to_string()
    }
}

/// 当前策略下该线路长度应加多少填充。
/// wire_len 必须是线路长度（明文 + GCM 标签），不是明文长度。
pub fn pad_length(wire_len: usize) -> usize {
    pad_length_with_limit(wire_len, 0)
}

pub fn pad_length_with_limit(wire_len: usize, record_limit: usize) -> usize {
    if PAD_MODE_CODE.load(Ordering::Relaxed) == PAD_OFF {
        0
    } else {
        pad_bucket_with_limit(wire_len, record_limit)
    }
}

/// 历史 uncapped helper；真实 socket 发送路径使用 pad_bucket_with_limit。
pub fn pad_bucket(wire_len: usize) -> usize {
    pad_bucket_with_limit(wire_len, 0)
}

/// record_limit>0 时，padding 不得把 TLSVPN record 推过连接的 MSS 预算。
/// 如果下一个静态 bucket 超过上限，就把上限本身作为最后一个动态 bucket；
/// record 已达到/超过上限时不再追加 padding。
pub fn pad_bucket_with_limit(wire_len: usize, record_limit: usize) -> usize {
    let record_len = 10usize.saturating_add(wire_len);
    if record_limit > 0 && record_len >= record_limit {
        return 0;
    }
    for &b in PAD_BUCKETS.iter() {
        let target = if record_limit > 0 {
            b.min(record_limit)
        } else {
            b
        };
        if record_len < target {
            return target - record_len;
        }
        if record_limit > 0 && b >= record_limit {
            return 0;
        }
    }
    if record_limit > 0 {
        0
    } else {
        RNG.with(|rng| 1 + rng.borrow_mut().gen_range(0, 100))
    }
}

/// 校验 pad_mode 取值（配置加载层，对齐 Go Config.Validate）。
/// 空串合法：等价于默认 bucket。
pub fn pad_mode_valid(mode: &str) -> bool {
    mode.is_empty() || mode == PAD_MODE_OFF || mode == PAD_MODE_BUCKET
}

/// 配置加载层的错误文案，与 Go Validate 逐字一致
pub fn pad_mode_invalid_error(mode: &str) -> String {
    format!(
        "invalid pad_mode {:?} (want {} or {})",
        mode, PAD_MODE_OFF, PAD_MODE_BUCKET
    )
}

// ======================= 加密强度下限（min_enc） =======================
//
// 旧实现里"是否加密"是布尔开关：一端把 encrypt 关掉，整条链路（含 FEC 校验帧）
// 就只剩 TLS 一层。min_enc 把开关换成强度下限，允许运维强制"低于 GCM 一律拒连"。
//
// 取值："" 或 "any"（无下限）、"gcm"。历史值 "gcm" 现在保留为“必须启用受支持的认证内层 AEAD”这一语义，
// 不新增配置值；具体算法继续由 enc_algo 精确匹配。

// 强度下限的解析结果（0 = 不设下限）。历史上还有 CTR 一档，只有单一算法后
// 下限只剩"是否必须有 GCM"，两端都是 `enc_algo != ENC_ALGO_GCM` 的直接比较。
pub const ENC_RANK_NONE: i64 = 0;
pub const ENC_RANK_GCM: i64 = 2;

pub const MIN_ENC_GCM: &str = "gcm";

/// 解析最低强度配置；0 表示不设下限
pub fn min_enc_rank(mode: &str) -> i64 {
    match mode.trim().to_ascii_lowercase().as_str() {
        MIN_ENC_GCM => ENC_RANK_GCM,
        _ => ENC_RANK_NONE,
    }
}

/// 对端声明的算法位集是否恰好等于某算法。
/// 刻意用精确比较而非 >=：Go 侧正是因为 >= 比出了 bug——未知算法值
/// 会被误判为"满足 GCM 下限"。
pub fn enc_algo_supported(declared: i64, want: i64) -> bool {
    declared == want
}

/// 配置加载层的错误文案，与 Go Validate 逐字一致
pub fn min_enc_invalid_error(mode: &str) -> String {
    format!("invalid min_enc {:?} (want gcm, any or empty)", mode)
}

/// GCM 密钥派生标签（对齐 Go gcmKeyLabel）；FEC 校验帧追加 "_fec"。
/// 与 Go 逐字节一致是互通的前提，不得单独改动。
pub const GCM_KEY_LABEL: &str = "_enc_key";
pub const GCM128_KEY_LABEL: &str = "_enc_key128";
pub const CHACHA_KEY_LABEL: &str = "_enc_chacha20";
pub const XCHACHA_KEY_LABEL: &str = "_enc_xchacha20";
pub const XCHACHA_NONCE_LABEL: &str = "tlsvpn-xchacha20-nonce-v1";

/// 按标签派生 32 字节材料：HKDF-SHA256(ikm=psk, salt=encSalt, info=label)。
/// 对齐 Go crypto.go 的 hkdf.Key(sha256.New, []byte(psk), salt, label, keyLen)。
/// Go 自 2026-11-16（提交 68ae122）起从裸 sha256(psk+label) 改为带盐 HKDF，这是
/// 数据面不兼容变更：握手认证（hashPSK）不变，但派生出的 AEAD 密钥不同，旧端连
/// 新端会在数据面解密失败。加盐后每个方向（EncSalt/EncSalt2）、每个会话、每个
/// domain 的密钥彼此独立。
///
/// AES-128 使用独立 label 的前 16 字节：HKDF-SHA256 expand 的 32B 输出前 16B
/// 与 Go 的 keyLen=16 输出逐字节一致（二者都取同一 T(1)=HMAC(PRK,info||0x01) 块）。
fn derive_key_hkdf(psk: &str, salt: &[u8], label: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), psk.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(label.as_bytes(), &mut key)
        .expect("HKDF-SHA256 expand of 32 bytes cannot fail");
    key
}

pub fn enc_algo_from_config(mode: &str) -> i64 {
    match mode.trim().to_ascii_lowercase().as_str() {
        "gcm128" => ENC_ALGO_GCM128,
        "chacha20" => ENC_ALGO_CHACHA20,
        "xchacha20" => ENC_ALGO_XCHACHA20,
        _ => ENC_ALGO_GCM,
    }
}

pub fn enc_algo_label(algo: i64) -> &'static str {
    match algo {
        ENC_ALGO_GCM128 => "gcm128",
        ENC_ALGO_CHACHA20 => "chacha20",
        ENC_ALGO_XCHACHA20 => "xchacha20",
        ENC_ALGO_GCM => "gcm256",
        _ => "none",
    }
}

pub fn is_gcm_algo(algo: i64) -> bool {
    algo == ENC_ALGO_GCM || algo == ENC_ALGO_GCM128
}

pub fn is_inner_aead_algo(algo: i64) -> bool {
    is_gcm_algo(algo) || algo == ENC_ALGO_CHACHA20 || algo == ENC_ALGO_XCHACHA20
}

/// 每会话随机的方向盐（crypto/rand 等价物，对齐 Go newRandomSalt）
pub fn new_random_salt() -> [u8; ENC_SALT_SIZE] {
    let mut s = [0u8; ENC_SALT_SIZE];
    getrandom::getrandom(&mut s).expect("Failed to generate encryption salt");
    s
}

/// 统一内层 AEAD。AES-GCM 与 ChaCha20-Poly1305 使用 12B nonce = seq(4BE)||salt(8B)。
/// XChaCha20-Poly1305 复用握手已有的 8B salt，确定性派生 20B prefix，再追加 seq(4BE)，
/// 因此无需新增配置项、握手字段或修改 frame wire format；全部算法 tag 都是 16B。
pub enum InnerCipher {
    Gcm256 {
        aead: LessSafeKey,
        salt: [u8; ENC_SALT_SIZE],
    },
    Gcm128 {
        aead: LessSafeKey,
        salt: [u8; ENC_SALT_SIZE],
    },
    ChaCha20 {
        aead: ChaCha20Poly1305,
        salt: [u8; ENC_SALT_SIZE],
    },
    XChaCha20 {
        aead: XChaCha20Poly1305,
        nonce_prefix: [u8; 20],
    },
}

impl InnerCipher {
    pub fn gcm(psk: &str, salt: &[u8]) -> Result<InnerCipher, String> {
        Self::for_algo(psk, salt, ENC_ALGO_GCM)
    }
    pub fn gcm_for_algo(psk: &str, salt: &[u8], algo: i64) -> Result<InnerCipher, String> {
        Self::for_algo(psk, salt, algo)
    }
    pub fn gcm_domain(psk: &str, salt: &[u8], domain: &str) -> Result<InnerCipher, String> {
        Self::domain_for_algo(psk, salt, domain, ENC_ALGO_GCM)
    }
    pub fn gcm_domain_for_algo(
        psk: &str,
        salt: &[u8],
        domain: &str,
        algo: i64,
    ) -> Result<InnerCipher, String> {
        Self::domain_for_algo(psk, salt, domain, algo)
    }

    pub fn for_algo(psk: &str, salt: &[u8], algo: i64) -> Result<InnerCipher, String> {
        Self::domain_for_algo(psk, salt, "data", algo)
    }

    pub fn domain_for_algo(
        psk: &str,
        salt: &[u8],
        domain: &str,
        algo: i64,
    ) -> Result<InnerCipher, String> {
        if salt.len() != ENC_SALT_SIZE {
            return Err(format!(
                "encryption salt must be {} bytes, got {}",
                ENC_SALT_SIZE,
                salt.len()
            ));
        }
        if domain != "data" && domain != "fec" {
            return Err(format!("unknown AEAD domain {:?}", domain));
        }
        let base = match algo {
            ENC_ALGO_GCM => GCM_KEY_LABEL,
            ENC_ALGO_GCM128 => GCM128_KEY_LABEL,
            ENC_ALGO_CHACHA20 => CHACHA_KEY_LABEL,
            ENC_ALGO_XCHACHA20 => XCHACHA_KEY_LABEL,
            _ => return Err(format!("unsupported inner AEAD algorithm {}", algo)),
        };
        let label = if domain == "fec" {
            format!("{}_fec", base)
        } else {
            base.to_string()
        };
        let key = derive_key_hkdf(psk, salt, &label);
        let mut salt8 = [0u8; ENC_SALT_SIZE];
        salt8.copy_from_slice(salt);

        match algo {
            ENC_ALGO_GCM => {
                let key = UnboundKey::new(&aead::AES_256_GCM, &key)
                    .map_err(|_| "invalid AES-256-GCM key".to_string())?;
                Ok(InnerCipher::Gcm256 {
                    aead: LessSafeKey::new(key),
                    salt: salt8,
                })
            }
            ENC_ALGO_GCM128 => {
                let key = UnboundKey::new(&aead::AES_128_GCM, &key[..16])
                    .map_err(|_| "invalid AES-128-GCM key".to_string())?;
                Ok(InnerCipher::Gcm128 {
                    aead: LessSafeKey::new(key),
                    salt: salt8,
                })
            }
            ENC_ALGO_CHACHA20 => {
                let aead = ChaCha20Poly1305::new_from_slice(&key)
                    .map_err(|_| "invalid ChaCha20-Poly1305 key".to_string())?;
                Ok(InnerCipher::ChaCha20 { aead, salt: salt8 })
            }
            ENC_ALGO_XCHACHA20 => {
                let aead = XChaCha20Poly1305::new_from_slice(&key)
                    .map_err(|_| "invalid XChaCha20-Poly1305 key".to_string())?;
                let mut h = Sha256::new();
                h.update(XCHACHA_NONCE_LABEL.as_bytes());
                h.update(salt);
                let digest = h.finalize();
                let mut prefix = [0u8; 20];
                prefix.copy_from_slice(&digest[..20]);
                Ok(InnerCipher::XChaCha20 {
                    aead,
                    nonce_prefix: prefix,
                })
            }
            _ => unreachable!(),
        }
    }

    pub fn is_gcm(&self) -> bool {
        matches!(
            self,
            InnerCipher::Gcm256 { .. } | InnerCipher::Gcm128 { .. }
        )
    }

    pub fn tag_len(&self) -> usize {
        GCM_TAG_SIZE
    }

    fn standard_nonce(salt: &[u8; ENC_SALT_SIZE], seq: u32) -> [u8; GCM_NONCE_SIZE] {
        let mut nonce = [0u8; GCM_NONCE_SIZE];
        nonce[..4].copy_from_slice(&seq.to_be_bytes());
        nonce[4..].copy_from_slice(salt);
        nonce
    }

    fn xchacha_nonce(prefix: &[u8; 20], seq: u32) -> [u8; XCHACHA_NONCE_SIZE] {
        let mut nonce = [0u8; XCHACHA_NONCE_SIZE];
        nonce[..20].copy_from_slice(prefix);
        nonce[20..].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    pub fn seal_in_place(&self, region: &mut [u8], pt_len: usize, seq: u32, wire_len: u32, pad_len: u16) {
        if pt_len == 0 {
            return;
        }
        let aad = gcm_aad(wire_len, pad_len, seq);
        let (ct, tag_space) = region.split_at_mut(pt_len);
        match self {
            InnerCipher::Gcm256 { aead, salt } | InnerCipher::Gcm128 { aead, salt } => {
                let nonce = RingNonce::assume_unique_for_key(Self::standard_nonce(salt, seq));
                let tag = aead
                    .seal_in_place_separate_tag(nonce, Aad::from(aad), ct)
                    .expect("AES-GCM encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_ref());
            }
            InnerCipher::ChaCha20 { aead, salt } => {
                let nonce = Self::standard_nonce(salt, seq);
                let tag = aead
                    .encrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), &aad, ct)
                    .expect("ChaCha20-Poly1305 encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_slice());
            }
            InnerCipher::XChaCha20 { aead, nonce_prefix } => {
                let nonce = Self::xchacha_nonce(nonce_prefix, seq);
                let tag = aead
                    .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, ct)
                    .expect("XChaCha20-Poly1305 encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_slice());
            }
        }
    }

    /// FEC parity 专用变体：nonce 仍由 (seq, salt) 派生，AAD 由调用方整体提供
    /// （描述符 kind+groupStart+K+成员长度表）。对齐 Go sealInPlaceWithAAD。
    pub fn seal_in_place_with_aad(&self, region: &mut [u8], pt_len: usize, seq: u32, aad: &[u8]) {
        if pt_len == 0 {
            return;
        }
        let (ct, tag_space) = region.split_at_mut(pt_len);
        match self {
            InnerCipher::Gcm256 { aead, salt } | InnerCipher::Gcm128 { aead, salt } => {
                let nonce = RingNonce::assume_unique_for_key(Self::standard_nonce(salt, seq));
                let tag = aead
                    .seal_in_place_separate_tag(nonce, Aad::from(aad), ct)
                    .expect("AES-GCM encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_ref());
            }
            InnerCipher::ChaCha20 { aead, salt } => {
                let nonce = Self::standard_nonce(salt, seq);
                let tag = aead
                    .encrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), aad, ct)
                    .expect("ChaCha20-Poly1305 encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_slice());
            }
            InnerCipher::XChaCha20 { aead, nonce_prefix } => {
                let nonce = Self::xchacha_nonce(nonce_prefix, seq);
                let tag = aead
                    .encrypt_in_place_detached(XNonce::from_slice(&nonce), aad, ct)
                    .expect("XChaCha20-Poly1305 encryption cannot fail");
                tag_space[..GCM_TAG_SIZE].copy_from_slice(tag.as_slice());
            }
        }
    }

    pub fn open_in_place<'a>(
        &self,
        data: &'a mut [u8],
        seq: u32,
        wire_len: u32,
        pad_len: u16,
    ) -> Result<&'a mut [u8], ()> {
        if data.is_empty() {
            return Ok(data);
        }
        if data.len() < GCM_TAG_SIZE {
            return Err(());
        }
        let aad = gcm_aad(wire_len, pad_len, seq);
        let (ct, tag_bytes) = data.split_at_mut(data.len() - GCM_TAG_SIZE);
        match self {
            InnerCipher::Gcm256 { aead, salt } | InnerCipher::Gcm128 { aead, salt } => {
                let nonce = RingNonce::assume_unique_for_key(Self::standard_nonce(salt, seq));
                let tag = RingTag::try_from(&tag_bytes[..]).map_err(|_| ())?;
                aead.open_in_place_separate_tag(nonce, Aad::from(aad), tag, ct, 0..)
                    .map_err(|_| ())?;
            }
            InnerCipher::ChaCha20 { aead, salt } => {
                let nonce = Self::standard_nonce(salt, seq);
                let tag = ChaChaTag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), &aad, ct, tag)
                    .map_err(|_| ())?;
            }
            InnerCipher::XChaCha20 { aead, nonce_prefix } => {
                let nonce = Self::xchacha_nonce(nonce_prefix, seq);
                let tag = ChaChaTag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, ct, tag)
                    .map_err(|_| ())?;
            }
        }
        Ok(ct)
    }

    pub fn open_to<'a>(
        &self,
        dst: &'a mut [u8],
        src: &[u8],
        seq: u32,
        aad: &[u8],
    ) -> Result<&'a mut [u8], ()> {
        if src.len() < GCM_TAG_SIZE {
            return Err(());
        }
        let (ct, tag_bytes) = src.split_at(src.len() - GCM_TAG_SIZE);
        if dst.len() < ct.len() {
            return Err(());
        }
        let out = &mut dst[..ct.len()];
        out.copy_from_slice(ct);
        match self {
            InnerCipher::Gcm256 { aead, salt } | InnerCipher::Gcm128 { aead, salt } => {
                let nonce = RingNonce::assume_unique_for_key(Self::standard_nonce(salt, seq));
                let tag = RingTag::try_from(tag_bytes).map_err(|_| ())?;
                aead.open_in_place_separate_tag(nonce, Aad::from(aad), tag, out, 0..)
                    .map_err(|_| ())?;
            }
            InnerCipher::ChaCha20 { aead, salt } => {
                let nonce = Self::standard_nonce(salt, seq);
                let tag = ChaChaTag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), aad, out, tag)
                    .map_err(|_| ())?;
            }
            InnerCipher::XChaCha20 { aead, nonce_prefix } => {
                let nonce = Self::xchacha_nonce(nonce_prefix, seq);
                let tag = ChaChaTag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(XNonce::from_slice(&nonce), aad, out, tag)
                    .map_err(|_| ())?;
            }
        }
        Ok(out)
    }
}

/// AAD = wireLen(4B) ‖ padLen(2B) ‖ seq(4B)：绑定帧头中除明文长度外全部完整性
/// 相关字段。padLen 此前不被认证，能改内层流量的攻击者可翻转它使 padding 字节
/// 被重新解析为下一帧头（连接级去同步 DoS）；纳入 AAD 后两端按帧头实际 padLen
/// 校验，篡改即解密失败（对齐 Go crypto.go nonceAAD / gcmAAD）。
fn gcm_aad(wire_len: u32, pad_len: u16, seq: u32) -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[0..4].copy_from_slice(&wire_len.to_be_bytes());
    aad[4..6].copy_from_slice(&pad_len.to_be_bytes());
    aad[6..10].copy_from_slice(&seq.to_be_bytes());
    aad
}

pub fn gen_session_id() -> String {
    let mut buf = [0u8; 16];
    RNG.with(|rng| rng.borrow_mut().fill(&mut buf));
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 与线上比较对象同形的定长材料（pskHash / 会话令牌均为 64 位 hex）
    const HASH64: [u8; 64] = *b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn constant_time_eq_correctness() {
        assert!(constant_time_eq(&HASH64, &HASH64), "相等输入必须通过");
        assert!(constant_time_eq(b"", b""), "两侧空切片视为相等");

        // 任一位置的错配都必须失败——覆盖"前 N-1 字节相同"的所有 N
        for at in 0..HASH64.len() {
            let mut other = HASH64;
            other[at] ^= 0x01;
            assert!(
                !constant_time_eq(&HASH64, &other),
                "第 {at} 字节错配必须失败"
            );
        }
        // 多字节错配
        let mut other = HASH64;
        other[0] ^= 0xFF;
        other[63] ^= 0xFF;
        assert!(!constant_time_eq(&HASH64, &other));
        // 长度不等：长度本身是公开信息，直接判失败
        assert!(!constant_time_eq(&HASH64, &HASH64[..63]));
        assert!(!constant_time_eq(&HASH64, &HASH64[1..]));
        let mut longer = HASH64.to_vec();
        longer.push(HASH64[0]);
        assert!(
            !constant_time_eq(&HASH64, &longer),
            "前缀全等但更长必须失败（不能退化成 starts_with）"
        );
        assert!(!constant_time_eq(&HASH64, &[]));
    }

    #[test]
    fn constant_time_eq_timing_does_not_leak_prefix() {
        // 锁定"不逐字节短路"的语义：错配发生在第 0 字节还是最后一个字节，
        // 总耗时必须是同量级。真正的保证来自异或折叠，这个测试是防回退的
        // 绊线——有人换回 == 或 starts_with 时会在这里炸掉。
        // 用 64KB 放大差距（64 字节上短路差异被常数项淹没，无法区分）。
        let a = vec![0xABu8; 64 * 1024];
        let mut early = a.clone();
        early[0] ^= 0x01;
        let mut late = a.clone();
        let last = late.len() - 1;
        late[last] ^= 0x01;

        const ROUNDS: usize = 16;
        let measure = |x: &[u8], y: &[u8]| -> std::time::Duration {
            let t = std::time::Instant::now();
            for _ in 0..ROUNDS {
                std::hint::black_box(!constant_time_eq(
                    std::hint::black_box(x),
                    std::hint::black_box(y),
                ));
            }
            t.elapsed()
        };
        let early_dt = measure(&a, &early);
        let late_dt = measure(&a, &late);

        // 阈值来自实测：异或折叠两侧都 ~19µs（比值 1.0）；== 短路是 100ns vs
        // 38µs（比值 ~380）。20 倍足够宽以吸收 CI 抖动，仍能挡住短路实现。
        // 刻意不设绝对下限——短路实现的首字节样本本身就是极小值，任何 ms 级
        // 下限都会把它放过去（8ms 下限实测漏过 == 短路）。
        let budget = early_dt.saturating_mul(20);
        assert!(
            late_dt <= budget,
            "末字节错配 ({late_dt:?}) 显著慢于首字节错配 ({early_dt:?})：\
             比较在短路，前缀长度会通过时延泄露"
        );
    }

    // 黄金向量由 Go 端 computeSessionToken 直接产出（main_test.go 的算法），
    // 并与 openssl dgst -sha256 -mac HMAC -macopt hexkey:<sha256(psk)> 交叉核对。
    // 改这里任何一位都意味着与 Go 端会话令牌不再互通。
    const KAT: [(&str, &str, &str); 4] = [
        (
            "rotate_me_please",
            "550e8400-e29b-41d4-a716-446655440000",
            "74b97373c9d7850945c3366d6b0fb941caf47e20b53f8ef11f9d86ad9054c3d0",
        ),
        (
            "e2e_secret",
            "abc123",
            "d71ae47993fef02dd2ed9f04df735099bf099851a8ff6246e45674e2c565fe2d",
        ),
        (
            "change-me-please",
            "abc123",
            "255e12f98c5e35c3190912037781ab895658bee2bda81e932bc960222e444672",
        ),
        (
            "e2e_secret",
            "",
            "7a45c467705e6b9b0a4352194a4d315a2458f1f07a453836754b07da64d38317",
        ),
    ];

    #[test]
    fn session_token_matches_go_golden_vectors() {
        for (psk, sid, want) in KAT {
            let got = compute_session_token(psk, sid);
            assert_eq!(
                &got, want,
                "compute_session_token(psk={}, sid={:?}) 与 Go 端不一致",
                psk, sid
            );
            assert_eq!(got.len(), 64, "令牌必须是 64 位 hex");
        }
    }

    #[test]
    fn session_token_is_deterministic_and_psk_bound() {
        // 同一 (psk, sessionID) 必须稳定：客户端与服务端各自独立算出同一个值
        let a = compute_session_token("rotate_me_please", "sid-1");
        let b = compute_session_token("rotate_me_please", "sid-1");
        assert_eq!(a, b, "令牌必须是 (psk, sessionID) 的纯函数");
        // sessionID 变了令牌就变（不同会话互不通用）
        assert_ne!(a, compute_session_token("rotate_me_please", "sid-2"));
        // PSK 轮换后旧令牌失效
        assert_ne!(a, compute_session_token("another_psk", "sid-1"));
        // 密钥材料必须是 sha256(psk) 而不是 psk 本身
        assert_ne!(
            psk_key("e2e_secret"),
            compute_session_token("e2e_secret", "abc123").as_bytes()
        );
    }

    #[test]
    fn verify_session_token_accepts_valid_rejects_invalid() {
        for (psk, sid, tok) in KAT {
            assert!(
                verify_session_token(psk, sid, tok),
                "合法令牌校验必须通过 (psk={}, sid={:?})",
                psk,
                sid
            );
        }
    }

    #[test]
    fn verify_session_token_failure_conditions() {
        let (psk, sid, tok) = KAT[0];
        // 会话 ID 被换（冒充别人的会话）
        assert!(
            !verify_session_token(psk, "00000000-0000-0000-0000-000000000000", tok),
            "不同会话 ID 必须失败"
        );
        // PSK 被换（轮换后旧令牌）
        assert!(
            !verify_session_token("another_psk", sid, tok),
            "不同 PSK 必须失败"
        );
        // 空令牌（旧版客户端）——默认关闭该特性时不应误判为合法
        assert!(!verify_session_token(psk, sid, ""), "空令牌必须失败");
        // 非 hex 垃圾串
        assert!(
            !verify_session_token(psk, sid, "garbage"),
            "非 hex 必须失败"
        );
        // 长度不对（63/65 位 hex）
        assert!(
            !verify_session_token(psk, sid, &tok[..63]),
            "长度不足的 hex 必须失败"
        );
        assert!(
            !verify_session_token(psk, sid, &format!("{}f", tok)),
            "长度过长的 hex 必须失败"
        );
        // 64 位 hex 但内容错误
        let mut bad = tok.as_bytes().to_vec();
        bad[0] = if bad[0] == b'0' { b'1' } else { b'0' };
        assert!(
            !verify_session_token(psk, sid, std::str::from_utf8(&bad).unwrap()),
            "改一比特必须失败"
        );
        // 全零标签
        assert!(
            !verify_session_token(psk, sid, &"0".repeat(64)),
            "全零标签必须失败"
        );
    }

    // ---------- 混淆填充策略（档 C） ----------
    //
    // 入参是线路负载长度（明文 + GCM 标签），不是明文长度。
    // 阈值与桶边界逐个对齐 Go 的 TestPadModeOff / TestPadModeBucket / TestPadModeFallback。

    /// 串行执行一次改 pad_mode 全局的用例，结束后恢复原值。
    fn with_pad_mode(mode: &str, f: impl FnOnce()) {
        let _g = PAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = pad_mode_name();
        let _ = set_pad_mode(mode);
        f();
        let _ = set_pad_mode(&prev);
    }

    #[test]
    fn mss_padding_record_limit_is_conservative() {
        assert_eq!(mss_padding_record_limit(1460), 1428);
        assert_eq!(mss_padding_record_limit(1440), 1408);
        assert_eq!(
            mss_padding_record_limit(0),
            FALLBACK_TCP_MSS - TLS_RECORD_OVERHEAD_RESERVE
        );
    }

    #[test]
    fn pad_bucket_with_limit_never_crosses_mss_budget() {
        let limit = mss_padding_record_limit(1460);
        assert_eq!(pad_bucket_with_limit(1200, limit), 70);
        assert_eq!(pad_bucket_with_limit(1290, limit), 128);
        assert_eq!(pad_bucket_with_limit(1400, limit), 18);
        assert_eq!(pad_bucket_with_limit(1418, limit), 0);
        assert_eq!(pad_bucket_with_limit(1540, limit), 0);
        assert_eq!(pad_bucket(1540), 50);
    }

    #[test]
    fn pad_off_never_pads() {
        with_pad_mode("off", || {
            for &n in &[0usize, 1, 100, 200, 1500, 70000] {
                assert_eq!(pad_length(n), 0, "off 模式下 wire_len={} 的填充应为 0", n);
            }
            assert_eq!(pad_mode_name(), "off", "pad_mode_name 应反映实际生效值");
        });
    }

    #[test]
    fn pad_bucket_fills_exactly_to_boundary() {
        with_pad_mode("bucket", || {
            // pad_length 入参不含 10B 头；完整记录碰到桶边界时必须推进到
            // 下一个桶，保证 bucket 模式从不产生零填充。
            for &b in PAD_BUCKETS.iter() {
                let wire = b.saturating_sub(10);
                let got = pad_length(wire);
                assert!(got > 0, "完整记录 {}B 也必须有正填充", b);
            }
            // Go 用例里的精确期望值
            for &(wire_len, want) in &[
                (0usize, 118usize),
                (1, 117),
                (118, 128),
                (128, 118),
                (129, 117),
                (1500, 90),
                (1514, 76),
            ] {
                assert_eq!(
                    pad_length(wire_len),
                    want,
                    "bucket 模式 wire_len={} 应填 {}",
                    wire_len,
                    want
                );
            }
            // 超出最大桶的 jumbo 帧只加小额随机填充
            for _ in 0..100 {
                let got = pad_length(4090);
                assert!(
                    (1..=100).contains(&got),
                    "jumbo 帧填充应为 [1,100]，实际 {}",
                    got
                );
            }
            assert_eq!(pad_mode_name(), "bucket");
        });
    }

    #[test]
    fn bucket_padding_covers_every_normal_ip_packet_length() {
        with_pad_mode("bucket", || {
            for wire_len in 1usize..=(1514 + GCM_TAG_SIZE) {
                let pad = pad_length(wire_len);
                assert!(pad > 0, "wire_len={} was emitted without padding", wire_len);
                let record_len = 10 + wire_len + pad;
                assert!(
                    PAD_BUCKETS.contains(&record_len),
                    "wire_len={} produced non-bucket record length {}",
                    wire_len,
                    record_len
                );
            }
        });
    }

    #[test]
    fn random_session_tokens_are_unique_and_exact() {
        let a = new_session_token().unwrap();
        let b = new_session_token().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert!(verify_random_session_token(&a, &a));
        assert!(!verify_random_session_token(&a, &b));
        assert!(!verify_random_session_token(&a, ""));
    }

    #[test]
    fn pad_mode_invalid_falls_back_to_bucket() {
        with_pad_mode("bucket", || {
            for bad in ["bogus", "", "offf", "LEGACY", "legacy", "bucket ", "0"] {
                let got = set_pad_mode(bad);
                assert_eq!(got, "bucket", "非法 pad_mode {:?} 应回落 bucket", bad);
                assert_eq!(
                    pad_mode_name(),
                    "bucket",
                    "非法 pad_mode 后生效值应为 bucket"
                );
            }
        });
    }

    #[test]
    fn pad_mode_valid_accepts_the_two_plus_empty() {
        assert!(pad_mode_valid(""));
        assert!(pad_mode_valid("off"));
        assert!(pad_mode_valid("bucket"));
        for bad in ["bogus", "offf", "LEGACY", "legacy", "bucket ", "1"] {
            assert!(!pad_mode_valid(bad), "配置层应拒绝 {:?}", bad);
        }
        assert_eq!(
            pad_mode_invalid_error("bogus"),
            "invalid pad_mode \"bogus\" (want off or bucket)"
        );
    }

    // ---------- 加密强度下限（档 D） ----------

    /// Go 端 server.go 的拒连条件，逐字复现以便矩阵化测试。
    fn server_rejects_min_enc(encrypt: bool, min_enc: i64, declared_algo: i64) -> bool {
        encrypt && min_enc > 0 && !is_gcm_algo(declared_algo)
    }

    /// Go 端 client.go 的拒连条件：不看 encrypt（协商结果已是最终值），
    /// 低于本地下限即视为握手失败并触发重连。
    fn client_rejects_min_enc(min_enc: i64, negotiated_algo: i64) -> bool {
        min_enc > 0 && !is_gcm_algo(negotiated_algo)
    }

    #[test]
    fn min_enc_rank_parses_case_insensitively() {
        assert_eq!(min_enc_rank(""), ENC_RANK_NONE);
        assert_eq!(min_enc_rank("any"), ENC_RANK_NONE);
        assert_eq!(min_enc_rank("gcm"), ENC_RANK_GCM);
        // 解析层宽容（大小写/空白），校验层严格 —— 见 validate_args
        for v in ["GCM", "Gcm", "ANY"] {
            assert_eq!(
                min_enc_rank(v),
                min_enc_rank(&v.to_ascii_lowercase()),
                "min_enc 解析不区分大小写：{:?}",
                v
            );
        }
        assert_eq!(min_enc_rank("  gcm  "), ENC_RANK_GCM, "必须 trim");
        assert_eq!(min_enc_rank("bogus"), ENC_RANK_NONE);
        assert_eq!(min_enc_rank("gc"), ENC_RANK_NONE);
        assert_eq!(min_enc_rank("ctr"), ENC_RANK_NONE, "ctr 已随旧协议移除");
        assert_eq!(
            min_enc_invalid_error("bogus"),
            "invalid min_enc \"bogus\" (want gcm, any or empty)"
        );
    }

    #[test]
    fn enc_algo_supported_is_exact_not_magnitude() {
        assert!(enc_algo_supported(ENC_ALGO_GCM, ENC_ALGO_GCM));
        assert!(!enc_algo_supported(ENC_ALGO_NONE, ENC_ALGO_GCM));
        // 关键：算法号不相等就一律视为不支持，不能按数值大小推断能力。
        assert!(!enc_algo_supported(3, ENC_ALGO_GCM));
        assert!(!enc_algo_supported(99, ENC_ALGO_GCM));
        assert!(!enc_algo_supported(ENC_ALGO_GCM, ENC_ALGO_NONE));
    }

    #[test]
    fn gcm_roundtrip_and_key_derivation() {
        let salt = new_random_salt();
        let pt = b"hello gcm payload!";
        let wire = (pt.len() + GCM_TAG_SIZE) as u32;
        // 往返成功（region = 明文 + 标签空间）
        let tx = InnerCipher::gcm("gcm_psk", &salt).unwrap();
        let rx = InnerCipher::gcm("gcm_psk", &salt).unwrap();
        let mut buf = vec![0u8; pt.len() + GCM_TAG_SIZE];
        buf[..pt.len()].copy_from_slice(pt);
        tx.seal_in_place(&mut buf, pt.len(), 42, wire, 0);
        let plain = rx.open_in_place(&mut buf, 42, wire, 0).expect("gcm open");
        assert_eq!(&plain[..pt.len()], pt);

        // 密钥只与 psk 绑定：不同 psk 打开不了彼此的密文
        let wrong = InnerCipher::gcm("other_psk", &salt).unwrap();
        assert!(wrong.open_in_place(&mut buf, 42, wire, 0).is_err());

        // 标签派生必须与 Go 的 gcmKeyLabel 逐字节一致，否则两端无法互通；
        // data 与 fec 两个域也必须用不同密钥
        let data_key = derive_key_hkdf("gcm_psk", &salt, GCM_KEY_LABEL);
        let fec_key = derive_key_hkdf("gcm_psk", &salt, "_enc_key_fec");
        assert_ne!(data_key, fec_key, "data 与 fec 域必须用不同密钥");

        // 盐长度非法、未知密钥域均拒绝构造
        assert!(InnerCipher::gcm("x", &[1, 2, 3]).is_err());
        assert!(InnerCipher::gcm_domain("x", &salt, "bogus").is_err());
    }

    #[test]
    fn gcm128_cross_language_golden_vector() {
        let psk = "interop-gcm128-psk";
        let salt = hex::decode("0102030405060708").unwrap();
        let plain =
            hex::decode("746c7376706e2d67636d3132382d63726f73732d6c616e67756167652d766563746f72")
                .unwrap();
        // KDF 自 v2 起为 HKDF-SHA256(ikm=psk, salt=encSalt, info=label)，以下为
        // 加盐派生后的跨语言已知答案向量（Go cipher_test.go 同步维护）。
        let want = hex::decode(
            "85d1c16cb4ff7f1429c7cc4470472e85808d26479439330c1443bcc80d80d927fb612c9ec8dfa764161f8a1d395957e7253fd0",
        )
        .unwrap();
        let seq = 0x0102_0304u32;
        let wire_len = (plain.len() + GCM_TAG_SIZE) as u32;

        let cipher = InnerCipher::gcm_for_algo(psk, &salt, ENC_ALGO_GCM128).unwrap();
        let mut wire = vec![0u8; wire_len as usize];
        wire[..plain.len()].copy_from_slice(&plain);
        cipher.seal_in_place(&mut wire, plain.len(), seq, wire_len, 0);
        assert_eq!(wire, want);
    }

    #[test]
    fn gcm128_roundtrip_and_algorithm_domain_separation() {
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let psk = "same_psk";
        let pt = vec![0x6au8; 1400];
        let wire_len = (pt.len() + GCM_TAG_SIZE) as u32;

        let g128_tx = InnerCipher::gcm_for_algo(psk, &salt, ENC_ALGO_GCM128).unwrap();
        let g128_rx = InnerCipher::gcm_for_algo(psk, &salt, ENC_ALGO_GCM128).unwrap();
        let g256 = InnerCipher::gcm_for_algo(psk, &salt, ENC_ALGO_GCM).unwrap();

        let mut wire = vec![0u8; wire_len as usize];
        wire[..pt.len()].copy_from_slice(&pt);
        g128_tx.seal_in_place(&mut wire, pt.len(), 77, wire_len, 0);
        let mut roundtrip = wire.clone();
        let plain = g128_rx
            .open_in_place(&mut roundtrip, 77, wire_len, 0)
            .expect("AES-128-GCM roundtrip");
        assert_eq!(plain, pt.as_slice());

        let mut wrong = wire.clone();
        assert!(
            g256.open_in_place(&mut wrong, 77, wire_len, 0).is_err(),
            "AES-128 ciphertext must not authenticate under AES-256 key domain"
        );

        let key128 = derive_key_hkdf(psk, &salt, GCM128_KEY_LABEL);
        let key256 = derive_key_hkdf(psk, &salt, GCM_KEY_LABEL);
        assert_ne!(&key128[..16], &key256[..16]);
        assert_eq!(enc_algo_from_config("gcm128"), ENC_ALGO_GCM128);
        assert_eq!(enc_algo_from_config(""), ENC_ALGO_GCM);
        assert_eq!(enc_algo_label(ENC_ALGO_GCM128), "gcm128");
        assert!(is_gcm_algo(ENC_ALGO_GCM128));
    }

    #[test]
    fn gcm_data_and_fec_domains_never_share_ciphertext() {
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let data = InnerCipher::gcm_domain("domain_psk", &salt, "data").unwrap();
        let fec = InnerCipher::gcm_domain("domain_psk", &salt, "fec").unwrap();
        let plain = b"same plaintext and sequence";
        let wire_len = (plain.len() + GCM_TAG_SIZE) as u32;
        let mut data_wire = vec![0u8; wire_len as usize];
        let mut fec_wire = vec![0u8; wire_len as usize];
        data_wire[..plain.len()].copy_from_slice(plain);
        fec_wire[..plain.len()].copy_from_slice(plain);
        data.seal_in_place(&mut data_wire, plain.len(), 77, wire_len, 0);
        fec.seal_in_place(&mut fec_wire, plain.len(), 77, wire_len, 0);
        assert_ne!(data_wire, fec_wire);
        assert!(data.open_in_place(&mut fec_wire, 77, wire_len, 0).is_err());
    }

    #[test]
    fn min_enc_floor_matrix() {
        // 无下限：任何算法都放行
        assert!(!server_rejects_min_enc(true, ENC_RANK_NONE, ENC_ALGO_NONE));
        assert!(!server_rejects_min_enc(true, ENC_RANK_NONE, ENC_ALGO_GCM));
        // 下限 GCM：未声明 GCM 能力的客户端被拒，GCM 放行
        assert!(
            server_rejects_min_enc(true, ENC_RANK_GCM, ENC_ALGO_NONE),
            "GCM 下限必须拒绝未声明 GCM 能力的客户端"
        );
        assert!(!server_rejects_min_enc(true, ENC_RANK_GCM, ENC_ALGO_GCM));
        assert!(!server_rejects_min_enc(true, ENC_RANK_GCM, ENC_ALGO_GCM128));
        // encrypt=false 时下限失效（此时本不该配置 min_enc，校验层已拦）
        assert!(!server_rejects_min_enc(false, ENC_RANK_GCM, ENC_ALGO_NONE));
        // 未知算法 ID 必须被 GCM 下限拦下——用 >= 比较会让它漏过去
        assert!(
            server_rejects_min_enc(true, ENC_RANK_GCM, 3),
            "未知算法 ID 不得被当成 GCM"
        );
    }

    #[test]
    fn client_floor_rejects_downgrade_without_encrypt_guard() {
        // 客户端侧不判断 encrypt：协商结果已经是最终值，低于本地下限就是失败。
        // 缺这一层就会出现"静默降级"——用户明明要求 GCM，实际跑的是明文。
        assert!(!client_rejects_min_enc(ENC_RANK_NONE, ENC_ALGO_NONE));
        assert!(
            client_rejects_min_enc(ENC_RANK_GCM, ENC_ALGO_NONE),
            "服务端降级到明文时必须判定握手失败并重连"
        );
        assert!(!client_rejects_min_enc(ENC_RANK_GCM, ENC_ALGO_GCM));
        assert!(!client_rejects_min_enc(ENC_RANK_GCM, ENC_ALGO_GCM128));
        assert!(
            client_rejects_min_enc(ENC_RANK_GCM, 3),
            "未知算法 ID 的协商结果不得被当成 GCM"
        );
    }
}

#[cfg(test)]
mod chacha_inner_tests {
    use super::*;

    #[test]
    fn chacha_roundtrip_and_tamper() {
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7];
        for algo in [ENC_ALGO_CHACHA20, ENC_ALGO_XCHACHA20] {
            let tx = InnerCipher::for_algo("chacha-test-psk", &salt, algo).unwrap();
            let rx = InnerCipher::for_algo("chacha-test-psk", &salt, algo).unwrap();
            let pt = b"chacha inner payload";
            let mut buf = vec![0u8; pt.len() + GCM_TAG_SIZE];
            buf[..pt.len()].copy_from_slice(pt);
            let wire_len = buf.len() as u32;
            tx.seal_in_place(&mut buf, pt.len(), 0x10203040, wire_len, 0);
            let out = rx.open_in_place(&mut buf, 0x10203040, wire_len, 0).unwrap();
            assert_eq!(out, pt);

            let mut bad = vec![0u8; pt.len() + GCM_TAG_SIZE];
            bad[..pt.len()].copy_from_slice(pt);
            let bad_wire = bad.len() as u32;
            tx.seal_in_place(&mut bad, pt.len(), 7, bad_wire, 0);
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(rx.open_in_place(&mut bad, 7, bad_wire, 0).is_err());
        }
    }

    #[test]
    fn xchacha_nonce_reuses_existing_salt_without_new_wire_field() {
        let salt = [0u8, 1, 2, 3, 4, 5, 6, 7];
        let a = InnerCipher::for_algo("xnonce-psk", &salt, ENC_ALGO_XCHACHA20).unwrap();
        let b = InnerCipher::for_algo("xnonce-psk", &salt, ENC_ALGO_XCHACHA20).unwrap();
        let prefix_a = match a {
            InnerCipher::XChaCha20 { nonce_prefix, .. } => nonce_prefix,
            _ => unreachable!(),
        };
        let prefix_b = match b {
            InnerCipher::XChaCha20 { nonce_prefix, .. } => nonce_prefix,
            _ => unreachable!(),
        };
        assert_eq!(prefix_a, prefix_b);
        let n1 = InnerCipher::xchacha_nonce(&prefix_a, 1);
        let n2 = InnerCipher::xchacha_nonce(&prefix_a, 2);
        assert_eq!(&n1[20..], &1u32.to_be_bytes());
        assert_ne!(n1, n2);
    }

    #[test]
    fn config_names_map_to_stable_algorithm_ids() {
        for (name, id) in [
            ("gcm256", ENC_ALGO_GCM),
            ("gcm128", ENC_ALGO_GCM128),
            ("chacha20", ENC_ALGO_CHACHA20),
            ("xchacha20", ENC_ALGO_XCHACHA20),
        ] {
            assert_eq!(enc_algo_from_config(name), id);
            assert_eq!(enc_algo_label(id), name);
            assert!(is_inner_aead_algo(id));
        }
    }
}

#[cfg(test)]
mod go_aead_known_answer_vectors {
    use super::*;

    #[test]
    fn go_aead_known_answer_vectors_match() {
        let psk = "cross-language-domain-vector";
        let salt = hex::decode("0011223344556677").unwrap();
        let plain = hex::decode("65746865726e65742d7061796c6f6164").unwrap();
        let seq = 0x01020304u32;
        let vectors = [
            (
                ENC_ALGO_GCM,
                "data",
                "748fb092d80eca55e9dd426863c47a84e22ca8c1227e23285f4bf25a8a03feb0",
            ),
            (
                ENC_ALGO_GCM,
                "fec",
                "fead4ada2394a9aba0993564634155c6d64f578e69cc6208518f2daf5e84c4e3",
            ),
            (
                ENC_ALGO_GCM128,
                "data",
                "5a5ae0190c897c08b3bd57616c7b5b9f3a14fcee26f27bd954713638dfd6ce50",
            ),
            (
                ENC_ALGO_GCM128,
                "fec",
                "47cee4d1b539be66eec6110fc17dca97fd07342ce2b2c74391f37d7f38882ecd",
            ),
            (
                ENC_ALGO_CHACHA20,
                "data",
                "6c8cfe69b7093e921a6dbb35a2079b3c06e9ede208e17e79511648f115c4639d",
            ),
            (
                ENC_ALGO_CHACHA20,
                "fec",
                "547f9884da8e227f725d96494fbc6a4a18c76772d74ba1e3e2a1f43054caf173",
            ),
            (
                ENC_ALGO_XCHACHA20,
                "data",
                "22d72483819893a0dc0e40f9e64e9fedf9b838fa84fde72745051978ea077894",
            ),
            (
                ENC_ALGO_XCHACHA20,
                "fec",
                "030fbc56a0f7af5fe626b958ca9ad5ef5635c6b614e6fb274974a13c4e86ba5c",
            ),
        ];
        for (algo, domain, want) in vectors {
            let cipher = InnerCipher::domain_for_algo(psk, &salt, domain, algo).unwrap();
            let mut wire = vec![0u8; plain.len() + GCM_TAG_SIZE];
            wire[..plain.len()].copy_from_slice(&plain);
            let wire_len = wire.len() as u32;
            cipher.seal_in_place(&mut wire, plain.len(), seq, wire_len, 0);
            assert_eq!(hex::encode(&wire), want, "algo={} domain={}", algo, domain);
        }
    }

    /// padLen 现在进入数据帧 AEAD AAD（v4）：用不同 pad_len 封装的密文在
    /// 错误 pad_len 下必须解密失败。对齐 Go nonceAAD（crypto.go:233）。
    #[test]
    fn pad_len_is_bound_into_data_frame_aad() {
        let salt = [0x33u8; ENC_SALT_SIZE];
        let psk = "padlen-aad-psk";
        let pt = b"frame payload with padding";
        let seq = 77;
        let wire_len = (pt.len() + GCM_TAG_SIZE) as u32;

        let tx = InnerCipher::gcm(psk, &salt).unwrap();
        let rx = InnerCipher::gcm(psk, &salt).unwrap();

        // pad_len=0 封装：必须能用自己的 pad_len 打开，不能用别的 pad_len 打开
        let mut wire0 = vec![0u8; wire_len as usize];
        wire0[..pt.len()].copy_from_slice(pt);
        tx.seal_in_place(&mut wire0, pt.len(), seq, wire_len, 0);
        assert!(rx.open_in_place(&mut wire0.clone(), seq, wire_len, 0).is_ok());
        assert!(
            rx.open_in_place(&mut wire0.clone(), seq, wire_len, 1).is_err(),
            "pad_len 篡改必须导致解密失败（AAD 绑定）"
        );

        // pad_len=42 封装：同样绑定
        let mut wire42 = vec![0u8; wire_len as usize];
        wire42[..pt.len()].copy_from_slice(pt);
        tx.seal_in_place(&mut wire42, pt.len(), seq, wire_len, 42);
        assert!(rx.open_in_place(&mut wire42.clone(), seq, wire_len, 42).is_ok());
        assert!(rx.open_in_place(&mut wire42.clone(), seq, wire_len, 0).is_err());
        assert!(rx.open_in_place(&mut wire42.clone(), seq, wire_len, 41).is_err());
    }

    /// psk_proof 与 Go pskProofHex 的黄金向量（HMAC-SHA256(key=sha256(psk),
    /// msg=exporter)）。向量由 Go crypto.go 算法独立产出并交叉核对。
    #[test]
    fn psk_proof_matches_go_golden_and_binds_connection() {
        // Go 端：pskProofHex("e2e_secret", 00..0f) 直接输出。HMAC-SHA256 由
        // openssl 交叉核对：key = sha256("e2e_secret")。
        let psk = "e2e_secret";
        let exporter: Vec<u8> = (0..16u8).collect();
        let proof = psk_proof(psk, &exporter);
        assert_eq!(proof.len(), 64, "证明必须是 64 位 hex");
        assert_eq!(
            proof,
            "09444b4daeb93bf136268d3b744a5e300651de411d119a38f22f8dcfb71d3b2d",
            "psk_proof 与 Go pskProofHex 必须逐字节一致"
        );
        // exporter 绑定：不同连接（不同 exporter）证明不同，静态重放失效
        assert_ne!(proof, psk_proof(psk, &[0xAA; 16]));
        assert_ne!(proof, psk_proof(psk, &[]));
        // PSK 绑定：不同 PSK 不同证明
        assert_ne!(proof, psk_proof("other_psk", &exporter));
        // 确定性
        assert_eq!(proof, psk_proof(psk, &exporter));
        // 空 exporter 也是合法输入（HMAC 接受任意长度）
        assert_eq!(psk_proof(psk, &[]).len(), 64);
    }

    /// seal_in_place_with_aad：nonce 仍由 (seq, salt) 派生，AAD 由调用方提供
    /// （FEC parity 描述符整体绑定）。对齐 Go sealInPlaceWithAAD。
    #[test]
    fn seal_with_aad_binds_full_aad() {
        let salt = [0x11u8; ENC_SALT_SIZE];
        let psk = "aad-psk";
        let pt = b"parity xor body";
        let seq = 3;
        let desc_aad = [0x01u8, 0, 0, 0, 0, 0x02, 0, 0, 0, 0x03];
        let other_aad = [0x99u8; 10];

        let tx = InnerCipher::gcm(psk, &salt).unwrap();
        let rx = InnerCipher::gcm(psk, &salt).unwrap();
        let mut wire = vec![0u8; pt.len() + GCM_TAG_SIZE];
        wire[..pt.len()].copy_from_slice(pt);
        tx.seal_in_place_with_aad(&mut wire, pt.len(), seq, &desc_aad);
        assert!(
            rx.open_to(&mut vec![0u8; pt.len()], &wire, seq, &desc_aad)
                .is_ok(),
            "正确描述符 AAD 必须通过"
        );
        assert!(
            rx.open_to(&mut vec![0u8; pt.len()], &wire, seq, &other_aad)
                .is_err(),
            "篡改描述符 AAD 必须失败"
        );
    }
}
