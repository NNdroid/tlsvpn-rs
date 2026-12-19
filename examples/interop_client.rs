//! 互操作探针（e2e 用）：与 interop/probe.go 等价的 Rust 实现。
//!
//! 用自包含协议栈连到服务端（Go 或 Rust 皆可），完成握手 + GCM 数据帧
//! 交换，用于验证跨实现互通。
//!
//! 运行：cargo run --release --example interop_client -- --addr 127.0.0.1:2443 --psk e2e_secret

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag, XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const PROTOCOL_VERSION: i64 = 7;
const ENC_SALT_SIZE: usize = 8;
const GCM_TAG_SIZE: usize = 16;
const CONTROL_KIND_FEC_PARITY: u8 = 0x01;
const PSK_PROOF_LABEL: &[u8] = b"tlsvpn psk proof v1";
const PSK_PROOF_LEN: usize = 32;

#[derive(serde::Serialize)]
struct HandshakeReq {
    protocol_version: i64,
    client_instance: String,
    conn_id: String,
    client_id: String,
    psk: String,
    mac: String,
    ipv4: String,
    #[serde(skip_serializing_if = "is_false")]
    fec: bool,
    #[serde(skip_serializing_if = "is_zero")]
    fec_group: i64,
    encrypt: bool,
    enc_algo: i64,
    // 声明 group 语义后服务端按连接数裁剪总量，才能拿到整形速率
    #[serde(skip_serializing_if = "is_false")]
    brutal_groups: bool,
    brutal_total_tx: u64,
    brutal_total_rx: u64,
    brutal_conns: i64,
    brutal_conn_index: i64,
}

#[derive(serde::Deserialize, Debug)]
struct HandshakeResp {
    server_proof: String,
    protocol_version: Option<i64>,
    session_epoch: Option<u64>,
    success: bool,
    #[allow(dead_code)]
    message: String,
    #[allow(dead_code)]
    session_id: Option<String>,
    #[allow(dead_code)]
    ipv4: String,
    #[allow(dead_code)]
    ipv6: String,
    fec_group: Option<i64>,
    encrypt: Option<bool>,
    enc_algo: Option<i64>,
    enc_salt: Option<String>,
    enc_salt2: Option<String>,
}

const SERVER_RESPONSE_PROOF_LABEL: &[u8] = b"tlsvpn server response proof v1";
const SERVER_RESPONSE_PROOF_DOMAIN: &[u8] = b"tlsvpn handshake response authentication v1\x00";

fn verify_server_response_proof(proof_hex: &str, raw_json: &[u8], exporter: &[u8]) -> bool {
    if exporter.len() != 32 || proof_hex.len() != 64 {
        return false;
    }
    let proof = match hex::decode(proof_hex) {
        Ok(v) if v.len() == 32 => v,
        _ => return false,
    };
    let needle = format!("\"server_proof\":\"{}\"", proof_hex);
    let replacement = b"\"server_proof\":\"\"";
    let Some(pos) = raw_json.windows(needle.len()).position(|w| w == needle.as_bytes()) else {
        return false;
    };
    if raw_json.windows(needle.len()).skip(pos + 1).any(|w| w == needle.as_bytes()) {
        return false;
    }
    let mut unsigned = Vec::with_capacity(raw_json.len());
    unsigned.extend_from_slice(&raw_json[..pos]);
    unsigned.extend_from_slice(replacement);
    unsigned.extend_from_slice(&raw_json[pos + needle.len()..]);
    let mut mac = match <Hmac<Sha256> as Mac>::new_from_slice(exporter) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(SERVER_RESPONSE_PROOF_DOMAIN);
    mac.update(&unsigned);
    mac.verify_slice(&proof).is_ok()
}

fn is_false(v: &bool) -> bool {
    !*v
}
fn is_zero(v: &i64) -> bool {
    *v == 0
}

// 协议 v4 起握手 PSK 证明绑定本条 TLS 连接的 exporter 密钥材料（RFC 5705），
// 静态 hashPSK 不再作为可重放凭据。与主实现 src/crypto.rs psk_proof 和 Go
// crypto.go pskProofHex 逐字节一致：HMAC-SHA256(key=sha256(psk), msg=exporter)。
fn psk_proof(psk: &str, exporter: &[u8]) -> String {
    let mut key = Sha256::new();
    key.update(psk.as_bytes());
    let key = key.finalize();
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
    mac.update(exporter);
    hex::encode(mac.finalize().into_bytes())
}

fn append_padded_frame(buf: &mut Vec<u8>, seq: u32, data: &[u8], ic: Option<&ProbeCipher>) {
    let enc_tag = match ic {
        Some(_) if seq != 0 && !data.is_empty() => GCM_TAG_SIZE,
        _ => 0,
    };
    let pad_len = 100;
    let start = buf.len();
    buf.resize(start + 10 + data.len() + enc_tag + pad_len, 0);
    buf[start..start + 4].copy_from_slice(&((data.len() + enc_tag) as u32).to_be_bytes());
    buf[start + 4..start + 6].copy_from_slice(&(pad_len as u16).to_be_bytes());
    buf[start + 6..start + 10].copy_from_slice(&seq.to_be_bytes());
    if !data.is_empty() {
        buf[start + 10..start + 10 + data.len()].copy_from_slice(data);
        if let Some(c) = ic {
            if seq != 0 {
                c.seal(
                    &mut buf[start + 10..start + 10 + data.len() + enc_tag],
                    data.len(),
                    seq,
                    pad_len as u16,
                );
            }
        }
    }
    for (i, b) in buf[start + 10 + data.len() + enc_tag..]
        .iter_mut()
        .enumerate()
    {
        *b = i as u8;
    }
}

enum ProbeCipher {
    Aes256 {
        aead: Aes256Gcm,
        salt: [u8; ENC_SALT_SIZE],
    },
    Aes128 {
        aead: Aes128Gcm,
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

impl ProbeCipher {
    fn new(psk: &str, salt: &[u8], algo: i64) -> Result<Self, String> {
        if salt.len() != ENC_SALT_SIZE {
            return Err(format!("bad salt len {}", salt.len()));
        }
        let label = match algo {
            2 => "_enc_key",
            4 => "_enc_key128",
            5 => "_enc_chacha20",
            6 => "_enc_xchacha20",
            _ => return Err(format!("unsupported inner cipher {}", algo)),
        };
        // 协议 v2 起密钥派生为带盐 HKDF-SHA256(ikm=psk, salt=encSalt, info=label)，
        // 对齐主实现 src/crypto.rs derive_key_hkdf 与 Go crypto.go hkdf.Key。
        // 旧的裸 sha256(psk‖label) 无盐派生已废弃（域分离弱）。AES-128 用
        // HKDF 输出的前 16 字节（HKDF expand 流式，与派生 16B 的结果一致）。
        let hk = Hkdf::<Sha256>::new(Some(salt), psk.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(label.as_bytes(), &mut key)
            .map_err(|_| "bad hkdf expand")?;
        let mut salt8 = [0u8; ENC_SALT_SIZE];
        salt8.copy_from_slice(salt);
        match algo {
            2 => Ok(Self::Aes256 {
                aead: Aes256Gcm::new_from_slice(&key).map_err(|_| "bad aes256 key")?,
                salt: salt8,
            }),
            4 => Ok(Self::Aes128 {
                aead: Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| "bad aes128 key")?,
                salt: salt8,
            }),
            5 => Ok(Self::ChaCha20 {
                aead: ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "bad chacha key")?,
                salt: salt8,
            }),
            6 => {
                let aead =
                    XChaCha20Poly1305::new_from_slice(&key).map_err(|_| "bad xchacha key")?;
                let mut nh = Sha256::new();
                nh.update(b"tlsvpn-xchacha20-nonce-v1");
                nh.update(salt);
                let digest = nh.finalize();
                let mut prefix = [0u8; 20];
                prefix.copy_from_slice(&digest[..20]);
                Ok(Self::XChaCha20 {
                    aead,
                    nonce_prefix: prefix,
                })
            }
            _ => unreachable!(),
        }
    }

    fn nonce12(salt: &[u8; ENC_SALT_SIZE], seq: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&seq.to_be_bytes());
        n[4..].copy_from_slice(salt);
        n
    }
    fn nonce24(prefix: &[u8; 20], seq: u32) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[..20].copy_from_slice(prefix);
        n[20..].copy_from_slice(&seq.to_be_bytes());
        n
    }
    // v4 起数据帧 AAD 绑定帧头 padLen：wireLen(4) ‖ padLen(2) ‖ seq(4)，
    // 与主实现（src/crypto.rs gcm_aad）和 Go crypto.go nonceAAD 逐字节一致。
    fn aad(wire_len: u32, pad_len: u16, seq: u32) -> [u8; 10] {
        let mut a = [0u8; 10];
        a[0..4].copy_from_slice(&wire_len.to_be_bytes());
        a[4..6].copy_from_slice(&pad_len.to_be_bytes());
        a[6..10].copy_from_slice(&seq.to_be_bytes());
        a
    }

    fn seal(&self, region: &mut [u8], pt_len: usize, seq: u32, pad_len: u16) {
        let wire_len = region.len() as u32;
        let aad = Self::aad(wire_len, pad_len, seq);
        let (ct, tag_space) = region.split_at_mut(pt_len);
        let tag = match self {
            Self::Aes256 { aead, salt } => aead
                .encrypt_in_place_detached(
                    AesNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                )
                .expect("aes256 seal")
                .to_vec(),
            Self::Aes128 { aead, salt } => aead
                .encrypt_in_place_detached(
                    AesNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                )
                .expect("aes128 seal")
                .to_vec(),
            Self::ChaCha20 { aead, salt } => aead
                .encrypt_in_place_detached(
                    ChaChaNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                )
                .expect("chacha seal")
                .to_vec(),
            Self::XChaCha20 { aead, nonce_prefix } => aead
                .encrypt_in_place_detached(
                    XNonce::from_slice(&Self::nonce24(nonce_prefix, seq)),
                    &aad,
                    ct,
                )
                .expect("xchacha seal")
                .to_vec(),
        };
        tag_space[..GCM_TAG_SIZE].copy_from_slice(&tag);
    }

    fn open<'a>(&self, data: &'a mut [u8], seq: u32, pad_len: u16) -> Result<&'a mut [u8], ()> {
        if data.len() < GCM_TAG_SIZE {
            return Err(());
        }
        let wire_len = data.len() as u32;
        let aad = Self::aad(wire_len, pad_len, seq);
        let (ct, tag) = data.split_at_mut(data.len() - GCM_TAG_SIZE);
        match self {
            Self::Aes256 { aead, salt } => aead
                .decrypt_in_place_detached(
                    AesNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                    AesTag::from_slice(tag),
                )
                .map_err(|_| ())?,
            Self::Aes128 { aead, salt } => aead
                .decrypt_in_place_detached(
                    AesNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                    AesTag::from_slice(tag),
                )
                .map_err(|_| ())?,
            Self::ChaCha20 { aead, salt } => aead
                .decrypt_in_place_detached(
                    ChaChaNonce::from_slice(&Self::nonce12(salt, seq)),
                    &aad,
                    ct,
                    ChaChaTag::from_slice(tag),
                )
                .map_err(|_| ())?,
            Self::XChaCha20 { aead, nonce_prefix } => aead
                .decrypt_in_place_detached(
                    XNonce::from_slice(&Self::nonce24(nonce_prefix, seq)),
                    &aad,
                    ct,
                    ChaChaTag::from_slice(tag),
                )
                .map_err(|_| ())?,
        }
        Ok(ct)
    }
}

/// 从 TLS 流读取一帧（持久缓冲 + 正确跳过填充，防流错位）
struct ProbeScanner {
    buf: Vec<u8>,
}

impl ProbeScanner {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(70 * 1024),
        }
    }

    fn read_frame(
        &mut self,
        reader: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
        deadline: Instant,
    ) -> std::io::Result<Option<(Vec<u8>, u32, u16)>> {
        let mut tmp = [0u8; 16384];
        loop {
            if self.buf.len() >= 10 {
                let data_len =
                    u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                        as usize;
                let pad_len = u16::from_be_bytes([self.buf[4], self.buf[5]]) as usize;
                let seq = u32::from_be_bytes([self.buf[6], self.buf[7], self.buf[8], self.buf[9]]);
                if self.buf.len() >= 10 + data_len + pad_len {
                    let data = self.buf[10..10 + data_len].to_vec();
                    // 帧头 padLen 是数据帧 AEAD AAD 的 padLen 分量（v4），解密必须用它。
                    let pad = u16::from_be_bytes([self.buf[4], self.buf[5]]);
                    self.buf.drain(..10 + data_len + pad_len);
                    return Ok(Some((data, seq, pad)));
                }
            }
            if Instant::now() > deadline {
                return Ok(None);
            }
            match reader.read(&mut tmp) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "peer closed TLS stream")),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                // 读超时周期唤醒：返回 Ok(None) 让主循环发一次 keepalive 再重试，
                // 否则 probe 阻塞在数据帧等待中无法保活，服务端读超时会判死。
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Ok(None)
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn write_all_nonblocking<W: Write>(writer: &mut W, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        match writer.write(data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "TLS writer made no progress",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn main() {
    let mut addr = String::from("127.0.0.1:4400");
    let mut psk = String::from("e2e_secret");
    let mut encrypt = true;
    let mut fec = false;
    let mut fec_group: i64 = 0;
    let mut send_frames = 8usize;
    let mut expect_frames = 1usize;
    let mut socks5_addr = String::new();
    let mut timeout_sec: u64 = 10;
    let mut mac = String::from("aa:bb:cc:dd:ee:ff");
    let mut stay_sec: u64 = 0;
    let mut bcast = false;
    let mut parity_test = false;
    // 声明的内层加密算法：2=AES-256-GCM, 4=AES-128-GCM, 5=ChaCha20, 6=XChaCha20。
    // 测试服务端 min_enc 下限时需要能声明弱能力。
    let mut enc_algo: i64 = 2;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" => {
                addr = args[i + 1].clone();
                i += 1;
            }
            "--psk" => {
                psk = args[i + 1].clone();
                i += 1;
            }
            "--encrypt" => encrypt = true,
            "--fec" => {
                fec = true;
                fec_group = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--send" => {
                send_frames = args[i + 1].parse().unwrap_or(8);
                i += 1;
            }
            "--expect-frames" => {
                expect_frames = args[i + 1].parse().unwrap_or(1);
                i += 1;
            }
            "--mac" => {
                mac = args[i + 1].clone();
                i += 1;
            }
            "--stay" => {
                stay_sec = args[i + 1].parse().unwrap_or(0);
                i += 1;
            }
            "--bcast" => {
                bcast = true;
            }
            "--parity-test" => {
                bcast = true; // parity-test 即广播模式（多发等长帧）
                parity_test = true;
                send_frames = 10;
            }
            "--socks5" => {
                socks5_addr = args[i + 1].clone();
                i += 1;
            }
            "--timeout" => {
                timeout_sec = args[i + 1].parse().unwrap_or(10);
                i += 1;
            }
            "--enc-algo" => {
                enc_algo = args[i + 1].parse().unwrap_or(2);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let fail = |msg: &str| -> ! {
        println!("FAIL: {}", msg);
        std::process::exit(1);
    };

    // 1. 建连（可选 SOCKS5）
    let tcp = if socks5_addr.is_empty() {
        TcpStream::connect(&addr).unwrap_or_else(|e| fail(&format!("dial: {}", e)))
    } else {
        // 极简 SOCKS5 CONNECT（无认证）
        let mut parts = addr.rsplitn(2, ':');
        let port: u16 = parts
            .next()
            .unwrap()
            .parse()
            .unwrap_or_else(|_| fail("bad addr port"));
        let host = parts.next().unwrap_or_else(|| fail("bad addr host"));
        let mut pp = socks5_addr.rsplitn(2, ':');
        let pport: u16 = pp
            .next()
            .unwrap()
            .parse()
            .unwrap_or_else(|_| fail("bad socks5 port"));
        let phost = pp.next().unwrap().to_string();
        let mut s = TcpStream::connect((phost.as_str(), pport))
            .unwrap_or_else(|e| fail(&format!("socks5 dial: {}", e)));
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut req = vec![5u8, 1, 0];
        s.write_all(&req)
            .unwrap_or_else(|e| fail(&format!("socks5 greet: {}", e)));
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp)
            .unwrap_or_else(|e| fail(&format!("socks5 greet resp: {}", e)));
        if resp != [5, 0] {
            fail("socks5: no acceptable auth");
        }
        req = vec![5u8, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req)
            .unwrap_or_else(|e| fail(&format!("socks5 connect: {}", e)));
        let mut head = [0u8; 4];
        s.read_exact(&mut head)
            .unwrap_or_else(|e| fail(&format!("socks5 reply: {}", e)));
        if head[1] != 0 {
            fail("socks5: CONNECT refused");
        }
        match head[3] {
            1 => {
                let mut junk = [0u8; 6];
                let _ = s.read_exact(&mut junk);
            }
            4 => {
                let mut junk = [0u8; 18];
                let _ = s.read_exact(&mut junk);
            }
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).ok();
                {
                    let mut junk = vec![0u8; l[0] as usize + 2];
                    let _ = s.read_exact(&mut junk);
                }
            }
            _ => {}
        }
        s.set_read_timeout(None).ok();
        s
    };
    tcp.set_nodelay(true).ok();

    // 2. TLS（rustls 0.23）
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _e: &CertificateDer<'_>,
            _i: &[CertificateDer<'_>],
            _s: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config
        .dangerous()
        .set_certificate_verifier(std::sync::Arc::new(NoVerify));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = std::sync::Arc::new(config);
    let server_name = ServerName::try_from(addr.split(':').next().unwrap().to_string())
        .unwrap_or_else(|_| fail("bad server name"));
    let conn = rustls::ClientConnection::new(config, server_name)
        .unwrap_or_else(|e| fail(&format!("tls init: {}", e)));
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    // 3. 握手
    // 协议 v4 起握手 PSK 证明绑定本条 TLS 连接的 exporter 密钥材料（RFC 5705）。
    // StreamOwned 不会自动完成握手：先驱动 TLS 握手（complete_io），再导出
    // exporter（需握手完成），用 psk_proof 替换 v3 的静态 hashPSK。与 Go
    // probe 的 tls.Dial（同步握手）+ ExportKeyingMaterial 行为一致。
    tls.conn
        .complete_io(&mut tls.sock)
        .unwrap_or_else(|e| fail(&format!("tls handshake: {}", e)));
    let mut exporter = [0u8; PSK_PROOF_LEN];
    tls.conn
        .export_keying_material(&mut exporter, PSK_PROOF_LABEL, None)
        .unwrap_or_else(|e| fail(&format!("export keying material: {}", e)));

    // 服务端把 ClientID 校验为 UUID 形态（8-4-4-4-12），探针派生同样的形状；
    // 由 mac+psk 确定，保证同一身份重连时 ID 恒定
    let ns = uuid::Uuid::new_v3(&uuid::Uuid::NAMESPACE_URL, b"my_vpn_tunnel");
    let client_id =
        uuid::Uuid::new_v5(&ns, format!("{}{}", mac.to_lowercase(), psk).as_bytes()).to_string();
    let req = HandshakeReq {
        protocol_version: PROTOCOL_VERSION,
        client_instance: "interop-probe-instance-00000001".into(),
        conn_id: uuid::Uuid::new_v4().to_string(),
        client_id: client_id.clone(),
        psk: psk_proof(&psk, &exporter),
        mac: mac.clone(),
        ipv4: "10.7.0.77".into(),
        fec,
        fec_group,
        encrypt,
        enc_algo,
        brutal_groups: true,
        brutal_total_tx: 100,
        brutal_total_rx: 500,
        brutal_conns: 1,
        brutal_conn_index: 0,
    };
    let req_json = serde_json::to_vec(&req).unwrap();
    let mut out = Vec::new();
    append_padded_frame(&mut out, 0, &req_json, None);
    tls.write_all(&out)
        .unwrap_or_else(|e| fail(&format!("write req: {}", e)));
    tls.flush()
        .unwrap_or_else(|e| fail(&format!("flush req: {}", e)));

    let mut scanner = ProbeScanner::new();
    let resp_data = scanner
        .read_frame(&mut tls, Instant::now() + Duration::from_secs(5))
        .unwrap_or_else(|e| fail(&format!("read resp: {}", e)))
        .unwrap_or_else(|| fail("handshake timeout"));
    let resp: HandshakeResp = serde_json::from_slice(&resp_data.0)
        .unwrap_or_else(|e| fail(&format!("bad resp json: {}", e)));
    if !resp.success {
        fail(&format!("handshake rejected: {}", resp.message));
    }
    if resp.protocol_version != Some(PROTOCOL_VERSION) || resp.session_epoch.unwrap_or(0) == 0 {
        fail(&format!(
            "server lacks protocol-v7 authenticated key epochs: version={:?} epoch={:?}",
            resp.protocol_version, resp.session_epoch
        ));
    }
    let mut response_exporter = [0u8; 32];
    tls.conn.export_keying_material(
        &mut response_exporter,
        SERVER_RESPONSE_PROOF_LABEL,
        None,
    ).unwrap_or_else(|e| fail(&format!("export server response proof key: {}", e)));
    if !verify_server_response_proof(&resp.server_proof, &resp_data.0, &response_exporter) {
        fail("server handshake response authentication failed");
    }
    println!(
        "RESP: success={} enc_algo={:?} enc_salt={} enc_salt2={} fec_group={:?} session={:?} ipv4={}",
        resp.success, resp.enc_algo, resp.enc_salt.as_deref().unwrap_or(""), resp.enc_salt2.as_deref().unwrap_or(""),
        resp.fec_group, resp.session_id, resp.ipv4
    );

    if resp.encrypt != Some(encrypt) {
        fail(&format!("server encrypt mismatch: {:?}", resp.encrypt));
    }

    // 4. 协商
    let mut ic_tx: Option<ProbeCipher> = None;
    let mut ic_rx: Option<ProbeCipher> = None;
    if encrypt {
        let algo = resp.enc_algo.unwrap_or(0);
        // enc_algo 是枚举，必须与探针请求精确一致，不能按数值大小推断能力。
        if algo == enc_algo && matches!(algo, 2 | 4 | 5 | 6) {
            let stx = hex::decode(resp.enc_salt.as_deref().unwrap_or("")).unwrap_or_default();
            let srx = hex::decode(resp.enc_salt2.as_deref().unwrap_or("")).unwrap_or_default();
            ic_tx = Some(ProbeCipher::new(&psk, &stx, algo).unwrap_or_else(|e| fail(&e)));
            ic_rx = Some(ProbeCipher::new(&psk, &srx, algo).unwrap_or_else(|e| fail(&e)));
            println!(
                "NEGOTIATED: inner AEAD algo={} (per-session bidirectional salts)",
                algo
            );
        } else {
            println!("NEGOTIATED: algo={} (plaintext or unknown)", algo);
            println!("FAIL: expected requested authenticated inner AEAD");
            std::process::exit(1);
        }
    }
    if fec {
        if resp.fec_group.unwrap_or(0) >= 2 {
            println!("NEGOTIATED: XOR FEC K={}", resp.fec_group.unwrap());
        } else if fec_group >= 2 {
            println!("FAIL: expected XOR FEC negotiation");
            std::process::exit(1);
        } else {
            println!(
                "NEGOTIATED: FEC off (server fec_group={})",
                resp.fec_group.unwrap_or(0)
            );
        }
    }

    // 5. 发送加密数据帧（parity-test 模式跳过，由 bcast 块发送等长帧）
    if !parity_test {
        {
            let payload_seed = b"PROBE-DATA-RS";
            for i in 0..send_frames {
                let mut payload = payload_seed.to_vec();
                payload.extend_from_slice(format!("-{:04}", i).as_bytes());
                let mut fb = Vec::new();
                append_padded_frame(&mut fb, (i + 1) as u32, &payload, ic_tx.as_ref());
                tls.write_all(&fb)
                    .unwrap_or_else(|e| fail(&format!("write data: {}", e)));
                tls.flush()
                    .unwrap_or_else(|e| fail(&format!("flush data: {}", e)));
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    // 双客户端模式：发广播帧后驻留接收（验证 c2s+s2c 全双工）
    if stay_sec > 0 {
        if bcast {
            let n = if parity_test { send_frames } else { 1 };
            for i in 0..n {
                let mut frame = vec![0xffu8; 6];
                frame.extend_from_slice(&hex::decode(mac.replace(':', "")).unwrap_or_default());
                frame.extend_from_slice(format!("BCAST-FROM-RS-{}-idx{:03}", mac, i).as_bytes());
                // 等长帧（固定 60 字节）确保每组校验帧长度一致
                frame.resize(60, 0);
                let mut fb = Vec::new();
                append_padded_frame(&mut fb, (i + 1) as u32, &frame, ic_tx.as_ref());
                tls.write_all(&fb).ok();
                std::thread::sleep(Duration::from_millis(250));
            }
            println!("SENT: {} broadcast frames", n);
        }
        let stay_deadline = Instant::now() + Duration::from_secs(stay_sec);
        let mut last_ka = Instant::now();
        let mut rx_count = 0usize;
        let mut parity_ok = false;
        while Instant::now() < stay_deadline {
            match scanner.read_frame(
                &mut tls,
                stay_deadline.min(Instant::now() + Duration::from_millis(500)),
            ) {
                Ok(Some((mut body, seq, pad_len))) => {
                    if seq == 0 {
                        if body.len() >= 7 && body[0] == CONTROL_KIND_FEC_PARITY {
                            // 校验帧：解析描述符并用 s2c 盐以 groupStart 解密
                            let start = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                            let k = body[5] as usize;
                            let desc_len = 6 + 4 * k;
                            let tag_len = if ic_rx.is_some() { GCM_TAG_SIZE } else { 0 };
                            let mut max_len = 0usize;
                            for i in 0..k {
                                let off = 6 + 4 * i;
                                if off + 4 > body.len() {
                                    break;
                                }
                                let l = u32::from_be_bytes([
                                    body[off],
                                    body[off + 1],
                                    body[off + 2],
                                    body[off + 3],
                                ]) as usize;
                                if l > max_len {
                                    max_len = l;
                                }
                            }
                            let mut ok = false;
                            if let Some(ic) = &ic_rx {
                                if body.len() >= desc_len + tag_len {
                                    let mut region = vec![0u8; max_len + tag_len];
                                    region.copy_from_slice(
                                        &body[desc_len..desc_len + max_len + tag_len],
                                    );
                                    if ic.open(&mut region, start, pad_len).is_ok() {
                                        ok = true;
                                    }
                                }
                            }
                            println!(
                                "RX-PARITY-{}: start={} K={} len={}",
                                if ok { "OK" } else { "BAD" },
                                start,
                                k,
                                body.len()
                            );
                            parity_ok = ok;
                        }
                        continue;
                    }
                    if let Some(ic) = &ic_rx {
                        match ic.open(&mut body, seq, pad_len) {
                            Ok(plain) => {
                                let n = plain.len().min(60);
                                println!(
                                    "RX-DECRYPTED: seq={} {:?}",
                                    seq,
                                    String::from_utf8_lossy(&plain[..n])
                                );
                            }
                            Err(_) => {
                                println!("FAIL: AEAD OPEN FAILED (seq={})", seq);
                                std::process::exit(1);
                            }
                        }
                    } else {
                        println!("RX: seq={} len={}", seq, body.len());
                    }
                    rx_count += 1;
                }
                Ok(None) => {
                    if Instant::now() > stay_deadline {
                        break;
                    }
                }
                Err(_) => break,
            }
            if last_ka.elapsed() > Duration::from_secs(2) {
                let mut kb = Vec::new();
                append_padded_frame(&mut kb, 0, &[], None);
                tls.write_all(&kb).ok();
                last_ka = Instant::now();
            }
        }
        println!("SUMMARY: stay-frames={} parity-ok={}", rx_count, parity_ok);
        if fec && !parity_ok {
            println!("FAIL: expected a verifiable parity frame (did receiver negotiate --fec?)");
            std::process::exit(1);
        }
        println!("PASS");
        return;
    }

    // 6. 收帧循环
    // 读超时周期唤醒阻塞读：probe 等待数据帧（服务端单客户端模式不回显）期间
    // 仍能每轮发送 keepalive，避免服务端读超时判死（对齐 Go probe 行为）。
    // 仅在握手完成后设置，避免中断握手读。
    tls.sock
        .set_nonblocking(true)
        .unwrap_or_else(|e| fail(&format!("set probe socket nonblocking: {}", e)));
    let deadline = Instant::now() + Duration::from_secs(timeout_sec);
    let mut got_frames = 0usize;
    let mut got_parity = 0usize;
    let mut heartbeats = 0usize;
    let mut last_keepalive = Instant::now();
    while (got_frames < expect_frames || heartbeats < 1) && Instant::now() < deadline {
        match scanner.read_frame(
            &mut tls,
            deadline.min(Instant::now() + Duration::from_secs(2)),
        ) {
            Ok(Some((mut body, seq, pad_len))) => {
                if seq == 0 {
                    if body.len() >= 7 && body[0] == CONTROL_KIND_FEC_PARITY {
                        got_parity += 1;
                        println!("RX: parity frame (len={})", body.len());
                    } else {
                        // 下行链路存活证明。任何 seq=0 帧都算：除空心跳外，服务端
                        // 还会周期下发 0x07 active-paths 等旁路控制帧，它们同样
                        // 证明下行路径可用。只认空帧会在服务端改发旁路控制帧后
                        // 永远数不到心跳，导致探针空等到读超时。
                        heartbeats += 1;
                    }
                    continue;
                }
                if let Some(ic) = &ic_rx {
                    match ic.open(&mut body, seq, pad_len) {
                        Ok(plain) => {
                            let n = plain.len().min(40);
                            println!(
                                "RX: seq={} plain={:?}",
                                seq,
                                String::from_utf8_lossy(&plain[..n])
                            );
                        }
                        Err(_) => {
                            println!("FAIL: AEAD OPEN FAILED (seq={})", seq);
                            std::process::exit(1);
                        }
                    }
                } else {
                    println!("RX: seq={} len={}", seq, body.len());
                }
                got_frames += 1;
            }
            Ok(None) => {
                if Instant::now() > deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => fail(&format!("read loop: {}", e)),
        }
        if last_keepalive.elapsed() > Duration::from_secs(2) {
            let mut kb = Vec::new();
            append_padded_frame(&mut kb, 0, &[], None);
            write_all_nonblocking(&mut tls, &kb)
                .unwrap_or_else(|e| fail(&format!("write keepalive: {}", e)));
            loop {
                match tls.flush() {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => fail(&format!("flush keepalive: {}", e)),
                }
            }
            last_keepalive = Instant::now();
        }
    }
    println!(
        "SUMMARY: frames={} parity={} heartbeats={}",
        got_frames, got_parity, heartbeats
    );
    // 单客户端模式：收到心跳即证明下行链路存活（服务端不回显数据帧）
    if got_frames < expect_frames && heartbeats == 0 {
        fail("expected more frames");
    }
    println!("PASS");
}
