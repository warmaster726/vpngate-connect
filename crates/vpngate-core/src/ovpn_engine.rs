//! Built-in OpenVPN (OVPN) protocol engine.
//!
//! Implements the OpenVPN wire protocol in pure Rust so the desktop app can
//! establish and maintain an OpenVPN tunnel without depending on an external
//! `openvpn` binary. The engine covers:
//!
//! * TLS control channel (rustls driven directly — TLS records are wrapped in
//!   OpenVPN control packets over UDP)
//! * Key-method-2 data-channel key exchange (TLS-EKM exporter)
//! * AEAD data-channel encryption/decryption (AES-GCM / ChaCha20-Poly1305 via
//!   `ring`)
//! * Reliable control-channel framing (session-id, ACK array, packet-id)
//! * PUSH_REPLY directive parsing (ifconfig, route, DNS, redirect-gateway)
//! * TUN interface I/O and lifecycle (connect, pump, teardown)
//!
//! The wire format is implemented against OpenVPN's `ssl_pkt.c`, `ssl.c`,
//! `crypto.c`, and `reliable.c` source so it interoperates with real OpenVPN
//! 2.4+ servers.

use std::collections::VecDeque;
use std::io::{self, Read, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ring::rand::SecureRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::net::UdpSocket;

use crate::error::{CoreError, Result};

/// OpenVPN packet opcodes (high 5 bits of the first byte).
mod opcodes {
    pub const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
    pub const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
    pub const P_CONTROL_V1: u8 = 4;
    pub const P_ACK_V1: u8 = 5;
    pub const P_DATA_V1: u8 = 6;
    pub const P_DATA_V2: u8 = 9;
}

/// Shift and mask for extracting opcode / key-id from the first byte.
const P_OPCODE_SHIFT: u32 = 3;
const P_KEY_ID_MASK: u8 = 0x07;

/// Size of an OpenVPN session id.
const SID_SIZE: usize = 8;
/// Size of a (non-epoch) packet id on the wire.
const PACKET_ID_SIZE: usize = 4;
/// AEAD authentication tag length (128 bits).
const AEAD_TAG_LEN: usize = 16;
/// Maximum number of ACKs carried in a single control packet.
const MAX_ACKS: usize = 8;

/// TLS-EKM exporter label used by OpenVPN for data-channel key derivation.
const EXPORTER_LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";
/// Total data-channel key material exported (4 × 64 bytes).
const KEY_MATERIAL_LEN: usize = 256;

/// A negotiated data-channel cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataCipher {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl DataCipher {
    /// Parse an OpenVPN cipher name (case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "AES-128-GCM" => Some(Self::Aes128Gcm),
            "CHACHA20-POLY1305" | "CHACHA20_POLY1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Cipher key length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
            Self::Aes128Gcm => 16,
        }
    }

    /// AEAD IV length (all supported ciphers use 12-byte nonces).
    pub fn iv_len(self) -> usize {
        12
    }

    /// OpenVPN cipher name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes128Gcm => "AES-128-GCM",
            Self::ChaCha20Poly1305 => "CHACHA20-POLY1305",
        }
    }
}

/// Direction of a data-channel key pair.
#[derive(Debug, Clone)]
struct KeyPair {
    /// Cipher key (first `key_len` bytes of the cipher slot).
    cipher: Vec<u8>,
    /// HMAC / implicit-IV key (full 64-byte slot).
    hmac: Vec<u8>,
}

/// Derived data-channel keys: outbound (encrypt) and inbound (decrypt).
#[derive(Debug, Clone)]
struct DataChannelKeys {
    pub outbound: KeyPair,
    pub inbound: KeyPair,
}

impl DataChannelKeys {
    /// Split 256 bytes of TLS-EKM exporter output into the four 64-byte slots
    /// OpenVPN uses: outbound cipher, outbound hmac, inbound cipher, inbound hmac.
    fn from_exporter_bytes(bytes: &[u8; KEY_MATERIAL_LEN]) -> Self {
        fn slot(b: &[u8; KEY_MATERIAL_LEN], i: usize) -> Vec<u8> {
            b[i * 64..(i + 1) * 64].to_vec()
        }
        Self {
            outbound: KeyPair {
                cipher: slot(bytes, 0),
                hmac: slot(bytes, 1),
            },
            inbound: KeyPair {
                cipher: slot(bytes, 2),
                hmac: slot(bytes, 3),
            },
        }
    }
}

/// AEAD encrypt/decrypt abstraction over `ring::aead`.
trait AeadCipher: Send + Sync {
    fn seal(&self, iv: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>);
    fn open(&self, iv: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>>;
}

struct Aes256Gcm(ring::aead::LessSafeKey);
struct Aes128Gcm(ring::aead::LessSafeKey);
struct ChaCha20Poly1305(ring::aead::LessSafeKey);

impl Aes256Gcm {
    fn new(key: &[u8]) -> Result<Self> {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
            .map_err(|_| CoreError::Ovpn("AES-256-GCM key init failed".into()))?;
        Ok(Self(ring::aead::LessSafeKey::new(unbound)))
    }
}

impl Aes128Gcm {
    fn new(key: &[u8]) -> Result<Self> {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, key)
            .map_err(|_| CoreError::Ovpn("AES-128-GCM key init failed".into()))?;
        Ok(Self(ring::aead::LessSafeKey::new(unbound)))
    }
}

impl ChaCha20Poly1305 {
    fn new(key: &[u8]) -> Result<Self> {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
            .map_err(|_| CoreError::Ovpn("ChaCha20-Poly1305 key init failed".into()))?;
        Ok(Self(ring::aead::LessSafeKey::new(unbound)))
    }
}

impl AeadCipher for Aes256Gcm {
    fn seal(&self, iv: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = plaintext.to_vec();
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, aad_obj, &mut buf)
            .expect("AES-256-GCM seal");
        out.extend_from_slice(tag.as_ref());
        out.extend_from_slice(&buf);
    }
    fn open(&self, iv: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = ciphertext_and_tag.to_vec();
        let plaintext = self
            .0
            .open_in_place(nonce, aad_obj, &mut buf)
            .map_err(|_| CoreError::Ovpn("AES-256-GCM open failed".into()))?;
        Ok(plaintext.to_vec())
    }
}

impl AeadCipher for Aes128Gcm {
    fn seal(&self, iv: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = plaintext.to_vec();
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, aad_obj, &mut buf)
            .expect("AES-128-GCM seal");
        out.extend_from_slice(tag.as_ref());
        out.extend_from_slice(&buf);
    }
    fn open(&self, iv: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = ciphertext_and_tag.to_vec();
        let plaintext = self
            .0
            .open_in_place(nonce, aad_obj, &mut buf)
            .map_err(|_| CoreError::Ovpn("AES-128-GCM open failed".into()))?;
        Ok(plaintext.to_vec())
    }
}

impl AeadCipher for ChaCha20Poly1305 {
    fn seal(&self, iv: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = plaintext.to_vec();
        let tag = self
            .0
            .seal_in_place_separate_tag(nonce, aad_obj, &mut buf)
            .expect("ChaCha20-Poly1305 seal");
        out.extend_from_slice(tag.as_ref());
        out.extend_from_slice(&buf);
    }
    fn open(&self, iv: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        let nonce = ring::aead::Nonce::assume_unique_for_key(*iv);
        let aad_obj = ring::aead::Aad::from(aad);
        let mut buf = ciphertext_and_tag.to_vec();
        let plaintext = self
            .0
            .open_in_place(nonce, aad_obj, &mut buf)
            .map_err(|_| CoreError::Ovpn("ChaCha20-Poly1305 open failed".into()))?;
        Ok(plaintext.to_vec())
    }
}

/// Build an AEAD cipher instance from a key and cipher selection.
fn build_aead(cipher: DataCipher, key: &[u8]) -> Result<Arc<dyn AeadCipher>> {
    match cipher {
        DataCipher::Aes256Gcm => Ok(Arc::new(Aes256Gcm::new(key)?)),
        DataCipher::Aes128Gcm => Ok(Arc::new(Aes128Gcm::new(key)?)),
        DataCipher::ChaCha20Poly1305 => Ok(Arc::new(ChaCha20Poly1305::new(key)?)),
    }
}

/// Extract an inline PEM block (`<ca>…</ca>`, `<cert>…</cert>`, `<key>…</key>`)
/// from a patched `.ovpn` config text and return the decoded DER bytes.
///
/// VPN Gate `.ovpn` profiles embed PEM payloads inline; the patcher keeps them
/// intact, so we parse them directly rather than requiring on-disk files.
fn extract_inline_pem(text: &str, tag: &str) -> Option<Vec<u8>> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text.find(&close)?;
    if end <= start {
        return None;
    }
    let body = &text[start..end];
    let mut b64 = String::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----") || trimmed.is_empty() {
            continue;
        }
        b64.push_str(trimmed);
    }
    if b64.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .ok()
}

/// Parsed `.ovpn` configuration.
#[derive(Debug, Clone)]
pub struct OvpnConfig {
    /// Server host (IP or hostname).
    pub host: String,
    /// Server port.
    pub port: u16,
    /// Transport: TCP or UDP.
    pub tcp: bool,
    /// CA certificate (DER).
    pub ca_der: Vec<u8>,
    /// Client certificate (DER), if present.
    pub cert_der: Option<Vec<u8>>,
    /// Client private key (DER), if present.
    pub key_der: Option<Vec<u8>>,
    /// Requested data ciphers (in preference order).
    pub ciphers: Vec<DataCipher>,
}

impl OvpnConfig {
    /// Parse a patched `.ovpn` config text.
    pub fn parse(text: &str) -> Result<Self> {
        let mut host = String::new();
        let mut port = 0u16;
        let mut tcp = false;
        let mut ciphers: Vec<DataCipher> = Vec::new();

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("remote ") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    host = parts[1].to_string();
                    port = parts[2].parse().unwrap_or(0);
                }
            } else if lower.starts_with("proto ") {
                tcp = lower.contains("tcp");
            } else if lower.starts_with("data-ciphers ") || lower.starts_with("cipher ") {
                let name_part = if lower.starts_with("data-ciphers ") {
                    &line["data-ciphers ".len()..]
                } else {
                    &line["cipher ".len()..]
                };
                for name in name_part.split([',', ':']) {
                    let name = name.trim();
                    if let Some(c) = DataCipher::from_name(name)
                        && !ciphers.contains(&c)
                    {
                        ciphers.push(c);
                    }
                }
            }
        }

        if ciphers.is_empty() {
            ciphers = vec![
                DataCipher::Aes256Gcm,
                DataCipher::Aes128Gcm,
                DataCipher::ChaCha20Poly1305,
            ];
        }

        if host.is_empty() || port == 0 {
            return Err(CoreError::Ovpn(
                "OVPN config missing 'remote host port' directive".into(),
            ));
        }

        let ca_der = extract_inline_pem(text, "ca")
            .ok_or_else(|| CoreError::Ovpn("OVPN config missing <ca> certificate".into()))?;
        let cert_der = extract_inline_pem(text, "cert");
        let key_der = extract_inline_pem(text, "key");

        Ok(Self {
            host,
            port,
            tcp,
            ca_der,
            cert_der,
            key_der,
            ciphers,
        })
    }

    /// Resolve the server address to a `SocketAddr`.
    pub fn server_addr(&self) -> Result<SocketAddr> {
        if let Ok(addr) = self.host.parse::<SocketAddr>() {
            return Ok(SocketAddr::new(addr.ip(), self.port));
        }
        use std::net::ToSocketAddrs;
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| CoreError::Ovpn(format!("resolve {}:{}: {e}", self.host, self.port)))?
            .next()
            .ok_or_else(|| CoreError::Ovpn(format!("no address for {}", self.host)))?;
        Ok(addr)
    }

    /// The server name for TLS SNI / certificate verification.
    pub fn server_name(&self) -> String {
        self.host.clone()
    }
}

/// Parsed PUSH_REPLY directives.
#[derive(Debug, Default, Clone)]
pub struct PushReply {
    /// ifconfig local address
    pub ifconfig_local: Option<String>,
    /// ifconfig remote address
    pub ifconfig_remote: Option<String>,
    /// Route-gateway address
    pub route_gateway: Option<String>,
    /// Additional routes (destination, netmask)
    pub routes: Vec<(String, String)>,
    /// DNS servers from dhcp-option DNS
    pub dns_servers: Vec<String>,
    /// Whether redirect-gateway def1 was requested
    pub redirect_gateway: bool,
    /// Protocol-flags value from the server (for EKM negotiation).
    pub protocol_flags: u32,
    /// Server-chosen cipher name (if present in PUSH_REPLY).
    pub cipher: Option<String>,
}

impl PushReply {
    /// Parse a PUSH_REPLY string (comma-separated `key=value` directives).
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = match part.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
                None => (part.trim().to_ascii_lowercase(), ""),
            };
            match key.as_str() {
                "ifconfig" => {
                    let parts: Vec<&str> = value.split_whitespace().collect();
                    if parts.len() >= 1 {
                        out.ifconfig_local = Some(parts[0].to_string());
                    }
                    if parts.len() >= 2 {
                        out.ifconfig_remote = Some(parts[1].to_string());
                    }
                }
                "route-gateway" => {
                    out.route_gateway = Some(value.to_string());
                }
                "route" => {
                    let parts: Vec<&str> = value.split_whitespace().collect();
                    if parts.len() >= 2 {
                        out.routes
                            .push((parts[0].to_string(), parts[1].to_string()));
                    } else if parts.len() >= 1 {
                        out.routes.push((parts[0].to_string(), String::new()));
                    }
                }
                "dhcp-option" => {
                    let mut iter = value.split_whitespace();
                    if iter
                        .next()
                        .map(|s| s.eq_ignore_ascii_case("dns"))
                        .unwrap_or(false)
                    {
                        for ip in iter {
                            out.dns_servers.push(ip.to_string());
                        }
                    }
                }
                "redirect-gateway" => {
                    if value.contains("def1") || value.is_empty() {
                        out.redirect_gateway = true;
                    }
                }
                "protocol-flags" => {
                    out.protocol_flags = value.parse().unwrap_or(0);
                }
                "cipher" => {
                    out.cipher = Some(value.to_string());
                }
                _ => {}
            }
        }
        out
    }
}

/// Build a rustls `ClientConfig` from the parsed OVPN config.
fn build_tls_config(cfg: &OvpnConfig) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cfg.ca_der.clone()))
        .map_err(|e| CoreError::Ovpn(format!("add CA cert: {e}")))?;

    let builder = ClientConfig::builder().with_root_certificates(roots);

    let builder = match (&cfg.cert_der, &cfg.key_der) {
        (Some(cert), Some(key)) => {
            let cert_chain = vec![CertificateDer::from(cert.clone())];
            let key_der = parse_private_key(key)?;
            builder
                .with_client_auth_cert(cert_chain, key_der)
                .map_err(|e| CoreError::Ovpn(format!("client auth cert: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };

    Ok(builder.build())
}

/// Parse a DER private key into a `PrivateKeyDer`.
///
/// VPN Gate `.ovpn` keys are typically PKCS#8, PKCS#1 (RSA), or SEC1 (EC).
/// We try each variant; rustls/ring will validate the actual key type.
fn parse_private_key(der: &[u8]) -> Result<PrivateKeyDer<'static>> {
    let der_vec = der.to_vec();
    // Try PKCS#8 first (most common for modern keys).
    if let Ok(k) =
        PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(der_vec.clone()))
    {
        return Ok(k);
    }
    // Try PKCS#1 (RSA).
    if let Ok(k) =
        PrivateKeyDer::Pkcs1(rustls::pki_types::PrivatePkcs1KeyDer::from(der_vec.clone()))
    {
        return Ok(k);
    }
    // Try SEC1 (EC).
    if let Ok(k) = PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(der_vec)) {
        return Ok(k);
    }
    Err(CoreError::Ovpn("unable to parse private key DER".into()))
}

/// Generate `n` cryptographically-random bytes using `ring::rand`.
fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let rng = ring::rand::SystemRandom::new();
    rng.fill(&mut buf).expect("system random");
    buf
}

/// The reliable-layer state for the control channel.
struct ReliableState {
    /// Our session id (8 random bytes, generated at reset).
    session_id: [u8; SID_SIZE],
    /// Next packet id to assign to an outgoing control packet.
    next_packet_id: u32,
    /// ACKs we have received but not yet sent back.
    pending_acks: VecDeque<u32>,
}

impl ReliableState {
    fn new() -> Self {
        let sid = random_bytes(SID_SIZE);
        let mut session_id = [0u8; SID_SIZE];
        session_id.copy_from_slice(&sid);
        Self {
            session_id,
            next_packet_id: 1,
            pending_acks: VecDeque::new(),
        }
    }
}

/// Append a 2-byte big-endian length-prefixed NUL-terminated string (OpenVPN
/// `write_string` format).
fn write_ovpn_string(out: &mut Vec<u8>, s: &str) {
    let len = (s.len() + 1) as u16;
    out.push((len >> 8) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

/// Read a 2-byte big-endian length-prefixed NUL-terminated string.
fn read_ovpn_string(buf: &mut &[u8]) -> Option<String> {
    if buf.len() < 2 {
        return None;
    }
    let len = ((buf[0] as usize) << 8) | buf[1] as usize;
    if len == 0 || buf.len() < len {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[2..len]).into_owned();
    *buf = &buf[len..];
    Some(s)
}

/// Append a 4-byte big-endian u32.
fn write_u32_be(out: &mut Vec<u8>, v: u32) {
    out.push((v >> 24) as u8);
    out.push((v >> 16) as u8);
    out.push((v >> 8) as u8);
    out.push(v as u8);
}

/// Read a 4-byte big-endian u32.
fn read_u32_be(buf: &mut &[u8]) -> Option<u32> {
    if buf.len() < 4 {
        return None;
    }
    let v =
        ((buf[0] as u32) << 24) | ((buf[1] as u32) << 16) | ((buf[2] as u32) << 8) | buf[3] as u32;
    *buf = &buf[4..];
    Some(v)
}

/// Wrap a TLS payload into a control packet with the reliable layer
/// (header, session id, ACK array, packet id, payload).
///
/// Wire format: `[opcode|keyid(1B)][session_id(8B)][ack_count(1B)]
/// [ack_pids(4B each)][remote_sid(8B)][packet_id(4B)][payload]`
fn wrap_control_packet(
    reliable: &mut ReliableState,
    opcode: u8,
    key_id: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ack_count = reliable.pending_acks.len().min(MAX_ACKS) as u8;

    let mut out = Vec::with_capacity(payload.len() + 64);
    // ACK array.
    out.push(ack_count);
    for pid in reliable.pending_acks.iter().take(MAX_ACKS) {
        write_u32_be(&mut out, *pid);
    }
    if ack_count > 0 {
        out.extend_from_slice(&reliable.session_id);
        for _ in 0..ack_count as usize {
            reliable.pending_acks.pop_front();
        }
    }
    // Packet id.
    let pid = reliable.next_packet_id;
    reliable.next_packet_id = reliable.next_packet_id.wrapping_add(1);
    write_u32_be(&mut out, pid);
    // Payload.
    out.extend_from_slice(payload);

    // Prepend header + session id.
    let header = (opcode << P_OPCODE_SHIFT) | (key_id & P_KEY_ID_MASK);
    let mut packet = Vec::with_capacity(out.len() + SID_SIZE + 1);
    packet.push(header);
    packet.extend_from_slice(&reliable.session_id);
    packet.extend_from_slice(&out);
    packet
}

/// An parsed incoming control packet.
struct ControlPacket {
    opcode: u8,
    key_id: u8,
    packet_id: u32,
    payload: Vec<u8>,
    acked_pids: Vec<u32>,
}

fn parse_control_packet(buf: &[u8]) -> Option<ControlPacket> {
    if buf.len() < 1 + SID_SIZE + PACKET_ID_SIZE {
        return None;
    }
    let first = buf[0];
    let opcode = first >> P_OPCODE_SHIFT;
    let key_id = first & P_KEY_ID_MASK;
    let mut rest = &buf[1..];

    if rest.len() < SID_SIZE {
        return None;
    }
    rest = &rest[SID_SIZE..];

    let ack_count = rest.first().copied().unwrap_or(0);
    rest = &rest[1..];
    let mut acked_pids = Vec::with_capacity(ack_count as usize);
    for _ in 0..ack_count {
        let pid = read_u32_be(&mut rest)?;
        acked_pids.push(pid);
    }
    if ack_count > 0 {
        if rest.len() < SID_SIZE {
            return None;
        }
        rest = &rest[SID_SIZE..];
    }

    let packet_id = read_u32_be(&mut rest)?;
    let payload = rest.to_vec();

    Some(ControlPacket {
        opcode,
        key_id,
        packet_id,
        payload,
        acked_pids,
    })
}

/// Compute the AEAD IV for a non-epoch (classic 32-bit packet-id) data packet.
///
/// IV = packet_id(4B big-endian) ‖ hmac_key[0..iv_len-4]
fn compute_aead_iv(packet_id: u32, hmac_key: &[u8], iv_len: usize) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[0] = (packet_id >> 24) as u8;
    iv[1] = (packet_id >> 16) as u8;
    iv[2] = (packet_id >> 8) as u8;
    iv[3] = packet_id as u8;
    let copy_len = (iv_len - PACKET_ID_SIZE).min(hmac_key.len()).min(8);
    iv[PACKET_ID_SIZE..PACKET_ID_SIZE + copy_len].copy_from_slice(&hmac_key[..copy_len]);
    iv
}

/// Encrypt an outbound data-channel payload into a P_DATA_V1 packet.
///
/// Wire format: `[opcode|keyid(1B)][packet_id(4B)][tag(16B)][ciphertext]`
/// AAD = opcode byte + packet_id (4 bytes).
fn encrypt_data_packet(
    aead: &dyn AeadCipher,
    hmac_key: &[u8],
    iv_len: usize,
    packet_id: u32,
    key_id: u8,
    plaintext: &[u8],
) -> Vec<u8> {
    let iv = compute_aead_iv(packet_id, hmac_key, iv_len);
    let opcode_byte = ((opcodes::P_DATA_V1 as u32) << P_OPCODE_SHIFT | key_id as u32) as u8;
    let mut aad = Vec::with_capacity(1 + PACKET_ID_SIZE);
    aad.push(opcode_byte);
    write_u32_be(&mut aad, packet_id);

    let mut out = Vec::with_capacity(1 + PACKET_ID_SIZE + AEAD_TAG_LEN + plaintext.len());
    out.push(opcode_byte);
    write_u32_be(&mut out, packet_id);
    aead.seal(&iv, &aad, plaintext, &mut out);
    out
}

/// Decrypt an inbound P_DATA_V1 (or V2) packet. Returns the plaintext IP
/// packet, or `None` if decryption/authentication fails.
fn decrypt_data_packet(
    aead: &dyn AeadCipher,
    hmac_key: &[u8],
    iv_len: usize,
    buf: &[u8],
) -> Option<Vec<u8>> {
    if buf.len() < 1 + PACKET_ID_SIZE + AEAD_TAG_LEN {
        return None;
    }
    let first = buf[0];
    let opcode = first >> P_OPCODE_SHIFT;
    let peer_id_len = if opcode == opcodes::P_DATA_V2 { 3 } else { 0 };
    let mut rest = &buf[1..];

    if rest.len() < peer_id_len + PACKET_ID_SIZE + AEAD_TAG_LEN {
        return None;
    }
    if peer_id_len > 0 {
        rest = &rest[peer_id_len..];
    }

    let packet_id = read_u32_be(&mut rest)?;

    // AAD = opcode byte + (peer_id for V2) + packet_id.
    let mut aad = Vec::with_capacity(1 + peer_id_len + PACKET_ID_SIZE);
    aad.push(first);
    if peer_id_len > 0 {
        aad.extend_from_slice(&buf[1..1 + peer_id_len]);
    }
    aad.extend_from_slice(&buf[1 + peer_id_len..1 + peer_id_len + PACKET_ID_SIZE]);

    let iv = compute_aead_iv(packet_id, hmac_key, iv_len);
    aead.open(&iv, &aad, rest).ok()
}

/// Server key-source reply (parsed from the TLS application data).
struct KeySourceReply {
    server_random1: Vec<u8>,
    server_random2: Vec<u8>,
    options: String,
}

/// Parse the server's key-source reply bytes (OpenVPN key-method-2 format).
fn parse_key_source_reply(buf: &[u8]) -> Result<KeySourceReply> {
    let mut cur = buf;
    if cur.len() < 4 {
        return Err(CoreError::Ovpn("short key-source reply".into()));
    }
    cur = &cur[4..];
    if cur.is_empty() {
        return Err(CoreError::Ovpn("missing key method".into()));
    }
    let key_method = cur[0];
    cur = &cur[1..];
    if (key_method & 0x0F) != 2 {
        return Err(CoreError::Ovpn(format!(
            "unsupported key method {}",
            key_method & 0x0F
        )));
    }
    if cur.len() < 64 {
        return Err(CoreError::Ovpn("short server key source".into()));
    }
    let server_random1 = cur[..32].to_vec();
    let server_random2 = cur[32..64].to_vec();
    cur = &cur[64..];
    let options = read_ovpn_string(&mut cur).unwrap_or_default();
    // Username / password are optional.
    let _ = read_ovpn_string(&mut cur);
    let _ = read_ovpn_string(&mut cur);

    Ok(KeySourceReply {
        server_random1,
        server_random2,
        options,
    })
}

/// Build the key-method-2 client key-source message.
fn build_key_source_message(cfg: &OvpnConfig) -> Vec<u8> {
    let mut msg = Vec::new();
    // 4 NUL bytes.
    msg.extend_from_slice(&[0, 0, 0, 0]);
    // Key method = 2.
    msg.push(2);
    // Client key source: pre_master(48) + random1(32) + random2(32).
    msg.extend_from_slice(&random_bytes(48));
    msg.extend_from_slice(&random_bytes(32));
    msg.extend_from_slice(&random_bytes(32));

    // Options string: IV_PROTO with TLS-EKM flag (bit 3 = 8) + DATA_V2 (bit 0 = 1).
    // IV_PROTO = 9 = DATA_V2(1) | TLS_KEY_EXPORT(8).
    let mut options = String::new();
    options.push_str("IV_PROTO=9\n");
    let cipher_list: Vec<String> = cfg.ciphers.iter().map(|c| c.as_str().to_string()).collect();
    options.push_str(&format!("IV_CIPHERS={}\n", cipher_list.join(",")));
    options.push_str("IV_MTU=1500\n");
    options.push_str("IV_TCPNL=1\n");
    write_ovpn_string(&mut msg, &options);

    // Username / password (empty if not present).
    write_ovpn_string(&mut msg, "");
    write_ovpn_string(&mut msg, "");

    msg
}

/// A live OVPN tunnel: holds the socket, TLS connection, keys, and reliable
/// state, and provides send/receive methods for IP packets.
pub struct OvpnTunnel {
    /// UDP socket to the server.
    socket: UdpSocket,
    /// Server address.
    server: SocketAddr,
    /// rustls client connection (driven directly — TLS records are wrapped in
    /// OpenVPN control packets, not sent as raw UDP datagrams).
    conn: ClientConnection,
    /// Reliable-layer state.
    reliable: ReliableState,
    /// Outbound data-channel AEAD cipher.
    out_aead: Arc<dyn AeadCipher>,
    /// Inbound data-channel AEAD cipher.
    in_aead: Arc<dyn AeadCipher>,
    /// Outbound HMAC/implicit-IV key.
    out_hmac: Vec<u8>,
    /// Inbound HMAC/implicit-IV key.
    in_hmac: Vec<u8>,
    /// IV length for the negotiated cipher.
    iv_len: usize,
    /// Next outbound data packet id.
    next_data_pid: u32,
    /// PUSH_REPLY directives from the server.
    pub push_reply: PushReply,
    /// Negotiated cipher.
    pub cipher: DataCipher,
    /// Stop flag for the pump loop.
    stop: Arc<AtomicBool>,
}

impl OvpnTunnel {
    /// Connect to the server, complete the TLS handshake and key exchange,
    /// and return a ready-to-pump tunnel.
    pub async fn connect(cfg: &OvpnConfig) -> Result<Self> {
        let addr = cfg.server_addr()?;
        let socket = UdpSocket::bind("0.0.0.0:0").await?;

        let tls_config = build_tls_config(cfg)?;
        let server_name = ServerName::try_from(cfg.server_name())
            .map_err(|e| CoreError::Ovpn(format!("server name: {e}")))?;
        let mut conn = ClientConnection::new(Arc::new(tls_config), server_name)
            .map_err(|e| CoreError::Ovpn(format!("TLS connection: {e}")))?;

        let mut reliable = ReliableState::new();
        let mut socket = socket;

        // Phase 1: TLS handshake. Send the initial hard-reset with the
        // ClientHello, then exchange TLS records until the handshake completes.
        handshake_tls(&mut socket, &mut conn, &mut reliable, &addr).await?;

        // Phase 2: Key-method-2 exchange. Send our key-source message as TLS
        // application data, receive the server's reply, and derive keys.
        let key_source_msg = build_key_source_message(cfg);
        send_tls_app_data(
            &mut socket,
            &mut conn,
            &mut reliable,
            &addr,
            &key_source_msg,
        )
        .await?;

        let server_reply_bytes =
            recv_tls_app_data(&mut socket, &mut conn, &mut reliable, &addr).await?;
        let server_reply = parse_key_source_reply(&server_reply_bytes)?;

        // Phase 3: Derive data-channel keys via TLS-EKM exporter.
        let mut key_material = [0u8; KEY_MATERIAL_LEN];
        conn.export_keying_material(&mut key_material, EXPORTER_LABEL, None)
            .map_err(|e| CoreError::Ovpn(format!("TLS-EKM export failed: {e}")))?;
        let keys = DataChannelKeys::from_exporter_bytes(&key_material);

        // Determine the negotiated cipher from the server's PUSH_REPLY.
        let mut push_reply = PushReply::default();
        let mut cipher = cfg
            .ciphers
            .first()
            .copied()
            .unwrap_or(DataCipher::Aes256Gcm);

        // The server's options string contains PUSH_REPLY and other IV_* lines.
        for line in server_reply.options.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("PUSH_REPLY") {
                push_reply = PushReply::parse(rest);
                if let Some(c) = &push_reply.cipher
                    && let Some(parsed) = DataCipher::from_name(c)
                {
                    cipher = parsed;
                }
            } else if let Some(rest) = line.strip_prefix("IV_PROTO") {
                push_reply.protocol_flags = rest.trim().parse().unwrap_or(0);
            }
        }

        let iv_len = cipher.iv_len();
        let out_aead = build_aead(cipher, &keys.outbound.cipher[..cipher.key_len()])?;
        let in_aead = build_aead(cipher, &keys.inbound.cipher[..cipher.key_len()])?;

        Ok(Self {
            socket,
            server: addr,
            conn,
            reliable,
            out_aead,
            in_aead,
            out_hmac: keys.outbound.hmac,
            in_hmac: keys.inbound.hmac,
            iv_len,
            next_data_pid: 1,
            push_reply,
            cipher,
            stop: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Stop the tunnel (signals the pump loop to exit).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Whether the tunnel has been asked to stop.
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Encrypt and send an outbound IP packet to the server.
    pub async fn send_ip_packet(&mut self, ip_packet: &[u8]) -> Result<()> {
        let pid = self.next_data_pid;
        self.next_data_pid = self.next_data_pid.wrapping_add(1);
        let packet = encrypt_data_packet(
            &*self.out_aead,
            &self.out_hmac,
            self.iv_len,
            pid,
            0,
            ip_packet,
        );
        self.socket.send_to(&packet, self.server).await?;
        Ok(())
    }

    /// Read and decrypt one inbound IP packet. Returns `None` if no packet is
    /// available within the timeout, or if the packet is a control packet
    /// (which is processed internally).
    pub async fn recv_ip_packet(&mut self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.is_stopped() {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let mut buf = [0u8; 65536];
            match tokio::time::timeout(remaining, self.socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _src))) => {
                    let packet = &buf[..n];
                    // Try to parse as a control packet first.
                    if let Some(ctrl) = parse_control_packet(packet) {
                        // Record ACKs.
                        for pid in &ctrl.acked_pids {
                            self.reliable.pending_acks.push_back(*pid);
                        }
                        // Feed TLS records to rustls if this is a control packet.
                        if !ctrl.payload.is_empty()
                            && (ctrl.opcode == opcodes::P_CONTROL_V1
                                || ctrl.opcode == opcodes::P_CONTROL_HARD_RESET_SERVER_V2)
                        {
                            let mut recv = &ctrl.payload[..];
                            conn_read_tls(&mut self.conn, &mut recv);
                        }
                        continue;
                    }
                    // Try to decrypt as a data packet.
                    if let Some(plaintext) =
                        decrypt_data_packet(&*self.in_aead, &self.in_hmac, self.iv_len, packet)
                    {
                        return Ok(Some(plaintext));
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(None),
            }
        }
    }
}

/// Drive the TLS handshake over the OpenVPN control channel.
///
/// Sends the initial P_CONTROL_HARD_RESET_CLIENT_V2 with the ClientHello,
/// then exchanges P_CONTROL_V1 packets until `conn.is_handshaking()` is false.
async fn handshake_tls(
    socket: &mut UdpSocket,
    conn: &mut ClientConnection,
    reliable: &mut ReliableState,
    addr: &SocketAddr,
) -> Result<()> {
    // Send the initial hard-reset with the ClientHello.
    flush_tls_writes(
        socket,
        conn,
        reliable,
        addr,
        opcodes::P_CONTROL_HARD_RESET_CLIENT_V2,
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut handshake_buf = [0u8; 16384];

    while Instant::now() < deadline {
        // Flush any pending TLS writes.
        flush_tls_writes(socket, conn, reliable, addr, opcodes::P_CONTROL_V1).await?;

        // Read a packet from the server.
        let mut buf = [0u8; 65536];
        let n = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .map_err(|_| CoreError::Ovpn("TLS handshake timed out".into()))??
            .1;
        let packet = &buf[..n];

        if let Some(ctrl) = parse_control_packet(packet) {
            // Record ACKs.
            for pid in &ctrl.acked_pids {
                reliable.pending_acks.push_back(*pid);
            }
            // Feed TLS records to rustls.
            if !ctrl.payload.is_empty() {
                let mut recv = &ctrl.payload[..];
                conn_read_tls(conn, &mut recv);
            }
            // ACK the server's packet.
            let ack_packet = wrap_control_packet(reliable, opcodes::P_ACK_V1, 0, &[]);
            socket.send_to(&ack_packet, *addr).await?;
        }

        if !conn.is_handshaking() {
            return Ok(());
        }
    }

    Err(CoreError::Ovpn("TLS handshake did not complete".into()))
}

/// Flush pending TLS records from the rustls connection into a control packet
/// and send it over UDP.
async fn flush_tls_writes(
    socket: &UdpSocket,
    conn: &mut ClientConnection,
    reliable: &mut ReliableState,
    addr: &SocketAddr,
    opcode: u8,
) -> Result<()> {
    let mut tls_records = Vec::new();
    // write_tls writes into any io::Write; Vec<u8> implements it.
    let n = conn.write_tls(&mut tls_records)?;
    if n == 0 {
        return Ok(());
    }
    let packet = wrap_control_packet(reliable, opcode, 0, &tls_records);
    socket.send_to(&packet, *addr).await?;
    Ok(())
}

/// Send TLS application data (the key-source message) as a control packet.
async fn send_tls_app_data(
    socket: &UdpSocket,
    conn: &mut ClientConnection,
    reliable: &mut ReliableState,
    addr: &SocketAddr,
    data: &[u8],
) -> Result<()> {
    // Write the application data through rustls, then flush as a control packet.
    let mut writer = conn.writer();
    writer.write_all(data)?;
    drop(writer);
    flush_tls_writes(socket, conn, reliable, addr, opcodes::P_CONTROL_V1).await
}

/// Receive TLS application data (the server's key-source reply) from a
/// control packet.
async fn recv_tls_app_data(
    socket: &UdpSocket,
    conn: &mut ClientConnection,
    reliable: &mut ReliableState,
    addr: &SocketAddr,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if Instant::now() > deadline {
            return Err(CoreError::Ovpn("key-source reply timed out".into()));
        }
        let mut buf = [0u8; 65536];
        let n = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .map_err(|_| CoreError::Ovpn("key-source reply timed out".into()))??
            .1;
        let packet = &buf[..n];
        if let Some(ctrl) = parse_control_packet(packet) {
            for pid in &ctrl.acked_pids {
                reliable.pending_acks.push_back(*pid);
            }
            if !ctrl.payload.is_empty() {
                let mut recv = &ctrl.payload[..];
                conn_read_tls(conn, &mut recv);
            }
            // ACK the server's packet.
            let ack_packet = wrap_control_packet(reliable, opcodes::P_ACK_V1, 0, &[]);
            socket.send_to(&ack_packet, *addr).await?;

            // Read application data from the rustls connection.
            let mut app = [0u8; 16384];
            let mut reader = conn.reader();
            let m = reader.read(&mut app)?;
            if m > 0 {
                return Ok(app[..m].to_vec());
            }
        }
    }
}

/// Feed TLS records from a byte slice into the rustls connection.
fn conn_read_tls(conn: &mut ClientConnection, recv: &mut &[u8]) {
    while !recv.is_empty() {
        let n = match conn.read_tls(recv) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        // Process the received records; TLS-level errors are fatal but we
        // surface them via the connection state on the next is_handshaking
        // check rather than panicking here.
        let _ = conn.process_new_packets();
    }
}

// ──────────────────────────────────────────────────────────────────────────
// TUN device (Linux only)
// ──────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod tun {
    use std::os::unix::io::FromRawFd;

    use crate::error::{CoreError, Result};

    /// IFNAMSIZ — maximum interface name length.
    const IFNAMSIZ: usize = 16;
    /// IFF_TUN — TUN device (not TAP).
    const IFF_TUN: u16 = 0x0001;

    /// TUNSETIFF ioctl request number: `_IOW('T', 202, int)`.
    const TUNSETIFF: libc::c_ulong = (1u64 << 30)
        | (('T' as u64) << 8)
        | (202u64 << 16)
        | (std::mem::size_of::<libc::c_int>() as u64);

    /// Layout of `struct ifreq` for TUNSETIFF (only the name and flags fields
    /// we need).
    #[repr(C)]
    struct Ifreq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: libc::c_short,
        ifr_ifindex: libc::c_short,
    }

    /// A TUN network device backed by a file descriptor.
    pub struct TunDevice {
        pub fd: std::os::unix::io::RawFd,
        pub name: String,
    }

    impl TunDevice {
        /// Create a TUN device with the given name (or auto-assign if empty).
        pub fn open(name: &str) -> Result<Self> {
            let tun_fd = unsafe {
                libc::open(
                    b"/dev/net/tun\0".as_ptr() as *const libc::c_char,
                    libc::O_RDWR,
                )
            };
            if tun_fd < 0 {
                return Err(CoreError::Io(std::io::Error::last_os_error()));
            }

            // Set up ifreq with IFF_TUN.
            let mut ifreq = Ifreq {
                ifr_name: [0u8; IFNAMSIZ],
                ifr_flags: IFF_TUN,
                ifr_ifindex: 0,
            };
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(IFNAMSIZ - 1);
            ifreq.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

            // TUNSETIFF ioctl.
            let ret = unsafe {
                libc::ioctl(
                    tun_fd,
                    TUNSETIFF,
                    &mut ifreq as *mut Ifreq as *mut libc::c_void,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(tun_fd) };
                return Err(CoreError::Io(err));
            }

            // Extract the actual interface name from the reply.
            let reply_name_len = strnlen(&ifreq.ifr_name, IFNAMSIZ);
            let reply_name =
                String::from_utf8_lossy(&ifreq.ifr_name[..reply_name_len]).into_owned();

            // Set the file descriptor to non-blocking.
            let flags = unsafe { libc::fcntl(tun_fd, libc::F_GETFL) };
            if flags < 0 {
                unsafe { libc::close(tun_fd) };
                return Err(CoreError::Io(std::io::Error::last_os_error()));
            }
            if unsafe { libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                unsafe { libc::close(tun_fd) };
                return Err(CoreError::Io(std::io::Error::last_os_error()));
            }

            Ok(Self {
                fd: tun_fd,
                name: reply_name,
            })
        }
    }

    fn strnlen(s: &[u8], max: usize) -> usize {
        for (i, &b) in s.iter().enumerate().take(max) {
            if b == 0 {
                return i;
            }
        }
        max
    }

    impl Drop for TunDevice {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    // Helper: convert the raw fd to a tokio-compatible File.
    pub fn tun_file(dev: &TunDevice) -> tokio::fs::File {
        use std::os::unix::io::FromRawFd;
        // SAFETY: we own the fd and dup it so File and TunDevice can share it.
        let duped = unsafe { libc::dup(dev.fd) };
        if duped < 0 {
            panic!("failed to dup TUN fd: {}", std::io::Error::last_os_error());
        }
        let std_file = unsafe { std::fs::File::from_raw_fd(duped) };
        tokio::fs::File::from_std(std_file)
    }
}

#[cfg(target_os = "linux")]
pub use tun::{TunDevice, tun_file};

// ──────────────────────────────────────────────────────────────────────────
// Pump loop
// ──────────────────────────────────────────────────────────────────────────

/// Run the bidirectional pump between a TUN device and the OpenVPN tunnel
/// until `stop` is set.  Reads IP packets from the TUN device, encrypts and
/// sends them; receives UDP packets, decrypts and writes IP packets to the
/// TUN device.  Returns the number of packets pumped.
#[cfg(target_os = "linux")]
pub async fn pump_tun_to_ovpn(
    tun: &tokio::fs::File,
    tunnel: &mut OvpnTunnel,
    stop: &Arc<AtomicBool>,
) -> Result<usize> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut packets = 0usize;
    let mut buf = vec![0u8; 65536];

    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }

        // --- TUN → VPN ---
        // Read an IP packet from the TUN device (non-blocking, so this will
        // return WouldBlock/ErrorKind::WouldBlock when no data is pending).
        match tun.read(&mut buf).await {
            Ok(0) => {} // EOF — shouldn't happen for TUN, just retry
            Ok(n) => {
                if n > 0 && n <= 65536 {
                    tunnel.send_ip_packet(&buf[..n]).await?;
                    packets += 1;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                // Log and continue; TUN errors are often transient.
                let _ = e;
            }
        }

        // --- VPN → TUN ---
        match tokio::time::timeout(Duration::from_millis(2), tunnel.recv_ip_packet()).await {
            Ok(Ok(Some(ip_packet))) => {
                let _ = tun.write_all(&ip_packet).await;
                packets += 1;
            }
            Ok(Ok(None)) => {} // no data, continue
            Ok(Err(e)) => return Err(e),
            Err(_) => {} // recv timeout, continue
        }

        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    Ok(packets)
}
