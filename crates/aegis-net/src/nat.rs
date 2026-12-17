//! NAT traversal, multiaddr parsing, RFC 5389 STUN probing, UDP hole punching,
//! and E2E encrypted Circuit v2 envelope bindings for AegisTransit.

use crate::discovery::{
    bind_reusable_udp_socket, decode_punch_packet, encode_punch_packet, RendezvousClient,
};
use crate::tls::{
    build_quinn_client_config, extract_peer_identity, VerifiedPeerCertIdentity, AEGIS_DISCOVERY_SNI,
};
use aegis_types::{
    AegisError, AegisResult, HybridKemCiphertext, NodeId, SecretKeyProfile, SessionId,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroize;

/// RFC 5389 STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// RFC 5389 Binding Request message type.
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
/// RFC 5389 Binding Success Response message type.
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
/// RFC 5389 `MAPPED-ADDRESS` attribute type.
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
/// RFC 5389 `XOR-MAPPED-ADDRESS` attribute type.
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// RFC 5389 fixed header length in bytes.
pub const STUN_HEADER_LEN: usize = 20;

const CIRCUIT_ENVELOPE_VERSION: u8 = 2;
const ML_KEM_768_CT_BYTES: usize = 1088;

/// NAT traversal routing policy (`--nat-traversal`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatTraversalMode {
    Auto,
    Direct,
    RelayOnly,
}

/// Discovered NAT classification from RFC 5389 STUN / AutoNAT probes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatStatus {
    PublicDirect,
    ConeNatHolePunchable,
    SymmetricOrBlockedRelayRequired,
    DirectLoopback,
    Unknown,
}

impl fmt::Display for NatStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicDirect => write!(f, "PublicDirect"),
            Self::ConeNatHolePunchable => write!(f, "ConeNatHolePunchable"),
            Self::SymmetricOrBlockedRelayRequired => write!(f, "SymmetricOrBlockedRelayRequired"),
            Self::DirectLoopback => write!(f, "DirectLoopback"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Effective transport path selected for a session.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    DirectQuic,
    HolePunchedQuic,
    BlindRelayCircuitV2,
}

impl TransportPath {
    pub fn label(&self) -> &'static str {
        match self {
            Self::DirectQuic => "Direct QUIC",
            Self::HolePunchedQuic => "Hole-Punched QUIC",
            Self::BlindRelayCircuitV2 => "Blind Relay Circuit v2",
        }
    }
}

/// Result of probing local NAT visibility via one or more RFC 5389 STUN endpoints.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NatProbeReport {
    pub status: NatStatus,
    pub local_addr: SocketAddr,
    pub external_addr: Option<SocketAddr>,
    pub rtt_ms: Option<f64>,
    pub probes_succeeded: usize,
    pub probes_attempted: usize,
}

/// Live connection telemetry formatted for CLI output and monitoring.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionTelemetry {
    pub nat_status: NatStatus,
    pub transport_path: TransportPath,
    pub rtt_ms: f64,
    pub local_addr: SocketAddr,
    pub remote_endpoint: String,
    pub relay_endpoint: Option<String>,
}

impl ConnectionTelemetry {
    /// Formats concise bilingual (TR / EN) telemetry lines for CLI banners.
    pub fn format_cli_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!(" NAT Status      : {}", self.nat_status),
            format!(" Path / Yol      : {}", self.transport_path.label()),
            format!(" RTT (ms)        : {:.2} ms", self.rtt_ms),
            format!(" Local Socket    : {}", self.local_addr),
            format!(" Remote Endpoint : {}", self.remote_endpoint),
        ];
        if let Some(ref relay) = self.relay_endpoint {
            lines.push(format!(" Relay Circuit   : {relay}"));
        }
        lines
    }
}

impl fmt::Display for ConnectionTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NAT Status: {} | Path: {} | RTT: {:.2} ms | Local: {} | Remote: {}",
            self.nat_status,
            self.transport_path.label(),
            self.rtt_ms,
            self.local_addr,
            self.remote_endpoint
        )
    }
}

/// Parsed bootstrap endpoint from `--bootstrap` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapEndpoint {
    HttpRelay(String),
    UdpPeer(SocketAddr),
}

/// Parses either a standard `ip:port` socket address (`0.0.0.0:9001`, `[::]:9001`) or a multiaddr
/// such as `/ip4/0.0.0.0/udp/9001/quic-v1`, `/ip4/1.2.3.4/tcp/9001/http`, or
/// `/ip6/::1/udp/9002/quic-v1/p2p/<id>`.
pub fn parse_listen_or_multiaddr(raw: &str) -> AegisResult<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AegisError::Network("empty listen address".into()));
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if !trimmed.starts_with('/') {
        return Err(AegisError::Network(format!(
            "invalid listen address '{raw}'; expected ip:port or /ip4/<ip>/udp/<port>/quic-v1"
        )));
    }

    let mut parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 && parts[parts.len() - 2] == "p2p" {
        if parts[parts.len() - 1].is_empty() {
            return Err(AegisError::Network(format!(
                "trailing /p2p missing peer id in '{raw}'"
            )));
        }
        parts.truncate(parts.len() - 2);
    }

    if parts.len() < 4 {
        return Err(AegisError::Network(format!(
            "incomplete multiaddr '{raw}'; expected /ip4|ip6/<ip>/udp|tcp/<port>"
        )));
    }

    let ip: IpAddr = match parts[0] {
        "ip4" => {
            let v4: Ipv4Addr = parts[1].parse().map_err(|e| {
                AegisError::Network(format!("invalid IPv4 address in multiaddr '{raw}': {e}"))
            })?;
            IpAddr::V4(v4)
        }
        "ip6" => {
            let v6: Ipv6Addr = parts[1].parse().map_err(|e| {
                AegisError::Network(format!("invalid IPv6 address in multiaddr '{raw}': {e}"))
            })?;
            IpAddr::V6(v6)
        }
        other => {
            return Err(AegisError::Network(format!(
                "unsupported network protocol '{other}' in multiaddr '{raw}'"
            )));
        }
    };

    let transport = parts[2];
    if transport != "udp" && transport != "tcp" {
        return Err(AegisError::Network(format!(
            "unsupported transport '{transport}' in multiaddr '{raw}'; expected udp or tcp"
        )));
    }

    let port: u16 = parts[3]
        .parse()
        .map_err(|e| AegisError::Network(format!("invalid port in multiaddr '{raw}': {e}")))?;

    match parts.get(4).copied() {
        None => {}
        Some("quic" | "quic-v1") if transport == "udp" && parts.len() == 5 => {}
        Some("http" | "https") if transport == "tcp" && parts.len() == 5 => {}
        Some(proto) => {
            return Err(AegisError::Network(format!(
                "unsupported trailing multiaddr protocol '{proto}' for {transport} in '{raw}'"
            )));
        }
    }

    Ok(SocketAddr::new(ip, port))
}

/// Formats a `SocketAddr` and optional `NodeId` as a canonical QUIC multiaddr.
pub fn format_quic_multiaddr(addr: SocketAddr, node_id: Option<&NodeId>) -> String {
    let base = match addr {
        SocketAddr::V4(v4) => format!("/ip4/{}/udp/{}/quic-v1", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("/ip6/{}/udp/{}/quic-v1", v6.ip(), v6.port()),
    };
    match node_id {
        Some(id) => format!("{base}/p2p/{}", id.to_hex()),
        None => base,
    }
}

/// Parses a `--bootstrap` string into either an HTTP relay endpoint or a UDP peer/STUN address.
pub fn parse_bootstrap_endpoint(raw: &str) -> AegisResult<BootstrapEndpoint> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(BootstrapEndpoint::HttpRelay(
            trimmed.trim_end_matches('/').to_string(),
        ));
    }
    if trimmed.starts_with('/') {
        let mut parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 && parts[parts.len() - 2] == "p2p" {
            parts.truncate(parts.len() - 2);
        }
        let addr = parse_listen_or_multiaddr(trimmed)?;
        if parts.len() >= 5 && parts[2] == "tcp" && (parts[4] == "http" || parts[4] == "https") {
            let scheme = parts[4];
            return Ok(BootstrapEndpoint::HttpRelay(format!("{scheme}://{addr}")));
        }
        return Ok(BootstrapEndpoint::UdpPeer(addr));
    }
    let addr = parse_listen_or_multiaddr(trimmed)?;
    Ok(BootstrapEndpoint::UdpPeer(addr))
}

/// Encodes a 20-byte RFC 5389 STUN Binding Request.
pub fn encode_stun_binding_request(tx_id: [u8; 12]) -> [u8; STUN_HEADER_LEN] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Decodes and validates an RFC 5389 STUN Binding Request, returning its 12-byte transaction ID.
pub fn decode_stun_binding_request(packet: &[u8]) -> AegisResult<[u8; 12]> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(AegisError::Network(
            "STUN packet shorter than 20-byte RFC 5389 header".into(),
        ));
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return Err(AegisError::Network(format!(
            "unexpected STUN message type 0x{msg_type:04x}, expected Binding Request"
        )));
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(AegisError::Network(format!(
            "invalid STUN magic cookie 0x{cookie:08x}"
        )));
    }
    if packet.len() - STUN_HEADER_LEN < msg_len {
        return Err(AegisError::Network("truncated STUN payload".into()));
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&packet[8..20]);
    Ok(tx_id)
}

fn push_stun_attr(buf: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
    let rem = value.len() % 4;
    if rem != 0 {
        buf.extend(std::iter::repeat_n(0u8, 4 - rem));
    }
}

/// Encodes an RFC 5389 STUN Binding Success Response containing `XOR-MAPPED-ADDRESS`
/// (and `MAPPED-ADDRESS` for compatibility).
pub fn encode_stun_binding_response(tx_id: [u8; 12], peer_addr: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(48);
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();
    let port_be = peer_addr.port().to_be_bytes();
    let x_port = peer_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let x_port_be = x_port.to_be_bytes();

    match peer_addr.ip() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let mut xor_val = [0u8; 8];
            xor_val[0] = 0x00;
            xor_val[1] = 0x01; // IPv4 family
            xor_val[2..4].copy_from_slice(&x_port_be);
            for i in 0..4 {
                xor_val[4 + i] = octets[i] ^ cookie_be[i];
            }
            push_stun_attr(&mut attrs, STUN_ATTR_XOR_MAPPED_ADDRESS, &xor_val);

            let mut mapped_val = [0u8; 8];
            mapped_val[0] = 0x00;
            mapped_val[1] = 0x01;
            mapped_val[2..4].copy_from_slice(&port_be);
            mapped_val[4..8].copy_from_slice(&octets);
            push_stun_attr(&mut attrs, STUN_ATTR_MAPPED_ADDRESS, &mapped_val);
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie_be);
            mask[4..16].copy_from_slice(&tx_id);

            let mut xor_val = [0u8; 20];
            xor_val[0] = 0x00;
            xor_val[1] = 0x02; // IPv6 family
            xor_val[2..4].copy_from_slice(&x_port_be);
            for i in 0..16 {
                xor_val[4 + i] = octets[i] ^ mask[i];
            }
            push_stun_attr(&mut attrs, STUN_ATTR_XOR_MAPPED_ADDRESS, &xor_val);

            let mut mapped_val = [0u8; 20];
            mapped_val[0] = 0x00;
            mapped_val[1] = 0x02;
            mapped_val[2..4].copy_from_slice(&port_be);
            mapped_val[4..20].copy_from_slice(&octets);
            push_stun_attr(&mut attrs, STUN_ATTR_MAPPED_ADDRESS, &mapped_val);
        }
    }

    let mut pkt = Vec::with_capacity(STUN_HEADER_LEN + attrs.len());
    pkt.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&cookie_be);
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&attrs);
    pkt
}

fn parse_stun_addr_attr(val: &[u8], tx_id: &[u8; 12], xor_decode: bool) -> AegisResult<SocketAddr> {
    if val.len() < 8 {
        return Err(AegisError::Network(
            "truncated STUN address attribute".into(),
        ));
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_decode {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();

    match family {
        0x01 => {
            if val.len() < 8 {
                return Err(AegisError::Network("truncated STUN IPv4 address".into()));
            }
            let mut octets = [0u8; 4];
            for i in 0..4 {
                octets[i] = if xor_decode {
                    val[4 + i] ^ cookie_be[i]
                } else {
                    val[4 + i]
                };
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            if val.len() < 20 {
                return Err(AegisError::Network("truncated STUN IPv6 address".into()));
            }
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie_be);
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = if xor_decode {
                    val[4 + i] ^ mask[i]
                } else {
                    val[4 + i]
                };
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(AegisError::Network(format!(
            "unsupported STUN address family 0x{other:02x}"
        ))),
    }
}

/// Decodes an RFC 5389 STUN Binding Response, verifying transaction ID and extracting
/// `XOR-MAPPED-ADDRESS` (or `MAPPED-ADDRESS`).
pub fn decode_stun_binding_response(
    packet: &[u8],
    expected_tx_id: &[u8; 12],
) -> AegisResult<SocketAddr> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(AegisError::Network(
            "STUN response shorter than 20 bytes".into(),
        ));
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_RESPONSE {
        return Err(AegisError::Network(format!(
            "unexpected STUN response type 0x{msg_type:04x}"
        )));
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(AegisError::Network(format!(
            "invalid STUN response cookie 0x{cookie:08x}"
        )));
    }
    if &packet[8..20] != expected_tx_id {
        return Err(AegisError::Network(
            "STUN response transaction ID mismatch".into(),
        ));
    }
    if packet.len() - STUN_HEADER_LEN < msg_len {
        return Err(AegisError::Network("truncated STUN response body".into()));
    }

    let attrs = &packet[STUN_HEADER_LEN..STUN_HEADER_LEN + msg_len];
    let mut offset = 0usize;
    let mut mapped_fallback: Option<SocketAddr> = None;

    while offset + 4 <= attrs.len() {
        let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > attrs.len() {
            return Err(AegisError::Network("truncated STUN attribute value".into()));
        }
        let val = &attrs[offset..offset + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            return parse_stun_addr_attr(val, expected_tx_id, true);
        }
        if attr_type == STUN_ATTR_MAPPED_ADDRESS && mapped_fallback.is_none() {
            mapped_fallback = Some(parse_stun_addr_attr(val, expected_tx_id, false)?);
        }
        let padded_len = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded_len);
    }

    mapped_fallback.ok_or_else(|| {
        AegisError::Network("STUN response missing XOR-MAPPED-ADDRESS / MAPPED-ADDRESS".into())
    })
}

/// In-process RFC 5389 STUN reflector server for local tests and relay NAT reflection.
pub struct StunProbeServer {
    local_addr: SocketAddr,
    requests_served: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl StunProbeServer {
    pub async fn start(listen_addr: SocketAddr) -> AegisResult<Self> {
        let socket = UdpSocket::bind(listen_addr)
            .await
            .map_err(|e| AegisError::Network(format!("STUN bind {listen_addr} failed: {e}")))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| AegisError::Network(format!("STUN local_addr failed: {e}")))?;
        let requests_served = Arc::new(AtomicU64::new(0));
        let served_bg = Arc::clone(&requests_served);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    res = socket.recv_from(&mut buf) => {
                        let (n, src_addr) = match res {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        if let Ok(tx_id) = decode_stun_binding_request(&buf[..n]) {
                            let resp = encode_stun_binding_response(tx_id, src_addr);
                            if socket.send_to(&resp, src_addr).await.is_ok() {
                                served_bg.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            requests_served,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn requests_served(&self) -> u64 {
        self.requests_served.load(Ordering::Relaxed)
    }

    pub async fn shutdown(mut self) -> AegisResult<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
        Ok(())
    }
}

/// Sends a single RFC 5389 STUN Binding Request on `socket` and returns `(external_addr, rtt_ms)`.
pub async fn stun_probe_once(
    socket: &UdpSocket,
    stun_server: SocketAddr,
    timeout: Duration,
) -> AegisResult<(SocketAddr, f64)> {
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    let req = encode_stun_binding_request(tx_id);

    let start = Instant::now();
    socket
        .send_to(&req, stun_server)
        .await
        .map_err(|e| AegisError::Network(format!("STUN send_to {stun_server} failed: {e}")))?;

    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(AegisError::Timeout(format!(
                "STUN probe to {stun_server} timed out"
            )));
        }
        let rem = deadline - now;
        let (n, _) = tokio::time::timeout(rem, socket.recv_from(&mut buf))
            .await
            .map_err(|_| AegisError::Timeout(format!("STUN probe to {stun_server} timed out")))?
            .map_err(|e| AegisError::Network(format!("STUN recv_from failed: {e}")))?;

        if let Ok(ext_addr) = decode_stun_binding_response(&buf[..n], &tx_id) {
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
            return Ok((ext_addr, rtt_ms));
        }
    }
}

/// Probes NAT status against `stun_servers` from `local_bind`, computing `NatStatus`,
/// observed external `SocketAddr`, and measured `rtt_ms`.
pub async fn probe_nat_status(
    local_bind: SocketAddr,
    stun_servers: &[SocketAddr],
    timeout: Duration,
) -> NatProbeReport {
    if stun_servers.is_empty() {
        let status = if local_bind.ip().is_loopback() {
            NatStatus::DirectLoopback
        } else {
            NatStatus::Unknown
        };
        return NatProbeReport {
            status,
            local_addr: local_bind,
            external_addr: if local_bind.ip().is_loopback() {
                Some(local_bind)
            } else {
                None
            },
            rtt_ms: None,
            probes_succeeded: 0,
            probes_attempted: 0,
        };
    }

    let std_sock = match bind_reusable_udp_socket(local_bind) {
        Ok(s) => s,
        Err(_) => {
            return NatProbeReport {
                status: NatStatus::SymmetricOrBlockedRelayRequired,
                local_addr: local_bind,
                external_addr: None,
                rtt_ms: None,
                probes_succeeded: 0,
                probes_attempted: stun_servers.len(),
            };
        }
    };
    let bound_addr = std_sock.local_addr().unwrap_or(local_bind);
    let Ok(udp_sock) = UdpSocket::from_std(std_sock) else {
        return NatProbeReport {
            status: NatStatus::Unknown,
            local_addr: bound_addr,
            external_addr: None,
            rtt_ms: None,
            probes_succeeded: 0,
            probes_attempted: stun_servers.len(),
        };
    };

    let mut observed: Vec<(SocketAddr, f64)> = Vec::new();
    for &srv in stun_servers {
        if let Ok(res) = stun_probe_once(&udp_sock, srv, timeout).await {
            observed.push(res);
        }
    }

    if observed.is_empty() {
        return NatProbeReport {
            status: NatStatus::SymmetricOrBlockedRelayRequired,
            local_addr: bound_addr,
            external_addr: None,
            rtt_ms: None,
            probes_succeeded: 0,
            probes_attempted: stun_servers.len(),
        };
    }

    let first_ext = observed[0].0;
    let avg_rtt = observed.iter().map(|(_, r)| *r).sum::<f64>() / (observed.len() as f64);
    let all_same_mapping = observed.iter().all(|(a, _)| *a == first_ext);

    let status = if !all_same_mapping {
        NatStatus::SymmetricOrBlockedRelayRequired
    } else if first_ext.ip().is_loopback() {
        NatStatus::DirectLoopback
    } else if first_ext == bound_addr {
        NatStatus::PublicDirect
    } else {
        NatStatus::ConeNatHolePunchable
    };

    NatProbeReport {
        status,
        local_addr: bound_addr,
        external_addr: Some(first_ext),
        rtt_ms: Some(avg_rtt),
        probes_succeeded: observed.len(),
        probes_attempted: stun_servers.len(),
    }
}

/// Sends coordinated `AEGIS_PUNCH_V1` UDP hole-punching probes on a reusable UDP socket
/// and returns the same bound `std::net::UdpSocket` ready for `QuicTransferNode::start_on_socket`
/// or a client `quinn::Endpoint`.
pub async fn punch_udp_socket(
    local_bind: SocketAddr,
    our_node_id: &NodeId,
    peer_addr: SocketAddr,
    rounds: usize,
    interval: Duration,
) -> AegisResult<std::net::UdpSocket> {
    let std_sock = bind_reusable_udp_socket(local_bind)?;
    let tokio_sock = UdpSocket::from_std(std_sock)
        .map_err(|e| AegisError::Network(format!("tokio UdpSocket::from_std failed: {e}")))?;

    RendezvousClient::send_hole_punch(&tokio_sock, our_node_id, peer_addr, rounds, interval)
        .await?;

    // Drain any immediate incoming AEGIS_PUNCH_V1 probes already queued on the punched socket
    let mut drain_buf = [0u8; 256];
    for _ in 0..4 {
        match tokio::time::timeout(
            Duration::from_millis(5),
            tokio_sock.recv_from(&mut drain_buf),
        )
        .await
        {
            Ok(Ok((n, _))) if decode_punch_packet(&drain_buf[..n]).is_some() => continue,
            _ => break,
        }
    }

    let std_out = tokio_sock
        .into_std()
        .map_err(|e| AegisError::Network(format!("UdpSocket::into_std failed: {e}")))?;
    std_out
        .set_nonblocking(true)
        .map_err(|e| AegisError::Network(format!("set_nonblocking failed: {e}")))?;
    Ok(std_out)
}

/// Active transport established by [`establish_direct_or_hole_punch`].
pub enum EstablishedTransport {
    Quic {
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        peer_identity: VerifiedPeerCertIdentity,
    },
    RelayFallback {
        relay_endpoint: String,
    },
}

/// Coordinates STUN NAT probing, optional `AEGIS_PUNCH_V1` UDP hole-punching, mutual-TLS 1.3
/// QUIC handshake with real RTT measurement, and automatic fallback to Blind Relay Circuit v2.
#[allow(clippy::too_many_arguments)]
pub async fn establish_direct_or_hole_punch(
    mode: NatTraversalMode,
    local_bind: SocketAddr,
    profile: &SecretKeyProfile,
    peer_addr: Option<SocketAddr>,
    expected_peer_node_id: Option<NodeId>,
    stun_servers: &[SocketAddr],
    relay_endpoints: &[String],
    hole_punch: bool,
    connect_timeout: Duration,
) -> AegisResult<(EstablishedTransport, ConnectionTelemetry)> {
    let stun_timeout = connect_timeout.min(Duration::from_millis(600));
    let nat_report = if mode == NatTraversalMode::RelayOnly {
        NatProbeReport {
            status: if local_bind.ip().is_loopback() {
                NatStatus::DirectLoopback
            } else {
                NatStatus::Unknown
            },
            local_addr: local_bind,
            external_addr: None,
            rtt_ms: None,
            probes_succeeded: 0,
            probes_attempted: 0,
        }
    } else {
        probe_nat_status(local_bind, stun_servers, stun_timeout).await
    };

    if mode == NatTraversalMode::RelayOnly {
        let relay = relay_endpoints.first().cloned().ok_or_else(|| {
            AegisError::Relay(
                "NatTraversalMode::RelayOnly requires at least one relay endpoint".into(),
            )
        })?;
        let telemetry = ConnectionTelemetry {
            nat_status: nat_report.status,
            transport_path: TransportPath::BlindRelayCircuitV2,
            rtt_ms: nat_report.rtt_ms.unwrap_or(0.0),
            local_addr: local_bind,
            remote_endpoint: relay.clone(),
            relay_endpoint: Some(relay.clone()),
        };
        return Ok((
            EstablishedTransport::RelayFallback {
                relay_endpoint: relay,
            },
            telemetry,
        ));
    }

    let last_err: Option<AegisError>;

    if let Some(target_addr) = peer_addr {
        let should_punch = hole_punch || nat_report.status == NatStatus::ConeNatHolePunchable;
        let std_sock = if should_punch {
            let my_id = profile.public_bundle.node_id();
            punch_udp_socket(
                local_bind,
                &my_id,
                target_addr,
                2,
                Duration::from_millis(10),
            )
            .await?
        } else {
            bind_reusable_udp_socket(local_bind)?
        };
        let bound_local = std_sock.local_addr().unwrap_or(local_bind);

        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| AegisError::Network(format!("quinn client endpoint init error: {e}")))?;

        let client_config = build_quinn_client_config(profile, expected_peer_node_id)?;
        let handshake_start = Instant::now();
        match endpoint.connect_with(client_config, target_addr, AEGIS_DISCOVERY_SNI) {
            Ok(connecting) => match tokio::time::timeout(connect_timeout, connecting).await {
                Ok(Ok(conn)) => {
                    let rtt_ms = handshake_start.elapsed().as_secs_f64() * 1000.0;
                    let peer_identity = extract_peer_identity(&conn)?;
                    let transport_path = if should_punch {
                        TransportPath::HolePunchedQuic
                    } else {
                        TransportPath::DirectQuic
                    };
                    let telemetry = ConnectionTelemetry {
                        nat_status: nat_report.status,
                        transport_path,
                        rtt_ms,
                        local_addr: bound_local,
                        remote_endpoint: target_addr.to_string(),
                        relay_endpoint: None,
                    };
                    return Ok((
                        EstablishedTransport::Quic {
                            endpoint,
                            connection: conn,
                            peer_identity,
                        },
                        telemetry,
                    ));
                }
                Ok(Err(e)) => {
                    last_err = Some(AegisError::Network(format!(
                        "QUIC handshake to {target_addr} failed: {e}"
                    )));
                }
                Err(_) => {
                    last_err = Some(AegisError::Timeout(format!(
                        "QUIC direct/hole-punch connect to {target_addr} timed out"
                    )));
                }
            },
            Err(e) => {
                last_err = Some(AegisError::Network(format!(
                    "QUIC connect_with {target_addr} failed: {e}"
                )));
            }
        }
    } else {
        last_err = Some(AegisError::Network(
            "no direct peer address available for QUIC dial".into(),
        ));
    }

    match mode {
        NatTraversalMode::Direct => Err(last_err.unwrap_or_else(|| {
            AegisError::Network("Direct QUIC connection failed (fallback disabled)".into())
        })),
        NatTraversalMode::Auto => {
            if let Some(relay) = relay_endpoints.first().cloned() {
                let telemetry = ConnectionTelemetry {
                    nat_status: nat_report.status,
                    transport_path: TransportPath::BlindRelayCircuitV2,
                    rtt_ms: nat_report.rtt_ms.unwrap_or(0.0),
                    local_addr: nat_report.local_addr,
                    remote_endpoint: relay.clone(),
                    relay_endpoint: Some(relay.clone()),
                };
                Ok((
                    EstablishedTransport::RelayFallback {
                        relay_endpoint: relay,
                    },
                    telemetry,
                ))
            } else {
                Err(last_err.unwrap_or_else(|| {
                    AegisError::Network(
                        "Direct QUIC failed and no Blind Relay Circuit v2 endpoint configured"
                            .into(),
                    )
                }))
            }
        }
        NatTraversalMode::RelayOnly => unreachable!(),
    }
}

/// Typed E2E encrypted Circuit v2 envelope carrying ciphertext already encrypted under
/// AegisTransit's Hybrid PQ KEM (`X25519 + ML-KEM-768`) + `ChaCha20-Poly1305` / FairSwap layer.
///
/// Binds `session_id`, `sender_node_id`, `receiver_node_id`, `seq`, and `nonce` with a keyed
/// BLAKE3 authentication tag derived from `k_env`, guaranteeing blind relays see only opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCircuitEnvelope {
    pub version: u8,
    pub session_id: SessionId,
    pub sender_node_id: NodeId,
    pub receiver_node_id: NodeId,
    pub seq: u64,
    pub nonce: [u8; 12],
    pub kem_ciphertext: Option<HybridKemCiphertext>,
    pub ciphertext: Vec<u8>,
    pub aad_mac: [u8; 32],
}

impl Drop for EncryptedCircuitEnvelope {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
        self.aad_mac.zeroize();
        self.nonce.zeroize();
    }
}

impl EncryptedCircuitEnvelope {
    #[allow(clippy::too_many_arguments)]
    fn compute_mac(
        k_env: &[u8; 32],
        version: u8,
        session_id: &SessionId,
        sender_node_id: &NodeId,
        receiver_node_id: &NodeId,
        seq: u64,
        nonce: &[u8; 12],
        kem_ciphertext: Option<&HybridKemCiphertext>,
        ciphertext: &[u8],
    ) -> [u8; 32] {
        let mac_key = blake3::derive_key("AEGIS_CIRCUIT_E2E_MAC_V2", k_env);
        let mut h = blake3::Hasher::new_keyed(&mac_key);
        h.update(b"AEGIS_CIRCUIT_ENVELOPE_V2");
        h.update(&[version]);
        h.update(&session_id.0);
        h.update(&sender_node_id.0);
        h.update(&receiver_node_id.0);
        h.update(&seq.to_be_bytes());
        h.update(nonce);
        match kem_ciphertext {
            Some(ct) => {
                h.update(&[1]);
                h.update(&ct.ephemeral_x25519_pub);
                h.update(&(ct.ml_kem_768_ct.len() as u32).to_be_bytes());
                h.update(&ct.ml_kem_768_ct);
            }
            None => {
                h.update(&[0]);
            }
        }
        h.update(&(ciphertext.len() as u64).to_be_bytes());
        h.update(ciphertext);
        *h.finalize().as_bytes()
    }

    /// Wraps an E2E-encrypted payload (`ChaCha20-Poly1305` / FairSwap ciphertext) and binds
    /// session AAD + sender/receiver `NodeId`s under `k_env`.
    pub fn wrap_e2e_ciphertext(
        session_id: SessionId,
        sender_node_id: NodeId,
        receiver_node_id: NodeId,
        seq: u64,
        kem_ciphertext: Option<HybridKemCiphertext>,
        ciphertext: Vec<u8>,
        k_env: &[u8; 32],
    ) -> AegisResult<Self> {
        if ciphertext.is_empty() {
            return Err(AegisError::Crypto(
                "EncryptedCircuitEnvelope cannot wrap empty ciphertext".into(),
            ));
        }
        if let Some(ref ct) = kem_ciphertext {
            if ct.ephemeral_x25519_pub == [0u8; 32] {
                return Err(AegisError::Crypto(
                    "invalid all-zero ephemeral X25519 key in HybridKemCiphertext".into(),
                ));
            }
            if ct.ml_kem_768_ct.len() != ML_KEM_768_CT_BYTES {
                return Err(AegisError::Crypto(format!(
                    "invalid ML-KEM-768 ciphertext length {}, expected {ML_KEM_768_CT_BYTES}",
                    ct.ml_kem_768_ct.len()
                )));
            }
        }
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad_mac = Self::compute_mac(
            k_env,
            CIRCUIT_ENVELOPE_VERSION,
            &session_id,
            &sender_node_id,
            &receiver_node_id,
            seq,
            &nonce,
            kem_ciphertext.as_ref(),
            &ciphertext,
        );
        Ok(Self {
            version: CIRCUIT_ENVELOPE_VERSION,
            session_id,
            sender_node_id,
            receiver_node_id,
            seq,
            nonce,
            kem_ciphertext,
            ciphertext,
            aad_mac,
        })
    }

    /// Verifies session AAD, `NodeId` bindings, and keyed MAC under `k_env`, returning the E2E ciphertext slice.
    pub fn verify_and_unwrap(
        &self,
        expected_session_id: &SessionId,
        expected_sender: &NodeId,
        expected_receiver: &NodeId,
        k_env: &[u8; 32],
    ) -> AegisResult<&[u8]> {
        if self.version != CIRCUIT_ENVELOPE_VERSION {
            return Err(AegisError::Crypto(format!(
                "unsupported EncryptedCircuitEnvelope version {}",
                self.version
            )));
        }
        if &self.session_id != expected_session_id {
            return Err(AegisError::Crypto(
                "EncryptedCircuitEnvelope session_id mismatch".into(),
            ));
        }
        if &self.sender_node_id != expected_sender || &self.receiver_node_id != expected_receiver {
            return Err(AegisError::Crypto(
                "EncryptedCircuitEnvelope NodeId binding mismatch".into(),
            ));
        }
        let expected_mac = Self::compute_mac(
            k_env,
            self.version,
            &self.session_id,
            &self.sender_node_id,
            &self.receiver_node_id,
            self.seq,
            &self.nonce,
            self.kem_ciphertext.as_ref(),
            &self.ciphertext,
        );
        let mut diff = 0u8;
        for (a, b) in self.aad_mac.iter().zip(expected_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(AegisError::Crypto(
                "EncryptedCircuitEnvelope AAD MAC verification failed".into(),
            ));
        }
        Ok(&self.ciphertext)
    }

    pub fn to_bytes(&self) -> AegisResult<Vec<u8>> {
        bincode::serialize(self)
            .map_err(|e| AegisError::Serialization(format!("circuit envelope encode error: {e}")))
    }

    pub fn from_bytes(bytes: &[u8]) -> AegisResult<Self> {
        bincode::deserialize(bytes)
            .map_err(|e| AegisError::Serialization(format!("circuit envelope decode error: {e}")))
    }
}

/// Convenience helper checking whether `encode_punch_packet` / `decode_punch_packet` round-trips.
pub fn build_punch_probe(sender_node_id: &NodeId) -> [u8; crate::discovery::PUNCH_PACKET_LEN] {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    encode_punch_packet(sender_node_id, nonce)
}
