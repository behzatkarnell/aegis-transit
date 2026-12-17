//! Blind Relay Circuit v2: RAM-only opaque E2E frame forwarding, TTL/idle reaper,
//! immediate zeroize on close, and multi-relay automatic failover.

use aegis_crypto::{sign_ed25519, verify_ed25519};
use aegis_types::{AegisError, AegisResult, NodeId, SecretKeyProfile, SessionId};
use dashmap::DashMap;
use parking_lot::Mutex;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use zeroize::Zeroize;

/// Default maximum buffered opaque frames per direction per circuit.
pub const DEFAULT_MAX_CIRCUIT_FRAMES: usize = 1024;
/// Default maximum relayed bytes per circuit (64 MiB).
pub const DEFAULT_MAX_CIRCUIT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum single opaque frame payload size (16 MiB).
pub const MAX_CIRCUIT_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum long-poll wait supported by `GET /v1/circuit/:circuit_id/recv`.
pub const MAX_CIRCUIT_WAIT_MS: u64 = 5_000;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn node_id_from_ed25519(ed25519_pub: &[u8; 32]) -> NodeId {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_NODE_ID_V1");
    h.update(ed25519_pub);
    NodeId(*h.finalize().as_bytes())
}

/// Derives a deterministic 128-bit hex `circuit_id` from a `SessionId` for cross-relay failover.
pub fn derive_circuit_id(session_id: &SessionId) -> String {
    let derived = blake3::derive_key("AEGIS_CIRCUIT_ID_V2", &session_id.0);
    hex::encode(&derived[..16])
}

/// Endpoint role within a bidirectional Blind Relay Circuit v2.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CircuitRole {
    Sender,
    Receiver,
}

/// Signed request sent to `POST /v1/circuit/reserve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitReserveRequest {
    pub session_id: SessionId,
    pub host_node_id: NodeId,
    pub host_ed25519_pub: [u8; 32],
    pub peer_node_id: Option<NodeId>,
    pub ttl_secs: Option<u64>,
    pub max_bytes: Option<u64>,
    pub circuit_id: Option<String>,
    pub timestamp_unix: u64,
    pub signature: Vec<u8>,
}

impl CircuitReserveRequest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"AEGIS_CIRCUIT_RESERVE_V2");
        out.extend_from_slice(&self.session_id.0);
        out.extend_from_slice(&self.host_node_id.0);
        match self.peer_node_id {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.0);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.ttl_secs.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&self.max_bytes.unwrap_or(0).to_be_bytes());
        match self.circuit_id {
            Some(ref cid) => {
                out.push(1);
                out.extend_from_slice(cid.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out
    }

    pub fn signed(
        profile: &SecretKeyProfile,
        session_id: SessionId,
        peer_node_id: Option<NodeId>,
        ttl_secs: Option<u64>,
        max_bytes: Option<u64>,
        circuit_id: Option<String>,
    ) -> Self {
        let mut req = Self {
            session_id,
            host_node_id: profile.public_bundle.node_id(),
            host_ed25519_pub: profile.public_bundle.ed25519_pub,
            peer_node_id,
            ttl_secs,
            max_bytes,
            circuit_id,
            timestamp_unix: now_unix(),
            signature: Vec::new(),
        };
        let sig = sign_ed25519(&profile.ed25519_seed, &req.signing_bytes());
        req.signature = sig.to_vec();
        req
    }

    pub fn verify(&self) -> AegisResult<()> {
        if node_id_from_ed25519(&self.host_ed25519_pub) != self.host_node_id {
            return Err(AegisError::Crypto(
                "circuit reserve host_node_id does not match host_ed25519_pub".into(),
            ));
        }
        verify_ed25519(
            &self.host_ed25519_pub,
            &self.signing_bytes(),
            &self.signature,
        )
    }
}

/// Reservation receipt issued by `POST /v1/circuit/reserve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitReservation {
    pub circuit_id: String,
    pub relay_id: NodeId,
    pub host_node_id: NodeId,
    pub expires_at_unix: u64,
    pub max_bytes: u64,
}

/// Signed opaque frame submission sent to `POST /v1/circuit/:circuit_id/send`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitSendRequest {
    pub sender_role: CircuitRole,
    pub author_node_id: NodeId,
    pub author_ed25519_pub: [u8; 32],
    pub seq: u64,
    /// Opaque E2E-encrypted bytes (Hybrid PQ + ChaCha20-Poly1305 / FairSwap). Relay cannot decrypt.
    pub opaque_frame: Vec<u8>,
    pub signature: Vec<u8>,
}

impl CircuitSendRequest {
    pub fn signing_bytes(&self, circuit_id: &str) -> Vec<u8> {
        let frame_hash = *blake3::hash(&self.opaque_frame).as_bytes();
        let mut out = Vec::with_capacity(128 + circuit_id.len());
        out.extend_from_slice(b"AEGIS_CIRCUIT_SEND_V2");
        out.extend_from_slice(circuit_id.as_bytes());
        out.push(match self.sender_role {
            CircuitRole::Sender => 1,
            CircuitRole::Receiver => 2,
        });
        out.extend_from_slice(&self.author_node_id.0);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&frame_hash);
        out
    }

    pub fn signed(
        circuit_id: &str,
        sender_role: CircuitRole,
        profile: &SecretKeyProfile,
        seq: u64,
        opaque_frame: Vec<u8>,
    ) -> Self {
        let mut req = Self {
            sender_role,
            author_node_id: profile.public_bundle.node_id(),
            author_ed25519_pub: profile.public_bundle.ed25519_pub,
            seq,
            opaque_frame,
            signature: Vec::new(),
        };
        let sig = sign_ed25519(&profile.ed25519_seed, &req.signing_bytes(circuit_id));
        req.signature = sig.to_vec();
        req
    }

    pub fn verify(&self, circuit_id: &str) -> AegisResult<()> {
        if node_id_from_ed25519(&self.author_ed25519_pub) != self.author_node_id {
            return Err(AegisError::Crypto(
                "circuit send author_node_id does not match author_ed25519_pub".into(),
            ));
        }
        verify_ed25519(
            &self.author_ed25519_pub,
            &self.signing_bytes(circuit_id),
            &self.signature,
        )
    }
}

/// Response returned by `POST /v1/circuit/:circuit_id/send`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitSendResponse {
    pub circuit_id: String,
    pub seq: u64,
    pub queued_for: CircuitRole,
    pub buffered_frames: usize,
    pub bytes_relayed: u64,
}

/// Single opaque E2E-encrypted frame returned by `GET /v1/circuit/:circuit_id/recv`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitFrame {
    pub seq: u64,
    pub from_role: CircuitRole,
    pub author_node_id: NodeId,
    pub received_at_unix: u64,
    pub opaque_frame: Vec<u8>,
}

/// Response returned by `GET /v1/circuit/:circuit_id/recv`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitRecvResponse {
    pub circuit_id: String,
    pub role: CircuitRole,
    pub frames: Vec<CircuitFrame>,
    pub remaining_bytes: u64,
}

/// Signed request sent to `POST /v1/circuit/:circuit_id/close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitCloseRequest {
    pub requester_node_id: NodeId,
    pub requester_ed25519_pub: [u8; 32],
    pub timestamp_unix: u64,
    pub signature: Vec<u8>,
}

impl CircuitCloseRequest {
    pub fn signing_bytes(&self, circuit_id: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + circuit_id.len());
        out.extend_from_slice(b"AEGIS_CIRCUIT_CLOSE_V2");
        out.extend_from_slice(circuit_id.as_bytes());
        out.extend_from_slice(&self.requester_node_id.0);
        out.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        out
    }

    pub fn signed(circuit_id: &str, profile: &SecretKeyProfile) -> Self {
        let mut req = Self {
            requester_node_id: profile.public_bundle.node_id(),
            requester_ed25519_pub: profile.public_bundle.ed25519_pub,
            timestamp_unix: now_unix(),
            signature: Vec::new(),
        };
        let sig = sign_ed25519(&profile.ed25519_seed, &req.signing_bytes(circuit_id));
        req.signature = sig.to_vec();
        req
    }

    pub fn verify(&self, circuit_id: &str) -> AegisResult<()> {
        if node_id_from_ed25519(&self.requester_ed25519_pub) != self.requester_node_id {
            return Err(AegisError::Crypto(
                "circuit close requester_node_id does not match key".into(),
            ));
        }
        verify_ed25519(
            &self.requester_ed25519_pub,
            &self.signing_bytes(circuit_id),
            &self.signature,
        )
    }
}

/// Response returned by `POST /v1/circuit/:circuit_id/close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitCloseResponse {
    pub closed: bool,
    pub circuit_id: String,
    pub zeroized_frames: usize,
    pub zeroized_bytes: u64,
}

struct CircuitInner {
    host_node_id: NodeId,
    peer_node_id: Option<NodeId>,
    expires_at_unix: u64,
    last_activity_unix: u64,
    max_bytes: u64,
    bytes_relayed: u64,
    to_sender: VecDeque<CircuitFrame>,
    to_receiver: VecDeque<CircuitFrame>,
}

impl CircuitInner {
    fn zeroize_all_queues(&mut self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for mut f in self.to_sender.drain(..) {
            count += 1;
            bytes = bytes.saturating_add(f.opaque_frame.len() as u64);
            f.opaque_frame.zeroize();
        }
        for mut f in self.to_receiver.drain(..) {
            count += 1;
            bytes = bytes.saturating_add(f.opaque_frame.len() as u64);
            f.opaque_frame.zeroize();
        }
        (count, bytes)
    }
}

struct CircuitEntry {
    inner: Mutex<CircuitInner>,
    notify_sender: Arc<Notify>,
    notify_receiver: Arc<Notify>,
}

/// RAM-only Blind Relay Circuit v2 hub embedded inside `RelayAppState`.
pub struct CircuitRelayHub {
    relay_id: NodeId,
    default_ttl_secs: u64,
    default_max_bytes: u64,
    max_frames_per_queue: usize,
    idle_timeout_secs: u64,
    circuits: DashMap<String, Arc<CircuitEntry>>,
    total_zeroized_bytes: AtomicU64,
}

impl CircuitRelayHub {
    pub fn new(
        relay_id: NodeId,
        default_ttl_secs: u64,
        default_max_bytes: u64,
        max_frames_per_queue: usize,
    ) -> Self {
        Self {
            relay_id,
            default_ttl_secs: default_ttl_secs.max(10),
            default_max_bytes: default_max_bytes.max(1024),
            max_frames_per_queue: max_frames_per_queue.max(8),
            idle_timeout_secs: default_ttl_secs.clamp(30, 3600),
            circuits: DashMap::new(),
            total_zeroized_bytes: AtomicU64::new(0),
        }
    }

    /// Reserves a RAM-only Blind Relay Circuit v2 mailbox pair (`Sender <-> Receiver`).
    pub fn reserve(&self, req: CircuitReserveRequest) -> AegisResult<CircuitReservation> {
        req.verify()?;
        let now = now_unix();
        let ttl = req
            .ttl_secs
            .unwrap_or(self.default_ttl_secs)
            .clamp(5, self.default_ttl_secs.max(60));
        let max_bytes = req
            .max_bytes
            .unwrap_or(self.default_max_bytes)
            .clamp(1024, self.default_max_bytes.max(64 * 1024 * 1024));
        let circuit_id = match req.circuit_id {
            Some(cid) if !cid.trim().is_empty() && cid.len() <= 128 => cid.trim().to_string(),
            Some(_) => {
                return Err(AegisError::Relay("invalid circuit_id".into()));
            }
            None => derive_circuit_id(&req.session_id),
        };

        if let Some(existing) = self.circuits.get(&circuit_id) {
            let mut inner = existing.inner.lock();
            if inner.expires_at_unix > now {
                let authorized = inner.host_node_id == req.host_node_id
                    || inner.peer_node_id == Some(req.host_node_id);
                if !authorized {
                    return Err(AegisError::Relay(format!(
                        "conflict: circuit {circuit_id} already reserved by another node"
                    )));
                }
                inner.last_activity_unix = now;
                return Ok(CircuitReservation {
                    circuit_id,
                    relay_id: self.relay_id,
                    host_node_id: inner.host_node_id,
                    expires_at_unix: inner.expires_at_unix,
                    max_bytes: inner.max_bytes,
                });
            }
        }

        let expires_at_unix = now.saturating_add(ttl);
        let entry = Arc::new(CircuitEntry {
            inner: Mutex::new(CircuitInner {
                host_node_id: req.host_node_id,
                peer_node_id: req.peer_node_id,
                expires_at_unix,
                last_activity_unix: now,
                max_bytes,
                bytes_relayed: 0,
                to_sender: VecDeque::new(),
                to_receiver: VecDeque::new(),
            }),
            notify_sender: Arc::new(Notify::new()),
            notify_receiver: Arc::new(Notify::new()),
        });
        self.circuits.insert(circuit_id.clone(), entry);

        Ok(CircuitReservation {
            circuit_id,
            relay_id: self.relay_id,
            host_node_id: req.host_node_id,
            expires_at_unix,
            max_bytes,
        })
    }

    /// Pushes an authenticated opaque E2E-encrypted frame into the peer's RAM queue.
    pub fn send_frame(
        &self,
        circuit_id: &str,
        req: CircuitSendRequest,
    ) -> AegisResult<CircuitSendResponse> {
        req.verify(circuit_id)?;
        if req.opaque_frame.is_empty() {
            return Err(AegisError::Relay("cannot relay empty opaque frame".into()));
        }
        if req.opaque_frame.len() > MAX_CIRCUIT_FRAME_BYTES {
            return Err(AegisError::Relay(format!(
                "opaque frame exceeds max {} bytes",
                MAX_CIRCUIT_FRAME_BYTES
            )));
        }

        let entry = self
            .circuits
            .get(circuit_id)
            .map(|e| Arc::clone(&*e))
            .ok_or_else(|| AegisError::Relay(format!("circuit {circuit_id} not found")))?;

        let now = now_unix();
        let (queued_for, buffered_frames, bytes_relayed, notify) = {
            let mut inner = entry.inner.lock();
            if now >= inner.expires_at_unix {
                let (_, zeroed) = inner.zeroize_all_queues();
                drop(inner);
                self.circuits.remove(circuit_id);
                self.total_zeroized_bytes
                    .fetch_add(zeroed, Ordering::Relaxed);
                return Err(AegisError::Relay(format!("circuit {circuit_id} expired")));
            }

            let authorized = match req.sender_role {
                CircuitRole::Sender => {
                    req.author_node_id == inner.host_node_id
                        || inner.peer_node_id == Some(req.author_node_id)
                }
                CircuitRole::Receiver => match inner.peer_node_id {
                    Some(peer) => {
                        req.author_node_id == peer || req.author_node_id == inner.host_node_id
                    }
                    None => {
                        inner.peer_node_id = Some(req.author_node_id);
                        true
                    }
                },
            };
            if !authorized {
                return Err(AegisError::Crypto(
                    "unauthorized author_node_id for circuit role".into(),
                ));
            }

            let next_bytes = inner
                .bytes_relayed
                .saturating_add(req.opaque_frame.len() as u64);
            if next_bytes > inner.max_bytes {
                return Err(AegisError::Relay(format!(
                    "circuit {circuit_id} capacity exceeded ({} > {})",
                    next_bytes, inner.max_bytes
                )));
            }

            let frame = CircuitFrame {
                seq: req.seq,
                from_role: req.sender_role,
                author_node_id: req.author_node_id,
                received_at_unix: now,
                opaque_frame: req.opaque_frame,
            };

            let (target_queue, queued_for, notify) = match req.sender_role {
                CircuitRole::Sender => (
                    &mut inner.to_receiver,
                    CircuitRole::Receiver,
                    Arc::clone(&entry.notify_receiver),
                ),
                CircuitRole::Receiver => (
                    &mut inner.to_sender,
                    CircuitRole::Sender,
                    Arc::clone(&entry.notify_sender),
                ),
            };

            if target_queue.len() >= self.max_frames_per_queue {
                return Err(AegisError::Relay(format!(
                    "circuit {circuit_id} queue capacity reached ({})",
                    self.max_frames_per_queue
                )));
            }

            target_queue.push_back(frame);
            let buffered_frames = target_queue.len();
            inner.bytes_relayed = next_bytes;
            inner.last_activity_unix = now;
            (queued_for, buffered_frames, inner.bytes_relayed, notify)
        };

        notify.notify_one();

        Ok(CircuitSendResponse {
            circuit_id: circuit_id.to_string(),
            seq: req.seq,
            queued_for,
            buffered_frames,
            bytes_relayed,
        })
    }

    /// Drains queued opaque frames addressed to `role`, waiting up to `wait_ms` if empty.
    pub async fn recv_frames(
        &self,
        circuit_id: &str,
        role: CircuitRole,
        wait_ms: u64,
    ) -> AegisResult<CircuitRecvResponse> {
        let entry = self
            .circuits
            .get(circuit_id)
            .map(|e| Arc::clone(&*e))
            .ok_or_else(|| AegisError::Relay(format!("circuit {circuit_id} not found")))?;

        let clamped_wait = wait_ms.min(MAX_CIRCUIT_WAIT_MS);
        let notify = match role {
            CircuitRole::Sender => Arc::clone(&entry.notify_sender),
            CircuitRole::Receiver => Arc::clone(&entry.notify_receiver),
        };

        let try_drain = |entry: &CircuitEntry| -> AegisResult<(Vec<CircuitFrame>, u64)> {
            let now = now_unix();
            let mut inner = entry.inner.lock();
            if now >= inner.expires_at_unix {
                let (_, zeroed) = inner.zeroize_all_queues();
                drop(inner);
                self.circuits.remove(circuit_id);
                self.total_zeroized_bytes
                    .fetch_add(zeroed, Ordering::Relaxed);
                return Err(AegisError::Relay(format!("circuit {circuit_id} expired")));
            }
            let queue = match role {
                CircuitRole::Sender => &mut inner.to_sender,
                CircuitRole::Receiver => &mut inner.to_receiver,
            };
            let frames: Vec<CircuitFrame> = queue.drain(..).collect();
            inner.last_activity_unix = now;
            let remaining = inner.max_bytes.saturating_sub(inner.bytes_relayed);
            Ok((frames, remaining))
        };

        let (mut frames, mut remaining) = try_drain(&entry)?;
        if frames.is_empty() && clamped_wait > 0 {
            let _ =
                tokio::time::timeout(Duration::from_millis(clamped_wait), notify.notified()).await;
            if self.circuits.contains_key(circuit_id) {
                let drained = try_drain(&entry)?;
                frames = drained.0;
                remaining = drained.1;
            }
        }

        Ok(CircuitRecvResponse {
            circuit_id: circuit_id.to_string(),
            role,
            frames,
            remaining_bytes: remaining,
        })
    }

    /// Immediately zeroizes all queued opaque frame buffers in RAM and removes the circuit.
    pub fn close_circuit(
        &self,
        circuit_id: &str,
        req: CircuitCloseRequest,
    ) -> AegisResult<CircuitCloseResponse> {
        req.verify(circuit_id)?;
        let Some((_, entry)) = self.circuits.remove(circuit_id) else {
            return Err(AegisError::Relay(format!("circuit {circuit_id} not found")));
        };
        let mut inner = entry.inner.lock();
        let authorized = req.requester_node_id == inner.host_node_id
            || inner.peer_node_id == Some(req.requester_node_id);
        if !authorized {
            drop(inner);
            self.circuits.insert(circuit_id.to_string(), entry);
            return Err(AegisError::Crypto(
                "unauthorized node attempted to close circuit".into(),
            ));
        }
        let (zeroized_frames, zeroized_bytes) = inner.zeroize_all_queues();
        self.total_zeroized_bytes
            .fetch_add(zeroized_bytes, Ordering::Relaxed);
        Ok(CircuitCloseResponse {
            closed: true,
            circuit_id: circuit_id.to_string(),
            zeroized_frames,
            zeroized_bytes,
        })
    }

    /// Zeroizes and removes expired or idle circuits from RAM.
    pub fn sweep_expired(&self) -> (usize, u64) {
        let now = now_unix();
        let mut expired_keys = Vec::new();
        for item in self.circuits.iter() {
            let inner = item.value().inner.lock();
            let expired = now >= inner.expires_at_unix;
            let idle = now.saturating_sub(inner.last_activity_unix) > self.idle_timeout_secs;
            if expired || idle {
                expired_keys.push(item.key().clone());
            }
        }
        let mut removed = 0usize;
        let mut zeroized_total = 0u64;
        for key in expired_keys {
            if let Some((_, entry)) = self.circuits.remove(&key) {
                let mut inner = entry.inner.lock();
                let (_, z) = inner.zeroize_all_queues();
                zeroized_total = zeroized_total.saturating_add(z);
                removed += 1;
            }
        }
        if zeroized_total > 0 {
            self.total_zeroized_bytes
                .fetch_add(zeroized_total, Ordering::Relaxed);
        }
        (removed, zeroized_total)
    }

    pub fn active_circuits_count(&self) -> usize {
        self.circuits.len()
    }

    pub fn total_zeroized_bytes(&self) -> u64 {
        self.total_zeroized_bytes.load(Ordering::Relaxed)
    }

    /// Read-only inspection of currently queued opaque frame bytes (for zero-knowledge relay audits).
    pub fn inspect_queued_opaque_frames(
        &self,
        circuit_id: &str,
        role: CircuitRole,
    ) -> Option<Vec<Vec<u8>>> {
        let entry = self.circuits.get(circuit_id)?;
        let inner = entry.inner.lock();
        let q = match role {
            CircuitRole::Sender => &inner.to_sender,
            CircuitRole::Receiver => &inner.to_receiver,
        };
        Some(q.iter().map(|f| f.opaque_frame.clone()).collect())
    }
}

/// Single-relay HTTP client for Blind Relay Circuit v2.
#[derive(Clone)]
pub struct BlindCircuitClient {
    base_url: String,
    http: reqwest::Client,
}

/// Alias matching circuit relay client naming.
pub type CircuitRelayClient = BlindCircuitClient;

impl BlindCircuitClient {
    pub fn new(base_url: impl Into<String>) -> AegisResult<Self> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15));
        if base.contains("://127.0.0.1")
            || base.contains("://localhost")
            || base.contains("://[::1]")
        {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| AegisError::Relay(format!("circuit reqwest client build error: {e}")))?;
        Ok(Self {
            base_url: base,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn decode_error(resp: reqwest::Response) -> AegisError {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED {
            AegisError::Crypto(format!("circuit relay rejected ({status}): {text}"))
        } else if status == StatusCode::NOT_FOUND {
            AegisError::Relay(format!("not found ({status}): {text}"))
        } else {
            AegisError::Relay(format!("circuit relay error ({status}): {text}"))
        }
    }

    pub async fn reserve_circuit(
        &self,
        profile: &SecretKeyProfile,
        session_id: SessionId,
        peer_node_id: Option<NodeId>,
        ttl_secs: Option<u64>,
        max_bytes: Option<u64>,
        circuit_id: Option<String>,
    ) -> AegisResult<CircuitReservation> {
        let req = CircuitReserveRequest::signed(
            profile,
            session_id,
            peer_node_id,
            ttl_secs,
            max_bytes,
            circuit_id,
        );
        let url = format!("{}/v1/circuit/reserve", self.base_url);
        let body = bincode::serialize(&req)
            .map_err(|e| AegisError::Serialization(format!("circuit reserve encode error: {e}")))?;
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("POST {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<CircuitReservation>()
            .await
            .map_err(|e| AegisError::Serialization(format!("circuit reserve decode error: {e}")))
    }

    pub async fn send_frame(
        &self,
        circuit_id: &str,
        sender_role: CircuitRole,
        profile: &SecretKeyProfile,
        seq: u64,
        opaque_frame: Vec<u8>,
    ) -> AegisResult<CircuitSendResponse> {
        let req = CircuitSendRequest::signed(circuit_id, sender_role, profile, seq, opaque_frame);
        let url = format!("{}/v1/circuit/{}/send", self.base_url, circuit_id);
        let body = bincode::serialize(&req)
            .map_err(|e| AegisError::Serialization(format!("circuit send encode error: {e}")))?;
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("POST {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<CircuitSendResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("circuit send decode error: {e}")))
    }

    pub async fn recv_frames(
        &self,
        circuit_id: &str,
        role: CircuitRole,
        wait_ms: Option<u64>,
    ) -> AegisResult<CircuitRecvResponse> {
        let role_str = match role {
            CircuitRole::Sender => "sender",
            CircuitRole::Receiver => "receiver",
        };
        let url = match wait_ms {
            Some(ms) => format!(
                "{}/v1/circuit/{}/recv?role={role_str}&wait_ms={ms}",
                self.base_url, circuit_id
            ),
            None => format!(
                "{}/v1/circuit/{}/recv?role={role_str}",
                self.base_url, circuit_id
            ),
        };
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("GET {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<CircuitRecvResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("circuit recv decode error: {e}")))
    }

    pub async fn close_circuit(
        &self,
        circuit_id: &str,
        profile: &SecretKeyProfile,
    ) -> AegisResult<CircuitCloseResponse> {
        let req = CircuitCloseRequest::signed(circuit_id, profile);
        let url = format!("{}/v1/circuit/{}/close", self.base_url, circuit_id);
        let body = bincode::serialize(&req)
            .map_err(|e| AegisError::Serialization(format!("circuit close encode error: {e}")))?;
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("POST {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<CircuitCloseResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("circuit close decode error: {e}")))
    }
}

/// Fault-tolerant E2E encrypted Circuit v2 channel with automatic multi-relay failover.
///
/// If the active primary relay disconnects, stops, or returns an error mid-session, `CircuitChannel`
/// seamlessly re-establishes the circuit reservation (using the deterministic `circuit_id`) on the
/// next healthy backup relay and continues delivering opaque frames without breaking the session.
pub struct CircuitChannel {
    relays: Vec<BlindCircuitClient>,
    active_idx: usize,
    profile: SecretKeyProfile,
    role: CircuitRole,
    session_id: SessionId,
    circuit_id: String,
    peer_node_id: Option<NodeId>,
    ttl_secs: u64,
    max_bytes: u64,
    next_seq: u64,
    failover_events: Vec<(String, String)>,
}

impl CircuitChannel {
    /// Opens (or attaches to) a Circuit v2 channel across `relay_urls`, reserving on the first
    /// reachable relay and keeping the remaining URLs ready as hot failover targets.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        relay_urls: &[String],
        profile: SecretKeyProfile,
        role: CircuitRole,
        session_id: SessionId,
        peer_node_id: Option<NodeId>,
        ttl_secs: u64,
        max_bytes: u64,
    ) -> AegisResult<Self> {
        if relay_urls.is_empty() {
            return Err(AegisError::Relay(
                "CircuitChannel requires at least one relay URL".into(),
            ));
        }
        let mut relays = Vec::with_capacity(relay_urls.len());
        for url in relay_urls {
            relays.push(BlindCircuitClient::new(url)?);
        }
        let circuit_id = derive_circuit_id(&session_id);

        let mut selected_idx = None;
        let mut last_err = None;
        for (idx, client) in relays.iter().enumerate() {
            match client
                .reserve_circuit(
                    &profile,
                    session_id,
                    peer_node_id,
                    Some(ttl_secs),
                    Some(max_bytes),
                    Some(circuit_id.clone()),
                )
                .await
            {
                Ok(_) => {
                    selected_idx = Some(idx);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        let active_idx = selected_idx.ok_or_else(|| {
            last_err.unwrap_or_else(|| AegisError::Relay("all circuit relays unreachable".into()))
        })?;

        Ok(Self {
            relays,
            active_idx,
            profile,
            role,
            session_id,
            circuit_id,
            peer_node_id,
            ttl_secs,
            max_bytes,
            next_seq: 1,
            failover_events: Vec::new(),
        })
    }

    pub fn circuit_id(&self) -> &str {
        &self.circuit_id
    }

    pub fn active_relay_url(&self) -> &str {
        self.relays[self.active_idx].base_url()
    }

    pub fn failover_events(&self) -> &[(String, String)] {
        &self.failover_events
    }

    /// Sends an opaque E2E-encrypted frame, automatically failing over to a backup relay if the
    /// active relay disconnects or errors mid-session.
    pub async fn send_opaque(&mut self, opaque_frame: Vec<u8>) -> AegisResult<CircuitSendResponse> {
        let seq = self.next_seq;
        self.next_seq += 1;

        match self.relays[self.active_idx]
            .send_frame(
                &self.circuit_id,
                self.role,
                &self.profile,
                seq,
                opaque_frame.clone(),
            )
            .await
        {
            Ok(resp) => Ok(resp),
            Err(primary_err) => {
                let failed_url = self.relays[self.active_idx].base_url().to_string();
                let total = self.relays.len();
                let mut last_err = primary_err;
                for offset in 1..total {
                    let cand_idx = (self.active_idx + offset) % total;
                    let client = &self.relays[cand_idx];
                    if let Err(e) = client
                        .reserve_circuit(
                            &self.profile,
                            self.session_id,
                            self.peer_node_id,
                            Some(self.ttl_secs),
                            Some(self.max_bytes),
                            Some(self.circuit_id.clone()),
                        )
                        .await
                    {
                        last_err = e;
                        continue;
                    }
                    match client
                        .send_frame(
                            &self.circuit_id,
                            self.role,
                            &self.profile,
                            seq,
                            opaque_frame.clone(),
                        )
                        .await
                    {
                        Ok(resp) => {
                            let new_url = client.base_url().to_string();
                            self.failover_events.push((failed_url, new_url));
                            self.active_idx = cand_idx;
                            return Ok(resp);
                        }
                        Err(e) => {
                            last_err = e;
                        }
                    }
                }
                Err(last_err)
            }
        }
    }

    /// Polls/receives queued opaque E2E-encrypted frames, automatically failing over to backup
    /// relays if the active relay disconnects or errors.
    pub async fn recv_opaque(&mut self, wait_ms: Option<u64>) -> AegisResult<Vec<CircuitFrame>> {
        match self.relays[self.active_idx]
            .recv_frames(&self.circuit_id, self.role, wait_ms)
            .await
        {
            Ok(resp) => Ok(resp.frames),
            Err(primary_err) => {
                let failed_url = self.relays[self.active_idx].base_url().to_string();
                let total = self.relays.len();
                let mut last_err = primary_err;
                for offset in 1..total {
                    let cand_idx = (self.active_idx + offset) % total;
                    let client = &self.relays[cand_idx];
                    match client
                        .recv_frames(&self.circuit_id, self.role, wait_ms)
                        .await
                    {
                        Ok(resp) => {
                            let new_url = client.base_url().to_string();
                            self.failover_events.push((failed_url, new_url));
                            self.active_idx = cand_idx;
                            return Ok(resp.frames);
                        }
                        Err(AegisError::Relay(msg)) if msg.contains("not found") => {
                            if let Err(e) = client
                                .reserve_circuit(
                                    &self.profile,
                                    self.session_id,
                                    self.peer_node_id,
                                    Some(self.ttl_secs),
                                    Some(self.max_bytes),
                                    Some(self.circuit_id.clone()),
                                )
                                .await
                            {
                                last_err = e;
                                continue;
                            }
                            if let Ok(resp) = client
                                .recv_frames(&self.circuit_id, self.role, wait_ms)
                                .await
                            {
                                let new_url = client.base_url().to_string();
                                self.failover_events.push((failed_url, new_url));
                                self.active_idx = cand_idx;
                                return Ok(resp.frames);
                            }
                        }
                        Err(e) => {
                            last_err = e;
                        }
                    }
                }
                Err(last_err)
            }
        }
    }

    /// Closes the circuit on the active relay (and best-effort on any backups) to immediately
    /// zeroize all queued frame buffers in RAM.
    pub async fn close(&self) -> AegisResult<CircuitCloseResponse> {
        let mut last_res: Option<AegisResult<CircuitCloseResponse>> = None;
        for (idx, client) in self.relays.iter().enumerate() {
            let res = client.close_circuit(&self.circuit_id, &self.profile).await;
            if idx == self.active_idx && res.is_ok() {
                return res;
            }
            if res.is_ok() || last_res.is_none() {
                last_res = Some(res);
            }
        }
        last_res.unwrap_or_else(|| Err(AegisError::Relay("no relays available to close".into())))
    }
}
