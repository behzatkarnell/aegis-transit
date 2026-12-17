//! Local discovery, bootstrap UDP rendezvous server, and UDP hole-punching probes.

use aegis_types::{AegisError, AegisResult, NodeId, PublicKeyBundle, SecretKeyProfile};
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Magic header for UDP hole-punching packets: `AEGIS_PUNCH_V1 || sender_node_id || nonce`.
pub const PUNCH_MAGIC: &[u8] = b"AEGIS_PUNCH_V1";
pub const PUNCH_PACKET_LEN: usize = 14 + 32 + 16;
const RENDEZVOUS_MAX_DATAGRAM: usize = 8192;
const REG_SIGN_PREFIX: &[u8] = b"AEGIS_RENDEZVOUS_REG_V1";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Registered peer entry in the discovery table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub node_id: NodeId,
    pub addr: SocketAddr,
    pub public_bundle: PublicKeyBundle,
    pub last_seen_unix: u64,
}

/// Thread-safe peer discovery table mapping `NodeId` to endpoint address and PQ key bundle.
#[derive(Clone, Default)]
pub struct PeerDiscoveryTable {
    peers: Arc<DashMap<NodeId, PeerRecord>>,
}

impl PeerDiscoveryTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, record: PeerRecord) {
        self.peers.insert(record.node_id, record);
    }

    pub fn get(&self, node_id: &NodeId) -> Option<PeerRecord> {
        self.peers.get(node_id).map(|r| r.value().clone())
    }

    pub fn remove(&self, node_id: &NodeId) -> Option<PeerRecord> {
        self.peers.remove(node_id).map(|(_, r)| r)
    }

    pub fn list_peers(&self) -> Vec<PeerRecord> {
        self.peers.iter().map(|e| e.value().clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn prune_stale(&self, max_age_secs: u64) -> usize {
        let now = now_unix();
        let mut removed = 0usize;
        self.peers.retain(|_, v| {
            let keep = now.saturating_sub(v.last_seen_unix) <= max_age_secs;
            if !keep {
                removed += 1;
            }
            keep
        });
        removed
    }
}

/// Encodes a UDP hole-punch probe: `AEGIS_PUNCH_V1 || sender_node_id || nonce`.
pub fn encode_punch_packet(sender_node_id: &NodeId, nonce: [u8; 16]) -> [u8; PUNCH_PACKET_LEN] {
    let mut out = [0u8; PUNCH_PACKET_LEN];
    out[..14].copy_from_slice(PUNCH_MAGIC);
    out[14..46].copy_from_slice(&sender_node_id.0);
    out[46..62].copy_from_slice(&nonce);
    out
}

/// Decodes a UDP hole-punch probe if it matches `AEGIS_PUNCH_V1 || sender_node_id || nonce`.
pub fn decode_punch_packet(bytes: &[u8]) -> Option<(NodeId, [u8; 16])> {
    if bytes.len() != PUNCH_PACKET_LEN || &bytes[..14] != PUNCH_MAGIC {
        return None;
    }
    let mut node_bytes = [0u8; 32];
    node_bytes.copy_from_slice(&bytes[14..46]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&bytes[46..62]);
    Some((NodeId(node_bytes), nonce))
}

/// Binds a `std::net::UdpSocket` with `SO_REUSEADDR` suitable for Quinn or hole-punching.
pub fn bind_reusable_udp_socket(addr: SocketAddr) -> AegisResult<std::net::UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| AegisError::Network(format!("socket2 UDP create error: {e}")))?;
    sock.set_reuse_address(true)
        .map_err(|e| AegisError::Network(format!("set_reuse_address error: {e}")))?;
    sock.bind(&addr.into())
        .map_err(|e| AegisError::Network(format!("UDP bind {addr} error: {e}")))?;
    sock.set_nonblocking(true)
        .map_err(|e| AegisError::Network(format!("set_nonblocking error: {e}")))?;
    Ok(sock.into())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum RendezvousMessage {
    Register {
        node_id: NodeId,
        public_bundle: PublicKeyBundle,
        advertised_addr: Option<SocketAddr>,
        timestamp_unix: u64,
        signature: Vec<u8>,
    },
    RegisterAck {
        observed_addr: SocketAddr,
        registered_addr: SocketAddr,
    },
    Lookup {
        target_node_id: NodeId,
    },
    LookupResponse {
        record: Option<PeerRecord>,
    },
    ListPeers,
    ListPeersResponse {
        peers: Vec<PeerRecord>,
    },
    Error {
        reason: String,
    },
}

fn registration_signing_bytes(
    node_id: &NodeId,
    bundle: &PublicKeyBundle,
    advertised_addr: Option<SocketAddr>,
    timestamp_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(REG_SIGN_PREFIX);
    out.extend_from_slice(&node_id.0);
    out.extend_from_slice(&bundle.bundle_digest());
    match advertised_addr {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(a.to_string().as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&timestamp_unix.to_be_bytes());
    out
}

/// UDP bootstrap rendezvous server maintaining a live `PeerDiscoveryTable`.
pub struct LocalRendezvousServer {
    local_addr: SocketAddr,
    table: Arc<PeerDiscoveryTable>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl LocalRendezvousServer {
    pub async fn start(listen_addr: SocketAddr) -> AegisResult<Self> {
        let socket = UdpSocket::bind(listen_addr).await.map_err(|e| {
            AegisError::Network(format!("rendezvous bind {listen_addr} failed: {e}"))
        })?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| AegisError::Network(format!("rendezvous local_addr failed: {e}")))?;
        let table = Arc::new(PeerDiscoveryTable::new());
        let table_bg = Arc::clone(&table);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; RENDEZVOUS_MAX_DATAGRAM];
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
                        let pkt = &buf[..n];
                        // Ignore raw punch probes directed to rendezvous socket cleanly
                        if decode_punch_packet(pkt).is_some() {
                            continue;
                        }
                        let msg: RendezvousMessage = match bincode::deserialize(pkt) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        let reply = Self::handle_message(&table_bg, msg, src_addr);
                        if let Ok(encoded) = bincode::serialize(&reply) {
                            let _ = socket.send_to(&encoded, src_addr).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            table,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    fn handle_message(
        table: &PeerDiscoveryTable,
        msg: RendezvousMessage,
        src_addr: SocketAddr,
    ) -> RendezvousMessage {
        match msg {
            RendezvousMessage::Register {
                node_id,
                public_bundle,
                advertised_addr,
                timestamp_unix,
                signature,
            } => {
                if public_bundle.node_id() != node_id {
                    return RendezvousMessage::Error {
                        reason: "node_id does not match public_bundle".into(),
                    };
                }
                let Ok(vk) = VerifyingKey::from_bytes(&public_bundle.ed25519_pub) else {
                    return RendezvousMessage::Error {
                        reason: "invalid ed25519 verifying key".into(),
                    };
                };
                if signature.len() != 64 {
                    return RendezvousMessage::Error {
                        reason: "invalid signature length".into(),
                    };
                }
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(&signature);
                let sig = Signature::from_bytes(&sig_arr);
                let msg_bytes = registration_signing_bytes(
                    &node_id,
                    &public_bundle,
                    advertised_addr,
                    timestamp_unix,
                );
                if vk.verify(&msg_bytes, &sig).is_err() {
                    return RendezvousMessage::Error {
                        reason: "invalid registration signature".into(),
                    };
                }

                let registered_addr = advertised_addr.unwrap_or(src_addr);
                table.upsert(PeerRecord {
                    node_id,
                    addr: registered_addr,
                    public_bundle,
                    last_seen_unix: now_unix(),
                });

                RendezvousMessage::RegisterAck {
                    observed_addr: src_addr,
                    registered_addr,
                }
            }
            RendezvousMessage::Lookup { target_node_id } => RendezvousMessage::LookupResponse {
                record: table.get(&target_node_id),
            },
            RendezvousMessage::ListPeers => RendezvousMessage::ListPeersResponse {
                peers: table.list_peers(),
            },
            _ => RendezvousMessage::Error {
                reason: "unexpected rendezvous message".into(),
            },
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn table(&self) -> &Arc<PeerDiscoveryTable> {
        &self.table
    }

    pub async fn shutdown(mut self) -> AegisResult<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task
            .await
            .map_err(|e| AegisError::Network(format!("rendezvous task join error: {e}")))?;
        Ok(())
    }
}

/// Client helper for registering endpoints, querying peers, and sending UDP hole-punch probes.
pub struct RendezvousClient;

impl RendezvousClient {
    async fn roundtrip(
        server_addr: SocketAddr,
        msg: &RendezvousMessage,
        timeout: Duration,
    ) -> AegisResult<RendezvousMessage> {
        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            "127.0.0.1:0".parse().unwrap()
        } else {
            "[::1]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| AegisError::Network(format!("client UDP bind failed: {e}")))?;
        let payload = bincode::serialize(msg)
            .map_err(|e| AegisError::Serialization(format!("rendezvous encode error: {e}")))?;
        socket
            .send_to(&payload, server_addr)
            .await
            .map_err(|e| AegisError::Network(format!("rendezvous send failed: {e}")))?;

        let mut buf = vec![0u8; RENDEZVOUS_MAX_DATAGRAM];
        let (n, _) = tokio::time::timeout(timeout, socket.recv_from(&mut buf))
            .await
            .map_err(|_| AegisError::Timeout("rendezvous request timed out".into()))?
            .map_err(|e| AegisError::Network(format!("rendezvous recv failed: {e}")))?;

        bincode::deserialize(&buf[..n])
            .map_err(|e| AegisError::Serialization(format!("rendezvous decode error: {e}")))
    }

    /// Registers a node's signed `(NodeId, SocketAddr, PublicKeyBundle)` on a rendezvous server.
    pub async fn register(
        server_addr: SocketAddr,
        profile: &SecretKeyProfile,
        advertised_addr: Option<SocketAddr>,
    ) -> AegisResult<SocketAddr> {
        let node_id = profile.public_bundle.node_id();
        let ts = now_unix();
        let signing_bytes =
            registration_signing_bytes(&node_id, &profile.public_bundle, advertised_addr, ts);
        let sk = SigningKey::from_bytes(&profile.ed25519_seed);
        let sig = sk.sign(&signing_bytes);

        let req = RendezvousMessage::Register {
            node_id,
            public_bundle: profile.public_bundle.clone(),
            advertised_addr,
            timestamp_unix: ts,
            signature: sig.to_bytes().to_vec(),
        };

        match Self::roundtrip(server_addr, &req, Duration::from_secs(3)).await? {
            RendezvousMessage::RegisterAck {
                registered_addr, ..
            } => Ok(registered_addr),
            RendezvousMessage::Error { reason } => Err(AegisError::Network(reason)),
            _ => Err(AegisError::Network(
                "unexpected reply to rendezvous register".into(),
            )),
        }
    }

    /// Queries a peer endpoint by `NodeId` from a rendezvous server.
    pub async fn lookup(
        server_addr: SocketAddr,
        target_node_id: &NodeId,
    ) -> AegisResult<Option<PeerRecord>> {
        let req = RendezvousMessage::Lookup {
            target_node_id: *target_node_id,
        };
        match Self::roundtrip(server_addr, &req, Duration::from_secs(3)).await? {
            RendezvousMessage::LookupResponse { record } => Ok(record),
            RendezvousMessage::Error { reason } => Err(AegisError::Network(reason)),
            _ => Err(AegisError::Network(
                "unexpected reply to rendezvous lookup".into(),
            )),
        }
    }

    /// Lists all active peers registered on a rendezvous server.
    pub async fn list_peers(server_addr: SocketAddr) -> AegisResult<Vec<PeerRecord>> {
        match Self::roundtrip(
            server_addr,
            &RendezvousMessage::ListPeers,
            Duration::from_secs(3),
        )
        .await?
        {
            RendezvousMessage::ListPeersResponse { peers } => Ok(peers),
            RendezvousMessage::Error { reason } => Err(AegisError::Network(reason)),
            _ => Err(AegisError::Network(
                "unexpected reply to rendezvous list".into(),
            )),
        }
    }

    /// Sends UDP hole-punching probes (`AEGIS_PUNCH_V1 || sender_node_id || nonce`) on `socket`
    /// to open NAT pinholes prior to QUIC connection establishment.
    pub async fn send_hole_punch(
        socket: &UdpSocket,
        sender_node_id: &NodeId,
        target_addr: SocketAddr,
        rounds: usize,
        interval: Duration,
    ) -> AegisResult<[u8; 16]> {
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let pkt = encode_punch_packet(sender_node_id, nonce);
        let attempts = rounds.max(1);
        for idx in 0..attempts {
            socket
                .send_to(&pkt, target_addr)
                .await
                .map_err(|e| AegisError::Network(format!("hole-punch send failed: {e}")))?;
            if idx + 1 < attempts && !interval.is_zero() {
                tokio::time::sleep(interval).await;
            }
        }
        Ok(nonce)
    }
}
