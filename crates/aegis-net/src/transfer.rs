//! End-to-end QUIC P2P transfer engine with streaming anti-poisoning, BitVec resume, and FairSwap key reveal guard.

use crate::merkle::{verify_chunk_merkle_dual, BinaryMerkleTree};
use crate::reputation::PeerReputationBook;
use crate::resume::{expected_chunk_len, ChunkResumeStore};
use crate::tls::{
    build_quinn_client_config, build_quinn_server_config, extract_peer_identity,
    AEGIS_DISCOVERY_SNI,
};
use crate::wire::{read_wire_frame, write_wire_frame};
use aegis_types::{
    compute_keccak_plain_leaf, compute_key_commitment, compute_purge_commitment,
    fairswap_transform_chunk, pre_receipt_signing_bytes, AegisError, AegisResult, BandwidthVoucher,
    DeliveryMode, HybridKemCiphertext, NodeId, SecretKeyProfile, SessionId, TransferManifest,
    WireMessage, CHUNK_SIZE, PROTOCOL_VERSION,
};
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroize;

/// QUIC application error code when rejecting a peer for Merkle chunk poisoning.
pub const ERR_CHUNK_MERKLE_POISONING: u16 = 0xBAD1;
/// Wire error code when a peer submits an invalid Pre-Receipt signature.
pub const ERR_INVALID_PRE_RECEIPT: u16 = 0xBAD2;
/// Wire error code when requesting an unknown session.
pub const ERR_SESSION_NOT_FOUND: u16 = 404;

/// Send a cumulative `BandwidthVoucherAck` every 1 MiB (16 chunks of 64 KiB).
pub const VOUCHER_ACK_INTERVAL_CHUNKS: u64 = 16;

/// Maximum chunks requested per `ChunkRequest` batch.
const CHUNK_REQUEST_BATCH_SIZE: usize = 16;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Computes `BLAKE3("AEGIS_RECV_TAG" || session_id || receiver_ed25519_pub)`.
pub fn compute_receiver_tag(session_id: &SessionId, receiver_ed25519_pub: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_RECV_TAG");
    h.update(&session_id.0);
    h.update(receiver_ed25519_pub);
    *h.finalize().as_bytes()
}

/// Verifies `TransferManifest.sender_sig` under `manifest.sender_pub.ed25519_pub`.
pub fn verify_manifest_signature(manifest: &TransferManifest) -> AegisResult<()> {
    if manifest.sender_sig.len() != 64 {
        return Err(AegisError::Crypto(format!(
            "invalid manifest sender_sig length {}",
            manifest.sender_sig.len()
        )));
    }
    let vk = VerifyingKey::from_bytes(&manifest.sender_pub.ed25519_pub)
        .map_err(|e| AegisError::Crypto(format!("invalid manifest sender Ed25519 key: {e}")))?;
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&manifest.sender_sig);
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&manifest.signing_bytes(), &sig)
        .map_err(|e| AegisError::Crypto(format!("manifest signature verification failed: {e}")))?;
    Ok(())
}

/// Validates chunk count / file size structural consistency on a `TransferManifest`.
pub fn validate_manifest_bounds(manifest: &TransferManifest) -> AegisResult<()> {
    if manifest.chunk_size == 0 {
        return Err(AegisError::Network(
            "manifest chunk_size cannot be 0".into(),
        ));
    }
    if manifest.file_size == 0 {
        if manifest.total_chunks > 1 {
            return Err(AegisError::Network(
                "0-byte file cannot have > 1 chunks".into(),
            ));
        }
        return Ok(());
    }
    let expected = manifest.file_size.div_ceil(manifest.chunk_size as u64);
    if manifest.total_chunks != expected {
        return Err(AegisError::Network(format!(
            "manifest total_chunks {} does not match expected {} (file_size={}, chunk_size={})",
            manifest.total_chunks, expected, manifest.file_size, manifest.chunk_size
        )));
    }
    Ok(())
}

/// Recorded pre-receipt submitted by a receiver over QUIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreReceiptRecord {
    pub session_id: SessionId,
    pub receiver_pub: [u8; 32],
    pub receiver_sig: Vec<u8>,
    pub evm_receiver_sig: Vec<u8>,
    pub received_at_unix: u64,
}

/// Active transfer session hosted by a `QuicTransferNode`.
#[derive(Clone)]
pub struct HostedSession {
    pub manifest: TransferManifest,
    pub delivery_mode: DeliveryMode,
    pub encrypted_chunks: Vec<Vec<u8>>,
    pub enc_merkle_siblings: Vec<Vec<[u8; 32]>>,
    pub blake3_siblings: Vec<Vec<[u8; 32]>>,
    pub k_file: Option<[u8; 32]>,
    pub require_pre_receipt_before_reveal: bool,
    pub withhold_key_reveal: bool,
    pub poison_chunk_overrides: HashMap<u64, Vec<u8>>,
    pub recorded_pre_receipts: Arc<Mutex<Vec<PreReceiptRecord>>>,
    pub recorded_vouchers: Arc<Mutex<Vec<BandwidthVoucher>>>,
}

impl Drop for HostedSession {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.k_file {
            k.zeroize();
        }
    }
}

impl HostedSession {
    /// Creates a `HostedSession` from an existing manifest, encrypted chunks, and Merkle paths.
    pub fn new(
        manifest: TransferManifest,
        encrypted_chunks: Vec<Vec<u8>>,
        enc_merkle_siblings: Vec<Vec<[u8; 32]>>,
        blake3_siblings: Vec<Vec<[u8; 32]>>,
        k_file: Option<[u8; 32]>,
    ) -> Self {
        Self {
            manifest,
            delivery_mode: DeliveryMode::DirectQuic,
            encrypted_chunks,
            enc_merkle_siblings,
            blake3_siblings,
            k_file,
            require_pre_receipt_before_reveal: true,
            withhold_key_reveal: false,
            poison_chunk_overrides: HashMap::new(),
            recorded_pre_receipts: Arc::new(Mutex::new(Vec::new())),
            recorded_vouchers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Helper that FairSwap-encrypts `plaintext` with `k_file`, builds dual Keccak256 + BLAKE3
    /// Merkle trees, signs the `TransferManifest`, and returns a ready-to-host `HostedSession`.
    pub fn from_plaintext(
        session_id: SessionId,
        sender_profile: &SecretKeyProfile,
        receiver_ed25519_pub: Option<[u8; 32]>,
        plaintext: &[u8],
        k_file: [u8; 32],
        ttl_expiry: u64,
    ) -> Self {
        let plain_chunks: Vec<Vec<u8>> = if plaintext.is_empty() {
            Vec::new()
        } else {
            plaintext.chunks(CHUNK_SIZE).map(|c| c.to_vec()).collect()
        };
        let encrypted_chunks: Vec<Vec<u8>> = plain_chunks
            .iter()
            .enumerate()
            .map(|(i, p)| fairswap_transform_chunk(&k_file, i as u64, p))
            .collect();

        // Plaintext FairSwap Keccak256 root
        let plain_root = {
            let n = plain_chunks.len();
            if n == 0 {
                [0u8; 32]
            } else {
                let padded = n.next_power_of_two();
                let mut level: Vec<[u8; 32]> = plain_chunks
                    .iter()
                    .enumerate()
                    .map(|(i, c)| compute_keccak_plain_leaf(i as u64, c))
                    .collect();
                level.resize(padded, [0u8; 32]);
                while level.len() > 1 {
                    #[allow(clippy::chunks_exact_to_as_chunks)]
                    let next_level: Vec<[u8; 32]> = level
                        .chunks_exact(2)
                        .map(|p| aegis_types::compute_keccak_internal_node(&p[0], &p[1]))
                        .collect();
                    level = next_level;
                }
                level[0]
            }
        };

        let keccak_enc_tree = BinaryMerkleTree::build_keccak_enc(&encrypted_chunks);
        let blake3_enc_tree = BinaryMerkleTree::build_blake3_enc(&encrypted_chunks);
        let total_chunks = encrypted_chunks.len() as u64;

        let enc_merkle_siblings = (0..encrypted_chunks.len())
            .map(|i| keccak_enc_tree.siblings_for(i))
            .collect();
        let blake3_siblings = (0..encrypted_chunks.len())
            .map(|i| blake3_enc_tree.siblings_for(i))
            .collect();

        let receiver_tag = receiver_ed25519_pub
            .map(|pk| compute_receiver_tag(&session_id, &pk))
            .unwrap_or([0u8; 32]);
        let k_commit = compute_key_commitment(&k_file);
        let c_transfer = *blake3::hash(&[session_id.0.as_slice(), &k_commit].concat()).as_bytes();
        let purge_commit = compute_purge_commitment(&session_id.0);

        let mut manifest = TransferManifest {
            session_id,
            sender_pub: sender_profile.public_bundle.clone(),
            receiver_tag,
            file_size: plaintext.len() as u64,
            chunk_size: CHUNK_SIZE as u32,
            total_chunks,
            r_plain: plain_root,
            r_enc: keccak_enc_tree.root,
            r_blake3_enc: blake3_enc_tree.root,
            k_commit,
            c_transfer,
            kem_ciphertext: HybridKemCiphertext {
                ephemeral_x25519_pub: [0u8; 32],
                ml_kem_768_ct: Vec::new(),
            },
            encrypted_metadata: Vec::new(),
            purge_commit,
            ttl_expiry,
            erasure_config: None,
            sender_sig: Vec::new(),
        };

        let sk = SigningKey::from_bytes(&sender_profile.ed25519_seed);
        let sig = sk.sign(&manifest.signing_bytes());
        manifest.sender_sig = sig.to_bytes().to_vec();

        Self::new(
            manifest,
            encrypted_chunks,
            enc_merkle_siblings,
            blake3_siblings,
            Some(k_file),
        )
    }

    pub fn recorded_pre_receipts(&self) -> Vec<PreReceiptRecord> {
        self.recorded_pre_receipts.lock().clone()
    }

    pub fn recorded_vouchers(&self) -> Vec<BandwidthVoucher> {
        self.recorded_vouchers.lock().clone()
    }
}

/// Outcome returned by `QuicTransferNode::download_from_peers`.
#[derive(Clone, Debug)]
pub struct QuicDownloadOutcome {
    pub manifest: TransferManifest,
    pub encrypted_chunks: Vec<Vec<u8>>,
    pub k_file: Option<[u8; 32]>,
    pub serving_peers: Vec<NodeId>,
    pub banned_peers: Vec<NodeId>,
    pub vouchers_sent: usize,
    pub resume_file_path: PathBuf,
    pub part_file_path: PathBuf,
}

/// QUIC P2P transfer node with mutual TLS 1.3 Ed25519 authentication and streaming verification.
pub struct QuicTransferNode {
    local_addr: SocketAddr,
    profile: SecretKeyProfile,
    endpoint: quinn::Endpoint,
    reputation: PeerReputationBook,
    sessions: Arc<DashMap<SessionId, Arc<HostedSession>>>,
    default_session: Arc<RwLock<Option<SessionId>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: JoinHandle<()>,
}

impl QuicTransferNode {
    /// Starts a QUIC P2P node bound to `listen_addr` (supports `127.0.0.1:0`).
    pub async fn start(listen_addr: SocketAddr, profile: SecretKeyProfile) -> AegisResult<Self> {
        let std_sock = crate::discovery::bind_reusable_udp_socket(listen_addr)?;
        Self::start_on_socket(std_sock, profile).await
    }

    /// Starts a QUIC P2P node on an existing non-blocking `std::net::UdpSocket` (e.g. after UDP hole-punching).
    pub async fn start_on_socket(
        std_sock: std::net::UdpSocket,
        profile: SecretKeyProfile,
    ) -> AegisResult<Self> {
        let server_config = build_quinn_server_config(&profile)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| AegisError::Network(format!("quinn endpoint start error: {e}")))?;

        let local_addr = endpoint
            .local_addr()
            .map_err(|e| AegisError::Network(format!("quinn local_addr error: {e}")))?;

        let reputation = PeerReputationBook::new();
        let sessions: Arc<DashMap<SessionId, Arc<HostedSession>>> = Arc::new(DashMap::new());
        let default_session: Arc<RwLock<Option<SessionId>>> = Arc::new(RwLock::new(None));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let ep_bg = endpoint.clone();
        let profile_bg = profile.clone();
        let rep_bg = reputation.clone();
        let sessions_bg = Arc::clone(&sessions);
        let default_bg = Arc::clone(&default_session);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    incoming_opt = ep_bg.accept() => {
                        let Some(incoming) = incoming_opt else {
                            break;
                        };
                        let profile_conn = profile_bg.clone();
                        let rep_conn = rep_bg.clone();
                        let sessions_conn = Arc::clone(&sessions_bg);
                        let default_conn = Arc::clone(&default_bg);
                        tokio::spawn(async move {
                            let _ = Self::handle_incoming_connection(
                                incoming,
                                profile_conn,
                                rep_conn,
                                sessions_conn,
                                default_conn,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            profile,
            endpoint,
            reputation,
            sessions,
            default_session,
            shutdown_tx: Some(shutdown_tx),
            accept_task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn node_id(&self) -> NodeId {
        self.profile.public_bundle.node_id()
    }

    pub fn profile(&self) -> &SecretKeyProfile {
        &self.profile
    }

    pub fn reputation(&self) -> &PeerReputationBook {
        &self.reputation
    }

    /// Registers a `HostedSession` to be served to incoming peers.
    pub fn host_session(&self, session: HostedSession) -> Arc<HostedSession> {
        let sid = session.manifest.session_id;
        let arc = Arc::new(session);
        self.sessions.insert(sid, Arc::clone(&arc));
        *self.default_session.write() = Some(sid);
        arc
    }

    pub fn get_hosted_session(&self, session_id: &SessionId) -> Option<Arc<HostedSession>> {
        self.sessions.get(session_id).map(|s| Arc::clone(&*s))
    }

    pub fn remove_session(&self, session_id: &SessionId) -> Option<Arc<HostedSession>> {
        self.sessions.remove(session_id).map(|(_, s)| s)
    }

    async fn handle_incoming_connection(
        incoming: quinn::Incoming,
        profile: SecretKeyProfile,
        reputation: PeerReputationBook,
        sessions: Arc<DashMap<SessionId, Arc<HostedSession>>>,
        default_session: Arc<RwLock<Option<SessionId>>>,
    ) -> AegisResult<()> {
        let conn = incoming
            .await
            .map_err(|e| AegisError::Network(format!("incoming QUIC handshake failed: {e}")))?;

        let tls_peer = extract_peer_identity(&conn)?;
        if reputation.is_banned(&tls_peer.node_id) {
            conn.close(
                quinn::VarInt::from_u32(ERR_CHUNK_MERKLE_POISONING as u32),
                b"PEER_BANNED",
            );
            return Err(AegisError::Network("rejected banned peer".into()));
        }

        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| AegisError::Network(format!("accept_bi failed: {e}")))?;

        // 1. Verify peer Handshake matches TLS 1.3 Ed25519 identity
        let Some(WireMessage::Handshake {
            protocol_version,
            node_id,
            public_bundle,
            capabilities,
        }) = read_wire_frame(&mut recv).await?
        else {
            let _ = write_wire_frame(
                &mut send,
                &WireMessage::ErrorFrame {
                    session_id: None,
                    code: 400,
                    message: "expected Handshake frame".into(),
                },
            )
            .await;
            return Err(AegisError::Network("expected Handshake frame".into()));
        };

        if protocol_version != PROTOCOL_VERSION
            || node_id != tls_peer.node_id
            || public_bundle.ed25519_pub != tls_peer.ed25519_pub
            || public_bundle.node_id() != node_id
        {
            let _ = write_wire_frame(
                &mut send,
                &WireMessage::ErrorFrame {
                    session_id: None,
                    code: 401,
                    message: "handshake identity mismatch against TLS cert".into(),
                },
            )
            .await;
            return Err(AegisError::Crypto(
                "handshake identity does not match TLS Ed25519 cert".into(),
            ));
        }

        // Send our Handshake
        write_wire_frame(
            &mut send,
            &WireMessage::Handshake {
                protocol_version: PROTOCOL_VERSION,
                node_id: profile.public_bundle.node_id(),
                public_bundle: profile.public_bundle.clone(),
                capabilities: vec!["fairswap-v1".into(), "blake3-stream-v1".into()],
            },
        )
        .await?;

        // 2. Select requested session (via "session:<hex>" capability or default_session)
        let requested_sid = capabilities
            .iter()
            .find_map(|c| c.strip_prefix("session:"))
            .and_then(|hex_str| SessionId::from_hex(hex_str).ok())
            .or_else(|| *default_session.read());

        let Some(session) =
            requested_sid.and_then(|sid| sessions.get(&sid).map(|s| Arc::clone(&*s)))
        else {
            let _ = write_wire_frame(
                &mut send,
                &WireMessage::ErrorFrame {
                    session_id: requested_sid,
                    code: ERR_SESSION_NOT_FOUND,
                    message: "requested session not hosted".into(),
                },
            )
            .await;
            let _ = send.finish();
            return Ok(());
        };

        // 3. Send TransferOffer
        write_wire_frame(
            &mut send,
            &WireMessage::TransferOffer {
                manifest: Box::new(session.manifest.clone()),
                delivery_mode: session.delivery_mode,
            },
        )
        .await?;

        let session_id = session.manifest.session_id;
        let mut key_revealed = false;

        // 4. Reactive wire message loop
        while let Some(msg) = read_wire_frame(&mut recv).await? {
            match msg {
                WireMessage::TransferAccept {
                    session_id: acc_sid,
                    missing_chunks: _,
                } => {
                    if acc_sid != session_id {
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(acc_sid),
                                code: 400,
                                message: "TransferAccept session_id mismatch".into(),
                            },
                        )
                        .await;
                        break;
                    }
                }
                WireMessage::ChunkRequest {
                    session_id: req_sid,
                    start_chunk_idx,
                    count,
                } => {
                    if req_sid != session_id {
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(req_sid),
                                code: 400,
                                message: "ChunkRequest session_id mismatch".into(),
                            },
                        )
                        .await;
                        break;
                    }
                    for offset in 0..count {
                        let idx = start_chunk_idx + offset as u64;
                        if idx >= session.manifest.total_chunks {
                            let _ = write_wire_frame(
                                &mut send,
                                &WireMessage::ErrorFrame {
                                    session_id: Some(session_id),
                                    code: 400,
                                    message: format!("chunk index {idx} out of bounds"),
                                },
                            )
                            .await;
                            break;
                        }
                        let ciphertext = session
                            .poison_chunk_overrides
                            .get(&idx)
                            .cloned()
                            .unwrap_or_else(|| session.encrypted_chunks[idx as usize].clone());
                        let merkle_sibling_path = session
                            .enc_merkle_siblings
                            .get(idx as usize)
                            .cloned()
                            .unwrap_or_default();
                        let blake3_sibling_path = session
                            .blake3_siblings
                            .get(idx as usize)
                            .cloned()
                            .unwrap_or_default();
                        write_wire_frame(
                            &mut send,
                            &WireMessage::VerifiedChunkFrame {
                                session_id,
                                chunk_idx: idx,
                                ciphertext,
                                merkle_sibling_path,
                                blake3_sibling_path,
                            },
                        )
                        .await?;
                    }
                }
                WireMessage::BandwidthVoucherAck { voucher } => {
                    if voucher.session_id == session_id && voucher.signature.len() == 64 {
                        if let Ok(vk) = VerifyingKey::from_bytes(&voucher.payer_pubkey) {
                            let mut sig_arr = [0u8; 64];
                            sig_arr.copy_from_slice(&voucher.signature);
                            if vk
                                .verify(&voucher.signing_bytes(), &Signature::from_bytes(&sig_arr))
                                .is_ok()
                            {
                                session.recorded_vouchers.lock().push(voucher);
                            }
                        }
                    }
                }
                WireMessage::PreReceiptSigned {
                    session_id: pr_sid,
                    receiver_pub,
                    receiver_sig,
                    evm_receiver_sig,
                } => {
                    if pr_sid != session_id || receiver_sig.len() != 64 {
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(pr_sid),
                                code: ERR_INVALID_PRE_RECEIPT,
                                message: "INVALID_PRE_RECEIPT".into(),
                            },
                        )
                        .await;
                        break;
                    }
                    let Ok(vk) = VerifyingKey::from_bytes(&receiver_pub) else {
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(pr_sid),
                                code: ERR_INVALID_PRE_RECEIPT,
                                message: "INVALID_PRE_RECEIPT_KEY".into(),
                            },
                        )
                        .await;
                        break;
                    };
                    let mut sig_arr = [0u8; 64];
                    sig_arr.copy_from_slice(&receiver_sig);
                    let sig = Signature::from_bytes(&sig_arr);
                    let msg_bytes = pre_receipt_signing_bytes(&session_id, &session.manifest.r_enc);
                    if vk.verify(&msg_bytes, &sig).is_err() {
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(pr_sid),
                                code: ERR_INVALID_PRE_RECEIPT,
                                message: "INVALID_PRE_RECEIPT_SIGNATURE".into(),
                            },
                        )
                        .await;
                        break;
                    }

                    // Valid PreReceiptSigned verified! Record it.
                    session.recorded_pre_receipts.lock().push(PreReceiptRecord {
                        session_id,
                        receiver_pub,
                        receiver_sig,
                        evm_receiver_sig,
                        received_at_unix: now_unix(),
                    });

                    // CRITICAL FAIRNESS INVARIANT: only reveal k_file AFTER verified PreReceiptSigned
                    // (unless configured with `withhold_key_reveal: true` for timeout chaos tests).
                    if !session.withhold_key_reveal && !key_revealed {
                        if let Some(k_file) = session.k_file {
                            write_wire_frame(
                                &mut send,
                                &WireMessage::KeyRevealFrame { session_id, k_file },
                            )
                            .await?;
                            key_revealed = true;
                            let _ = send.finish();
                        }
                    }
                }
                WireMessage::ErrorFrame { .. } => {
                    break;
                }
                other => {
                    let _ = write_wire_frame(
                        &mut send,
                        &WireMessage::ErrorFrame {
                            session_id: Some(session_id),
                            code: 400,
                            message: format!("unexpected wire frame: {other:?}"),
                        },
                    )
                    .await;
                    break;
                }
            }
        }

        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
        Ok(())
    }

    /// Downloads, streams, Merkle-verifies, and resumes a transfer across candidate `peers`.
    ///
    /// - Rejects any chunk that fails Keccak256 (`r_enc`) or BLAKE3 (`r_blake3_enc`) verification
    ///   in RAM BEFORE touching disk, immediately slashing & banning the malicious peer `NodeId`,
    ///   closing the QUIC connection (`0xBAD1`), and resuming missing chunks from subsequent peers.
    /// - Sends periodic `BandwidthVoucherAck` every 1 MiB (16 chunks).
    /// - When `sign_and_request_key == true`, signs `PreReceiptSigned` and awaits `KeyRevealFrame`.
    pub async fn download_from_peers(
        &self,
        peers: &[SocketAddr],
        expected_session: Option<SessionId>,
        staging_dir: &Path,
        receiver_profile: &SecretKeyProfile,
        sign_and_request_key: bool,
        key_wait_timeout: Duration,
    ) -> AegisResult<QuicDownloadOutcome> {
        if peers.is_empty() {
            return Err(AegisError::Network(
                "download_from_peers called with empty peer list".into(),
            ));
        }

        let mut active_manifest: Option<TransferManifest> = None;
        let mut resume_store: Option<ChunkResumeStore> = None;
        let mut serving_peers: Vec<NodeId> = Vec::new();
        let mut vouchers_sent: usize = 0;
        let mut voucher_nonce: u64 = 0;
        let mut last_error: Option<AegisError> = None;

        for &peer_addr in peers {
            let client_config = build_quinn_client_config(&self.profile, None)?;
            let connecting =
                match self
                    .endpoint
                    .connect_with(client_config, peer_addr, AEGIS_DISCOVERY_SNI)
                {
                    Ok(c) => c,
                    Err(e) => {
                        last_error = Some(AegisError::Network(format!(
                            "QUIC connect_with {peer_addr} failed: {e}"
                        )));
                        continue;
                    }
                };

            let conn = match tokio::time::timeout(Duration::from_secs(10), connecting).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    last_error = Some(AegisError::Network(format!(
                        "QUIC handshake with {peer_addr} failed: {e}"
                    )));
                    continue;
                }
                Err(_) => {
                    last_error = Some(AegisError::Timeout(format!(
                        "QUIC connect timeout to {peer_addr}"
                    )));
                    continue;
                }
            };

            let tls_peer = match extract_peer_identity(&conn) {
                Ok(id) => id,
                Err(e) => {
                    conn.close(0u32.into(), b"bad_cert");
                    last_error = Some(e);
                    continue;
                }
            };

            if self.reputation.is_banned(&tls_peer.node_id) {
                conn.close(
                    quinn::VarInt::from_u32(ERR_CHUNK_MERKLE_POISONING as u32),
                    b"PEER_BANNED",
                );
                last_error = Some(AegisError::Network(format!(
                    "skipped banned peer {}",
                    tls_peer.node_id
                )));
                continue;
            }

            let (mut send, mut recv) = match conn.open_bi().await {
                Ok(s) => s,
                Err(e) => {
                    last_error = Some(AegisError::Network(format!(
                        "open_bi to {peer_addr} failed: {e}"
                    )));
                    continue;
                }
            };

            let mut caps = vec!["fairswap-v1".to_string(), "blake3-stream-v1".to_string()];
            if let Some(sid) =
                expected_session.or_else(|| active_manifest.as_ref().map(|m| m.session_id))
            {
                caps.push(format!("session:{}", sid.to_hex()));
            }

            if let Err(e) = write_wire_frame(
                &mut send,
                &WireMessage::Handshake {
                    protocol_version: PROTOCOL_VERSION,
                    node_id: self.node_id(),
                    public_bundle: self.profile.public_bundle.clone(),
                    capabilities: caps,
                },
            )
            .await
            {
                last_error = Some(e);
                continue;
            }

            // Read peer Handshake
            match read_wire_frame(&mut recv).await {
                Ok(Some(WireMessage::Handshake {
                    protocol_version,
                    node_id,
                    public_bundle,
                    ..
                })) => {
                    if protocol_version != PROTOCOL_VERSION
                        || node_id != tls_peer.node_id
                        || public_bundle.ed25519_pub != tls_peer.ed25519_pub
                        || public_bundle.node_id() != node_id
                    {
                        conn.close(0u32.into(), b"handshake_mismatch");
                        last_error = Some(AegisError::Crypto(
                            "peer handshake did not match TLS Ed25519 identity".into(),
                        ));
                        continue;
                    }
                }
                Ok(Some(WireMessage::ErrorFrame { message, .. })) => {
                    last_error = Some(AegisError::Network(message));
                    continue;
                }
                Ok(_) => {
                    last_error = Some(AegisError::Network("expected peer Handshake".into()));
                    continue;
                }
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            }

            // Read TransferOffer
            let offered_manifest = match read_wire_frame(&mut recv).await {
                Ok(Some(WireMessage::TransferOffer { manifest, .. })) => *manifest,
                Ok(Some(WireMessage::ErrorFrame { message, .. })) => {
                    last_error = Some(AegisError::Network(message));
                    continue;
                }
                Ok(_) => {
                    last_error = Some(AegisError::Network("expected TransferOffer".into()));
                    continue;
                }
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };

            if let Some(sid) = expected_session {
                if offered_manifest.session_id != sid {
                    last_error = Some(AegisError::Network(format!(
                        "peer offered session {} instead of expected {}",
                        offered_manifest.session_id, sid
                    )));
                    continue;
                }
            }

            if let Err(e) = verify_manifest_signature(&offered_manifest)
                .and_then(|_| validate_manifest_bounds(&offered_manifest))
            {
                conn.close(0u32.into(), b"bad_manifest");
                last_error = Some(e);
                continue;
            }

            if let Some(ref existing) = active_manifest {
                if existing.session_id != offered_manifest.session_id
                    || existing.r_enc != offered_manifest.r_enc
                {
                    last_error = Some(AegisError::Network(
                        "fallback peer offered incompatible manifest".into(),
                    ));
                    continue;
                }
            } else {
                active_manifest = Some(offered_manifest.clone());
                resume_store = Some(ChunkResumeStore::open_or_create(
                    staging_dir,
                    &offered_manifest,
                )?);
            }

            let store = resume_store.as_mut().expect("initialized resume store");
            let missing = store.missing_chunks();

            if let Err(e) = write_wire_frame(
                &mut send,
                &WireMessage::TransferAccept {
                    session_id: offered_manifest.session_id,
                    missing_chunks: missing.clone(),
                },
            )
            .await
            {
                last_error = Some(e);
                continue;
            }

            if !serving_peers.contains(&tls_peer.node_id) {
                serving_peers.push(tls_peer.node_id);
            }

            // Stream & verify missing chunks in contiguous batches
            let mut peer_poisoned = false;
            let mut peer_stream_failed = false;
            let mut peer_bytes_verified: u64 = 0;
            let mut chunks_since_ack: u64 = 0;

            for (start_idx, count) in contiguous_batches(&missing, CHUNK_REQUEST_BATCH_SIZE) {
                if let Err(e) = write_wire_frame(
                    &mut send,
                    &WireMessage::ChunkRequest {
                        session_id: offered_manifest.session_id,
                        start_chunk_idx: start_idx,
                        count,
                    },
                )
                .await
                {
                    last_error = Some(e);
                    peer_stream_failed = true;
                    break;
                }

                for offset in 0..count {
                    let expected_idx = start_idx + offset as u64;
                    let frame = match read_wire_frame(&mut recv).await {
                        Ok(Some(f)) => f,
                        Ok(None) => {
                            last_error = Some(AegisError::Network(
                                "peer closed stream before finishing chunk batch".into(),
                            ));
                            peer_stream_failed = true;
                            break;
                        }
                        Err(e) => {
                            last_error = Some(e);
                            peer_stream_failed = true;
                            break;
                        }
                    };

                    let WireMessage::VerifiedChunkFrame {
                        session_id: frame_sid,
                        chunk_idx,
                        ciphertext,
                        merkle_sibling_path,
                        blake3_sibling_path,
                    } = frame
                    else {
                        last_error = Some(AegisError::Network(
                            "unexpected frame while streaming chunks".into(),
                        ));
                        peer_stream_failed = true;
                        break;
                    };

                    let verify_result: Result<(), String> = (|| {
                        if frame_sid != offered_manifest.session_id {
                            return Err("frame session_id mismatch".into());
                        }
                        if chunk_idx != expected_idx {
                            return Err(format!(
                                "unexpected chunk_idx {chunk_idx} (expected {expected_idx})"
                            ));
                        }
                        let exp_len = expected_chunk_len(&offered_manifest, chunk_idx)
                            .map_err(|e| e.to_string())?;
                        if ciphertext.len() != exp_len {
                            return Err(format!(
                                "chunk {chunk_idx} length {} != expected {exp_len}",
                                ciphertext.len()
                            ));
                        }
                        verify_chunk_merkle_dual(
                            chunk_idx,
                            offered_manifest.total_chunks,
                            &ciphertext,
                            &merkle_sibling_path,
                            &blake3_sibling_path,
                            &offered_manifest.r_enc,
                            &offered_manifest.r_blake3_enc,
                        )
                    })();

                    if let Err(reason) = verify_result {
                        // Drop poisoned chunk in RAM without EVER touching disk!
                        drop(ciphertext);
                        self.reputation
                            .slash_poisoned_chunk(&tls_peer.node_id, chunk_idx);
                        let _ = write_wire_frame(
                            &mut send,
                            &WireMessage::ErrorFrame {
                                session_id: Some(offered_manifest.session_id),
                                code: ERR_CHUNK_MERKLE_POISONING,
                                message: format!("CHUNK_MERKLE_POISONING: {reason}"),
                            },
                        )
                        .await;
                        conn.close(
                            quinn::VarInt::from_u32(ERR_CHUNK_MERKLE_POISONING as u32),
                            b"CHUNK_MERKLE_POISONING",
                        );
                        last_error = Some(AegisError::IntegrityFailure { chunk_idx, reason });
                        peer_poisoned = true;
                        break;
                    }

                    // Verification passed: reward peer and persist to BitVec + .enc.part
                    self.reputation.record_valid_chunk(&tls_peer.node_id);
                    store.record_verified_chunk(chunk_idx, &ciphertext)?;
                    peer_bytes_verified += ciphertext.len() as u64;
                    chunks_since_ack += 1;

                    if chunks_since_ack >= VOUCHER_ACK_INTERVAL_CHUNKS {
                        voucher_nonce += 1;
                        let voucher = build_signed_p2p_voucher(
                            &offered_manifest.session_id,
                            &tls_peer.node_id,
                            peer_bytes_verified,
                            voucher_nonce,
                            receiver_profile,
                        );
                        if write_wire_frame(
                            &mut send,
                            &WireMessage::BandwidthVoucherAck { voucher },
                        )
                        .await
                        .is_ok()
                        {
                            vouchers_sent += 1;
                        }
                        chunks_since_ack = 0;
                    }
                }

                if peer_poisoned || peer_stream_failed {
                    break;
                }
            }

            if peer_poisoned || peer_stream_failed || !store.is_complete() {
                continue;
            }

            // All encrypted chunks are verified and stored on disk.
            if !sign_and_request_key {
                // Fairness check mode: do NOT send PreReceiptSigned; confirm sender does not leak k_file.
                let _ = send.finish();
                if let Ok(Ok(Some(WireMessage::KeyRevealFrame { .. }))) =
                    tokio::time::timeout(key_wait_timeout, read_wire_frame(&mut recv)).await
                {
                    return Err(AegisError::Network(
                        "fairness violation: sender revealed k_file without PreReceiptSigned"
                            .into(),
                    ));
                }
                conn.close(0u32.into(), b"done_no_key_request");
                let encrypted_chunks = store.assemble_encrypted_chunks()?;
                return Ok(QuicDownloadOutcome {
                    manifest: offered_manifest,
                    encrypted_chunks,
                    k_file: None,
                    serving_peers,
                    banned_peers: self.reputation.banned_peers(),
                    vouchers_sent,
                    resume_file_path: store.resume_file_path().to_path_buf(),
                    part_file_path: store.part_file_path().to_path_buf(),
                });
            }

            // Sign PreReceiptSigned over `pre_receipt_signing_bytes(&session_id, &r_enc)`
            let pre_bytes =
                pre_receipt_signing_bytes(&offered_manifest.session_id, &offered_manifest.r_enc);
            let recv_sk = SigningKey::from_bytes(&receiver_profile.ed25519_seed);
            let recv_sig = recv_sk.sign(&pre_bytes);

            write_wire_frame(
                &mut send,
                &WireMessage::PreReceiptSigned {
                    session_id: offered_manifest.session_id,
                    receiver_pub: receiver_profile.public_bundle.ed25519_pub,
                    receiver_sig: recv_sig.to_bytes().to_vec(),
                    evm_receiver_sig: Vec::new(),
                },
            )
            .await?;

            match tokio::time::timeout(key_wait_timeout, read_wire_frame(&mut recv)).await {
                Ok(Ok(Some(WireMessage::KeyRevealFrame {
                    session_id: k_sid,
                    k_file,
                }))) => {
                    if k_sid != offered_manifest.session_id {
                        return Err(AegisError::Network(
                            "KeyRevealFrame session_id mismatch".into(),
                        ));
                    }
                    if compute_key_commitment(&k_file) != offered_manifest.k_commit {
                        return Err(AegisError::IntegrityFailure {
                            chunk_idx: 0,
                            reason: "revealed k_file does not match manifest.k_commit".into(),
                        });
                    }
                    let _ = send.finish();
                    conn.close(0u32.into(), b"complete");
                    let encrypted_chunks = store.assemble_encrypted_chunks()?;
                    return Ok(QuicDownloadOutcome {
                        manifest: offered_manifest,
                        encrypted_chunks,
                        k_file: Some(k_file),
                        serving_peers,
                        banned_peers: self.reputation.banned_peers(),
                        vouchers_sent,
                        resume_file_path: store.resume_file_path().to_path_buf(),
                        part_file_path: store.part_file_path().to_path_buf(),
                    });
                }
                Ok(Ok(Some(WireMessage::ErrorFrame { message, .. }))) => {
                    last_error = Some(AegisError::Network(message));
                    continue;
                }
                Ok(Ok(_)) => {
                    return Err(AegisError::Timeout(
                        "unexpected frame or EOF while waiting for KeyRevealFrame".into(),
                    ));
                }
                Ok(Err(e)) => {
                    return Err(e);
                }
                Err(_) => {
                    return Err(AegisError::Timeout(format!(
                        "timed out waiting {:?} for KeyRevealFrame after PreReceiptSigned",
                        key_wait_timeout
                    )));
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            AegisError::Network("all candidate peers failed or were banned".into())
        }))
    }

    /// Gracefully shuts down the QUIC endpoint and accept loop.
    pub async fn shutdown(mut self) -> AegisResult<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.endpoint.close(0u32.into(), b"node_shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.accept_task).await;
        Ok(())
    }
}

fn contiguous_batches(indices: &[u64], max_batch: usize) -> Vec<(u64, u32)> {
    if indices.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = indices[0];
    let mut count = 1usize;
    for &idx in &indices[1..] {
        if idx == start + count as u64 && count < max_batch {
            count += 1;
        } else {
            out.push((start, count as u32));
            start = idx;
            count = 1;
        }
    }
    out.push((start, count as u32));
    out
}

fn build_signed_p2p_voucher(
    session_id: &SessionId,
    peer_id: &NodeId,
    cumulative_bytes: u64,
    voucher_nonce: u64,
    payer_profile: &SecretKeyProfile,
) -> BandwidthVoucher {
    let mut voucher = BandwidthVoucher {
        session_id: *session_id,
        relay_id: peer_id.0,
        relay_evm_addr: [0u8; 20],
        cumulative_bytes,
        cumulative_reward: cumulative_bytes as u128,
        voucher_nonce,
        expiry: now_unix() + 3600,
        payer_pubkey: payer_profile.public_bundle.ed25519_pub,
        payer_evm_addr: payer_profile.public_bundle.evm_address,
        signature: Vec::new(),
        evm_signature: Vec::new(),
    };
    let sk = SigningKey::from_bytes(&payer_profile.ed25519_seed);
    voucher.signature = sk.sign(&voucher.signing_bytes()).to_bytes().to_vec();
    voucher
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{decode_punch_packet, LocalRendezvousServer, RendezvousClient};
    use aegis_types::PublicKeyBundle;
    use rand::RngCore;
    use tempfile::TempDir;
    use tokio::net::UdpSocket;

    fn test_profile(seed_byte: u8) -> SecretKeyProfile {
        let ed_seed = [seed_byte; 32];
        let sk = SigningKey::from_bytes(&ed_seed);
        let ed_pub = sk.verifying_key().to_bytes();
        SecretKeyProfile {
            ed25519_seed: ed_seed,
            x25519_secret: [seed_byte.wrapping_add(1); 32],
            ml_kem_768_dk: vec![0u8; 2400],
            evm_secret_key: [seed_byte.wrapping_add(2); 32],
            public_bundle: PublicKeyBundle {
                ed25519_pub: ed_pub,
                x25519_pub: [seed_byte.wrapping_add(3); 32],
                ml_kem_768_ek: vec![0u8; 1184],
                evm_address: [seed_byte; 20],
            },
        }
    }

    fn random_session_id() -> SessionId {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        SessionId(b)
    }

    #[tokio::test]
    async fn test_quic_mutual_auth_multi_chunk_transfer_and_vouchers() {
        let sender_prof = test_profile(0x11);
        let receiver_prof = test_profile(0x22);

        // 17 chunks (> 1 MiB) so periodic BandwidthVoucherAck (every 16 chunks) fires!
        let payload_len = CHUNK_SIZE * 16 + 12_345;
        let mut plaintext = vec![0u8; payload_len];
        rand::thread_rng().fill_bytes(&mut plaintext);
        let k_file = [0x99u8; 32];
        let session_id = random_session_id();

        let session = HostedSession::from_plaintext(
            session_id,
            &sender_prof,
            Some(receiver_prof.public_bundle.ed25519_pub),
            &plaintext,
            k_file,
            now_unix() + 3600,
        );

        let sender_node =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender_prof.clone())
                .await
                .unwrap();
        let hosted_ref = sender_node.host_session(session);

        let receiver_node =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver_prof.clone())
                .await
                .unwrap();
        let staging = TempDir::new().unwrap();

        let outcome = receiver_node
            .download_from_peers(
                &[sender_node.local_addr()],
                Some(session_id),
                staging.path(),
                &receiver_prof,
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();

        assert_eq!(outcome.manifest.session_id, session_id);
        assert_eq!(outcome.k_file, Some(k_file));
        assert_eq!(outcome.encrypted_chunks.len(), 17);
        assert_eq!(outcome.vouchers_sent, 1);
        assert_eq!(outcome.serving_peers, vec![sender_node.node_id()]);
        assert!(outcome.banned_peers.is_empty());
        assert!(outcome.resume_file_path.exists());
        assert!(outcome.part_file_path.exists());
        assert_eq!(hosted_ref.recorded_pre_receipts().len(), 1);
        assert_eq!(hosted_ref.recorded_vouchers().len(), 1);

        // Decrypt FairSwap chunks and confirm byte-for-byte plaintext reconstruction
        let mut reconstructed = Vec::with_capacity(payload_len);
        for (i, enc_chunk) in outcome.encrypted_chunks.iter().enumerate() {
            reconstructed
                .extend_from_slice(&fairswap_transform_chunk(&k_file, i as u64, enc_chunk));
        }
        assert_eq!(reconstructed, plaintext);

        receiver_node.shutdown().await.unwrap();
        sender_node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_bit_flip_poisoning_rejected_before_disk_and_resumes_from_honest_peer() {
        let sender_orig = test_profile(0x31);
        let malicious_peer_prof = test_profile(0x32);
        let honest_peer_prof = test_profile(0x33);
        let receiver_prof = test_profile(0x34);

        let payload_len = CHUNK_SIZE * 3 + 777; // 4 chunks: 0, 1, 2, 3
        let mut plaintext = vec![0u8; payload_len];
        rand::thread_rng().fill_bytes(&mut plaintext);
        let k_file = [0x55u8; 32];
        let session_id = random_session_id();

        let honest_session = HostedSession::from_plaintext(
            session_id,
            &sender_orig,
            Some(receiver_prof.public_bundle.ed25519_pub),
            &plaintext,
            k_file,
            now_unix() + 3600,
        );

        // Malicious peer clones the session but flips 1 bit in chunk 2!
        let mut malicious_session = honest_session.clone();
        let mut poisoned_chunk_2 = honest_session.encrypted_chunks[2].clone();
        poisoned_chunk_2[1024] ^= 0x01;
        malicious_session
            .poison_chunk_overrides
            .insert(2, poisoned_chunk_2.clone());

        let mal_node = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), malicious_peer_prof)
            .await
            .unwrap();
        mal_node.host_session(malicious_session);

        let honest_node = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), honest_peer_prof)
            .await
            .unwrap();
        honest_node.host_session(honest_session.clone());

        let receiver_node =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver_prof.clone())
                .await
                .unwrap();
        let staging = TempDir::new().unwrap();

        // First attempt ONLY against malicious peer -> chunks 0 & 1 are verified & saved,
        // chunk 2 triggers immediate ban and MUST NOT write poisoned bytes to disk!
        let err = receiver_node
            .download_from_peers(
                &[mal_node.local_addr()],
                Some(session_id),
                staging.path(),
                &receiver_prof,
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AegisError::IntegrityFailure { chunk_idx: 2, .. }
        ));
        assert!(receiver_node.reputation().is_banned(&mal_node.node_id()));
        assert!(receiver_node.reputation().score(&mal_node.node_id()) <= 0);

        // Inspect staging files directly on disk to confirm poisoned chunk 2 was NEVER written!
        let store_check =
            ChunkResumeStore::open_or_create(staging.path(), &honest_session.manifest).unwrap();
        assert!(store_check.is_chunk_verified(0));
        assert!(store_check.is_chunk_verified(1));
        assert!(!store_check.is_chunk_verified(2));
        assert!(!store_check.is_chunk_verified(3));
        assert_eq!(store_check.missing_chunks(), vec![2, 3]);
        let part_bytes = std::fs::read(store_check.part_file_path()).unwrap();
        // Chunk 2 offset is 2 * CHUNK_SIZE; poisoned bytes must not appear there.
        if part_bytes.len() >= 2 * CHUNK_SIZE + 1025 {
            assert_ne!(
                &part_bytes[2 * CHUNK_SIZE..2 * CHUNK_SIZE + poisoned_chunk_2.len()],
                poisoned_chunk_2.as_slice()
            );
        }

        // Now pass BOTH [mal_node, honest_node] -> receiver skips banned mal_node,
        // resumes ONLY missing chunks [2, 3] from honest_node, verifies PreReceipt -> KeyReveal!
        let outcome = receiver_node
            .download_from_peers(
                &[mal_node.local_addr(), honest_node.local_addr()],
                Some(session_id),
                staging.path(),
                &receiver_prof,
                true,
                Duration::from_secs(5),
            )
            .await
            .unwrap();

        assert_eq!(outcome.k_file, Some(k_file));
        assert!(outcome.banned_peers.contains(&mal_node.node_id()));
        assert_eq!(outcome.serving_peers, vec![honest_node.node_id()]);
        assert_eq!(outcome.encrypted_chunks, honest_session.encrypted_chunks);

        receiver_node.shutdown().await.unwrap();
        honest_node.shutdown().await.unwrap();
        mal_node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_pre_receipt_fairness_guard_and_key_withhold_timeout() {
        let sender_prof = test_profile(0x41);
        let receiver_prof = test_profile(0x42);

        let plaintext = b"FairSwap atomic exchange test payload".repeat(3000);
        let k_file = [0x77u8; 32];
        let session_id = random_session_id();

        let session = HostedSession::from_plaintext(
            session_id,
            &sender_prof,
            Some(receiver_prof.public_bundle.ed25519_pub),
            &plaintext,
            k_file,
            now_unix() + 3600,
        );

        let sender_node =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender_prof.clone())
                .await
                .unwrap();
        let hosted = sender_node.host_session(session);

        let receiver_node =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver_prof.clone())
                .await
                .unwrap();

        // 1. Download without signing PreReceipt -> sender MUST NOT reveal k_file
        let staging_1 = TempDir::new().unwrap();
        let no_key_outcome = receiver_node
            .download_from_peers(
                &[sender_node.local_addr()],
                Some(session_id),
                staging_1.path(),
                &receiver_prof,
                false,
                Duration::from_millis(150),
            )
            .await
            .unwrap();
        assert_eq!(no_key_outcome.k_file, None);
        assert!(hosted.recorded_pre_receipts().is_empty());

        // 2. Direct QUIC stream sending forged PreReceiptSigned -> sender MUST reject and withhold k_file
        let client_cfg =
            build_quinn_client_config(&receiver_prof, Some(sender_node.node_id())).unwrap();
        let conn = receiver_node
            .endpoint
            .connect_with(client_cfg, sender_node.local_addr(), AEGIS_DISCOVERY_SNI)
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_wire_frame(
            &mut send,
            &WireMessage::Handshake {
                protocol_version: PROTOCOL_VERSION,
                node_id: receiver_node.node_id(),
                public_bundle: receiver_prof.public_bundle.clone(),
                capabilities: vec![format!("session:{}", session_id.to_hex())],
            },
        )
        .await
        .unwrap();
        let _ = read_wire_frame(&mut recv).await.unwrap(); // sender Handshake
        let _ = read_wire_frame(&mut recv).await.unwrap(); // TransferOffer
        write_wire_frame(
            &mut send,
            &WireMessage::PreReceiptSigned {
                session_id,
                receiver_pub: receiver_prof.public_bundle.ed25519_pub,
                receiver_sig: vec![0xAA; 64], // forged signature
                evm_receiver_sig: vec![],
            },
        )
        .await
        .unwrap();
        let reply = read_wire_frame(&mut recv).await.unwrap();
        assert!(matches!(
            reply,
            Some(WireMessage::ErrorFrame {
                code: ERR_INVALID_PRE_RECEIPT,
                ..
            })
        ));
        assert!(hosted.recorded_pre_receipts().is_empty());
        conn.close(0u32.into(), b"done");

        // 3. Sender with `withhold_key_reveal: true` records valid PreReceiptSigned and triggers Timeout
        let sid_withhold = random_session_id();
        let mut withhold_session = HostedSession::from_plaintext(
            sid_withhold,
            &sender_prof,
            Some(receiver_prof.public_bundle.ed25519_pub),
            &plaintext,
            k_file,
            now_unix() + 3600,
        );
        withhold_session.withhold_key_reveal = true;
        let hosted_withhold = sender_node.host_session(withhold_session);

        let staging_2 = TempDir::new().unwrap();
        let timeout_err = receiver_node
            .download_from_peers(
                &[sender_node.local_addr()],
                Some(sid_withhold),
                staging_2.path(),
                &receiver_prof,
                true,
                Duration::from_millis(250),
            )
            .await
            .unwrap_err();
        assert!(matches!(timeout_err, AegisError::Timeout(_)));
        assert_eq!(hosted_withhold.recorded_pre_receipts().len(), 1);

        receiver_node.shutdown().await.unwrap();
        sender_node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_rendezvous_discovery_and_hole_punch_probe() {
        let rdv = LocalRendezvousServer::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer_a = test_profile(0x51);
        let advertised: SocketAddr = "127.0.0.1:44123".parse().unwrap();

        let reg_addr = RendezvousClient::register(rdv.local_addr(), &peer_a, Some(advertised))
            .await
            .unwrap();
        assert_eq!(reg_addr, advertised);

        let looked_up = RendezvousClient::lookup(rdv.local_addr(), &peer_a.public_bundle.node_id())
            .await
            .unwrap()
            .expect("peer record should exist");
        assert_eq!(looked_up.addr, advertised);
        assert_eq!(looked_up.public_bundle, peer_a.public_bundle);

        // Live UDP hole-punching probe over localhost sockets
        let punch_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let punch_src = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nonce = RendezvousClient::send_hole_punch(
            &punch_src,
            &peer_a.public_bundle.node_id(),
            punch_target.local_addr().unwrap(),
            2,
            Duration::from_millis(10),
        )
        .await
        .unwrap();

        let mut buf = [0u8; 128];
        let (n, _) = punch_target.recv_from(&mut buf).await.unwrap();
        let (parsed_id, parsed_nonce) = decode_punch_packet(&buf[..n]).expect("valid punch packet");
        assert_eq!(parsed_id, peer_a.public_bundle.node_id());
        assert_eq!(parsed_nonce, nonce);

        rdv.shutdown().await.unwrap();
    }
}
