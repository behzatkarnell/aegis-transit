//! Frictionless "Lite Mode" (`--mode ephemeral`) orchestration for AegisTransit.
//!
//! Uses Hybrid PQ KEM (`X25519 + ML-KEM-768`), FairSwap/Keccak256/BLAKE3 chunk roots,
//! `ChaCha20-Poly1305` key envelopes inside `aegis1...` tickets, and RAM-only zeroized
//! blind relays — with zero blockchain, zero BFT consensus, zero EVM RPC, and zero Groth16 ZK.

use crate::bundle::{default_session_dir, load_sender_vault};
use aegis_crypto::{
    decrypt_and_verify_chunks, decrypt_metadata, generate_key_profile, hybrid_decapsulate,
    prepare_transfer, sign_ed25519, verify_manifest, Blake3StreamTree, KeccakMerkleTree,
};
use aegis_erasure::{
    derive_blind_mailbox_id, encode_encrypted_shards, reconstruct_encrypted_stream,
};
use aegis_ledger::{
    ephemeral_ack_signing_bytes, BackendCommitInput, DeliveryAcknowledgment, EphemeralBackend,
    SettlementBackend,
};
use aegis_net::{HostedSession, QuicTransferNode};
use aegis_relay::{BlindRelayServer, RelayHandle, RelaySwarmClient};
use aegis_types::{
    AegisError, AegisResult, AegisTransferTicket, ErasureCodingConfig, FileMetadataPlain,
    MailboxId, PublicKeyBundle, PurgeToken, SecretKeyProfile, SessionId, TransferManifest,
    AEGIS_TICKET_VERSION,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

const KEY_ENVELOPE_AEAD_INFO: &str = "aegis-v1-lite-key-envelope";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Transport routing preference for Lite Mode (`--transport`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LiteTransport {
    Auto,
    Direct,
    RelaySwarm,
}

fn derive_key_envelope_aead_key(k_env: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(KEY_ENVELOPE_AEAD_INFO, k_env))
}

/// Seals `k_file (32B) || purge_secret (32B)` with `ChaCha20-Poly1305` under `K_env`,
/// binding `session_id` as AAD. Layout: `nonce (12B) || ciphertext_with_tag (80B)`.
pub fn seal_key_envelope(
    k_env: &[u8; 32],
    session_id: &SessionId,
    k_file: &[u8; 32],
    purge_secret: &[u8; 32],
) -> AegisResult<Vec<u8>> {
    let mut plaintext = Zeroizing::new([0u8; 64]);
    plaintext[..32].copy_from_slice(k_file);
    plaintext[32..].copy_from_slice(purge_secret);

    let key = derive_key_envelope_aead_key(k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| AegisError::Crypto(format!("ChaCha20Poly1305 init failed: {e}")))?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_ref(),
                aad: &session_id.0,
            },
        )
        .map_err(|e| AegisError::Crypto(format!("key envelope AEAD encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates `(k_file, purge_secret)` from a Lite Mode key envelope.
pub fn open_key_envelope(
    k_env: &[u8; 32],
    session_id: &SessionId,
    envelope: &[u8],
) -> AegisResult<([u8; 32], [u8; 32])> {
    if envelope.len() < 12 + 64 + 16 {
        return Err(AegisError::Crypto(
            "encrypted_key_envelope too short for nonce + 64B payload + Poly1305 tag".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = envelope.split_at(12);
    let key = derive_key_envelope_aead_key(k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| AegisError::Crypto(format!("ChaCha20Poly1305 init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let mut plain = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &session_id.0,
                },
            )
            .map_err(|_| {
                AegisError::Crypto(
                    "encrypted_key_envelope authentication failed (wrong K_env or tampered ticket)"
                        .into(),
                )
            })?,
    );
    if plain.len() != 64 {
        return Err(AegisError::Crypto(format!(
            "unexpected key envelope plaintext length {}, expected 64",
            plain.len()
        )));
    }
    let mut k_file = [0u8; 32];
    let mut purge_secret = [0u8; 32];
    k_file.copy_from_slice(&plain[..32]);
    purge_secret.copy_from_slice(&plain[32..]);
    plain.zeroize();
    Ok((k_file, purge_secret))
}

/// Configuration for [`run_lite_send`].
pub struct LiteSendOptions {
    pub file_path: PathBuf,
    pub receiver_pub: Option<PublicKeyBundle>,
    pub sender_profile: Option<SecretKeyProfile>,
    pub transport: LiteTransport,
    pub local_relay: bool,
    pub relay_urls: Vec<String>,
    pub erasure_config: ErasureCodingConfig,
    pub listen_addr: SocketAddr,
    pub wait_secs: u64,
    pub ttl_secs: u64,
    pub ticket_out: Option<PathBuf>,
    pub print_banner: bool,
    pub ready_tx: Option<oneshot::Sender<LiteSendReady>>,
}

/// Immediate ticket & endpoint metadata emitted once upload/hosting completes (before purge wait).
#[derive(Clone, Debug)]
pub struct LiteSendReady {
    pub ticket: AegisTransferTicket,
    pub ticket_string: String,
    pub session_id: SessionId,
    pub mailbox_id: MailboxId,
    pub relay_endpoints: Vec<String>,
    pub direct_peers: Vec<String>,
}

/// Final outcome returned by [`run_lite_send`] after purge wait / clean shutdown.
#[derive(Clone, Debug)]
pub struct LiteSendOutcome {
    pub ticket: AegisTransferTicket,
    pub ticket_string: String,
    pub session_id: SessionId,
    pub mailbox_id: MailboxId,
    pub relay_endpoints: Vec<String>,
    pub direct_peers: Vec<String>,
    pub purged_on_local_relay: bool,
    pub local_relay_zeroized_bytes: u64,
}

fn save_ephemeral_receiver_hint(
    session_id: &SessionId,
    profile: &SecretKeyProfile,
) -> AegisResult<()> {
    let dir = default_session_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.lite-recv.json", session_id.to_hex()));
    let json = serde_json::to_string_pretty(profile).map_err(|e| {
        AegisError::Serialization(format!("ephemeral receiver hint encode failed: {e}"))
    })?;
    std::fs::write(path, json)?;
    Ok(())
}

fn load_ephemeral_receiver_hint(session_id: &SessionId) -> Option<SecretKeyProfile> {
    let path = default_session_dir().join(format!("{}.lite-recv.json", session_id.to_hex()));
    let raw = std::fs::read_to_string(&path).ok()?;
    let prof = serde_json::from_str(&raw).ok();
    let _ = std::fs::remove_file(&path);
    prof
}

/// Executes a zero-blockchain, zero-ZK Lite Mode send (`--mode ephemeral`).
pub async fn run_lite_send(mut opts: LiteSendOptions) -> AegisResult<LiteSendOutcome> {
    let file_bytes = std::fs::read(&opts.file_path)?;
    let filename = opts
        .file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin")
        .to_string();

    let sender_profile = match opts.sender_profile.take() {
        Some(p) => p,
        None => generate_key_profile()?,
    };
    let (receiver_pub, ephemeral_recv_hint) = match opts.receiver_pub.take() {
        Some(pub_bundle) => (pub_bundle, None),
        None => {
            let eph_recv = generate_key_profile()?;
            let pub_b = eph_recv.public_bundle.clone();
            (pub_b, Some(eph_recv))
        }
    };

    let use_relays = match opts.transport {
        LiteTransport::RelaySwarm => {
            if !opts.local_relay && opts.relay_urls.is_empty() {
                return Err(AegisError::Relay(
                    "--transport relay-swarm requires --relays or --local-relay".into(),
                ));
            }
            true
        }
        LiteTransport::Direct => opts.local_relay || !opts.relay_urls.is_empty(),
        LiteTransport::Auto => opts.local_relay || !opts.relay_urls.is_empty(),
    };

    let meta = FileMetadataPlain {
        filename,
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl_secs = opts.ttl_secs.max(60);
    let ttl_expiry = now_unix().saturating_add(ttl_secs);

    let prepared = prepare_transfer(
        &sender_profile,
        &receiver_pub,
        &file_bytes,
        &meta,
        None,
        None,
        None,
        ttl_expiry,
        if use_relays {
            Some(opts.erasure_config)
        } else {
            None
        },
        None,
    )?;

    let sid = prepared.manifest.session_id;
    let mailbox_id = derive_blind_mailbox_id(&prepared.k_env, &sid);
    if let Some(ref eph_recv) = ephemeral_recv_hint {
        save_ephemeral_receiver_hint(&sid, eph_recv)?;
    }

    // Track in RAM-only EphemeralBackend (zero blockchain / BFT / EVM / Groth16)
    let backend = Arc::new(EphemeralBackend::new());
    backend
        .commit(BackendCommitInput::ephemeral(
            sid,
            prepared.manifest.r_blake3_enc,
            prepared.manifest.r_enc,
            prepared.manifest.r_plain,
            prepared.manifest.k_commit,
            prepared.manifest.total_chunks,
            sender_profile.public_bundle.ed25519_pub,
            receiver_pub.ed25519_pub,
            Some(prepared.manifest.purge_commit),
        ))
        .await?;

    let envelope = seal_key_envelope(
        &prepared.k_env,
        &sid,
        &prepared.k_file,
        &prepared.purge_secret,
    )?;

    let mut relay_endpoints = opts.relay_urls.clone();
    let mut direct_peers = Vec::new();
    let mut local_relay_handle: Option<RelayHandle> = None;
    let mut quic_node_opt: Option<QuicTransferNode> = None;

    if use_relays {
        if opts.local_relay {
            let relay_prof = generate_key_profile()?;
            let handle = BlindRelayServer::start_ephemeral(
                "127.0.0.1:0".parse().unwrap(),
                256 * 1024 * 1024,
                ttl_secs,
                Duration::from_millis(50),
                relay_prof,
            )
            .await?;
            relay_endpoints.push(handle.base_url());
            local_relay_handle = Some(handle);
        }

        let serialized_stream = bincode::serialize(&prepared.encrypted_chunks)
            .map_err(|e| AegisError::Serialization(format!("chunk serialize error: {e}")))?;
        let shards = encode_encrypted_shards(
            &serialized_stream,
            opts.erasure_config,
            sid,
            &prepared.k_env,
            &prepared.purge_secret,
            ttl_expiry,
        )?;
        let swarm = RelaySwarmClient::new(&relay_endpoints)?;
        let _up = swarm
            .upload_distributed_ephemeral(&mailbox_id, Some(&prepared.manifest), &shards)
            .await?;
    } else {
        let enc_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
            .map(|i| prepared.enc_tree.prove(i).map(|p| p.siblings))
            .collect::<AegisResult<_>>()?;
        let b3_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
            .map(|i| prepared.blake3_tree.prove(i))
            .collect::<AegisResult<_>>()?;
        let quic_node = QuicTransferNode::start(opts.listen_addr, sender_profile.clone()).await?;
        direct_peers.push(quic_node.local_addr().to_string());
        let hosted = HostedSession::new(
            prepared.manifest.clone(),
            prepared.encrypted_chunks.clone(),
            enc_sibs,
            b3_sibs,
            Some(prepared.k_file),
        );
        quic_node.host_session(hosted);
        quic_node_opt = Some(quic_node);
    }

    let ticket = AegisTransferTicket {
        version: AEGIS_TICKET_VERSION,
        mode: "ephemeral".into(),
        session_id: sid,
        mailbox_id,
        relay_endpoints: relay_endpoints.clone(),
        direct_peers: direct_peers.clone(),
        sender_ephemeral_pub: sender_profile.public_bundle.ed25519_pub,
        total_chunks: prepared.manifest.total_chunks,
        r_blake3_enc: prepared.manifest.r_blake3_enc,
        r_enc: prepared.manifest.r_enc,
        encrypted_key_envelope: Some(envelope),
    };
    let ticket_string = ticket.encode()?;

    if let Some(ref out_path) = opts.ticket_out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(out_path, format!("{ticket_string}\n"))?;
    }

    if opts.print_banner {
        println!("==================================================================");
        println!(" [TR] AegisTransit Lite Mode (Geçici RAM Aktarımı) Hazır!");
        println!(" [EN] AegisTransit Lite Mode (Ephemeral Transfer) Ready!");
        println!("------------------------------------------------------------------");
        println!(" Session ID      : {}", sid);
        println!(" Mailbox ID      : {}", mailbox_id);
        println!(" Chunks (64 KiB) : {}", prepared.manifest.total_chunks);
        println!(
            " R_blake3_enc    : 0x{}",
            hex::encode(prepared.manifest.r_blake3_enc)
        );
        println!(
            " R_enc           : 0x{}",
            hex::encode(prepared.manifest.r_enc)
        );
        if !relay_endpoints.is_empty() {
            println!(" Relays          : {}", relay_endpoints.join(","));
        }
        if !direct_peers.is_empty() {
            println!(" Direct QUIC     : {}", direct_peers.join(","));
        }
        println!("------------------------------------------------------------------");
        println!(" Aegis Transfer Ticket:");
        println!("{ticket_string}");
        println!("------------------------------------------------------------------");
        println!(" Receiver Command:");
        println!("   aegis receive --ticket {ticket_string} --output ./received");
        println!("==================================================================");
        let _ = std::io::stdout().flush();
    }

    if let Some(tx) = opts.ready_tx.take() {
        let _ = tx.send(LiteSendReady {
            ticket: ticket.clone(),
            ticket_string: ticket_string.clone(),
            session_id: sid,
            mailbox_id,
            relay_endpoints: relay_endpoints.clone(),
            direct_peers: direct_peers.clone(),
        });
    }

    let mut purged_on_local_relay = false;
    let mut local_relay_zeroized_bytes = 0u64;

    if let Some(handle) = local_relay_handle {
        if opts.wait_secs > 0 {
            purged_on_local_relay = handle
                .wait_for_mailbox_purge(&mailbox_id, Duration::from_secs(opts.wait_secs))
                .await;
        }
        local_relay_zeroized_bytes = handle.state().health().total_zeroized_bytes;
        let _ = handle.shutdown().await;
    } else if let Some(quic_node) = quic_node_opt {
        if opts.wait_secs > 0 {
            tokio::time::sleep(Duration::from_secs(opts.wait_secs)).await;
        }
        drop(quic_node);
    }

    Ok(LiteSendOutcome {
        ticket,
        ticket_string,
        session_id: sid,
        mailbox_id,
        relay_endpoints,
        direct_peers,
        purged_on_local_relay,
        local_relay_zeroized_bytes,
    })
}

/// Configuration for [`run_lite_receive`].
pub struct LiteReceiveOptions {
    pub ticket: Option<String>,
    pub mailbox: Option<String>,
    pub relays: Vec<String>,
    pub out: PathBuf,
    pub receiver_profile: Option<SecretKeyProfile>,
    pub k_file_override: Option<[u8; 32]>,
    pub purge_secret_override: Option<[u8; 32]>,
    pub print_banner: bool,
}

/// Result returned by [`run_lite_receive`].
#[derive(Clone, Debug)]
pub struct LiteReceiveOutcome {
    pub session_id: SessionId,
    pub mailbox_id: MailboxId,
    pub output_path: PathBuf,
    pub bytes_written: usize,
    pub purged_relays: usize,
    pub zeroized_bytes: u64,
}

fn resolve_output_file_path(out: &Path, filename: &str) -> AegisResult<PathBuf> {
    let safe_name = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("payload.bin");
    if out.is_dir() {
        return Ok(out.join(safe_name));
    }
    let raw_str = out.to_string_lossy();
    if raw_str.ends_with('/')
        || raw_str.ends_with('\\')
        || (out.extension().is_none() && !out.exists())
    {
        std::fs::create_dir_all(out)?;
        return Ok(out.join(safe_name));
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(out.to_path_buf())
}

/// Executes Lite Mode receive from `--ticket` or `--mailbox` + `--relays`.
pub async fn run_lite_receive(opts: LiteReceiveOptions) -> AegisResult<LiteReceiveOutcome> {
    let parsed_ticket = match opts.ticket {
        Some(ref raw) => Some(AegisTransferTicket::decode(raw)?),
        None => None,
    };

    let mailbox_id = match (&parsed_ticket, &opts.mailbox) {
        (Some(t), _) => t.mailbox_id,
        (None, Some(mb_hex)) => MailboxId::from_hex(mb_hex)?,
        (None, None) => {
            return Err(AegisError::Relay(
                "Lite Mode receive requires --ticket <aegis1...> or --mailbox <hex>".into(),
            ));
        }
    };

    let relay_urls: Vec<String> = if !opts.relays.is_empty() {
        opts.relays.clone()
    } else if let Some(ref t) = parsed_ticket {
        t.relay_endpoints.clone()
    } else {
        Vec::new()
    };

    let direct_peers: Vec<String> = parsed_ticket
        .as_ref()
        .map(|t| t.direct_peers.clone())
        .unwrap_or_default();

    let mut receiver_profile_opt = opts.receiver_profile;
    if receiver_profile_opt.is_none() {
        if let Some(ref t) = parsed_ticket {
            receiver_profile_opt = load_ephemeral_receiver_hint(&t.session_id);
        }
    }

    let manifest: TransferManifest;
    let encrypted_chunks: Vec<Vec<u8>>;
    let mut quic_k_file_opt: Option<[u8; 32]> = None;

    if !relay_urls.is_empty() {
        let swarm = RelaySwarmClient::new(&relay_urls)?;
        let fetched = swarm.fetch_surviving_shards(&mailbox_id).await?;
        if fetched.shards.is_empty() {
            return Err(AegisError::Relay(format!(
                "no shards found for mailbox {} across relays",
                mailbox_id
            )));
        }
        let stream = reconstruct_encrypted_stream(&fetched.shards)?;
        encrypted_chunks = bincode::deserialize(&stream).map_err(|e| {
            AegisError::Serialization(format!("encrypted chunk stream decode failed: {e}"))
        })?;
        manifest = fetched.manifest.ok_or_else(|| {
            AegisError::Relay(format!(
                "manifest missing from relays for mailbox {}",
                mailbox_id
            ))
        })?;
    } else if !direct_peers.is_empty() {
        let recv_prof = receiver_profile_opt.clone().ok_or_else(|| {
            AegisError::Crypto(
                "--profile <RECEIVER_SECRET_JSON> is required for direct QUIC Lite Mode receive"
                    .into(),
            )
        })?;
        let peers: Vec<SocketAddr> = direct_peers.iter().filter_map(|p| p.parse().ok()).collect();
        if peers.is_empty() {
            return Err(AegisError::Network(
                "no valid direct peer socket addresses in ticket".into(),
            ));
        }
        let expected_sid = parsed_ticket.as_ref().map(|t| t.session_id);
        let quic_recv =
            QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), recv_prof.clone()).await?;
        let staging = tempfile::TempDir::new()?;
        let dl = quic_recv
            .download_from_peers(
                &peers,
                expected_sid,
                staging.path(),
                &recv_prof,
                true,
                Duration::from_secs(10),
            )
            .await?;
        manifest = dl.manifest;
        encrypted_chunks = dl.encrypted_chunks;
        quic_k_file_opt = dl.k_file;
    } else {
        return Err(AegisError::Relay(
            "no --relays or direct_peers available for Lite Mode receive".into(),
        ));
    }

    verify_manifest(&manifest)?;

    if let Some(ref ticket) = parsed_ticket {
        if manifest.session_id != ticket.session_id {
            return Err(AegisError::Crypto(
                "relay manifest session_id does not match ticket.session_id".into(),
            ));
        }
        if manifest.total_chunks != ticket.total_chunks {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "manifest total_chunks does not match ticket.total_chunks".into(),
            });
        }
        if manifest.r_blake3_enc != ticket.r_blake3_enc {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "manifest r_blake3_enc does not match ticket.r_blake3_enc".into(),
            });
        }
        if manifest.r_enc != ticket.r_enc {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "manifest r_enc does not match ticket.r_enc".into(),
            });
        }
        if manifest.sender_pub.ed25519_pub != ticket.sender_ephemeral_pub {
            return Err(AegisError::Crypto(
                "manifest sender_pub does not match ticket.sender_ephemeral_pub".into(),
            ));
        }
    }

    // Verify encrypted ciphertext Merkle & BLAKE3 roots BEFORE plaintext decryption
    let b3_tree = Blake3StreamTree::from_enc_chunks(&encrypted_chunks)?;
    if b3_tree.root() != manifest.r_blake3_enc {
        return Err(AegisError::IntegrityFailure {
            chunk_idx: 0,
            reason: "encrypted chunk BLAKE3 root mismatch against r_blake3_enc".into(),
        });
    }
    let enc_tree = KeccakMerkleTree::from_enc_chunks(&encrypted_chunks)?;
    if enc_tree.root() != manifest.r_enc {
        return Err(AegisError::IntegrityFailure {
            chunk_idx: 0,
            reason: "encrypted chunk Keccak Merkle root mismatch against r_enc".into(),
        });
    }

    let receiver_profile = receiver_profile_opt.ok_or_else(|| {
        AegisError::Crypto(
            "--profile <RECEIVER_SECRET_JSON> is required to decapsulate K_env".into(),
        )
    })?;

    let k_env = hybrid_decapsulate(
        &receiver_profile,
        &manifest.sender_pub,
        &manifest.session_id,
        &manifest.kem_ciphertext,
    )?;
    let meta = decrypt_metadata(&k_env, &manifest.session_id, &manifest.encrypted_metadata)?;

    let mut purge_secret_opt = opts.purge_secret_override;
    let k_file = if let Some(kf) = opts.k_file_override {
        kf
    } else if let Some(env) = parsed_ticket
        .as_ref()
        .and_then(|t| t.encrypted_key_envelope.as_ref())
    {
        let (kf, ps) = open_key_envelope(&k_env, &manifest.session_id, env)?;
        if purge_secret_opt.is_none() {
            purge_secret_opt = Some(ps);
        }
        kf
    } else if let Some(kf) = quic_k_file_opt {
        kf
    } else if let Ok(vault) = load_sender_vault(&manifest.session_id.to_hex()) {
        if purge_secret_opt.is_none() {
            purge_secret_opt = Some(vault.purge_secret);
        }
        vault.k_file
    } else {
        return Err(AegisError::Crypto(
            "no encrypted_key_envelope in ticket and no k_file override/vault available".into(),
        ));
    };

    // Record ephemeral delivery acknowledgment in local RAM-only control plane
    let backend = EphemeralBackend::new();
    backend
        .commit(BackendCommitInput::ephemeral(
            manifest.session_id,
            manifest.r_blake3_enc,
            manifest.r_enc,
            manifest.r_plain,
            manifest.k_commit,
            manifest.total_chunks,
            manifest.sender_pub.ed25519_pub,
            receiver_profile.public_bundle.ed25519_pub,
            Some(manifest.purge_commit),
        ))
        .await?;
    let ack_msg = ephemeral_ack_signing_bytes(
        &manifest.session_id,
        &manifest.r_blake3_enc,
        &manifest.r_enc,
    );
    let ack_sig = sign_ed25519(&receiver_profile.ed25519_seed, &ack_msg);
    backend
        .acknowledge_delivery(DeliveryAcknowledgment {
            session_id: manifest.session_id,
            r_blake3_enc: manifest.r_blake3_enc,
            r_enc: manifest.r_enc,
            receiver_pub: receiver_profile.public_bundle.ed25519_pub,
            receiver_sig: ack_sig.to_vec(),
        })
        .await?;

    // Decrypt and verify plaintext chunks against r_plain before writing to disk
    let plain_bytes = decrypt_and_verify_chunks(&manifest, &encrypted_chunks, &k_file, None)
        .map_err(|fraud_proof| AegisError::IntegrityFailure {
            chunk_idx: fraud_proof.chunk_idx,
            reason: "decrypted chunk plaintext failed FairSwap r_plain verification".into(),
        })?;

    let _ = backend.finalize(&manifest.session_id).await?;

    let output_path = resolve_output_file_path(&opts.out, &meta.filename)?;
    std::fs::write(&output_path, &plain_bytes)?;

    let mut purged_relays = 0usize;
    let mut zeroized_bytes = 0u64;
    if !relay_urls.is_empty() {
        if let Some(purge_secret) = purge_secret_opt {
            let swarm = RelaySwarmClient::new(&relay_urls)?;
            let purge_report = swarm
                .broadcast_purge(&PurgeToken {
                    mailbox_id,
                    session_id: manifest.session_id,
                    purge_secret,
                })
                .await?;
            purged_relays = purge_report.purged_relays;
            zeroized_bytes = purge_report.total_zeroized_bytes;
        }
    }

    if opts.print_banner {
        println!("==================================================================");
        println!(" [TR] Lite Mode Dosya Doğrulandı ve Röle RAM'i Sıfırlandı!");
        println!(" [EN] Lite Mode File Verified & Relay RAM Zeroized!");
        println!("------------------------------------------------------------------");
        println!(" Output File     : {}", output_path.display());
        println!(" Bytes           : {}", plain_bytes.len());
        println!(" Purged Relays   : {}", purged_relays);
        println!(" Zeroized Bytes  : {}", zeroized_bytes);
        println!("==================================================================");
    }

    Ok(LiteReceiveOutcome {
        session_id: manifest.session_id,
        mailbox_id,
        output_path,
        bytes_written: plain_bytes.len(),
        purged_relays,
        zeroized_bytes,
    })
}
