//! End-to-End Acceptance & Security Tests for AegisTransit Lite Mode (`--mode ephemeral`),
//! `AegisTransferTicket` (`aegis1...`), RAM-only Zeroized Blind Relays, and `SettlementBackend`.

use aegis_cli::lite::{
    run_lite_receive, run_lite_send, LiteReceiveOptions, LiteSendOptions, LiteSendReady,
    LiteTransport,
};
use aegis_crypto::{
    build_single_chunk_fraud_proof, generate_key_profile, prepare_transfer, sign_ed25519,
    sign_pre_receipt,
};
use aegis_erasure::{derive_blind_mailbox_id, encode_encrypted_shards};
use aegis_ledger::{
    ephemeral_ack_signing_bytes, BackendCommitInput, BackendCommitReceipt, BackendFinalizeOutcome,
    BftDagLedger, DeliveryAcknowledgment, EphemeralBackend, FairSwapBackend, SettlementBackend,
    SettlementMode,
};
use aegis_relay::{BlindRelayClient, BlindRelayServer, RelayHandle, RelaySwarmClient};
use aegis_types::{
    AegisError, AegisTransferTicket, ErasureCodingConfig, FileMetadataPlain,
    TransferCommitmentInput, TransferSettlementStatus,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::sync::oneshot;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn start_ephemeral_relays(count: usize) -> Vec<RelayHandle> {
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let prof = generate_key_profile().expect("relay profile");
        let h = BlindRelayServer::start_ephemeral(
            "127.0.0.1:0".parse().unwrap(),
            64 * 1024 * 1024,
            3600,
            Duration::from_millis(50),
            prof,
        )
        .await
        .expect("start ephemeral relay");
        handles.push(h);
    }
    handles
}

#[tokio::test]
async fn test_lite_mode_rs_6_4_swarm_and_purge_zeroization() {
    let sender = generate_key_profile().expect("sender");
    let receiver = generate_key_profile().expect("receiver");
    let relays = start_ephemeral_relays(10).await;
    let relay_urls: Vec<String> = relays.iter().map(|r| r.base_url()).collect();

    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let src_file = src_dir.path().join("telemetry-lite.bin");
    let mut payload = vec![0u8; 250_000];
    OsRng.fill_bytes(&mut payload);
    std::fs::write(&src_file, &payload).unwrap();

    let send_out = run_lite_send(LiteSendOptions {
        file_path: src_file,
        receiver_pub: Some(receiver.public_bundle.clone()),
        sender_profile: Some(sender),
        transport: LiteTransport::RelaySwarm,
        local_relay: false,
        relay_urls: relay_urls.clone(),
        erasure_config: ErasureCodingConfig {
            data_shards: 6,
            parity_shards: 4,
        },
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        wait_secs: 0,
        ttl_secs: 600,
        ticket_out: None,
        print_banner: false,
        ready_tx: None,
    })
    .await
    .expect("lite send");

    assert!(send_out.ticket_string.starts_with("aegis1"));
    let decoded = AegisTransferTicket::decode(&send_out.ticket_string).expect("ticket decode");
    assert_eq!(decoded, send_out.ticket);
    assert_eq!(decoded.mode, "ephemeral");
    assert!(decoded.encrypted_key_envelope.is_some());

    // Verify shards are stored in RAM on each relay before receive
    for h in &relays {
        assert_eq!(h.state().health().stored_shards, 1);
        assert!(h.state().health().used_bytes > 0);
    }

    let recv_out = run_lite_receive(LiteReceiveOptions {
        ticket: Some(send_out.ticket_string.clone()),
        mailbox: None,
        relays: vec![],
        out: dst_dir.path().to_path_buf(),
        receiver_profile: Some(receiver),
        k_file_override: None,
        purge_secret_override: None,
        print_banner: false,
    })
    .await
    .expect("lite receive");

    let restored = std::fs::read(&recv_out.output_path).unwrap();
    assert_eq!(restored, payload);
    assert_eq!(recv_out.bytes_written, payload.len());
    assert_eq!(recv_out.purged_relays, 10);
    assert!(recv_out.zeroized_bytes > 0);

    // Every relay must now have 0 stored shards, 0 used bytes, and total_zeroized_bytes > 0
    for h in relays {
        let purged = h
            .wait_for_mailbox_purge(&send_out.mailbox_id, Duration::from_secs(1))
            .await;
        assert!(purged);
        let health = h.state().health();
        assert_eq!(health.stored_shards, 0);
        assert_eq!(health.stored_manifests, 0);
        assert_eq!(health.used_bytes, 0);
        assert!(health.total_zeroized_bytes > 0);
        h.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn test_lite_mode_corrupted_chunk_and_poisoned_shard_rejection() {
    let sender = generate_key_profile().expect("sender");
    let receiver = generate_key_profile().expect("receiver");
    let relays = start_ephemeral_relays(3).await;
    let relay_urls: Vec<String> = relays.iter().map(|r| r.base_url()).collect();

    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let src_file = src_dir.path().join("integrity-check.bin");
    let mut payload = vec![0u8; 140_000];
    OsRng.fill_bytes(&mut payload);
    std::fs::write(&src_file, &payload).unwrap();

    let send_out = run_lite_send(LiteSendOptions {
        file_path: src_file,
        receiver_pub: Some(receiver.public_bundle.clone()),
        sender_profile: Some(sender.clone()),
        transport: LiteTransport::RelaySwarm,
        local_relay: false,
        relay_urls: relay_urls.clone(),
        erasure_config: ErasureCodingConfig {
            data_shards: 2,
            parity_shards: 1,
        },
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        wait_secs: 0,
        ttl_secs: 600,
        ticket_out: None,
        print_banner: false,
        ready_tx: None,
    })
    .await
    .expect("lite send");

    // 1. Ticket with tampered r_blake3_enc must be rejected BEFORE plaintext decryption / disk write
    let mut bad_ticket = send_out.ticket.clone();
    bad_ticket.r_blake3_enc[0] ^= 0xFF;
    let bad_ticket_str = bad_ticket.encode().unwrap();

    let bad_res = run_lite_receive(LiteReceiveOptions {
        ticket: Some(bad_ticket_str),
        mailbox: None,
        relays: vec![],
        out: dst_dir.path().to_path_buf(),
        receiver_profile: Some(receiver.clone()),
        k_file_override: None,
        purge_secret_override: None,
        print_banner: false,
    })
    .await;
    assert!(matches!(bad_res, Err(AegisError::IntegrityFailure { .. })));
    assert!(!dst_dir.path().join("integrity-check.bin").exists());

    // 2. Poisoned shard upload directly to relay must be rejected by BLAKE3 integrity check
    let client = BlindRelayClient::new(&relay_urls[0]).unwrap();
    let mut existing = client.fetch_shards(&send_out.mailbox_id).await.unwrap();
    assert!(!existing.is_empty());
    let mut poisoned_shard = existing.remove(0);
    poisoned_shard.payload[0] ^= 0xAA;
    let upload_err = client.upload_shard_ephemeral(&poisoned_shard).await;
    assert!(matches!(
        upload_err,
        Err(AegisError::Relay(_)) | Err(AegisError::IntegrityFailure { .. })
    ));

    // 3. EphemeralBackend SingleChunkFraudProof dispute check
    let meta = FileMetadataPlain {
        filename: "fraud.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let bad_prep = prepare_transfer(
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        None,
        None,
        None,
        now_unix() + 600,
        None,
        Some((1, 0x77)),
    )
    .expect("prepare fraudulent transfer");
    let backend = EphemeralBackend::new();
    backend
        .commit(BackendCommitInput::ephemeral(
            bad_prep.manifest.session_id,
            bad_prep.manifest.r_blake3_enc,
            bad_prep.manifest.r_enc,
            bad_prep.manifest.r_plain,
            bad_prep.manifest.k_commit,
            bad_prep.manifest.total_chunks,
            sender.public_bundle.ed25519_pub,
            receiver.public_bundle.ed25519_pub,
            Some(bad_prep.manifest.purge_commit),
        ))
        .await
        .unwrap();
    backend
        .release_key(&bad_prep.manifest.session_id, bad_prep.k_file)
        .await
        .unwrap();
    let fraud_proof = build_single_chunk_fraud_proof(
        bad_prep.manifest.session_id,
        1,
        bad_prep.encrypted_chunks[1].clone(),
        &bad_prep.enc_tree,
        &bad_prep.plain_tree,
    )
    .unwrap();
    let dispute_out = backend.dispute(fraud_proof).await.unwrap();
    assert!(matches!(
        dispute_out,
        BackendFinalizeOutcome::Ephemeral {
            purge_authorized: true,
            ..
        }
    ));
    assert!(backend.is_disputed(&bad_prep.manifest.session_id));

    for h in relays {
        h.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn test_lite_mode_rs_6_4_four_relay_failure_recovery() {
    let sender = generate_key_profile().expect("sender");
    let receiver = generate_key_profile().expect("receiver");
    let mut relays = start_ephemeral_relays(10).await;
    let relay_urls: Vec<String> = relays.iter().map(|r| r.base_url()).collect();

    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let src_file = src_dir.path().join("resilient-rs64.bin");
    let mut payload = vec![0u8; 321_999];
    OsRng.fill_bytes(&mut payload);
    std::fs::write(&src_file, &payload).unwrap();

    let send_out = run_lite_send(LiteSendOptions {
        file_path: src_file,
        receiver_pub: Some(receiver.public_bundle.clone()),
        sender_profile: Some(sender),
        transport: LiteTransport::RelaySwarm,
        local_relay: false,
        relay_urls,
        erasure_config: ErasureCodingConfig {
            data_shards: 6,
            parity_shards: 4,
        },
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        wait_secs: 0,
        ttl_secs: 600,
        ticket_out: None,
        print_banner: false,
        ready_tx: None,
    })
    .await
    .expect("lite send");

    // Kill 4 out of 10 relays mid-flight!
    for dead in relays.drain(6..10) {
        dead.shutdown().await.unwrap();
    }

    // 6 surviving relays must reconstruct bit-exact payload with ZERO ledger/EVM running
    let recv_out = run_lite_receive(LiteReceiveOptions {
        ticket: Some(send_out.ticket_string),
        mailbox: None,
        relays: vec![],
        out: dst_dir.path().to_path_buf(),
        receiver_profile: Some(receiver),
        k_file_override: None,
        purge_secret_override: None,
        print_banner: false,
    })
    .await
    .expect("lite receive with 4 dead relays");

    assert_eq!(std::fs::read(&recv_out.output_path).unwrap(), payload);
    assert_eq!(recv_out.purged_relays, 6);

    for h in relays {
        assert_eq!(h.state().health().stored_shards, 0);
        assert_eq!(h.state().health().used_bytes, 0);
        h.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn test_lite_mode_local_relay_lifecycle_and_auto_shutdown() {
    let receiver = generate_key_profile().expect("receiver");
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let src_file = src_dir.path().join("local-relay-ephemeral.dat");
    let mut payload = vec![0u8; 95_432];
    OsRng.fill_bytes(&mut payload);
    std::fs::write(&src_file, &payload).unwrap();

    let (ready_tx, ready_rx) = oneshot::channel::<LiteSendReady>();
    let send_task = tokio::spawn(run_lite_send(LiteSendOptions {
        file_path: src_file,
        receiver_pub: Some(receiver.public_bundle.clone()),
        sender_profile: None,
        transport: LiteTransport::Auto,
        local_relay: true,
        relay_urls: vec![],
        erasure_config: ErasureCodingConfig {
            data_shards: 6,
            parity_shards: 4,
        },
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        wait_secs: 15,
        ttl_secs: 600,
        ticket_out: None,
        print_banner: false,
        ready_tx: Some(ready_tx),
    }));

    let ready = ready_rx.await.expect("sender ready");
    assert!(ready.ticket_string.starts_with("aegis1"));
    assert_eq!(ready.relay_endpoints.len(), 1);

    let start = Instant::now();
    let recv_out = run_lite_receive(LiteReceiveOptions {
        ticket: Some(ready.ticket_string),
        mailbox: None,
        relays: vec![],
        out: dst_dir.path().to_path_buf(),
        receiver_profile: Some(receiver),
        k_file_override: None,
        purge_secret_override: None,
        print_banner: false,
    })
    .await
    .expect("lite receive from local relay");

    assert_eq!(std::fs::read(&recv_out.output_path).unwrap(), payload);
    assert_eq!(recv_out.purged_relays, 1);

    let send_outcome = send_task.await.expect("join send").expect("send outcome");
    assert!(send_outcome.purged_on_local_relay);
    assert!(send_outcome.local_relay_zeroized_bytes > 0);
    // Must wake up immediately on PurgeToken rather than waiting the full 15s timeout
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn test_backward_compat_mailbox_relays_fetch_and_settlement_backend_contract() {
    // Part A: --mailbox + --relays fetch flow without ticket
    let sender = generate_key_profile().expect("sender");
    let receiver = generate_key_profile().expect("receiver");
    let relays = start_ephemeral_relays(2).await;
    let relay_urls: Vec<String> = relays.iter().map(|r| r.base_url()).collect();

    let payload = b"Backward compatible mailbox + relays Lite Mode payload".repeat(300);
    let meta = FileMetadataPlain {
        filename: "compat-mailbox.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl = now_unix() + 600;
    let rs_cfg = ErasureCodingConfig {
        data_shards: 2,
        parity_shards: 2,
    };
    let prep = prepare_transfer(
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        None,
        None,
        None,
        ttl,
        Some(rs_cfg),
        None,
    )
    .unwrap();
    let mb = derive_blind_mailbox_id(&prep.k_env, &prep.manifest.session_id);
    let stream = bincode::serialize(&prep.encrypted_chunks).unwrap();
    let shards = encode_encrypted_shards(
        &stream,
        rs_cfg,
        prep.manifest.session_id,
        &prep.k_env,
        &prep.purge_secret,
        ttl,
    )
    .unwrap();

    let swarm = RelaySwarmClient::new(&relay_urls).unwrap();
    swarm
        .upload_distributed_ephemeral(&mb, Some(&prep.manifest), &shards)
        .await
        .unwrap();

    let out_dir = TempDir::new().unwrap();
    let recv_out = run_lite_receive(LiteReceiveOptions {
        ticket: None,
        mailbox: Some(mb.to_hex()),
        relays: relay_urls,
        out: out_dir.path().to_path_buf(),
        receiver_profile: Some(receiver.clone()),
        k_file_override: Some(prep.k_file),
        purge_secret_override: Some(prep.purge_secret),
        print_banner: false,
    })
    .await
    .expect("mailbox+relays receive");
    assert_eq!(std::fs::read(&recv_out.output_path).unwrap(), payload);

    for h in relays {
        assert_eq!(h.state().health().stored_shards, 0);
        h.shutdown().await.unwrap();
    }

    // Part B: Unified SettlementBackend polymorphism (EphemeralBackend vs FairSwapBackend)
    let eph_backend: std::sync::Arc<dyn SettlementBackend> =
        std::sync::Arc::new(EphemeralBackend::new());
    let fs_ledger = std::sync::Arc::new(BftDagLedger::new(4).unwrap());
    let fs_backend: std::sync::Arc<dyn SettlementBackend> =
        std::sync::Arc::new(FairSwapBackend::new(fs_ledger.clone()));

    assert_eq!(eph_backend.mode(), SettlementMode::Ephemeral);
    assert_eq!(fs_backend.mode(), SettlementMode::FairSwap);

    // Run EphemeralBackend full flow
    let sid_e = prep.manifest.session_id;
    let c_e = eph_backend
        .commit(BackendCommitInput::ephemeral(
            sid_e,
            prep.manifest.r_blake3_enc,
            prep.manifest.r_enc,
            prep.manifest.r_plain,
            prep.manifest.k_commit,
            prep.manifest.total_chunks,
            sender.public_bundle.ed25519_pub,
            receiver.public_bundle.ed25519_pub,
            Some(prep.manifest.purge_commit),
        ))
        .await
        .unwrap();
    assert!(matches!(c_e, BackendCommitReceipt::Ephemeral { .. }));

    let ack_sig = sign_ed25519(
        &receiver.ed25519_seed,
        &ephemeral_ack_signing_bytes(&sid_e, &prep.manifest.r_blake3_enc, &prep.manifest.r_enc),
    );
    eph_backend
        .acknowledge_delivery(DeliveryAcknowledgment {
            session_id: sid_e,
            r_blake3_enc: prep.manifest.r_blake3_enc,
            r_enc: prep.manifest.r_enc,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            receiver_sig: ack_sig.to_vec(),
        })
        .await
        .unwrap();
    eph_backend.release_key(&sid_e, prep.k_file).await.unwrap();
    assert_eq!(
        eph_backend.fetch_key(&sid_e).await.unwrap(),
        Some(prep.k_file)
    );
    let fin_e = eph_backend.finalize(&sid_e).await.unwrap();
    assert!(matches!(
        fin_e,
        BackendFinalizeOutcome::Ephemeral {
            purge_authorized: true,
            ..
        }
    ));

    // Run FairSwapBackend full flow
    let now = now_unix();
    let fs_input = BackendCommitInput::from_fairswap(
        TransferCommitmentInput {
            session_id: sid_e,
            c_transfer: prep.manifest.c_transfer,
            r_enc: prep.manifest.r_enc,
            r_plain: prep.manifest.r_plain,
            k_commit: prep.manifest.k_commit,
            total_chunks: prep.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: 100,
            sender_collateral: 100,
            voucher_pool_deposit: 50,
            t_receipt_deadline: now + 600,
            t_reveal_deadline: now + 1200,
            t_dispute_window_secs: 0,
        },
        prep.manifest.r_blake3_enc,
    );
    let c_f = fs_backend.commit(fs_input).await.unwrap();
    assert!(matches!(c_f, BackendCommitReceipt::FairSwap(_)));
    let pre_sig = sign_pre_receipt(&receiver, &sid_e, &prep.manifest.r_enc);
    fs_backend
        .acknowledge_delivery(DeliveryAcknowledgment {
            session_id: sid_e,
            r_blake3_enc: prep.manifest.r_blake3_enc,
            r_enc: prep.manifest.r_enc,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            receiver_sig: pre_sig.to_vec(),
        })
        .await
        .unwrap();
    fs_backend.release_key(&sid_e, prep.k_file).await.unwrap();
    assert_eq!(
        fs_backend.fetch_key(&sid_e).await.unwrap(),
        Some(prep.k_file)
    );
    fs_ledger.advance_clock_secs(1);
    let fin_f = fs_backend.finalize(&sid_e).await.unwrap();
    match fin_f {
        BackendFinalizeOutcome::FairSwap(rec) => {
            assert_eq!(rec.status, TransferSettlementStatus::Finalized);
        }
        _ => panic!("expected FairSwap finalize outcome"),
    }
}
