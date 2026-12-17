//! Mandatory End-to-End Acceptance, Cryptographic Security, and Chaos Test Suite for AegisTransit.
//!
//! Covers all 6 mandatory chaos & security scenarios defined in Section 8:
//! 1. `test_direct_quic_pq_verified_transfer`
//! 2. `test_async_blind_relay_fault_tolerance_and_zeroize`
//! 3. `test_streaming_chunk_poisoning_rejection`
//! 4. `test_seller_fraud_single_leaf_slashing` (on BOTH `BftDagLedger` AND compiled `AegisEscrowFairSwap.sol` EVM bytecode!)
//! 5. `test_buyer_griefing_and_timeout_protection`
//! 6. `test_bandwidth_voucher_batch_settlement_and_replay_guard`

use aegis_cli::bundle::prepare_zk_bound_transfer;
use aegis_crypto::{
    create_signed_voucher, decrypt_and_verify_chunks, decrypt_metadata, generate_key_profile,
    hybrid_decapsulate, sign_pre_receipt, sign_pre_receipt_evm, KeccakMerkleTree,
};
use aegis_erasure::{
    derive_blind_mailbox_id, encode_encrypted_shards, reconstruct_encrypted_stream,
};
use aegis_ledger::{
    BftDagLedger, EvmLedgerClient, EvmSigner, InProcessRevmServer, SettlementLedger,
};
use aegis_net::{HostedSession, QuicTransferNode};
use aegis_relay::{secure_zeroize_and_unlink, BlindRelayServer, RelayConfig, RelaySwarmClient};
use aegis_types::{
    ErasureCodingConfig, FileMetadataPlain, PurgeToken, TransferCommitmentInput,
    TransferSettlementStatus, CHUNK_SIZE,
};
use aegis_zk::{generate_zk_delivery_proof, verify_zk_delivery_proof};
use rand::rngs::OsRng;
use rand::RngCore;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 1. Multi-megabyte random binary file transferred via Hybrid Post-Quantum KEM (`X25519 + ML-KEM-768`)
///    + Direct QUIC TLS 1.3 mutual-Ed25519 streaming, bit-for-bit equality check, and standalone
///    Arkworks Groth16 BN254 `ZkDeliveryProof` verification.
#[tokio::test]
async fn test_direct_quic_pq_verified_transfer() {
    let sender = generate_key_profile().expect("sender keygen");
    let receiver = generate_key_profile().expect("receiver keygen");
    let ledger = BftDagLedger::new(4).expect("4-notary BFT ledger");

    // 3.18 MiB random payload (51 chunks of 64 KiB)
    let file_len = 3 * 1024 * 1024 + 189_123;
    let mut original_bytes = vec![0u8; file_len];
    OsRng.fill_bytes(&mut original_bytes);

    let meta = FileMetadataPlain {
        filename: "pq-satellite-imagery.raw".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl = now_unix() + 3600;
    let (prepared, plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &original_bytes,
        &meta,
        ttl,
        None,
        None,
    )
    .expect("prepare transfer");
    assert_eq!(prepared.manifest.total_chunks, 51);
    assert_eq!(prepared.manifest.kem_ciphertext.ml_kem_768_ct.len(), 1088);

    // Anchor commitment on ledger (zero plaintext metadata on-chain)
    let ts = ledger.current_timestamp();
    let committed = ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: prepared.manifest.session_id,
            c_transfer: prepared.manifest.c_transfer,
            r_enc: prepared.manifest.r_enc,
            r_plain: prepared.manifest.r_plain,
            k_commit: prepared.manifest.k_commit,
            total_chunks: prepared.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: 100_000,
            sender_collateral: 100_000,
            voucher_pool_deposit: 20_000,
            t_receipt_deadline: ts + 600,
            t_reveal_deadline: ts + 1200,
            t_dispute_window_secs: 300,
        })
        .await
        .expect("commit transfer");
    assert_eq!(committed.status, TransferSettlementStatus::Committed);

    let enc_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.enc_tree.prove(i).unwrap().siblings)
        .collect();
    let b3_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.blake3_tree.prove(i).unwrap())
        .collect();

    let sender_node = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender.clone())
        .await
        .expect("start sender QUIC");
    let receiver_node = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone())
        .await
        .expect("start receiver QUIC");

    let hosted = HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_siblings,
        b3_siblings,
        Some(prepared.k_file),
    );
    let hosted_arc = sender_node.host_session(hosted);

    let staging = TempDir::new().unwrap();
    let dl = receiver_node
        .download_from_peers(
            &[sender_node.local_addr()],
            Some(prepared.manifest.session_id),
            staging.path(),
            &receiver,
            true,
            Duration::from_secs(15),
        )
        .await
        .expect("QUIC verified streaming download");

    // Verify Hybrid Post-Quantum decapsulation & ChaCha20-Poly1305 encrypted metadata
    let k_env_receiver = hybrid_decapsulate(
        &receiver,
        &sender.public_bundle,
        &dl.manifest.session_id,
        &dl.manifest.kem_ciphertext,
    )
    .expect("hybrid PQ decapsulate");
    assert_eq!(k_env_receiver, prepared.k_env);

    let recovered_meta = decrypt_metadata(
        &k_env_receiver,
        &dl.manifest.session_id,
        &dl.manifest.encrypted_metadata,
    )
    .expect("decrypt metadata");
    assert_eq!(recovered_meta, meta);

    // Verify decrypted payload matches original multi-MB random bytes bit-for-bit
    let k_file_revealed = dl.k_file.expect("atomic K_file reveal post PreReceipt");
    let plain_tree = KeccakMerkleTree::from_leaves(plain_leaves).unwrap();
    let reconstructed_file = decrypt_and_verify_chunks(
        &dl.manifest,
        &dl.encrypted_chunks,
        &k_file_revealed,
        Some(&plain_tree),
    )
    .expect("FairSwap chunk decryption & R_plain check");
    assert_eq!(reconstructed_file, original_bytes);

    // Settle on ledger & issue third-party Groth16 BN254 Zero-Knowledge Proof-of-Delivery
    let recorded_prs = hosted_arc.recorded_pre_receipts();
    assert_eq!(recorded_prs.len(), 1);
    let pre_sig = recorded_prs[0].receiver_sig.clone();

    ledger
        .submit_pre_receipt(&prepared.manifest.session_id, pre_sig.clone())
        .await
        .unwrap();
    ledger
        .reveal_key(&prepared.manifest.session_id, k_file_revealed)
        .await
        .unwrap();
    ledger.advance_clock_secs(305);
    let finalized = ledger
        .finalize_delivery(&prepared.manifest.session_id)
        .await
        .unwrap();
    assert_eq!(finalized.status, TransferSettlementStatus::Finalized);

    let zkp = generate_zk_delivery_proof(
        prepared.manifest.session_id,
        prepared.manifest.r_plain,
        prepared.manifest.r_enc,
        sender.public_bundle.ed25519_pub,
        receiver.public_bundle.ed25519_pub,
        prepared.manifest.k_commit,
        prepared.manifest.c_transfer,
        pre_sig,
        prepared.k_file,
        prepared.salt_256,
    )
    .expect("generate Groth16 ZkDeliveryProof");

    assert!(
        verify_zk_delivery_proof(&zkp, Some(&finalized.c_transfer))
            .expect("independent ZK auditor verify"),
        "Groth16 ZkDeliveryProof must pass independent auditor verification"
    );

    // Tampering with C_transfer must fail verification
    let mut wrong_c = finalized.c_transfer;
    wrong_c[0] ^= 0x01;
    assert!(!verify_zk_delivery_proof(&zkp, Some(&wrong_c)).unwrap());
}

/// 2. Reed-Solomon `(k=6, m=4)` upload across 10 Blind Ephemeral Relays, hard shutdown of 4 relays,
///    100% lossless recovery by receiver from the remaining 6 relays, and verification that
///    `PurgeToken` zeroizes (`0x00` overwrite) and removes shard files from disk.
#[tokio::test]
async fn test_async_blind_relay_fault_tolerance_and_zeroize() {
    let sender = generate_key_profile().unwrap();
    let receiver = generate_key_profile().unwrap();
    let rs_cfg = ErasureCodingConfig {
        data_shards: 6,
        parity_shards: 4,
    };

    // White-box verification of 0x00 disk overwrite before unlink in `secure_zeroize_and_unlink`
    {
        let zero_dir = TempDir::new().unwrap();
        let probe_file = zero_dir.path().join("probe.shard");
        let mut secret_ram = vec![0xA5u8; 4096];
        std::fs::write(&probe_file, &secret_ram).unwrap();
        let zeroized_len =
            secure_zeroize_and_unlink(&probe_file, Some(&mut secret_ram)).expect("zeroize");
        assert_eq!(zeroized_len, 4096);
        assert!(
            secret_ram.iter().all(|&b| b == 0),
            "RAM buffer must be zeroized"
        );
        assert!(
            !probe_file.exists(),
            "Shard file must be unlinked after zero-pass"
        );
    }

    // Boot 10 independent Blind Ephemeral Relay servers
    let mut relay_dirs = Vec::with_capacity(10);
    let mut relay_handles = Vec::with_capacity(10);
    let mut relay_urls = Vec::with_capacity(10);

    for _ in 0..10 {
        let dir = TempDir::new().unwrap();
        let relay_prof = generate_key_profile().unwrap();
        let handle = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir.path().to_path_buf(),
            max_storage_bytes: 32 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(60),
            relay_profile: relay_prof,
        })
        .await
        .unwrap();
        relay_urls.push(handle.base_url().to_string());
        relay_dirs.push(dir);
        relay_handles.push(Some(handle));
    }

    let mut payload = vec![0u8; 900 * 1024 + 321]; // ~900 KiB multi-chunk binary
    OsRng.fill_bytes(&mut payload);
    let meta = FileMetadataPlain {
        filename: "offline-drop.enc".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let (prepared, plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        now_unix() + 3600,
        Some(rs_cfg),
        None,
    )
    .unwrap();

    let encrypted_stream = bincode::serialize(&prepared.encrypted_chunks).unwrap();
    let shards = encode_encrypted_shards(
        &encrypted_stream,
        rs_cfg,
        prepared.manifest.session_id,
        &prepared.k_env,
        &prepared.purge_secret,
        now_unix() + 3600,
    )
    .unwrap();
    assert_eq!(shards.len(), 10);
    // Ephemeral pubkey used on shards must NOT match sender's persistent identity pubkey
    assert_ne!(shards[0].ephemeral_pub, sender.public_bundle.ed25519_pub);

    let mailbox_id = derive_blind_mailbox_id(&prepared.k_env, &prepared.manifest.session_id);
    let swarm = RelaySwarmClient::new(&relay_urls).unwrap();
    let upload_report = swarm
        .upload_distributed_signed(
            &mailbox_id,
            Some(&prepared.manifest),
            &shards,
            &sender,
            3,
            now_unix() + 3600,
        )
        .await
        .unwrap();
    assert_eq!(upload_report.uploaded_shards, 10);

    // Confirm all 10 relays currently hold 1 shard file on disk
    for dir in &relay_dirs {
        let count = std::fs::read_dir(dir.path().join("shards"))
            .unwrap()
            .filter_map(Result::ok)
            .count();
        assert_eq!(count, 1);
    }

    // Completely shut down 4 out of 10 relays (relays #0, #3, #6, #8)
    let crashed_indices = [0usize, 3, 6, 8];
    for &idx in &crashed_indices {
        let handle = relay_handles[idx].take().unwrap();
        let _ = handle.shutdown().await;
    }

    // Receiver comes online, derives the exact same Blind MailboxId via Hybrid PQ KEM, and pulls surviving 6 shards
    let fetched = swarm.fetch_surviving_shards(&mailbox_id).await.unwrap();
    assert_eq!(fetched.shards.len(), 6);
    assert_eq!(fetched.offline_relays.len(), 4);
    let pulled_manifest = fetched
        .manifest
        .expect("manifest retrieved from blind mailbox");

    let k_env_recv = hybrid_decapsulate(
        &receiver,
        &pulled_manifest.sender_pub,
        &pulled_manifest.session_id,
        &pulled_manifest.kem_ciphertext,
    )
    .unwrap();
    assert_eq!(
        derive_blind_mailbox_id(&k_env_recv, &pulled_manifest.session_id),
        mailbox_id
    );

    let reconstructed_stream = reconstruct_encrypted_stream(&fetched.shards).unwrap();
    let recovered_chunks: Vec<Vec<u8>> = bincode::deserialize(&reconstructed_stream).unwrap();
    let plain_tree = KeccakMerkleTree::from_leaves(plain_leaves).unwrap();
    let recovered_file = decrypt_and_verify_chunks(
        &pulled_manifest,
        &recovered_chunks,
        &prepared.k_file,
        Some(&plain_tree),
    )
    .unwrap();
    assert_eq!(recovered_file, payload);

    // Broadcast PurgeToken and verify every surviving relay zeroized and deleted its shard & manifest files
    let purge_report = swarm
        .broadcast_purge(&PurgeToken {
            mailbox_id,
            session_id: prepared.manifest.session_id,
            purge_secret: prepared.purge_secret,
        })
        .await
        .unwrap();
    assert_eq!(purge_report.purged_relays, 6);
    assert_eq!(purge_report.total_purged_shards, 6);
    assert!(purge_report.total_zeroized_bytes > 0);

    for (idx, handle_opt) in relay_handles.iter().enumerate() {
        if let Some(ref handle) = handle_opt {
            let shard_files = std::fs::read_dir(relay_dirs[idx].path().join("shards"))
                .unwrap()
                .filter_map(Result::ok)
                .count();
            assert_eq!(
                shard_files, 0,
                "Online relay #{idx} must have 0 shard files on disk after PurgeToken"
            );
            let client = aegis_relay::BlindRelayClient::new(handle.base_url()).unwrap();
            let health = client.health().await.unwrap();
            assert_eq!(health.stored_shards, 0);
            assert!(health.total_zeroized_bytes > 0);
        }
    }

    for h in relay_handles.into_iter().flatten() {
        let _ = h.shutdown().await;
    }
}

/// 3. Mid-stream 1-bit flip by a malicious QUIC peer in a `64 KiB` chunk:
///    Receiver rejects the poisoned chunk in RAM before writing to disk (`r_enc` Merkle check),
///    blacklists the malicious peer `NodeId`, and seamlessly resumes missing chunks from an honest peer.
#[tokio::test]
async fn test_streaming_chunk_poisoning_rejection() {
    let honest_sender = generate_key_profile().unwrap();
    let malicious_mirror = generate_key_profile().unwrap();
    let receiver = generate_key_profile().unwrap();

    // 12 chunks (~780 KiB)
    let mut data = vec![0u8; 12 * CHUNK_SIZE + 12_345];
    OsRng.fill_bytes(&mut data);
    let meta = FileMetadataPlain {
        filename: "firmware-image.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let (prepared, plain_leaves) = prepare_zk_bound_transfer(
        &honest_sender,
        &receiver.public_bundle,
        &data,
        &meta,
        now_unix() + 3600,
        None,
        None,
    )
    .unwrap();

    let enc_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.enc_tree.prove(i).unwrap().siblings)
        .collect();
    let b3_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.blake3_tree.prove(i).unwrap())
        .collect();

    let malicious_quic =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), malicious_mirror.clone())
            .await
            .unwrap();
    let honest_quic =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), honest_sender.clone())
            .await
            .unwrap();
    let receiver_quic = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone())
        .await
        .unwrap();

    // Malicious peer serves chunks 0..5 honestly, then flips a SINGLE BIT in 64 KiB chunk #6!
    let mut bad_session = HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_sibs.clone(),
        b3_sibs.clone(),
        Some(prepared.k_file),
    );
    let mut poisoned_chunk_6 = prepared.encrypted_chunks[6].clone();
    poisoned_chunk_6[32_768] ^= 0b0000_0001; // 1-bit flip right in the middle of 64 KiB chunk #6
    bad_session
        .poison_chunk_overrides
        .insert(6, poisoned_chunk_6.clone());
    malicious_quic.host_session(bad_session);

    // Honest peer serves clean chunks
    let good_session = HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_sibs,
        b3_sibs,
        Some(prepared.k_file),
    );
    honest_quic.host_session(good_session);

    // First test against ONLY malicious peer to prove chunk #6 is NEVER written to disk on rejection!
    let isolated_staging = TempDir::new().unwrap();
    let fail_res = receiver_quic
        .download_from_peers(
            &[malicious_quic.local_addr()],
            Some(prepared.manifest.session_id),
            isolated_staging.path(),
            &receiver,
            true,
            Duration::from_secs(5),
        )
        .await;
    assert!(
        fail_res.is_err(),
        "Download from solely malicious peer must fail on poisoned chunk #6"
    );
    let malicious_id = malicious_mirror.public_bundle.node_id();
    assert!(
        receiver_quic.reputation().is_banned(&malicious_id),
        "Malicious peer must be immediately blacklisted"
    );

    // Verify on disk in `isolated_staging` that poisoned chunk #6 bytes do NOT exist in `.enc.part`!
    let part_path = isolated_staging.path().join(format!(
        "{}.enc.part",
        prepared.manifest.session_id.to_hex()
    ));
    if part_path.exists() {
        let on_disk = std::fs::read(&part_path).unwrap();
        let offset_6 = 6 * CHUNK_SIZE;
        if on_disk.len() >= offset_6 + CHUNK_SIZE {
            assert_ne!(
                &on_disk[offset_6..offset_6 + CHUNK_SIZE],
                poisoned_chunk_6.as_slice(),
                "Poisoned chunk #6 must NEVER be written to disk!"
            );
        }
    }

    // Now test full automatic failover `[malicious_quic, honest_quic]` on a fresh receiver node:
    // Chunks 0..5 download from `malicious_quic`, chunk #6 bit-flip triggers instant rejection + ban,
    // and `BitVec` resume pulls ONLY remaining chunks 6..12 from `honest_quic`!
    let receiver_quic_2 = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone())
        .await
        .unwrap();
    let resume_staging = TempDir::new().unwrap();
    let outcome = receiver_quic_2
        .download_from_peers(
            &[malicious_quic.local_addr(), honest_quic.local_addr()],
            Some(prepared.manifest.session_id),
            resume_staging.path(),
            &receiver,
            true,
            Duration::from_secs(10),
        )
        .await
        .expect("Seamless BitVec failover to honest peer");

    assert!(receiver_quic_2.reputation().is_banned(&malicious_id));
    assert!(outcome.banned_peers.contains(&malicious_id));

    let plain_tree = KeccakMerkleTree::from_leaves(plain_leaves).unwrap();
    let verified_bytes = decrypt_and_verify_chunks(
        &outcome.manifest,
        &outcome.encrypted_chunks,
        &outcome.k_file.unwrap(),
        Some(&plain_tree),
    )
    .unwrap();
    assert_eq!(verified_bytes, data);
}

/// 4. Seller Fraud O(log N) Single-Leaf Merkle Slashing verified on BOTH:
///    - Mode A: `BftDagLedger` (`3f + 1` Ed25519 notary quorum)
///    - Mode B: `AegisEscrowFairSwap.sol` (real `solc-0.8.26` compiled EVM bytecode via `EvmLedgerClient` + `revm`!)
#[tokio::test]
async fn test_seller_fraud_single_leaf_slashing() {
    let sender = generate_key_profile().unwrap();
    let receiver = generate_key_profile().unwrap();

    // 16 chunks of 64 KiB (1 MiB file -> Merkle tree depth = log2(16) = 4 siblings!)
    let mut plain_file = vec![0u8; 16 * CHUNK_SIZE];
    OsRng.fill_bytes(&mut plain_file);
    let meta = FileMetadataPlain {
        filename: "dataset-1mb.parquet".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let corrupted_idx = 11usize;
    let (prepared_fraud, plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &plain_file,
        &meta,
        now_unix() + 3600,
        None,
        Some((corrupted_idx, 0x7F)), // Maliciously corrupt ciphertext chunk #11 BEFORE sealing `R_enc`!
    )
    .unwrap();

    // Receiver verifies `R_enc` succeeds (so all encrypted chunks appear valid during transit),
    // then after `K_file` reveal, detects `R_plain` mismatch at chunk #11 and extracts O(log N) fraud proof!
    let receiver_plain_tree = KeccakMerkleTree::from_leaves(plain_leaves).unwrap();
    assert_eq!(receiver_plain_tree.root(), prepared_fraud.manifest.r_plain);

    let fraud_proof = decrypt_and_verify_chunks(
        &prepared_fraud.manifest,
        &prepared_fraud.encrypted_chunks,
        &prepared_fraud.k_file,
        Some(&receiver_plain_tree),
    )
    .expect_err("Corrupted chunk #11 must yield SingleChunkFraudProof");

    assert_eq!(fraud_proof.chunk_idx, corrupted_idx as u64);
    assert_eq!(
        fraud_proof.merkle_proof_enc.siblings.len(),
        4,
        "O(log2 16) = 4 sibling hashes (128 bytes) instead of uploading full 1 MiB file!"
    );
    assert_eq!(fraud_proof.merkle_proof_plain.siblings.len(), 4);

    // ---- PART A: Mode A (`BftDagLedger`) Slashing Verification ----
    let bft_ledger = BftDagLedger::new(4).unwrap();
    let now_a = bft_ledger.current_timestamp();
    let escrow_a = 200_000u128;
    let collateral_a = 150_000u128;

    bft_ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: prepared_fraud.manifest.session_id,
            c_transfer: prepared_fraud.manifest.c_transfer,
            r_enc: prepared_fraud.manifest.r_enc,
            r_plain: prepared_fraud.manifest.r_plain,
            k_commit: prepared_fraud.manifest.k_commit,
            total_chunks: prepared_fraud.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: escrow_a,
            sender_collateral: collateral_a,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now_a + 600,
            t_reveal_deadline: now_a + 1200,
            t_dispute_window_secs: 600,
        })
        .await
        .unwrap();

    let pre_sig_ed = sign_pre_receipt(
        &receiver,
        &prepared_fraud.manifest.session_id,
        &prepared_fraud.manifest.r_enc,
    );
    bft_ledger
        .submit_pre_receipt(&prepared_fraud.manifest.session_id, pre_sig_ed.to_vec())
        .await
        .unwrap();
    bft_ledger
        .reveal_key(&prepared_fraud.manifest.session_id, prepared_fraud.k_file)
        .await
        .unwrap();

    let buyer_bal_before_a = bft_ledger.get_balance(&receiver.public_bundle.ed25519_pub);
    let slashed_bft = bft_ledger
        .dispute_delivery((*fraud_proof).clone())
        .await
        .expect("BftDagLedger single-leaf slashing");
    assert_eq!(
        slashed_bft.status,
        TransferSettlementStatus::DisputedSlashed
    );
    assert_eq!(slashed_bft.dispute_fraud_chunk, Some(corrupted_idx as u64));
    let buyer_bal_after_a = bft_ledger.get_balance(&receiver.public_bundle.ed25519_pub);
    assert_eq!(
        buyer_bal_after_a - buyer_bal_before_a,
        escrow_a + collateral_a,
        "Buyer must receive refunded escrow + slashed sender collateral on BftDagLedger"
    );
    assert!(bft_ledger.verify_full_dag_integrity().unwrap());

    // ---- PART B: Mode B (`AegisEscrowFairSwap.sol` Live EVM Bytecode) Slashing Verification ----
    let revm_node = InProcessRevmServer::spawn_with_extra_accounts(&[
        sender.public_bundle.evm_address,
        receiver.public_bundle.evm_address,
    ])
    .await
    .expect("start embedded revm RPC server");

    let artifact_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/out/AegisEscrowFairSwap.sol/AegisEscrowFairSwap.json");
    let sender_evm_signer = EvmSigner::from_secret_bytes(&sender.evm_secret_key).unwrap();
    let evm_client = EvmLedgerClient::deploy_from_foundry_artifact_with_signer(
        &revm_node.rpc_url,
        &artifact_path,
        Some(sender_evm_signer),
    )
    .await
    .expect("deploy AegisEscrowFairSwap.sol bytecode");
    evm_client
        .register_signer(&receiver.evm_secret_key)
        .unwrap();

    let escrow_eth: u128 = 2_000_000_000_000_000_000; // 2 ETH
    let collateral_eth: u128 = 1_500_000_000_000_000_000; // 1.5 ETH
    let now_b = now_unix();

    let evm_committed = evm_client
        .commit_transfer(TransferCommitmentInput {
            session_id: prepared_fraud.manifest.session_id,
            c_transfer: prepared_fraud.manifest.c_transfer,
            r_enc: prepared_fraud.manifest.r_enc,
            r_plain: prepared_fraud.manifest.r_plain,
            k_commit: prepared_fraud.manifest.k_commit,
            total_chunks: prepared_fraud.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: escrow_eth,
            sender_collateral: collateral_eth,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now_b + 600,
            t_reveal_deadline: now_b + 1200,
            t_dispute_window_secs: 600,
        })
        .await
        .expect("EVM commitTransfer");
    assert_eq!(evm_committed.status, TransferSettlementStatus::Committed);

    let pre_sig_evm = sign_pre_receipt_evm(
        &receiver,
        &prepared_fraud.manifest.session_id,
        &prepared_fraud.manifest.r_enc,
        evm_client.contract_address(),
        evm_client.chain_id(),
    )
    .unwrap();
    let evm_pre = evm_client
        .submit_pre_receipt(&prepared_fraud.manifest.session_id, pre_sig_evm)
        .await
        .expect("EVM submitPreReceipt");
    assert_eq!(
        evm_pre.status,
        TransferSettlementStatus::PreReceiptSubmitted
    );

    let evm_rev = evm_client
        .reveal_key(&prepared_fraud.manifest.session_id, prepared_fraud.k_file)
        .await
        .expect("EVM revealKey");
    assert_eq!(evm_rev.status, TransferSettlementStatus::KeyRevealed);

    let recv_eth_before = evm_client
        .get_eth_balance(&receiver.public_bundle.evm_address)
        .await
        .unwrap();
    let slashed_evm = evm_client
        .dispute_delivery(*fraud_proof)
        .await
        .expect("AegisEscrowFairSwap.sol on-chain 64 KiB Keccak256-CTR decrypt & slash");
    assert_eq!(
        slashed_evm.status,
        TransferSettlementStatus::DisputedSlashed
    );
    assert_eq!(slashed_evm.dispute_fraud_chunk, Some(corrupted_idx as u64));

    let recv_eth_after = evm_client
        .get_eth_balance(&receiver.public_bundle.evm_address)
        .await
        .unwrap();
    assert_eq!(
        recv_eth_after - recv_eth_before,
        escrow_eth + collateral_eth,
        "AegisEscrowFairSwap.sol must transfer escrow + slashed collateral to receiver!"
    );
}

/// 5. Buyer Griefing & Sender Key-Reveal Timeout Protection:
///    - Proves `K_file` NEVER leaks over QUIC or on-chain before receiver signs `PreReceipt`.
///    - Proves if receiver signs `PreReceipt` and sender withholds `K_file` past `t_reveal_deadline`,
///      receiver claims `ExpiredRefunded` and recovers escrow + slashed collateral.
#[tokio::test]
async fn test_buyer_griefing_and_timeout_protection() {
    let sender = generate_key_profile().unwrap();
    let receiver = generate_key_profile().unwrap();
    let ledger = BftDagLedger::new(4).unwrap();

    let payload = vec![0x77u8; 3 * CHUNK_SIZE + 500];
    let meta = FileMetadataPlain {
        filename: "escrowed-contract.pdf".into(),
        mime_type: "application/pdf".into(),
        created_at_unix: now_unix(),
    };
    let (prepared, _) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        now_unix() + 3600,
        None,
        None,
    )
    .unwrap();

    // Part 1: Over live QUIC, when buyer refuses to sign `PreReceipt` (`sign_and_request_key = false`),
    // `k_file` MUST be `None`!
    let enc_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.enc_tree.prove(i).unwrap().siblings)
        .collect();
    let b3_sibs: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.blake3_tree.prove(i).unwrap())
        .collect();

    let s_quic = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender.clone())
        .await
        .unwrap();
    let r_quic = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone())
        .await
        .unwrap();
    s_quic.host_session(HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_sibs,
        b3_sibs,
        Some(prepared.k_file),
    ));

    let staging = TempDir::new().unwrap();
    let grief_attempt = r_quic
        .download_from_peers(
            &[s_quic.local_addr()],
            Some(prepared.manifest.session_id),
            staging.path(),
            &receiver,
            false, // Buyer downloads all ciphertext chunks without signing PreReceipt!
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(
        grief_attempt.k_file.is_none(),
        "K_file must NEVER be revealed before receiver signs PreReceipt!"
    );

    // Part 2: Ledger also forbids `reveal_key` prior to `PreReceiptSubmitted`, and enforces
    // `ExpiredRefunded` if sender withholds `K_file` after receiver submits `PreReceipt`!
    let now = ledger.current_timestamp();
    let escrow = 90_000u128;
    let collateral = 60_000u128;
    ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: prepared.manifest.session_id,
            c_transfer: prepared.manifest.c_transfer,
            r_enc: prepared.manifest.r_enc,
            r_plain: prepared.manifest.r_plain,
            k_commit: prepared.manifest.k_commit,
            total_chunks: prepared.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: escrow,
            sender_collateral: collateral,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now + 300,
            t_reveal_deadline: now + 600,
            t_dispute_window_secs: 300,
        })
        .await
        .unwrap();

    // Premature reveal_key before PreReceipt MUST be rejected
    assert!(ledger
        .reveal_key(&prepared.manifest.session_id, prepared.k_file)
        .await
        .is_err());

    // Receiver submits valid PreReceipt
    let pre_sig = sign_pre_receipt(
        &receiver,
        &prepared.manifest.session_id,
        &prepared.manifest.r_enc,
    );
    ledger
        .submit_pre_receipt(&prepared.manifest.session_id, pre_sig.to_vec())
        .await
        .unwrap();

    // Premature timeout claim BEFORE `t_reveal_deadline` MUST fail
    assert!(ledger
        .claim_timeout(&prepared.manifest.session_id)
        .await
        .is_err());

    // Sender goes silent past `t_reveal_deadline` -> Receiver claims `ExpiredRefunded`!
    let buyer_before = ledger.get_balance(&receiver.public_bundle.ed25519_pub);
    ledger.advance_clock_secs(605);
    let expired = ledger
        .claim_timeout(&prepared.manifest.session_id)
        .await
        .expect("claim reveal timeout refund");
    assert_eq!(expired.status, TransferSettlementStatus::ExpiredRefunded);
    let buyer_after = ledger.get_balance(&receiver.public_bundle.ed25519_pub);
    assert_eq!(buyer_after - buyer_before, escrow + collateral);
}

/// 6. Blind Relay accumulates 50 sequential `BandwidthVoucher` micro-checks, settles only the
///    50th highest-reward voucher in a single batch transaction (verified on BOTH Relay + BFT + EVM!),
///    and deterministically rejects replay attacks with the same (`50`) or lower (`49`, `1`) nonce.
#[tokio::test]
async fn test_bandwidth_voucher_batch_settlement_and_replay_guard() {
    let payer = generate_key_profile().unwrap();
    let receiver = generate_key_profile().unwrap();
    let relay_profile = generate_key_profile().unwrap();

    // Start real BlindRelayServer to accumulate 50 sequential micro-vouchers
    let relay_dir = TempDir::new().unwrap();
    let relay_handle = BlindRelayServer::start(RelayConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        storage_dir: relay_dir.path().to_path_buf(),
        max_storage_bytes: 16 * 1024 * 1024,
        default_ttl_secs: 3600,
        reaper_interval: Duration::from_secs(60),
        relay_profile: relay_profile.clone(),
    })
    .await
    .unwrap();
    let relay_client = aegis_relay::BlindRelayClient::new(relay_handle.base_url()).unwrap();

    // Also deploy `AegisEscrowFairSwap.sol` on embedded `revm` AND initialize `BftDagLedger`
    let bft_ledger = BftDagLedger::new(4).unwrap();
    let revm_node = InProcessRevmServer::spawn_with_extra_accounts(&[
        payer.public_bundle.evm_address,
        receiver.public_bundle.evm_address,
        relay_profile.public_bundle.evm_address,
    ])
    .await
    .unwrap();
    let artifact_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/out/AegisEscrowFairSwap.sol/AegisEscrowFairSwap.json");
    let payer_signer = EvmSigner::from_secret_bytes(&payer.evm_secret_key).unwrap();
    let evm_client = EvmLedgerClient::deploy_from_foundry_artifact_with_signer(
        &revm_node.rpc_url,
        &artifact_path,
        Some(payer_signer),
    )
    .await
    .unwrap();

    let meta = FileMetadataPlain {
        filename: "stream.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let (prepared, _) = prepare_zk_bound_transfer(
        &payer,
        &receiver.public_bundle,
        b"voucher-anchor-payload",
        &meta,
        now_unix() + 3600,
        None,
        None,
    )
    .unwrap();
    let sid = prepared.manifest.session_id;
    let now = now_unix();

    let commit_input = TransferCommitmentInput {
        session_id: sid,
        c_transfer: prepared.manifest.c_transfer,
        r_enc: prepared.manifest.r_enc,
        r_plain: prepared.manifest.r_plain,
        k_commit: prepared.manifest.k_commit,
        total_chunks: prepared.manifest.total_chunks,
        sender_pub: payer.public_bundle.ed25519_pub,
        receiver_pub: receiver.public_bundle.ed25519_pub,
        sender_evm_addr: payer.public_bundle.evm_address,
        receiver_evm_addr: receiver.public_bundle.evm_address,
        escrow_payment: 10_000,
        sender_collateral: 10_000,
        voucher_pool_deposit: 100_000,
        t_receipt_deadline: now + 600,
        t_reveal_deadline: now + 1200,
        t_dispute_window_secs: 300,
    };
    bft_ledger
        .commit_transfer(commit_input.clone())
        .await
        .unwrap();
    evm_client.commit_transfer(commit_input).await.unwrap();

    // Generate & submit 50 sequential cumulative micro-vouchers to the Blind Relay
    let relay_id = relay_profile.public_bundle.node_id().0;
    let expiry = now + 7200;
    let mut all_vouchers = Vec::with_capacity(50);

    for nonce in 1..=50u64 {
        let v = create_signed_voucher(
            &payer,
            sid,
            relay_id,
            relay_profile.public_bundle.evm_address,
            nonce * (CHUNK_SIZE as u64),
            (nonce as u128) * 1_000, // cumulative reward: 1_000 .. 50_000
            nonce,
            expiry,
            evm_client.contract_address(),
            evm_client.chain_id(),
        )
        .unwrap();
        relay_client
            .submit_voucher(&v)
            .await
            .expect("relay accept monotonic voucher");
        all_vouchers.push(v);
    }

    // Relay rejects stale/duplicate nonce immediately
    assert!(relay_client
        .submit_voucher(&all_vouchers[49])
        .await
        .is_err());
    assert!(relay_client
        .submit_voucher(&all_vouchers[48])
        .await
        .is_err());

    // Relay retains ONLY the single highest voucher (#50, reward = 50_000)
    let highest_list = relay_client.highest_vouchers().await.unwrap();
    assert_eq!(highest_list.len(), 1);
    assert_eq!(highest_list[0].voucher_nonce, 50);
    assert_eq!(highest_list[0].cumulative_reward, 50_000);

    // Redeem the 50th voucher in ONE single batch tx on Mode A (`BftDagLedger`)
    let bft_receipt = bft_ledger
        .redeem_vouchers_batch(highest_list.clone())
        .await
        .expect("BFT batch voucher settlement");
    assert_eq!(bft_receipt.redeemed_count, 1);
    assert_eq!(bft_receipt.total_payout_wei, 50_000);
    assert_eq!(bft_ledger.get_balance(&relay_id), 50_000);

    // Replay nonce=50 and stale nonce=49 / nonce=1 on BftDagLedger -> MUST FAIL!
    assert!(bft_ledger
        .redeem_vouchers_batch(vec![all_vouchers[49].clone()])
        .await
        .is_err());
    assert!(bft_ledger
        .redeem_vouchers_batch(vec![all_vouchers[48].clone()])
        .await
        .is_err());
    assert!(bft_ledger
        .redeem_vouchers_batch(vec![all_vouchers[0].clone()])
        .await
        .is_err());

    // Redeem the exact same 50th voucher in ONE single batch tx on Mode B (`AegisEscrowFairSwap.sol` EVM)!
    let relay_eth_before = evm_client
        .get_eth_balance(&relay_profile.public_bundle.evm_address)
        .await
        .unwrap();
    let evm_receipt = evm_client
        .redeem_vouchers_batch(highest_list)
        .await
        .expect("EVM redeemRelayVouchersBatch");
    assert_eq!(evm_receipt.redeemed_count, 1);
    assert_eq!(evm_receipt.total_payout_wei, 50_000);
    let relay_eth_after = evm_client
        .get_eth_balance(&relay_profile.public_bundle.evm_address)
        .await
        .unwrap();
    assert_eq!(relay_eth_after - relay_eth_before, 50_000);
    assert_eq!(
        evm_client
            .highest_redeemed_nonce(&sid, &relay_profile.public_bundle.evm_address)
            .await
            .unwrap(),
        50
    );

    // Replay nonce=50 and stale nonce=49 on `AegisEscrowFairSwap.sol` -> MUST REVERT!
    assert!(evm_client
        .redeem_vouchers_batch(vec![all_vouchers[49].clone()])
        .await
        .is_err());
    assert!(evm_client
        .redeem_vouchers_batch(vec![all_vouchers[48].clone()])
        .await
        .is_err());

    let _ = relay_handle.shutdown().await;
}
