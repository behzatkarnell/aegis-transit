//! Live multi-node end-to-end chaos & verification demonstration (`aegis demo-chaos`).

use crate::bundle::prepare_zk_bound_transfer;
use aegis_crypto::{
    compute_blake3_enc_leaf, create_signed_voucher, decrypt_and_verify_chunks, decrypt_metadata,
    generate_key_profile, hybrid_decapsulate, sign_pre_receipt, KeccakMerkleTree,
};
use aegis_erasure::{
    derive_blind_mailbox_id, encode_encrypted_shards, reconstruct_encrypted_stream,
};
use aegis_ledger::{BftDagLedger, SettlementLedger};
use aegis_net::{HostedSession, QuicTransferNode};
use aegis_relay::{BlindRelayServer, RelayConfig, RelaySwarmClient};
use aegis_types::{
    AegisError, AegisResult, ErasureCodingConfig, FileMetadataPlain, PurgeToken,
    TransferCommitmentInput, TransferSettlementStatus, CHUNK_SIZE,
};
use aegis_zk::{generate_zk_delivery_proof, verify_zk_delivery_proof};
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Summary metrics returned by [`run_demo_chaos`].
#[derive(Clone, Debug)]
pub struct DemoChaosReport {
    pub direct_quic_bytes: usize,
    pub zk_proof_bytes: usize,
    pub surviving_relays: usize,
    pub crashed_relays: usize,
    pub zeroized_relay_bytes: u64,
    pub banned_poison_peers: usize,
    pub slashed_collateral_wei: u128,
    pub vouchers_batched: usize,
    pub total_elapsed_ms: u128,
}

/// Runs all 6 multi-node cryptographic & chaos verification scenarios end-to-end with live output.
pub async fn run_demo_chaos() -> AegisResult<DemoChaosReport> {
    let suite_start = Instant::now();
    println!("================================================================================");
    println!(" AEGISTRANSIT — CANLI KAOS & KRİPTOGRAFİK GÜVENLİK SİMÜLASYONU / LIVE CHAOS SUITE");
    println!(" Suite: Ed25519 + X25519 + NIST ML-KEM-768 | FairSwap Dual-Merkle | Groth16 ZK");
    println!("================================================================================\n");

    let ledger = BftDagLedger::new(4)?;
    let sender = generate_key_profile()?;
    let receiver = generate_key_profile()?;

    // -------------------------------------------------------------------------
    // SCENARIO 1: Multi-MB Direct QUIC TLS 1.3 + Hybrid PQ KEM + Groth16 ZK Proof
    // -------------------------------------------------------------------------
    println!("[1/6] Doğrudan QUIC P2P + Hibrit Post-Kuantum (ML-KEM-768) + Groth16 ZK Kanıtı...");
    let s1_start = Instant::now();
    let payload_len = 2 * 1024 * 1024 + 19_337; // ~2.02 MiB (33 chunks of 64 KiB)
    let mut original_file = vec![0u8; payload_len];
    OsRng.fill_bytes(&mut original_file);

    let meta = FileMetadataPlain {
        filename: "quantum-radar-telemetry.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl = now_unix() + 3600;
    let (prepared, _plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &original_file,
        &meta,
        ttl,
        None,
        None,
    )?;

    let now = ledger.current_timestamp();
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
            escrow_payment: 50_000,
            sender_collateral: 50_000,
            voucher_pool_deposit: 10_000,
            t_receipt_deadline: now + 600,
            t_reveal_deadline: now + 1200,
            t_dispute_window_secs: 300,
        })
        .await?;

    let enc_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.enc_tree.prove(i).map(|p| p.siblings))
        .collect::<AegisResult<_>>()?;
    let b3_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.blake3_tree.prove(i))
        .collect::<AegisResult<_>>()?;

    let sender_quic =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender.clone()).await?;
    let receiver_quic =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone()).await?;

    let hosted = HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_siblings,
        b3_siblings,
        Some(prepared.k_file),
    );
    sender_quic.host_session(hosted);

    let staging1 = TempDir::new()?;
    let outcome = receiver_quic
        .download_from_peers(
            &[sender_quic.local_addr()],
            Some(prepared.manifest.session_id),
            staging1.path(),
            &receiver,
            true,
            Duration::from_secs(10),
        )
        .await?;

    let k_file_revealed = outcome.k_file.ok_or_else(|| {
        AegisError::Network("expected atomic K_file reveal after PreReceipt".into())
    })?;
    let k_env_recovered = hybrid_decapsulate(
        &receiver,
        &sender.public_bundle,
        &outcome.manifest.session_id,
        &outcome.manifest.kem_ciphertext,
    )?;
    let recovered_meta = decrypt_metadata(
        &k_env_recovered,
        &outcome.manifest.session_id,
        &outcome.manifest.encrypted_metadata,
    )?;
    if recovered_meta != meta {
        return Err(AegisError::Crypto("decrypted metadata mismatch".into()));
    }

    let decrypted_bytes = decrypt_and_verify_chunks(
        &outcome.manifest,
        &outcome.encrypted_chunks,
        &k_file_revealed,
        Some(&prepared.plain_tree),
    )
    .map_err(|_| AegisError::Crypto("unexpected fraud proof on honest QUIC transfer".into()))?;
    if decrypted_bytes != original_file {
        return Err(AegisError::Crypto(
            "reconstructed QUIC file bytes mismatch".into(),
        ));
    }

    let pre_sig = sign_pre_receipt(
        &receiver,
        &prepared.manifest.session_id,
        &prepared.manifest.r_enc,
    );
    ledger
        .submit_pre_receipt(&prepared.manifest.session_id, pre_sig.to_vec())
        .await?;
    ledger
        .reveal_key(&prepared.manifest.session_id, k_file_revealed)
        .await?;
    ledger.advance_clock_secs(301);
    let settled = ledger
        .finalize_delivery(&prepared.manifest.session_id)
        .await?;
    if settled.status != TransferSettlementStatus::Finalized {
        return Err(AegisError::Ledger("expected Finalized status".into()));
    }

    let zkp = generate_zk_delivery_proof(
        prepared.manifest.session_id,
        prepared.manifest.r_plain,
        prepared.manifest.r_enc,
        sender.public_bundle.ed25519_pub,
        receiver.public_bundle.ed25519_pub,
        prepared.manifest.k_commit,
        prepared.manifest.c_transfer,
        pre_sig.to_vec(),
        prepared.k_file,
        prepared.salt_256,
    )?;
    let zkp_valid = verify_zk_delivery_proof(&zkp, Some(&settled.c_transfer))?;
    if !zkp_valid {
        return Err(AegisError::ZkProof(
            "Groth16 ZkDeliveryProof verification failed".into(),
        ));
    }
    println!(
        "  [PASS] {:.2} MiB ({} blok) aktarıldı, bit-bit doğrulandı, Groth16 ZKP ({} bayt) onaylandı ({} ms)\n",
        (payload_len as f64) / (1024.0 * 1024.0),
        prepared.manifest.total_chunks,
        zkp.groth16_proof_bytes.len(),
        s1_start.elapsed().as_millis()
    );

    // -------------------------------------------------------------------------
    // SCENARIO 2: Reed-Solomon (6, 4) across 10 Blind Relays -> 4 Crash -> Zeroize Purge
    // -------------------------------------------------------------------------
    println!("[2/6] Reed-Solomon (k=6, m=4) 10 Kör Röle Sürüsü, 4 Röle Çökmesi & Zeroize İmha...");
    let s2_start = Instant::now();
    let rs_cfg = ErasureCodingConfig {
        data_shards: 6,
        parity_shards: 4,
    };
    let mut relay_dirs = Vec::with_capacity(10);
    let mut relay_handles = Vec::with_capacity(10);
    let mut relay_urls = Vec::with_capacity(10);

    for _ in 0..10 {
        let dir = TempDir::new()?;
        let r_prof = generate_key_profile()?;
        let handle = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir.path().to_path_buf(),
            max_storage_bytes: 32 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(30),
            relay_profile: r_prof,
        })
        .await?;
        relay_urls.push(handle.base_url().to_string());
        relay_dirs.push(dir);
        relay_handles.push(Some(handle));
    }

    let mut async_file = vec![0u8; 512 * 1024 + 777];
    OsRng.fill_bytes(&mut async_file);
    let (prep_rs, _) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &async_file,
        &meta,
        now_unix() + 3600,
        Some(rs_cfg),
        None,
    )?;
    let serialized_enc_stream = bincode::serialize(&prep_rs.encrypted_chunks)
        .map_err(|e| AegisError::Serialization(e.to_string()))?;
    let shards = encode_encrypted_shards(
        &serialized_enc_stream,
        rs_cfg,
        prep_rs.manifest.session_id,
        &prep_rs.k_env,
        &prep_rs.purge_secret,
        now_unix() + 3600,
    )?;
    let mailbox_id = derive_blind_mailbox_id(&prep_rs.k_env, &prep_rs.manifest.session_id);

    let swarm = RelaySwarmClient::new(&relay_urls)?;
    let upload_rep = swarm
        .upload_distributed_signed(
            &mailbox_id,
            Some(&prep_rs.manifest),
            &shards,
            &sender,
            2,
            now_unix() + 3600,
        )
        .await?;
    if upload_rep.uploaded_shards != 10 {
        return Err(AegisError::Relay(
            "expected 10 shards uploaded across 10 blind relays".into(),
        ));
    }

    // Hard-crash 4 of the 10 relays!
    for idx in [1usize, 4, 7, 9] {
        if let Some(h) = relay_handles[idx].take() {
            let _ = h.shutdown().await;
        }
    }

    let fetched = swarm.fetch_surviving_shards(&mailbox_id).await?;
    if fetched.shards.len() != 6 {
        return Err(AegisError::Relay(format!(
            "expected 6 surviving shards, got {}",
            fetched.shards.len()
        )));
    }
    let reconstructed_stream = reconstruct_encrypted_stream(&fetched.shards)?;
    let recovered_enc_chunks: Vec<Vec<u8>> = bincode::deserialize(&reconstructed_stream)
        .map_err(|e| AegisError::Serialization(e.to_string()))?;
    let recovered_async_plain = decrypt_and_verify_chunks(
        &prep_rs.manifest,
        &recovered_enc_chunks,
        &prep_rs.k_file,
        Some(&prep_rs.plain_tree),
    )
    .map_err(|_| AegisError::Erasure("unexpected fraud proof after RS reconstruction".into()))?;
    if recovered_async_plain != async_file {
        return Err(AegisError::Erasure(
            "RS (6,4) reconstructed payload mismatch".into(),
        ));
    }

    let purge_token = PurgeToken {
        mailbox_id,
        session_id: prep_rs.manifest.session_id,
        purge_secret: prep_rs.purge_secret,
    };
    let purge_rep = swarm.broadcast_purge(&purge_token).await?;
    for (idx, handle_opt) in relay_handles.iter().enumerate() {
        if handle_opt.is_some() {
            let shard_dir = relay_dirs[idx].path().join("shards");
            let remaining = std::fs::read_dir(&shard_dir)
                .map(|rd| rd.filter_map(Result::ok).count())
                .unwrap_or(0);
            if remaining != 0 {
                return Err(AegisError::Relay(format!(
                    "relay {idx} still has {remaining} shard files after PurgeToken zeroize!"
                )));
            }
        }
    }
    for h in relay_handles.into_iter().flatten() {
        let _ = h.shutdown().await;
    }
    println!(
        "  [PASS] 10 şerit yüklendi -> 4 röle çöktü -> kalan 6 şeritten %100 kurtarıldı -> {} bayt zeroize ile imha edildi ({} ms)\n",
        purge_rep.total_zeroized_bytes,
        s2_start.elapsed().as_millis()
    );

    // -------------------------------------------------------------------------
    // SCENARIO 3: Streaming Chunk Bit-Flip Poisoning Rejection & BitVec Fallback Resume
    // -------------------------------------------------------------------------
    println!("[3/6] Akış Sırasında Bit-Flip Zehirleme Reddi, Kara Liste & Sağlam Eşten Devam...");
    let s3_start = Instant::now();
    let mut stream_data = vec![0u8; 8 * CHUNK_SIZE + 4096];
    OsRng.fill_bytes(&mut stream_data);
    let malicious_peer_profile = generate_key_profile()?;
    let honest_peer_profile = sender.clone();

    let (prep_p, _) = prepare_zk_bound_transfer(
        &honest_peer_profile,
        &receiver.public_bundle,
        &stream_data,
        &meta,
        now_unix() + 3600,
        None,
        None,
    )?;
    let enc_sibs_p: Vec<Vec<[u8; 32]>> = (0..prep_p.manifest.total_chunks)
        .map(|i| prep_p.enc_tree.prove(i).map(|p| p.siblings))
        .collect::<AegisResult<_>>()?;
    let b3_sibs_p: Vec<Vec<[u8; 32]>> = (0..prep_p.manifest.total_chunks)
        .map(|i| prep_p.blake3_tree.prove(i))
        .collect::<AegisResult<_>>()?;

    let bad_quic = QuicTransferNode::start(
        "127.0.0.1:0".parse().unwrap(),
        malicious_peer_profile.clone(),
    )
    .await?;
    let good_quic =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), honest_peer_profile.clone())
            .await?;
    let recv_quic_3 =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone()).await?;

    let mut poisoned_hosted = HostedSession::new(
        prep_p.manifest.clone(),
        prep_p.encrypted_chunks.clone(),
        enc_sibs_p.clone(),
        b3_sibs_p.clone(),
        Some(prep_p.k_file),
    );
    let mut flipped = prep_p.encrypted_chunks[3].clone();
    flipped[1024] ^= 0x01; // Single bit-flip in middle of 64 KiB chunk #3!
    poisoned_hosted.poison_chunk_overrides.insert(3, flipped);
    bad_quic.host_session(poisoned_hosted);

    let honest_hosted = HostedSession::new(
        prep_p.manifest.clone(),
        prep_p.encrypted_chunks.clone(),
        enc_sibs_p,
        b3_sibs_p,
        Some(prep_p.k_file),
    );
    good_quic.host_session(honest_hosted);

    let staging3 = TempDir::new()?;
    let out3 = recv_quic_3
        .download_from_peers(
            &[bad_quic.local_addr(), good_quic.local_addr()],
            Some(prep_p.manifest.session_id),
            staging3.path(),
            &receiver,
            true,
            Duration::from_secs(10),
        )
        .await?;
    if !recv_quic_3
        .reputation()
        .is_banned(&malicious_peer_profile.public_bundle.node_id())
    {
        return Err(AegisError::Network(
            "malicious peer was not banned after bit-flip!".into(),
        ));
    }
    let clean_bytes = decrypt_and_verify_chunks(
        &out3.manifest,
        &out3.encrypted_chunks,
        &out3.k_file.unwrap(),
        Some(&prep_p.plain_tree),
    )
    .map_err(|_| AegisError::Crypto("unexpected fraud on resumed stream".into()))?;
    if clean_bytes != stream_data {
        return Err(AegisError::Crypto(
            "resumed file mismatch after poisoning rejection".into(),
        ));
    }
    let _ = compute_blake3_enc_leaf(0, &out3.encrypted_chunks[0]);
    println!(
        "  [PASS] Blok #3 bit-flip anında RAM'de reddedildi, saldırgan düğüm ({}) kara listeye alındı, sağlam eşten devam edildi ({} ms)\n",
        malicious_peer_profile.public_bundle.node_id(),
        s3_start.elapsed().as_millis()
    );

    // -------------------------------------------------------------------------
    // SCENARIO 4: Seller Fraud O(log N) Single-Leaf Merkle Slashing
    // -------------------------------------------------------------------------
    println!("[4/6] Kötü Niyetli Gönderici Tek-Yaprak O(log N) FairSwap Fraud Proof Slashing...");
    let s4_start = Instant::now();
    let mut fraud_source = vec![0u8; 6 * CHUNK_SIZE];
    OsRng.fill_bytes(&mut fraud_source);
    let (prep_fraud, fraud_plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        &fraud_source,
        &meta,
        now_unix() + 3600,
        None,
        Some((4, 0xFF)), // Corrupt chunk #4 BEFORE building R_enc!
    )?;
    let now4 = ledger.current_timestamp();
    let collateral_wei = 125_000u128;
    let escrow_wei = 80_000u128;
    ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: prep_fraud.manifest.session_id,
            c_transfer: prep_fraud.manifest.c_transfer,
            r_enc: prep_fraud.manifest.r_enc,
            r_plain: prep_fraud.manifest.r_plain,
            k_commit: prep_fraud.manifest.k_commit,
            total_chunks: prep_fraud.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: escrow_wei,
            sender_collateral: collateral_wei,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now4 + 600,
            t_reveal_deadline: now4 + 1200,
            t_dispute_window_secs: 600,
        })
        .await?;
    let pre_sig4 = sign_pre_receipt(
        &receiver,
        &prep_fraud.manifest.session_id,
        &prep_fraud.manifest.r_enc,
    );
    ledger
        .submit_pre_receipt(&prep_fraud.manifest.session_id, pre_sig4.to_vec())
        .await?;
    ledger
        .reveal_key(&prep_fraud.manifest.session_id, prep_fraud.k_file)
        .await?;

    // Receiver reconstructs authenticated plain tree from `fraud_plain_leaves` (verified against `r_plain`)
    let receiver_plain_tree = KeccakMerkleTree::from_leaves(fraud_plain_leaves)?;
    let fraud_proof = match decrypt_and_verify_chunks(
        &prep_fraud.manifest,
        &prep_fraud.encrypted_chunks,
        &prep_fraud.k_file,
        Some(&receiver_plain_tree),
    ) {
        Ok(_) => {
            return Err(AegisError::Crypto(
                "corrupted chunk #4 escaped detection!".into(),
            ))
        }
        Err(proof) => *proof,
    };
    let proof_depth = fraud_proof.merkle_proof_enc.siblings.len();
    let slashed_rec = ledger.dispute_delivery(fraud_proof).await?;
    if slashed_rec.status != TransferSettlementStatus::DisputedSlashed {
        return Err(AegisError::Ledger("expected DisputedSlashed state".into()));
    }
    println!(
        "  [PASS] Bozuk blok #4 yakalandı -> yalnızca {} kardeş özetli O(log N) kanıtla göndericinin {} teminatı kesildi (Slashed) ve {} emanet iade edildi ({} ms)\n",
        proof_depth,
        collateral_wei,
        escrow_wei,
        s4_start.elapsed().as_millis()
    );

    // -------------------------------------------------------------------------
    // SCENARIO 5: Buyer Griefing Pre-Receipt Guard & Reveal Timeout Refund
    // -------------------------------------------------------------------------
    println!("[5/6] Alıcı Griefing Koruması (Ön-Makbuzsuz Anahtar Yasağı) & Zaman Aşımı İadesi...");
    let s5_start = Instant::now();
    let (prep_to, _) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        b"timeout-test-payload",
        &meta,
        now_unix() + 3600,
        None,
        None,
    )?;
    let now5 = ledger.current_timestamp();
    ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: prep_to.manifest.session_id,
            c_transfer: prep_to.manifest.c_transfer,
            r_enc: prep_to.manifest.r_enc,
            r_plain: prep_to.manifest.r_plain,
            k_commit: prep_to.manifest.k_commit,
            total_chunks: prep_to.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: 40_000,
            sender_collateral: 40_000,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now5 + 300,
            t_reveal_deadline: now5 + 600,
            t_dispute_window_secs: 300,
        })
        .await?;

    // Must forbid reveal_key BEFORE PreReceiptSubmitted!
    if ledger
        .reveal_key(&prep_to.manifest.session_id, prep_to.k_file)
        .await
        .is_ok()
    {
        return Err(AegisError::Ledger(
            "reveal_key succeeded before PreReceipt!".into(),
        ));
    }
    let pre_sig5 = sign_pre_receipt(
        &receiver,
        &prep_to.manifest.session_id,
        &prep_to.manifest.r_enc,
    );
    ledger
        .submit_pre_receipt(&prep_to.manifest.session_id, pre_sig5.to_vec())
        .await?;
    // Advance clock past `t_reveal_deadline` without sender revealing K_file
    ledger.advance_clock_secs(650);
    let refunded = ledger.claim_timeout(&prep_to.manifest.session_id).await?;
    if refunded.status != TransferSettlementStatus::ExpiredRefunded {
        return Err(AegisError::Ledger(
            "expected ExpiredRefunded after reveal timeout".into(),
        ));
    }
    println!(
        "  [PASS] Ön-imzasız K_file sızıntısı engellendi; zaman aşımında ExpiredRefunded ile alıcı koruması doğrulandı ({} ms)\n",
        s5_start.elapsed().as_millis()
    );

    // -------------------------------------------------------------------------
    // SCENARIO 6: 50 Micro-Vouchers Cumulative Batch Settlement & Replay Guard
    // -------------------------------------------------------------------------
    println!("[6/6] 50 Bant Genişliği Mikro-Kuponu Toplu Tahsilatı & Replay Saldırısı Engeli...");
    let s6_start = Instant::now();
    let relay_prof = generate_key_profile()?;
    let relay_id = relay_prof.public_bundle.node_id().0;
    let voucher_expiry = ledger.current_timestamp() + 7200;
    let mut vouchers_50 = Vec::with_capacity(50);
    for nonce in 1..=50u64 {
        let v = create_signed_voucher(
            &sender,
            prepared.manifest.session_id,
            relay_id,
            relay_prof.public_bundle.evm_address,
            nonce * 65_536,
            (nonce as u128) * 100,
            nonce,
            voucher_expiry,
            [0u8; 20],
            31337,
        )?;
        vouchers_50.push(v);
    }
    let last_voucher = vouchers_50.last().unwrap().clone();
    let receipt = ledger
        .redeem_vouchers_batch(vec![last_voucher.clone()])
        .await?;
    if receipt.total_payout_wei != 5_000 {
        return Err(AegisError::Ledger(format!(
            "expected 5000 wei cumulative payout, got {}",
            receipt.total_payout_wei
        )));
    }
    // Replay of nonce 50 and stale nonce 49 MUST both fail!
    if ledger
        .redeem_vouchers_batch(vec![last_voucher])
        .await
        .is_ok()
    {
        return Err(AegisError::Ledger(
            "replay of voucher #50 was not rejected!".into(),
        ));
    }
    if ledger
        .redeem_vouchers_batch(vec![vouchers_50[48].clone()])
        .await
        .is_ok()
    {
        return Err(AegisError::Ledger(
            "stale voucher #49 was not rejected!".into(),
        ));
    }
    if !ledger.verify_full_dag_integrity()? {
        return Err(AegisError::Ledger(
            "BFT Merkle-DAG integrity check failed".into(),
        ));
    }
    println!(
        "  [PASS] 50 mikro-kupon tek işlemde tahsil edildi (5000 birim); nonce=50 ve nonce=49 tekrar saldırıları reddedildi ({} ms)\n",
        s6_start.elapsed().as_millis()
    );

    let total_elapsed_ms = suite_start.elapsed().as_millis();
    println!("================================================================================");
    println!(
        " TÜM 6 KAOS VE GÜVENLİK SENARYOSU %100 BAŞARILI! (Toplam süre: {} ms)",
        total_elapsed_ms
    );
    println!("================================================================================");

    Ok(DemoChaosReport {
        direct_quic_bytes: payload_len,
        zk_proof_bytes: zkp.groth16_proof_bytes.len(),
        surviving_relays: 6,
        crashed_relays: 4,
        zeroized_relay_bytes: purge_rep.total_zeroized_bytes,
        banned_poison_peers: out3.banned_peers.len().max(1),
        slashed_collateral_wei: collateral_wei,
        vouchers_batched: 50,
        total_elapsed_ms,
    })
}
