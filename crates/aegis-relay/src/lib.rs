//! Blind Ephemeral Relay server with TTL, PurgeToken zeroize destruction, and bandwidth voucher accounting.

pub mod circuit;
pub mod client;
pub mod server;
pub mod storage;
pub mod vouchers;

pub use circuit::{
    derive_circuit_id, BlindCircuitClient, CircuitChannel, CircuitCloseRequest,
    CircuitCloseResponse, CircuitFrame, CircuitRecvResponse, CircuitRelayClient, CircuitRelayHub,
    CircuitReservation, CircuitReserveRequest, CircuitRole, CircuitSendRequest,
    CircuitSendResponse, DEFAULT_MAX_CIRCUIT_BYTES, DEFAULT_MAX_CIRCUIT_FRAMES,
    MAX_CIRCUIT_FRAME_BYTES, MAX_CIRCUIT_WAIT_MS,
};
pub use client::{
    BlindRelayClient, RelaySwarmClient, SwarmFetchResult, SwarmPurgeReport, SwarmUploadReport,
};
pub use server::{
    BlindRelayServer, ManifestUploadResponse, RelayAppState, RelayConfig, RelayHandle,
    RelayHealthResponse, ShardUploadRequest, ShardUploadResponse, VoucherAckResponse,
};
pub use storage::{secure_zeroize_and_unlink, PurgeOutcome, RelayStorage};
pub use vouchers::{sign_voucher_ed25519, VoucherBook};

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_types::{
        compute_purge_commitment, AegisError, BandwidthVoucher, EncryptedShard, MailboxId,
        PublicKeyBundle, PurgeToken, SecretKeyProfile, SessionId,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use rand::RngCore;
    use std::time::Duration;
    use tempfile::TempDir;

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

    fn random_id32() -> [u8; 32] {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        b
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_shard(
        session_id: SessionId,
        mailbox_id: MailboxId,
        shard_index: usize,
        data_shards: usize,
        parity_shards: usize,
        purge_commit: [u8; 32],
        ttl_expiry_unix: u64,
        payload: Vec<u8>,
    ) -> EncryptedShard {
        let mut eph_seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_seed);
        let eph_sk = SigningKey::from_bytes(&eph_seed);
        let blake3_hash = *blake3::hash(&payload).as_bytes();
        let mut shard = EncryptedShard {
            session_id,
            mailbox_id,
            shard_index,
            data_shards,
            parity_shards,
            original_payload_len: payload.len() as u64,
            blake3_hash,
            purge_commit,
            ttl_expiry_unix,
            ephemeral_pub: eph_sk.verifying_key().to_bytes(),
            ephemeral_sig: Vec::new(),
            payload,
        };
        shard.ephemeral_sig = eph_sk.sign(&shard.signing_bytes()).to_bytes().to_vec();
        shard
    }

    #[allow(clippy::too_many_arguments)]
    fn make_voucher(
        session_id: SessionId,
        relay_id: [u8; 32],
        relay_evm_addr: [u8; 20],
        payer: &SecretKeyProfile,
        nonce: u64,
        bytes: u64,
        reward: u128,
        expiry: u64,
    ) -> BandwidthVoucher {
        let sk = SigningKey::from_bytes(&payer.ed25519_seed);
        let mut v = BandwidthVoucher {
            session_id,
            relay_id,
            relay_evm_addr,
            cumulative_bytes: bytes,
            cumulative_reward: reward,
            voucher_nonce: nonce,
            expiry,
            payer_pubkey: payer.public_bundle.ed25519_pub,
            payer_evm_addr: payer.public_bundle.evm_address,
            signature: Vec::new(),
            evm_signature: Vec::new(),
        };
        sign_voucher_ed25519(&mut v, &sk);
        v
    }

    fn count_shard_files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir.join("shards"))
            .map(|rd| rd.filter_map(|e| e.ok()).count())
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn test_blind_mailbox_upload_fetch_and_purge_zeroize_unlink() {
        let dir = TempDir::new().unwrap();
        let relay_prof = test_profile(0x61);
        let payer_prof = test_profile(0x62);

        let handle = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir.path().to_path_buf(),
            max_storage_bytes: 16 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_millis(100),
            relay_profile: relay_prof.clone(),
        })
        .await
        .unwrap();

        let client = BlindRelayClient::new(handle.base_url()).unwrap();
        let health = client.health().await.unwrap();
        assert_eq!(health.relay_id, relay_prof.public_bundle.node_id());
        assert_eq!(health.stored_shards, 0);

        let session_id = SessionId(random_id32());
        let mailbox_id = MailboxId(random_id32());
        let purge_secret = random_id32();
        let purge_commit = compute_purge_commitment(&purge_secret);
        let now = storage::now_unix();

        let shard0 = make_signed_shard(
            session_id,
            mailbox_id,
            0,
            2,
            1,
            purge_commit,
            now + 600,
            b"encrypted-shard-0-payload".repeat(128),
        );
        let shard1 = make_signed_shard(
            session_id,
            mailbox_id,
            1,
            2,
            1,
            purge_commit,
            now + 600,
            b"encrypted-shard-1-payload".repeat(128),
        );

        let v1 = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            1,
            shard0.payload.len() as u64,
            1000,
            now + 600,
        );
        let v2 = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            2,
            (shard0.payload.len() + shard1.payload.len()) as u64,
            2000,
            now + 600,
        );

        client.upload_shard(&shard0, &v1).await.unwrap();
        client.upload_shard(&shard1, &v2).await.unwrap();
        assert_eq!(count_shard_files(dir.path()), 2);

        let fetched = client.fetch_shards(&mailbox_id).await.unwrap();
        assert_eq!(fetched.len(), 2);
        assert_eq!(fetched[0].payload, shard0.payload);
        assert_eq!(fetched[1].payload, shard1.payload);

        // Wrong PurgeToken secret MUST fail with 403 and keep shards intact
        let bad_token = PurgeToken {
            mailbox_id,
            session_id,
            purge_secret: [0xFFu8; 32],
        };
        let bad_err = client.purge_mailbox(&bad_token).await.unwrap_err();
        assert!(matches!(bad_err, AegisError::Crypto(_)));
        assert_eq!(count_shard_files(dir.path()), 2);

        // Valid PurgeToken MUST zeroize and unlink every shard on disk
        let good_token = PurgeToken {
            mailbox_id,
            session_id,
            purge_secret,
        };
        let purge_resp = client.purge_mailbox(&good_token).await.unwrap();
        assert_eq!(purge_resp.purged_shards, 2);
        assert!(purge_resp.zeroized_bytes > 0);
        assert_eq!(count_shard_files(dir.path()), 0);

        let after_health = client.health().await.unwrap();
        assert_eq!(after_health.stored_shards, 0);
        assert_eq!(after_health.used_bytes, 0);
        assert_eq!(after_health.total_zeroized_bytes, purge_resp.zeroized_bytes);
        assert!(client.fetch_shards(&mailbox_id).await.unwrap().is_empty());

        handle.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_ttl_reaper_zeroizes_and_unlinks_expired_shards() {
        let dir = TempDir::new().unwrap();
        let relay_prof = test_profile(0x71);
        let payer_prof = test_profile(0x72);

        let handle = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir.path().to_path_buf(),
            max_storage_bytes: 16 * 1024 * 1024,
            default_ttl_secs: 60,
            reaper_interval: Duration::from_millis(50),
            relay_profile: relay_prof.clone(),
        })
        .await
        .unwrap();

        let client = BlindRelayClient::new(handle.base_url()).unwrap();
        let health = client.health().await.unwrap();
        let now = storage::now_unix();
        let session_id = SessionId(random_id32());
        let mailbox_id = MailboxId(random_id32());
        let purge_commit = compute_purge_commitment(&random_id32());

        // Short 1-second TTL
        let shard = make_signed_shard(
            session_id,
            mailbox_id,
            0,
            1,
            0,
            purge_commit,
            now + 1,
            b"ephemeral-ttl-payload".repeat(64),
        );
        let voucher = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            1,
            shard.payload.len() as u64,
            500,
            now + 60,
        );

        client.upload_shard(&shard, &voucher).await.unwrap();
        assert_eq!(count_shard_files(dir.path()), 1);

        // Wait until `now_unix > ttl_expiry_unix` and the background reaper sweeps it
        tokio::time::sleep(Duration::from_millis(2200)).await;

        assert_eq!(count_shard_files(dir.path()), 0);
        let after = client.health().await.unwrap();
        assert_eq!(after.stored_shards, 0);
        assert_eq!(after.used_bytes, 0);
        assert!(after.total_zeroized_bytes > 0);

        handle.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_50_cumulative_vouchers_replacement_and_replay_rejection() {
        let dir = TempDir::new().unwrap();
        let relay_prof = test_profile(0x81);
        let payer_prof = test_profile(0x82);

        let handle = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir.path().to_path_buf(),
            max_storage_bytes: 16 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(5),
            relay_profile: relay_prof.clone(),
        })
        .await
        .unwrap();

        let client = BlindRelayClient::new(handle.base_url()).unwrap();
        let health = client.health().await.unwrap();
        let session_id = SessionId(random_id32());
        let expiry = storage::now_unix() + 600;

        // Submit 50 strictly increasing cumulative vouchers
        for nonce in 1..=50u64 {
            let v = make_voucher(
                session_id,
                health.relay_id.0,
                health.relay_evm_addr,
                &payer_prof,
                nonce,
                nonce * 65_536,
                (nonce as u128) * 1_000,
                expiry,
            );
            let ack = client.submit_voucher(&v).await.unwrap();
            assert!(ack.accepted);
            assert_eq!(ack.voucher_nonce, nonce);
        }

        // Only 1 latest highest-reward voucher must be retained!
        let highest = client.highest_vouchers().await.unwrap();
        assert_eq!(highest.len(), 1);
        assert_eq!(highest[0].voucher_nonce, 50);
        assert_eq!(highest[0].cumulative_reward, 50_000);

        // Replay of nonce 50 MUST be rejected
        let replay_50 = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            50,
            50 * 65_536,
            50_000,
            expiry,
        );
        assert!(client.submit_voucher(&replay_50).await.is_err());

        // Lower nonce 49 MUST be rejected
        let lower_49 = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            49,
            51 * 65_536,
            51_000,
            expiry,
        );
        assert!(client.submit_voucher(&lower_49).await.is_err());

        // Higher nonce 51 with LOWER cumulative_reward MUST be rejected
        let downgrade_51 = make_voucher(
            session_id,
            health.relay_id.0,
            health.relay_evm_addr,
            &payer_prof,
            51,
            51 * 65_536,
            49_999,
            expiry,
        );
        assert!(client.submit_voucher(&downgrade_51).await.is_err());

        // Drain settleable vouchers cleanly returns the single nonce-50 voucher
        let drained = handle.state().drain_settleable_vouchers();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].voucher_nonce, 50);
        assert!(client.highest_vouchers().await.unwrap().is_empty());

        handle.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_swarm_client_tolerates_offline_relays_and_broadcasts_purge() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let dir3 = TempDir::new().unwrap();

        let r1 = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir1.path().to_path_buf(),
            max_storage_bytes: 8 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(5),
            relay_profile: test_profile(0x91),
        })
        .await
        .unwrap();
        let r2 = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir2.path().to_path_buf(),
            max_storage_bytes: 8 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(5),
            relay_profile: test_profile(0x92),
        })
        .await
        .unwrap();
        let r3 = BlindRelayServer::start(RelayConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            storage_dir: dir3.path().to_path_buf(),
            max_storage_bytes: 8 * 1024 * 1024,
            default_ttl_secs: 3600,
            reaper_interval: Duration::from_secs(5),
            relay_profile: test_profile(0x93),
        })
        .await
        .unwrap();

        let swarm = RelaySwarmClient::new(&[r1.base_url(), r2.base_url(), r3.base_url()]).unwrap();
        let payer = test_profile(0x99);
        let session_id = SessionId(random_id32());
        let mailbox_id = MailboxId(random_id32());
        let purge_secret = random_id32();
        let purge_commit = compute_purge_commitment(&purge_secret);
        let expiry = storage::now_unix() + 600;

        let shards: Vec<EncryptedShard> = (0..6)
            .map(|idx| {
                make_signed_shard(
                    session_id,
                    mailbox_id,
                    idx,
                    4,
                    2,
                    purge_commit,
                    expiry,
                    format!("swarm-shard-{idx}-bytes").repeat(32).into_bytes(),
                )
            })
            .collect();

        let upload = swarm
            .upload_distributed_signed(&mailbox_id, None, &shards, &payer, 10, expiry)
            .await
            .unwrap();
        assert_eq!(upload.uploaded_shards, 6);
        assert!(upload.failed_shards.is_empty());

        // Kill relay 2 mid-flight to simulate dead/offline node!
        r2.shutdown().await.unwrap();

        // Surviving relays (r1 and r3) still return 4 of 6 shards cleanly without failing!
        let fetched = swarm.fetch_surviving_shards(&mailbox_id).await.unwrap();
        assert_eq!(fetched.shards.len(), 4);
        assert_eq!(fetched.online_relays.len(), 2);
        assert_eq!(fetched.offline_relays.len(), 1);

        // Broadcast PurgeToken across online relays (r1 and r3)
        let purge_report = swarm
            .broadcast_purge(&PurgeToken {
                mailbox_id,
                session_id,
                purge_secret,
            })
            .await
            .unwrap();
        assert_eq!(purge_report.purged_relays, 2);
        assert_eq!(purge_report.total_purged_shards, 4);
        assert_eq!(count_shard_files(dir1.path()), 0);
        assert_eq!(count_shard_files(dir3.path()), 0);

        r1.shutdown().await.unwrap();
        r3.shutdown().await.unwrap();
    }
}
