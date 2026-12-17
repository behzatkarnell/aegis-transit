//! Async HTTP clients (`BlindRelayClient` & fault-tolerant `RelaySwarmClient`) for Blind Relays.

use crate::server::{
    ManifestUploadResponse, RelayHealthResponse, ShardUploadRequest, ShardUploadResponse,
    VoucherAckResponse,
};
use crate::storage::{now_unix, PurgeOutcome, RelayStorage};
use crate::vouchers::sign_voucher_ed25519;
use aegis_types::{
    AegisError, AegisResult, BandwidthVoucher, EncryptedShard, MailboxId, NodeId, PurgeToken,
    SecretKeyProfile, TransferManifest,
};
use ed25519_dalek::SigningKey;
use reqwest::StatusCode;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use tokio::task::JoinSet;

/// Single-relay async HTTP client for Blind Ephemeral Relays.
#[derive(Clone)]
pub struct BlindRelayClient {
    base_url: String,
    http: reqwest::Client,
}

impl BlindRelayClient {
    pub fn new(base_url: impl Into<String>) -> AegisResult<Self> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20));
        if base.contains("://127.0.0.1")
            || base.contains("://localhost")
            || base.contains("://[::1]")
        {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| AegisError::Relay(format!("reqwest client build error: {e}")))?;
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
            AegisError::Crypto(format!("relay rejected request ({status}): {text}"))
        } else if status == StatusCode::NOT_FOUND {
            AegisError::Relay(format!("not found ({status}): {text}"))
        } else {
            AegisError::Relay(format!("relay error ({status}): {text}"))
        }
    }

    pub async fn health(&self) -> AegisResult<RelayHealthResponse> {
        let url = format!("{}/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("GET {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<RelayHealthResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("health json decode error: {e}")))
    }

    pub async fn upload_manifest(
        &self,
        mailbox_id: &MailboxId,
        manifest: &TransferManifest,
    ) -> AegisResult<ManifestUploadResponse> {
        let url = format!(
            "{}/v1/mailbox/{}/manifest",
            self.base_url,
            mailbox_id.to_hex()
        );
        let body = bincode::serialize(manifest)
            .map_err(|e| AegisError::Serialization(format!("manifest bincode error: {e}")))?;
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
        resp.json::<ManifestUploadResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("manifest resp decode error: {e}")))
    }

    pub async fn fetch_manifest(
        &self,
        mailbox_id: &MailboxId,
    ) -> AegisResult<Option<TransferManifest>> {
        let url = format!(
            "{}/v1/mailbox/{}/manifest",
            self.base_url,
            mailbox_id.to_hex()
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("GET {url} failed: {e}")))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        let manifest = resp
            .json::<TransferManifest>()
            .await
            .map_err(|e| AegisError::Serialization(format!("manifest json decode error: {e}")))?;
        Ok(Some(manifest))
    }

    pub async fn upload_shard(
        &self,
        shard: &EncryptedShard,
        voucher: &BandwidthVoucher,
    ) -> AegisResult<ShardUploadResponse> {
        let url = format!(
            "{}/v1/mailbox/{}/shard",
            self.base_url,
            shard.mailbox_id.to_hex()
        );
        let req = ShardUploadRequest {
            shard: shard.clone(),
            voucher: voucher.clone(),
        };
        let body = bincode::serialize(&req)
            .map_err(|e| AegisError::Serialization(format!("shard upload bincode error: {e}")))?;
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
        resp.json::<ShardUploadResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("shard upload resp decode error: {e}")))
    }

    /// Uploads an `EncryptedShard` directly to an ephemeral relay without a `BandwidthVoucher`.
    pub async fn upload_shard_ephemeral(
        &self,
        shard: &EncryptedShard,
    ) -> AegisResult<ShardUploadResponse> {
        let url = format!(
            "{}/v1/mailbox/{}/shard",
            self.base_url,
            shard.mailbox_id.to_hex()
        );
        let body = bincode::serialize(shard)
            .map_err(|e| AegisError::Serialization(format!("shard bincode error: {e}")))?;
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
        resp.json::<ShardUploadResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("shard upload resp decode error: {e}")))
    }

    pub async fn fetch_shards(&self, mailbox_id: &MailboxId) -> AegisResult<Vec<EncryptedShard>> {
        let url = format!(
            "{}/v1/mailbox/{}/shards",
            self.base_url,
            mailbox_id.to_hex()
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("GET {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        let shards = resp
            .json::<Vec<EncryptedShard>>()
            .await
            .map_err(|e| AegisError::Serialization(format!("shards json decode error: {e}")))?;

        // Verify cryptographic BLAKE3 hash & ephemeral signature of every retrieved shard
        let mut verified = Vec::with_capacity(shards.len());
        for shard in shards {
            if &shard.mailbox_id == mailbox_id
                && RelayStorage::verify_shard_integrity(&shard).is_ok()
            {
                verified.push(shard);
            }
        }
        Ok(verified)
    }

    pub async fn submit_voucher(
        &self,
        voucher: &BandwidthVoucher,
    ) -> AegisResult<VoucherAckResponse> {
        let url = format!("{}/v1/voucher", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(voucher)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("POST {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<VoucherAckResponse>()
            .await
            .map_err(|e| AegisError::Serialization(format!("voucher ack decode error: {e}")))
    }

    pub async fn highest_vouchers(&self) -> AegisResult<Vec<BandwidthVoucher>> {
        let url = format!("{}/v1/vouchers/highest", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("GET {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<Vec<BandwidthVoucher>>()
            .await
            .map_err(|e| AegisError::Serialization(format!("vouchers json decode error: {e}")))
    }

    pub async fn purge_mailbox(&self, token: &PurgeToken) -> AegisResult<PurgeOutcome> {
        let url = format!(
            "{}/v1/mailbox/{}/purge",
            self.base_url,
            token.mailbox_id.to_hex()
        );
        let resp = self
            .http
            .post(&url)
            .json(token)
            .send()
            .await
            .map_err(|e| AegisError::Relay(format!("POST {url} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(Self::decode_error(resp).await);
        }
        resp.json::<PurgeOutcome>()
            .await
            .map_err(|e| AegisError::Serialization(format!("purge resp decode error: {e}")))
    }
}

/// Summary of distributing shards across a swarm of `N` Blind Relays.
#[derive(Clone, Debug)]
pub struct SwarmUploadReport {
    pub uploaded_shards: usize,
    pub failed_shards: Vec<(usize, String, String)>,
    pub manifest_uploads: usize,
    pub highest_vouchers: HashMap<NodeId, BandwidthVoucher>,
}

/// Surviving shards & manifest collected from online relays (tolerating offline/dead relays).
#[derive(Clone, Debug)]
pub struct SwarmFetchResult {
    pub shards: Vec<EncryptedShard>,
    pub manifest: Option<TransferManifest>,
    pub online_relays: Vec<String>,
    pub offline_relays: Vec<(String, String)>,
}

/// Summary of broadcasting `PurgeToken` across all online relays.
#[derive(Clone, Debug)]
pub struct SwarmPurgeReport {
    pub purged_relays: usize,
    pub total_purged_shards: usize,
    pub total_zeroized_bytes: u64,
    pub unreachable_relays: Vec<(String, String)>,
}

/// Fault-tolerant swarm client coordinating uploads, surviving-shard fetches, vouchers, and purges
/// across `N` independent Blind Ephemeral Relays.
#[derive(Clone)]
pub struct RelaySwarmClient {
    relays: Vec<BlindRelayClient>,
}

impl RelaySwarmClient {
    pub fn new(base_urls: &[String]) -> AegisResult<Self> {
        if base_urls.is_empty() {
            return Err(AegisError::Relay(
                "RelaySwarmClient requires at least one relay URL".into(),
            ));
        }
        let mut relays = Vec::with_capacity(base_urls.len());
        for url in base_urls {
            relays.push(BlindRelayClient::new(url)?);
        }
        Ok(Self { relays })
    }

    pub fn relays(&self) -> &[BlindRelayClient] {
        &self.relays
    }

    /// Distributes `shards` across relays (`shard i -> relay[i % relays.len()]`) with explicit vouchers.
    pub async fn upload_distributed_with_vouchers(
        &self,
        mailbox_id: &MailboxId,
        manifest: Option<&TransferManifest>,
        shards_with_vouchers: &[(EncryptedShard, BandwidthVoucher)],
    ) -> AegisResult<SwarmUploadReport> {
        let mut manifest_uploads = 0usize;
        if let Some(m) = manifest {
            for relay in &self.relays {
                if relay.upload_manifest(mailbox_id, m).await.is_ok() {
                    manifest_uploads += 1;
                }
            }
        }

        let mut uploaded_shards = 0usize;
        let mut failed_shards = Vec::new();
        let mut highest_vouchers: HashMap<NodeId, BandwidthVoucher> = HashMap::new();

        for (i, (shard, voucher)) in shards_with_vouchers.iter().enumerate() {
            let target = &self.relays[i % self.relays.len()];
            match target.upload_shard(shard, voucher).await {
                Ok(_) => {
                    uploaded_shards += 1;
                    highest_vouchers.insert(NodeId(voucher.relay_id), voucher.clone());
                }
                Err(e) => {
                    failed_shards.push((
                        shard.shard_index,
                        target.base_url().to_string(),
                        e.to_string(),
                    ));
                }
            }
        }

        if uploaded_shards == 0 && !shards_with_vouchers.is_empty() {
            return Err(AegisError::Relay(
                "all relay shard uploads failed across swarm".into(),
            ));
        }

        Ok(SwarmUploadReport {
            uploaded_shards,
            failed_shards,
            manifest_uploads,
            highest_vouchers,
        })
    }

    /// Queries relay identities, builds monotonic cumulative Ed25519 `BandwidthVoucher`s per relay,
    /// and distributes `shard i -> relay[i % relays.len()]`, tolerating partial relay outages.
    pub async fn upload_distributed_signed(
        &self,
        mailbox_id: &MailboxId,
        manifest: Option<&TransferManifest>,
        shards: &[EncryptedShard],
        payer_profile: &SecretKeyProfile,
        reward_per_byte: u128,
        voucher_expiry_unix: u64,
    ) -> AegisResult<SwarmUploadReport> {
        let signing_key = SigningKey::from_bytes(&payer_profile.ed25519_seed);
        let mut relay_health: Vec<Option<RelayHealthResponse>> =
            Vec::with_capacity(self.relays.len());
        for relay in &self.relays {
            relay_health.push(relay.health().await.ok());
        }

        let mut manifest_uploads = 0usize;
        if let Some(m) = manifest {
            for (idx, relay) in self.relays.iter().enumerate() {
                if relay_health[idx].is_some() && relay.upload_manifest(mailbox_id, m).await.is_ok()
                {
                    manifest_uploads += 1;
                }
            }
        }

        let mut per_relay_bytes = vec![0u64; self.relays.len()];
        let mut per_relay_nonce = vec![0u64; self.relays.len()];
        let mut uploaded_shards = 0usize;
        let mut failed_shards = Vec::new();
        let mut highest_vouchers = HashMap::new();
        let expiry = voucher_expiry_unix.max(now_unix() + 60);

        for (i, shard) in shards.iter().enumerate() {
            let target_idx = i % self.relays.len();
            let target = &self.relays[target_idx];
            let Some(ref health) = relay_health[target_idx] else {
                failed_shards.push((
                    shard.shard_index,
                    target.base_url().to_string(),
                    "relay unreachable during health check".into(),
                ));
                continue;
            };

            per_relay_bytes[target_idx] =
                per_relay_bytes[target_idx].saturating_add(shard.payload.len() as u64);
            per_relay_nonce[target_idx] += 1;

            let mut voucher = BandwidthVoucher {
                session_id: shard.session_id,
                relay_id: health.relay_id.0,
                relay_evm_addr: health.relay_evm_addr,
                cumulative_bytes: per_relay_bytes[target_idx],
                cumulative_reward: (per_relay_bytes[target_idx] as u128)
                    .saturating_mul(reward_per_byte.max(1)),
                voucher_nonce: per_relay_nonce[target_idx],
                expiry,
                payer_pubkey: payer_profile.public_bundle.ed25519_pub,
                payer_evm_addr: payer_profile.public_bundle.evm_address,
                signature: Vec::new(),
                evm_signature: Vec::new(),
            };
            sign_voucher_ed25519(&mut voucher, &signing_key);

            match target.upload_shard(shard, &voucher).await {
                Ok(_) => {
                    uploaded_shards += 1;
                    highest_vouchers.insert(health.relay_id, voucher);
                }
                Err(e) => {
                    failed_shards.push((
                        shard.shard_index,
                        target.base_url().to_string(),
                        e.to_string(),
                    ));
                }
            }
        }

        if uploaded_shards == 0 && !shards.is_empty() {
            return Err(AegisError::Relay(
                "all relay shard uploads failed across swarm".into(),
            ));
        }

        Ok(SwarmUploadReport {
            uploaded_shards,
            failed_shards,
            manifest_uploads,
            highest_vouchers,
        })
    }

    /// Distributes `shards` and optional `manifest` across ephemeral relays (`require_vouchers = false`)
    /// without signing bandwidth vouchers, tolerating partial relay outages.
    pub async fn upload_distributed_ephemeral(
        &self,
        mailbox_id: &MailboxId,
        manifest: Option<&TransferManifest>,
        shards: &[EncryptedShard],
    ) -> AegisResult<SwarmUploadReport> {
        let mut relay_health: Vec<bool> = Vec::with_capacity(self.relays.len());
        for relay in &self.relays {
            relay_health.push(relay.health().await.is_ok());
        }

        let mut manifest_uploads = 0usize;
        if let Some(m) = manifest {
            for (idx, relay) in self.relays.iter().enumerate() {
                if relay_health[idx] && relay.upload_manifest(mailbox_id, m).await.is_ok() {
                    manifest_uploads += 1;
                }
            }
        }

        let mut uploaded_shards = 0usize;
        let mut failed_shards = Vec::new();
        for (i, shard) in shards.iter().enumerate() {
            let target_idx = i % self.relays.len();
            let target = &self.relays[target_idx];
            if !relay_health[target_idx] {
                failed_shards.push((
                    shard.shard_index,
                    target.base_url().to_string(),
                    "relay unreachable during health check".into(),
                ));
                continue;
            }
            match target.upload_shard_ephemeral(shard).await {
                Ok(_) => {
                    uploaded_shards += 1;
                }
                Err(e) => {
                    failed_shards.push((
                        shard.shard_index,
                        target.base_url().to_string(),
                        e.to_string(),
                    ));
                }
            }
        }

        if uploaded_shards == 0 && !shards.is_empty() {
            return Err(AegisError::Relay(
                "all ephemeral relay shard uploads failed across swarm".into(),
            ));
        }

        Ok(SwarmUploadReport {
            uploaded_shards,
            failed_shards,
            manifest_uploads,
            highest_vouchers: HashMap::new(),
        })
    }

    /// Concurrently fetches surviving shards (and manifest if present) from all online relays,
    /// gracefully tolerating dead/refused/offline relays.
    pub async fn fetch_surviving_shards(
        &self,
        mailbox_id: &MailboxId,
    ) -> AegisResult<SwarmFetchResult> {
        let mut set = JoinSet::new();
        for relay in self.relays.iter() {
            let relay = relay.clone();
            let mb = *mailbox_id;
            set.spawn(async move {
                let url = relay.base_url().to_string();
                let shards_res = relay.fetch_shards(&mb).await;
                let manifest_res = relay.fetch_manifest(&mb).await;
                (url, shards_res, manifest_res)
            });
        }

        let mut dedup: BTreeMap<usize, EncryptedShard> = BTreeMap::new();
        let mut manifest: Option<TransferManifest> = None;
        let mut online_relays = Vec::new();
        let mut offline_relays = Vec::new();

        while let Some(joined) = set.join_next().await {
            let Ok((url, shards_res, manifest_res)) = joined else {
                continue;
            };
            match shards_res {
                Ok(shards) => {
                    online_relays.push(url);
                    for s in shards {
                        dedup.entry(s.shard_index).or_insert(s);
                    }
                    if manifest.is_none() {
                        if let Ok(Some(m)) = manifest_res {
                            manifest = Some(m);
                        }
                    }
                }
                Err(e) => {
                    offline_relays.push((url, e.to_string()));
                }
            }
        }

        Ok(SwarmFetchResult {
            shards: dedup.into_values().collect(),
            manifest,
            online_relays,
            offline_relays,
        })
    }

    /// Submits incremental `BandwidthVoucher`s to corresponding relay clients.
    pub async fn submit_vouchers(
        &self,
        relay_vouchers: &[(usize, BandwidthVoucher)],
    ) -> AegisResult<usize> {
        let mut accepted = 0usize;
        for (relay_idx, voucher) in relay_vouchers {
            let client = self
                .relays
                .get(*relay_idx)
                .ok_or_else(|| AegisError::Relay(format!("invalid relay index {relay_idx}")))?;
            client.submit_voucher(voucher).await?;
            accepted += 1;
        }
        Ok(accepted)
    }

    /// Broadcasts `PurgeToken` across all online relays, tolerating offline relays and 404s
    /// (relays that held no shards for this mailbox), while propagating explicit auth rejections.
    pub async fn broadcast_purge(&self, token: &PurgeToken) -> AegisResult<SwarmPurgeReport> {
        let mut set = JoinSet::new();
        for relay in self.relays.iter() {
            let relay = relay.clone();
            let tok = token.clone();
            set.spawn(async move {
                let url = relay.base_url().to_string();
                let res = relay.purge_mailbox(&tok).await;
                (url, res)
            });
        }

        let mut purged_relays = 0usize;
        let mut total_purged_shards = 0usize;
        let mut total_zeroized_bytes = 0u64;
        let mut unreachable_relays = Vec::new();

        while let Some(joined) = set.join_next().await {
            let Ok((url, res)) = joined else {
                continue;
            };
            match res {
                Ok(outcome) => {
                    purged_relays += 1;
                    total_purged_shards += outcome.purged_shards;
                    total_zeroized_bytes += outcome.zeroized_bytes;
                }
                Err(AegisError::Crypto(msg)) => {
                    return Err(AegisError::Crypto(msg));
                }
                Err(e) => {
                    unreachable_relays.push((url, e.to_string()));
                }
            }
        }

        Ok(SwarmPurgeReport {
            purged_relays,
            total_purged_shards,
            total_zeroized_bytes,
            unreachable_relays,
        })
    }
}
