//! Blind disk mailbox storage, TTL tracking, and cryptographic `Zeroize` destruction.

use aegis_types::{
    compute_purge_commitment, AegisError, AegisResult, EncryptedShard, MailboxId, PurgeToken,
    SessionId, TransferManifest,
};
use dashmap::{DashMap, DashSet};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use parking_lot::Mutex;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cryptographically destroys `in_memory_buf` (via `zeroize()`) and overwrites every byte of
/// `path` on disk with `0x00`, flushes with `sync_all()`, closes the handle, and unlinks the file.
pub fn secure_zeroize_and_unlink(
    path: &Path,
    in_memory_buf: Option<&mut Vec<u8>>,
) -> AegisResult<u64> {
    if let Some(buf) = in_memory_buf {
        buf.zeroize();
        buf.clear();
    }
    if !path.exists() {
        return Ok(0);
    }

    let len = {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk_len = remaining.min(ZERO_CHUNK.len() as u64) as usize;
            file.write_all(&ZERO_CHUNK[..chunk_len])?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()?;
        len
    };

    fs::remove_file(path)?;
    Ok(len)
}

#[derive(Clone, Debug)]
struct StoredShardMeta {
    path: PathBuf,
    size_bytes: u64,
    ttl_expiry_unix: u64,
}

#[derive(Clone, Debug)]
struct StoredManifestMeta {
    path: PathBuf,
    size_bytes: u64,
    ttl_expiry_unix: u64,
}

#[derive(Clone, Debug)]
struct MailboxCommitMeta {
    session_id: SessionId,
    purge_commit: [u8; 32],
}

/// Outcome returned when purging a blind mailbox via `PurgeToken`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PurgeOutcome {
    pub mailbox_id: MailboxId,
    pub purged_shards: usize,
    pub zeroized_bytes: u64,
}

/// Ephemeral blind mailbox storage engine backed by disk files with strict capacity & TTL bounds.
pub struct RelayStorage {
    storage_dir: PathBuf,
    shards_dir: PathBuf,
    manifests_dir: PathBuf,
    max_storage_bytes: u64,
    default_ttl_secs: u64,
    shards: DashMap<(MailboxId, usize), StoredShardMeta>,
    manifests: DashMap<MailboxId, StoredManifestMeta>,
    mailbox_commits: DashMap<MailboxId, MailboxCommitMeta>,
    purged_mailboxes: DashSet<MailboxId>,
    used_bytes: AtomicU64,
    total_zeroized_bytes: AtomicU64,
    write_lock: Mutex<()>,
}

impl RelayStorage {
    pub fn new(
        storage_dir: PathBuf,
        max_storage_bytes: u64,
        default_ttl_secs: u64,
    ) -> AegisResult<Self> {
        let shards_dir = storage_dir.join("shards");
        let manifests_dir = storage_dir.join("manifests");
        fs::create_dir_all(&shards_dir)?;
        fs::create_dir_all(&manifests_dir)?;
        Ok(Self {
            storage_dir,
            shards_dir,
            manifests_dir,
            max_storage_bytes,
            default_ttl_secs,
            shards: DashMap::new(),
            manifests: DashMap::new(),
            mailbox_commits: DashMap::new(),
            purged_mailboxes: DashSet::new(),
            used_bytes: AtomicU64::new(0),
            total_zeroized_bytes: AtomicU64::new(0),
            write_lock: Mutex::new(()),
        })
    }

    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    pub fn shards_dir(&self) -> &Path {
        &self.shards_dir
    }

    pub fn manifests_dir(&self) -> &Path {
        &self.manifests_dir
    }

    pub fn max_storage_bytes(&self) -> u64 {
        self.max_storage_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Ordering::SeqCst)
    }

    pub fn total_zeroized_bytes(&self) -> u64 {
        self.total_zeroized_bytes.load(Ordering::SeqCst)
    }

    pub fn stored_shards_count(&self) -> usize {
        self.shards.len()
    }

    pub fn stored_manifests_count(&self) -> usize {
        self.manifests.len()
    }

    pub fn purged_mailboxes(&self) -> &DashSet<MailboxId> {
        &self.purged_mailboxes
    }

    fn effective_expiry(&self, requested_expiry_unix: u64, now: u64) -> u64 {
        if self.default_ttl_secs > 0 {
            requested_expiry_unix.min(now.saturating_add(self.default_ttl_secs))
        } else {
            requested_expiry_unix
        }
    }

    fn shard_path(&self, mailbox_id: &MailboxId, shard_idx: usize) -> PathBuf {
        self.shards_dir
            .join(format!("{}_{}.shard", mailbox_id.to_hex(), shard_idx))
    }

    fn manifest_path(&self, mailbox_id: &MailboxId) -> PathBuf {
        self.manifests_dir
            .join(format!("{}.manifest", mailbox_id.to_hex()))
    }

    fn verify_manifest_sig(manifest: &TransferManifest) -> AegisResult<()> {
        if manifest.sender_sig.len() != 64 {
            return Err(AegisError::Crypto("invalid manifest sender_sig length".into()));
        }
        let vk = VerifyingKey::from_bytes(&manifest.sender_pub.ed25519_pub)
            .map_err(|e| AegisError::Crypto(format!("invalid manifest Ed25519 key: {e}")))?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&manifest.sender_sig);
        vk.verify(&manifest.signing_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|e| AegisError::Crypto(format!("invalid manifest signature: {e}")))?;
        Ok(())
    }

    pub fn verify_shard_integrity(shard: &EncryptedShard) -> AegisResult<()> {
        if shard.data_shards == 0
            || shard.shard_index >= shard.data_shards.saturating_add(shard.parity_shards)
        {
            return Err(AegisError::Relay(format!(
                "invalid shard index {} for ({}, {})",
                shard.shard_index, shard.data_shards, shard.parity_shards
            )));
        }
        let actual_hash = blake3::hash(&shard.payload);
        if actual_hash.as_bytes() != &shard.blake3_hash {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: shard.shard_index as u64,
                reason: "shard BLAKE3 payload hash mismatch".into(),
            });
        }
        if shard.ephemeral_sig.len() != 64 {
            return Err(AegisError::Crypto(
                "invalid shard ephemeral_sig length".into(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&shard.ephemeral_pub)
            .map_err(|e| AegisError::Crypto(format!("invalid shard ephemeral_pub: {e}")))?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&shard.ephemeral_sig);
        vk.verify(&shard.signing_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|e| AegisError::Crypto(format!("invalid shard ephemeral_sig: {e}")))?;
        Ok(())
    }

    pub fn store_manifest(
        &self,
        mailbox_id: MailboxId,
        manifest: &TransferManifest,
    ) -> AegisResult<u64> {
        let now = now_unix();
        if manifest.ttl_expiry <= now {
            return Err(AegisError::Timeout("manifest already expired".into()));
        }
        Self::verify_manifest_sig(manifest)?;

        let mut encoded = Zeroizing::new(
            bincode::serialize(manifest)
                .map_err(|e| AegisError::Serialization(format!("manifest encode error: {e}")))?,
        );
        let new_len = encoded.len() as u64;

        let _guard = self.write_lock.lock();
        if self.purged_mailboxes.contains(&mailbox_id) {
            return Err(AegisError::Relay(
                "conflict: mailbox was already purged".into(),
            ));
        }
        if let Some(existing_commit) = self.mailbox_commits.get(&mailbox_id) {
            if existing_commit.purge_commit != manifest.purge_commit
                || existing_commit.session_id != manifest.session_id
            {
                return Err(AegisError::Relay(
                    "conflict: mailbox purge_commit or session_id mismatch".into(),
                ));
            }
        }

        let old_len = self
            .manifests
            .get(&mailbox_id)
            .map(|m| m.size_bytes)
            .unwrap_or(0);
        let projected = self
            .used_bytes
            .load(Ordering::SeqCst)
            .saturating_sub(old_len)
            .saturating_add(new_len);
        if projected > self.max_storage_bytes {
            return Err(AegisError::Relay(format!(
                "max_storage_bytes capacity exceeded ({projected} > {})",
                self.max_storage_bytes
            )));
        }

        let path = self.manifest_path(&mailbox_id);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        encoded.zeroize();

        let ttl = self.effective_expiry(manifest.ttl_expiry, now);
        self.manifests.insert(
            mailbox_id,
            StoredManifestMeta {
                path,
                size_bytes: new_len,
                ttl_expiry_unix: ttl,
            },
        );
        self.mailbox_commits.insert(
            mailbox_id,
            MailboxCommitMeta {
                session_id: manifest.session_id,
                purge_commit: manifest.purge_commit,
            },
        );
        self.used_bytes.store(projected, Ordering::SeqCst);
        Ok(new_len)
    }

    pub fn fetch_manifest(&self, mailbox_id: &MailboxId) -> AegisResult<Option<TransferManifest>> {
        let Some(meta) = self.manifests.get(mailbox_id).map(|m| m.clone()) else {
            return Ok(None);
        };
        if now_unix() > meta.ttl_expiry_unix {
            return Ok(None);
        }
        let mut raw = fs::read(&meta.path)?;
        let res = bincode::deserialize::<TransferManifest>(&raw)
            .map_err(|e| AegisError::Serialization(format!("manifest decode error: {e}")));
        raw.zeroize();
        Ok(Some(res?))
    }

    /// Pre-checks shard structural validity, expiry, purge state, and storage capacity without writing.
    pub fn precheck_shard_upload(
        &self,
        mailbox_id: MailboxId,
        shard: &EncryptedShard,
    ) -> AegisResult<()> {
        if shard.mailbox_id != mailbox_id {
            return Err(AegisError::Relay(
                "shard.mailbox_id does not match route mailbox".into(),
            ));
        }
        let now = now_unix();
        if shard.ttl_expiry_unix <= now {
            return Err(AegisError::Timeout("shard already expired".into()));
        }
        Self::verify_shard_integrity(shard)?;

        let encoded_len = bincode::serialized_size(shard)
            .map_err(|e| AegisError::Serialization(format!("shard size error: {e}")))?;

        let _guard = self.write_lock.lock();
        if self.purged_mailboxes.contains(&mailbox_id) {
            return Err(AegisError::Relay(
                "conflict: mailbox was already purged".into(),
            ));
        }
        if let Some(existing_commit) = self.mailbox_commits.get(&mailbox_id) {
            if existing_commit.purge_commit != shard.purge_commit
                || existing_commit.session_id != shard.session_id
            {
                return Err(AegisError::Relay(
                    "conflict: shard purge_commit or session_id mismatch with mailbox".into(),
                ));
            }
        }
        let key = (mailbox_id, shard.shard_index);
        let old_len = self.shards.get(&key).map(|s| s.size_bytes).unwrap_or(0);
        let projected = self
            .used_bytes
            .load(Ordering::SeqCst)
            .saturating_sub(old_len)
            .saturating_add(encoded_len);
        if projected > self.max_storage_bytes {
            return Err(AegisError::Relay(format!(
                "max_storage_bytes capacity exceeded ({projected} > {})",
                self.max_storage_bytes
            )));
        }
        Ok(())
    }

    /// Validates and persists an `EncryptedShard` to `<storage_dir>/shards/<mailbox_hex>_<idx>.shard`.
    pub fn store_shard(&self, mailbox_id: MailboxId, shard: &EncryptedShard) -> AegisResult<u64> {
        if shard.mailbox_id != mailbox_id {
            return Err(AegisError::Relay(
                "shard.mailbox_id does not match route mailbox".into(),
            ));
        }
        let now = now_unix();
        if shard.ttl_expiry_unix <= now {
            return Err(AegisError::Timeout("shard already expired".into()));
        }
        Self::verify_shard_integrity(shard)?;

        let mut encoded = Zeroizing::new(
            bincode::serialize(shard)
                .map_err(|e| AegisError::Serialization(format!("shard encode error: {e}")))?,
        );
        let new_len = encoded.len() as u64;

        let _guard = self.write_lock.lock();
        if self.purged_mailboxes.contains(&mailbox_id) {
            return Err(AegisError::Relay(
                "conflict: mailbox was already purged".into(),
            ));
        }
        if let Some(existing_commit) = self.mailbox_commits.get(&mailbox_id) {
            if existing_commit.purge_commit != shard.purge_commit
                || existing_commit.session_id != shard.session_id
            {
                return Err(AegisError::Relay(
                    "conflict: shard purge_commit or session_id mismatch with mailbox".into(),
                ));
            }
        }

        let key = (mailbox_id, shard.shard_index);
        let old_len = self.shards.get(&key).map(|s| s.size_bytes).unwrap_or(0);
        let projected = self
            .used_bytes
            .load(Ordering::SeqCst)
            .saturating_sub(old_len)
            .saturating_add(new_len);
        if projected > self.max_storage_bytes {
            return Err(AegisError::Relay(format!(
                "max_storage_bytes capacity exceeded ({projected} > {})",
                self.max_storage_bytes
            )));
        }

        let path = self.shard_path(&mailbox_id, shard.shard_index);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        encoded.zeroize();

        let ttl = self.effective_expiry(shard.ttl_expiry_unix, now);
        self.shards.insert(
            key,
            StoredShardMeta {
                path,
                size_bytes: new_len,
                ttl_expiry_unix: ttl,
            },
        );
        self.mailbox_commits.insert(
            mailbox_id,
            MailboxCommitMeta {
                session_id: shard.session_id,
                purge_commit: shard.purge_commit,
            },
        );
        self.used_bytes.store(projected, Ordering::SeqCst);
        Ok(new_len)
    }

    /// Reads and returns all non-expired shards stored in `mailbox_id`.
    pub fn fetch_shards(&self, mailbox_id: &MailboxId) -> AegisResult<Vec<EncryptedShard>> {
        let now = now_unix();
        let mut keys: Vec<(usize, StoredShardMeta)> = self
            .shards
            .iter()
            .filter_map(|entry| {
                let (mb, idx) = *entry.key();
                if &mb == mailbox_id {
                    Some((idx, entry.value().clone()))
                } else {
                    None
                }
            })
            .collect();
        keys.sort_by_key(|(idx, _)| *idx);

        let mut out = Vec::new();
        for (idx, meta) in keys {
            if now > meta.ttl_expiry_unix {
                // Lazily zeroize expired shard if reaper hasn't run yet
                if let Some((_, removed)) = self.shards.remove(&(*mailbox_id, idx)) {
                    let _ = self.zeroize_removed_file(&removed.path, removed.size_bytes);
                }
                continue;
            }
            if !meta.path.exists() {
                continue;
            }
            let mut raw = fs::read(&meta.path)?;
            let parsed = bincode::deserialize::<EncryptedShard>(&raw)
                .map_err(|e| AegisError::Serialization(format!("shard decode error: {e}")));
            raw.zeroize();
            out.push(parsed?);
        }
        Ok(out)
    }

    fn zeroize_removed_file(&self, path: &Path, recorded_size: u64) -> AegisResult<u64> {
        let zeroized = secure_zeroize_and_unlink(path, None)?;
        loop {
            let curr = self.used_bytes.load(Ordering::SeqCst);
            let next = curr.saturating_sub(recorded_size);
            if self
                .used_bytes
                .compare_exchange(curr, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        self.total_zeroized_bytes
            .fetch_add(zeroized, Ordering::SeqCst);
        Ok(zeroized)
    }

    /// Verifies `PurgeToken` against `purge_commit`, then immediately zeroizes and unlinks
    /// every shard and manifest belonging to `mailbox_id`.
    pub fn purge_mailbox(
        &self,
        mailbox_id: &MailboxId,
        token: &PurgeToken,
    ) -> AegisResult<PurgeOutcome> {
        if &token.mailbox_id != mailbox_id {
            return Err(AegisError::Relay(
                "PurgeToken mailbox_id mismatch".into(),
            ));
        }

        let _guard = self.write_lock.lock();
        let Some(commit_meta) = self.mailbox_commits.get(mailbox_id).map(|c| c.clone()) else {
            return Err(AegisError::Relay(
                "mailbox not found or already purged".into(),
            ));
        };

        if token.session_id != commit_meta.session_id {
            return Err(AegisError::Crypto(
                "PurgeToken session_id does not match mailbox session".into(),
            ));
        }
        let derived_commit = compute_purge_commitment(&token.purge_secret);
        if derived_commit != commit_meta.purge_commit {
            return Err(AegisError::Crypto(
                "invalid PurgeToken secret (commitment mismatch)".into(),
            ));
        }

        let shard_keys: Vec<(MailboxId, usize)> = self
            .shards
            .iter()
            .filter_map(|e| {
                if &e.key().0 == mailbox_id {
                    Some(*e.key())
                } else {
                    None
                }
            })
            .collect();

        let mut purged_shards = 0usize;
        let mut zeroized_bytes = 0u64;
        for key in shard_keys {
            if let Some((_, meta)) = self.shards.remove(&key) {
                zeroized_bytes += self.zeroize_removed_file(&meta.path, meta.size_bytes)?;
                purged_shards += 1;
            }
        }

        if let Some((_, manifest_meta)) = self.manifests.remove(mailbox_id) {
            zeroized_bytes +=
                self.zeroize_removed_file(&manifest_meta.path, manifest_meta.size_bytes)?;
        }

        self.mailbox_commits.remove(mailbox_id);
        self.purged_mailboxes.insert(*mailbox_id);

        Ok(PurgeOutcome {
            mailbox_id: *mailbox_id,
            purged_shards,
            zeroized_bytes,
        })
    }

    /// Background TTL reaper sweep: zeroizes and unlinks all entries with `now_unix > ttl_expiry_unix`.
    pub fn sweep_expired(&self) -> AegisResult<(usize, u64)> {
        let now = now_unix();
        let _guard = self.write_lock.lock();

        let expired_shards: Vec<(MailboxId, usize)> = self
            .shards
            .iter()
            .filter_map(|e| {
                if now > e.value().ttl_expiry_unix {
                    Some(*e.key())
                } else {
                    None
                }
            })
            .collect();

        let mut removed_count = 0usize;
        let mut zeroized_bytes = 0u64;
        let mut touched_mailboxes = Vec::new();

        for key in expired_shards {
            if let Some((_, meta)) = self.shards.remove(&key) {
                zeroized_bytes += self.zeroize_removed_file(&meta.path, meta.size_bytes)?;
                removed_count += 1;
                if !touched_mailboxes.contains(&key.0) {
                    touched_mailboxes.push(key.0);
                }
            }
        }

        let expired_manifests: Vec<MailboxId> = self
            .manifests
            .iter()
            .filter_map(|e| {
                if now > e.value().ttl_expiry_unix {
                    Some(*e.key())
                } else {
                    None
                }
            })
            .collect();

        for mb in expired_manifests {
            if let Some((_, meta)) = self.manifests.remove(&mb) {
                zeroized_bytes += self.zeroize_removed_file(&meta.path, meta.size_bytes)?;
                removed_count += 1;
                if !touched_mailboxes.contains(&mb) {
                    touched_mailboxes.push(mb);
                }
            }
        }

        for mb in touched_mailboxes {
            let has_shards = self.shards.iter().any(|e| e.key().0 == mb);
            let has_manifest = self.manifests.contains_key(&mb);
            if !has_shards && !has_manifest {
                self.mailbox_commits.remove(&mb);
                self.purged_mailboxes.insert(mb);
            }
        }

        Ok((removed_count, zeroized_bytes))
    }
}
