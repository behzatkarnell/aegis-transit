//! Off-chain transit session package & sender secret vault files used by `aegis send`,
//! `aegis receive`, and `aegis audit prove`.

use aegis_crypto::{prepare_transfer_with_session, KeccakMerkleTree, PreparedTransfer};
use aegis_types::{
    compute_keccak_plain_leaf, compute_key_commitment, AegisError, AegisResult,
    ErasureCodingConfig, FileMetadataPlain, MailboxId, PublicKeyBundle, SecretKeyProfile,
    SessionId, TransferManifest, CHUNK_SIZE,
};
use aegis_zk::compute_zk_transfer_commitment;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Public / receiver-shareable transit session descriptor (contains zero plaintext metadata,
/// zero file content, and zero secret keys).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitOfferBundle {
    pub session_id: SessionId,
    #[serde(default)]
    pub session_id_hex: String,
    pub manifest: TransferManifest,
    /// Authenticated plaintext leaf hashes (`KeccakMerkleTree::from_leaves(&plain_leaf_hashes).root() == manifest.r_plain`),
    /// allowing the receiver to isolate any corrupted chunk in O(log N) on-chain without sender cooperation.
    pub plain_leaf_hashes: Vec<[u8; 32]>,
    pub mailbox_id: Option<MailboxId>,
    pub direct_peers: Vec<String>,
    pub relay_urls: Vec<String>,
    pub ledger_mode: String,
    pub ledger_url: Option<String>,
    pub evm_contract: Option<String>,
}

/// Sender-local secret session state (saved strictly locally with secret keys zeroized on drop via file deletion)
/// enabling `aegis audit prove` after receiver submits `PreReceipt`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SenderSessionSecretVault {
    pub session_id: SessionId,
    pub manifest: TransferManifest,
    pub receiver_pub: [u8; 32],
    pub k_file: [u8; 32],
    pub salt_256: [u8; 32],
    pub purge_secret: [u8; 32],
    pub pre_receipt_sig: Option<Vec<u8>>,
}

/// Prepares a FairSwap + Hybrid PQ + BN254 Poseidon ZK-committed transfer in one canonical call.
pub fn prepare_zk_bound_transfer(
    sender: &SecretKeyProfile,
    receiver: &PublicKeyBundle,
    file_bytes: &[u8],
    metadata: &FileMetadataPlain,
    ttl_expiry: u64,
    erasure_config: Option<ErasureCodingConfig>,
    corrupt_encrypted_chunk: Option<(usize, u8)>,
) -> AegisResult<(PreparedTransfer, Vec<[u8; 32]>)> {
    let mut sid_bytes = [0u8; 32];
    let mut k_file = [0u8; 32];
    let mut salt_256 = [0u8; 32];
    OsRng.fill_bytes(&mut sid_bytes);
    OsRng.fill_bytes(&mut k_file);
    OsRng.fill_bytes(&mut salt_256);
    let session_id = SessionId(sid_bytes);

    let plain_chunks: Vec<&[u8]> = if file_bytes.is_empty() {
        vec![&[][..]]
    } else {
        file_bytes.chunks(CHUNK_SIZE).collect()
    };
    let plain_leaf_hashes: Vec<[u8; 32]> = plain_chunks
        .iter()
        .enumerate()
        .map(|(i, c)| compute_keccak_plain_leaf(i as u64, c))
        .collect();
    let plain_tree = KeccakMerkleTree::from_leaves(plain_leaf_hashes.clone())?;

    // First compute encrypted chunks deterministically under `k_file` to obtain `r_enc`
    // so `c_transfer` is the exact BN254 Poseidon ZK commitment over `(r_plain, r_enc, pub_s, pub_r, k_file, salt_256)`.
    let mut enc_chunks: Vec<Vec<u8>> = plain_chunks
        .iter()
        .enumerate()
        .map(|(i, c)| aegis_types::fairswap_transform_chunk(&k_file, i as u64, c))
        .collect();
    if let Some((bad_idx, mask)) = corrupt_encrypted_chunk {
        if bad_idx < enc_chunks.len() {
            if enc_chunks[bad_idx].is_empty() {
                enc_chunks[bad_idx].push(mask);
            } else {
                enc_chunks[bad_idx][0] ^= mask;
            }
        }
    }
    let enc_tree = KeccakMerkleTree::from_enc_chunks(&enc_chunks)?;
    let c_transfer = compute_zk_transfer_commitment(
        &plain_tree.root(),
        &enc_tree.root(),
        &sender.public_bundle.ed25519_pub,
        &receiver.ed25519_pub,
        &k_file,
        &salt_256,
    );

    let prepared = prepare_transfer_with_session(
        session_id,
        sender,
        receiver,
        file_bytes,
        metadata,
        Some(c_transfer),
        Some(k_file),
        Some(salt_256),
        ttl_expiry,
        erasure_config,
        corrupt_encrypted_chunk,
    )?;

    debug_assert_eq!(prepared.manifest.k_commit, compute_key_commitment(&k_file));
    debug_assert_eq!(prepared.manifest.c_transfer, c_transfer);

    Ok((prepared, plain_leaf_hashes))
}

pub fn default_session_dir() -> PathBuf {
    std::env::temp_dir().join("aegis-transit-sessions")
}

pub fn save_offer_bundle(bundle: &TransitOfferBundle, path: &Path) -> AegisResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(bundle)
        .map_err(|e| AegisError::Serialization(format!("offer bundle serialize failed: {e}")))?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn load_offer_bundle(session_arg: &str) -> AegisResult<TransitOfferBundle> {
    let direct_path = Path::new(session_arg);
    let resolved = if direct_path.exists() {
        direct_path.to_path_buf()
    } else {
        let clean = session_arg.strip_prefix("0x").unwrap_or(session_arg);
        default_session_dir().join(format!("{clean}.offer.json"))
    };
    let raw = std::fs::read_to_string(&resolved).map_err(|e| {
        AegisError::Io(format!(
            "failed to read session offer bundle {}: {e}",
            resolved.display()
        ))
    })?;
    serde_json::from_str(&raw)
        .map_err(|e| AegisError::Serialization(format!("invalid session offer bundle: {e}")))
}

pub fn save_sender_vault(vault: &SenderSessionSecretVault, path: &Path) -> AegisResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(vault)
        .map_err(|e| AegisError::Serialization(format!("vault serialize failed: {e}")))?;
    std::fs::write(path, json)?;
    Ok(())
}

pub fn load_sender_vault(session_arg: &str) -> AegisResult<SenderSessionSecretVault> {
    let direct_path = Path::new(session_arg);
    let resolved = if direct_path.exists() {
        let raw_probe = std::fs::read_to_string(direct_path)?;
        if let Ok(vault) = serde_json::from_str::<SenderSessionSecretVault>(&raw_probe) {
            return Ok(vault);
        }
        if let Ok(offer) = serde_json::from_str::<TransitOfferBundle>(&raw_probe) {
            default_session_dir().join(format!("{}.vault.json", offer.session_id.to_hex()))
        } else {
            direct_path.to_path_buf()
        }
    } else {
        let clean = session_arg.strip_prefix("0x").unwrap_or(session_arg);
        default_session_dir().join(format!("{clean}.vault.json"))
    };
    let raw = std::fs::read_to_string(&resolved).map_err(|e| {
        AegisError::Io(format!(
            "failed to read sender session vault {}: {e}",
            resolved.display()
        ))
    })?;
    serde_json::from_str(&raw)
        .map_err(|e| AegisError::Serialization(format!("invalid sender session vault: {e}")))
}
