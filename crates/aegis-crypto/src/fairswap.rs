//! FairSwap authenticated transfer preparation, metadata AEAD, fraud proofs, pre-receipts, and vouchers.

use aegis_types::{
    compute_keccak_enc_leaf, compute_keccak_plain_leaf, compute_key_commitment,
    compute_purge_commitment, domain, fairswap_transform_chunk, pre_receipt_evm_digest,
    pre_receipt_signing_bytes, verify_keccak_merkle_proof, AegisError, AegisResult,
    BandwidthVoucher, ErasureCodingConfig, FileMetadataPlain, PublicKeyBundle, SecretKeyProfile,
    SessionId, SingleChunkFraudProof, TransferManifest, CHUNK_SIZE,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::identity::{
    hybrid_encapsulate, recover_evm_address, sign_ed25519, sign_evm_digest, verify_ed25519,
};
use crate::merkle::{Blake3StreamTree, KeccakMerkleTree};

/// Computes `BLAKE3("AEGIS_RECV_TAG" || session_id || receiver_ed25519_pub)`.
pub fn compute_receiver_tag(session_id: &SessionId, receiver_ed25519_pub: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_RECV_TAG");
    h.update(&session_id.0);
    h.update(receiver_ed25519_pub);
    *h.finalize().as_bytes()
}

/// Computes a fallback Keccak256 `C_transfer` commitment when no external ZK commitment override is provided.
pub fn compute_fallback_transfer_commitment(
    r_plain: &[u8; 32],
    r_enc: &[u8; 32],
    sender_pub: &[u8; 32],
    receiver_pub: &[u8; 32],
    k_commit: &[u8; 32],
    salt_256: &[u8; 32],
) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(domain::ZK_COMMIT_PREFIX);
    h.update(r_plain);
    h.update(r_enc);
    h.update(sender_pub);
    h.update(receiver_pub);
    h.update(k_commit);
    h.update(salt_256);
    h.finalize().into()
}

fn derive_metadata_aead_key(k_env: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(domain::METADATA_AEAD_KEY, k_env))
}

/// Encrypts `FileMetadataPlain` using ChaCha20-Poly1305 under `k_env`, binding `session_id.0` as AAD.
///
/// Output layout: `nonce (12 bytes) || ciphertext_with_poly1305_tag`.
pub fn encrypt_metadata(
    k_env: &[u8; 32],
    session_id: &SessionId,
    meta: &FileMetadataPlain,
) -> AegisResult<Vec<u8>> {
    let plaintext = bincode::serialize(meta)
        .map_err(|e| AegisError::Serialization(format!("metadata serialize failed: {e}")))?;

    let key_bytes = derive_metadata_aead_key(k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key_bytes)
        .map_err(|e| AegisError::Crypto(format!("ChaCha20Poly1305 key init failed: {e}")))?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &session_id.0,
            },
        )
        .map_err(|e| AegisError::Crypto(format!("metadata AEAD encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates `FileMetadataPlain` encrypted with [`encrypt_metadata`].
pub fn decrypt_metadata(
    k_env: &[u8; 32],
    session_id: &SessionId,
    encrypted: &[u8],
) -> AegisResult<FileMetadataPlain> {
    if encrypted.len() < 12 + 16 {
        return Err(AegisError::Crypto(
            "encrypted metadata too short to contain nonce and AEAD tag".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = encrypted.split_at(12);

    let key_bytes = derive_metadata_aead_key(k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key_bytes)
        .map_err(|e| AegisError::Crypto(format!("ChaCha20Poly1305 key init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &session_id.0,
            },
        )
        .map_err(|_| {
            AegisError::Crypto("metadata AEAD authentication failed (tampered or wrong key/session)".into())
        })?;

    bincode::deserialize(&plaintext)
        .map_err(|e| AegisError::Serialization(format!("metadata deserialize failed: {e}")))
}

/// Complete prepared FairSwap transfer state produced by the sender before network dispatch.
#[derive(Clone, Debug)]
pub struct PreparedTransfer {
    pub manifest: TransferManifest,
    pub k_env: [u8; 32],
    pub k_file: [u8; 32],
    pub salt_256: [u8; 32],
    pub purge_secret: [u8; 32],
    pub plain_tree: KeccakMerkleTree,
    pub enc_tree: KeccakMerkleTree,
    pub blake3_tree: Blake3StreamTree,
    pub encrypted_chunks: Vec<Vec<u8>>,
}

/// Splits `file_bytes` into canonical 64 KiB FairSwap chunks, computes dual Merkle trees, encapsulates `K_env`,
/// encrypts metadata, and signs the `TransferManifest`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_transfer(
    sender: &SecretKeyProfile,
    receiver: &PublicKeyBundle,
    file_bytes: &[u8],
    metadata: &FileMetadataPlain,
    c_transfer_override: Option<[u8; 32]>,
    k_file_override: Option<[u8; 32]>,
    salt_override: Option<[u8; 32]>,
    ttl_expiry: u64,
    erasure_config: Option<ErasureCodingConfig>,
    corrupt_encrypted_chunk: Option<(usize, u8)>,
) -> AegisResult<PreparedTransfer> {
    let mut sid_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut sid_bytes);
    prepare_transfer_with_session(
        SessionId(sid_bytes),
        sender,
        receiver,
        file_bytes,
        metadata,
        c_transfer_override,
        k_file_override,
        salt_override,
        ttl_expiry,
        erasure_config,
        corrupt_encrypted_chunk,
    )
}

/// Same as [`prepare_transfer`], using a caller-supplied `SessionId` (e.g., when precomputing ZK `C_transfer`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_transfer_with_session(
    session_id: SessionId,
    sender: &SecretKeyProfile,
    receiver: &PublicKeyBundle,
    file_bytes: &[u8],
    metadata: &FileMetadataPlain,
    c_transfer_override: Option<[u8; 32]>,
    k_file_override: Option<[u8; 32]>,
    salt_override: Option<[u8; 32]>,
    ttl_expiry: u64,
    erasure_config: Option<ErasureCodingConfig>,
    corrupt_encrypted_chunk: Option<(usize, u8)>,
) -> AegisResult<PreparedTransfer> {
    let k_file = k_file_override.unwrap_or_else(|| {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
        k
    });
    let salt_256 = salt_override.unwrap_or_else(|| {
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        s
    });
    let mut purge_secret = [0u8; 32];
    OsRng.fill_bytes(&mut purge_secret);

    let plain_chunks: Vec<&[u8]> = if file_bytes.is_empty() {
        vec![&[]]
    } else {
        file_bytes.chunks(CHUNK_SIZE).collect()
    };

    let plain_tree = KeccakMerkleTree::from_plain_chunks(&plain_chunks)?;
    let r_plain = plain_tree.root();

    let mut encrypted_chunks: Vec<Vec<u8>> = plain_chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| fairswap_transform_chunk(&k_file, i as u64, chunk))
        .collect();

    if let Some((bad_idx, xor_mask)) = corrupt_encrypted_chunk {
        let total_enc = encrypted_chunks.len();
        let target = encrypted_chunks.get_mut(bad_idx).ok_or_else(|| {
            AegisError::Crypto(format!(
                "corrupt_encrypted_chunk index {bad_idx} out of bounds ({total_enc} chunks)"
            ))
        })?;
        if target.is_empty() {
            return Err(AegisError::Crypto(
                "cannot XOR-corrupt a zero-byte encrypted chunk".into(),
            ));
        }
        target[0] ^= xor_mask;
    }

    let enc_tree = KeccakMerkleTree::from_enc_chunks(&encrypted_chunks)?;
    let r_enc = enc_tree.root();
    let blake3_tree = Blake3StreamTree::from_enc_chunks(&encrypted_chunks)?;
    let r_blake3_enc = blake3_tree.root();

    let k_commit = compute_key_commitment(&k_file);
    let c_transfer = c_transfer_override.unwrap_or_else(|| {
        compute_fallback_transfer_commitment(
            &r_plain,
            &r_enc,
            &sender.public_bundle.ed25519_pub,
            &receiver.ed25519_pub,
            &k_commit,
            &salt_256,
        )
    });

    let (k_env, kem_ciphertext) =
        hybrid_encapsulate(&sender.public_bundle, receiver, &session_id)?;
    let encrypted_metadata = encrypt_metadata(&k_env, &session_id, metadata)?;
    let purge_commit = compute_purge_commitment(&purge_secret);
    let receiver_tag = compute_receiver_tag(&session_id, &receiver.ed25519_pub);

    let mut manifest = TransferManifest {
        session_id,
        sender_pub: sender.public_bundle.clone(),
        receiver_tag,
        file_size: file_bytes.len() as u64,
        chunk_size: CHUNK_SIZE as u32,
        total_chunks: plain_chunks.len() as u64,
        r_plain,
        r_enc,
        r_blake3_enc,
        k_commit,
        c_transfer,
        kem_ciphertext,
        encrypted_metadata,
        purge_commit,
        ttl_expiry,
        erasure_config,
        sender_sig: Vec::new(),
    };
    manifest.sender_sig = sign_ed25519(&sender.ed25519_seed, &manifest.signing_bytes()).to_vec();

    Ok(PreparedTransfer {
        manifest,
        k_env,
        k_file,
        salt_256,
        purge_secret,
        plain_tree,
        enc_tree,
        blake3_tree,
        encrypted_chunks,
    })
}

/// Verifies the sender's Ed25519 signature and basic structural invariants on a `TransferManifest`.
pub fn verify_manifest(manifest: &TransferManifest) -> AegisResult<()> {
    if manifest.total_chunks == 0 {
        return Err(AegisError::Crypto(
            "manifest total_chunks must be at least 1".into(),
        ));
    }
    if manifest.chunk_size == 0 {
        return Err(AegisError::Crypto(
            "manifest chunk_size must be non-zero".into(),
        ));
    }
    verify_ed25519(
        &manifest.sender_pub.ed25519_pub,
        &manifest.signing_bytes(),
        &manifest.sender_sig,
    )
}

/// Builds a FairSwap O(log N) `SingleChunkFraudProof` for a corrupted chunk index.
pub fn build_single_chunk_fraud_proof(
    session_id: SessionId,
    chunk_idx: u64,
    ciphertext_chunk: Vec<u8>,
    enc_tree: &KeccakMerkleTree,
    plain_tree: &KeccakMerkleTree,
) -> AegisResult<SingleChunkFraudProof> {
    let merkle_proof_enc = enc_tree.prove(chunk_idx)?;
    let merkle_proof_plain = plain_tree.prove(chunk_idx)?;
    let expected_plain_leaf_hash = plain_tree.leaf_hash(chunk_idx)?;

    Ok(SingleChunkFraudProof {
        session_id,
        chunk_idx,
        ciphertext_chunk,
        merkle_proof_enc,
        expected_plain_leaf_hash,
        merkle_proof_plain,
    })
}

/// Verifies a `SingleChunkFraudProof` against `r_enc`, `r_plain`, and the revealed `k_file`.
///
/// Returns `true` iff both Merkle inclusions hold AND decrypting `ciphertext_chunk` under `k_file`
/// fails to produce `expected_plain_leaf_hash` (proving seller equivocation/fraud).
pub fn verify_single_chunk_fraud_proof(
    proof: &SingleChunkFraudProof,
    r_enc: &[u8; 32],
    r_plain: &[u8; 32],
    k_file: &[u8; 32],
) -> bool {
    if proof.merkle_proof_enc.leaf_index != proof.chunk_idx
        || proof.merkle_proof_plain.leaf_index != proof.chunk_idx
    {
        return false;
    }

    let actual_enc_leaf = compute_keccak_enc_leaf(proof.chunk_idx, &proof.ciphertext_chunk);
    if proof.merkle_proof_enc.leaf_hash != actual_enc_leaf {
        return false;
    }
    if !verify_keccak_merkle_proof(&proof.merkle_proof_enc, r_enc) {
        return false;
    }

    if proof.merkle_proof_plain.leaf_hash != proof.expected_plain_leaf_hash {
        return false;
    }
    if !verify_keccak_merkle_proof(&proof.merkle_proof_plain, r_plain) {
        return false;
    }

    let decrypted_chunk = fairswap_transform_chunk(k_file, proof.chunk_idx, &proof.ciphertext_chunk);
    let actual_plain_leaf = compute_keccak_plain_leaf(proof.chunk_idx, &decrypted_chunk);
    actual_plain_leaf != proof.expected_plain_leaf_hash
}

fn find_suspect_chunk_index(
    manifest: &TransferManifest,
    decrypted_chunks: &[Vec<u8>],
    decrypted_plain_tree: &KeccakMerkleTree,
    plain_tree_hint: Option<&KeccakMerkleTree>,
) -> usize {
    if let Some(expected_plain_tree) = plain_tree_hint {
        for idx in 0..decrypted_chunks.len() {
            let dec_leaf = decrypted_plain_tree.leaf_hash(idx as u64);
            let exp_leaf = expected_plain_tree.leaf_hash(idx as u64);
            if dec_leaf.ok() != exp_leaf.ok() {
                return idx;
            }
        }
    }
    if decrypted_chunks.len() == 1 {
        return 0;
    }
    let chunk_size = manifest.chunk_size as usize;
    let total = decrypted_chunks.len();
    for (idx, chunk) in decrypted_chunks.iter().enumerate() {
        if idx + 1 < total && chunk.len() != chunk_size {
            return idx;
        }
    }
    let expected_last_len = if manifest.file_size == 0 {
        0
    } else {
        let rem = (manifest.file_size as usize) % chunk_size;
        if rem == 0 {
            chunk_size
        } else {
            rem
        }
    };
    if decrypted_chunks.last().map_or(0, Vec::len) != expected_last_len {
        return total - 1;
    }
    0
}

/// Decrypts all ciphertext chunks under `k_file` and checks the resulting plaintext Merkle root against `manifest.r_plain`.
///
/// Returns `Ok(Ok(file_bytes))` on match, or `Ok(Err(suspect_chunk_idx))` on FairSwap root mismatch.
pub fn verify_decrypted_chunks_against_root(
    manifest: &TransferManifest,
    encrypted_chunks: &[Vec<u8>],
    k_file: &[u8; 32],
) -> AegisResult<Result<Vec<u8>, usize>> {
    verify_decrypted_chunks_with_plain_tree(manifest, encrypted_chunks, k_file, None)
}

/// Like [`verify_decrypted_chunks_against_root`], additionally using `plain_tree_hint` to locate
/// the exact mismatched chunk index in O(N) leaf comparisons.
pub fn verify_decrypted_chunks_with_plain_tree(
    manifest: &TransferManifest,
    encrypted_chunks: &[Vec<u8>],
    k_file: &[u8; 32],
    plain_tree_hint: Option<&KeccakMerkleTree>,
) -> AegisResult<Result<Vec<u8>, usize>> {
    if compute_key_commitment(k_file) != manifest.k_commit {
        return Err(AegisError::Crypto(
            "revealed k_file does not match manifest.k_commit".into(),
        ));
    }
    if encrypted_chunks.len() as u64 != manifest.total_chunks {
        return Err(AegisError::Crypto(format!(
            "chunk count mismatch: expected {}, got {}",
            manifest.total_chunks,
            encrypted_chunks.len()
        )));
    }
    let enc_tree = KeccakMerkleTree::from_enc_chunks(encrypted_chunks)?;
    if enc_tree.root() != manifest.r_enc {
        return Err(AegisError::IntegrityFailure {
            chunk_idx: 0,
            reason: "encrypted chunks do not match manifest.r_enc".into(),
        });
    }

    let decrypted_chunks: Vec<Vec<u8>> = encrypted_chunks
        .iter()
        .enumerate()
        .map(|(i, ct)| fairswap_transform_chunk(k_file, i as u64, ct))
        .collect();
    let decrypted_plain_tree = KeccakMerkleTree::from_plain_chunks(&decrypted_chunks)?;

    if decrypted_plain_tree.root() == manifest.r_plain {
        let total_len: usize = decrypted_chunks.iter().map(Vec::len).sum();
        if total_len as u64 != manifest.file_size {
            return Err(AegisError::Crypto(format!(
                "reconstructed size {} does not match manifest.file_size {}",
                total_len, manifest.file_size
            )));
        }
        let mut out = Vec::with_capacity(total_len);
        for chunk in decrypted_chunks {
            out.extend_from_slice(&chunk);
        }
        return Ok(Ok(out));
    }

    let bad_idx = find_suspect_chunk_index(
        manifest,
        &decrypted_chunks,
        &decrypted_plain_tree,
        plain_tree_hint,
    );
    Ok(Err(bad_idx))
}

/// Decrypts all chunks and verifies them against `manifest.r_plain`, returning either the full
/// plaintext file or a `Box<SingleChunkFraudProof>` suitable for on-chain/ledger slashing.
pub fn decrypt_and_verify_chunks(
    manifest: &TransferManifest,
    encrypted_chunks: &[Vec<u8>],
    k_file: &[u8; 32],
    plain_tree_hint: Option<&KeccakMerkleTree>,
) -> Result<Vec<u8>, Box<SingleChunkFraudProof>> {
    let fallback_proof = |chunk_idx: usize| -> Box<SingleChunkFraudProof> {
        let ct = encrypted_chunks
            .get(chunk_idx)
            .cloned()
            .unwrap_or_default();
        Box::new(SingleChunkFraudProof {
            session_id: manifest.session_id,
            chunk_idx: chunk_idx as u64,
            ciphertext_chunk: ct.clone(),
            merkle_proof_enc: aegis_types::MerkleProof {
                leaf_index: chunk_idx as u64,
                total_leaves: manifest.total_chunks.max(1),
                leaf_hash: compute_keccak_enc_leaf(chunk_idx as u64, &ct),
                siblings: Vec::new(),
            },
            expected_plain_leaf_hash: manifest.r_plain,
            merkle_proof_plain: aegis_types::MerkleProof {
                leaf_index: chunk_idx as u64,
                total_leaves: manifest.total_chunks.max(1),
                leaf_hash: manifest.r_plain,
                siblings: Vec::new(),
            },
        })
    };

    match verify_decrypted_chunks_with_plain_tree(
        manifest,
        encrypted_chunks,
        k_file,
        plain_tree_hint,
    ) {
        Ok(Ok(file_bytes)) => Ok(file_bytes),
        Ok(Err(bad_idx)) => {
            let Ok(enc_tree) = KeccakMerkleTree::from_enc_chunks(encrypted_chunks) else {
                return Err(fallback_proof(bad_idx));
            };
            if let Some(expected_plain_tree) = plain_tree_hint {
                if let Ok(proof) = build_single_chunk_fraud_proof(
                    manifest.session_id,
                    bad_idx as u64,
                    encrypted_chunks[bad_idx].clone(),
                    &enc_tree,
                    expected_plain_tree,
                ) {
                    return Err(Box::new(proof));
                }
            }
            if encrypted_chunks.len() == 1 && bad_idx == 0 {
                if let Ok(enc_proof) = enc_tree.prove(0) {
                    return Err(Box::new(SingleChunkFraudProof {
                        session_id: manifest.session_id,
                        chunk_idx: 0,
                        ciphertext_chunk: encrypted_chunks[0].clone(),
                        merkle_proof_enc: enc_proof,
                        expected_plain_leaf_hash: manifest.r_plain,
                        merkle_proof_plain: aegis_types::MerkleProof {
                            leaf_index: 0,
                            total_leaves: 1,
                            leaf_hash: manifest.r_plain,
                            siblings: Vec::new(),
                        },
                    }));
                }
            }
            Err(fallback_proof(bad_idx))
        }
        Err(_) => Err(fallback_proof(0)),
    }
}

/// Signs an Ed25519 FairSwap Pre-Receipt over `"AEGIS_PRE_RECEIPT" || session_id || r_enc`.
pub fn sign_pre_receipt(
    receiver: &SecretKeyProfile,
    session_id: &SessionId,
    r_enc: &[u8; 32],
) -> [u8; 64] {
    let msg = pre_receipt_signing_bytes(session_id, r_enc);
    sign_ed25519(&receiver.ed25519_seed, &msg)
}

/// Verifies a receiver's Ed25519 FairSwap Pre-Receipt signature.
pub fn verify_pre_receipt(
    receiver_pub: &[u8; 32],
    session_id: &SessionId,
    r_enc: &[u8; 32],
    signature: &[u8],
) -> AegisResult<()> {
    let msg = pre_receipt_signing_bytes(session_id, r_enc);
    verify_ed25519(receiver_pub, &msg, signature)
}

/// Signs an EIP-191 FairSwap Pre-Receipt digest for Mode B EVM settlement (`AegisEscrowFairSwap.sol`).
pub fn sign_pre_receipt_evm(
    receiver: &SecretKeyProfile,
    session_id: &SessionId,
    r_enc: &[u8; 32],
    contract_address: [u8; 20],
    chain_id: u64,
) -> AegisResult<Vec<u8>> {
    let digest = pre_receipt_evm_digest(session_id, r_enc, contract_address, chain_id);
    sign_evm_digest(&receiver.evm_secret_key, &digest)
}

/// Verifies an EIP-191 FairSwap Pre-Receipt signature against `expected_receiver_evm_addr`.
pub fn verify_pre_receipt_evm(
    expected_receiver_evm_addr: &[u8; 20],
    session_id: &SessionId,
    r_enc: &[u8; 32],
    contract_address: [u8; 20],
    chain_id: u64,
    sig_65: &[u8],
) -> AegisResult<()> {
    let digest = pre_receipt_evm_digest(session_id, r_enc, contract_address, chain_id);
    let recovered = recover_evm_address(&digest, sig_65)?;
    if &recovered != expected_receiver_evm_addr {
        return Err(AegisError::Crypto(
            "EVM pre-receipt signer address mismatch".into(),
        ));
    }
    Ok(())
}

/// Creates a dual-signed (Ed25519 + secp256k1 EIP-191) state-channel `BandwidthVoucher`.
#[allow(clippy::too_many_arguments)]
pub fn create_signed_voucher(
    payer: &SecretKeyProfile,
    session_id: SessionId,
    relay_id: [u8; 32],
    relay_evm_addr: [u8; 20],
    cumulative_bytes: u64,
    cumulative_reward: u128,
    voucher_nonce: u64,
    expiry: u64,
    contract_address: [u8; 20],
    chain_id: u64,
) -> AegisResult<BandwidthVoucher> {
    let mut voucher = BandwidthVoucher {
        session_id,
        relay_id,
        relay_evm_addr,
        cumulative_bytes,
        cumulative_reward,
        voucher_nonce,
        expiry,
        payer_pubkey: payer.public_bundle.ed25519_pub,
        payer_evm_addr: payer.public_bundle.evm_address,
        signature: Vec::new(),
        evm_signature: Vec::new(),
    };
    voucher.signature = sign_ed25519(&payer.ed25519_seed, &voucher.signing_bytes()).to_vec();
    let evm_digest = voucher.evm_signing_digest(contract_address, chain_id);
    voucher.evm_signature = sign_evm_digest(&payer.evm_secret_key, &evm_digest)?;
    Ok(voucher)
}

/// Verifies the Ed25519 signature of a `BandwidthVoucher` against `voucher.payer_pubkey`.
pub fn verify_voucher_ed25519(voucher: &BandwidthVoucher) -> AegisResult<()> {
    verify_ed25519(
        &voucher.payer_pubkey,
        &voucher.signing_bytes(),
        &voucher.signature,
    )
}

/// Verifies the secp256k1 EIP-191 signature of a `BandwidthVoucher` against `voucher.payer_evm_addr`.
pub fn verify_voucher_evm(
    voucher: &BandwidthVoucher,
    contract_address: [u8; 20],
    chain_id: u64,
) -> AegisResult<()> {
    let digest = voucher.evm_signing_digest(contract_address, chain_id);
    let recovered = recover_evm_address(&digest, &voucher.evm_signature)?;
    if recovered != voucher.payer_evm_addr {
        return Err(AegisError::Crypto(
            "EVM bandwidth voucher signer address mismatch".into(),
        ));
    }
    Ok(())
}
