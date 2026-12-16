//! Reed-Solomon (k, m) erasure coding, Blind Rendezvous Mailbox derivation, and PurgeToken verification.

use aegis_crypto::{sign_ed25519, verify_ed25519};
use aegis_types::{
    compute_purge_commitment, domain, AegisError, AegisResult, EncryptedShard, ErasureCodingConfig,
    MailboxId, PurgeToken, SessionId,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use reed_solomon_erasure::galois_8::ReedSolomon;
use zeroize::Zeroizing;

/// Derives an unlinkable Blind Rendezvous `MailboxId` from `K_env` and `SessionId`:
/// `BLAKE3("aegis-blind-mailbox" || K_env || session_id)`.
pub fn derive_blind_mailbox_id(k_env: &[u8; 32], session_id: &SessionId) -> MailboxId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain::BLIND_MAILBOX_ID.as_bytes());
    hasher.update(k_env);
    hasher.update(&session_id.0);
    MailboxId(*hasher.finalize().as_bytes())
}

/// Encodes an encrypted byte stream into `k + m` Reed-Solomon `EncryptedShard` values over GF(2^8).
///
/// Each batch signs shards with a fresh one-time ephemeral Ed25519 keypair so blind relays cannot
/// correlate uploads back to the sender's persistent identity.
pub fn encode_encrypted_shards(
    encrypted_stream: &[u8],
    config: ErasureCodingConfig,
    session_id: SessionId,
    k_env: &[u8; 32],
    purge_secret: &[u8; 32],
    ttl_expiry_unix: u64,
) -> AegisResult<Vec<EncryptedShard>> {
    if config.data_shards == 0 || config.parity_shards == 0 {
        return Err(AegisError::Erasure(
            "data_shards and parity_shards must both be >= 1".into(),
        ));
    }
    let total_shards = config
        .data_shards
        .checked_add(config.parity_shards)
        .ok_or_else(|| AegisError::Erasure("shard count overflow".into()))?;
    if total_shards > 256 {
        return Err(AegisError::Erasure(format!(
            "GF(2^8) Reed-Solomon supports at most 256 total shards, got {total_shards}"
        )));
    }

    let k = config.data_shards;
    let m = config.parity_shards;
    let original_payload_len = encrypted_stream.len() as u64;
    let shard_len = std::cmp::max(1, encrypted_stream.len().div_ceil(k));

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(total_shards);
    for i in 0..k {
        let mut buf = vec![0u8; shard_len];
        let start = i * shard_len;
        if start < encrypted_stream.len() {
            let end = std::cmp::min(start + shard_len, encrypted_stream.len());
            buf[..(end - start)].copy_from_slice(&encrypted_stream[start..end]);
        }
        shards.push(buf);
    }
    for _ in 0..m {
        shards.push(vec![0u8; shard_len]);
    }

    let rs = ReedSolomon::new(k, m)
        .map_err(|e| AegisError::Erasure(format!("Reed-Solomon init failed: {e}")))?;
    rs.encode(&mut shards)
        .map_err(|e| AegisError::Erasure(format!("Reed-Solomon encode failed: {e}")))?;

    let mut eph_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *eph_seed);
    let eph_pub = SigningKey::from_bytes(&eph_seed)
        .verifying_key()
        .to_bytes();

    let mailbox_id = derive_blind_mailbox_id(k_env, &session_id);
    let purge_commit = compute_purge_commitment(purge_secret);

    let mut out = Vec::with_capacity(total_shards);
    for (shard_index, payload) in shards.into_iter().enumerate() {
        let blake3_hash = *blake3::hash(&payload).as_bytes();
        let mut shard = EncryptedShard {
            session_id,
            mailbox_id,
            shard_index,
            data_shards: k,
            parity_shards: m,
            original_payload_len,
            blake3_hash,
            purge_commit,
            ttl_expiry_unix,
            ephemeral_pub: eph_pub,
            ephemeral_sig: Vec::new(),
            payload,
        };
        shard.ephemeral_sig = sign_ed25519(&eph_seed, &shard.signing_bytes()).to_vec();
        out.push(shard);
    }

    Ok(out)
}

/// Verifies a single `EncryptedShard`'s BLAKE3 payload digest and one-time ephemeral Ed25519 signature.
pub fn verify_shard_integrity(shard: &EncryptedShard) -> AegisResult<()> {
    if shard.data_shards == 0 || shard.parity_shards == 0 {
        return Err(AegisError::Erasure(
            "invalid shard configuration: data_shards and parity_shards must be >= 1".into(),
        ));
    }
    let total = shard
        .data_shards
        .checked_add(shard.parity_shards)
        .ok_or_else(|| AegisError::Erasure("shard count overflow".into()))?;
    if total > 256 || shard.shard_index >= total {
        return Err(AegisError::Erasure(format!(
            "shard_index {} out of bounds for total={total}",
            shard.shard_index
        )));
    }

    let expected_shard_len = std::cmp::max(
        1,
        (shard.original_payload_len as usize).div_ceil(shard.data_shards),
    );
    if shard.payload.len() != expected_shard_len {
        return Err(AegisError::Erasure(format!(
            "shard {} payload length {} does not match expected {}",
            shard.shard_index,
            shard.payload.len(),
            expected_shard_len
        )));
    }

    let computed_hash = blake3::hash(&shard.payload);
    if computed_hash != blake3::Hash::from(shard.blake3_hash) {
        return Err(AegisError::Erasure(format!(
            "shard {} BLAKE3 payload digest mismatch",
            shard.shard_index
        )));
    }

    verify_ed25519(
        &shard.ephemeral_pub,
        &shard.signing_bytes(),
        &shard.ephemeral_sig,
    )
    .map_err(|e| {
        AegisError::Erasure(format!(
            "shard {} ephemeral signature verification failed: {e}",
            shard.shard_index
        ))
    })
}

/// Verifies and reconstructs the original encrypted byte stream from any `>= k` valid `EncryptedShard`s.
pub fn reconstruct_encrypted_stream(available_shards: &[EncryptedShard]) -> AegisResult<Vec<u8>> {
    let first = available_shards
        .first()
        .ok_or_else(|| AegisError::Erasure("cannot reconstruct from zero shards".into()))?;

    let session_id = first.session_id;
    let mailbox_id = first.mailbox_id;
    let k = first.data_shards;
    let m = first.parity_shards;
    let original_payload_len = first.original_payload_len;
    let purge_commit = first.purge_commit;
    let ephemeral_pub = first.ephemeral_pub;

    let total = k
        .checked_add(m)
        .ok_or_else(|| AegisError::Erasure("shard count overflow".into()))?;
    if k == 0 || m == 0 || total > 256 {
        return Err(AegisError::Erasure("invalid Reed-Solomon parameters".into()));
    }

    let mut opt_shards: Vec<Option<Vec<u8>>> = vec![None; total];
    let mut unique_count = 0usize;

    for shard in available_shards {
        verify_shard_integrity(shard)?;

        if shard.session_id != session_id
            || shard.mailbox_id != mailbox_id
            || shard.data_shards != k
            || shard.parity_shards != m
            || shard.original_payload_len != original_payload_len
            || shard.purge_commit != purge_commit
            || shard.ephemeral_pub != ephemeral_pub
        {
            return Err(AegisError::Erasure(format!(
                "shard {} header metadata conflicts with batch parameters",
                shard.shard_index
            )));
        }

        if let Some(existing) = &opt_shards[shard.shard_index] {
            if existing != &shard.payload {
                return Err(AegisError::Erasure(format!(
                    "conflicting duplicate shard at index {}",
                    shard.shard_index
                )));
            }
        } else {
            opt_shards[shard.shard_index] = Some(shard.payload.clone());
            unique_count += 1;
        }
    }

    if unique_count < k {
        return Err(AegisError::Erasure(format!(
            "insufficient unique valid shards: need {k}, got {unique_count}"
        )));
    }

    let rs = ReedSolomon::new(k, m)
        .map_err(|e| AegisError::Erasure(format!("Reed-Solomon init failed: {e}")))?;
    rs.reconstruct(&mut opt_shards)
        .map_err(|e| AegisError::Erasure(format!("Reed-Solomon reconstruct failed: {e}")))?;

    let target_len = usize::try_from(original_payload_len)
        .map_err(|_| AegisError::Erasure("original_payload_len exceeds platform usize".into()))?;
    let mut reconstructed = Vec::with_capacity(target_len);
    for (idx, shard_opt) in opt_shards.iter().take(k).enumerate() {
        let bytes = shard_opt.as_ref().ok_or_else(|| {
            AegisError::Erasure(format!("missing reconstructed data shard {idx}"))
        })?;
        reconstructed.extend_from_slice(bytes);
    }
    if reconstructed.len() < target_len {
        return Err(AegisError::Erasure(
            "reconstructed stream shorter than original_payload_len".into(),
        ));
    }
    reconstructed.truncate(target_len);
    Ok(reconstructed)
}

/// Creates a `PurgeToken` authorizing blind relays to immediately zeroize and drop mailbox shards.
pub fn create_purge_token(
    mailbox_id: MailboxId,
    session_id: SessionId,
    purge_secret: [u8; 32],
) -> PurgeToken {
    PurgeToken {
        mailbox_id,
        session_id,
        purge_secret,
    }
}

/// Verifies in constant time that `token.purge_secret` matches `expected_purge_commit`.
pub fn verify_purge_token(token: &PurgeToken, expected_purge_commit: &[u8; 32]) -> bool {
    let computed = compute_purge_commitment(&token.purge_secret);
    blake3::Hash::from(computed) == blake3::Hash::from(*expected_purge_commit)
}

/// Serializes ordered encrypted FairSwap chunks into a single byte stream for Reed-Solomon sharding.
pub fn serialize_encrypted_chunks(chunks: &[Vec<u8>]) -> AegisResult<Vec<u8>> {
    bincode::serialize(chunks)
        .map_err(|e| AegisError::Serialization(format!("failed to serialize encrypted chunks: {e}")))
}

/// Deserializes a reconstructed encrypted byte stream back into ordered encrypted chunks.
pub fn deserialize_encrypted_chunks(stream: &[u8]) -> AegisResult<Vec<Vec<u8>>> {
    bincode::deserialize(stream).map_err(|e| {
        AegisError::Serialization(format!("failed to deserialize encrypted chunks: {e}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blind_mailbox_derivation_is_deterministic_and_domain_separated() {
        let k_env = [0x12u8; 32];
        let sid_a = SessionId([0xaa; 32]);
        let sid_b = SessionId([0xbb; 32]);

        let mb_a1 = derive_blind_mailbox_id(&k_env, &sid_a);
        let mb_a2 = derive_blind_mailbox_id(&k_env, &sid_a);
        let mb_b = derive_blind_mailbox_id(&k_env, &sid_b);

        assert_eq!(mb_a1, mb_a2);
        assert_ne!(mb_a1, mb_b);
    }

    #[test]
    fn test_rs_6_4_all_4_shard_loss_combinations_recover_bit_exact() {
        let config = ErasureCodingConfig {
            data_shards: 6,
            parity_shards: 4,
        };
        let session_id = SessionId([0x55; 32]);
        let k_env = [0x77; 32];
        let purge_secret = [0x33; 32];
        let ttl = 1_800_000_000;

        // Non-aligned stream length to exercise padding and exact truncation
        let payload: Vec<u8> = (0..131_077).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let shards = encode_encrypted_shards(
            &payload,
            config,
            session_id,
            &k_env,
            &purge_secret,
            ttl,
        )
        .expect("encode RS(6, 4)");
        assert_eq!(shards.len(), 10);

        for s in &shards {
            verify_shard_integrity(s).expect("each shard passes integrity");
        }

        // Drop EVERY combination of 4 shards out of 10 (C(10, 4) = 210 subsets)
        let mut tested_subsets = 0usize;
        for a in 0..10 {
            for b in (a + 1)..10 {
                for c in (b + 1)..10 {
                    for d in (c + 1)..10 {
                        let subset: Vec<EncryptedShard> = shards
                            .iter()
                            .enumerate()
                            .filter(|(idx, _)| *idx != a && *idx != b && *idx != c && *idx != d)
                            .map(|(_, s)| s.clone())
                            .collect();
                        assert_eq!(subset.len(), 6);
                        let recovered = reconstruct_encrypted_stream(&subset)
                            .expect("6 of 10 shards must reconstruct");
                        assert_eq!(recovered, payload);
                        tested_subsets += 1;
                    }
                }
            }
        }
        assert_eq!(tested_subsets, 210);

        // Fewer than k=6 shards must fail
        assert!(reconstruct_encrypted_stream(&shards[..5]).is_err());

        // Empty payload edge case
        let empty_shards =
            encode_encrypted_shards(&[], config, session_id, &k_env, &purge_secret, ttl)
                .expect("encode empty");
        let empty_rec =
            reconstruct_encrypted_stream(&empty_shards[4..10]).expect("reconstruct empty");
        assert!(empty_rec.is_empty());
    }

    #[test]
    fn test_tampered_shard_rejection_and_purge_token_verification() {
        let config = ErasureCodingConfig::default();
        let session_id = SessionId([0x88; 32]);
        let k_env = [0x99; 32];
        let purge_secret = [0xde; 32];
        let payload = b"Sensitive FairSwap encrypted stream payload for blind relay transit".repeat(64);

        let shards = encode_encrypted_shards(
            &payload,
            config,
            session_id,
            &k_env,
            &purge_secret,
            1_800_000_000,
        )
        .expect("encode shards");

        // 1. Tamper payload byte -> BLAKE3 mismatch
        let mut tampered_payload = shards[0].clone();
        tampered_payload.payload[0] ^= 0xff;
        assert!(verify_shard_integrity(&tampered_payload).is_err());

        let mut mixed = shards[..6].to_vec();
        mixed[2].payload[3] ^= 0x01;
        assert!(reconstruct_encrypted_stream(&mixed).is_err());

        // 2. Tamper header field -> ephemeral Ed25519 signature failure
        let mut tampered_header = shards[1].clone();
        tampered_header.ttl_expiry_unix += 1;
        assert!(verify_shard_integrity(&tampered_header).is_err());

        // 3. Tamper signature byte -> signature failure
        let mut tampered_sig = shards[2].clone();
        tampered_sig.ephemeral_sig[0] ^= 0x40;
        assert!(verify_shard_integrity(&tampered_sig).is_err());

        // 4. PurgeToken verification
        let mailbox_id = derive_blind_mailbox_id(&k_env, &session_id);
        let token = create_purge_token(mailbox_id, session_id, purge_secret);
        assert!(verify_purge_token(&token, &shards[0].purge_commit));

        let wrong_token = create_purge_token(mailbox_id, session_id, [0x01; 32]);
        assert!(!verify_purge_token(&wrong_token, &shards[0].purge_commit));
    }
}
