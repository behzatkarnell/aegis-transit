//! Node identities, Ed25519/EVM secp256k1 signatures, and Hybrid X25519 + ML-KEM-768 KEM.

use aegis_types::{
    domain, AegisError, AegisResult, HybridKemCiphertext, PublicKeyBundle, SecretKeyProfile,
    SessionId,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use k256::ecdsa::{
    RecoveryId, Signature as K256Signature, SigningKey as K256SigningKey,
    VerifyingKey as K256VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use sha3::{Digest, Keccak256, Sha3_256};
use subtle::ConstantTimeEq;
use x25519_dalek::{
    EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret,
};
use zeroize::{Zeroize, Zeroizing};

/// Generates a complete hybrid post-quantum & EVM identity key profile.
pub fn generate_key_profile() -> AegisResult<SecretKeyProfile> {
    let mut ed25519_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *ed25519_seed);
    let ed_signing = SigningKey::from_bytes(&ed25519_seed);
    let ed25519_pub = ed_signing.verifying_key().to_bytes();

    let x_static = X25519StaticSecret::random_from_rng(OsRng);
    let x25519_pub = X25519PublicKey::from(&x_static).to_bytes();
    let x25519_secret = x_static.to_bytes();

    let (ek, dk) = ml_kem_768::KG::try_keygen()
        .map_err(|e| AegisError::Crypto(format!("ML-KEM-768 keygen failed: {e}")))?;
    let ml_kem_768_ek = ek.into_bytes().to_vec();
    let ml_kem_768_dk = dk.into_bytes().to_vec();

    let evm_signing = K256SigningKey::random(&mut OsRng);
    let evm_secret_key: [u8; 32] = evm_signing.to_bytes().into();
    let evm_address = derive_evm_address_from_verifying_key(evm_signing.verifying_key())?;

    let public_bundle = PublicKeyBundle {
        ed25519_pub,
        x25519_pub,
        ml_kem_768_ek,
        evm_address,
    };

    Ok(SecretKeyProfile {
        ed25519_seed: *ed25519_seed,
        x25519_secret,
        ml_kem_768_dk,
        evm_secret_key,
        public_bundle,
    })
}

/// Derives a 20-byte Ethereum address from an uncompressed secp256k1 verifying key.
pub fn derive_evm_address_from_verifying_key(vk: &K256VerifyingKey) -> AegisResult<[u8; 20]> {
    let uncompressed = vk.to_encoded_point(false);
    let bytes = uncompressed.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(AegisError::Crypto(
            "expected 65-byte uncompressed secp256k1 public key".into(),
        ));
    }
    let hash: [u8; 32] = Keccak256::digest(&bytes[1..65]).into();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

/// Derives a 20-byte Ethereum address from a 32-byte secp256k1 secret key.
pub fn derive_evm_address_from_secret(evm_secret_key: &[u8; 32]) -> AegisResult<[u8; 20]> {
    let sk = K256SigningKey::from_bytes(evm_secret_key.into())
        .map_err(|e| AegisError::Crypto(format!("invalid secp256k1 secret key: {e}")))?;
    derive_evm_address_from_verifying_key(sk.verifying_key())
}

/// Signs `message` with a 32-byte Ed25519 seed, returning the 64-byte signature.
pub fn sign_ed25519(ed25519_seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(ed25519_seed);
    sk.sign(message).to_bytes()
}

/// Strictly verifies a 64-byte Ed25519 signature over `message`.
pub fn verify_ed25519(ed25519_pub: &[u8; 32], message: &[u8], signature: &[u8]) -> AegisResult<()> {
    if signature.len() != 64 {
        return Err(AegisError::Crypto(format!(
            "invalid Ed25519 signature length: expected 64, got {}",
            signature.len()
        )));
    }
    let vk = VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|e| AegisError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
    let sig = Signature::from_slice(signature)
        .map_err(|e| AegisError::Crypto(format!("invalid Ed25519 signature bytes: {e}")))?;
    vk.verify_strict(message, &sig)
        .map_err(|e| AegisError::Crypto(format!("Ed25519 signature verification failed: {e}")))
}

/// Signs a 32-byte EVM digest with secp256k1, returning 65 bytes `r (32) || s (32) || v (1)` (`v in {27, 28}`).
pub fn sign_evm_digest(evm_secret_key: &[u8; 32], digest: &[u8; 32]) -> AegisResult<Vec<u8>> {
    let sk = K256SigningKey::from_bytes(evm_secret_key.into())
        .map_err(|e| AegisError::Crypto(format!("invalid secp256k1 secret key: {e}")))?;
    let (sig, recid) = sk
        .sign_prehash_recoverable(digest)
        .map_err(|e| AegisError::Crypto(format!("secp256k1 prehash signing failed: {e}")))?;
    let mut out = Vec::with_capacity(65);
    out.extend_from_slice(&sig.to_bytes());
    out.push(recid.to_byte() + 27);
    Ok(out)
}

/// Recovers the 20-byte Ethereum address from a 32-byte digest and 65-byte `r || s || v` signature.
pub fn recover_evm_address(digest: &[u8; 32], sig_65: &[u8]) -> AegisResult<[u8; 20]> {
    if sig_65.len() != 65 {
        return Err(AegisError::Crypto(format!(
            "invalid EVM signature length: expected 65, got {}",
            sig_65.len()
        )));
    }
    let recid_byte = match sig_65[64] {
        27 => 0u8,
        28 => 1u8,
        v => {
            return Err(AegisError::Crypto(format!(
                "invalid EVM recovery id v={v}, expected 27 or 28"
            )));
        }
    };
    let recid = RecoveryId::from_byte(recid_byte)
        .ok_or_else(|| AegisError::Crypto("invalid secp256k1 recovery id".into()))?;
    let sig = K256Signature::from_slice(&sig_65[..64])
        .map_err(|e| AegisError::Crypto(format!("invalid secp256k1 signature: {e}")))?;
    // Enforce EIP-2 low-S canonical signatures to prevent ECDSA malleability.
    if sig.normalize_s().is_some() {
        return Err(AegisError::Crypto(
            "non-canonical high-S secp256k1 signature rejected".into(),
        ));
    }
    let vk = K256VerifyingKey::recover_from_prehash(digest, &sig, recid)
        .map_err(|e| AegisError::Crypto(format!("secp256k1 address recovery failed: {e}")))?;
    derive_evm_address_from_verifying_key(&vk)
}

fn derive_hybrid_k_env(
    ss_classic: &[u8; 32],
    ss_pq: &[u8; 32],
    sender_pub: &PublicKeyBundle,
    receiver_pub: &PublicKeyBundle,
    session_id: &SessionId,
) -> AegisResult<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_classic);
    ikm[32..].copy_from_slice(ss_pq);

    let hk = Hkdf::<Sha3_256>::new(Some(&session_id.0), &*ikm);
    let mut info = Vec::with_capacity(domain::HYBRID_KEM_KDF.len() + 96);
    info.extend_from_slice(domain::HYBRID_KEM_KDF.as_bytes());
    info.extend_from_slice(&sender_pub.ed25519_pub);
    info.extend_from_slice(&receiver_pub.ed25519_pub);
    info.extend_from_slice(&session_id.0);

    let mut k_env = [0u8; 32];
    hk.expand(&info, &mut k_env)
        .map_err(|e| AegisError::Crypto(format!("HKDF-SHA3-256 expand failed: {e}")))?;
    ikm.zeroize();
    Ok(k_env)
}

/// Performs Hybrid X25519 + NIST FIPS 203 ML-KEM-768 encapsulation to derive `k_env`.
pub fn hybrid_encapsulate(
    sender_pub: &PublicKeyBundle,
    receiver_pub: &PublicKeyBundle,
    session_id: &SessionId,
) -> AegisResult<([u8; 32], HybridKemCiphertext)> {
    let ek_arr: [u8; ml_kem_768::EK_LEN] = receiver_pub
        .ml_kem_768_ek
        .as_slice()
        .try_into()
        .map_err(|_| {
            AegisError::Crypto(format!(
                "invalid ML-KEM-768 encapsulation key length: expected {}, got {}",
                ml_kem_768::EK_LEN,
                receiver_pub.ml_kem_768_ek.len()
            ))
        })?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| AegisError::Crypto(format!("invalid ML-KEM-768 encapsulation key: {e}")))?;

    let eph_sec = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = X25519PublicKey::from(&eph_sec).to_bytes();
    let recv_x25519 = X25519PublicKey::from(receiver_pub.x25519_pub);
    let ss_classic = eph_sec.diffie_hellman(&recv_x25519);

    if bool::from(ss_classic.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(AegisError::Crypto(
            "X25519 shared secret is all-zero (low-order public key rejected)".into(),
        ));
    }

    let (ss_pq, ct_pq) = ek
        .try_encaps()
        .map_err(|e| AegisError::Crypto(format!("ML-KEM-768 encapsulation failed: {e}")))?;

    let mut ss_classic_bytes = Zeroizing::new(*ss_classic.as_bytes());
    let mut ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());

    let k_env = derive_hybrid_k_env(
        &ss_classic_bytes,
        &ss_pq_bytes,
        sender_pub,
        receiver_pub,
        session_id,
    )?;

    ss_classic_bytes.zeroize();
    ss_pq_bytes.zeroize();

    Ok((
        k_env,
        HybridKemCiphertext {
            ephemeral_x25519_pub: eph_pub,
            ml_kem_768_ct: ct_pq.into_bytes().to_vec(),
        },
    ))
}

/// Decapsulates a `HybridKemCiphertext` using the receiver's `SecretKeyProfile` to recover `k_env`.
pub fn hybrid_decapsulate(
    receiver_profile: &SecretKeyProfile,
    sender_pub: &PublicKeyBundle,
    session_id: &SessionId,
    ct: &HybridKemCiphertext,
) -> AegisResult<[u8; 32]> {
    let dk_arr: [u8; ml_kem_768::DK_LEN] = receiver_profile
        .ml_kem_768_dk
        .as_slice()
        .try_into()
        .map_err(|_| {
            AegisError::Crypto(format!(
                "invalid ML-KEM-768 decapsulation key length: expected {}, got {}",
                ml_kem_768::DK_LEN,
                receiver_profile.ml_kem_768_dk.len()
            ))
        })?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| AegisError::Crypto(format!("invalid ML-KEM-768 decapsulation key: {e}")))?;

    let ct_arr: [u8; ml_kem_768::CT_LEN] =
        ct.ml_kem_768_ct.as_slice().try_into().map_err(|_| {
            AegisError::Crypto(format!(
                "invalid ML-KEM-768 ciphertext length: expected {}, got {}",
                ml_kem_768::CT_LEN,
                ct.ml_kem_768_ct.len()
            ))
        })?;
    let ct_pq = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| AegisError::Crypto(format!("invalid ML-KEM-768 ciphertext: {e}")))?;

    let recv_static = X25519StaticSecret::from(receiver_profile.x25519_secret);
    let eph_pub = X25519PublicKey::from(ct.ephemeral_x25519_pub);
    let ss_classic = recv_static.diffie_hellman(&eph_pub);

    if bool::from(ss_classic.as_bytes().ct_eq(&[0u8; 32])) {
        return Err(AegisError::Crypto(
            "X25519 shared secret is all-zero (low-order ephemeral key rejected)".into(),
        ));
    }

    let ss_pq = dk
        .try_decaps(&ct_pq)
        .map_err(|e| AegisError::Crypto(format!("ML-KEM-768 decapsulation failed: {e}")))?;

    let mut ss_classic_bytes = Zeroizing::new(*ss_classic.as_bytes());
    let mut ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());

    let k_env = derive_hybrid_k_env(
        &ss_classic_bytes,
        &ss_pq_bytes,
        sender_pub,
        &receiver_profile.public_bundle,
        session_id,
    )?;

    ss_classic_bytes.zeroize();
    ss_pq_bytes.zeroize();

    Ok(k_env)
}
