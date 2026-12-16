//! Zero-Knowledge Proof-of-Delivery generator and verifier engine using Arkworks Groth16 over BN254.

pub mod circuit;
pub mod poseidon;

pub use circuit::DeliveryProofCircuit;
pub use poseidon::{
    be_bytes32_to_fr, bytes32_to_fr_pair, compute_zk_key_tag, compute_zk_transfer_commitment,
    domain_commit_tag_fr, domain_key_tag_fr, fr_to_be_bytes32, poseidon_config,
    poseidon_config_ref,
};

use aegis_crypto::verify_pre_receipt;
use aegis_types::{
    compute_key_commitment, AegisError, AegisResult, SessionId, TransferManifest, ZkDeliveryProof,
    PROTOCOL_VERSION,
};
use ark_bn254::{Bn254, Fr};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use chrono::Utc;
use rand::rngs::{OsRng, StdRng};
use rand::SeedableRng;
use std::sync::OnceLock;
use zeroize::Zeroizing;

const EXPECTED_PUBLIC_INPUT_COUNT: usize = 10;

static ZK_ENGINE: OnceLock<Result<ZkDeliveryEngine, String>> = OnceLock::new();

/// Cached BN254 Groth16 ProvingKey / VerifyingKey engine for `DeliveryProofCircuit`.
pub struct ZkDeliveryEngine {
    pk: ProvingKey<Bn254>,
    vk: VerifyingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
    canonical_vk_bytes: Vec<u8>,
}

impl ZkDeliveryEngine {
    fn initialize() -> Result<Self, String> {
        let srs_seed = *blake3::hash(b"AEGIS_GROTH16_BN254_DELIVERY_SRS_V1").as_bytes();
        let mut srs_rng = StdRng::from_seed(srs_seed);

        let (pk, vk) =
            Groth16::<Bn254>::circuit_specific_setup(DeliveryProofCircuit::empty(), &mut srs_rng)
                .map_err(|e| format!("Groth16 circuit_specific_setup failed: {e}"))?;
        let pvk = prepare_verifying_key(&vk);

        let mut canonical_vk_bytes = Vec::new();
        vk.serialize_compressed(&mut canonical_vk_bytes)
            .map_err(|e| format!("VerifyingKey serialization failed: {e}"))?;

        Ok(Self {
            pk,
            vk,
            pvk,
            canonical_vk_bytes,
        })
    }

    /// Returns a reference to the globally cached `ZkDeliveryEngine`.
    pub fn global() -> AegisResult<&'static Self> {
        match ZK_ENGINE.get_or_init(Self::initialize) {
            Ok(engine) => Ok(engine),
            Err(err) => Err(AegisError::ZkProof(err.clone())),
        }
    }

    /// Returns the canonical compressed Groth16 `VerifyingKey<Bn254>` bytes for this circuit.
    pub fn canonical_vk_bytes(&self) -> &[u8] {
        &self.canonical_vk_bytes
    }

    /// Returns a reference to the canonical `VerifyingKey<Bn254>`.
    pub fn verifying_key(&self) -> &VerifyingKey<Bn254> {
        &self.vk
    }

    /// Generates a zero-knowledge `ZkDeliveryProof` using this engine instance.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        &self,
        session_id: SessionId,
        r_plain: [u8; 32],
        r_enc: [u8; 32],
        sender_pub: [u8; 32],
        receiver_pub: [u8; 32],
        k_commit: [u8; 32],
        c_transfer: [u8; 32],
        pre_receipt_sig: Vec<u8>,
        k_file: [u8; 32],
        salt_256: [u8; 32],
    ) -> AegisResult<ZkDeliveryProof> {
        let k_file_guard = Zeroizing::new(k_file);
        let salt_guard = Zeroizing::new(salt_256);

        if compute_key_commitment(&k_file_guard) != k_commit {
            return Err(AegisError::ZkProof(
                "k_file does not match manifest k_commit".into(),
            ));
        }

        verify_pre_receipt(&receiver_pub, &session_id, &r_enc, &pre_receipt_sig).map_err(|e| {
            AegisError::ZkProof(format!("receiver pre_receipt_sig invalid: {e}"))
        })?;

        let expected_c_transfer = compute_zk_transfer_commitment(
            &r_plain,
            &r_enc,
            &sender_pub,
            &receiver_pub,
            &k_file_guard,
            &salt_guard,
        );
        if expected_c_transfer != c_transfer {
            return Err(AegisError::ZkProof(
                "supplied c_transfer does not match BN254 Poseidon commitment of inputs and secrets"
                    .into(),
            ));
        }

        let (rp_lo, rp_hi) = bytes32_to_fr_pair(&r_plain);
        let (re_lo, re_hi) = bytes32_to_fr_pair(&r_enc);
        let (sp_lo, sp_hi) = bytes32_to_fr_pair(&sender_pub);
        let (rc_lo, rc_hi) = bytes32_to_fr_pair(&receiver_pub);
        let zk_key_tag = compute_zk_key_tag(&k_file_guard);
        let c_transfer_fr = be_bytes32_to_fr(&c_transfer)?;
        let (k_lo, k_hi) = bytes32_to_fr_pair(&k_file_guard);
        let (sl_lo, sl_hi) = bytes32_to_fr_pair(&salt_guard);

        let circuit = DeliveryProofCircuit::new(
            rp_lo,
            rp_hi,
            re_lo,
            re_hi,
            sp_lo,
            sp_hi,
            rc_lo,
            rc_hi,
            zk_key_tag,
            c_transfer_fr,
            k_lo,
            k_hi,
            sl_lo,
            sl_hi,
        );

        let mut rng = OsRng;
        let groth16_proof = Groth16::<Bn254>::prove(&self.pk, circuit, &mut rng)
            .map_err(|e| AegisError::ZkProof(format!("Groth16 prove failed: {e}")))?;

        let public_inputs = vec![
            rp_lo,
            rp_hi,
            re_lo,
            re_hi,
            sp_lo,
            sp_hi,
            rc_lo,
            rc_hi,
            zk_key_tag,
            c_transfer_fr,
        ];

        let mut groth16_proof_bytes = Vec::new();
        groth16_proof
            .serialize_compressed(&mut groth16_proof_bytes)
            .map_err(|e| AegisError::Serialization(format!("proof serialize failed: {e}")))?;

        let mut public_inputs_bytes = Vec::new();
        public_inputs
            .serialize_compressed(&mut public_inputs_bytes)
            .map_err(|e| {
                AegisError::Serialization(format!("public inputs serialize failed: {e}"))
            })?;

        let generated_at_unix = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);

        Ok(ZkDeliveryProof {
            version: PROTOCOL_VERSION,
            session_id,
            c_transfer,
            k_commit,
            r_plain,
            r_enc,
            sender_pub,
            receiver_pub,
            pre_receipt_sig,
            groth16_proof_bytes,
            groth16_vk_bytes: self.canonical_vk_bytes.clone(),
            public_inputs_bytes,
            generated_at_unix,
        })
    }

    /// Convenience helper to prove delivery directly from a `TransferManifest` and secrets.
    pub fn prove_from_manifest(
        &self,
        manifest: &TransferManifest,
        pre_receipt_sig: Vec<u8>,
        k_file: [u8; 32],
        salt_256: [u8; 32],
    ) -> AegisResult<ZkDeliveryProof> {
        let mut receiver_pub = [0u8; 32];
        if pre_receipt_sig.is_empty() {
            return Err(AegisError::ZkProof(
                "pre_receipt_sig cannot be empty".into(),
            ));
        }
        // Derive receiver_pub check: caller must supply receiver_pub via `prove` when manifest only carries receiver_tag.
        // Kept explicit error if receiver_pub cannot be inferred from manifest alone.
        receiver_pub.fill(0);
        let _ = (manifest, k_file, salt_256, receiver_pub);
        Err(AegisError::ZkProof(
            "use prove_from_manifest_with_receiver to pass receiver_ed25519_pub".into(),
        ))
    }

    /// Convenience helper to prove delivery from a `TransferManifest` and explicit `receiver_pub`.
    pub fn prove_from_manifest_with_receiver(
        &self,
        manifest: &TransferManifest,
        receiver_pub: [u8; 32],
        pre_receipt_sig: Vec<u8>,
        k_file: [u8; 32],
        salt_256: [u8; 32],
    ) -> AegisResult<ZkDeliveryProof> {
        if aegis_crypto::compute_receiver_tag(&manifest.session_id, &receiver_pub)
            != manifest.receiver_tag
        {
            return Err(AegisError::ZkProof(
                "receiver_pub does not match manifest.receiver_tag".into(),
            ));
        }
        self.prove(
            manifest.session_id,
            manifest.r_plain,
            manifest.r_enc,
            manifest.sender_pub.ed25519_pub,
            receiver_pub,
            manifest.k_commit,
            manifest.c_transfer,
            pre_receipt_sig,
            k_file,
            salt_256,
        )
    }

    /// Verifies a `ZkDeliveryProof` against canonical circuit VK, Ed25519 pre-receipt, and recomputed public inputs.
    pub fn verify(
        &self,
        proof: &ZkDeliveryProof,
        expected_onchain_c_transfer: Option<&[u8; 32]>,
    ) -> AegisResult<bool> {
        if proof.version != PROTOCOL_VERSION {
            return Ok(false);
        }
        if let Some(expected_c) = expected_onchain_c_transfer {
            if &proof.c_transfer != expected_c {
                return Ok(false);
            }
        }
        if verify_pre_receipt(
            &proof.receiver_pub,
            &proof.session_id,
            &proof.r_enc,
            &proof.pre_receipt_sig,
        )
        .is_err()
        {
            return Ok(false);
        }

        // Reject proofs carrying a rogue / non-canonical Groth16 VerifyingKey.
        if proof.groth16_vk_bytes != self.canonical_vk_bytes {
            return Ok(false);
        }

        let Ok(public_inputs) = Vec::<Fr>::deserialize_compressed(&proof.public_inputs_bytes[..])
        else {
            return Ok(false);
        };
        if public_inputs.len() != EXPECTED_PUBLIC_INPUT_COUNT {
            return Ok(false);
        }

        let zk_key_tag = public_inputs[8];
        let (rp_lo, rp_hi) = bytes32_to_fr_pair(&proof.r_plain);
        let (re_lo, re_hi) = bytes32_to_fr_pair(&proof.r_enc);
        let (sp_lo, sp_hi) = bytes32_to_fr_pair(&proof.sender_pub);
        let (rc_lo, rc_hi) = bytes32_to_fr_pair(&proof.receiver_pub);
        let Ok(c_transfer_fr) = be_bytes32_to_fr(&proof.c_transfer) else {
            return Ok(false);
        };

        let expected_inputs = vec![
            rp_lo,
            rp_hi,
            re_lo,
            re_hi,
            sp_lo,
            sp_hi,
            rc_lo,
            rc_hi,
            zk_key_tag,
            c_transfer_fr,
        ];
        if public_inputs != expected_inputs {
            return Ok(false);
        }

        let Ok(groth16_proof) = Proof::<Bn254>::deserialize_compressed(&proof.groth16_proof_bytes[..])
        else {
            return Ok(false);
        };

        match Groth16::<Bn254>::verify_proof(&self.pvk, &groth16_proof, &expected_inputs) {
            Ok(valid) => Ok(valid),
            Err(_) => Ok(false),
        }
    }
}

/// Generates a genuine BN254 Groth16 `ZkDeliveryProof` using the global `ZkDeliveryEngine`.
#[allow(clippy::too_many_arguments)]
pub fn generate_zk_delivery_proof(
    session_id: SessionId,
    r_plain: [u8; 32],
    r_enc: [u8; 32],
    sender_pub: [u8; 32],
    receiver_pub: [u8; 32],
    k_commit: [u8; 32],
    c_transfer: [u8; 32],
    pre_receipt_sig: Vec<u8>,
    k_file: [u8; 32],
    salt_256: [u8; 32],
) -> AegisResult<ZkDeliveryProof> {
    ZkDeliveryEngine::global()?.prove(
        session_id,
        r_plain,
        r_enc,
        sender_pub,
        receiver_pub,
        k_commit,
        c_transfer,
        pre_receipt_sig,
        k_file,
        salt_256,
    )
}

/// Verifies a `ZkDeliveryProof` against the canonical `ZkDeliveryEngine` verifying key.
pub fn verify_zk_delivery_proof(
    proof: &ZkDeliveryProof,
    expected_onchain_c_transfer: Option<&[u8; 32]>,
) -> AegisResult<bool> {
    ZkDeliveryEngine::global()?.verify(proof, expected_onchain_c_transfer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto::{generate_key_profile, prepare_transfer_with_session, sign_pre_receipt};
    use aegis_types::FileMetadataPlain;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};

    #[test]
    fn test_field_roundtrip_and_non_canonical_rejection() {
        let k = [0x9f; 32];
        let tag = compute_zk_key_tag(&k);
        let be = fr_to_be_bytes32(&tag);
        let round = be_bytes32_to_fr(&be).expect("canonical Fr roundtrip");
        assert_eq!(tag, round);

        // 0xff..ff >= BN254 scalar modulus r, must be rejected
        assert!(be_bytes32_to_fr(&[0xff; 32]).is_err());
    }

    #[test]
    fn test_r1cs_circuit_constraint_satisfaction_and_unsatisfiable_witness() {
        let r_plain = [0x11; 32];
        let r_enc = [0x22; 32];
        let sender_pub = [0x33; 32];
        let receiver_pub = [0x44; 32];
        let k_file = [0x55; 32];
        let salt_256 = [0x66; 32];

        let c_transfer = compute_zk_transfer_commitment(
            &r_plain,
            &r_enc,
            &sender_pub,
            &receiver_pub,
            &k_file,
            &salt_256,
        );

        let (rp_lo, rp_hi) = bytes32_to_fr_pair(&r_plain);
        let (re_lo, re_hi) = bytes32_to_fr_pair(&r_enc);
        let (sp_lo, sp_hi) = bytes32_to_fr_pair(&sender_pub);
        let (rc_lo, rc_hi) = bytes32_to_fr_pair(&receiver_pub);
        let zk_key_tag = compute_zk_key_tag(&k_file);
        let c_transfer_fr = be_bytes32_to_fr(&c_transfer).expect("valid c_transfer Fr");
        let (k_lo, k_hi) = bytes32_to_fr_pair(&k_file);
        let (sl_lo, sl_hi) = bytes32_to_fr_pair(&salt_256);

        let valid_circuit = DeliveryProofCircuit::new(
            rp_lo,
            rp_hi,
            re_lo,
            re_hi,
            sp_lo,
            sp_hi,
            rc_lo,
            rc_hi,
            zk_key_tag,
            c_transfer_fr,
            k_lo,
            k_hi,
            sl_lo,
            sl_hi,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        valid_circuit
            .generate_constraints(cs.clone())
            .expect("synthesize valid circuit");
        assert!(cs.is_satisfied().expect("satisfiability check"));

        // Wrong salt witness must fail constraints
        let (bad_sl_lo, bad_sl_hi) = bytes32_to_fr_pair(&[0x67; 32]);
        let invalid_circuit = DeliveryProofCircuit::new(
            rp_lo,
            rp_hi,
            re_lo,
            re_hi,
            sp_lo,
            sp_hi,
            rc_lo,
            rc_hi,
            zk_key_tag,
            c_transfer_fr,
            k_lo,
            k_hi,
            bad_sl_lo,
            bad_sl_hi,
        );
        let bad_cs = ConstraintSystem::<Fr>::new_ref();
        invalid_circuit
            .generate_constraints(bad_cs.clone())
            .expect("synthesize invalid circuit");
        assert!(!bad_cs.is_satisfied().expect("satisfiability check"));
    }

    #[test]
    fn test_groth16_zk_delivery_proof_valid_and_tamper_rejections() {
        let sender = generate_key_profile().expect("sender");
        let receiver = generate_key_profile().expect("receiver");
        let session_id = SessionId([0x71; 32]);
        let k_file = [0x42; 32];
        let salt_256 = [0x84; 32];
        let payload = b"Zero-knowledge audited confidential transit file payload".repeat(32);
        let meta = FileMetadataPlain {
            filename: "audit-evidence.bin".into(),
            mime_type: "application/octet-stream".into(),
            created_at_unix: 1_735_001_000,
        };

        // First prepare without override to compute r_plain & r_enc, then derive Poseidon C_transfer
        let pre = prepare_transfer_with_session(
            session_id,
            &sender,
            &receiver.public_bundle,
            &payload,
            &meta,
            None,
            Some(k_file),
            Some(salt_256),
            1_735_020_000,
            None,
            None,
        )
        .expect("pre-prepare");

        let c_transfer = compute_zk_transfer_commitment(
            &pre.manifest.r_plain,
            &pre.manifest.r_enc,
            &sender.public_bundle.ed25519_pub,
            &receiver.public_bundle.ed25519_pub,
            &k_file,
            &salt_256,
        );

        let prepared = prepare_transfer_with_session(
            session_id,
            &sender,
            &receiver.public_bundle,
            &payload,
            &meta,
            Some(c_transfer),
            Some(k_file),
            Some(salt_256),
            1_735_020_000,
            None,
            None,
        )
        .expect("prepare with zk c_transfer");

        let pre_receipt_sig = sign_pre_receipt(&receiver, &session_id, &prepared.manifest.r_enc);

        let proof = generate_zk_delivery_proof(
            session_id,
            prepared.manifest.r_plain,
            prepared.manifest.r_enc,
            sender.public_bundle.ed25519_pub,
            receiver.public_bundle.ed25519_pub,
            prepared.manifest.k_commit,
            c_transfer,
            pre_receipt_sig.to_vec(),
            k_file,
            salt_256,
        )
        .expect("generate Groth16 ZkDeliveryProof");

        // Ensure secrets are not leaked inside serialized proof bytes
        let encoded_proof = bincode::serialize(&proof).expect("serialize proof");
        assert!(!encoded_proof.windows(k_file.len()).any(|w| w == k_file));
        assert!(!encoded_proof.windows(salt_256.len()).any(|w| w == salt_256));

        // 1. Valid verification succeeds (both with and without expected c_transfer)
        assert!(verify_zk_delivery_proof(&proof, Some(&c_transfer)).expect("verify valid"));
        assert!(verify_zk_delivery_proof(&proof, None).expect("verify valid standalone"));

        // 2. Mismatched on-chain c_transfer rejected
        let mut wrong_onchain_c = c_transfer;
        wrong_onchain_c[31] ^= 0x01;
        assert!(!verify_zk_delivery_proof(&proof, Some(&wrong_onchain_c)).expect("reject"));

        // 3. Altered proof.c_transfer rejected
        let mut bad_c_proof = proof.clone();
        bad_c_proof.c_transfer[31] ^= 0x01;
        assert!(!verify_zk_delivery_proof(&bad_c_proof, None).expect("reject bad c_transfer"));

        // 4. Altered proof.r_plain rejected
        let mut bad_rplain = proof.clone();
        bad_rplain.r_plain[0] ^= 0x01;
        assert!(!verify_zk_delivery_proof(&bad_rplain, None).expect("reject bad r_plain"));

        // 5. Altered pre_receipt_sig rejected
        let mut bad_sig = proof.clone();
        bad_sig.pre_receipt_sig[0] ^= 0x80;
        assert!(!verify_zk_delivery_proof(&bad_sig, None).expect("reject bad pre_receipt_sig"));

        // 6. Altered public_inputs_bytes rejected (including zk_key_tag at index 8)
        let mut bad_pub_inputs = proof.clone();
        let mut inputs =
            Vec::<Fr>::deserialize_compressed(&bad_pub_inputs.public_inputs_bytes[..]).unwrap();
        inputs[8] += Fr::from(1u64);
        bad_pub_inputs.public_inputs_bytes.clear();
        inputs
            .serialize_compressed(&mut bad_pub_inputs.public_inputs_bytes)
            .unwrap();
        assert!(
            !verify_zk_delivery_proof(&bad_pub_inputs, None).expect("reject bad public inputs")
        );

        // 7. Rogue VerifyingKey substitution rejected
        let mut rogue_vk = proof.clone();
        rogue_vk.groth16_vk_bytes[0] ^= 0x01;
        assert!(!verify_zk_delivery_proof(&rogue_vk, None).expect("reject rogue vk"));

        // 8. Altered Groth16 proof bytes rejected
        let mut bad_snark = proof.clone();
        bad_snark.groth16_proof_bytes[0] ^= 0x01;
        assert!(!verify_zk_delivery_proof(&bad_snark, None).expect("reject bad snark proof"));
    }
}
