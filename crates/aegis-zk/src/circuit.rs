//! R1CS `DeliveryProofCircuit` enforcing algebraic Poseidon commitments over BN254.

use ark_bn254::Fr;
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::poseidon::{domain_commit_tag_fr, domain_key_tag_fr, poseidon_config_ref};

/// R1CS arithmetic circuit proving knowledge of `(k_file, salt_256)` matching public
/// `(r_plain, r_enc, sender_pub, receiver_pub, zk_key_tag, c_transfer)` without revealing
/// file content, `k_file`, or `salt_256`.
#[derive(Clone, Debug, Default)]
pub struct DeliveryProofCircuit {
    pub r_plain_lo: Option<Fr>,
    pub r_plain_hi: Option<Fr>,
    pub r_enc_lo: Option<Fr>,
    pub r_enc_hi: Option<Fr>,
    pub sender_lo: Option<Fr>,
    pub sender_hi: Option<Fr>,
    pub receiver_lo: Option<Fr>,
    pub receiver_hi: Option<Fr>,
    pub zk_key_tag: Option<Fr>,
    pub c_transfer_fr: Option<Fr>,
    // Private witnesses (never serialized into public proof inputs)
    pub k_file_lo: Option<Fr>,
    pub k_file_hi: Option<Fr>,
    pub salt_lo: Option<Fr>,
    pub salt_hi: Option<Fr>,
}

impl DeliveryProofCircuit {
    /// Creates an empty circuit instance with `None` witnesses for Groth16 SRS setup.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a populated circuit instance for Groth16 proving.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        r_plain_lo: Fr,
        r_plain_hi: Fr,
        r_enc_lo: Fr,
        r_enc_hi: Fr,
        sender_lo: Fr,
        sender_hi: Fr,
        receiver_lo: Fr,
        receiver_hi: Fr,
        zk_key_tag: Fr,
        c_transfer_fr: Fr,
        k_file_lo: Fr,
        k_file_hi: Fr,
        salt_lo: Fr,
        salt_hi: Fr,
    ) -> Self {
        Self {
            r_plain_lo: Some(r_plain_lo),
            r_plain_hi: Some(r_plain_hi),
            r_enc_lo: Some(r_enc_lo),
            r_enc_hi: Some(r_enc_hi),
            sender_lo: Some(sender_lo),
            sender_hi: Some(sender_hi),
            receiver_lo: Some(receiver_lo),
            receiver_hi: Some(receiver_hi),
            zk_key_tag: Some(zk_key_tag),
            c_transfer_fr: Some(c_transfer_fr),
            k_file_lo: Some(k_file_lo),
            k_file_hi: Some(k_file_hi),
            salt_lo: Some(salt_lo),
            salt_hi: Some(salt_hi),
        }
    }
}

impl ConstraintSynthesizer<Fr> for DeliveryProofCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let r_plain_lo = FpVar::<Fr>::new_input(cs.clone(), || {
            self.r_plain_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let r_plain_hi = FpVar::<Fr>::new_input(cs.clone(), || {
            self.r_plain_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let r_enc_lo = FpVar::<Fr>::new_input(cs.clone(), || {
            self.r_enc_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let r_enc_hi = FpVar::<Fr>::new_input(cs.clone(), || {
            self.r_enc_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let sender_lo = FpVar::<Fr>::new_input(cs.clone(), || {
            self.sender_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let sender_hi = FpVar::<Fr>::new_input(cs.clone(), || {
            self.sender_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let receiver_lo = FpVar::<Fr>::new_input(cs.clone(), || {
            self.receiver_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let receiver_hi = FpVar::<Fr>::new_input(cs.clone(), || {
            self.receiver_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let zk_key_tag = FpVar::<Fr>::new_input(cs.clone(), || {
            self.zk_key_tag.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let c_transfer_fr = FpVar::<Fr>::new_input(cs.clone(), || {
            self.c_transfer_fr.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let k_file_lo = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.k_file_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let k_file_hi = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.k_file_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let salt_lo = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.salt_lo.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let salt_hi = FpVar::<Fr>::new_witness(cs.clone(), || {
            self.salt_hi.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let config = poseidon_config_ref();

        // Constraint 1: Poseidon(AEGIS_KEY_ZK, k_file_lo, k_file_hi) == zk_key_tag
        let mut key_sponge = PoseidonSpongeVar::<Fr>::new(cs.clone(), config);
        let key_domain = FpVar::<Fr>::Constant(domain_key_tag_fr());
        key_sponge.absorb(&vec![key_domain, k_file_lo, k_file_hi])?;
        let computed_key_tag = key_sponge
            .squeeze_field_elements(1)?
            .into_iter()
            .next()
            .ok_or(SynthesisError::Unsatisfiable)?;
        computed_key_tag.enforce_equal(&zk_key_tag)?;

        // Constraint 2: Poseidon(AEGIS_COMMIT_V1, r_plain, r_enc, sender, receiver, zk_key_tag, salt) == c_transfer_fr
        let mut commit_sponge = PoseidonSpongeVar::<Fr>::new(cs, config);
        let commit_domain = FpVar::<Fr>::Constant(domain_commit_tag_fr());
        commit_sponge.absorb(&vec![
            commit_domain,
            r_plain_lo,
            r_plain_hi,
            r_enc_lo,
            r_enc_hi,
            sender_lo,
            sender_hi,
            receiver_lo,
            receiver_hi,
            zk_key_tag,
            salt_lo,
            salt_hi,
        ])?;
        let computed_c_transfer = commit_sponge
            .squeeze_field_elements(1)?
            .into_iter()
            .next()
            .ok_or(SynthesisError::Unsatisfiable)?;
        computed_c_transfer.enforce_equal(&c_transfer_fr)?;

        Ok(())
    }
}
