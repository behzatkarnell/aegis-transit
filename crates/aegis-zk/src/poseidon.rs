//! Deterministic BN254 Poseidon sponge parameters, field conversions, and native commitments.

use aegis_types::{domain, AegisError, AegisResult};
use ark_bn254::Fr;
use ark_crypto_primitives::sponge::poseidon::{PoseidonConfig, PoseidonSponge};
use ark_crypto_primitives::sponge::{CryptographicSponge, FieldBasedCryptographicSponge};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_serialize::CanonicalDeserialize;
use std::sync::OnceLock;

const POSEIDON_FULL_ROUNDS: usize = 8;
const POSEIDON_PARTIAL_ROUNDS: usize = 57;
const POSEIDON_ALPHA: u64 = 5;
const POSEIDON_RATE: usize = 2;
const POSEIDON_CAPACITY: usize = 1;
const POSEIDON_WIDTH: usize = POSEIDON_RATE + POSEIDON_CAPACITY;

static POSEIDON_PARAMS: OnceLock<PoseidonConfig<Fr>> = OnceLock::new();

fn build_poseidon_config() -> PoseidonConfig<Fr> {
    // Deterministic Cauchy MDS matrix M[i][j] = 1 / (x_i + y_j) over BN254 Fr.
    // Distinct x_i = i+1, y_j = width+j+1 guarantees every square submatrix is invertible.
    let mut mds = Vec::with_capacity(POSEIDON_WIDTH);
    for i in 0..POSEIDON_WIDTH {
        let mut row = Vec::with_capacity(POSEIDON_WIDTH);
        let x_i = Fr::from((i + 1) as u64);
        for j in 0..POSEIDON_WIDTH {
            let y_j = Fr::from((POSEIDON_WIDTH + j + 1) as u64);
            let inv = (x_i + y_j)
                .inverse()
                .expect("Cauchy denominator x_i + y_j is non-zero in BN254 Fr");
            row.push(inv);
        }
        mds.push(row);
    }

    // Nothing-up-my-sleeve round constants derived via BLAKE3 XOF.
    let total_rounds = POSEIDON_FULL_ROUNDS + POSEIDON_PARTIAL_ROUNDS;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AEGIS_BN254_POSEIDON_ARK_V1");
    let mut xof = hasher.finalize_xof();

    let mut ark = Vec::with_capacity(total_rounds);
    let mut wide = [0u8; 64];
    for _ in 0..total_rounds {
        let mut row = Vec::with_capacity(POSEIDON_WIDTH);
        for _ in 0..POSEIDON_WIDTH {
            xof.fill(&mut wide);
            row.push(Fr::from_le_bytes_mod_order(&wide));
        }
        ark.push(row);
    }

    PoseidonConfig {
        full_rounds: POSEIDON_FULL_ROUNDS,
        partial_rounds: POSEIDON_PARTIAL_ROUNDS,
        alpha: POSEIDON_ALPHA,
        ark,
        mds,
        rate: POSEIDON_RATE,
        capacity: POSEIDON_CAPACITY,
    }
}

/// Returns deterministic BN254 Poseidon sponge parameters (`rate = 2`, `capacity = 1`, `alpha = 5`).
pub fn poseidon_config() -> PoseidonConfig<Fr> {
    POSEIDON_PARAMS.get_or_init(build_poseidon_config).clone()
}

/// Returns a reference to the cached BN254 Poseidon sponge configuration.
pub fn poseidon_config_ref() -> &'static PoseidonConfig<Fr> {
    POSEIDON_PARAMS.get_or_init(build_poseidon_config)
}

/// Domain separation element for the algebraic key tag `Poseidon(AEGIS_KEY_ZK, k_file_lo, k_file_hi)`.
pub fn domain_key_tag_fr() -> Fr {
    Fr::from_be_bytes_mod_order(b"AEGIS_KEY_ZK")
}

/// Domain separation element for the ZK transfer commitment `Poseidon(AEGIS_COMMIT_V1, ...)`.
pub fn domain_commit_tag_fr() -> Fr {
    Fr::from_be_bytes_mod_order(domain::ZK_COMMIT_PREFIX)
}

/// Injectively maps an arbitrary 32-byte digest into two 128-bit BN254 `Fr` field elements `(lo, hi)`.
pub fn bytes32_to_fr_pair(bytes: &[u8; 32]) -> (Fr, Fr) {
    let lo = Fr::from_le_bytes_mod_order(&bytes[0..16]);
    let hi = Fr::from_le_bytes_mod_order(&bytes[16..32]);
    (lo, hi)
}

/// Serializes a BN254 `Fr` element into its canonical 32-byte big-endian representation.
pub fn fr_to_be_bytes32(f: &Fr) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out.copy_from_slice(&be);
    out
}

/// Deserializes a canonical 32-byte big-endian representation into BN254 `Fr`, rejecting values `>= r`.
pub fn be_bytes32_to_fr(bytes: &[u8; 32]) -> AegisResult<Fr> {
    let mut le = *bytes;
    le.reverse();
    Fr::deserialize_compressed(&le[..])
        .map_err(|e| AegisError::ZkProof(format!("non-canonical BN254 Fr element: {e}")))
}

/// Computes the algebraic BN254 Poseidon key tag `Poseidon(AEGIS_KEY_ZK, k_file_lo, k_file_hi)`.
pub fn compute_zk_key_tag(k_file: &[u8; 32]) -> Fr {
    let (k_lo, k_hi) = bytes32_to_fr_pair(k_file);
    let mut sponge = PoseidonSponge::<Fr>::new(poseidon_config_ref());
    let inputs = [domain_key_tag_fr(), k_lo, k_hi];
    sponge.absorb(&inputs.as_slice());
    sponge.squeeze_native_field_elements(1)[0]
}

/// Computes the salted BN254 Poseidon transfer commitment `C_transfer` matching `DeliveryProofCircuit`.
pub fn compute_zk_transfer_commitment(
    r_plain: &[u8; 32],
    r_enc: &[u8; 32],
    sender_pub: &[u8; 32],
    receiver_pub: &[u8; 32],
    k_file: &[u8; 32],
    salt_256: &[u8; 32],
) -> [u8; 32] {
    let (rp_lo, rp_hi) = bytes32_to_fr_pair(r_plain);
    let (re_lo, re_hi) = bytes32_to_fr_pair(r_enc);
    let (sp_lo, sp_hi) = bytes32_to_fr_pair(sender_pub);
    let (rc_lo, rc_hi) = bytes32_to_fr_pair(receiver_pub);
    let zk_key_tag = compute_zk_key_tag(k_file);
    let (sl_lo, sl_hi) = bytes32_to_fr_pair(salt_256);

    let mut sponge = PoseidonSponge::<Fr>::new(poseidon_config_ref());
    let inputs = [
        domain_commit_tag_fr(),
        rp_lo,
        rp_hi,
        re_lo,
        re_hi,
        sp_lo,
        sp_hi,
        rc_lo,
        rc_hi,
        zk_key_tag,
        sl_lo,
        sl_hi,
    ];
    sponge.absorb(&inputs.as_slice());
    let c_fr = sponge.squeeze_native_field_elements(1)[0];
    fr_to_be_bytes32(&c_fr)
}
