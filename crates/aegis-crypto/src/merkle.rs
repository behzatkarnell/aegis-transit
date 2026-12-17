//! FairSwap Keccak256 dual Merkle trees (`R_plain`, `R_enc`) and BLAKE3 streaming verification tree.

use aegis_types::{
    compute_keccak_enc_leaf, compute_keccak_internal_node, compute_keccak_plain_leaf, AegisError,
    AegisResult, MerkleProof,
};

const BLAKE3_ENC_LEAF_PREFIX: &[u8] = b"AEGIS_B3_ENC_LEAF_V1";
const BLAKE3_ENC_NODE_PREFIX: &[u8] = b"AEGIS_B3_ENC_NODE_V1";

fn build_padded_layers<F>(
    leaves: Vec<[u8; 32]>,
    combine: F,
) -> AegisResult<(u64, Vec<Vec<[u8; 32]>>)>
where
    F: Fn(&[u8; 32], &[u8; 32]) -> [u8; 32],
{
    if leaves.is_empty() {
        return Err(AegisError::Crypto(
            "Merkle tree requires at least 1 leaf".into(),
        ));
    }
    let total_leaves = leaves.len() as u64;
    let padded_len = leaves.len().next_power_of_two();

    let mut base = leaves;
    base.resize(padded_len, [0u8; 32]);

    let mut layers = Vec::with_capacity(padded_len.trailing_zeros() as usize + 1);
    layers.push(base);

    while layers.last().map_or(0, Vec::len) > 1 {
        let prev = layers.last().expect("non-empty layers");
        let mut next = Vec::with_capacity(prev.len() / 2);
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for pair in prev.chunks_exact(2) {
            next.push(combine(&pair[0], &pair[1]));
        }
        layers.push(next);
    }

    Ok((total_leaves, layers))
}

fn collect_siblings(
    layers: &[Vec<[u8; 32]>],
    chunk_idx: u64,
    total_leaves: u64,
) -> AegisResult<Vec<[u8; 32]>> {
    if chunk_idx >= total_leaves {
        return Err(AegisError::IntegrityFailure {
            chunk_idx,
            reason: format!(
                "chunk index {chunk_idx} out of bounds for tree with {total_leaves} leaves"
            ),
        });
    }
    let depth = layers.len() - 1;
    let mut siblings = Vec::with_capacity(depth);
    let mut idx = chunk_idx as usize;
    for layer in &layers[..depth] {
        siblings.push(layer[idx ^ 1]);
        idx >>= 1;
    }
    Ok(siblings)
}

/// Fixed-depth binary Keccak256 Merkle tree padded to a power of two with `[0u8; 32]` sentinels.
///
/// Inclusion proofs match [`aegis_types::verify_keccak_merkle_proof`] bit-for-bit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeccakMerkleTree {
    total_leaves: u64,
    layers: Vec<Vec<[u8; 32]>>,
}

impl KeccakMerkleTree {
    /// Builds a tree directly from precomputed 32-byte leaf hashes.
    pub fn from_leaves(leaves: Vec<[u8; 32]>) -> AegisResult<Self> {
        let (total_leaves, layers) = build_padded_layers(leaves, compute_keccak_internal_node)?;
        Ok(Self {
            total_leaves,
            layers,
        })
    }

    /// Builds `R_plain` from ordered plaintext chunks using [`compute_keccak_plain_leaf`].
    pub fn from_plain_chunks<T: AsRef<[u8]>>(chunks: &[T]) -> AegisResult<Self> {
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| compute_keccak_plain_leaf(i as u64, c.as_ref()))
            .collect();
        Self::from_leaves(leaves)
    }

    /// Builds `R_enc` from ordered encrypted chunks using [`compute_keccak_enc_leaf`].
    pub fn from_enc_chunks<T: AsRef<[u8]>>(chunks: &[T]) -> AegisResult<Self> {
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| compute_keccak_enc_leaf(i as u64, c.as_ref()))
            .collect();
        Self::from_leaves(leaves)
    }

    /// Returns the 32-byte Merkle root.
    pub fn root(&self) -> [u8; 32] {
        self.layers.last().expect("root layer present")[0]
    }

    /// Returns the unpadded count of real data leaves.
    pub fn total_leaves(&self) -> u64 {
        self.total_leaves
    }

    /// Returns the leaf hash at `chunk_idx`.
    pub fn leaf_hash(&self, chunk_idx: u64) -> AegisResult<[u8; 32]> {
        if chunk_idx >= self.total_leaves {
            return Err(AegisError::IntegrityFailure {
                chunk_idx,
                reason: format!(
                    "chunk index {chunk_idx} out of bounds for tree with {} leaves",
                    self.total_leaves
                ),
            });
        }
        Ok(self.layers[0][chunk_idx as usize])
    }

    /// Generates a bottom-up `MerkleProof` for `chunk_idx`.
    pub fn prove(&self, chunk_idx: u64) -> AegisResult<MerkleProof> {
        let leaf_hash = self.leaf_hash(chunk_idx)?;
        let siblings = collect_siblings(&self.layers, chunk_idx, self.total_leaves)?;
        Ok(MerkleProof {
            leaf_index: chunk_idx,
            total_leaves: self.total_leaves,
            leaf_hash,
            siblings,
        })
    }
}

/// Computes the domain-separated BLAKE3 encrypted chunk leaf hash.
pub fn compute_blake3_enc_leaf(chunk_idx: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(BLAKE3_ENC_LEAF_PREFIX);
    h.update(&chunk_idx.to_be_bytes());
    h.update(&(ciphertext.len() as u32).to_be_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

/// Computes the domain-separated BLAKE3 internal Merkle node hash.
pub fn compute_blake3_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(BLAKE3_ENC_NODE_PREFIX);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Fixed-depth binary BLAKE3 streaming verification tree over encrypted chunks (`r_blake3_enc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blake3StreamTree {
    total_leaves: u64,
    layers: Vec<Vec<[u8; 32]>>,
}

impl Blake3StreamTree {
    /// Builds `r_blake3_enc` from ordered encrypted chunks.
    pub fn from_enc_chunks<T: AsRef<[u8]>>(chunks: &[T]) -> AegisResult<Self> {
        if chunks.is_empty() {
            return Err(AegisError::Crypto(
                "BLAKE3 stream tree requires at least 1 chunk".into(),
            ));
        }
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| compute_blake3_enc_leaf(i as u64, c.as_ref()))
            .collect();
        let (total_leaves, layers) = build_padded_layers(leaves, compute_blake3_internal_node)?;
        Ok(Self {
            total_leaves,
            layers,
        })
    }

    /// Returns the 32-byte BLAKE3 Merkle root.
    pub fn root(&self) -> [u8; 32] {
        self.layers.last().expect("root layer present")[0]
    }

    /// Returns the unpadded count of real encrypted chunks.
    pub fn total_leaves(&self) -> u64 {
        self.total_leaves
    }

    /// Returns the leaf hash at `chunk_idx`.
    pub fn leaf_hash(&self, chunk_idx: u64) -> AegisResult<[u8; 32]> {
        if chunk_idx >= self.total_leaves {
            return Err(AegisError::IntegrityFailure {
                chunk_idx,
                reason: format!(
                    "chunk index {chunk_idx} out of bounds for tree with {} leaves",
                    self.total_leaves
                ),
            });
        }
        Ok(self.layers[0][chunk_idx as usize])
    }

    /// Generates a bottom-up BLAKE3 sibling path for `chunk_idx`.
    pub fn prove(&self, chunk_idx: u64) -> AegisResult<Vec<[u8; 32]>> {
        collect_siblings(&self.layers, chunk_idx, self.total_leaves)
    }
}

/// Verifies a single streamed encrypted chunk against `expected_root` in O(log N) using BLAKE3.
pub fn verify_blake3_enc_chunk(
    chunk_idx: u64,
    total_chunks: u64,
    ciphertext: &[u8],
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if total_chunks == 0 || chunk_idx >= total_chunks {
        return false;
    }
    let padded = total_chunks.next_power_of_two();
    let expected_depth = padded.trailing_zeros() as usize;
    if siblings.len() != expected_depth {
        return false;
    }
    let mut curr = compute_blake3_enc_leaf(chunk_idx, ciphertext);
    for (lvl, sibling) in siblings.iter().enumerate() {
        if ((chunk_idx >> lvl) & 1) == 0 {
            curr = compute_blake3_internal_node(&curr, sibling);
        } else {
            curr = compute_blake3_internal_node(sibling, &curr);
        }
    }
    blake3::Hash::from(curr) == blake3::Hash::from(*expected_root)
}
