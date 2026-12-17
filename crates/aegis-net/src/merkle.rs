//! Dual Keccak256 FairSwap + BLAKE3 streaming Merkle helpers for `aegis-net`.

use aegis_types::{
    compute_keccak_enc_leaf, compute_keccak_internal_node, verify_keccak_merkle_proof, MerkleProof,
};

/// Computes the BLAKE3 streaming encrypted leaf hash:
/// `BLAKE3("AEGIS_B3_ENC_LEAF_V1" || u64_be(idx) || u32_be(len) || ciphertext)`.
pub fn compute_blake3_enc_leaf(chunk_idx: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_B3_ENC_LEAF_V1");
    h.update(&chunk_idx.to_be_bytes());
    h.update(&(ciphertext.len() as u32).to_be_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

/// Computes the BLAKE3 streaming encrypted internal Merkle node:
/// `BLAKE3("AEGIS_B3_ENC_NODE_V1" || left || right)`.
pub fn compute_blake3_enc_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_B3_ENC_NODE_V1");
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Verifies a fixed-depth BLAKE3 encrypted chunk inclusion proof against `expected_root`.
pub fn verify_blake3_merkle_proof(
    chunk_idx: u64,
    total_leaves: u64,
    ciphertext: &[u8],
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if total_leaves == 0 || chunk_idx >= total_leaves {
        return false;
    }
    let padded = total_leaves.next_power_of_two();
    let expected_depth = padded.trailing_zeros() as usize;
    if siblings.len() != expected_depth {
        return false;
    }
    let mut curr = compute_blake3_enc_leaf(chunk_idx, ciphertext);
    for (lvl, sibling) in siblings.iter().enumerate() {
        if ((chunk_idx >> lvl) & 1) == 0 {
            curr = compute_blake3_enc_node(&curr, sibling);
        } else {
            curr = compute_blake3_enc_node(sibling, &curr);
        }
    }
    &curr == expected_root
}

/// Verifies a received encrypted chunk against `r_enc` (mandatory Keccak256) and `r_blake3_enc` (when present).
pub fn verify_chunk_merkle_dual(
    chunk_idx: u64,
    total_chunks: u64,
    ciphertext: &[u8],
    merkle_sibling_path: &[[u8; 32]],
    blake3_sibling_path: &[[u8; 32]],
    r_enc: &[u8; 32],
    r_blake3_enc: &[u8; 32],
) -> Result<(), String> {
    let enc_leaf = compute_keccak_enc_leaf(chunk_idx, ciphertext);
    let proof = MerkleProof {
        leaf_index: chunk_idx,
        total_leaves: total_chunks,
        leaf_hash: enc_leaf,
        siblings: merkle_sibling_path.to_vec(),
    };
    if !verify_keccak_merkle_proof(&proof, r_enc) {
        return Err(format!(
            "Keccak256 Merkle verification failed for chunk {chunk_idx}"
        ));
    }
    if !blake3_sibling_path.is_empty()
        && !verify_blake3_merkle_proof(
            chunk_idx,
            total_chunks,
            ciphertext,
            blake3_sibling_path,
            r_blake3_enc,
        )
    {
        return Err(format!(
            "BLAKE3 streaming Merkle verification failed for chunk {chunk_idx}"
        ));
    }
    Ok(())
}

/// Generic fixed-depth padded binary Merkle tree builder matching `verify_keccak_merkle_proof`.
pub struct BinaryMerkleTree {
    pub root: [u8; 32],
    pub total_leaves: usize,
    levels: Vec<Vec<[u8; 32]>>,
}

impl BinaryMerkleTree {
    fn build<FNode>(leaves: Vec<[u8; 32]>, node_fn: FNode) -> Self
    where
        FNode: Fn(&[u8; 32], &[u8; 32]) -> [u8; 32],
    {
        let total_leaves = leaves.len();
        if total_leaves == 0 {
            return Self {
                root: [0u8; 32],
                total_leaves: 0,
                levels: vec![vec![[0u8; 32]]],
            };
        }
        let padded = total_leaves.next_power_of_two();
        let mut current = leaves;
        current.resize(padded, [0u8; 32]);

        let mut levels = Vec::new();
        levels.push(current);

        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            #[allow(clippy::chunks_exact_to_as_chunks)]
            for pair in prev.chunks_exact(2) {
                next.push(node_fn(&pair[0], &pair[1]));
            }
            levels.push(next);
        }

        let root = levels.last().unwrap()[0];
        Self {
            root,
            total_leaves,
            levels,
        }
    }

    pub fn build_keccak_enc(chunks: &[Vec<u8>]) -> Self {
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| compute_keccak_enc_leaf(i as u64, c))
            .collect();
        Self::build(leaves, compute_keccak_internal_node)
    }

    pub fn build_blake3_enc(chunks: &[Vec<u8>]) -> Self {
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| compute_blake3_enc_leaf(i as u64, c))
            .collect();
        Self::build(leaves, compute_blake3_enc_node)
    }

    pub fn siblings_for(&self, chunk_idx: usize) -> Vec<[u8; 32]> {
        if self.total_leaves <= 1 || chunk_idx >= self.total_leaves {
            return Vec::new();
        }
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut idx = chunk_idx;
        for level in &self.levels[..self.levels.len() - 1] {
            siblings.push(level[idx ^ 1]);
            idx >>= 1;
        }
        siblings
    }
}
