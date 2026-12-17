//! Mode A: Byzantine Fault Tolerant (3f + 1) Ed25519 Notary Quorum Merkle-DAG Ledger.

use crate::{
    confirm_delivery_signing_bytes, ChainOfCustodyReport, CustodyBlockEntry, NotarySignatureInfo,
    RelayPayoutEntry, SettlementLedger, VoucherBatchReceipt,
};
use aegis_types::{
    compute_keccak_enc_leaf, compute_keccak_internal_node, compute_keccak_plain_leaf,
    compute_key_commitment, fairswap_transform_chunk, pre_receipt_signing_bytes,
    verify_keccak_merkle_proof, AegisError, AegisResult, BandwidthVoucher, NodeId, SessionId,
    SettlementRecord, SingleChunkFraudProof, TransferCommitmentInput, TransferSettlementStatus,
};
use async_trait::async_trait;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::warn;

const DAG_BLOCK_SIGN_PREFIX: &[u8] = b"AEGIS_BFT_DAG_BLOCK_V1";
const DAG_HEADER_HASH_PREFIX: &[u8] = b"AEGIS_DAG_BLOCK_HEADER_V1";

/// Verified Ed25519 signature from a single BFT notary node over a sealed DAG block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotarySignature {
    pub notary_id: NodeId,
    pub ed25519_pub: [u8; 32],
    pub signature: Vec<u8>,
    pub signed_at_unix: u64,
}

/// BFT Notary validator holding an Ed25519 signing identity.
#[derive(Clone)]
pub struct NotaryNode {
    pub index: usize,
    pub node_id: NodeId,
    pub ed25519_pub: [u8; 32],
    signing_key: SigningKey,
    pub online: bool,
}

impl NotaryNode {
    pub fn generate(index: usize) -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self::from_seed(index, seed)
    }

    pub fn from_seed(index: usize, seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let ed25519_pub = signing_key.verifying_key().to_bytes();
        let node_id = derive_notary_node_id(&ed25519_pub);
        Self {
            index,
            node_id,
            ed25519_pub,
            signing_key,
            online: true,
        }
    }

    pub fn sign_block_hash(
        &self,
        block_hash: &[u8; 32],
        timestamp: u64,
    ) -> AegisResult<NotarySignature> {
        if !self.online {
            return Err(AegisError::Ledger(format!(
                "notary {} is offline",
                self.node_id
            )));
        }
        let msg = block_signing_message(block_hash);
        let sig = self.signing_key.sign(&msg);
        Ok(NotarySignature {
            notary_id: self.node_id,
            ed25519_pub: self.ed25519_pub,
            signature: sig.to_bytes().to_vec(),
            signed_at_unix: timestamp,
        })
    }
}

fn derive_notary_node_id(ed25519_pub: &[u8; 32]) -> NodeId {
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_NODE_ID_V1");
    h.update(ed25519_pub);
    NodeId(*h.finalize().as_bytes())
}

fn block_signing_message(block_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DAG_BLOCK_SIGN_PREFIX.len() + 32);
    msg.extend_from_slice(DAG_BLOCK_SIGN_PREFIX);
    msg.extend_from_slice(block_hash);
    msg
}

fn verify_notary_sig(sig: &NotarySignature, block_hash: &[u8; 32]) -> bool {
    if derive_notary_node_id(&sig.ed25519_pub) != sig.notary_id {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(&sig.ed25519_pub) else {
        return false;
    };
    let Ok(ed_sig) = Signature::from_slice(&sig.signature) else {
        return false;
    };
    let msg = block_signing_message(block_hash);
    vk.verify_strict(&msg, &ed_sig).is_ok()
}

/// Control-plane transaction recorded inside a BFT Merkle-DAG block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DagTransaction {
    Genesis {
        num_notaries: usize,
        quorum_threshold: usize,
    },
    CommitTransfer(TransferCommitmentInput),
    SubmitPreReceipt {
        session_id: SessionId,
        receiver_sig: Vec<u8>,
    },
    RevealKey {
        session_id: SessionId,
        k_file: [u8; 32],
    },
    ConfirmDeliveryFast {
        session_id: SessionId,
        receiver_sig: Vec<u8>,
    },
    DisputeDelivery(SingleChunkFraudProof),
    ClaimTimeout {
        session_id: SessionId,
        prior_status: TransferSettlementStatus,
    },
    FinalizeDelivery {
        session_id: SessionId,
    },
    RedeemVouchersBatch {
        vouchers: Vec<BandwidthVoucher>,
        total_payout: u128,
    },
}

impl DagTransaction {
    pub fn touched_sessions(&self) -> Vec<SessionId> {
        match self {
            Self::Genesis { .. } => Vec::new(),
            Self::CommitTransfer(i) => vec![i.session_id],
            Self::SubmitPreReceipt { session_id, .. }
            | Self::RevealKey { session_id, .. }
            | Self::ConfirmDeliveryFast { session_id, .. }
            | Self::ClaimTimeout { session_id, .. }
            | Self::FinalizeDelivery { session_id } => vec![*session_id],
            Self::DisputeDelivery(p) => vec![p.session_id],
            Self::RedeemVouchersBatch { vouchers, .. } => {
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for v in vouchers {
                    if seen.insert(v.session_id) {
                        out.push(v.session_id);
                    }
                }
                out
            }
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Genesis {
                num_notaries,
                quorum_threshold,
            } => format!(
                "Genesis(notaries={}, quorum={})",
                num_notaries, quorum_threshold
            ),
            Self::CommitTransfer(i) => format!(
                "CommitTransfer(session={}, chunks={}, escrow={}, collateral={})",
                i.session_id, i.total_chunks, i.escrow_payment, i.sender_collateral
            ),
            Self::SubmitPreReceipt { session_id, .. } => {
                format!("SubmitPreReceipt(session={})", session_id)
            }
            Self::RevealKey { session_id, .. } => {
                format!("RevealKey(session={})", session_id)
            }
            Self::ConfirmDeliveryFast { session_id, .. } => {
                format!("ConfirmDeliveryFast(session={})", session_id)
            }
            Self::DisputeDelivery(p) => format!(
                "DisputeDelivery(session={}, chunk_idx={})",
                p.session_id, p.chunk_idx
            ),
            Self::ClaimTimeout {
                session_id,
                prior_status,
            } => format!(
                "ClaimTimeout(session={}, prior={:?})",
                session_id, prior_status
            ),
            Self::FinalizeDelivery { session_id } => {
                format!("FinalizeDelivery(session={})", session_id)
            }
            Self::RedeemVouchersBatch {
                vouchers,
                total_payout,
            } => format!(
                "RedeemVouchersBatch(count={}, payout_wei={})",
                vouchers.len(),
                total_payout
            ),
        }
    }
}

/// Hash-chained Merkle-DAG block sealed by `>= 2f + 1` Ed25519 notary signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBlock {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub parent_dag_hashes: Vec<[u8; 32]>,
    pub timestamp: u64,
    pub tx_merkle_root: [u8; 32],
    pub state_root: [u8; 32],
    pub transactions: Vec<DagTransaction>,
    pub quorum_signatures: Vec<NotarySignature>,
    pub block_hash: [u8; 32],
}

impl DagBlock {
    pub fn compute_header_hash(
        height: u64,
        prev_hash: &[u8; 32],
        parent_dag_hashes: &[[u8; 32]],
        timestamp: u64,
        tx_merkle_root: &[u8; 32],
        state_root: &[u8; 32],
    ) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(DAG_HEADER_HASH_PREFIX);
        h.update(&height.to_be_bytes());
        h.update(prev_hash);
        h.update(&(parent_dag_hashes.len() as u32).to_be_bytes());
        for parent in parent_dag_hashes {
            h.update(parent);
        }
        h.update(&timestamp.to_be_bytes());
        h.update(tx_merkle_root);
        h.update(state_root);
        *h.finalize().as_bytes()
    }

    pub fn recompute_block_hash(&self) -> [u8; 32] {
        Self::compute_header_hash(
            self.height,
            &self.prev_hash,
            &self.parent_dag_hashes,
            self.timestamp,
            &self.tx_merkle_root,
            &self.state_root,
        )
    }
}

fn compute_tx_merkle_root(transactions: &[DagTransaction]) -> AegisResult<[u8; 32]> {
    if transactions.is_empty() {
        return Ok([0u8; 32]);
    }
    let n = transactions.len();
    let padded = n.next_power_of_two();
    let mut level = vec![[0u8; 32]; padded];
    for (idx, tx) in transactions.iter().enumerate() {
        let encoded = bincode::serialize(tx)
            .map_err(|e| AegisError::Serialization(format!("bincode tx encode failed: {e}")))?;
        let mut h = Keccak256::new();
        h.update([0x03u8]);
        h.update((idx as u64).to_be_bytes());
        h.update((encoded.len() as u32).to_be_bytes());
        h.update(&encoded);
        level[idx] = h.finalize().into();
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for pair in level.chunks_exact(2) {
            next.push(compute_keccak_internal_node(&pair[0], &pair[1]));
        }
        level = next;
    }
    Ok(level[0])
}

#[derive(Clone, Default)]
struct LedgerState {
    blocks: Vec<DagBlock>,
    transfers: HashMap<SessionId, SettlementRecord>,
    balances: HashMap<[u8; 32], u128>,
    highest_redeemed_nonce: HashMap<(SessionId, [u8; 32]), u64>,
    highest_redeemed_reward: HashMap<(SessionId, [u8; 32]), u128>,
    voucher_history: HashMap<SessionId, Vec<RelayPayoutEntry>>,
}

impl LedgerState {
    fn compute_state_root(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"AEGIS_STATE_ROOT_V1");

        let mut sorted_transfers: BTreeMap<[u8; 32], &SettlementRecord> = BTreeMap::new();
        for (sid, rec) in &self.transfers {
            sorted_transfers.insert(sid.0, rec);
        }
        h.update(&(sorted_transfers.len() as u64).to_be_bytes());
        for (sid, rec) in sorted_transfers {
            h.update(&sid);
            h.update(&[status_to_u8(rec.status)]);
            h.update(&rec.c_transfer);
            h.update(&rec.r_enc);
            h.update(&rec.r_plain);
            h.update(&rec.k_commit);
            h.update(&rec.total_chunks.to_be_bytes());
            h.update(&rec.escrow_payment.to_be_bytes());
            h.update(&rec.sender_collateral.to_be_bytes());
            h.update(&rec.voucher_pool_remaining.to_be_bytes());
            if let Some(k) = rec.revealed_k_file {
                h.update(&[1]);
                h.update(&k);
            } else {
                h.update(&[0]);
            }
            if let Some(c) = rec.dispute_fraud_chunk {
                h.update(&[1]);
                h.update(&c.to_be_bytes());
            } else {
                h.update(&[0]);
            }
        }

        let mut sorted_balances: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        for (acct, bal) in &self.balances {
            sorted_balances.insert(*acct, *bal);
        }
        h.update(&(sorted_balances.len() as u64).to_be_bytes());
        for (acct, bal) in sorted_balances {
            h.update(&acct);
            h.update(&bal.to_be_bytes());
        }

        let mut sorted_nonces: BTreeMap<([u8; 32], [u8; 32]), (u64, u128)> = BTreeMap::new();
        for ((sid, relay), nonce) in &self.highest_redeemed_nonce {
            let reward = self
                .highest_redeemed_reward
                .get(&(*sid, *relay))
                .copied()
                .unwrap_or(0);
            sorted_nonces.insert((sid.0, *relay), (*nonce, reward));
        }
        h.update(&(sorted_nonces.len() as u64).to_be_bytes());
        for ((sid, relay), (nonce, reward)) in sorted_nonces {
            h.update(&sid);
            h.update(&relay);
            h.update(&nonce.to_be_bytes());
            h.update(&reward.to_be_bytes());
        }

        *h.finalize().as_bytes()
    }
}

fn status_to_u8(s: TransferSettlementStatus) -> u8 {
    match s {
        TransferSettlementStatus::Committed => 1,
        TransferSettlementStatus::PreReceiptSubmitted => 2,
        TransferSettlementStatus::KeyRevealed => 3,
        TransferSettlementStatus::Finalized => 4,
        TransferSettlementStatus::DisputedSlashed => 5,
        TransferSettlementStatus::ExpiredRefunded => 6,
    }
}

/// Byzantine Fault Tolerant `3f + 1` Ed25519 Notary Quorum Merkle-DAG ledger (Mode A).
pub struct BftDagLedger {
    notaries: RwLock<Vec<NotaryNode>>,
    quorum_threshold: usize,
    state: RwLock<LedgerState>,
    clock_offset_secs: AtomicU64,
    strict_balances: RwLock<bool>,
}

impl BftDagLedger {
    /// Creates a new BFT Merkle-DAG ledger with `num_notaries >= 4` (`3f + 1` model,
    /// requiring `quorum_threshold = num_notaries - (num_notaries - 1) / 3`, which equals
    /// `2f + 1` for `3f + 1` nodes).
    pub fn new(num_notaries: usize) -> AegisResult<Self> {
        if num_notaries < 4 {
            return Err(AegisError::Ledger(format!(
                "BFT notary cluster requires num_notaries >= 4 (3f+1), got {}",
                num_notaries
            )));
        }
        let notaries: Vec<NotaryNode> = (0..num_notaries).map(NotaryNode::generate).collect();
        Self::from_notaries(notaries)
    }

    pub fn from_notaries(notaries: Vec<NotaryNode>) -> AegisResult<Self> {
        let n = notaries.len();
        if n < 4 {
            return Err(AegisError::Ledger(format!(
                "BFT notary cluster requires num_notaries >= 4, got {}",
                n
            )));
        }
        let f = (n - 1) / 3;
        let quorum_threshold = n - f;

        let ledger = Self {
            notaries: RwLock::new(notaries),
            quorum_threshold,
            state: RwLock::new(LedgerState::default()),
            clock_offset_secs: AtomicU64::new(0),
            strict_balances: RwLock::new(false),
        };

        // Seal genesis block at height 0
        {
            let mut state = ledger.state.write();
            let genesis_tx = DagTransaction::Genesis {
                num_notaries: n,
                quorum_threshold,
            };
            ledger.seal_and_append_block(&mut state, vec![genesis_tx], &[])?;
        }
        Ok(ledger)
    }

    /// Advances the virtualized ledger clock deterministically (milliseconds test execution).
    pub fn advance_clock_secs(&self, delta: u64) {
        self.clock_offset_secs.fetch_add(delta, Ordering::SeqCst);
    }

    /// Returns the current ledger timestamp (system Unix seconds + virtual clock offset).
    pub fn current_timestamp(&self) -> u64 {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        base.saturating_add(self.clock_offset_secs.load(Ordering::SeqCst))
    }

    /// Credits an account balance (used for explicit funding or strict-balance mode).
    pub fn credit_balance(&self, account: [u8; 32], amount: u128) {
        let mut state = self.state.write();
        let entry = state.balances.entry(account).or_insert(0);
        *entry = entry.saturating_add(amount);
    }

    /// Enables or disables strict upfront balance deduction during `commit_transfer`.
    pub fn set_strict_balances(&self, strict: bool) {
        *self.strict_balances.write() = strict;
    }

    /// Queries settled/credited balance for an Ed25519 pubkey or 32-byte `relay_id`.
    pub fn get_balance(&self, pubkey_or_id: &[u8; 32]) -> u128 {
        self.state
            .read()
            .balances
            .get(pubkey_or_id)
            .copied()
            .unwrap_or(0)
    }

    /// Toggles online status of a specific notary node (`0..num_notaries`) to simulate BFT crashes.
    pub fn set_notary_online(&self, index: usize, online: bool) -> AegisResult<()> {
        let mut notaries = self.notaries.write();
        let node = notaries
            .get_mut(index)
            .ok_or_else(|| AegisError::Ledger(format!("notary index {} out of bounds", index)))?;
        node.online = online;
        Ok(())
    }

    pub fn num_notaries(&self) -> usize {
        self.notaries.read().len()
    }

    pub fn online_notary_count(&self) -> usize {
        self.notaries.read().iter().filter(|n| n.online).count()
    }

    pub fn quorum_threshold(&self) -> usize {
        self.quorum_threshold
    }

    pub fn current_height(&self) -> u64 {
        self.state
            .read()
            .blocks
            .last()
            .map(|b| b.height)
            .unwrap_or(0)
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        self.state
            .read()
            .blocks
            .last()
            .map(|b| b.block_hash)
            .unwrap_or([0u8; 32])
    }

    pub fn blocks(&self) -> Vec<DagBlock> {
        self.state.read().blocks.clone()
    }

    pub fn highest_redeemed_nonce(&self, session_id: &SessionId, relay_id: &[u8; 32]) -> u64 {
        self.state
            .read()
            .highest_redeemed_nonce
            .get(&(*session_id, *relay_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn highest_redeemed_reward(&self, session_id: &SessionId, relay_id: &[u8; 32]) -> u128 {
        self.state
            .read()
            .highest_redeemed_reward
            .get(&(*session_id, *relay_id))
            .copied()
            .unwrap_or(0)
    }

    /// Verifies every block link, DAG parent reference, transaction Merkle root, and `>= 2f + 1`
    /// Ed25519 notary signatures across the entire DAG chain.
    pub fn verify_full_dag_integrity(&self) -> AegisResult<bool> {
        let state = self.state.read();
        let notaries = self.notaries.read();
        let valid_notary_pubs: HashSet<[u8; 32]> = notaries.iter().map(|n| n.ed25519_pub).collect();

        if state.blocks.is_empty() {
            return Ok(false);
        }

        let mut seen_hashes: HashSet<[u8; 32]> = HashSet::with_capacity(state.blocks.len());
        let mut expected_prev = [0u8; 32];

        for (idx, block) in state.blocks.iter().enumerate() {
            if block.height != idx as u64 {
                warn!("DAG integrity check failed: height mismatch at {}", idx);
                return Ok(false);
            }
            if block.prev_hash != expected_prev {
                warn!("DAG integrity check failed: prev_hash mismatch at {}", idx);
                return Ok(false);
            }
            if idx == 0 {
                if !block.parent_dag_hashes.is_empty() {
                    warn!("DAG integrity check failed: genesis has parents");
                    return Ok(false);
                }
            } else {
                if !block.parent_dag_hashes.contains(&block.prev_hash) {
                    warn!(
                        "DAG integrity check failed: parent_dag_hashes missing prev_hash at {}",
                        idx
                    );
                    return Ok(false);
                }
                for p in &block.parent_dag_hashes {
                    if !seen_hashes.contains(p) {
                        warn!(
                            "DAG integrity check failed: unknown parent DAG hash at {}",
                            idx
                        );
                        return Ok(false);
                    }
                }
            }

            let recomputed_tx_root = compute_tx_merkle_root(&block.transactions)?;
            if recomputed_tx_root != block.tx_merkle_root {
                warn!(
                    "DAG integrity check failed: tx_merkle_root mismatch at {}",
                    idx
                );
                return Ok(false);
            }

            let recomputed_hash = block.recompute_block_hash();
            if recomputed_hash != block.block_hash {
                warn!("DAG integrity check failed: block_hash mismatch at {}", idx);
                return Ok(false);
            }

            // Require >= quorum_threshold distinct valid signatures from registered notaries
            let mut distinct_signers: HashSet<[u8; 32]> = HashSet::new();
            for nsig in &block.quorum_signatures {
                if !valid_notary_pubs.contains(&nsig.ed25519_pub) {
                    warn!(
                        "DAG integrity check failed: unregistered notary signature at {}",
                        idx
                    );
                    return Ok(false);
                }
                if !verify_notary_sig(nsig, &block.block_hash) {
                    warn!(
                        "DAG integrity check failed: invalid Ed25519 signature at {}",
                        idx
                    );
                    return Ok(false);
                }
                distinct_signers.insert(nsig.ed25519_pub);
            }
            if distinct_signers.len() < self.quorum_threshold {
                warn!(
                    "DAG integrity check failed: insufficient notary quorum ({}/{}) at {}",
                    distinct_signers.len(),
                    self.quorum_threshold,
                    idx
                );
                return Ok(false);
            }

            seen_hashes.insert(block.block_hash);
            expected_prev = block.block_hash;
        }

        // Confirm latest sealed block's state_root matches current state
        if let Some(tip) = state.blocks.last() {
            if tip.state_root != state.compute_state_root() {
                warn!("DAG integrity check failed: tip state_root diverges from live state");
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Test helper: corrupts a transaction payload in a sealed block without re-signing to test tamper detection.
    #[cfg(test)]
    pub(crate) fn tamper_block_tx_for_test(
        &self,
        height: usize,
        tx_idx: usize,
        new_hash: [u8; 32],
    ) {
        let mut state = self.state.write();
        if let Some(block) = state.blocks.get_mut(height) {
            if let Some(DagTransaction::CommitTransfer(ref mut input)) =
                block.transactions.get_mut(tx_idx)
            {
                input.c_transfer = new_hash;
            }
        }
    }

    fn seal_and_append_block(
        &self,
        state: &mut LedgerState,
        transactions: Vec<DagTransaction>,
        touch_sessions: &[SessionId],
    ) -> AegisResult<(u64, [u8; 32])> {
        let height = state.blocks.len() as u64;
        let prev_hash = state
            .blocks
            .last()
            .map(|b| b.block_hash)
            .unwrap_or([0u8; 32]);

        let mut parent_dag_hashes = Vec::new();
        if height > 0 {
            parent_dag_hashes.push(prev_hash);
            if state.blocks.len() >= 2 {
                let older = state.blocks[state.blocks.len() - 2].block_hash;
                if older != prev_hash {
                    parent_dag_hashes.push(older);
                }
            }
        }

        let timestamp = self.current_timestamp();
        let tx_merkle_root = compute_tx_merkle_root(&transactions)?;
        let state_root = state.compute_state_root();
        let block_hash = DagBlock::compute_header_hash(
            height,
            &prev_hash,
            &parent_dag_hashes,
            timestamp,
            &tx_merkle_root,
            &state_root,
        );

        let notaries = self.notaries.read();
        let mut quorum_signatures = Vec::new();
        for node in notaries.iter() {
            if node.online {
                quorum_signatures.push(node.sign_block_hash(&block_hash, timestamp)?);
            }
        }
        if quorum_signatures.len() < self.quorum_threshold {
            return Err(AegisError::Ledger(format!(
                "BFT quorum not reached: {} online notaries < threshold {}",
                quorum_signatures.len(),
                self.quorum_threshold
            )));
        }

        let block = DagBlock {
            height,
            prev_hash,
            parent_dag_hashes,
            timestamp,
            tx_merkle_root,
            state_root,
            transactions,
            quorum_signatures,
            block_hash,
        };
        state.blocks.push(block);

        for sid in touch_sessions {
            if let Some(rec) = state.transfers.get_mut(sid) {
                rec.last_block_hash = block_hash;
                rec.block_height = height;
            }
        }

        Ok((height, block_hash))
    }
}

#[async_trait]
impl SettlementLedger for BftDagLedger {
    async fn commit_transfer(
        &self,
        input: TransferCommitmentInput,
    ) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        if input.total_chunks == 0 {
            return Err(AegisError::Ledger("total_chunks must be > 0".into()));
        }
        if input.sender_pub == [0u8; 32] || input.receiver_pub == [0u8; 32] {
            return Err(AegisError::Ledger(
                "sender_pub and receiver_pub must be non-zero Ed25519 keys".into(),
            ));
        }
        if input.t_receipt_deadline < now {
            return Err(AegisError::Timeout(
                "t_receipt_deadline is already in the past".into(),
            ));
        }
        if input.t_reveal_deadline < input.t_receipt_deadline {
            return Err(AegisError::Ledger(
                "t_reveal_deadline cannot precede t_receipt_deadline".into(),
            ));
        }

        let mut state = self.state.write();
        if state.transfers.contains_key(&input.session_id) {
            return Err(AegisError::Ledger(format!(
                "session {} already committed",
                input.session_id
            )));
        }

        let mut next_state = state.clone();
        if *self.strict_balances.read() {
            let buyer_bal = next_state
                .balances
                .get(&input.receiver_pub)
                .copied()
                .unwrap_or(0);
            if buyer_bal < input.escrow_payment {
                return Err(AegisError::Ledger(format!(
                    "insufficient buyer balance: have {}, need {}",
                    buyer_bal, input.escrow_payment
                )));
            }
            let seller_need = input
                .sender_collateral
                .saturating_add(input.voucher_pool_deposit);
            let seller_bal = next_state
                .balances
                .get(&input.sender_pub)
                .copied()
                .unwrap_or(0);
            if seller_bal < seller_need {
                return Err(AegisError::Ledger(format!(
                    "insufficient sender balance: have {}, need {}",
                    seller_bal, seller_need
                )));
            }
            *next_state.balances.entry(input.receiver_pub).or_insert(0) -= input.escrow_payment;
            *next_state.balances.entry(input.sender_pub).or_insert(0) -= seller_need;
        }

        let record = SettlementRecord {
            session_id: input.session_id,
            status: TransferSettlementStatus::Committed,
            c_transfer: input.c_transfer,
            r_enc: input.r_enc,
            r_plain: input.r_plain,
            k_commit: input.k_commit,
            total_chunks: input.total_chunks,
            sender_pub: input.sender_pub,
            receiver_pub: input.receiver_pub,
            sender_evm_addr: input.sender_evm_addr,
            receiver_evm_addr: input.receiver_evm_addr,
            escrow_payment: input.escrow_payment,
            sender_collateral: input.sender_collateral,
            voucher_pool_remaining: input.voucher_pool_deposit,
            t_receipt_deadline: input.t_receipt_deadline,
            t_reveal_deadline: input.t_reveal_deadline,
            t_dispute_window_secs: input.t_dispute_window_secs,
            key_revealed_at: None,
            revealed_k_file: None,
            pre_receipt_sig: None,
            dispute_fraud_chunk: None,
            last_block_hash: [0u8; 32],
            block_height: 0,
        };
        let sid = input.session_id;
        next_state.transfers.insert(sid, record);

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::CommitTransfer(input)],
            &[sid],
        )?;

        let committed = next_state
            .transfers
            .get(&sid)
            .cloned()
            .ok_or_else(|| AegisError::Ledger("committed record missing".into()))?;
        *state = next_state;
        Ok(committed)
    }

    async fn submit_pre_receipt(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        if existing.status != TransferSettlementStatus::Committed {
            return Err(AegisError::InvalidStateTransition {
                from: existing.status,
                action: "submit_pre_receipt".into(),
            });
        }
        if now > existing.t_receipt_deadline {
            return Err(AegisError::Timeout(
                "pre-receipt submission deadline expired".into(),
            ));
        }

        let vk = VerifyingKey::from_bytes(&existing.receiver_pub)
            .map_err(|e| AegisError::Crypto(format!("invalid receiver Ed25519 pubkey: {e}")))?;
        let sig = Signature::from_slice(&receiver_sig).map_err(|e| {
            AegisError::Crypto(format!("invalid Ed25519 pre-receipt signature: {e}"))
        })?;
        let msg = pre_receipt_signing_bytes(session_id, &existing.r_enc);
        vk.verify_strict(&msg, &sig).map_err(|e| {
            AegisError::Crypto(format!("pre-receipt signature verification failed: {e}"))
        })?;

        let mut next_state = state.clone();
        if let Some(rec) = next_state.transfers.get_mut(session_id) {
            rec.status = TransferSettlementStatus::PreReceiptSubmitted;
            rec.pre_receipt_sig = Some(receiver_sig.clone());
        }

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::SubmitPreReceipt {
                session_id: *session_id,
                receiver_sig,
            }],
            &[*session_id],
        )?;

        let updated = next_state.transfers.get(session_id).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn reveal_key(
        &self,
        session_id: &SessionId,
        k_file: [u8; 32],
    ) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        if existing.status != TransferSettlementStatus::PreReceiptSubmitted {
            return Err(AegisError::InvalidStateTransition {
                from: existing.status,
                action: "reveal_key".into(),
            });
        }
        if now > existing.t_reveal_deadline {
            return Err(AegisError::Timeout("key reveal deadline expired".into()));
        }
        if compute_key_commitment(&k_file) != existing.k_commit {
            return Err(AegisError::Crypto(
                "revealed K_file does not match anchored k_commit".into(),
            ));
        }

        let mut next_state = state.clone();
        if let Some(rec) = next_state.transfers.get_mut(session_id) {
            rec.status = TransferSettlementStatus::KeyRevealed;
            rec.revealed_k_file = Some(k_file);
            rec.key_revealed_at = Some(now);
        }

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::RevealKey {
                session_id: *session_id,
                k_file,
            }],
            &[*session_id],
        )?;

        let updated = next_state.transfers.get(session_id).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn confirm_delivery_fast(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        if existing.status != TransferSettlementStatus::KeyRevealed {
            return Err(AegisError::InvalidStateTransition {
                from: existing.status,
                action: "confirm_delivery_fast".into(),
            });
        }

        let vk = VerifyingKey::from_bytes(&existing.receiver_pub)
            .map_err(|e| AegisError::Crypto(format!("invalid receiver Ed25519 pubkey: {e}")))?;
        let sig = Signature::from_slice(&receiver_sig)
            .map_err(|e| AegisError::Crypto(format!("invalid fast-confirm signature: {e}")))?;
        let msg = confirm_delivery_signing_bytes(session_id);
        vk.verify_strict(&msg, &sig).map_err(|e| {
            AegisError::Crypto(format!("fast-confirm signature verification failed: {e}"))
        })?;

        let mut next_state = state.clone();
        let (sender_pub, payout) = {
            let rec = next_state.transfers.get_mut(session_id).unwrap();
            rec.status = TransferSettlementStatus::Finalized;
            (
                rec.sender_pub,
                rec.escrow_payment.saturating_add(rec.sender_collateral),
            )
        };
        *next_state.balances.entry(sender_pub).or_insert(0) += payout;

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::ConfirmDeliveryFast {
                session_id: *session_id,
                receiver_sig,
            }],
            &[*session_id],
        )?;

        let updated = next_state.transfers.get(session_id).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn dispute_delivery(
        &self,
        proof: SingleChunkFraudProof,
    ) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(&proof.session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", proof.session_id)))?;

        if existing.status != TransferSettlementStatus::KeyRevealed {
            return Err(AegisError::InvalidStateTransition {
                from: existing.status,
                action: "dispute_delivery".into(),
            });
        }
        let revealed_at = existing
            .key_revealed_at
            .ok_or_else(|| AegisError::Ledger("missing key_revealed_at timestamp".into()))?;
        if now > revealed_at.saturating_add(existing.t_dispute_window_secs) {
            return Err(AegisError::Timeout(
                "FairSwap dispute window expired".into(),
            ));
        }
        let k_file = existing
            .revealed_k_file
            .ok_or_else(|| AegisError::Ledger("missing revealed K_file".into()))?;

        if proof.chunk_idx >= existing.total_chunks {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "chunk_idx >= total_chunks".into(),
            });
        }
        if proof.merkle_proof_enc.leaf_index != proof.chunk_idx
            || proof.merkle_proof_enc.total_leaves != existing.total_chunks
        {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "encrypted MerkleProof index/total_leaves mismatch".into(),
            });
        }

        let recomputed_enc_leaf = compute_keccak_enc_leaf(proof.chunk_idx, &proof.ciphertext_chunk);
        if recomputed_enc_leaf != proof.merkle_proof_enc.leaf_hash {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "ciphertext chunk does not match merkle_proof_enc.leaf_hash".into(),
            });
        }
        if !verify_keccak_merkle_proof(&proof.merkle_proof_enc, &existing.r_enc) {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "invalid encrypted Merkle proof against r_enc".into(),
            });
        }

        if proof.merkle_proof_plain.leaf_index != proof.chunk_idx
            || proof.merkle_proof_plain.total_leaves != existing.total_chunks
            || proof.merkle_proof_plain.leaf_hash != proof.expected_plain_leaf_hash
        {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "plaintext MerkleProof fields mismatch".into(),
            });
        }
        if !verify_keccak_merkle_proof(&proof.merkle_proof_plain, &existing.r_plain) {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "invalid plaintext Merkle proof against r_plain".into(),
            });
        }

        let decrypted = fairswap_transform_chunk(&k_file, proof.chunk_idx, &proof.ciphertext_chunk);
        let actual_plain_leaf = compute_keccak_plain_leaf(proof.chunk_idx, &decrypted);
        if actual_plain_leaf == proof.expected_plain_leaf_hash {
            return Err(AegisError::Ledger(
                "decrypted chunk matches expected plaintext leaf - no seller fraud".into(),
            ));
        }

        let sid = proof.session_id;
        let fraud_chunk = proof.chunk_idx;
        let mut next_state = state.clone();
        let (receiver_pub, refund_plus_slash) = {
            let rec = next_state.transfers.get_mut(&sid).unwrap();
            rec.status = TransferSettlementStatus::DisputedSlashed;
            rec.dispute_fraud_chunk = Some(fraud_chunk);
            (
                rec.receiver_pub,
                rec.escrow_payment.saturating_add(rec.sender_collateral),
            )
        };
        *next_state.balances.entry(receiver_pub).or_insert(0) += refund_plus_slash;

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::DisputeDelivery(proof)],
            &[sid],
        )?;

        let updated = next_state.transfers.get(&sid).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn claim_timeout(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        let mut next_state = state.clone();
        let prior_status = existing.status;

        match prior_status {
            TransferSettlementStatus::Committed => {
                if now <= existing.t_receipt_deadline {
                    return Err(AegisError::Timeout(
                        "t_receipt_deadline has not elapsed yet".into(),
                    ));
                }
                let (buyer, seller, escrow, collateral) = {
                    let rec = next_state.transfers.get_mut(session_id).unwrap();
                    rec.status = TransferSettlementStatus::ExpiredRefunded;
                    (
                        rec.receiver_pub,
                        rec.sender_pub,
                        rec.escrow_payment,
                        rec.sender_collateral,
                    )
                };
                *next_state.balances.entry(buyer).or_insert(0) += escrow;
                *next_state.balances.entry(seller).or_insert(0) += collateral;
            }
            TransferSettlementStatus::PreReceiptSubmitted => {
                if now <= existing.t_reveal_deadline {
                    return Err(AegisError::Timeout(
                        "t_reveal_deadline has not elapsed yet".into(),
                    ));
                }
                // Sender withheld K_file after buyer submitted PreReceipt -> slash collateral to buyer!
                let (buyer, payout) = {
                    let rec = next_state.transfers.get_mut(session_id).unwrap();
                    rec.status = TransferSettlementStatus::ExpiredRefunded;
                    (
                        rec.receiver_pub,
                        rec.escrow_payment.saturating_add(rec.sender_collateral),
                    )
                };
                *next_state.balances.entry(buyer).or_insert(0) += payout;
            }
            other => {
                return Err(AegisError::InvalidStateTransition {
                    from: other,
                    action: "claim_timeout".into(),
                });
            }
        }

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::ClaimTimeout {
                session_id: *session_id,
                prior_status,
            }],
            &[*session_id],
        )?;

        let updated = next_state.transfers.get(session_id).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn finalize_delivery(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let existing = state
            .transfers
            .get(session_id)
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        if existing.status != TransferSettlementStatus::KeyRevealed {
            return Err(AegisError::InvalidStateTransition {
                from: existing.status,
                action: "finalize_delivery".into(),
            });
        }
        let revealed_at = existing
            .key_revealed_at
            .ok_or_else(|| AegisError::Ledger("missing key_revealed_at timestamp".into()))?;
        if now <= revealed_at.saturating_add(existing.t_dispute_window_secs) {
            return Err(AegisError::Timeout(
                "FairSwap dispute window has not closed yet".into(),
            ));
        }

        let mut next_state = state.clone();
        let (sender_pub, payout) = {
            let rec = next_state.transfers.get_mut(session_id).unwrap();
            rec.status = TransferSettlementStatus::Finalized;
            (
                rec.sender_pub,
                rec.escrow_payment.saturating_add(rec.sender_collateral),
            )
        };
        *next_state.balances.entry(sender_pub).or_insert(0) += payout;

        self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::FinalizeDelivery {
                session_id: *session_id,
            }],
            &[*session_id],
        )?;

        let updated = next_state.transfers.get(session_id).cloned().unwrap();
        *state = next_state;
        Ok(updated)
    }

    async fn redeem_vouchers_batch(
        &self,
        vouchers: Vec<BandwidthVoucher>,
    ) -> AegisResult<VoucherBatchReceipt> {
        let now = self.current_timestamp();
        let mut state = self.state.write();
        let mut next_state = state.clone();

        let mut payouts = Vec::with_capacity(vouchers.len());
        let mut total_payout_wei: u128 = 0;
        let mut touched_sessions: Vec<SessionId> = Vec::new();
        let mut seen_sessions: HashSet<SessionId> = HashSet::new();

        for v in &vouchers {
            if now > v.expiry {
                return Err(AegisError::Timeout(format!(
                    "voucher nonce {} for relay {} expired",
                    v.voucher_nonce,
                    hex::encode(v.relay_id)
                )));
            }
            if v.relay_id == [0u8; 32] {
                return Err(AegisError::Relay("relay_id cannot be zero".into()));
            }
            let rec = next_state.transfers.get_mut(&v.session_id).ok_or_else(|| {
                AegisError::Ledger(format!("session {} not found for voucher", v.session_id))
            })?;
            if v.payer_pubkey != rec.sender_pub && v.payer_pubkey != rec.receiver_pub {
                return Err(AegisError::Crypto(
                    "voucher payer_pubkey is not an authorized session participant".into(),
                ));
            }

            let vk = VerifyingKey::from_bytes(&v.payer_pubkey)
                .map_err(|e| AegisError::Crypto(format!("invalid voucher payer pubkey: {e}")))?;
            let sig = Signature::from_slice(&v.signature).map_err(|e| {
                AegisError::Crypto(format!("invalid Ed25519 voucher signature: {e}"))
            })?;
            vk.verify_strict(&v.signing_bytes(), &sig).map_err(|e| {
                AegisError::Crypto(format!("voucher signature verification failed: {e}"))
            })?;

            let key = (v.session_id, v.relay_id);
            let prev_nonce = next_state
                .highest_redeemed_nonce
                .get(&key)
                .copied()
                .unwrap_or(0);
            if v.voucher_nonce <= prev_nonce {
                return Err(AegisError::Ledger(format!(
                    "voucher replay or stale nonce: {} <= {}",
                    v.voucher_nonce, prev_nonce
                )));
            }
            let prev_reward = next_state
                .highest_redeemed_reward
                .get(&key)
                .copied()
                .unwrap_or(0);
            if v.cumulative_reward <= prev_reward {
                return Err(AegisError::Ledger(format!(
                    "non-increasing cumulative voucher reward: {} <= {}",
                    v.cumulative_reward, prev_reward
                )));
            }

            let delta = v.cumulative_reward - prev_reward;
            if rec.voucher_pool_remaining < delta {
                return Err(AegisError::Ledger(format!(
                    "insufficient voucher pool remaining ({} < {})",
                    rec.voucher_pool_remaining, delta
                )));
            }
            rec.voucher_pool_remaining -= delta;

            next_state
                .highest_redeemed_nonce
                .insert(key, v.voucher_nonce);
            next_state
                .highest_redeemed_reward
                .insert(key, v.cumulative_reward);
            *next_state.balances.entry(v.relay_id).or_insert(0) += delta;
            total_payout_wei = total_payout_wei.saturating_add(delta);

            let entry = RelayPayoutEntry {
                session_id: v.session_id,
                relay_id: v.relay_id,
                relay_evm_addr: v.relay_evm_addr,
                voucher_nonce: v.voucher_nonce,
                cumulative_reward: v.cumulative_reward,
                delta_paid: delta,
            };
            next_state
                .voucher_history
                .entry(v.session_id)
                .or_default()
                .push(entry.clone());
            payouts.push(entry);

            if seen_sessions.insert(v.session_id) {
                touched_sessions.push(v.session_id);
            }
        }

        let (block_height, block_hash) = self.seal_and_append_block(
            &mut next_state,
            vec![DagTransaction::RedeemVouchersBatch {
                vouchers: vouchers.clone(),
                total_payout: total_payout_wei,
            }],
            &touched_sessions,
        )?;
        *state = next_state;

        Ok(VoucherBatchReceipt {
            redeemed_count: payouts.len(),
            total_payout_wei,
            payouts,
            block_height,
            block_hash,
            tx_hash: None,
        })
    }

    async fn get_transfer(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        self.state
            .read()
            .transfers
            .get(session_id)
            .cloned()
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))
    }

    async fn list_transfers(&self) -> AegisResult<Vec<SettlementRecord>> {
        let state = self.state.read();
        let mut records: Vec<SettlementRecord> = state.transfers.values().cloned().collect();
        records.sort_by_key(|r| r.block_height);
        Ok(records)
    }

    async fn export_chain_of_custody(
        &self,
        session_id: &SessionId,
    ) -> AegisResult<ChainOfCustodyReport> {
        let dag_integrity_verified = self.verify_full_dag_integrity()?;
        let state = self.state.read();
        let record = state
            .transfers
            .get(session_id)
            .cloned()
            .ok_or_else(|| AegisError::Ledger(format!("session {} not found", session_id)))?;

        let mut blocks = Vec::new();
        for b in &state.blocks {
            let matching_txs: Vec<String> = b
                .transactions
                .iter()
                .filter(|tx| tx.touched_sessions().contains(session_id))
                .map(|tx| tx.summary())
                .collect();
            if !matching_txs.is_empty() {
                let sigs = b
                    .quorum_signatures
                    .iter()
                    .map(|ns| NotarySignatureInfo {
                        notary_id: ns.notary_id,
                        ed25519_pub: ns.ed25519_pub,
                        signature_hex: hex::encode(&ns.signature),
                        verified: verify_notary_sig(ns, &b.block_hash),
                        signed_at_unix: ns.signed_at_unix,
                    })
                    .collect();
                blocks.push(CustodyBlockEntry {
                    height: b.height,
                    timestamp: b.timestamp,
                    prev_hash: b.prev_hash,
                    block_hash: b.block_hash,
                    tx_merkle_root: b.tx_merkle_root,
                    state_root: b.state_root,
                    action_summary: matching_txs,
                    notary_signatures: sigs,
                });
            }
        }

        let redeemed_vouchers = state
            .voucher_history
            .get(session_id)
            .cloned()
            .unwrap_or_default();
        let total_notaries = self.num_notaries();
        let quorum_threshold = self.quorum_threshold();
        let generated_at_unix = self.current_timestamp();

        let forensic_summary_text = format_custody_summary(
            "BftDagLedger-ModeA",
            &record,
            dag_integrity_verified,
            quorum_threshold,
            total_notaries,
            &blocks,
            &redeemed_vouchers,
            generated_at_unix,
        );

        let mut report = ChainOfCustodyReport {
            version: 1,
            ledger_mode: "BftDagLedger-ModeA".to_string(),
            session_id: *session_id,
            status: record.status,
            record,
            dag_integrity_verified,
            quorum_threshold,
            total_notaries,
            blocks,
            redeemed_vouchers,
            report_digest: [0u8; 32],
            generated_at_unix,
            forensic_summary_text,
        };
        report.report_digest = report.compute_digest();
        Ok(report)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_custody_summary(
    mode: &str,
    rec: &SettlementRecord,
    dag_ok: bool,
    quorum: usize,
    total_notaries: usize,
    blocks: &[CustodyBlockEntry],
    vouchers: &[RelayPayoutEntry],
    generated_at: u64,
) -> String {
    let mut out = String::new();
    out.push_str("=== AEGISTRANSIT CHAIN OF CUSTODY FORENSIC REPORT ===\n");
    out.push_str(&format!("Ledger Mode       : {}\n", mode));
    out.push_str(&format!("Session ID        : 0x{}\n", rec.session_id));
    out.push_str(&format!("Settlement Status : {:?}\n", rec.status));
    out.push_str(&format!(
        "Integrity Valid   : {} (quorum {}/{})\n",
        dag_ok, quorum, total_notaries
    ));
    out.push_str(&format!(
        "C_transfer        : 0x{}\n",
        hex::encode(rec.c_transfer)
    ));
    out.push_str(&format!(
        "R_enc             : 0x{}\n",
        hex::encode(rec.r_enc)
    ));
    out.push_str(&format!(
        "R_plain           : 0x{}\n",
        hex::encode(rec.r_plain)
    ));
    out.push_str(&format!(
        "K_commit          : 0x{}\n",
        hex::encode(rec.k_commit)
    ));
    out.push_str(&format!("Total Chunks      : {}\n", rec.total_chunks));
    out.push_str(&format!("Escrow Wei        : {}\n", rec.escrow_payment));
    out.push_str(&format!("Collateral Wei    : {}\n", rec.sender_collateral));
    out.push_str(&format!(
        "Voucher Pool Rem  : {}\n",
        rec.voucher_pool_remaining
    ));
    if let Some(chunk) = rec.dispute_fraud_chunk {
        out.push_str(&format!("Fraud SlashedIdx  : {}\n", chunk));
    }
    out.push_str(&format!("Blocks Recorded   : {}\n", blocks.len()));
    for b in blocks {
        out.push_str(&format!(
            "  - Block #{} ts={} hash=0x{} sigs={}\n",
            b.height,
            b.timestamp,
            hex::encode(&b.block_hash[..8]),
            b.notary_signatures.len()
        ));
        for act in &b.action_summary {
            out.push_str(&format!("      * {}\n", act));
        }
    }
    out.push_str(&format!("Voucher Payouts   : {}\n", vouchers.len()));
    for v in vouchers {
        out.push_str(&format!(
            "  - Relay 0x{} nonce={} delta_wei={} cum_wei={}\n",
            hex::encode(&v.relay_id[..8]),
            v.voucher_nonce,
            v.delta_paid,
            v.cumulative_reward
        ));
    }
    out.push_str(&format!("Generated At Unix : {}\n", generated_at));
    out
}

// -----------------------------------------------------------------------------
// Axum HTTP RPC Server & Client (Mode A Network Plane)
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerHealthResponse {
    pub status: String,
    pub mode: String,
    pub nodes: usize,
    pub online_nodes: usize,
    pub quorum_threshold: usize,
    pub height: u64,
    pub tip_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreReceiptRequest {
    receiver_sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RevealKeyRequest {
    k_file: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConfirmFastRequest {
    receiver_sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DagVerifyResponse {
    valid: bool,
    height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BalanceResponse {
    pubkey: String,
    balance: u128,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ApiErrorBody {
    error: String,
    kind: String,
}

struct ApiError(AegisError);

impl From<AegisError> for ApiError {
    fn from(value: AegisError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, kind) = match &self.0 {
            AegisError::InvalidStateTransition { .. } => (StatusCode::CONFLICT, "invalid_state"),
            AegisError::Timeout(_) => (StatusCode::REQUEST_TIMEOUT, "timeout"),
            AegisError::Crypto(_) | AegisError::IntegrityFailure { .. } => {
                (StatusCode::BAD_REQUEST, "crypto_integrity")
            }
            AegisError::Ledger(msg) if msg.contains("not found") => {
                (StatusCode::NOT_FOUND, "not_found")
            }
            _ => (StatusCode::BAD_REQUEST, "ledger_error"),
        };
        (
            status,
            Json(ApiErrorBody {
                error: self.0.to_string(),
                kind: kind.to_string(),
            }),
        )
            .into_response()
    }
}

/// Axum HTTP JSON-RPC server wrapping [`BftDagLedger`].
pub struct BftLedgerHttpServer;

impl BftLedgerHttpServer {
    pub fn router(ledger: Arc<BftDagLedger>) -> Router {
        Router::new()
            .route("/health", get(handle_health))
            .route("/v1/transfers/commit", post(handle_commit))
            .route(
                "/v1/transfers/:session_id/pre-receipt",
                post(handle_pre_receipt),
            )
            .route(
                "/v1/transfers/:session_id/reveal-key",
                post(handle_reveal_key),
            )
            .route(
                "/v1/transfers/:session_id/confirm-fast",
                post(handle_confirm_fast),
            )
            .route("/v1/transfers/dispute", post(handle_dispute))
            .route(
                "/v1/transfers/:session_id/claim-timeout",
                post(handle_claim_timeout),
            )
            .route("/v1/transfers/:session_id/finalize", post(handle_finalize))
            .route("/v1/vouchers/redeem-batch", post(handle_redeem_vouchers))
            .route("/v1/transfers/:session_id", get(handle_get_transfer))
            .route("/v1/transfers", get(handle_list_transfers))
            .route("/v1/transfers/:session_id/custody", get(handle_custody))
            .route("/v1/dag/blocks", get(handle_dag_blocks))
            .route("/v1/dag/verify", get(handle_dag_verify))
            .route("/v1/balances/:pubkey_hex", get(handle_balance))
            .with_state(ledger)
    }

    pub async fn serve(ledger: Arc<BftDagLedger>, listen_addr: SocketAddr) -> AegisResult<()> {
        let listener = TcpListener::bind(listen_addr).await?;
        let app = Self::router(ledger);
        axum::serve(listener, app)
            .await
            .map_err(|e| AegisError::Network(format!("BFT ledger HTTP server failed: {e}")))
    }

    pub async fn spawn(
        ledger: Arc<BftDagLedger>,
        listen_addr: SocketAddr,
    ) -> AegisResult<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(listen_addr).await?;
        let bound = listener.local_addr()?;
        let app = Self::router(ledger);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((bound, handle))
    }
}

fn parse_session_id(s: &str) -> Result<SessionId, ApiError> {
    s.parse::<SessionId>().map_err(ApiError::from)
}

async fn handle_health(State(ledger): State<Arc<BftDagLedger>>) -> Json<LedgerHealthResponse> {
    Json(LedgerHealthResponse {
        status: "ok".to_string(),
        mode: "BftDagLedger".to_string(),
        nodes: ledger.num_notaries(),
        online_nodes: ledger.online_notary_count(),
        quorum_threshold: ledger.quorum_threshold(),
        height: ledger.current_height(),
        tip_hash: format!("0x{}", hex::encode(ledger.tip_hash())),
    })
}

async fn handle_commit(
    State(ledger): State<Arc<BftDagLedger>>,
    Json(input): Json<TransferCommitmentInput>,
) -> Result<Json<SettlementRecord>, ApiError> {
    Ok(Json(ledger.commit_transfer(input).await?))
}

async fn handle_pre_receipt(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
    Json(req): Json<PreReceiptRequest>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(
        ledger.submit_pre_receipt(&sid, req.receiver_sig).await?,
    ))
}

async fn handle_reveal_key(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
    Json(req): Json<RevealKeyRequest>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(ledger.reveal_key(&sid, req.k_file).await?))
}

async fn handle_confirm_fast(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
    Json(req): Json<ConfirmFastRequest>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(
        ledger.confirm_delivery_fast(&sid, req.receiver_sig).await?,
    ))
}

async fn handle_dispute(
    State(ledger): State<Arc<BftDagLedger>>,
    Json(proof): Json<SingleChunkFraudProof>,
) -> Result<Json<SettlementRecord>, ApiError> {
    Ok(Json(ledger.dispute_delivery(proof).await?))
}

async fn handle_claim_timeout(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(ledger.claim_timeout(&sid).await?))
}

async fn handle_finalize(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(ledger.finalize_delivery(&sid).await?))
}

async fn handle_redeem_vouchers(
    State(ledger): State<Arc<BftDagLedger>>,
    Json(vouchers): Json<Vec<BandwidthVoucher>>,
) -> Result<Json<VoucherBatchReceipt>, ApiError> {
    Ok(Json(ledger.redeem_vouchers_batch(vouchers).await?))
}

async fn handle_get_transfer(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
) -> Result<Json<SettlementRecord>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(ledger.get_transfer(&sid).await?))
}

async fn handle_list_transfers(
    State(ledger): State<Arc<BftDagLedger>>,
) -> Result<Json<Vec<SettlementRecord>>, ApiError> {
    Ok(Json(ledger.list_transfers().await?))
}

async fn handle_custody(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(session_id): Path<String>,
) -> Result<Json<ChainOfCustodyReport>, ApiError> {
    let sid = parse_session_id(&session_id)?;
    Ok(Json(ledger.export_chain_of_custody(&sid).await?))
}

async fn handle_dag_blocks(State(ledger): State<Arc<BftDagLedger>>) -> Json<Vec<DagBlock>> {
    Json(ledger.blocks())
}

async fn handle_dag_verify(
    State(ledger): State<Arc<BftDagLedger>>,
) -> Result<Json<DagVerifyResponse>, ApiError> {
    Ok(Json(DagVerifyResponse {
        valid: ledger.verify_full_dag_integrity()?,
        height: ledger.current_height(),
    }))
}

async fn handle_balance(
    State(ledger): State<Arc<BftDagLedger>>,
    Path(pubkey_hex): Path<String>,
) -> Result<Json<BalanceResponse>, ApiError> {
    let clean = pubkey_hex.strip_prefix("0x").unwrap_or(&pubkey_hex);
    let raw = hex::decode(clean).map_err(|e| {
        ApiError(AegisError::Serialization(format!(
            "invalid pubkey hex: {e}"
        )))
    })?;
    if raw.len() != 32 {
        return Err(ApiError(AegisError::Serialization(
            "expected 32-byte pubkey hex".into(),
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(Json(BalanceResponse {
        pubkey: format!("0x{}", hex::encode(key)),
        balance: ledger.get_balance(&key),
    }))
}

/// HTTP client implementing [`SettlementLedger`] against a remote [`BftLedgerHttpServer`].
#[derive(Clone)]
pub struct BftLedgerHttpClient {
    base_url: String,
    http: reqwest::Client,
}

impl BftLedgerHttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let base = base_url.into().trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder();
        if base.contains("://127.0.0.1")
            || base.contains("://localhost")
            || base.contains("://[::1]")
        {
            builder = builder.no_proxy();
        }
        Self {
            base_url: base,
            http: builder.build().unwrap_or_else(|_| reqwest::Client::new()),
        }
    }

    pub async fn health(&self) -> AegisResult<LedgerHealthResponse> {
        let resp = self
            .http
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("health request failed: {e}")))?;
        Self::parse_response(resp).await
    }

    pub async fn get_balance(&self, pubkey: &[u8; 32]) -> AegisResult<u128> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/balances/{}",
                self.base_url,
                hex::encode(pubkey)
            ))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("balance request failed: {e}")))?;
        let parsed: BalanceResponse = Self::parse_response(resp).await?;
        Ok(parsed.balance)
    }

    pub async fn verify_dag_integrity(&self) -> AegisResult<bool> {
        let resp = self
            .http
            .get(format!("{}/v1/dag/verify", self.base_url))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("dag verify request failed: {e}")))?;
        let parsed: DagVerifyResponse = Self::parse_response(resp).await?;
        Ok(parsed.valid)
    }

    async fn parse_response<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
    ) -> AegisResult<T> {
        let status = resp.status();
        if status.is_success() {
            resp.json::<T>()
                .await
                .map_err(|e| AegisError::Serialization(format!("decode HTTP JSON failed: {e}")))
        } else {
            let text = resp.text().await.unwrap_or_default();
            if let Ok(err_body) = serde_json::from_str::<ApiErrorBody>(&text) {
                match err_body.kind.as_str() {
                    "timeout" => Err(AegisError::Timeout(err_body.error)),
                    "crypto_integrity" => Err(AegisError::Crypto(err_body.error)),
                    _ => Err(AegisError::Ledger(err_body.error)),
                }
            } else {
                Err(AegisError::Ledger(format!("HTTP {}: {}", status, text)))
            }
        }
    }
}

#[async_trait]
impl SettlementLedger for BftLedgerHttpClient {
    async fn commit_transfer(
        &self,
        input: TransferCommitmentInput,
    ) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!("{}/v1/transfers/commit", self.base_url))
            .json(&input)
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("commit_transfer HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn submit_pre_receipt(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/transfers/{}/pre-receipt",
                self.base_url, session_id
            ))
            .json(&PreReceiptRequest { receiver_sig })
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("submit_pre_receipt HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn reveal_key(
        &self,
        session_id: &SessionId,
        k_file: [u8; 32],
    ) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/transfers/{}/reveal-key",
                self.base_url, session_id
            ))
            .json(&RevealKeyRequest { k_file })
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("reveal_key HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn confirm_delivery_fast(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/transfers/{}/confirm-fast",
                self.base_url, session_id
            ))
            .json(&ConfirmFastRequest { receiver_sig })
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("confirm_delivery_fast HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn dispute_delivery(
        &self,
        proof: SingleChunkFraudProof,
    ) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!("{}/v1/transfers/dispute", self.base_url))
            .json(&proof)
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("dispute_delivery HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn claim_timeout(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/transfers/{}/claim-timeout",
                self.base_url, session_id
            ))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("claim_timeout HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn finalize_delivery(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/transfers/{}/finalize",
                self.base_url, session_id
            ))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("finalize_delivery HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn redeem_vouchers_batch(
        &self,
        vouchers: Vec<BandwidthVoucher>,
    ) -> AegisResult<VoucherBatchReceipt> {
        let resp = self
            .http
            .post(format!("{}/v1/vouchers/redeem-batch", self.base_url))
            .json(&vouchers)
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("redeem_vouchers_batch HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn get_transfer(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let resp = self
            .http
            .get(format!("{}/v1/transfers/{}", self.base_url, session_id))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("get_transfer HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn list_transfers(&self) -> AegisResult<Vec<SettlementRecord>> {
        let resp = self
            .http
            .get(format!("{}/v1/transfers", self.base_url))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("list_transfers HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }

    async fn export_chain_of_custody(
        &self,
        session_id: &SessionId,
    ) -> AegisResult<ChainOfCustodyReport> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/transfers/{}/custody",
                self.base_url, session_id
            ))
            .send()
            .await
            .map_err(|e| AegisError::Network(format!("export_chain_of_custody HTTP error: {e}")))?;
        Self::parse_response(resp).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_types::MerkleProof;

    fn gen_keypair() -> (SigningKey, [u8; 32]) {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    fn build_merkle_tree(leaves: &[[u8; 32]], target_idx: u64) -> ([u8; 32], MerkleProof) {
        let total = leaves.len() as u64;
        let padded = leaves.len().next_power_of_two();
        let depth = padded.trailing_zeros() as usize;
        let mut level = vec![[0u8; 32]; padded];
        level[..leaves.len()].copy_from_slice(leaves);

        let mut siblings = Vec::with_capacity(depth);
        let mut idx = target_idx as usize;
        for _ in 0..depth {
            siblings.push(level[idx ^ 1]);
            let mut next = Vec::with_capacity(level.len() / 2);
            #[allow(clippy::chunks_exact_to_as_chunks)]
            for pair in level.chunks_exact(2) {
                next.push(compute_keccak_internal_node(&pair[0], &pair[1]));
            }
            level = next;
            idx >>= 1;
        }
        let proof = MerkleProof {
            leaf_index: target_idx,
            total_leaves: total,
            leaf_hash: leaves[target_idx as usize],
            siblings,
        };
        (level[0], proof)
    }

    #[tokio::test]
    async fn test_bft_dag_happy_path_quorum_and_integrity() {
        let ledger = BftDagLedger::new(4).unwrap();
        assert_eq!(ledger.quorum_threshold(), 3);
        assert!(ledger.verify_full_dag_integrity().unwrap());

        let (_sender_sk, sender_pub) = gen_keypair();
        let (receiver_sk, receiver_pub) = gen_keypair();
        let k_file = [0x55u8; 32];
        let k_commit = compute_key_commitment(&k_file);

        let plain = vec![0xABu8; 4096];
        let enc = fairswap_transform_chunk(&k_file, 0, &plain);
        let r_plain = compute_keccak_plain_leaf(0, &plain);
        let r_enc = compute_keccak_enc_leaf(0, &enc);

        let sid = SessionId([0x11u8; 32]);
        let now = ledger.current_timestamp();

        // Can still make progress with 1 of 4 notaries offline (3 >= quorum 3)
        ledger.set_notary_online(0, false).unwrap();

        let rec = ledger
            .commit_transfer(TransferCommitmentInput {
                session_id: sid,
                c_transfer: [0x99u8; 32],
                r_enc,
                r_plain,
                k_commit,
                total_chunks: 1,
                sender_pub,
                receiver_pub,
                sender_evm_addr: [0u8; 20],
                receiver_evm_addr: [0u8; 20],
                escrow_payment: 1_000_000,
                sender_collateral: 500_000,
                voucher_pool_deposit: 100_000,
                t_receipt_deadline: now + 300,
                t_reveal_deadline: now + 600,
                t_dispute_window_secs: 120,
            })
            .await
            .unwrap();
        assert_eq!(rec.status, TransferSettlementStatus::Committed);

        // If 2 of 4 notaries are offline, BFT progress halts cleanly
        ledger.set_notary_online(1, false).unwrap();
        let sig = receiver_sk
            .sign(&pre_receipt_signing_bytes(&sid, &r_enc))
            .to_bytes()
            .to_vec();
        let err = ledger
            .submit_pre_receipt(&sid, sig.clone())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("quorum"));

        // Restore quorum
        ledger.set_notary_online(1, true).unwrap();
        let rec = ledger.submit_pre_receipt(&sid, sig).await.unwrap();
        assert_eq!(rec.status, TransferSettlementStatus::PreReceiptSubmitted);

        let rec = ledger.reveal_key(&sid, k_file).await.unwrap();
        assert_eq!(rec.status, TransferSettlementStatus::KeyRevealed);

        // Cannot finalize before dispute window closes
        assert!(ledger.finalize_delivery(&sid).await.is_err());

        ledger.advance_clock_secs(121);
        let rec = ledger.finalize_delivery(&sid).await.unwrap();
        assert_eq!(rec.status, TransferSettlementStatus::Finalized);
        assert_eq!(ledger.get_balance(&sender_pub), 1_500_000);
        assert!(ledger.verify_full_dag_integrity().unwrap());

        let report = ledger.export_chain_of_custody(&sid).await.unwrap();
        assert!(report.dag_integrity_verified);
        assert_eq!(report.blocks.len(), 4);
        assert_eq!(report.compute_digest(), report.report_digest);
        assert!(!report.to_forensic_text().is_empty());
    }

    #[tokio::test]
    async fn test_bft_dag_single_chunk_fraud_slashing_and_tamper_detection() {
        let ledger = BftDagLedger::new(4).unwrap();
        let (_sender_sk, sender_pub) = gen_keypair();
        let (receiver_sk, receiver_pub) = gen_keypair();
        let k_file = [0x77u8; 32];
        let k_commit = compute_key_commitment(&k_file);

        let total_chunks = 5usize;
        let fraud_idx = 3u64;
        let mut p_leaves = Vec::new();
        let mut e_leaves = Vec::new();
        let mut corrupted_cipher = Vec::new();

        for i in 0..total_chunks {
            let plain = vec![(i as u8).wrapping_mul(17).wrapping_add(3); 1024];
            p_leaves.push(compute_keccak_plain_leaf(i as u64, &plain));
            let mut enc = fairswap_transform_chunk(&k_file, i as u64, &plain);
            if i as u64 == fraud_idx {
                enc[42] ^= 0xFF;
                corrupted_cipher = enc.clone();
            }
            e_leaves.push(compute_keccak_enc_leaf(i as u64, &enc));
        }

        let (r_plain, proof_plain) = build_merkle_tree(&p_leaves, fraud_idx);
        let (r_enc, proof_enc) = build_merkle_tree(&e_leaves, fraud_idx);

        let sid = SessionId([0x22u8; 32]);
        let now = ledger.current_timestamp();
        ledger
            .commit_transfer(TransferCommitmentInput {
                session_id: sid,
                c_transfer: [0x88u8; 32],
                r_enc,
                r_plain,
                k_commit,
                total_chunks: total_chunks as u64,
                sender_pub,
                receiver_pub,
                sender_evm_addr: [0u8; 20],
                receiver_evm_addr: [0u8; 20],
                escrow_payment: 2_000,
                sender_collateral: 1_000,
                voucher_pool_deposit: 500,
                t_receipt_deadline: now + 300,
                t_reveal_deadline: now + 600,
                t_dispute_window_secs: 200,
            })
            .await
            .unwrap();

        let pre_sig = receiver_sk
            .sign(&pre_receipt_signing_bytes(&sid, &r_enc))
            .to_bytes()
            .to_vec();
        ledger.submit_pre_receipt(&sid, pre_sig).await.unwrap();
        ledger.reveal_key(&sid, k_file).await.unwrap();

        let slashed = ledger
            .dispute_delivery(SingleChunkFraudProof {
                session_id: sid,
                chunk_idx: fraud_idx,
                ciphertext_chunk: corrupted_cipher,
                merkle_proof_enc: proof_enc,
                expected_plain_leaf_hash: p_leaves[fraud_idx as usize],
                merkle_proof_plain: proof_plain,
            })
            .await
            .unwrap();
        assert_eq!(slashed.status, TransferSettlementStatus::DisputedSlashed);
        assert_eq!(slashed.dispute_fraud_chunk, Some(fraud_idx));
        assert_eq!(ledger.get_balance(&receiver_pub), 3_000);
        assert_eq!(ledger.get_balance(&sender_pub), 0);
        assert!(ledger.verify_full_dag_integrity().unwrap());

        // Tampering with committed block must fail full DAG integrity check
        ledger.tamper_block_tx_for_test(1, 0, [0xEEu8; 32]);
        assert!(!ledger.verify_full_dag_integrity().unwrap());
    }

    #[tokio::test]
    async fn test_bft_dag_timeouts_and_voucher_replay_over_http() {
        let ledger = Arc::new(BftDagLedger::new(4).unwrap());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (bound, server_task) = BftLedgerHttpServer::spawn(ledger.clone(), addr)
            .await
            .unwrap();
        let client = BftLedgerHttpClient::new(format!("http://{}", bound));

        let health = client.health().await.unwrap();
        assert_eq!(health.nodes, 4);
        assert_eq!(health.quorum_threshold, 3);

        let (sender_sk, sender_pub) = gen_keypair();
        let (receiver_sk, receiver_pub) = gen_keypair();
        let relay_id = [0x33u8; 32];
        let k_file = [0x44u8; 32];
        let k_commit = compute_key_commitment(&k_file);
        let r_plain = compute_keccak_plain_leaf(0, b"payload");
        let enc = fairswap_transform_chunk(&k_file, 0, b"payload");
        let r_enc = compute_keccak_enc_leaf(0, &enc);

        let sid = SessionId([0x77u8; 32]);
        let now = ledger.current_timestamp();

        client
            .commit_transfer(TransferCommitmentInput {
                session_id: sid,
                c_transfer: [0x66u8; 32],
                r_enc,
                r_plain,
                k_commit,
                total_chunks: 1,
                sender_pub,
                receiver_pub,
                sender_evm_addr: [0u8; 20],
                receiver_evm_addr: [0u8; 20],
                escrow_payment: 10_000,
                sender_collateral: 5_000,
                voucher_pool_deposit: 5_000,
                t_receipt_deadline: now + 100,
                t_reveal_deadline: now + 200,
                t_dispute_window_secs: 60,
            })
            .await
            .unwrap();

        let pre_sig = receiver_sk
            .sign(&pre_receipt_signing_bytes(&sid, &r_enc))
            .to_bytes()
            .to_vec();
        client.submit_pre_receipt(&sid, pre_sig).await.unwrap();

        // Redeem 50th cumulative voucher only
        let mut v50 = BandwidthVoucher {
            session_id: sid,
            relay_id,
            relay_evm_addr: [0u8; 20],
            cumulative_bytes: 50 * 65_536,
            cumulative_reward: 2_500,
            voucher_nonce: 50,
            expiry: now + 1000,
            payer_pubkey: sender_pub,
            payer_evm_addr: [0u8; 20],
            signature: vec![],
            evm_signature: vec![],
        };
        v50.signature = sender_sk.sign(&v50.signing_bytes()).to_bytes().to_vec();

        let receipt = client
            .redeem_vouchers_batch(vec![v50.clone()])
            .await
            .unwrap();
        assert_eq!(receipt.total_payout_wei, 2_500);
        assert_eq!(client.get_balance(&relay_id).await.unwrap(), 2_500);

        // Replay voucher #50 over HTTP -> must fail
        assert!(client.redeem_vouchers_batch(vec![v50]).await.is_err());

        // Reveal deadline expires without key reveal -> buyer slashes seller collateral!
        ledger.advance_clock_secs(201);
        let timed_out = client.claim_timeout(&sid).await.unwrap();
        assert_eq!(timed_out.status, TransferSettlementStatus::ExpiredRefunded);
        assert_eq!(client.get_balance(&receiver_pub).await.unwrap(), 15_000);
        assert!(client.verify_dag_integrity().await.unwrap());

        server_task.abort();
    }
}
