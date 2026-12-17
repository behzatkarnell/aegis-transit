//! Dual-mode atomic FairSwap settlement ledger for AegisTransit.
//!
//! Provides a unified [`SettlementLedger`] async trait backed by:
//! - Mode A ([`bft_dag::BftDagLedger`]): Byzantine Fault Tolerant `3f + 1` Ed25519 notary
//!   quorum Merkle-DAG ledger with virtualized clock, Axum HTTP RPC server, and forensic
//!   chain-of-custody reporting.
//! - Mode B ([`evm::EvmLedgerClient`]): Real Ethereum JSON-RPC client for `AegisEscrowFairSwap.sol`
//!   supporting both raw EIP-155 signed transactions and Anvil unlocked accounts.

pub mod backend;
pub mod bft_dag;
pub mod evm;
pub mod revm_rpc;

pub use backend::*;

use aegis_types::{
    domain, AegisError, AegisResult, BandwidthVoucher, SessionId, SettlementRecord,
    SingleChunkFraudProof, TransferCommitmentInput, TransferSettlementStatus,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use bft_dag::{
    BftDagLedger, BftLedgerHttpClient, BftLedgerHttpServer, DagBlock, DagTransaction, NotaryNode,
    NotarySignature,
};
pub use evm::{EvmLedgerClient, EvmSigner};
pub use revm_rpc::InProcessRevmServer;

/// Canonical domain-separated signing message for fast delivery confirmation (`confirm_delivery_fast`).
pub fn confirm_delivery_signing_bytes(session_id: &SessionId) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain::CONFIRM_DELIVERY_PREFIX.len() + 32);
    out.extend_from_slice(domain::CONFIRM_DELIVERY_PREFIX);
    out.extend_from_slice(&session_id.0);
    out
}

/// Per-relay cumulative payout summary recorded from a voucher batch settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPayoutEntry {
    pub session_id: SessionId,
    pub relay_id: [u8; 32],
    pub relay_evm_addr: [u8; 20],
    pub voucher_nonce: u64,
    pub cumulative_reward: u128,
    pub delta_paid: u128,
}

/// Receipt returned after settling a batch of cumulative relay bandwidth vouchers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoucherBatchReceipt {
    pub redeemed_count: usize,
    pub total_payout_wei: u128,
    pub payouts: Vec<RelayPayoutEntry>,
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub tx_hash: Option<[u8; 32]>,
}

/// Verified notary signature entry included in a [`ChainOfCustodyReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotarySignatureInfo {
    pub notary_id: aegis_types::NodeId,
    pub ed25519_pub: [u8; 32],
    pub signature_hex: String,
    pub verified: bool,
    pub signed_at_unix: u64,
}

/// Cryptographic summary of a DAG/EVM block included in a [`ChainOfCustodyReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyBlockEntry {
    pub height: u64,
    pub timestamp: u64,
    pub prev_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub tx_merkle_root: [u8; 32],
    pub state_root: [u8; 32],
    pub action_summary: Vec<String>,
    pub notary_signatures: Vec<NotarySignatureInfo>,
}

/// Tamper-evident forensic audit report for a transfer session (strictly Control Plane only:
/// never includes filenames, raw file sizes, or plaintext user identities).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainOfCustodyReport {
    pub version: u16,
    pub ledger_mode: String,
    pub session_id: SessionId,
    pub status: TransferSettlementStatus,
    pub record: SettlementRecord,
    pub dag_integrity_verified: bool,
    pub quorum_threshold: usize,
    pub total_notaries: usize,
    pub blocks: Vec<CustodyBlockEntry>,
    pub redeemed_vouchers: Vec<RelayPayoutEntry>,
    pub report_digest: [u8; 32],
    pub generated_at_unix: u64,
    pub forensic_summary_text: String,
}

impl ChainOfCustodyReport {
    /// Computes canonical BLAKE3 digest over the report's control-plane cryptographic fields.
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"AEGIS_CHAIN_OF_CUSTODY_V1");
        h.update(&self.version.to_be_bytes());
        h.update(self.ledger_mode.as_bytes());
        h.update(&self.session_id.0);
        h.update(&self.record.c_transfer);
        h.update(&self.record.r_enc);
        h.update(&self.record.r_plain);
        h.update(&self.record.k_commit);
        h.update(&self.record.total_chunks.to_be_bytes());
        h.update(&[u8::from(self.dag_integrity_verified)]);
        h.update(&(self.blocks.len() as u64).to_be_bytes());
        for b in &self.blocks {
            h.update(&b.height.to_be_bytes());
            h.update(&b.block_hash);
            h.update(&b.tx_merkle_root);
            h.update(&b.state_root);
        }
        h.update(&(self.redeemed_vouchers.len() as u64).to_be_bytes());
        for v in &self.redeemed_vouchers {
            h.update(&v.relay_id);
            h.update(&v.voucher_nonce.to_be_bytes());
            h.update(&v.cumulative_reward.to_be_bytes());
        }
        *h.finalize().as_bytes()
    }

    pub fn to_pretty_json(&self) -> AegisResult<String> {
        serde_json::to_string_pretty(self).map_err(|e| {
            AegisError::Serialization(format!("failed to serialize custody report: {e}"))
        })
    }

    pub fn to_forensic_text(&self) -> &str {
        &self.forensic_summary_text
    }
}

/// Unified asynchronous FairSwap settlement interface shared across Mode A (`BftDagLedger`)
/// and Mode B (`EvmLedgerClient`).
#[async_trait]
pub trait SettlementLedger: Send + Sync {
    async fn commit_transfer(
        &self,
        input: TransferCommitmentInput,
    ) -> AegisResult<SettlementRecord>;

    async fn submit_pre_receipt(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord>;

    async fn reveal_key(
        &self,
        session_id: &SessionId,
        k_file: [u8; 32],
    ) -> AegisResult<SettlementRecord>;

    async fn confirm_delivery_fast(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord>;

    async fn dispute_delivery(&self, proof: SingleChunkFraudProof)
        -> AegisResult<SettlementRecord>;

    async fn claim_timeout(&self, session_id: &SessionId) -> AegisResult<SettlementRecord>;

    async fn finalize_delivery(&self, session_id: &SessionId) -> AegisResult<SettlementRecord>;

    async fn redeem_vouchers_batch(
        &self,
        vouchers: Vec<BandwidthVoucher>,
    ) -> AegisResult<VoucherBatchReceipt>;

    async fn get_transfer(&self, session_id: &SessionId) -> AegisResult<SettlementRecord>;

    async fn list_transfers(&self) -> AegisResult<Vec<SettlementRecord>>;

    async fn export_chain_of_custody(
        &self,
        session_id: &SessionId,
    ) -> AegisResult<ChainOfCustodyReport>;
}
