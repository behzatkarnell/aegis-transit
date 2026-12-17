//! Control-plane decoupling layer unifying Ephemeral RAM-only ("Lite Mode") transfers
//! and full FairSwap BFT-DAG / EVM L2 atomic escrow settlement behind [`SettlementBackend`].

use crate::SettlementLedger;
use aegis_types::{
    compute_keccak_enc_leaf, compute_keccak_plain_leaf, compute_key_commitment,
    fairswap_transform_chunk, pre_receipt_signing_bytes, verify_keccak_merkle_proof, AegisError,
    AegisResult, SessionId, SettlementRecord, SingleChunkFraudProof, TransferCommitmentInput,
};
use async_trait::async_trait;
use dashmap::DashMap;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const EPHEMERAL_ACK_PREFIX: &[u8] = b"AEGIS_EPHEMERAL_DELIVERY_ACK_V1";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    compiler_fence(Ordering::SeqCst);
}

/// Canonical domain-separated signing message for ephemeral Lite Mode delivery acknowledgments.
pub fn ephemeral_ack_signing_bytes(
    session_id: &SessionId,
    r_blake3_enc: &[u8; 32],
    r_enc: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EPHEMERAL_ACK_PREFIX.len() + 96);
    out.extend_from_slice(EPHEMERAL_ACK_PREFIX);
    out.extend_from_slice(&session_id.0);
    out.extend_from_slice(r_blake3_enc);
    out.extend_from_slice(r_enc);
    out
}

/// Control-plane settlement mode selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementMode {
    Ephemeral,
    FairSwap,
}

/// Verified Ed25519 delivery acknowledgment receipt recorded by [`EphemeralBackend`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralReceipt {
    pub session_id: SessionId,
    pub r_blake3_enc: [u8; 32],
    pub receiver_pub: [u8; 32],
    pub receiver_sig: Vec<u8>,
    pub verified_at_unix: u64,
}

/// Unified commit input accepted by [`SettlementBackend::commit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCommitInput {
    pub session_id: SessionId,
    pub r_blake3_enc: [u8; 32],
    pub r_enc: [u8; 32],
    pub r_plain: [u8; 32],
    pub k_commit: [u8; 32],
    pub c_transfer: [u8; 32],
    pub total_chunks: u64,
    pub sender_pub: [u8; 32],
    pub receiver_pub: [u8; 32],
    pub sender_evm_addr: [u8; 20],
    pub receiver_evm_addr: [u8; 20],
    pub escrow_payment: u128,
    pub sender_collateral: u128,
    pub voucher_pool_deposit: u128,
    pub t_receipt_deadline: u64,
    pub t_reveal_deadline: u64,
    pub t_dispute_window_secs: u64,
    pub purge_commit: Option<[u8; 32]>,
}

impl BackendCommitInput {
    /// Builds a minimal RAM-only commit input for [`EphemeralBackend`].
    #[allow(clippy::too_many_arguments)]
    pub fn ephemeral(
        session_id: SessionId,
        r_blake3_enc: [u8; 32],
        r_enc: [u8; 32],
        r_plain: [u8; 32],
        k_commit: [u8; 32],
        total_chunks: u64,
        sender_pub: [u8; 32],
        receiver_pub: [u8; 32],
        purge_commit: Option<[u8; 32]>,
    ) -> Self {
        let now = now_unix();
        Self {
            session_id,
            r_blake3_enc,
            r_enc,
            r_plain,
            k_commit,
            c_transfer: [0u8; 32],
            total_chunks,
            sender_pub,
            receiver_pub,
            sender_evm_addr: [0u8; 20],
            receiver_evm_addr: [0u8; 20],
            escrow_payment: 0,
            sender_collateral: 0,
            voucher_pool_deposit: 0,
            t_receipt_deadline: now.saturating_add(3600),
            t_reveal_deadline: now.saturating_add(7200),
            t_dispute_window_secs: 600,
            purge_commit,
        }
    }

    /// Wraps a full FairSwap [`TransferCommitmentInput`] together with `r_blake3_enc`.
    pub fn from_fairswap(input: TransferCommitmentInput, r_blake3_enc: [u8; 32]) -> Self {
        Self {
            session_id: input.session_id,
            r_blake3_enc,
            r_enc: input.r_enc,
            r_plain: input.r_plain,
            k_commit: input.k_commit,
            c_transfer: input.c_transfer,
            total_chunks: input.total_chunks,
            sender_pub: input.sender_pub,
            receiver_pub: input.receiver_pub,
            sender_evm_addr: input.sender_evm_addr,
            receiver_evm_addr: input.receiver_evm_addr,
            escrow_payment: input.escrow_payment,
            sender_collateral: input.sender_collateral,
            voucher_pool_deposit: input.voucher_pool_deposit,
            t_receipt_deadline: input.t_receipt_deadline,
            t_reveal_deadline: input.t_reveal_deadline,
            t_dispute_window_secs: input.t_dispute_window_secs,
            purge_commit: None,
        }
    }

    /// Converts back into [`TransferCommitmentInput`] for FairSwap ledgers.
    pub fn into_transfer_commitment(self) -> TransferCommitmentInput {
        TransferCommitmentInput {
            session_id: self.session_id,
            c_transfer: self.c_transfer,
            r_enc: self.r_enc,
            r_plain: self.r_plain,
            k_commit: self.k_commit,
            total_chunks: self.total_chunks,
            sender_pub: self.sender_pub,
            receiver_pub: self.receiver_pub,
            sender_evm_addr: self.sender_evm_addr,
            receiver_evm_addr: self.receiver_evm_addr,
            escrow_payment: self.escrow_payment,
            sender_collateral: self.sender_collateral,
            voucher_pool_deposit: self.voucher_pool_deposit,
            t_receipt_deadline: self.t_receipt_deadline,
            t_reveal_deadline: self.t_reveal_deadline,
            t_dispute_window_secs: self.t_dispute_window_secs,
        }
    }
}

/// Receiver delivery acknowledgment submitted to [`SettlementBackend::acknowledge_delivery`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAcknowledgment {
    pub session_id: SessionId,
    pub r_blake3_enc: [u8; 32],
    pub r_enc: [u8; 32],
    pub receiver_pub: [u8; 32],
    pub receiver_sig: Vec<u8>,
}

/// Commit receipt returned by [`SettlementBackend::commit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum BackendCommitReceipt {
    Ephemeral {
        session_id: SessionId,
        r_blake3_enc: [u8; 32],
        r_enc: [u8; 32],
        committed_at_unix: u64,
    },
    FairSwap(SettlementRecord),
}

/// Outcome returned by [`SettlementBackend::finalize`] and [`SettlementBackend::dispute`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum BackendFinalizeOutcome {
    Ephemeral {
        session_id: SessionId,
        verified_receipt: EphemeralReceipt,
        purge_authorized: bool,
    },
    FairSwap(SettlementRecord),
}

/// Decoupled control-plane interface separating transit/delivery mechanics from settlement backends.
#[async_trait]
pub trait SettlementBackend: Send + Sync {
    fn mode(&self) -> SettlementMode;

    async fn commit(&self, input: BackendCommitInput) -> AegisResult<BackendCommitReceipt>;

    async fn acknowledge_delivery(&self, ack: DeliveryAcknowledgment) -> AegisResult<()>;

    async fn release_key(&self, session_id: &SessionId, k_file: [u8; 32]) -> AegisResult<()>;

    async fn fetch_key(&self, session_id: &SessionId) -> AegisResult<Option<[u8; 32]>>;

    async fn dispute(&self, proof: SingleChunkFraudProof) -> AegisResult<BackendFinalizeOutcome>;

    async fn finalize(&self, session_id: &SessionId) -> AegisResult<BackendFinalizeOutcome>;
}

struct EphemeralSessionState {
    r_blake3_enc: [u8; 32],
    r_enc: [u8; 32],
    r_plain: [u8; 32],
    k_commit: [u8; 32],
    total_chunks: u64,
    receiver_pub: [u8; 32],
    revealed_k_file: Option<[u8; 32]>,
    verified_receipt: Option<EphemeralReceipt>,
    disputed: bool,
    finalized: bool,
}

impl EphemeralSessionState {
    fn zeroize_secrets(&mut self) {
        if let Some(ref mut k) = self.revealed_k_file {
            zeroize_slice(k);
        }
        self.revealed_k_file = None;
    }
}

impl Drop for EphemeralSessionState {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Zero-blockchain, zero-consensus, zero-ZK RAM-only control plane for frictionless Lite Mode.
#[derive(Default)]
pub struct EphemeralBackend {
    sessions: DashMap<SessionId, EphemeralSessionState>,
}

impl EphemeralBackend {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_finalized(&self, session_id: &SessionId) -> bool {
        self.sessions
            .get(session_id)
            .map(|s| s.finalized)
            .unwrap_or(false)
    }

    pub fn is_disputed(&self, session_id: &SessionId) -> bool {
        self.sessions
            .get(session_id)
            .map(|s| s.disputed)
            .unwrap_or(false)
    }
}

#[async_trait]
impl SettlementBackend for EphemeralBackend {
    fn mode(&self) -> SettlementMode {
        SettlementMode::Ephemeral
    }

    async fn commit(&self, input: BackendCommitInput) -> AegisResult<BackendCommitReceipt> {
        if input.total_chunks == 0 {
            return Err(AegisError::Ledger("total_chunks must be > 0".into()));
        }
        if self.sessions.contains_key(&input.session_id) {
            return Err(AegisError::Ledger(format!(
                "ephemeral session {} already committed",
                input.session_id
            )));
        }

        let committed_at_unix = now_unix();
        self.sessions.insert(
            input.session_id,
            EphemeralSessionState {
                r_blake3_enc: input.r_blake3_enc,
                r_enc: input.r_enc,
                r_plain: input.r_plain,
                k_commit: input.k_commit,
                total_chunks: input.total_chunks,
                receiver_pub: input.receiver_pub,
                revealed_k_file: None,
                verified_receipt: None,
                disputed: false,
                finalized: false,
            },
        );

        Ok(BackendCommitReceipt::Ephemeral {
            session_id: input.session_id,
            r_blake3_enc: input.r_blake3_enc,
            r_enc: input.r_enc,
            committed_at_unix,
        })
    }

    async fn acknowledge_delivery(&self, ack: DeliveryAcknowledgment) -> AegisResult<()> {
        let mut entry = self.sessions.get_mut(&ack.session_id).ok_or_else(|| {
            AegisError::Ledger(format!("ephemeral session {} not found", ack.session_id))
        })?;

        if entry.disputed {
            return Err(AegisError::Ledger(
                "ephemeral session already disputed".into(),
            ));
        }
        if ack.r_blake3_enc != entry.r_blake3_enc {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "acknowledgment r_blake3_enc does not match committed root".into(),
            });
        }
        if ack.r_enc != entry.r_enc {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "acknowledgment r_enc does not match committed root".into(),
            });
        }
        if entry.receiver_pub != [0u8; 32] && ack.receiver_pub != entry.receiver_pub {
            return Err(AegisError::Crypto(
                "acknowledgment receiver_pub does not match committed receiver".into(),
            ));
        }

        let vk = VerifyingKey::from_bytes(&ack.receiver_pub)
            .map_err(|e| AegisError::Crypto(format!("invalid receiver Ed25519 pubkey: {e}")))?;
        let sig = Signature::from_slice(&ack.receiver_sig)
            .map_err(|e| AegisError::Crypto(format!("invalid receiver Ed25519 signature: {e}")))?;

        let ack_msg = ephemeral_ack_signing_bytes(&ack.session_id, &ack.r_blake3_enc, &ack.r_enc);
        let pre_msg = pre_receipt_signing_bytes(&ack.session_id, &ack.r_enc);
        if vk.verify_strict(&ack_msg, &sig).is_err() && vk.verify_strict(&pre_msg, &sig).is_err() {
            return Err(AegisError::Crypto(
                "ephemeral delivery acknowledgment Ed25519 signature verification failed".into(),
            ));
        }

        entry.verified_receipt = Some(EphemeralReceipt {
            session_id: ack.session_id,
            r_blake3_enc: ack.r_blake3_enc,
            receiver_pub: ack.receiver_pub,
            receiver_sig: ack.receiver_sig,
            verified_at_unix: now_unix(),
        });
        Ok(())
    }

    async fn release_key(&self, session_id: &SessionId, k_file: [u8; 32]) -> AegisResult<()> {
        let mut entry = self.sessions.get_mut(session_id).ok_or_else(|| {
            AegisError::Ledger(format!("ephemeral session {} not found", session_id))
        })?;
        if compute_key_commitment(&k_file) != entry.k_commit {
            return Err(AegisError::Crypto(
                "released k_file does not match committed k_commit".into(),
            ));
        }
        entry.revealed_k_file = Some(k_file);
        Ok(())
    }

    async fn fetch_key(&self, session_id: &SessionId) -> AegisResult<Option<[u8; 32]>> {
        let entry = self.sessions.get(session_id).ok_or_else(|| {
            AegisError::Ledger(format!("ephemeral session {} not found", session_id))
        })?;
        Ok(entry.revealed_k_file)
    }

    async fn dispute(&self, proof: SingleChunkFraudProof) -> AegisResult<BackendFinalizeOutcome> {
        let mut entry = self.sessions.get_mut(&proof.session_id).ok_or_else(|| {
            AegisError::Ledger(format!("ephemeral session {} not found", proof.session_id))
        })?;
        let k_file = entry.revealed_k_file.ok_or_else(|| {
            AegisError::Ledger("cannot dispute before key release in ephemeral session".into())
        })?;

        if proof.chunk_idx >= entry.total_chunks
            || proof.merkle_proof_enc.leaf_index != proof.chunk_idx
            || proof.merkle_proof_enc.total_leaves != entry.total_chunks
        {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "encrypted MerkleProof bounds mismatch".into(),
            });
        }
        if compute_keccak_enc_leaf(proof.chunk_idx, &proof.ciphertext_chunk)
            != proof.merkle_proof_enc.leaf_hash
            || !verify_keccak_merkle_proof(&proof.merkle_proof_enc, &entry.r_enc)
        {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "invalid encrypted Merkle proof against r_enc".into(),
            });
        }
        if proof.merkle_proof_plain.leaf_index != proof.chunk_idx
            || proof.merkle_proof_plain.total_leaves != entry.total_chunks
            || proof.merkle_proof_plain.leaf_hash != proof.expected_plain_leaf_hash
            || !verify_keccak_merkle_proof(&proof.merkle_proof_plain, &entry.r_plain)
        {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: proof.chunk_idx,
                reason: "invalid plaintext Merkle proof against r_plain".into(),
            });
        }

        let decrypted = fairswap_transform_chunk(&k_file, proof.chunk_idx, &proof.ciphertext_chunk);
        if compute_keccak_plain_leaf(proof.chunk_idx, &decrypted) == proof.expected_plain_leaf_hash
        {
            return Err(AegisError::Ledger(
                "decrypted chunk matches expected plaintext leaf - no seller fraud".into(),
            ));
        }

        entry.disputed = true;
        entry.zeroize_secrets();
        let receipt = entry.verified_receipt.clone().unwrap_or(EphemeralReceipt {
            session_id: proof.session_id,
            r_blake3_enc: entry.r_blake3_enc,
            receiver_pub: entry.receiver_pub,
            receiver_sig: Vec::new(),
            verified_at_unix: now_unix(),
        });

        Ok(BackendFinalizeOutcome::Ephemeral {
            session_id: proof.session_id,
            verified_receipt: receipt,
            purge_authorized: true,
        })
    }

    async fn finalize(&self, session_id: &SessionId) -> AegisResult<BackendFinalizeOutcome> {
        let mut entry = self.sessions.get_mut(session_id).ok_or_else(|| {
            AegisError::Ledger(format!("ephemeral session {} not found", session_id))
        })?;
        let receipt = entry.verified_receipt.clone().ok_or_else(|| {
            AegisError::Ledger(
                "cannot finalize ephemeral session before verified delivery acknowledgment".into(),
            )
        })?;
        entry.finalized = true;
        entry.zeroize_secrets();

        Ok(BackendFinalizeOutcome::Ephemeral {
            session_id: *session_id,
            verified_receipt: receipt,
            purge_authorized: true,
        })
    }
}

/// Full atomic FairSwap settlement backend wrapping any [`SettlementLedger`] (`BftDagLedger` or `EvmLedgerClient`).
pub struct FairSwapBackend {
    ledger: Arc<dyn SettlementLedger>,
}

impl FairSwapBackend {
    pub fn new(ledger: Arc<dyn SettlementLedger>) -> Self {
        Self { ledger }
    }

    pub fn ledger(&self) -> &Arc<dyn SettlementLedger> {
        &self.ledger
    }
}

#[async_trait]
impl SettlementBackend for FairSwapBackend {
    fn mode(&self) -> SettlementMode {
        SettlementMode::FairSwap
    }

    async fn commit(&self, input: BackendCommitInput) -> AegisResult<BackendCommitReceipt> {
        let rec = self
            .ledger
            .commit_transfer(input.into_transfer_commitment())
            .await?;
        Ok(BackendCommitReceipt::FairSwap(rec))
    }

    async fn acknowledge_delivery(&self, ack: DeliveryAcknowledgment) -> AegisResult<()> {
        let _ = self
            .ledger
            .submit_pre_receipt(&ack.session_id, ack.receiver_sig)
            .await?;
        Ok(())
    }

    async fn release_key(&self, session_id: &SessionId, k_file: [u8; 32]) -> AegisResult<()> {
        let _ = self.ledger.reveal_key(session_id, k_file).await?;
        Ok(())
    }

    async fn fetch_key(&self, session_id: &SessionId) -> AegisResult<Option<[u8; 32]>> {
        let rec = self.ledger.get_transfer(session_id).await?;
        Ok(rec.revealed_k_file)
    }

    async fn dispute(&self, proof: SingleChunkFraudProof) -> AegisResult<BackendFinalizeOutcome> {
        let rec = self.ledger.dispute_delivery(proof).await?;
        Ok(BackendFinalizeOutcome::FairSwap(rec))
    }

    async fn finalize(&self, session_id: &SessionId) -> AegisResult<BackendFinalizeOutcome> {
        let rec = self.ledger.finalize_delivery(session_id).await?;
        Ok(BackendFinalizeOutcome::FairSwap(rec))
    }
}
