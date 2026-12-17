//! Canonical protocol data structures, domain-separated hashing descriptors,
//! state machines, wire protocol frames, and error definitions for AegisTransit.

pub mod ticket;
pub use ticket::*;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical chunk size for FairSwap & BLAKE3 streaming verification: 64 KiB (65,536 bytes).
pub const CHUNK_SIZE: usize = 65_536;

/// Wire protocol version v1.
pub const PROTOCOL_VERSION: u16 = 1;

/// Domain separation tags used across Rust and Solidity EVM contracts.
pub mod domain {
    pub const HYBRID_KEM_KDF: &str = "aegis-v1-hybrid-kem";
    pub const METADATA_AEAD_KEY: &str = "aegis-v1-metadata-aead-key";
    pub const METADATA_AEAD_NONCE: &str = "aegis-v1-metadata-aead-nonce";
    pub const BLIND_MAILBOX_ID: &str = "aegis-blind-mailbox";
    pub const CHUNK_KEY_PREFIX: &[u8] = b"AEGIS_CHUNK_KEY_V1";
    pub const KEY_COMMIT_PREFIX: &[u8] = b"AEGIS_KEY_COMMIT_V1";
    pub const ZK_COMMIT_PREFIX: &[u8] = b"AEGIS_COMMIT_V1";
    pub const PRE_RECEIPT_PREFIX: &[u8] = b"AEGIS_PRE_RECEIPT";
    pub const PURGE_COMMIT_PREFIX: &[u8] = b"AEGIS_PURGE_COMMIT_V1";
    pub const VOUCHER_SIGN_PREFIX: &[u8] = b"AEGIS_BANDWIDTH_VOUCHER_V1";
    pub const MANIFEST_SIGN_PREFIX: &[u8] = b"AEGIS_MANIFEST_V1";
    pub const CONFIRM_DELIVERY_PREFIX: &[u8] = b"AEGIS_CONFIRM_DELIVERY_V1";

    pub const MERKLE_PLAIN_LEAF_TAG: u8 = 0x00;
    pub const MERKLE_ENC_LEAF_TAG: u8 = 0x01;
    pub const MERKLE_INTERNAL_NODE_TAG: u8 = 0x02;
}

/// Unified error hierarchy across AegisTransit crates.
#[derive(Debug, Error)]
pub enum AegisError {
    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Merkle / chunk integrity verification failed at chunk {chunk_idx}: {reason}")]
    IntegrityFailure { chunk_idx: u64, reason: String },

    #[error("Erasure coding error: {0}")]
    Erasure(String),

    #[error("Zero-knowledge proof error: {0}")]
    ZkProof(String),

    #[error("Network / P2P wire protocol error: {0}")]
    Network(String),

    #[error("Blind relay error: {0}")]
    Relay(String),

    #[error("Settlement ledger / smart contract error: {0}")]
    Ledger(String),

    #[error("Invalid state transition from {from:?} via {action}")]
    InvalidStateTransition {
        from: TransferSettlementStatus,
        action: String,
    },

    #[error("Timeout / expiry violation: {0}")]
    Timeout(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for AegisError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

pub type AegisResult<T> = Result<T, AegisError>;

/// 32-byte identifier wrapper with clean hex formatting.
macro_rules! define_id32 {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(
            Clone,
            Copy,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
            Default,
            Zeroize,
        )]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            pub fn from_hex(s: &str) -> AegisResult<Self> {
                let clean = s.strip_prefix("0x").unwrap_or(s);
                let decoded = hex::decode(clean).map_err(|e| {
                    AegisError::Serialization(format!("invalid hex for {}: {e}", stringify!($name)))
                })?;
                if decoded.len() != 32 {
                    return Err(AegisError::Serialization(format!(
                        "expected 32 bytes for {}, got {}",
                        stringify!($name),
                        decoded.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&decoded);
                Ok(Self(arr))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), &self.to_hex()[..16])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = AegisError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_hex(s)
            }
        }
    };
}

define_id32!(
    NodeId,
    "Unique 32-byte P2P node identifier (BLAKE3 hash of Ed25519 verifying key)."
);
define_id32!(
    SessionId,
    "Unique 32-byte ephemeral file transit session identifier."
);
define_id32!(
    MailboxId,
    "Blind rendezvous mailbox address derived from K_env and SessionId."
);

/// Public hybrid post-quantum key bundle shared by a node or receiver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyBundle {
    /// Ed25519 primary identity verifying key (32 bytes).
    pub ed25519_pub: [u8; 32],
    /// X25519 static Diffie-Hellman public key (32 bytes).
    pub x25519_pub: [u8; 32],
    /// NIST FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes).
    pub ml_kem_768_ek: Vec<u8>,
    /// Optional 20-byte EVM address for Mode B L2 smart contract settlement.
    pub evm_address: [u8; 20],
}

impl PublicKeyBundle {
    /// Deterministic NodeId bound to the primary Ed25519 identity key.
    pub fn node_id(&self) -> NodeId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AEGIS_NODE_ID_V1");
        hasher.update(&self.ed25519_pub);
        NodeId(*hasher.finalize().as_bytes())
    }

    /// Canonical digest of the entire hybrid public key bundle.
    pub fn bundle_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AEGIS_PUB_BUNDLE_V1");
        hasher.update(&self.ed25519_pub);
        hasher.update(&self.x25519_pub);
        hasher.update(&self.ml_kem_768_ek);
        hasher.update(&self.evm_address);
        *hasher.finalize().as_bytes()
    }
}

/// Complete secret + public key profile saved locally by `aegis keygen` (zeroized on drop).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyProfile {
    /// 32-byte Ed25519 signing seed.
    pub ed25519_seed: [u8; 32],
    /// 32-byte X25519 static secret scalar.
    pub x25519_secret: [u8; 32],
    /// NIST FIPS 203 ML-KEM-768 decapsulation key (2,400 bytes).
    pub ml_kem_768_dk: Vec<u8>,
    /// 32-byte secp256k1 secret key for EVM L2 Mode B transactions & ECDSA vouchers.
    pub evm_secret_key: [u8; 32],
    /// Public bundle portion (skipped during zeroize).
    #[zeroize(skip)]
    pub public_bundle: PublicKeyBundle,
}

impl fmt::Debug for SecretKeyProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyProfile")
            .field("node_id", &self.public_bundle.node_id())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Hybrid X25519 + ML-KEM-768 encapsulated key material carried in `TransferManifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    /// Sender ephemeral X25519 public key used for ECDH (provides forward secrecy even if static X25519 leaks).
    pub ephemeral_x25519_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub ml_kem_768_ct: Vec<u8>,
}

/// Plaintext file metadata before encryption under `K_env` (NEVER written to ledger or plaintext wire).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataPlain {
    pub filename: String,
    pub mime_type: String,
    pub created_at_unix: u64,
}

/// Reed-Solomon (k, m) erasure coding parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureCodingConfig {
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl Default for ErasureCodingConfig {
    fn default() -> Self {
        Self {
            data_shards: 6,
            parity_shards: 4,
        }
    }
}

impl ErasureCodingConfig {
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }
}

/// Fixed-depth binary Merkle inclusion proof compatible with both Rust and Solidity `AegisEscrowFairSwap.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: u64,
    pub total_leaves: u64,
    pub leaf_hash: [u8; 32],
    /// Bottom-up sibling hashes (length == ceil(log2(max(1, total_leaves)))).
    pub siblings: Vec<[u8; 32]>,
}

/// Signed transfer manifest exchanged over P2P or blind relay mailbox (never posted raw on-chain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub session_id: SessionId,
    pub sender_pub: PublicKeyBundle,
    /// Salted receiver commitment `BLAKE3("AEGIS_RECV_TAG" || session_id || receiver_pub.ed25519_pub)`.
    pub receiver_tag: [u8; 32],
    pub file_size: u64,
    pub chunk_size: u32,
    pub total_chunks: u64,
    /// Keccak256 plaintext FairSwap Merkle root `R_plain`.
    pub r_plain: [u8; 32],
    /// Keccak256 encrypted FairSwap Merkle root `R_enc`.
    pub r_enc: [u8; 32],
    /// BLAKE3 encrypted streaming Merkle/Bao root for instant first-chunk verification.
    pub r_blake3_enc: [u8; 32],
    /// Key commitment `Keccak256("AEGIS_KEY_COMMIT_V1" || K_file)`.
    pub k_commit: [u8; 32],
    /// Salted Zero-Knowledge commitment `C_transfer` anchored on the settlement ledger.
    pub c_transfer: [u8; 32],
    /// Hybrid X25519 + ML-KEM-768 ciphertext for `K_env`.
    pub kem_ciphertext: HybridKemCiphertext,
    /// ChaCha20-Poly1305 AEAD encrypted `FileMetadataPlain` under `K_env`.
    pub encrypted_metadata: Vec<u8>,
    /// Purge commitment `BLAKE3("AEGIS_PURGE_COMMIT_V1" || purge_secret)` for blind relays.
    pub purge_commit: [u8; 32],
    /// Ephemeral expiry timestamp (Unix seconds).
    pub ttl_expiry: u64,
    /// Optional Reed-Solomon configuration when routed via Blind Relay Swarm.
    pub erasure_config: Option<ErasureCodingConfig>,
    /// 64-byte Ed25519 signature by `sender_pub.ed25519_pub` over `signing_bytes()`.
    pub sender_sig: Vec<u8>,
}

impl TransferManifest {
    /// Canonical domain-separated byte vector covered by `sender_sig`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512 + self.encrypted_metadata.len());
        buf.extend_from_slice(domain::MANIFEST_SIGN_PREFIX);
        buf.extend_from_slice(&self.session_id.0);
        buf.extend_from_slice(&self.sender_pub.bundle_digest());
        buf.extend_from_slice(&self.receiver_tag);
        buf.extend_from_slice(&self.file_size.to_be_bytes());
        buf.extend_from_slice(&self.chunk_size.to_be_bytes());
        buf.extend_from_slice(&self.total_chunks.to_be_bytes());
        buf.extend_from_slice(&self.r_plain);
        buf.extend_from_slice(&self.r_enc);
        buf.extend_from_slice(&self.r_blake3_enc);
        buf.extend_from_slice(&self.k_commit);
        buf.extend_from_slice(&self.c_transfer);
        buf.extend_from_slice(&self.kem_ciphertext.ephemeral_x25519_pub);
        buf.extend_from_slice(&(self.kem_ciphertext.ml_kem_768_ct.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.kem_ciphertext.ml_kem_768_ct);
        buf.extend_from_slice(&(self.encrypted_metadata.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.encrypted_metadata);
        buf.extend_from_slice(&self.purge_commit);
        buf.extend_from_slice(&self.ttl_expiry.to_be_bytes());
        match self.erasure_config {
            Some(cfg) => {
                buf.push(1);
                buf.extend_from_slice(&(cfg.data_shards as u32).to_be_bytes());
                buf.extend_from_slice(&(cfg.parity_shards as u32).to_be_bytes());
            }
            None => buf.push(0),
        }
        buf
    }
}

/// FairSwap O(log N) single-chunk fraud proof submitted to `BftDagLedger` or `AegisEscrowFairSwap.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleChunkFraudProof {
    pub session_id: SessionId,
    pub chunk_idx: u64,
    pub ciphertext_chunk: Vec<u8>,
    pub merkle_proof_enc: MerkleProof,
    pub expected_plain_leaf_hash: [u8; 32],
    pub merkle_proof_plain: MerkleProof,
}

/// Reed-Solomon shard stored inside a Blind Ephemeral Relay under a `MailboxId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedShard {
    pub session_id: SessionId,
    pub mailbox_id: MailboxId,
    pub shard_index: usize,
    pub data_shards: usize,
    pub parity_shards: usize,
    /// Exact byte length of the serialized encrypted payload before RS shard padding.
    pub original_payload_len: u64,
    /// BLAKE3 root digest of `payload`.
    pub blake3_hash: [u8; 32],
    /// Commitment `BLAKE3("AEGIS_PURGE_COMMIT_V1" || purge_secret)` authorizing cryptographic destruction.
    pub purge_commit: [u8; 32],
    /// Strict Unix timestamp after which the relay zeroizes and unlinks this shard.
    pub ttl_expiry_unix: u64,
    /// One-time ephemeral Ed25519 public key (unlinkable to persistent user identity).
    pub ephemeral_pub: [u8; 32],
    /// Signature by `ephemeral_pub` over shard header & `blake3_hash`.
    pub ephemeral_sig: Vec<u8>,
    /// Erasure-coded shard bytes (zeroized by relay before deletion).
    pub payload: Vec<u8>,
}

impl EncryptedShard {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        out.extend_from_slice(b"AEGIS_SHARD_UPLOAD_V1");
        out.extend_from_slice(&self.session_id.0);
        out.extend_from_slice(&self.mailbox_id.0);
        out.extend_from_slice(&(self.shard_index as u32).to_be_bytes());
        out.extend_from_slice(&(self.data_shards as u32).to_be_bytes());
        out.extend_from_slice(&(self.parity_shards as u32).to_be_bytes());
        out.extend_from_slice(&self.original_payload_len.to_be_bytes());
        out.extend_from_slice(&self.blake3_hash);
        out.extend_from_slice(&self.purge_commit);
        out.extend_from_slice(&self.ttl_expiry_unix.to_be_bytes());
        out
    }
}

/// Preimage token sent by receiver after reconstruction to immediately zeroize & purge relay shards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PurgeToken {
    pub mailbox_id: MailboxId,
    pub session_id: SessionId,
    pub purge_secret: [u8; 32],
}

/// State-channel cumulative bandwidth micro-check signed per MiB / shard for blind relays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthVoucher {
    pub session_id: SessionId,
    pub relay_id: [u8; 32],
    pub relay_evm_addr: [u8; 20],
    pub cumulative_bytes: u64,
    pub cumulative_reward: u128,
    pub voucher_nonce: u64,
    pub expiry: u64,
    pub payer_pubkey: [u8; 32],
    pub payer_evm_addr: [u8; 20],
    /// Ed25519 signature over `signing_bytes()` (for BFT-DAG ledger & P2P relay verification).
    pub signature: Vec<u8>,
    /// 65-byte secp256k1 ECDSA signature (r || s || v) over `evm_signing_digest()` for `AegisEscrowFairSwap.sol`.
    pub evm_signature: Vec<u8>,
}

impl BandwidthVoucher {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(180);
        buf.extend_from_slice(domain::VOUCHER_SIGN_PREFIX);
        buf.extend_from_slice(&self.session_id.0);
        buf.extend_from_slice(&self.relay_id);
        buf.extend_from_slice(&self.relay_evm_addr);
        buf.extend_from_slice(&self.cumulative_bytes.to_be_bytes());
        buf.extend_from_slice(&self.cumulative_reward.to_be_bytes());
        buf.extend_from_slice(&self.voucher_nonce.to_be_bytes());
        buf.extend_from_slice(&self.expiry.to_be_bytes());
        buf.extend_from_slice(&self.payer_pubkey);
        buf
    }

    /// EIP-191 personal_sign digest matching Solidity `redeemRelayVouchersBatch`.
    pub fn evm_signing_digest(&self, contract_address: [u8; 20], chain_id: u64) -> [u8; 32] {
        let mut inner = Keccak256::new();
        inner.update(domain::VOUCHER_SIGN_PREFIX);
        inner.update(chain_id.to_be_bytes());
        inner.update(contract_address);
        inner.update(self.session_id.0);
        inner.update(self.relay_evm_addr);
        inner.update(self.cumulative_bytes.to_be_bytes());
        inner.update(self.cumulative_reward.to_be_bytes());
        inner.update(self.voucher_nonce.to_be_bytes());
        inner.update(self.expiry.to_be_bytes());
        let struct_hash: [u8; 32] = inner.finalize().into();

        let mut eth = Keccak256::new();
        eth.update(b"\x19Ethereum Signed Message:\n32");
        eth.update(struct_hash);
        eth.finalize().into()
    }
}

/// Transit delivery routing mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryMode {
    DirectQuic,
    BlindRelaySwarm(ErasureCodingConfig),
    Auto(ErasureCodingConfig),
}

/// Length-prefixed binary wire protocol frames carried over QUIC streams (`aegis-net`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMessage {
    Handshake {
        protocol_version: u16,
        node_id: NodeId,
        public_bundle: PublicKeyBundle,
        capabilities: Vec<String>,
    },
    TransferOffer {
        manifest: Box<TransferManifest>,
        delivery_mode: DeliveryMode,
    },
    TransferAccept {
        session_id: SessionId,
        /// Missing chunk indices (enables seamless BitVec resume after disconnect or peer ban).
        missing_chunks: Vec<u64>,
    },
    ChunkRequest {
        session_id: SessionId,
        start_chunk_idx: u64,
        count: u32,
    },
    VerifiedChunkFrame {
        session_id: SessionId,
        chunk_idx: u64,
        ciphertext: Vec<u8>,
        /// Keccak256 sibling path against `manifest.r_enc`.
        merkle_sibling_path: Vec<[u8; 32]>,
        /// BLAKE3 sibling path against `manifest.r_blake3_enc`.
        blake3_sibling_path: Vec<[u8; 32]>,
    },
    BandwidthVoucherAck {
        voucher: BandwidthVoucher,
    },
    PreReceiptSigned {
        session_id: SessionId,
        receiver_pub: [u8; 32],
        receiver_sig: Vec<u8>,
        evm_receiver_sig: Vec<u8>,
    },
    KeyRevealFrame {
        session_id: SessionId,
        k_file: [u8; 32],
    },
    ErrorFrame {
        session_id: Option<SessionId>,
        code: u16,
        message: String,
    },
}

/// Canonical Pre-Receipt signing message: `"AEGIS_PRE_RECEIPT" || session_id || r_enc`.
pub fn pre_receipt_signing_bytes(session_id: &SessionId, r_enc: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain::PRE_RECEIPT_PREFIX.len() + 64);
    v.extend_from_slice(domain::PRE_RECEIPT_PREFIX);
    v.extend_from_slice(&session_id.0);
    v.extend_from_slice(r_enc);
    v
}

/// Canonical EVM Pre-Receipt EIP-191 digest.
pub fn pre_receipt_evm_digest(
    session_id: &SessionId,
    r_enc: &[u8; 32],
    contract_address: [u8; 20],
    chain_id: u64,
) -> [u8; 32] {
    let mut inner = Keccak256::new();
    inner.update(domain::PRE_RECEIPT_PREFIX);
    inner.update(chain_id.to_be_bytes());
    inner.update(contract_address);
    inner.update(session_id.0);
    inner.update(r_enc);
    let h: [u8; 32] = inner.finalize().into();

    let mut eth = Keccak256::new();
    eth.update(b"\x19Ethereum Signed Message:\n32");
    eth.update(h);
    eth.finalize().into()
}

/// Atomic FairSwap settlement state machine shared by `BftDagLedger` (Mode A) and `AegisEscrowFairSwap.sol` (Mode B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferSettlementStatus {
    Committed,
    PreReceiptSubmitted,
    KeyRevealed,
    Finalized,
    DisputedSlashed,
    ExpiredRefunded,
}

/// Input arguments to anchor a zero-knowledge transfer commitment and escrow on the settlement ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCommitmentInput {
    pub session_id: SessionId,
    pub c_transfer: [u8; 32],
    pub r_enc: [u8; 32],
    pub r_plain: [u8; 32],
    pub k_commit: [u8; 32],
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
}

/// Auditable settlement record queried from the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRecord {
    pub session_id: SessionId,
    pub status: TransferSettlementStatus,
    pub c_transfer: [u8; 32],
    pub r_enc: [u8; 32],
    pub r_plain: [u8; 32],
    pub k_commit: [u8; 32],
    pub total_chunks: u64,
    pub sender_pub: [u8; 32],
    pub receiver_pub: [u8; 32],
    pub sender_evm_addr: [u8; 20],
    pub receiver_evm_addr: [u8; 20],
    pub escrow_payment: u128,
    pub sender_collateral: u128,
    pub voucher_pool_remaining: u128,
    pub t_receipt_deadline: u64,
    pub t_reveal_deadline: u64,
    pub t_dispute_window_secs: u64,
    pub key_revealed_at: Option<u64>,
    pub revealed_k_file: Option<[u8; 32]>,
    pub pre_receipt_sig: Option<Vec<u8>>,
    pub dispute_fraud_chunk: Option<u64>,
    pub last_block_hash: [u8; 32],
    pub block_height: u64,
}

/// Zero-Knowledge Proof-of-Delivery certificate verifiable by third-party auditors without leaking file content, `K_file`, or `salt_256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkDeliveryProof {
    pub version: u16,
    pub session_id: SessionId,
    /// On-chain commitment `C_transfer`.
    pub c_transfer: [u8; 32],
    /// Key commitment `K_commit = Keccak256("AEGIS_KEY_COMMIT_V1" || K_file)` (and BN254 Poseidon ZK binding).
    pub k_commit: [u8; 32],
    pub r_plain: [u8; 32],
    pub r_enc: [u8; 32],
    pub sender_pub: [u8; 32],
    pub receiver_pub: [u8; 32],
    /// Receiver's Ed25519 Pre-Receipt signature proving receipt of `r_enc`.
    pub pre_receipt_sig: Vec<u8>,
    /// Compressed Arkworks Groth16 SNARK proof over BN254 proving knowledge of `(K_file, salt_256)` satisfying `C_transfer` and `K_commit`.
    pub groth16_proof_bytes: Vec<u8>,
    /// Compressed Groth16 VerifyingKey for standalone offline verification (`aegis audit verify`).
    pub groth16_vk_bytes: Vec<u8>,
    /// Serialized public field elements fed to Groth16 verifier.
    pub public_inputs_bytes: Vec<u8>,
    pub generated_at_unix: u64,
}

/// Canonical deterministic FairSwap leaf & node hashing helpers shared by `aegis-crypto`, `aegis-net`, and `aegis-ledger`
/// (exact bit-for-bit match with Solidity `AegisEscrowFairSwap.sol`).
pub fn compute_keccak_plain_leaf(chunk_idx: u64, plaintext: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update([domain::MERKLE_PLAIN_LEAF_TAG]);
    h.update(chunk_idx.to_be_bytes());
    h.update((plaintext.len() as u32).to_be_bytes());
    h.update(plaintext);
    h.finalize().into()
}

pub fn compute_keccak_enc_leaf(chunk_idx: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update([domain::MERKLE_ENC_LEAF_TAG]);
    h.update(chunk_idx.to_be_bytes());
    h.update((ciphertext.len() as u32).to_be_bytes());
    h.update(ciphertext);
    h.finalize().into()
}

pub fn compute_keccak_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update([domain::MERKLE_INTERNAL_NODE_TAG]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn compute_key_commitment(k_file: &[u8; 32]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(domain::KEY_COMMIT_PREFIX);
    h.update(k_file);
    h.finalize().into()
}

pub fn compute_purge_commitment(purge_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain::PURGE_COMMIT_PREFIX);
    h.update(purge_secret);
    *h.finalize().as_bytes()
}

/// Verifies a fixed-depth Keccak256 Merkle proof against `expected_root`.
pub fn verify_keccak_merkle_proof(proof: &MerkleProof, expected_root: &[u8; 32]) -> bool {
    if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
        return false;
    }
    let padded = proof.total_leaves.next_power_of_two();
    let expected_depth = padded.trailing_zeros() as usize;
    if proof.siblings.len() != expected_depth {
        return false;
    }
    let mut curr = proof.leaf_hash;
    for (lvl, sibling) in proof.siblings.iter().enumerate() {
        if ((proof.leaf_index >> lvl) & 1) == 0 {
            curr = compute_keccak_internal_node(&curr, sibling);
        } else {
            curr = compute_keccak_internal_node(sibling, &curr);
        }
    }
    &curr == expected_root
}

/// Deterministic FairSwap stream cipher (`Keccak256-CTR`) executable identically in Rust and EVM Solidity `disputeSingleChunkFraud`.
pub fn fairswap_transform_chunk(k_file: &[u8; 32], chunk_idx: u64, input: &[u8]) -> Vec<u8> {
    let mut sub_h = Keccak256::new();
    sub_h.update(domain::CHUNK_KEY_PREFIX);
    sub_h.update(k_file);
    sub_h.update(chunk_idx.to_be_bytes());
    let k_chunk: [u8; 32] = sub_h.finalize().into();

    let mut out = vec![0u8; input.len()];
    for (block_idx, (in_block, out_block)) in input.chunks(32).zip(out.chunks_mut(32)).enumerate() {
        let mut ks_h = Keccak256::new();
        ks_h.update(k_chunk);
        ks_h.update((block_idx as u32).to_be_bytes());
        let ks: [u8; 32] = ks_h.finalize().into();
        for i in 0..in_block.len() {
            out_block[i] = in_block[i] ^ ks[i];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fairswap_cipher_roundtrip_and_commitments() {
        let k_file = [0x42u8; 32];
        let plain = b"AegisTransit verifiable ephemeral chunk payload".repeat(200);
        let enc = fairswap_transform_chunk(&k_file, 7, &plain);
        assert_ne!(enc, plain);
        let dec = fairswap_transform_chunk(&k_file, 7, &enc);
        assert_eq!(dec, plain);

        // Different chunk index yields distinct ciphertext
        let enc_other = fairswap_transform_chunk(&k_file, 8, &plain);
        assert_ne!(enc, enc_other);
    }

    #[test]
    fn test_merkle_proof_single_and_multi_leaf() {
        let l0 = compute_keccak_plain_leaf(0, b"alpha");
        let single_proof = MerkleProof {
            leaf_index: 0,
            total_leaves: 1,
            leaf_hash: l0,
            siblings: vec![],
        };
        assert!(verify_keccak_merkle_proof(&single_proof, &l0));

        let l1 = compute_keccak_plain_leaf(1, b"beta");
        let l2 = compute_keccak_plain_leaf(2, b"gamma");
        let z = [0u8; 32];
        let n01 = compute_keccak_internal_node(&l0, &l1);
        let n23 = compute_keccak_internal_node(&l2, &z);
        let root = compute_keccak_internal_node(&n01, &n23);

        let proof_2 = MerkleProof {
            leaf_index: 2,
            total_leaves: 3,
            leaf_hash: l2,
            siblings: vec![z, n01],
        };
        assert!(verify_keccak_merkle_proof(&proof_2, &root));
    }
}
