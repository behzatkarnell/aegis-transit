//! Mode B: Ethereum / L2 JSON-RPC client for `AegisEscrowFairSwap.sol`.
//!
//! Implements [`SettlementLedger`] with manual Solidity ABI encoding/decoding,
//! Foundry artifact deployment, Anvil unlocked-account transactions, and full
//! secp256k1 EIP-155 raw transaction signing via `k256`.

use crate::bft_dag::format_custody_summary;
use crate::{
    ChainOfCustodyReport, CustodyBlockEntry, RelayPayoutEntry, SettlementLedger,
    VoucherBatchReceipt,
};
use aegis_types::{
    AegisError, AegisResult, BandwidthVoucher, SessionId, SettlementRecord, SingleChunkFraudProof,
    TransferCommitmentInput, TransferSettlementStatus,
};
use async_trait::async_trait;
use dashmap::DashMap;
use k256::ecdsa::SigningKey;
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Secp256k1 Ethereum signer supporting EIP-191 digests and EIP-155 raw transactions.
#[derive(Clone)]
pub struct EvmSigner {
    signing_key: SigningKey,
    pub address: [u8; 20],
}

impl EvmSigner {
    pub fn from_secret_bytes(secret_key: &[u8; 32]) -> AegisResult<Self> {
        let signing_key = SigningKey::from_slice(secret_key)
            .map_err(|e| AegisError::Crypto(format!("invalid secp256k1 secret key: {e}")))?;
        let encoded = signing_key.verifying_key().to_encoded_point(false);
        let hash = Keccak256::digest(&encoded.as_bytes()[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..32]);
        Ok(Self {
            signing_key,
            address,
        })
    }

    /// Signs a 32-byte EIP-191 digest returning 65 bytes (`r || s || v` with `v in {27, 28}`).
    pub fn sign_digest_65(&self, digest32: &[u8; 32]) -> AegisResult<Vec<u8>> {
        let (sig, rec_id) = self
            .signing_key
            .sign_prehash_recoverable(digest32)
            .map_err(|e| AegisError::Crypto(format!("ECDSA sign failed: {e}")))?;
        let mut out = Vec::with_capacity(65);
        out.extend_from_slice(&sig.to_bytes());
        out.push(rec_id.to_byte() + 27);
        Ok(out)
    }

    /// Signs a legacy EIP-155 transaction into raw RLP bytes for `eth_sendRawTransaction`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_legacy_eip155_tx(
        &self,
        nonce: u64,
        gas_price: u128,
        gas_limit: u64,
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
        chain_id: u64,
    ) -> AegisResult<Vec<u8>> {
        let to_bytes: &[u8] = match &to {
            Some(addr) => addr.as_slice(),
            None => &[],
        };
        let unsigned = rlp_encode_list(&[
            rlp_encode_u64(nonce),
            rlp_encode_u128(gas_price),
            rlp_encode_u64(gas_limit),
            rlp_encode_bytes(to_bytes),
            rlp_encode_u128(value),
            rlp_encode_bytes(data),
            rlp_encode_u64(chain_id),
            rlp_encode_bytes(&[]),
            rlp_encode_bytes(&[]),
        ]);
        let sighash: [u8; 32] = Keccak256::digest(&unsigned).into();
        let (sig, rec_id) = self
            .signing_key
            .sign_prehash_recoverable(&sighash)
            .map_err(|e| AegisError::Crypto(format!("EIP-155 tx sign failed: {e}")))?;
        let raw_sig = sig.to_bytes();
        let r = trim_leading_zeros(&raw_sig[..32]);
        let s = trim_leading_zeros(&raw_sig[32..64]);
        let v = chain_id
            .checked_mul(2)
            .and_then(|x| x.checked_add(35 + rec_id.to_byte() as u64))
            .ok_or_else(|| AegisError::Crypto("chain_id overflow in EIP-155 v".into()))?;

        Ok(rlp_encode_list(&[
            rlp_encode_u64(nonce),
            rlp_encode_u128(gas_price),
            rlp_encode_u64(gas_limit),
            rlp_encode_bytes(to_bytes),
            rlp_encode_u128(value),
            rlp_encode_bytes(data),
            rlp_encode_u64(v),
            rlp_encode_bytes(r),
            rlp_encode_bytes(s),
        ]))
    }
}

#[derive(Clone, Debug)]
struct LocalSessionParticipants {
    sender_pub: [u8; 32],
    receiver_pub: [u8; 32],
}

/// Real Ethereum JSON-RPC client targeting `AegisEscrowFairSwap.sol` (Mode B).
pub struct EvmLedgerClient {
    rpc_url: String,
    http: reqwest::Client,
    contract_address: [u8; 20],
    chain_id: u64,
    default_sender: [u8; 20],
    signers: RwLock<HashMap<[u8; 20], EvmSigner>>,
    session_participants: DashMap<SessionId, LocalSessionParticipants>,
    session_vouchers: DashMap<SessionId, Vec<RelayPayoutEntry>>,
    rpc_id_seq: AtomicU64,
}

impl EvmLedgerClient {
    /// Connects to an already-deployed `AegisEscrowFairSwap` contract over JSON-RPC.
    pub async fn connect(rpc_url: &str, contract_address: [u8; 20]) -> AegisResult<Self> {
        let mut builder = reqwest::Client::builder();
        if rpc_url.contains("://127.0.0.1")
            || rpc_url.contains("://localhost")
            || rpc_url.contains("://[::1]")
        {
            builder = builder.no_proxy();
        }
        let http = builder.build().unwrap_or_else(|_| reqwest::Client::new());
        let client = Self {
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            http,
            contract_address,
            chain_id: 0,
            default_sender: [0u8; 20],
            signers: RwLock::new(HashMap::new()),
            session_participants: DashMap::new(),
            session_vouchers: DashMap::new(),
            rpc_id_seq: AtomicU64::new(1),
        };
        let chain_id = client.fetch_chain_id().await?;
        let accounts = client.fetch_accounts().await.unwrap_or_default();
        let default_sender = accounts.into_iter().next().unwrap_or([0u8; 20]);
        Ok(Self {
            chain_id,
            default_sender,
            ..client
        })
    }

    /// Deploys `AegisEscrowFairSwap` directly from a Foundry compiled JSON artifact
    /// (e.g. `contracts/out/AegisEscrowFairSwap.sol/AegisEscrowFairSwap.json`).
    pub async fn deploy_from_foundry_artifact(
        rpc_url: &str,
        artifact_json_path: impl AsRef<Path>,
    ) -> AegisResult<Self> {
        Self::deploy_from_foundry_artifact_with_signer(rpc_url, artifact_json_path, None).await
    }

    /// Deploys `AegisEscrowFairSwap` from a Foundry artifact, optionally using a raw EIP-155 signer.
    pub async fn deploy_from_foundry_artifact_with_signer(
        rpc_url: &str,
        artifact_json_path: impl AsRef<Path>,
        signer: Option<EvmSigner>,
    ) -> AegisResult<Self> {
        let raw_json = std::fs::read_to_string(artifact_json_path.as_ref()).map_err(|e| {
            AegisError::Io(format!(
                "failed to read Foundry artifact {}: {e}",
                artifact_json_path.as_ref().display()
            ))
        })?;
        let parsed: Value = serde_json::from_str(&raw_json)
            .map_err(|e| AegisError::Serialization(format!("invalid Foundry JSON: {e}")))?;
        let bytecode_hex = parsed
            .pointer("/bytecode/object")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AegisError::Serialization("Foundry artifact missing bytecode.object".into())
            })?;
        let clean_hex = bytecode_hex.strip_prefix("0x").unwrap_or(bytecode_hex);
        let bytecode = hex::decode(clean_hex)
            .map_err(|e| AegisError::Serialization(format!("invalid bytecode hex: {e}")))?;

        let mut builder = reqwest::Client::builder();
        if rpc_url.contains("://127.0.0.1")
            || rpc_url.contains("://localhost")
            || rpc_url.contains("://[::1]")
        {
            builder = builder.no_proxy();
        }
        let http = builder.build().unwrap_or_else(|_| reqwest::Client::new());
        let mut client = Self {
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            http,
            contract_address: [0u8; 20],
            chain_id: 0,
            default_sender: [0u8; 20],
            signers: RwLock::new(HashMap::new()),
            session_participants: DashMap::new(),
            session_vouchers: DashMap::new(),
            rpc_id_seq: AtomicU64::new(1),
        };
        client.chain_id = client.fetch_chain_id().await?;

        let deployer = if let Some(s) = signer {
            let addr = s.address;
            client.signers.write().insert(addr, s);
            addr
        } else {
            let accounts = client.fetch_accounts().await?;
            *accounts
                .first()
                .ok_or_else(|| AegisError::Ledger("no unlocked eth_accounts on RPC node".into()))?
        };
        client.default_sender = deployer;

        let (_, receipt) = client
            .send_tx(deployer, None, 0, &bytecode, Some(4_500_000))
            .await?;
        let addr_str = receipt.contract_address.ok_or_else(|| {
            AegisError::Ledger("deployment receipt missing contractAddress".into())
        })?;
        client.contract_address = parse_address(&addr_str)?;
        Ok(client)
    }

    pub fn register_signer(&self, secret_key: &[u8; 32]) -> AegisResult<[u8; 20]> {
        let signer = EvmSigner::from_secret_bytes(secret_key)?;
        let addr = signer.address;
        self.signers.write().insert(addr, signer);
        Ok(addr)
    }

    pub fn contract_address(&self) -> [u8; 20] {
        self.contract_address
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn default_sender(&self) -> [u8; 20] {
        self.default_sender
    }

    pub async fn get_eth_balance(&self, addr: &[u8; 20]) -> AegisResult<u128> {
        let res = self
            .rpc_call("eth_getBalance", json!([fmt_address(addr), "latest"]))
            .await?;
        let hex_str = res
            .as_str()
            .ok_or_else(|| AegisError::Ledger("invalid eth_getBalance response".into()))?;
        parse_hex_u128(hex_str)
    }

    pub async fn highest_redeemed_nonce(
        &self,
        session_id: &SessionId,
        relay: &[u8; 20],
    ) -> AegisResult<u64> {
        let sel = selector("highestRedeemedNonce(bytes32,address)");
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&sel);
        data.extend_from_slice(&session_id.0);
        data.extend_from_slice(&encode_address(relay));
        let raw = self.eth_call(&data).await?;
        if raw.len() < 32 {
            return Err(AegisError::Ledger(
                "short response from highestRedeemedNonce".into(),
            ));
        }
        Ok(decode_u64_word(&raw[..32]))
    }

    pub async fn highest_redeemed_reward(
        &self,
        session_id: &SessionId,
        relay: &[u8; 20],
    ) -> AegisResult<u128> {
        let sel = selector("highestRedeemedReward(bytes32,address)");
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&sel);
        data.extend_from_slice(&session_id.0);
        data.extend_from_slice(&encode_address(relay));
        let raw = self.eth_call(&data).await?;
        if raw.len() < 32 {
            return Err(AegisError::Ledger(
                "short response from highestRedeemedReward".into(),
            ));
        }
        Ok(decode_u128_word(&raw[..32]))
    }

    pub async fn evm_increase_time_and_mine(&self, seconds: u64) -> AegisResult<()> {
        let _ = self.rpc_call("evm_increaseTime", json!([seconds])).await?;
        let _ = self.rpc_call("evm_mine", json!([])).await?;
        Ok(())
    }

    async fn fetch_chain_id(&self) -> AegisResult<u64> {
        let val = self.rpc_call("eth_chainId", json!([])).await?;
        let s = val
            .as_str()
            .ok_or_else(|| AegisError::Ledger("invalid eth_chainId".into()))?;
        parse_hex_u64(s)
    }

    async fn fetch_accounts(&self) -> AegisResult<Vec<[u8; 20]>> {
        let val = self.rpc_call("eth_accounts", json!([])).await?;
        let arr = val
            .as_array()
            .ok_or_else(|| AegisError::Ledger("invalid eth_accounts".into()))?;
        arr.iter()
            .filter_map(|v| v.as_str())
            .map(parse_address)
            .collect()
    }

    async fn rpc_call(&self, method: &str, params: Value) -> AegisResult<Value> {
        let id = self.rpc_id_seq.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let resp = self
            .http
            .post(&self.rpc_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                AegisError::Network(format!("EVM JSON-RPC {method} transport error: {e}"))
            })?;

        let body: Value = resp.json().await.map_err(|e| {
            AegisError::Serialization(format!("EVM JSON-RPC {method} parse error: {e}"))
        })?;

        if let Some(err) = body.get("error") {
            return Err(AegisError::Ledger(format!(
                "EVM RPC {method} error: {}",
                err
            )));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| AegisError::Ledger(format!("EVM RPC {method} missing result")))
    }

    async fn eth_call(&self, data: &[u8]) -> AegisResult<Vec<u8>> {
        let res = self
            .rpc_call(
                "eth_call",
                json!([{
                    "to": fmt_address(&self.contract_address),
                    "data": fmt_bytes(data)
                }, "latest"]),
            )
            .await?;
        let hex_str = res
            .as_str()
            .ok_or_else(|| AegisError::Ledger("invalid eth_call hex result".into()))?;
        let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        hex::decode(clean).map_err(|e| AegisError::Serialization(format!("eth_call decode: {e}")))
    }

    async fn send_tx(
        &self,
        from: [u8; 20],
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
        gas_override: Option<u64>,
    ) -> AegisResult<([u8; 32], TxReceipt)> {
        let signer_opt = self.signers.read().get(&from).cloned();

        let tx_hash_hex = if let Some(signer) = signer_opt {
            let nonce_val = self
                .rpc_call(
                    "eth_getTransactionCount",
                    json!([fmt_address(&from), "pending"]),
                )
                .await?;
            let nonce = parse_hex_u64(nonce_val.as_str().unwrap_or("0x0"))?;

            let gas_price_val = self.rpc_call("eth_gasPrice", json!([])).await?;
            let gas_price =
                parse_hex_u128(gas_price_val.as_str().unwrap_or("0x3b9aca00"))?.max(1_000_000_000);

            let gas_limit = match gas_override {
                Some(g) => g,
                None => self.estimate_gas_with_buffer(from, to, value, data).await?,
            };

            let raw_tx = signer.sign_legacy_eip155_tx(
                nonce,
                gas_price,
                gas_limit,
                to,
                value,
                data,
                self.chain_id,
            )?;
            let res = self
                .rpc_call("eth_sendRawTransaction", json!([fmt_bytes(&raw_tx)]))
                .await?;
            res.as_str()
                .ok_or_else(|| {
                    AegisError::Ledger("missing tx hash from eth_sendRawTransaction".into())
                })?
                .to_string()
        } else {
            let gas_limit = match gas_override {
                Some(g) => g,
                None => self.estimate_gas_with_buffer(from, to, value, data).await?,
            };
            let mut tx_obj = json!({
                "from": fmt_address(&from),
                "value": fmt_u128(value),
                "data": fmt_bytes(data),
                "gas": fmt_u64(gas_limit),
            });
            if let Some(target) = to {
                tx_obj["to"] = Value::String(fmt_address(&target));
            }
            let res = self
                .rpc_call("eth_sendTransaction", json!([tx_obj]))
                .await?;
            res.as_str()
                .ok_or_else(|| {
                    AegisError::Ledger("missing tx hash from eth_sendTransaction".into())
                })?
                .to_string()
        };

        let tx_hash = parse_bytes32(&tx_hash_hex)?;
        let receipt = self.wait_for_receipt(&tx_hash_hex).await?;
        let status_num = parse_hex_u64(&receipt.status)?;
        if status_num != 1 {
            return Err(AegisError::Ledger(format!(
                "EVM transaction {} reverted (status={})",
                tx_hash_hex, receipt.status
            )));
        }
        Ok((tx_hash, receipt))
    }

    async fn estimate_gas_with_buffer(
        &self,
        from: [u8; 20],
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
    ) -> AegisResult<u64> {
        let mut obj = json!({
            "from": fmt_address(&from),
            "value": fmt_u128(value),
            "data": fmt_bytes(data),
        });
        if let Some(target) = to {
            obj["to"] = Value::String(fmt_address(&target));
        }
        // If estimateGas fails due to revert, propagate revert right away cleanly!
        let est = self.rpc_call("eth_estimateGas", json!([obj])).await?;
        let gas = parse_hex_u64(est.as_str().unwrap_or("0x1e8480"))?;
        Ok(gas.saturating_mul(13) / 10 + 30_000)
    }

    async fn wait_for_receipt(&self, tx_hash_hex: &str) -> AegisResult<TxReceipt> {
        for _ in 0..300 {
            let res = self
                .rpc_call("eth_getTransactionReceipt", json!([tx_hash_hex]))
                .await?;
            if !res.is_null() {
                let receipt: TxReceipt = serde_json::from_value(res).map_err(|e| {
                    AegisError::Serialization(format!("decode tx receipt failed: {e}"))
                })?;
                return Ok(receipt);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Err(AegisError::Timeout(format!(
            "timed out waiting for EVM receipt {}",
            tx_hash_hex
        )))
    }

    fn resolve_sender(&self, addr: [u8; 20]) -> [u8; 20] {
        if addr == [0u8; 20] {
            self.default_sender
        } else {
            addr
        }
    }

    fn decode_transfer_response(
        &self,
        session_id: SessionId,
        raw: &[u8],
        block_height: u64,
        block_hash: [u8; 32],
    ) -> AegisResult<SettlementRecord> {
        if raw.len() < 19 * 32 {
            return Err(AegisError::Ledger(format!(
                "unexpected getTransfer ABI length {} (expected >= 608)",
                raw.len()
            )));
        }
        let word = |idx: usize| -> &[u8] { &raw[idx * 32..(idx + 1) * 32] };

        let status_u8 = word(0)[31];
        let status = match status_u8 {
            0 => {
                return Err(AegisError::Ledger(format!(
                    "session {} does not exist on EVM contract",
                    session_id
                )))
            }
            1 => TransferSettlementStatus::Committed,
            2 => TransferSettlementStatus::PreReceiptSubmitted,
            3 => TransferSettlementStatus::KeyRevealed,
            4 => TransferSettlementStatus::Finalized,
            5 => TransferSettlementStatus::DisputedSlashed,
            6 => TransferSettlementStatus::ExpiredRefunded,
            other => {
                return Err(AegisError::Ledger(format!(
                    "unknown Solidity Status enum variant {}",
                    other
                )))
            }
        };

        let mut c_transfer = [0u8; 32];
        c_transfer.copy_from_slice(word(1));
        let mut r_enc = [0u8; 32];
        r_enc.copy_from_slice(word(2));
        let mut r_plain = [0u8; 32];
        r_plain.copy_from_slice(word(3));
        let mut k_commit = [0u8; 32];
        k_commit.copy_from_slice(word(4));
        let mut k_file = [0u8; 32];
        k_file.copy_from_slice(word(5));

        let total_chunks = decode_u64_word(word(6));
        let t_receipt_deadline = decode_u64_word(word(7));
        let t_reveal_deadline = decode_u64_word(word(8));
        let t_dispute_window_secs = decode_u64_word(word(9));
        let _dispute_deadline = decode_u64_word(word(10));
        let key_revealed_at_raw = decode_u64_word(word(11));
        let dispute_fraud_chunk_raw = decode_u64_word(word(12));

        let sender_evm_addr = decode_address_word(word(13));
        let receiver_evm_addr = decode_address_word(word(14));
        let _escrow_depositor = decode_address_word(word(15));
        let escrow_payment = decode_u128_word(word(16));
        let sender_collateral = decode_u128_word(word(17));
        let voucher_pool_remaining = decode_u128_word(word(18));

        let participants = self
            .session_participants
            .get(&session_id)
            .map(|p| p.clone())
            .unwrap_or(LocalSessionParticipants {
                sender_pub: [0u8; 32],
                receiver_pub: [0u8; 32],
            });

        let key_revealed_at = if key_revealed_at_raw > 0 {
            Some(key_revealed_at_raw)
        } else {
            None
        };
        let revealed_k_file = if key_revealed_at.is_some() || k_file != [0u8; 32] {
            Some(k_file)
        } else {
            None
        };
        let dispute_fraud_chunk = if status == TransferSettlementStatus::DisputedSlashed {
            Some(dispute_fraud_chunk_raw)
        } else {
            None
        };

        Ok(SettlementRecord {
            session_id,
            status,
            c_transfer,
            r_enc,
            r_plain,
            k_commit,
            total_chunks,
            sender_pub: participants.sender_pub,
            receiver_pub: participants.receiver_pub,
            sender_evm_addr,
            receiver_evm_addr,
            escrow_payment,
            sender_collateral,
            voucher_pool_remaining,
            t_receipt_deadline,
            t_reveal_deadline,
            t_dispute_window_secs,
            key_revealed_at,
            revealed_k_file,
            pre_receipt_sig: None,
            dispute_fraud_chunk,
            last_block_hash: block_hash,
            block_height,
        })
    }

    async fn latest_block_info(&self) -> AegisResult<(u64, [u8; 32], u64)> {
        let bn_val = self.rpc_call("eth_blockNumber", json!([])).await?;
        let bn_hex = bn_val.as_str().unwrap_or("0x0");
        let block_num = parse_hex_u64(bn_hex)?;
        let blk_val = self
            .rpc_call("eth_getBlockByNumber", json!([bn_hex, false]))
            .await?;
        let hash = blk_val
            .get("hash")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        let ts = blk_val
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        Ok((block_num, hash, ts))
    }

    async fn get_transfer_with_block(
        &self,
        session_id: &SessionId,
        block_height: u64,
        block_hash: [u8; 32],
    ) -> AegisResult<SettlementRecord> {
        let sel = selector("getTransfer(bytes32)");
        let mut data = Vec::with_capacity(36);
        data.extend_from_slice(&sel);
        data.extend_from_slice(&session_id.0);
        let raw = self.eth_call(&data).await?;
        self.decode_transfer_response(*session_id, &raw, block_height, block_hash)
    }
}

#[async_trait]
impl SettlementLedger for EvmLedgerClient {
    async fn commit_transfer(
        &self,
        input: TransferCommitmentInput,
    ) -> AegisResult<SettlementRecord> {
        if input.receiver_evm_addr == [0u8; 20] {
            return Err(AegisError::Ledger(
                "receiver_evm_addr must be non-zero for Mode B EVM settlement".into(),
            ));
        }
        let sender_addr = self.resolve_sender(input.sender_evm_addr);
        if sender_addr == [0u8; 20] {
            return Err(AegisError::Ledger(
                "no sender_evm_addr or default_sender available".into(),
            ));
        }

        let calldata = encode_commit_transfer(&input);
        let total_value = input
            .escrow_payment
            .saturating_add(input.sender_collateral)
            .saturating_add(input.voucher_pool_deposit);

        let (_tx_hash, receipt) = self
            .send_tx(
                sender_addr,
                Some(self.contract_address),
                total_value,
                &calldata,
                None,
            )
            .await?;

        self.session_participants.insert(
            input.session_id,
            LocalSessionParticipants {
                sender_pub: input.sender_pub,
                receiver_pub: input.receiver_pub,
            },
        );

        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);

        self.get_transfer_with_block(&input.session_id, bh, bhash)
            .await
    }

    async fn submit_pre_receipt(
        &self,
        session_id: &SessionId,
        receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let calldata = encode_submit_pre_receipt(session_id, &receiver_sig);
        let (_tx_hash, receipt) = self
            .send_tx(
                self.default_sender,
                Some(self.contract_address),
                0,
                &calldata,
                None,
            )
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn reveal_key(
        &self,
        session_id: &SessionId,
        k_file: [u8; 32],
    ) -> AegisResult<SettlementRecord> {
        let current = self.get_transfer(session_id).await?;
        let from = self.resolve_sender(current.sender_evm_addr);
        let calldata = encode_reveal_key(session_id, &k_file);
        let (_tx_hash, receipt) = self
            .send_tx(from, Some(self.contract_address), 0, &calldata, None)
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn confirm_delivery_fast(
        &self,
        session_id: &SessionId,
        _receiver_sig: Vec<u8>,
    ) -> AegisResult<SettlementRecord> {
        let current = self.get_transfer(session_id).await?;
        let from = self.resolve_sender(current.receiver_evm_addr);
        let sel = selector("confirmDeliveryFast(bytes32)");
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(&sel);
        calldata.extend_from_slice(&session_id.0);
        let (_tx_hash, receipt) = self
            .send_tx(from, Some(self.contract_address), 0, &calldata, None)
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn dispute_delivery(
        &self,
        proof: SingleChunkFraudProof,
    ) -> AegisResult<SettlementRecord> {
        let calldata = encode_dispute_single_chunk_fraud(&proof);
        let (_tx_hash, receipt) = self
            .send_tx(
                self.default_sender,
                Some(self.contract_address),
                0,
                &calldata,
                None,
            )
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(&proof.session_id, bh, bhash)
            .await
    }

    async fn claim_timeout(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let sel = selector("claimTimeout(bytes32)");
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(&sel);
        calldata.extend_from_slice(&session_id.0);
        let (_tx_hash, receipt) = self
            .send_tx(
                self.default_sender,
                Some(self.contract_address),
                0,
                &calldata,
                None,
            )
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn finalize_delivery(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let sel = selector("finalizeDelivery(bytes32)");
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(&sel);
        calldata.extend_from_slice(&session_id.0);
        let (_tx_hash, receipt) = self
            .send_tx(
                self.default_sender,
                Some(self.contract_address),
                0,
                &calldata,
                None,
            )
            .await?;
        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn redeem_vouchers_batch(
        &self,
        vouchers: Vec<BandwidthVoucher>,
    ) -> AegisResult<VoucherBatchReceipt> {
        let mut prev_rewards = Vec::with_capacity(vouchers.len());
        for v in &vouchers {
            let prev = self
                .highest_redeemed_reward(&v.session_id, &v.relay_evm_addr)
                .await
                .unwrap_or(0);
            prev_rewards.push(prev);
        }

        let calldata = encode_redeem_relay_vouchers_batch(&vouchers);
        let (tx_hash, receipt) = self
            .send_tx(
                self.default_sender,
                Some(self.contract_address),
                0,
                &calldata,
                None,
            )
            .await?;

        let bh = receipt
            .block_number
            .as_deref()
            .and_then(|s| parse_hex_u64(s).ok())
            .unwrap_or(0);
        let bhash = receipt
            .block_hash
            .as_deref()
            .and_then(|s| parse_bytes32(s).ok())
            .unwrap_or([0u8; 32]);

        let mut payouts = Vec::with_capacity(vouchers.len());
        let mut total_payout_wei = 0u128;
        let mut running_prev: HashMap<(SessionId, [u8; 20]), u128> = HashMap::new();

        for (v, initial_prev) in vouchers.iter().zip(prev_rewards) {
            let key = (v.session_id, v.relay_evm_addr);
            let prev = *running_prev.get(&key).unwrap_or(&initial_prev);
            let delta = v.cumulative_reward.saturating_sub(prev);
            running_prev.insert(key, v.cumulative_reward);
            total_payout_wei = total_payout_wei.saturating_add(delta);

            let entry = RelayPayoutEntry {
                session_id: v.session_id,
                relay_id: v.relay_id,
                relay_evm_addr: v.relay_evm_addr,
                voucher_nonce: v.voucher_nonce,
                cumulative_reward: v.cumulative_reward,
                delta_paid: delta,
            };
            self.session_vouchers
                .entry(v.session_id)
                .or_default()
                .push(entry.clone());
            payouts.push(entry);
        }

        Ok(VoucherBatchReceipt {
            redeemed_count: payouts.len(),
            total_payout_wei,
            payouts,
            block_height: bh,
            block_hash: bhash,
            tx_hash: Some(tx_hash),
        })
    }

    async fn get_transfer(&self, session_id: &SessionId) -> AegisResult<SettlementRecord> {
        let (bh, bhash, _) = self.latest_block_info().await?;
        self.get_transfer_with_block(session_id, bh, bhash).await
    }

    async fn list_transfers(&self) -> AegisResult<Vec<SettlementRecord>> {
        let (bh, bhash, _) = self.latest_block_info().await?;
        let count_raw = self.eth_call(&selector("getSessionCount()")).await?;
        if count_raw.len() < 32 {
            return Err(AegisError::Ledger(
                "short response from getSessionCount".into(),
            ));
        }
        let count = decode_u64_word(&count_raw[..32]);
        let sel_at = selector("getSessionIdAt(uint256)");
        let mut out = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut call = Vec::with_capacity(36);
            call.extend_from_slice(&sel_at);
            call.extend_from_slice(&encode_u64(idx));
            let sid_raw = self.eth_call(&call).await?;
            if sid_raw.len() >= 32 {
                let mut sid_bytes = [0u8; 32];
                sid_bytes.copy_from_slice(&sid_raw[..32]);
                let sid = SessionId(sid_bytes);
                out.push(self.get_transfer_with_block(&sid, bh, bhash).await?);
            }
        }
        Ok(out)
    }

    async fn export_chain_of_custody(
        &self,
        session_id: &SessionId,
    ) -> AegisResult<ChainOfCustodyReport> {
        let (bh, bhash, bts) = self.latest_block_info().await?;
        let record = self.get_transfer_with_block(session_id, bh, bhash).await?;
        let block_entry = CustodyBlockEntry {
            height: bh,
            timestamp: bts,
            prev_hash: [0u8; 32],
            block_hash: bhash,
            tx_merkle_root: record.r_enc,
            state_root: record.r_plain,
            action_summary: vec![format!(
                "EVM On-Chain State {:?} @ contract {}",
                record.status,
                fmt_address(&self.contract_address)
            )],
            notary_signatures: Vec::new(),
        };
        let blocks = vec![block_entry];
        let redeemed_vouchers = self
            .session_vouchers
            .get(session_id)
            .map(|v| v.clone())
            .unwrap_or_default();
        let generated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let forensic_summary_text = format_custody_summary(
            "EvmEscrowFairSwap-ModeB",
            &record,
            true,
            1,
            1,
            &blocks,
            &redeemed_vouchers,
            generated_at_unix,
        );

        let mut report = ChainOfCustodyReport {
            version: 1,
            ledger_mode: "EvmEscrowFairSwap-ModeB".to_string(),
            session_id: *session_id,
            status: record.status,
            record,
            dag_integrity_verified: true,
            quorum_threshold: 1,
            total_notaries: 1,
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TxReceipt {
    status: String,
    contract_address: Option<String>,
    block_number: Option<String>,
    block_hash: Option<String>,
}

// -----------------------------------------------------------------------------
// Solidity ABI Encoding Helpers
// -----------------------------------------------------------------------------

fn selector(sig: &str) -> [u8; 4] {
    let hash = Keccak256::digest(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn encode_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn encode_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn encode_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr);
    w
}

fn encode_dynamic_bytes(bytes: &[u8]) -> Vec<u8> {
    let padded_len = bytes.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 + padded_len);
    out.extend_from_slice(&encode_u64(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out.resize(32 + padded_len, 0u8);
    out
}

fn encode_bytes32_array(items: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + items.len() * 32);
    out.extend_from_slice(&encode_u64(items.len() as u64));
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn decode_u64_word(word: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..32]);
    u64::from_be_bytes(buf)
}

fn decode_u128_word(word: &[u8]) -> u128 {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&word[16..32]);
    u128::from_be_bytes(buf)
}

fn decode_address_word(word: &[u8]) -> [u8; 20] {
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..32]);
    addr
}

fn encode_commit_transfer(input: &TransferCommitmentInput) -> Vec<u8> {
    let sel = selector(
        "commitTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,uint64,address,uint128,uint128,uint128,uint64,uint64,uint64)",
    );
    let mut out = Vec::with_capacity(4 + 13 * 32);
    out.extend_from_slice(&sel);
    out.extend_from_slice(&input.session_id.0);
    out.extend_from_slice(&input.c_transfer);
    out.extend_from_slice(&input.r_enc);
    out.extend_from_slice(&input.r_plain);
    out.extend_from_slice(&input.k_commit);
    out.extend_from_slice(&encode_u64(input.total_chunks));
    out.extend_from_slice(&encode_address(&input.receiver_evm_addr));
    out.extend_from_slice(&encode_u128(input.escrow_payment));
    out.extend_from_slice(&encode_u128(input.sender_collateral));
    out.extend_from_slice(&encode_u128(input.voucher_pool_deposit));
    out.extend_from_slice(&encode_u64(input.t_receipt_deadline));
    out.extend_from_slice(&encode_u64(input.t_reveal_deadline));
    out.extend_from_slice(&encode_u64(input.t_dispute_window_secs));
    out
}

fn encode_submit_pre_receipt(session_id: &SessionId, sig: &[u8]) -> Vec<u8> {
    let sel = selector("submitPreReceipt(bytes32,bytes)");
    let tail = encode_dynamic_bytes(sig);
    let mut out = Vec::with_capacity(4 + 64 + tail.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(&session_id.0);
    out.extend_from_slice(&encode_u64(64));
    out.extend_from_slice(&tail);
    out
}

fn encode_reveal_key(session_id: &SessionId, k_file: &[u8; 32]) -> Vec<u8> {
    let sel = selector("revealKey(bytes32,bytes32)");
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&sel);
    out.extend_from_slice(&session_id.0);
    out.extend_from_slice(k_file);
    out
}

fn encode_dispute_single_chunk_fraud(proof: &SingleChunkFraudProof) -> Vec<u8> {
    let sel = selector("disputeSingleChunkFraud(bytes32,uint64,bytes,bytes32[],bytes32,bytes32[])");
    let tail_cipher = encode_dynamic_bytes(&proof.ciphertext_chunk);
    let tail_enc = encode_bytes32_array(&proof.merkle_proof_enc.siblings);
    let tail_plain = encode_bytes32_array(&proof.merkle_proof_plain.siblings);

    let off_cipher = 6 * 32u64;
    let off_enc = off_cipher + tail_cipher.len() as u64;
    let off_plain = off_enc + tail_enc.len() as u64;

    let mut out =
        Vec::with_capacity(4 + 192 + tail_cipher.len() + tail_enc.len() + tail_plain.len());
    out.extend_from_slice(&sel);
    out.extend_from_slice(&proof.session_id.0);
    out.extend_from_slice(&encode_u64(proof.chunk_idx));
    out.extend_from_slice(&encode_u64(off_cipher));
    out.extend_from_slice(&encode_u64(off_enc));
    out.extend_from_slice(&proof.expected_plain_leaf_hash);
    out.extend_from_slice(&encode_u64(off_plain));
    out.extend_from_slice(&tail_cipher);
    out.extend_from_slice(&tail_enc);
    out.extend_from_slice(&tail_plain);
    out
}

fn encode_redeem_relay_vouchers_batch(vouchers: &[BandwidthVoucher]) -> Vec<u8> {
    let sel = selector(
        "redeemRelayVouchersBatch((bytes32,address,address,uint64,uint128,uint64,uint64,bytes)[])",
    );
    let mut encoded_elems: Vec<Vec<u8>> = Vec::with_capacity(vouchers.len());
    for v in vouchers {
        let sig_tail = encode_dynamic_bytes(&v.evm_signature);
        let mut elem = Vec::with_capacity(8 * 32 + sig_tail.len());
        elem.extend_from_slice(&v.session_id.0);
        elem.extend_from_slice(&encode_address(&v.relay_evm_addr));
        elem.extend_from_slice(&encode_address(&v.payer_evm_addr));
        elem.extend_from_slice(&encode_u64(v.cumulative_bytes));
        elem.extend_from_slice(&encode_u128(v.cumulative_reward));
        elem.extend_from_slice(&encode_u64(v.voucher_nonce));
        elem.extend_from_slice(&encode_u64(v.expiry));
        elem.extend_from_slice(&encode_u64(8 * 32)); // signature offset relative to start of tuple
        elem.extend_from_slice(&sig_tail);
        encoded_elems.push(elem);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&sel);
    out.extend_from_slice(&encode_u64(32)); // offset to vouchers[]
    out.extend_from_slice(&encode_u64(vouchers.len() as u64));

    let mut running_offset = (vouchers.len() as u64) * 32;
    for elem in &encoded_elems {
        out.extend_from_slice(&encode_u64(running_offset));
        running_offset += elem.len() as u64;
    }
    for elem in encoded_elems {
        out.extend_from_slice(&elem);
    }
    out
}

// -----------------------------------------------------------------------------
// Minimal RLP + Hex Helpers
// -----------------------------------------------------------------------------

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

fn rlp_encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        rlp_encode_bytes(&[])
    } else {
        let be = v.to_be_bytes();
        rlp_encode_bytes(trim_leading_zeros(&be))
    }
}

fn rlp_encode_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        rlp_encode_bytes(&[])
    } else {
        let be = v.to_be_bytes();
        rlp_encode_bytes(trim_leading_zeros(&be))
    }
}

fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return vec![bytes[0]];
    }
    let mut out = rlp_encode_len(bytes.len(), 0x80);
    out.extend_from_slice(bytes);
    out
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(|i| i.len()).sum();
    let mut out = rlp_encode_len(payload_len, 0xc0);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn rlp_encode_len(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let len_be = trim_leading_zeros(&(len as u64).to_be_bytes()).to_vec();
        let mut out = Vec::with_capacity(1 + len_be.len());
        out.push(offset + 55 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
        out
    }
}

fn fmt_address(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

fn fmt_bytes(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn fmt_u64(v: u64) -> String {
    format!("0x{:x}", v)
}

fn fmt_u128(v: u128) -> String {
    format!("0x{:x}", v)
}

fn parse_address(s: &str) -> AegisResult<[u8; 20]> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(clean)
        .map_err(|e| AegisError::Serialization(format!("invalid EVM address hex {s}: {e}")))?;
    if bytes.len() != 20 {
        return Err(AegisError::Serialization(format!(
            "expected 20-byte EVM address, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_bytes32(s: &str) -> AegisResult<[u8; 32]> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(clean)
        .map_err(|e| AegisError::Serialization(format!("invalid bytes32 hex {s}: {e}")))?;
    if bytes.len() != 32 {
        return Err(AegisError::Serialization(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_u64(s: &str) -> AegisResult<u64> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(clean, 16)
        .map_err(|e| AegisError::Serialization(format!("invalid hex u64 {s}: {e}")))
}

fn parse_hex_u128(s: &str) -> AegisResult<u128> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(clean, 16)
        .map_err(|e| AegisError::Serialization(format!("invalid hex u128 {s}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_types::{
        compute_keccak_enc_leaf, compute_keccak_internal_node, compute_keccak_plain_leaf,
        compute_key_commitment, fairswap_transform_chunk, pre_receipt_evm_digest, MerkleProof,
    };
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    enum EvmNodeGuard {
        ExternalAnvil(Child),
        EmbeddedRevm(#[allow(dead_code)] crate::revm_rpc::InProcessRevmServer),
    }

    impl Drop for EvmNodeGuard {
        fn drop(&mut self) {
            if let Self::ExternalAnvil(ref mut child) = self {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn resolve_anvil_bin() -> PathBuf {
        if let Ok(p) = std::env::var("AEGIS_ANVIL_PATH") {
            let pb = PathBuf::from(p);
            if pb.exists() {
                return pb;
            }
        }
        PathBuf::from("anvil")
    }

    fn pick_free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().unwrap().port()
    }

    async fn spawn_anvil() -> (EvmNodeGuard, String) {
        let port = pick_free_port();
        let anvil_bin = resolve_anvil_bin();
        if let Ok(child) = Command::new(&anvil_bin)
            .args([
                "--port",
                &port.to_string(),
                "--chain-id",
                "31337",
                "--silent",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let guard = EvmNodeGuard::ExternalAnvil(child);
            let url = format!("http://127.0.0.1:{}", port);

            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            for _ in 0..80 {
                if let Ok(resp) = http
                    .post(&url)
                    .json(&json!({"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}))
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        return (guard, url);
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        let revm_server = crate::revm_rpc::InProcessRevmServer::spawn()
            .await
            .expect("spawn embedded revm JSON-RPC server");
        let url = revm_server.rpc_url.clone();
        (EvmNodeGuard::EmbeddedRevm(revm_server), url)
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

    #[test]
    fn test_rlp_and_evm_signer_determinism() {
        // Anvil account #0 deterministic key
        let sk_bytes =
            hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sk_bytes);
        let signer = EvmSigner::from_secret_bytes(&arr).unwrap();
        assert_eq!(
            fmt_address(&signer.address).to_lowercase(),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        let raw_tx = signer
            .sign_legacy_eip155_tx(
                0,
                1_000_000_000,
                21_000,
                Some(signer.address),
                1,
                &[],
                31337,
            )
            .unwrap();
        assert!(!raw_tx.is_empty());
    }

    #[tokio::test]
    async fn test_live_anvil_fairswap_fraud_slashing_and_voucher_replay_guard() {
        let (_anvil, rpc_url) = spawn_anvil().await;

        let artifact_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/out/AegisEscrowFairSwap.sol/AegisEscrowFairSwap.json");
        assert!(
            artifact_path.exists(),
            "Foundry artifact missing at {} - run `forge build` / `forge test` first",
            artifact_path.display()
        );

        // Anvil deterministic accounts #0 (sender), #1 (receiver), #2 (relay)
        let sender_sk: [u8; 32] =
            hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap()
                .try_into()
                .unwrap();
        let receiver_sk: [u8; 32] =
            hex::decode("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
                .unwrap()
                .try_into()
                .unwrap();
        let relay_sk: [u8; 32] =
            hex::decode("5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a")
                .unwrap()
                .try_into()
                .unwrap();

        let sender_signer = EvmSigner::from_secret_bytes(&sender_sk).unwrap();
        let receiver_signer = EvmSigner::from_secret_bytes(&receiver_sk).unwrap();
        let relay_signer = EvmSigner::from_secret_bytes(&relay_sk).unwrap();

        // Deploy via raw EIP-155 signed transaction to test full raw tx pipeline!
        let client = EvmLedgerClient::deploy_from_foundry_artifact_with_signer(
            &rpc_url,
            &artifact_path,
            Some(sender_signer.clone()),
        )
        .await
        .unwrap();
        client.register_signer(&receiver_sk).unwrap();

        let (_, _, chain_ts) = client.latest_block_info().await.unwrap();
        let now = chain_ts.max(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );

        // Build 4 x 64 KiB chunks where chunk #2 is poisoned by malicious seller
        let k_file = [0x3Cu8; 32];
        let k_commit = compute_key_commitment(&k_file);
        let total_chunks = 4usize;
        let fraud_idx = 2u64;
        let mut p_leaves = Vec::with_capacity(total_chunks);
        let mut e_leaves = Vec::with_capacity(total_chunks);
        let mut corrupted_cipher = Vec::new();

        for i in 0..total_chunks {
            let plain: Vec<u8> = (0..65_536)
                .map(|j| ((i * 73 + j * 19 + (j >> 8)) & 0xff) as u8)
                .collect();
            p_leaves.push(compute_keccak_plain_leaf(i as u64, &plain));
            let mut enc = fairswap_transform_chunk(&k_file, i as u64, &plain);
            if i as u64 == fraud_idx {
                enc[2024] ^= 0x5A;
                corrupted_cipher = enc.clone();
            }
            e_leaves.push(compute_keccak_enc_leaf(i as u64, &enc));
        }

        let (r_plain, proof_plain) = build_merkle_tree(&p_leaves, fraud_idx);
        let (r_enc, proof_enc) = build_merkle_tree(&e_leaves, fraud_idx);

        let sid = SessionId([0xABu8; 32]);
        let escrow_wei: u128 = 1_000_000_000_000_000_000; // 1 ETH
        let collateral_wei: u128 = 500_000_000_000_000_000; // 0.5 ETH
        let voucher_pool_wei: u128 = 1_000_000_000_000_000_000; // 1 ETH

        let committed = client
            .commit_transfer(TransferCommitmentInput {
                session_id: sid,
                c_transfer: [0xCDu8; 32],
                r_enc,
                r_plain,
                k_commit,
                total_chunks: total_chunks as u64,
                sender_pub: [0x11u8; 32],
                receiver_pub: [0x22u8; 32],
                sender_evm_addr: sender_signer.address,
                receiver_evm_addr: receiver_signer.address,
                escrow_payment: escrow_wei,
                sender_collateral: collateral_wei,
                voucher_pool_deposit: voucher_pool_wei,
                t_receipt_deadline: now + 600,
                t_reveal_deadline: now + 1200,
                t_dispute_window_secs: 300,
            })
            .await
            .unwrap();
        assert_eq!(committed.status, TransferSettlementStatus::Committed);

        // Receiver signs EIP-191 Pre-Receipt and submits on-chain
        let pre_digest =
            pre_receipt_evm_digest(&sid, &r_enc, client.contract_address(), client.chain_id());
        let pre_sig = receiver_signer.sign_digest_65(&pre_digest).unwrap();
        let pre = client.submit_pre_receipt(&sid, pre_sig).await.unwrap();
        assert_eq!(pre.status, TransferSettlementStatus::PreReceiptSubmitted);

        // Sender reveals K_file
        let revealed = client.reveal_key(&sid, k_file).await.unwrap();
        assert_eq!(revealed.status, TransferSettlementStatus::KeyRevealed);
        assert_eq!(revealed.revealed_k_file, Some(k_file));

        // Buyer submits O(log N) single-leaf fraud proof against live Solidity Keccak256-CTR decryptor!
        let receiver_bal_before = client
            .get_eth_balance(&receiver_signer.address)
            .await
            .unwrap();
        let slashed = client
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

        let receiver_bal_after = client
            .get_eth_balance(&receiver_signer.address)
            .await
            .unwrap();
        assert_eq!(
            receiver_bal_after - receiver_bal_before,
            escrow_wei + collateral_wei
        );

        // Voucher batch settlement & replay guard on live EVM bytecode
        let expiry = now + 3600;
        let mut v50 = BandwidthVoucher {
            session_id: sid,
            relay_id: [0x33u8; 32],
            relay_evm_addr: relay_signer.address,
            cumulative_bytes: 50 * 65_536,
            cumulative_reward: 500_000_000_000_000_000, // 0.5 ETH
            voucher_nonce: 50,
            expiry,
            payer_pubkey: [0x11u8; 32],
            payer_evm_addr: sender_signer.address,
            signature: vec![],
            evm_signature: vec![],
        };
        let v50_digest = v50.evm_signing_digest(client.contract_address(), client.chain_id());
        v50.evm_signature = sender_signer.sign_digest_65(&v50_digest).unwrap();

        let relay_before = client.get_eth_balance(&relay_signer.address).await.unwrap();
        let v_receipt = client
            .redeem_vouchers_batch(vec![v50.clone()])
            .await
            .unwrap();
        assert_eq!(v_receipt.redeemed_count, 1);
        assert_eq!(v_receipt.total_payout_wei, 500_000_000_000_000_000);
        let relay_after = client.get_eth_balance(&relay_signer.address).await.unwrap();
        assert_eq!(relay_after - relay_before, 500_000_000_000_000_000);
        assert_eq!(
            client
                .highest_redeemed_nonce(&sid, &relay_signer.address)
                .await
                .unwrap(),
            50
        );

        // Replay voucher #50 -> MUST revert!
        assert!(client.redeem_vouchers_batch(vec![v50]).await.is_err());

        // Replay older voucher #49 -> MUST revert!
        let mut v49 = BandwidthVoucher {
            session_id: sid,
            relay_id: [0x33u8; 32],
            relay_evm_addr: relay_signer.address,
            cumulative_bytes: 49 * 65_536,
            cumulative_reward: 490_000_000_000_000_000,
            voucher_nonce: 49,
            expiry,
            payer_pubkey: [0x11u8; 32],
            payer_evm_addr: sender_signer.address,
            signature: vec![],
            evm_signature: vec![],
        };
        let v49_digest = v49.evm_signing_digest(client.contract_address(), client.chain_id());
        v49.evm_signature = sender_signer.sign_digest_65(&v49_digest).unwrap();
        assert!(client.redeem_vouchers_batch(vec![v49]).await.is_err());

        // Verify list_transfers and ChainOfCustodyReport work against live EVM
        let all = client.list_transfers().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].session_id, sid);

        let custody = client.export_chain_of_custody(&sid).await.unwrap();
        assert_eq!(custody.status, TransferSettlementStatus::DisputedSlashed);
        assert_eq!(custody.redeemed_vouchers.len(), 1);
        assert_eq!(custody.compute_digest(), custody.report_digest);
    }
}
