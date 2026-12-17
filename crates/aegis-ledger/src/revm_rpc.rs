//! Embedded in-process Ethereum JSON-RPC 2.0 node powered by `revm` (Cancun spec, Chain ID 31337).
//!
//! Enables zero-mock execution of compiled `AegisEscrowFairSwap.sol` EVM bytecode over HTTP JSON-RPC
//! (`eth_sendRawTransaction`, `eth_sendTransaction`, `eth_call`, `eth_estimateGas`, `evm_increaseTime`)
//! even on machines where external `anvil` is not installed.

use aegis_types::AegisResult;
use axum::{extract::State, routing::post, Json, Router};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use parking_lot::Mutex;
use revm::{
    db::InMemoryDB,
    primitives::{
        AccountInfo, Address, Bytes, ExecutionResult, Output, SpecId, TransactTo, KECCAK_EMPTY,
        U256,
    },
    Evm,
};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const CHAIN_ID: u64 = 31337;

struct BlockMeta {
    hash: [u8; 32],
    timestamp: u64,
}

struct RevmNodeState {
    db: InMemoryDB,
    unlocked_accounts: Vec<[u8; 20]>,
    block_number: u64,
    timestamp: u64,
    blocks: HashMap<u64, BlockMeta>,
    receipts: HashMap<String, Value>,
    tx_seq: u64,
}

/// Handle to a running embedded `revm` HTTP JSON-RPC server.
pub struct InProcessRevmServer {
    pub rpc_url: String,
    pub listen_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for InProcessRevmServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl InProcessRevmServer {
    /// Starts an embedded `revm` JSON-RPC 2.0 server on `127.0.0.1:0` with pre-funded Anvil-compatible accounts.
    pub async fn spawn() -> AegisResult<Self> {
        Self::spawn_with_extra_accounts(&[]).await
    }

    /// Starts an embedded `revm` JSON-RPC 2.0 server pre-funding default Anvil accounts plus `extra_accounts`.
    pub async fn spawn_with_extra_accounts(extra_accounts: &[[u8; 20]]) -> AegisResult<Self> {
        let mut db = InMemoryDB::default();
        let default_hex_addrs = [
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "70997970c51812dc3a010c7d01b50e0d17dc79c8",
            "3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
            "90f79bf6eb2c4f870365e785982e1f101e93b906",
        ];
        let initial_wei = U256::from(10_000u128) * U256::from(1_000_000_000_000_000_000u128);
        let mut unlocked_accounts = Vec::new();

        for h in default_hex_addrs {
            let bytes = hex::decode(h).expect("valid static hex");
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&bytes);
            unlocked_accounts.push(addr);
            db.insert_account_info(
                Address::from_slice(&addr),
                AccountInfo {
                    balance: initial_wei,
                    nonce: 0,
                    code_hash: KECCAK_EMPTY,
                    code: None,
                },
            );
        }
        for &addr in extra_accounts {
            if !unlocked_accounts.contains(&addr) {
                unlocked_accounts.push(addr);
            }
            db.insert_account_info(
                Address::from_slice(&addr),
                AccountInfo {
                    balance: initial_wei,
                    nonce: 0,
                    code_hash: KECCAK_EMPTY,
                    code: None,
                },
            );
        }

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let genesis_hash: [u8; 32] = Keccak256::digest(b"AEGIS_REVM_GENESIS").into();
        let mut blocks = HashMap::new();
        blocks.insert(
            0,
            BlockMeta {
                hash: genesis_hash,
                timestamp: now_ts,
            },
        );

        let shared = Arc::new(Mutex::new(RevmNodeState {
            db,
            unlocked_accounts,
            block_number: 0,
            timestamp: now_ts,
            blocks,
            receipts: HashMap::new(),
            tx_seq: 0,
        }));

        let app = Router::new()
            .route("/", post(handle_rpc))
            .with_state(shared);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listen_addr = listener.local_addr()?;
        let rpc_url = format!("http://{listen_addr}");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self {
            rpc_url,
            listen_addr,
            task,
        })
    }
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let padded = if clean.len() % 2 == 1 {
        format!("0{clean}")
    } else {
        clean.to_string()
    };
    hex::decode(padded).map_err(|e| format!("hex decode failed: {e}"))
}

fn parse_addr20(s: &str) -> Result<[u8; 20], String> {
    let b = parse_hex_bytes(s)?;
    if b.len() != 20 {
        return Err(format!("expected 20-byte address, got {}", b.len()));
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&b);
    Ok(a)
}

fn parse_u128_hex(s: &str) -> Result<u128, String> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(clean, 16).map_err(|e| format!("u128 hex error: {e}"))
}

fn parse_u64_hex(s: &str) -> Result<u64, String> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(clean, 16).map_err(|e| format!("u64 hex error: {e}"))
}

/// Minimal RLP list decoder for legacy EIP-155 signed transactions.
fn rlp_decode_top_list(buf: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if buf.is_empty() {
        return Err("empty RLP".into());
    }
    let b0 = buf[0];
    let (payload_start, payload_len) = if (0xc0..=0xf7).contains(&b0) {
        (1usize, (b0 - 0xc0) as usize)
    } else if b0 > 0xf7 {
        let len_len = (b0 - 0xf7) as usize;
        if buf.len() < 1 + len_len {
            return Err("truncated RLP list header".into());
        }
        let mut l = 0usize;
        for &x in &buf[1..1 + len_len] {
            l = (l << 8) | (x as usize);
        }
        (1 + len_len, l)
    } else {
        return Err("expected RLP list".into());
    };
    if buf.len() < payload_start + payload_len {
        return Err("truncated RLP list payload".into());
    }
    let mut pos = payload_start;
    let end = payload_start + payload_len;
    let mut items = Vec::new();
    while pos < end {
        let tag = buf[pos];
        if tag < 0x80 {
            items.push(vec![tag]);
            pos += 1;
        } else if tag <= 0xb7 {
            let l = (tag - 0x80) as usize;
            if pos + 1 + l > end {
                return Err("truncated RLP item".into());
            }
            items.push(buf[pos + 1..pos + 1 + l].to_vec());
            pos += 1 + l;
        } else if tag < 0xc0 {
            let ll = (tag - 0xb7) as usize;
            if pos + 1 + ll > end {
                return Err("truncated RLP long item header".into());
            }
            let mut l = 0usize;
            for &x in &buf[pos + 1..pos + 1 + ll] {
                l = (l << 8) | (x as usize);
            }
            if pos + 1 + ll + l > end {
                return Err("truncated RLP long item".into());
            }
            items.push(buf[pos + 1 + ll..pos + 1 + ll + l].to_vec());
            pos += 1 + ll + l;
        } else {
            return Err("nested RLP list unsupported in legacy tx".into());
        }
    }
    Ok(items)
}

fn rlp_encode_bytes_item(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let mut len_be = Vec::new();
        let mut tmp = data.len();
        while tmp > 0 {
            len_be.push((tmp & 0xff) as u8);
            tmp >>= 8;
        }
        len_be.reverse();
        let mut out = Vec::with_capacity(1 + len_be.len() + data.len());
        out.push(0xb7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
        out.extend_from_slice(data);
        out
    }
}

fn rlp_encode_u64_item(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    rlp_encode_bytes_item(&be[first..])
}

fn rlp_encode_list_items(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    if total <= 55 {
        out.push(0xc0 + total as u8);
    } else {
        let mut len_be = Vec::new();
        let mut tmp = total;
        while tmp > 0 {
            len_be.push((tmp & 0xff) as u8);
            tmp >>= 8;
        }
        len_be.reverse();
        out.push(0xf7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
    }
    for it in items {
        out.extend_from_slice(it);
    }
    out
}

fn bytes_to_u128(b: &[u8]) -> u128 {
    let mut acc = 0u128;
    for &x in b {
        acc = (acc << 8) | (x as u128);
    }
    acc
}

fn bytes_to_u64(b: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &x in b {
        acc = (acc << 8) | (x as u64);
    }
    acc
}

struct DecodedTx {
    from: [u8; 20],
    to: Option<[u8; 20]>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
    gas_price: u128,
}

fn decode_legacy_eip155_raw_tx(raw: &[u8]) -> Result<DecodedTx, String> {
    let items = rlp_decode_top_list(raw)?;
    if items.len() != 9 {
        return Err(format!(
            "expected 9 RLP fields in legacy tx, got {}",
            items.len()
        ));
    }
    let _nonce = bytes_to_u64(&items[0]);
    let gas_price = bytes_to_u128(&items[1]);
    let gas_limit = bytes_to_u64(&items[2]);
    let to = if items[3].is_empty() {
        None
    } else if items[3].len() == 20 {
        let mut a = [0u8; 20];
        a.copy_from_slice(&items[3]);
        Some(a)
    } else {
        return Err("invalid `to` length in legacy tx".into());
    };
    let value = bytes_to_u128(&items[4]);
    let data = items[5].clone();
    let v = bytes_to_u64(&items[6]);
    if items[7].len() > 32 || items[8].len() > 32 {
        return Err("invalid r/s length".into());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes[32 - items[7].len()..32].copy_from_slice(&items[7]);
    sig_bytes[64 - items[8].len()..64].copy_from_slice(&items[8]);

    let (rec_byte, unsigned_rlp) = if v >= 35 {
        let chain_id = (v - 35) / 2;
        let recid = ((v - 35) % 2) as u8;
        let unsigned = rlp_encode_list_items(&[
            rlp_encode_bytes_item(&items[0]),
            rlp_encode_bytes_item(&items[1]),
            rlp_encode_bytes_item(&items[2]),
            rlp_encode_bytes_item(&items[3]),
            rlp_encode_bytes_item(&items[4]),
            rlp_encode_bytes_item(&items[5]),
            rlp_encode_u64_item(chain_id),
            rlp_encode_bytes_item(&[]),
            rlp_encode_bytes_item(&[]),
        ]);
        (recid, unsigned)
    } else if v == 27 || v == 28 {
        let unsigned = rlp_encode_list_items(&[
            rlp_encode_bytes_item(&items[0]),
            rlp_encode_bytes_item(&items[1]),
            rlp_encode_bytes_item(&items[2]),
            rlp_encode_bytes_item(&items[3]),
            rlp_encode_bytes_item(&items[4]),
            rlp_encode_bytes_item(&items[5]),
        ]);
        ((v - 27) as u8, unsigned)
    } else {
        return Err(format!("invalid EIP-155 v={v}"));
    };

    let sighash: [u8; 32] = Keccak256::digest(&unsigned_rlp).into();
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| format!("bad ECDSA sig: {e}"))?;
    let recid = RecoveryId::from_byte(rec_byte).ok_or_else(|| "bad recovery id".to_string())?;
    let vk = VerifyingKey::recover_from_prehash(&sighash, &sig, recid)
        .map_err(|e| format!("ECDSA recover failed: {e}"))?;
    let uncompressed = vk.to_encoded_point(false);
    let addr_hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    let mut from = [0u8; 20];
    from.copy_from_slice(&addr_hash[12..32]);

    Ok(DecodedTx {
        from,
        to,
        value,
        data,
        gas_limit,
        gas_price,
    })
}

fn ensure_funded_if_new(db: &mut InMemoryDB, addr: &[u8; 20], min_needed: u128) {
    let a = Address::from_slice(addr);
    let existing = db.accounts.get(&a).cloned();
    if existing.is_none() {
        let fund = U256::from(min_needed.max(1_000_000_000_000_000_000_000u128));
        db.insert_account_info(
            a,
            AccountInfo {
                balance: fund,
                nonce: 0,
                code_hash: KECCAK_EMPTY,
                code: None,
            },
        );
    }
}

fn execute_tx_commit(st: &mut RevmNodeState, tx: DecodedTx) -> Result<String, String> {
    let needed = tx
        .value
        .saturating_add((tx.gas_limit as u128).saturating_mul(tx.gas_price));
    ensure_funded_if_new(&mut st.db, &tx.from, needed.saturating_mul(2));

    let next_block = st.block_number + 1;
    let block_ts = st.timestamp + 1;
    let gas_limit = tx.gas_limit.max(21_000);

    let exec_res = {
        let mut evm = Evm::builder()
            .with_db(&mut st.db)
            .with_spec_id(SpecId::CANCUN)
            .modify_cfg_env(|cfg| {
                cfg.chain_id = CHAIN_ID;
            })
            .modify_block_env(|blk| {
                blk.number = U256::from(next_block);
                blk.timestamp = U256::from(block_ts);
                blk.gas_limit = U256::from(30_000_000u64);
            })
            .modify_tx_env(|tenv| {
                tenv.caller = Address::from_slice(&tx.from);
                tenv.transact_to = match tx.to {
                    Some(target) => TransactTo::Call(Address::from_slice(&target)),
                    None => TransactTo::Create,
                };
                tenv.value = U256::from(tx.value);
                tenv.data = Bytes::from(tx.data);
                tenv.gas_limit = gas_limit;
                tenv.gas_price = U256::from(tx.gas_price);
                tenv.nonce = None;
            })
            .build();
        evm.transact_commit()
            .map_err(|e| format!("revm execution error: {e:?}"))?
    };

    st.tx_seq += 1;
    st.block_number = next_block;
    st.timestamp = block_ts;

    let mut h_tx = Keccak256::new();
    h_tx.update(b"AEGIS_REVM_TX");
    h_tx.update(st.tx_seq.to_be_bytes());
    h_tx.update(next_block.to_be_bytes());
    let tx_hash: [u8; 32] = h_tx.finalize().into();
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));

    let mut h_blk = Keccak256::new();
    h_blk.update(b"AEGIS_REVM_BLK");
    h_blk.update(next_block.to_be_bytes());
    h_blk.update(tx_hash);
    let block_hash: [u8; 32] = h_blk.finalize().into();
    st.blocks.insert(
        next_block,
        BlockMeta {
            hash: block_hash,
            timestamp: block_ts,
        },
    );

    let (status_hex, gas_used, contract_addr_val) = match exec_res {
        ExecutionResult::Success {
            gas_used, output, ..
        } => {
            let c_addr = match output {
                Output::Create(_, Some(addr)) => {
                    Value::String(format!("0x{}", hex::encode(addr.as_slice())))
                }
                _ => Value::Null,
            };
            ("0x1", gas_used, c_addr)
        }
        ExecutionResult::Revert { gas_used, .. } => ("0x0", gas_used, Value::Null),
        ExecutionResult::Halt { gas_used, .. } => ("0x0", gas_used, Value::Null),
    };

    let receipt = json!({
        "transactionHash": tx_hash_hex,
        "status": status_hex,
        "blockNumber": format!("0x{:x}", next_block),
        "blockHash": format!("0x{}", hex::encode(block_hash)),
        "contractAddress": contract_addr_val,
        "gasUsed": format!("0x{:x}", gas_used),
    });
    st.receipts.insert(tx_hash_hex.clone(), receipt);
    Ok(tx_hash_hex)
}

fn simulate_call(
    st: &RevmNodeState,
    from: Option<[u8; 20]>,
    to: Option<[u8; 20]>,
    value: u128,
    data: Vec<u8>,
) -> Result<(u64, Vec<u8>), String> {
    let mut cloned_db = st.db.clone();
    let caller = from.unwrap_or_else(|| st.unlocked_accounts.first().copied().unwrap_or([0u8; 20]));
    ensure_funded_if_new(
        &mut cloned_db,
        &caller,
        value.saturating_add(10_000_000_000_000_000),
    );

    let mut evm = Evm::builder()
        .with_db(&mut cloned_db)
        .with_spec_id(SpecId::CANCUN)
        .modify_cfg_env(|cfg| {
            cfg.chain_id = CHAIN_ID;
        })
        .modify_block_env(|blk| {
            blk.number = U256::from(st.block_number);
            blk.timestamp = U256::from(st.timestamp);
            blk.gas_limit = U256::from(30_000_000u64);
        })
        .modify_tx_env(|tenv| {
            tenv.caller = Address::from_slice(&caller);
            tenv.transact_to = match to {
                Some(t) => TransactTo::Call(Address::from_slice(&t)),
                None => TransactTo::Create,
            };
            tenv.value = U256::from(value);
            tenv.data = Bytes::from(data);
            tenv.gas_limit = 20_000_000;
            tenv.gas_price = U256::ZERO;
            tenv.nonce = None;
        })
        .build();

    let res_and_state = evm
        .transact()
        .map_err(|e| format!("revm call error: {e:?}"))?;
    match res_and_state.result {
        ExecutionResult::Success {
            gas_used, output, ..
        } => {
            let bytes = match output {
                Output::Call(b) => b.to_vec(),
                Output::Create(b, _) => b.to_vec(),
            };
            Ok((gas_used, bytes))
        }
        ExecutionResult::Revert { output, .. } => Err(format!(
            "execution reverted: 0x{}",
            hex::encode(output.as_ref())
        )),
        ExecutionResult::Halt { reason, .. } => Err(format!("execution halted: {reason:?}")),
    }
}

async fn handle_rpc(
    State(shared): State<Arc<Mutex<RevmNodeState>>>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut st = shared.lock();

    let result: Result<Value, String> = match method {
        "eth_chainId" => Ok(json!(format!("0x{:x}", CHAIN_ID))),
        "eth_gasPrice" => Ok(json!("0x3b9aca00")),
        "eth_accounts" => {
            let list: Vec<String> = st
                .unlocked_accounts
                .iter()
                .map(|a| format!("0x{}", hex::encode(a)))
                .collect();
            Ok(json!(list))
        }
        "eth_blockNumber" => Ok(json!(format!("0x{:x}", st.block_number))),
        "eth_getBlockByNumber" => {
            let num = params
                .first()
                .and_then(Value::as_str)
                .and_then(|s| {
                    if s == "latest" || s == "pending" {
                        Some(st.block_number)
                    } else {
                        parse_u64_hex(s).ok()
                    }
                })
                .unwrap_or(st.block_number);
            let meta = st.blocks.get(&num);
            let hash_hex = meta
                .map(|m| format!("0x{}", hex::encode(m.hash)))
                .unwrap_or_else(|| format!("0x{}", "00".repeat(32)));
            let ts_hex = meta
                .map(|m| format!("0x{:x}", m.timestamp))
                .unwrap_or_else(|| format!("0x{:x}", st.timestamp));
            Ok(json!({
                "number": format!("0x{:x}", num),
                "hash": hash_hex,
                "timestamp": ts_hex,
            }))
        }
        "eth_getBalance" => {
            let addr_str = params.first().and_then(Value::as_str).unwrap_or("0x0");
            match parse_addr20(addr_str) {
                Ok(a) => {
                    let bal = st
                        .db
                        .accounts
                        .get(&Address::from_slice(&a))
                        .map(|acc| acc.info.balance)
                        .unwrap_or(U256::ZERO);
                    let bal_u128: u128 = bal.try_into().unwrap_or(u128::MAX);
                    Ok(json!(format!("0x{:x}", bal_u128)))
                }
                Err(e) => Err(e),
            }
        }
        "eth_getTransactionCount" => {
            let addr_str = params.first().and_then(Value::as_str).unwrap_or("0x0");
            match parse_addr20(addr_str) {
                Ok(a) => {
                    let nonce = st
                        .db
                        .accounts
                        .get(&Address::from_slice(&a))
                        .map(|acc| acc.info.nonce)
                        .unwrap_or(0);
                    Ok(json!(format!("0x{:x}", nonce)))
                }
                Err(e) => Err(e),
            }
        }
        "eth_call" => {
            let obj = params.first().cloned().unwrap_or(json!({}));
            let from = obj
                .get("from")
                .and_then(Value::as_str)
                .and_then(|s| parse_addr20(s).ok());
            let to = obj
                .get("to")
                .and_then(Value::as_str)
                .and_then(|s| parse_addr20(s).ok());
            let value = obj
                .get("value")
                .and_then(Value::as_str)
                .and_then(|s| parse_u128_hex(s).ok())
                .unwrap_or(0);
            let data = obj
                .get("data")
                .or_else(|| obj.get("input"))
                .and_then(Value::as_str)
                .and_then(|s| parse_hex_bytes(s).ok())
                .unwrap_or_default();
            simulate_call(&st, from, to, value, data)
                .map(|(_, bytes)| json!(format!("0x{}", hex::encode(bytes))))
        }
        "eth_estimateGas" => {
            let obj = params.first().cloned().unwrap_or(json!({}));
            let from = obj
                .get("from")
                .and_then(Value::as_str)
                .and_then(|s| parse_addr20(s).ok());
            let to = obj
                .get("to")
                .and_then(Value::as_str)
                .and_then(|s| parse_addr20(s).ok());
            let value = obj
                .get("value")
                .and_then(Value::as_str)
                .and_then(|s| parse_u128_hex(s).ok())
                .unwrap_or(0);
            let data = obj
                .get("data")
                .or_else(|| obj.get("input"))
                .and_then(Value::as_str)
                .and_then(|s| parse_hex_bytes(s).ok())
                .unwrap_or_default();
            simulate_call(&st, from, to, value, data)
                .map(|(gas, _)| json!(format!("0x{:x}", gas.max(21_000))))
        }
        "eth_sendTransaction" => {
            let obj = params.first().cloned().unwrap_or(json!({}));
            let from_res = obj
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing from".to_string())
                .and_then(parse_addr20);
            match from_res {
                Ok(from) => {
                    let to = obj
                        .get("to")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .and_then(|s| parse_addr20(s).ok());
                    let value = obj
                        .get("value")
                        .and_then(Value::as_str)
                        .and_then(|s| parse_u128_hex(s).ok())
                        .unwrap_or(0);
                    let data = obj
                        .get("data")
                        .or_else(|| obj.get("input"))
                        .and_then(Value::as_str)
                        .and_then(|s| parse_hex_bytes(s).ok())
                        .unwrap_or_default();
                    let gas_limit = obj
                        .get("gas")
                        .and_then(Value::as_str)
                        .and_then(|s| parse_u64_hex(s).ok())
                        .unwrap_or(8_000_000);
                    execute_tx_commit(
                        &mut st,
                        DecodedTx {
                            from,
                            to,
                            value,
                            data,
                            gas_limit,
                            gas_price: 0,
                        },
                    )
                    .map(|h| json!(h))
                }
                Err(e) => Err(e),
            }
        }
        "eth_sendRawTransaction" => {
            let raw_hex = params.first().and_then(Value::as_str).unwrap_or("");
            parse_hex_bytes(raw_hex)
                .and_then(|raw| decode_legacy_eip155_raw_tx(&raw))
                .and_then(|decoded| execute_tx_commit(&mut st, decoded))
                .map(|h| json!(h))
        }
        "eth_getTransactionReceipt" => {
            let hash = params.first().and_then(Value::as_str).unwrap_or("");
            Ok(st.receipts.get(hash).cloned().unwrap_or(Value::Null))
        }
        "evm_increaseTime" => {
            let delta = params
                .first()
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| parse_u64_hex(s).ok()))
                })
                .unwrap_or(0);
            st.timestamp = st.timestamp.saturating_add(delta);
            Ok(json!(format!("0x{:x}", st.timestamp)))
        }
        "evm_mine" => {
            let next = st.block_number + 1;
            st.block_number = next;
            st.timestamp += 1;
            let mut hb = Keccak256::new();
            hb.update(b"AEGIS_REVM_EMPTY_BLK");
            hb.update(next.to_be_bytes());
            let hash: [u8; 32] = hb.finalize().into();
            let ts = st.timestamp;
            st.blocks.insert(
                next,
                BlockMeta {
                    hash,
                    timestamp: ts,
                },
            );
            Ok(json!("0x0"))
        }
        other => Err(format!("unsupported JSON-RPC method: {other}")),
    };

    match result {
        Ok(val) => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": val,
        })),
        Err(msg) => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": msg }
        })),
    }
}
