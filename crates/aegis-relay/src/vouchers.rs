//! Cumulative `BandwidthVoucher` verification, monotonic replay protection, and settlement draining.

use crate::storage::now_unix;
use aegis_types::{AegisError, AegisResult, BandwidthVoucher, NodeId, SessionId};
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Stateful per-`(session_id, payer_pubkey)` highest cumulative voucher ledger on a Blind Relay.
pub struct VoucherBook {
    relay_node_id: NodeId,
    relay_evm_addr: [u8; 20],
    highest: DashMap<(SessionId, [u8; 32]), BandwidthVoucher>,
}

impl VoucherBook {
    pub fn new(relay_node_id: NodeId, relay_evm_addr: [u8; 20]) -> Self {
        Self {
            relay_node_id,
            relay_evm_addr,
            highest: DashMap::new(),
        }
    }

    pub fn relay_node_id(&self) -> NodeId {
        self.relay_node_id
    }

    pub fn relay_evm_addr(&self) -> [u8; 20] {
        self.relay_evm_addr
    }

    /// Validates and records a cumulative `BandwidthVoucher`, keeping ONLY the highest nonce/reward
    /// entry per `(session_id, payer_pubkey)` and rejecting replays or downgrades.
    pub fn submit_voucher(&self, voucher: BandwidthVoucher) -> AegisResult<BandwidthVoucher> {
        if voucher.relay_id != self.relay_node_id.0 {
            return Err(AegisError::Relay(
                "voucher relay_id does not match this relay".into(),
            ));
        }
        let now = now_unix();
        if voucher.expiry < now {
            return Err(AegisError::Timeout("bandwidth voucher expired".into()));
        }
        if voucher.signature.len() != 64 {
            return Err(AegisError::Crypto(
                "invalid bandwidth voucher signature length".into(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&voucher.payer_pubkey)
            .map_err(|e| AegisError::Crypto(format!("invalid voucher payer_pubkey: {e}")))?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&voucher.signature);
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(&voucher.signing_bytes(), &sig).map_err(|e| {
            AegisError::Crypto(format!("voucher signature verification failed: {e}"))
        })?;

        let key = (voucher.session_id, voucher.payer_pubkey);
        match self.highest.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                let current = occ.get();
                if voucher.voucher_nonce <= current.voucher_nonce {
                    return Err(AegisError::Relay(format!(
                        "conflict/replay: voucher_nonce {} must be > highest {}",
                        voucher.voucher_nonce, current.voucher_nonce
                    )));
                }
                if voucher.cumulative_reward < current.cumulative_reward {
                    return Err(AegisError::Relay(format!(
                        "conflict: cumulative_reward {} cannot decrease below {}",
                        voucher.cumulative_reward, current.cumulative_reward
                    )));
                }
                occ.insert(voucher.clone());
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(voucher.clone());
            }
        }

        Ok(voucher)
    }

    /// Returns the highest voucher for a given `(session_id, payer_pubkey)` if present.
    pub fn highest_for(
        &self,
        session_id: &SessionId,
        payer_pubkey: &[u8; 32],
    ) -> Option<BandwidthVoucher> {
        self.highest
            .get(&(*session_id, *payer_pubkey))
            .map(|v| v.clone())
    }

    /// Returns snapshots of all highest cumulative vouchers held by this relay.
    pub fn highest_vouchers(&self) -> Vec<BandwidthVoucher> {
        self.highest.iter().map(|e| e.value().clone()).collect()
    }

    /// Drains and returns all settleable highest vouchers for batch on-chain settlement.
    pub fn drain_settleable_vouchers(&self) -> Vec<BandwidthVoucher> {
        let keys: Vec<(SessionId, [u8; 32])> = self.highest.iter().map(|e| *e.key()).collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some((_, v)) = self.highest.remove(&k) {
                out.push(v);
            }
        }
        out
    }
}

/// Signs a `BandwidthVoucher` with the payer's Ed25519 key.
pub fn sign_voucher_ed25519(voucher: &mut BandwidthVoucher, signing_key: &SigningKey) {
    voucher.payer_pubkey = signing_key.verifying_key().to_bytes();
    voucher.signature = signing_key
        .sign(&voucher.signing_bytes())
        .to_bytes()
        .to_vec();
}
