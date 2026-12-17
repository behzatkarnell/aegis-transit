//! Compact copy-pasteable `aegis1...` Transfer Ticket codec for frictionless Lite Mode
//! and FairSwap transfers.

use crate::{AegisError, AegisResult, MailboxId, SessionId};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Canonical Bech32-like human-readable prefix for AegisTransit transfer tickets.
pub const AEGIS_TICKET_PREFIX: &str = "aegis1";

/// Current binary schema version for [`AegisTransferTicket`].
pub const AEGIS_TICKET_VERSION: u8 = 1;

/// Compact transfer ticket carrying session rendezvous, integrity roots, and an optional
/// `ChaCha20-Poly1305` key envelope sealed under `K_env`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AegisTransferTicket {
    pub version: u8,
    pub mode: String,
    pub session_id: SessionId,
    pub mailbox_id: MailboxId,
    pub relay_endpoints: Vec<String>,
    pub direct_peers: Vec<String>,
    pub sender_ephemeral_pub: [u8; 32],
    pub total_chunks: u64,
    pub r_blake3_enc: [u8; 32],
    pub r_enc: [u8; 32],
    pub encrypted_key_envelope: Option<Vec<u8>>,
}

impl AegisTransferTicket {
    /// Encodes the ticket as `aegis1<base64url_nopad(payload || blake3(payload)[..4])>`.
    pub fn encode(&self) -> AegisResult<String> {
        if self.version != AEGIS_TICKET_VERSION {
            return Err(AegisError::Serialization(format!(
                "unsupported AegisTransferTicket version {}, expected {AEGIS_TICKET_VERSION}",
                self.version
            )));
        }
        let payload = bincode::serialize(self)
            .map_err(|e| AegisError::Serialization(format!("ticket bincode encode failed: {e}")))?;
        let checksum = blake3::hash(&payload);
        let mut framed = Vec::with_capacity(payload.len() + 4);
        framed.extend_from_slice(&payload);
        framed.extend_from_slice(&checksum.as_bytes()[..4]);
        let b64 = URL_SAFE_NO_PAD.encode(&framed);
        Ok(format!("{AEGIS_TICKET_PREFIX}{b64}"))
    }

    /// Decodes an `aegis1...` ticket string, verifying prefix, base64url, 4-byte BLAKE3 checksum,
    /// and schema version.
    pub fn decode(raw: &str) -> AegisResult<Self> {
        let trimmed = raw.trim();
        let body = trimmed.strip_prefix(AEGIS_TICKET_PREFIX).ok_or_else(|| {
            AegisError::Serialization(format!(
                "invalid AegisTransferTicket: must start with '{AEGIS_TICKET_PREFIX}'"
            ))
        })?;
        if body.is_empty() {
            return Err(AegisError::Serialization(
                "invalid AegisTransferTicket: empty payload".into(),
            ));
        }
        let decoded = URL_SAFE_NO_PAD.decode(body).map_err(|e| {
            AegisError::Serialization(format!("invalid AegisTransferTicket base64url: {e}"))
        })?;
        if decoded.len() < 5 {
            return Err(AegisError::Serialization(
                "invalid AegisTransferTicket: truncated checksum or payload".into(),
            ));
        }
        let (payload, tag) = decoded.split_at(decoded.len() - 4);
        let expected = blake3::hash(payload);
        if &expected.as_bytes()[..4] != tag {
            return Err(AegisError::IntegrityFailure {
                chunk_idx: 0,
                reason: "AegisTransferTicket 4-byte BLAKE3 checksum mismatch".into(),
            });
        }
        let ticket: Self = bincode::deserialize(payload).map_err(|e| {
            AegisError::Serialization(format!("invalid AegisTransferTicket payload: {e}"))
        })?;
        if ticket.version != AEGIS_TICKET_VERSION {
            return Err(AegisError::Serialization(format!(
                "unsupported AegisTransferTicket version {}, expected {AEGIS_TICKET_VERSION}",
                ticket.version
            )));
        }
        Ok(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ticket() -> AegisTransferTicket {
        AegisTransferTicket {
            version: AEGIS_TICKET_VERSION,
            mode: "ephemeral".into(),
            session_id: SessionId([0x11; 32]),
            mailbox_id: MailboxId([0x22; 32]),
            relay_endpoints: vec!["http://127.0.0.1:9001".into()],
            direct_peers: vec![],
            sender_ephemeral_pub: [0x33; 32],
            total_chunks: 4,
            r_blake3_enc: [0x44; 32],
            r_enc: [0x55; 32],
            encrypted_key_envelope: Some(vec![0xaa; 92]),
        }
    }

    #[test]
    fn test_ticket_roundtrip_and_tamper_rejection() {
        let t = sample_ticket();
        let encoded = t.encode().expect("encode");
        assert!(encoded.starts_with("aegis1"));
        assert!(!encoded.contains('='));

        let decoded = AegisTransferTicket::decode(&format!("  {encoded}\n")).expect("decode");
        assert_eq!(decoded, t);

        // Wrong prefix
        assert!(AegisTransferTicket::decode("aegis2abc").is_err());

        // Corrupted character -> checksum or base64 failure
        let mut chars: Vec<char> = encoded.chars().collect();
        let last = chars.len() - 2;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert!(AegisTransferTicket::decode(&tampered).is_err());
    }
}
