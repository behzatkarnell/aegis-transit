//! Length-prefixed binary wire protocol framing over QUIC streams.

use aegis_types::{AegisError, AegisResult, WireMessage};

/// Maximum wire frame size (8 MiB) enforced before allocation to prevent DoS.
pub const MAX_FRAME_SIZE: usize = 8 * 1024 * 1024;

/// Serializes and writes a `WireMessage` framed as `u32_be(len) || bincode(msg)`.
pub async fn write_wire_frame(
    send: &mut quinn::SendStream,
    msg: &WireMessage,
) -> AegisResult<()> {
    let payload = bincode::serialize(msg)
        .map_err(|e| AegisError::Serialization(format!("wire serialize error: {e}")))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_SIZE {
        return Err(AegisError::Network(format!(
            "wire frame size {} exceeds bounds (1..={})",
            payload.len(),
            MAX_FRAME_SIZE
        )));
    }
    let len_prefix = (payload.len() as u32).to_be_bytes();
    send.write_all(&len_prefix)
        .await
        .map_err(|e| AegisError::Network(format!("wire header write failed: {e}")))?;
    send.write_all(&payload)
        .await
        .map_err(|e| AegisError::Network(format!("wire payload write failed: {e}")))?;
    Ok(())
}

/// Reads a single length-prefixed `WireMessage`. Returns `Ok(None)` on clean EOF before the next frame.
pub async fn read_wire_frame(recv: &mut quinn::RecvStream) -> AegisResult<Option<WireMessage>> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(quinn::ReadExactError::FinishedEarly(n)) => {
            return Err(AegisError::Network(format!(
                "truncated wire frame length header ({n} bytes)"
            )));
        }
        Err(quinn::ReadExactError::ReadError(e)) => {
            return Err(AegisError::Network(format!("wire header read failed: {e}")));
        }
    }

    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_SIZE {
        return Err(AegisError::Network(format!(
            "rejected wire frame length {frame_len} (max {MAX_FRAME_SIZE})"
        )));
    }

    let mut payload = vec![0u8; frame_len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| AegisError::Network(format!("wire payload read failed: {e}")))?;

    let msg: WireMessage = bincode::deserialize(&payload)
        .map_err(|e| AegisError::Serialization(format!("wire deserialize error: {e}")))?;
    Ok(Some(msg))
}
