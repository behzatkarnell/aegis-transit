//! QUIC P2P transport, framed wire protocol, and streaming anti-poisoning engine.

pub mod discovery;
pub mod merkle;
pub mod nat;
pub mod reputation;
pub mod resume;
pub mod tls;
pub mod transfer;
pub mod wire;

pub use discovery::{
    bind_reusable_udp_socket, decode_punch_packet, encode_punch_packet, LocalRendezvousServer,
    PeerDiscoveryTable, PeerRecord, RendezvousClient, PUNCH_MAGIC, PUNCH_PACKET_LEN,
};
pub use merkle::{
    compute_blake3_enc_leaf, compute_blake3_enc_node, verify_blake3_merkle_proof,
    verify_chunk_merkle_dual, BinaryMerkleTree,
};
pub use nat::{
    build_punch_probe, decode_stun_binding_request, decode_stun_binding_response,
    encode_stun_binding_request, encode_stun_binding_response, establish_direct_or_hole_punch,
    format_quic_multiaddr, parse_bootstrap_endpoint, parse_listen_or_multiaddr, probe_nat_status,
    punch_udp_socket, stun_probe_once, BootstrapEndpoint, ConnectionTelemetry,
    EncryptedCircuitEnvelope, EstablishedTransport, NatProbeReport, NatStatus, NatTraversalMode,
    StunProbeServer, TransportPath, STUN_ATTR_MAPPED_ADDRESS, STUN_ATTR_XOR_MAPPED_ADDRESS,
    STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, STUN_HEADER_LEN, STUN_MAGIC_COOKIE,
};
pub use reputation::{
    PeerReputationBook, PeerReputationEntry, PoisonIncident, BAN_THRESHOLD, INITIAL_PEER_SCORE,
    POISON_SLASH_PENALTY, VALID_CHUNK_REWARD,
};
pub use resume::{expected_chunk_len, ChunkResumeStore};
pub use tls::{
    build_quinn_client_config, build_quinn_server_config, derive_node_id_from_ed25519,
    ensure_crypto_provider, extract_peer_identity, generate_node_cert_and_key, node_san_dns_name,
    pubkey_san_dns_name, verify_and_extract_cert_identity, P2pEd25519CertVerifier,
    VerifiedPeerCertIdentity, AEGIS_ALPN, AEGIS_DISCOVERY_SNI,
};
pub use transfer::{
    compute_receiver_tag, validate_manifest_bounds, verify_manifest_signature, HostedSession,
    PreReceiptRecord, QuicDownloadOutcome, QuicTransferNode, ERR_CHUNK_MERKLE_POISONING,
    ERR_INVALID_PRE_RECEIPT, ERR_SESSION_NOT_FOUND, VOUCHER_ACK_INTERVAL_CHUNKS,
};
pub use wire::{read_wire_frame, write_wire_frame, MAX_FRAME_SIZE};
