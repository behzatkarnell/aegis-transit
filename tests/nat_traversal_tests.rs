//! Comprehensive integration tests for QUIC NAT traversal, RFC 5389 STUN probing,
//! coordinated UDP hole punching (`AEGIS_PUNCH_V1`), Blind Relay Circuit v2 E2E PQ framing,
//! RAM zeroization, and automatic multi-relay failover.

use aegis_cli::nat_cli::{
    parse_listen_or_multiaddr as cli_parse_multiaddr, prepare_receive_nat, prepare_send_nat,
    NatTraversalArg,
};
use aegis_crypto::{generate_key_profile, hybrid_decapsulate, hybrid_encapsulate};
use aegis_net::{
    decode_stun_binding_response, encode_stun_binding_request, encode_stun_binding_response,
    establish_direct_or_hole_punch, format_quic_multiaddr, parse_bootstrap_endpoint,
    parse_listen_or_multiaddr, probe_nat_status, BootstrapEndpoint, EncryptedCircuitEnvelope,
    EstablishedTransport, NatStatus, NatTraversalMode, QuicTransferNode, StunProbeServer,
    TransportPath,
};
use aegis_relay::{BlindCircuitClient, BlindRelayServer, CircuitChannel, CircuitRole};
use aegis_types::{NodeId, SessionId};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

fn random_session_id() -> SessionId {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    SessionId(b)
}

fn aead_encrypt(k_env: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let key = blake3::derive_key("aegis-test-circuit-aead", k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("cipher");
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encrypt");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

fn aead_decrypt(k_env: &[u8; 32], aad: &[u8], data: &[u8]) -> Vec<u8> {
    assert!(data.len() >= 12 + 16);
    let (nonce_bytes, ct) = data.split_at(12);
    let key = blake3::derive_key("aegis-test-circuit-aead", k_env);
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("cipher");
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .expect("decrypt")
}

#[test]
fn test_1_multiaddr_and_socket_address_parser() {
    assert_eq!(
        cli_parse_multiaddr("0.0.0.0:9001").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9001)
    );
    assert_eq!(
        parse_listen_or_multiaddr("127.0.0.1:0").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    );
    assert_eq!(
        parse_listen_or_multiaddr("[::]:9001").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9001)
    );
    assert_eq!(
        cli_parse_multiaddr("/ip4/0.0.0.0/udp/9001/quic-v1").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9001)
    );
    assert_eq!(
        parse_listen_or_multiaddr("/ip6/::1/udp/9002/quic-v1").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9002)
    );
    assert_eq!(
        parse_listen_or_multiaddr("/ip4/1.2.3.4/tcp/9001/http/p2p/12D3KooWTestPeer").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 9001)
    );

    let node_id = NodeId([0xAB; 32]);
    let formatted = format_quic_multiaddr("127.0.0.1:9001".parse().unwrap(), Some(&node_id));
    assert!(formatted.starts_with("/ip4/127.0.0.1/udp/9001/quic-v1/p2p/"));
    assert_eq!(
        parse_listen_or_multiaddr(&formatted).unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9001)
    );

    assert_eq!(
        parse_bootstrap_endpoint("/ip4/127.0.0.1/tcp/9001/http").unwrap(),
        BootstrapEndpoint::HttpRelay("http://127.0.0.1:9001".into())
    );
    assert_eq!(
        parse_bootstrap_endpoint("/ip4/127.0.0.1/udp/3478/quic-v1").unwrap(),
        BootstrapEndpoint::UdpPeer("127.0.0.1:3478".parse().unwrap())
    );

    // Invalid rejections
    assert!(parse_listen_or_multiaddr("").is_err());
    assert!(parse_listen_or_multiaddr("/ip4/::1/udp/9001/quic-v1").is_err());
    assert!(parse_listen_or_multiaddr("/ip6/127.0.0.1/udp/9001/quic-v1").is_err());
    assert!(parse_listen_or_multiaddr("/ip4/127.0.0.1/udp/99999/quic-v1").is_err());
    assert!(parse_listen_or_multiaddr("/ip4/127.0.0.1/sctp/9001").is_err());
    assert!(parse_listen_or_multiaddr("not-an-address").is_err());
}

#[tokio::test]
async fn test_2_rfc5389_stun_probe_xor_mapped_and_rtt() {
    // Verify binary RFC 5389 XOR-MAPPED-ADDRESS codec for IPv4 & IPv6
    let tx_id = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
    ];
    let req = encode_stun_binding_request(tx_id);
    assert_eq!(req.len(), 20);
    assert_eq!(&req[4..8], &0x2112_A442u32.to_be_bytes());

    let v4_addr: SocketAddr = "203.0.113.42:54321".parse().unwrap();
    let v4_resp = encode_stun_binding_response(tx_id, v4_addr);
    assert_eq!(
        decode_stun_binding_response(&v4_resp, &tx_id).unwrap(),
        v4_addr
    );

    let v6_addr: SocketAddr = "[2001:db8::1]:42424".parse().unwrap();
    let v6_resp = encode_stun_binding_response(tx_id, v6_addr);
    assert_eq!(
        decode_stun_binding_response(&v6_resp, &tx_id).unwrap(),
        v6_addr
    );

    // Mismatched transaction ID must be rejected
    assert!(decode_stun_binding_response(&v4_resp, &[0xFF; 12]).is_err());

    // Live in-process STUN probe server
    let stun_srv = StunProbeServer::start("127.0.0.1:0".parse().unwrap())
        .await
        .expect("start StunProbeServer");

    let report = probe_nat_status(
        "127.0.0.1:0".parse().unwrap(),
        &[stun_srv.local_addr()],
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(report.probes_attempted, 1);
    assert_eq!(report.probes_succeeded, 1);
    let ext = report.external_addr.expect("external_addr extracted");
    assert_eq!(ext.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(ext.port(), 0);
    assert!(report.rtt_ms.expect("rtt measured") >= 0.0);
    assert_eq!(report.status, NatStatus::DirectLoopback);
    assert_eq!(stun_srv.requests_served(), 1);

    stun_srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_3_blind_relay_circuit_v2_e2e_pq_and_zeroize_on_close() {
    let relay_prof = generate_key_profile().unwrap();
    let sender_prof = generate_key_profile().unwrap();
    let receiver_prof = generate_key_profile().unwrap();

    let relay = BlindRelayServer::start_ephemeral(
        "127.0.0.1:0".parse().unwrap(),
        32 * 1024 * 1024,
        300,
        Duration::from_millis(50),
        relay_prof,
    )
    .await
    .expect("start ephemeral relay");

    let session_id = random_session_id();
    let sender_id = sender_prof.public_bundle.node_id();
    let receiver_id = receiver_prof.public_bundle.node_id();

    // Hybrid PQ KEM (X25519 + ML-KEM-768) between sender and receiver
    let (k_env_sender, kem_ct) = hybrid_encapsulate(
        &sender_prof.public_bundle,
        &receiver_prof.public_bundle,
        &session_id,
    )
    .expect("hybrid_encapsulate");

    let secret_plaintext = b"TOP-SECRET-QUANTUM-PAYLOAD-CANNOT-BE-READ-BY-BLIND-RELAY-V2";
    let e2e_ct = aead_encrypt(&k_env_sender, &session_id.0, secret_plaintext);

    let envelope = EncryptedCircuitEnvelope::wrap_e2e_ciphertext(
        session_id,
        sender_id,
        receiver_id,
        1,
        Some(kem_ct),
        e2e_ct,
        &k_env_sender,
    )
    .expect("wrap E2E envelope");
    let opaque_wire_bytes = envelope.to_bytes().expect("serialize envelope");

    // Reserve circuit and push opaque E2E frame
    let client = BlindCircuitClient::new(relay.base_url()).unwrap();
    let reservation = client
        .reserve_circuit(
            &sender_prof,
            session_id,
            Some(receiver_id),
            Some(120),
            Some(1024 * 1024),
            None,
        )
        .await
        .expect("reserve circuit");
    assert_eq!(reservation.relay_id, relay.relay_id());
    assert_eq!(reservation.host_node_id, sender_id);
    assert_eq!(relay.state().circuits.active_circuits_count(), 1);

    let send_ack = client
        .send_frame(
            &reservation.circuit_id,
            CircuitRole::Sender,
            &sender_prof,
            1,
            opaque_wire_bytes.clone(),
        )
        .await
        .expect("send opaque frame");
    assert_eq!(send_ack.queued_for, CircuitRole::Receiver);
    assert_eq!(send_ack.buffered_frames, 1);

    // Relay inspects queued bytes in RAM: MUST NOT contain plaintext or k_env!
    let queued = relay
        .state()
        .circuits
        .inspect_queued_opaque_frames(&reservation.circuit_id, CircuitRole::Receiver)
        .expect("queued frames");
    assert_eq!(queued.len(), 1);
    assert!(
        !queued[0]
            .windows(secret_plaintext.len())
            .any(|w| w == secret_plaintext),
        "relay RAM leaked plaintext!"
    );
    assert!(
        !queued[0].windows(32).any(|w| w == k_env_sender),
        "relay RAM leaked k_env!"
    );

    // Receiver drains opaque frame, decapsulates Hybrid PQ KEM, verifies envelope MAC, and decrypts
    let recv_resp = client
        .recv_frames(&reservation.circuit_id, CircuitRole::Receiver, Some(500))
        .await
        .expect("recv frames");
    assert_eq!(recv_resp.frames.len(), 1);

    let recv_env = EncryptedCircuitEnvelope::from_bytes(&recv_resp.frames[0].opaque_frame)
        .expect("decode envelope");
    let recv_kem_ct = recv_env.kem_ciphertext.as_ref().expect("KEM ciphertext");
    let k_env_recv = hybrid_decapsulate(
        &receiver_prof,
        &sender_prof.public_bundle,
        &session_id,
        recv_kem_ct,
    )
    .expect("hybrid_decapsulate");
    assert_eq!(k_env_recv, k_env_sender);

    let ct_slice = recv_env
        .verify_and_unwrap(&session_id, &sender_id, &receiver_id, &k_env_recv)
        .expect("verify AAD MAC");
    let recovered = aead_decrypt(&k_env_recv, &session_id.0, ct_slice);
    assert_eq!(recovered.as_slice(), secret_plaintext);

    // Send another queued frame and verify close immediately zeroizes queued RAM buffers
    client
        .send_frame(
            &reservation.circuit_id,
            CircuitRole::Sender,
            &sender_prof,
            2,
            opaque_wire_bytes,
        )
        .await
        .expect("send second frame");

    let close_resp = client
        .close_circuit(&reservation.circuit_id, &sender_prof)
        .await
        .expect("close circuit");
    assert!(close_resp.closed);
    assert_eq!(close_resp.zeroized_frames, 1);
    assert!(close_resp.zeroized_bytes > 0);
    assert_eq!(relay.state().circuits.active_circuits_count(), 0);
    assert!(relay.state().circuits.total_zeroized_bytes() >= close_resp.zeroized_bytes);

    relay.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_4_nat_traversal_auto_direct_upgrade_vs_relay_fallback() {
    let sender_prof = generate_key_profile().unwrap();
    let receiver_prof = generate_key_profile().unwrap();
    let relay_prof = generate_key_profile().unwrap();

    let stun_srv = StunProbeServer::start("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let relay = BlindRelayServer::start_ephemeral(
        "127.0.0.1:0".parse().unwrap(),
        16 * 1024 * 1024,
        300,
        Duration::from_millis(50),
        relay_prof,
    )
    .await
    .unwrap();

    // Pick a closed local UDP port that will fail/timeout QUIC dial
    let dead_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    // 4A. Direct mode MUST fail cleanly without falling back to relay
    let direct_err = establish_direct_or_hole_punch(
        NatTraversalMode::Direct,
        "127.0.0.1:0".parse().unwrap(),
        &receiver_prof,
        Some(dead_addr),
        Some(sender_prof.public_bundle.node_id()),
        &[stun_srv.local_addr()],
        &[relay.base_url()],
        true,
        Duration::from_millis(350),
    )
    .await;
    assert!(
        direct_err.is_err(),
        "Direct mode must fail when peer unreachable"
    );

    // 4B. Auto mode falls back seamlessly to Blind Relay Circuit v2 when direct QUIC fails
    let (fallback_transport, fallback_telemetry) = establish_direct_or_hole_punch(
        NatTraversalMode::Auto,
        "127.0.0.1:0".parse().unwrap(),
        &receiver_prof,
        Some(dead_addr),
        Some(sender_prof.public_bundle.node_id()),
        &[stun_srv.local_addr()],
        &[relay.base_url()],
        true,
        Duration::from_millis(350),
    )
    .await
    .expect("Auto mode should fall back to Blind Relay Circuit v2");

    assert_eq!(
        fallback_telemetry.transport_path,
        TransportPath::BlindRelayCircuitV2
    );
    assert_eq!(
        fallback_telemetry.relay_endpoint.as_deref(),
        Some(relay.base_url().as_str())
    );
    assert!(matches!(
        fallback_transport,
        EstablishedTransport::RelayFallback { .. }
    ));

    // 4C. Auto mode upgrades/uses Direct/Hole-Punched QUIC when peer QuicTransferNode is reachable
    let live_sender = QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender_prof.clone())
        .await
        .unwrap();
    let (direct_transport, direct_telemetry) = establish_direct_or_hole_punch(
        NatTraversalMode::Auto,
        "127.0.0.1:0".parse().unwrap(),
        &receiver_prof,
        Some(live_sender.local_addr()),
        Some(sender_prof.public_bundle.node_id()),
        &[stun_srv.local_addr()],
        &[relay.base_url()],
        true,
        Duration::from_secs(3),
    )
    .await
    .expect("Auto mode should establish HolePunchedQuic against live peer");

    assert_eq!(
        direct_telemetry.transport_path,
        TransportPath::HolePunchedQuic
    );
    assert!(direct_telemetry.rtt_ms >= 0.0);
    assert!(direct_telemetry.relay_endpoint.is_none());
    match direct_transport {
        EstablishedTransport::Quic {
            endpoint,
            connection,
            peer_identity,
        } => {
            assert_eq!(peer_identity.node_id, sender_prof.public_bundle.node_id());
            connection.close(0u32.into(), b"done");
            endpoint.wait_idle().await;
        }
        other => panic!(
            "expected QUIC transport, got {:?}",
            std::mem::discriminant(&other)
        ),
    }

    // 4D. CLI nat_cli bootstrap multiaddr normalization & RelayOnly flag check
    let mut cli_relays = Vec::new();
    let bootstrap = vec![
        format!(
            "/ip4/{}/tcp/{}/http",
            relay.addr().ip(),
            relay.addr().port()
        ),
        format!(
            "/ip4/{}/udp/{}/quic-v1",
            stun_srv.local_addr().ip(),
            stun_srv.local_addr().port()
        ),
    ];
    let (parsed_listen, force_relay) = prepare_send_nat(
        "/ip4/127.0.0.1/udp/0/quic-v1",
        NatTraversalArg::Auto,
        &bootstrap,
        &mut cli_relays,
    )
    .await
    .unwrap();
    assert_eq!(parsed_listen.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(!force_relay);
    assert_eq!(cli_relays, vec![relay.base_url()]);

    let recv_force_relay =
        prepare_receive_nat(NatTraversalArg::RelayOnly, &bootstrap, &mut cli_relays)
            .await
            .unwrap();
    assert!(recv_force_relay);
    assert_eq!(cli_relays.len(), 1);

    live_sender.shutdown().await.unwrap();
    relay.shutdown().await.unwrap();
    stun_srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_5_circuit_relay_v2_automatic_failover_resilience() {
    let sender_prof = generate_key_profile().unwrap();
    let receiver_prof = generate_key_profile().unwrap();

    let relay_primary = BlindRelayServer::start_ephemeral(
        "127.0.0.1:0".parse().unwrap(),
        16 * 1024 * 1024,
        300,
        Duration::from_millis(50),
        generate_key_profile().unwrap(),
    )
    .await
    .unwrap();
    let relay_backup = BlindRelayServer::start_ephemeral(
        "127.0.0.1:0".parse().unwrap(),
        16 * 1024 * 1024,
        300,
        Duration::from_millis(50),
        generate_key_profile().unwrap(),
    )
    .await
    .unwrap();

    let relay_urls = vec![relay_primary.base_url(), relay_backup.base_url()];
    let session_id = random_session_id();
    let sender_id = sender_prof.public_bundle.node_id();
    let receiver_id = receiver_prof.public_bundle.node_id();

    let (k_env, kem_ct) = hybrid_encapsulate(
        &sender_prof.public_bundle,
        &receiver_prof.public_bundle,
        &session_id,
    )
    .unwrap();

    let mut sender_chan = CircuitChannel::open(
        &relay_urls,
        sender_prof.clone(),
        CircuitRole::Sender,
        session_id,
        Some(receiver_id),
        120,
        4 * 1024 * 1024,
    )
    .await
    .expect("open sender channel");
    let mut receiver_chan = CircuitChannel::open(
        &relay_urls,
        receiver_prof.clone(),
        CircuitRole::Receiver,
        session_id,
        Some(sender_id),
        120,
        4 * 1024 * 1024,
    )
    .await
    .expect("open receiver channel");

    assert_eq!(sender_chan.active_relay_url(), relay_primary.base_url());
    assert_eq!(receiver_chan.active_relay_url(), relay_primary.base_url());

    // Phase 1: Exchange frame #1 over primary relay
    let msg1 = b"frame-1-before-primary-relay-failure";
    let env1 = EncryptedCircuitEnvelope::wrap_e2e_ciphertext(
        session_id,
        sender_id,
        receiver_id,
        1,
        Some(kem_ct.clone()),
        aead_encrypt(&k_env, &session_id.0, msg1),
        &k_env,
    )
    .unwrap();
    sender_chan
        .send_opaque(env1.to_bytes().unwrap())
        .await
        .expect("send frame 1 on primary");

    let recv1 = receiver_chan
        .recv_opaque(Some(500))
        .await
        .expect("recv frame 1 on primary");
    assert_eq!(recv1.len(), 1);
    let dec_env1 = EncryptedCircuitEnvelope::from_bytes(&recv1[0].opaque_frame).unwrap();
    let k_env_r = hybrid_decapsulate(
        &receiver_prof,
        &sender_prof.public_bundle,
        &session_id,
        dec_env1.kem_ciphertext.as_ref().unwrap(),
    )
    .unwrap();
    assert_eq!(
        aead_decrypt(
            &k_env_r,
            &session_id.0,
            dec_env1
                .verify_and_unwrap(&session_id, &sender_id, &receiver_id, &k_env_r)
                .unwrap()
        )
        .as_slice(),
        msg1
    );

    // Phase 2: Kill primary relay mid-session!
    relay_primary.shutdown().await.unwrap();

    // Sender sends frame #2 -> seamlessly fails over to backup relay!
    let msg2 = b"frame-2-after-automatic-failover-to-backup-relay";
    let env2 = EncryptedCircuitEnvelope::wrap_e2e_ciphertext(
        session_id,
        sender_id,
        receiver_id,
        2,
        None,
        aead_encrypt(&k_env, &session_id.0, msg2),
        &k_env,
    )
    .unwrap();
    sender_chan
        .send_opaque(env2.to_bytes().unwrap())
        .await
        .expect("sender should fail over cleanly to backup relay");

    assert_eq!(sender_chan.active_relay_url(), relay_backup.base_url());
    assert_eq!(sender_chan.failover_events().len(), 1);

    // Receiver polls -> detects dead primary and seamlessly fails over to backup relay to drain frame #2!
    let recv2 = receiver_chan
        .recv_opaque(Some(500))
        .await
        .expect("receiver should fail over cleanly to backup relay");
    assert_eq!(recv2.len(), 1);
    assert_eq!(receiver_chan.active_relay_url(), relay_backup.base_url());
    assert_eq!(receiver_chan.failover_events().len(), 1);

    let dec_env2 = EncryptedCircuitEnvelope::from_bytes(&recv2[0].opaque_frame).unwrap();
    let pt2 = aead_decrypt(
        &k_env_r,
        &session_id.0,
        dec_env2
            .verify_and_unwrap(&session_id, &sender_id, &receiver_id, &k_env_r)
            .unwrap(),
    );
    assert_eq!(pt2.as_slice(), msg2);

    let close_res = sender_chan.close().await.expect("close backup circuit");
    assert!(close_res.closed);
    assert_eq!(relay_backup.state().circuits.active_circuits_count(), 0);

    relay_backup.shutdown().await.unwrap();
}
