//! CLI NAT traversal, multiaddr parsing, bootstrap resolution, and telemetry hooks for `aegis`.

use aegis_net::{
    format_quic_multiaddr, parse_bootstrap_endpoint,
    parse_listen_or_multiaddr as net_parse_listen_or_multiaddr, probe_nat_status,
    BootstrapEndpoint, ConnectionTelemetry, NatProbeReport, NatStatus, NatTraversalMode,
    TransportPath,
};
use aegis_types::AegisResult;
use clap::ValueEnum;
use std::net::SocketAddr;
use std::time::Duration;

const CLI_STUN_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// NAT traversal routing policy (`--nat-traversal`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum NatTraversalArg {
    Auto,
    Direct,
    RelayOnly,
}

impl From<NatTraversalArg> for NatTraversalMode {
    fn from(value: NatTraversalArg) -> Self {
        match value {
            NatTraversalArg::Auto => NatTraversalMode::Auto,
            NatTraversalArg::Direct => NatTraversalMode::Direct,
            NatTraversalArg::RelayOnly => NatTraversalMode::RelayOnly,
        }
    }
}

/// Parses either a standard `ip:port` socket address (`0.0.0.0:9001`, `[::]:9001`) or a multiaddr
/// such as `/ip4/0.0.0.0/udp/9001/quic-v1`, `/ip4/1.2.3.4/tcp/9001/http`, or `/ip6/::/udp/9001/quic-v1`.
pub fn parse_listen_or_multiaddr(raw: &str) -> AegisResult<SocketAddr> {
    net_parse_listen_or_multiaddr(raw)
}

fn split_bootstrap_endpoints(bootstrap: &[String]) -> AegisResult<(Vec<String>, Vec<SocketAddr>)> {
    let mut http_relays = Vec::new();
    let mut udp_stun_peers = Vec::new();
    for entry in bootstrap {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_bootstrap_endpoint(trimmed)? {
            BootstrapEndpoint::HttpRelay(url) => http_relays.push(url),
            BootstrapEndpoint::UdpPeer(addr) => udp_stun_peers.push(addr),
        }
    }
    Ok((http_relays, udp_stun_peers))
}

fn merge_unique_relays(relays: &mut Vec<String>, additions: Vec<String>) {
    for raw in relays.iter_mut() {
        *raw = raw.trim().trim_end_matches('/').to_string();
    }
    for url in additions {
        let norm = url.trim().trim_end_matches('/').to_string();
        if !norm.is_empty() && !relays.iter().any(|existing| existing == &norm) {
            relays.push(norm);
        }
    }
}

async fn evaluate_nat_policy(
    local_bind: SocketAddr,
    nat: NatTraversalArg,
    stun_servers: &[SocketAddr],
    relays: &[String],
) -> (NatProbeReport, ConnectionTelemetry, bool) {
    let probe = if nat == NatTraversalArg::RelayOnly {
        NatProbeReport {
            status: if local_bind.ip().is_loopback() {
                NatStatus::DirectLoopback
            } else {
                NatStatus::Unknown
            },
            local_addr: local_bind,
            external_addr: None,
            rtt_ms: None,
            probes_succeeded: 0,
            probes_attempted: 0,
        }
    } else {
        probe_nat_status(local_bind, stun_servers, CLI_STUN_PROBE_TIMEOUT).await
    };

    let force_relay_only = match nat {
        NatTraversalArg::RelayOnly => true,
        NatTraversalArg::Direct => false,
        NatTraversalArg::Auto => {
            probe.status == NatStatus::SymmetricOrBlockedRelayRequired && !relays.is_empty()
        }
    };

    let transport_path = if force_relay_only {
        TransportPath::BlindRelayCircuitV2
    } else if probe.status == NatStatus::ConeNatHolePunchable {
        TransportPath::HolePunchedQuic
    } else {
        TransportPath::DirectQuic
    };

    let remote_endpoint = if force_relay_only {
        relays
            .first()
            .cloned()
            .unwrap_or_else(|| "pending-circuit-relay".to_string())
    } else if let Some(ext) = probe.external_addr {
        format_quic_multiaddr(ext, None)
    } else {
        format_quic_multiaddr(local_bind, None)
    };

    let telemetry = ConnectionTelemetry {
        nat_status: probe.status,
        transport_path,
        rtt_ms: probe.rtt_ms.unwrap_or(0.0),
        local_addr: probe.local_addr,
        remote_endpoint,
        relay_endpoint: if force_relay_only {
            relays.first().cloned()
        } else {
            None
        },
    };

    (probe, telemetry, force_relay_only)
}

fn print_nat_telemetry(role_label: &str, telemetry: &ConnectionTelemetry) {
    println!(
        "[NAT/{role_label}] NAT Status: {} | Path: {} | RTT: {:.2} ms",
        telemetry.nat_status,
        telemetry.transport_path.label(),
        telemetry.rtt_ms
    );
}

/// Resolves relay NAT configuration, probes optional STUN bootstrap nodes, and reports telemetry.
pub async fn prepare_relay_nat(
    listen_raw: &str,
    nat: NatTraversalArg,
    bootstrap: &[String],
) -> AegisResult<SocketAddr> {
    let listen_addr = parse_listen_or_multiaddr(listen_raw)?;
    let (http_relays, stun_peers) = split_bootstrap_endpoints(bootstrap)?;
    let (_probe, telemetry, _force_relay) =
        evaluate_nat_policy(listen_addr, nat, &stun_peers, &http_relays).await;
    if !bootstrap.is_empty() || nat != NatTraversalArg::Auto {
        print_nat_telemetry("Relay", &telemetry);
    }
    Ok(listen_addr)
}

/// Resolves sender NAT configuration, normalizes `--bootstrap` relays into `relays`,
/// probes NAT status when bootstrap STUN endpoints are supplied, and returns `(listen_addr, force_relay_only)`.
pub async fn prepare_send_nat(
    listen_raw: &str,
    nat: NatTraversalArg,
    bootstrap: &[String],
    relays: &mut Vec<String>,
) -> AegisResult<(SocketAddr, bool)> {
    let listen_addr = parse_listen_or_multiaddr(listen_raw)?;
    let (http_relays, stun_peers) = split_bootstrap_endpoints(bootstrap)?;
    merge_unique_relays(relays, http_relays);

    let (_probe, telemetry, force_relay_only) =
        evaluate_nat_policy(listen_addr, nat, &stun_peers, relays).await;
    if !bootstrap.is_empty() || nat != NatTraversalArg::Auto {
        print_nat_telemetry("Sender", &telemetry);
    }
    Ok((listen_addr, force_relay_only))
}

/// Resolves receiver NAT configuration, normalizes `--bootstrap` relays into `relays`,
/// probes NAT status when bootstrap STUN endpoints are supplied, and returns `force_relay_only`.
pub async fn prepare_receive_nat(
    nat: NatTraversalArg,
    bootstrap: &[String],
    relays: &mut Vec<String>,
) -> AegisResult<bool> {
    let (http_relays, stun_peers) = split_bootstrap_endpoints(bootstrap)?;
    merge_unique_relays(relays, http_relays);

    let local_bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (_probe, telemetry, force_relay_only) =
        evaluate_nat_policy(local_bind, nat, &stun_peers, relays).await;
    if !bootstrap.is_empty() || nat != NatTraversalArg::Auto {
        print_nat_telemetry("Receiver", &telemetry);
    }
    Ok(force_relay_only)
}
