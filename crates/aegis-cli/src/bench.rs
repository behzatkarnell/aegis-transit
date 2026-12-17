//! End-to-end throughput and cryptographic benchmark suite (`aegis bench`).

use crate::bundle::prepare_zk_bound_transfer;
use crate::lite::{open_key_envelope, seal_key_envelope};
use aegis_crypto::{
    decrypt_and_verify_chunks, decrypt_metadata, generate_key_profile, hybrid_decapsulate,
    prepare_transfer, sign_ed25519, sign_pre_receipt, verify_manifest, Blake3StreamTree,
    KeccakMerkleTree,
};
use aegis_erasure::{
    derive_blind_mailbox_id, encode_encrypted_shards, reconstruct_encrypted_stream,
};
use aegis_ledger::{
    confirm_delivery_signing_bytes, ephemeral_ack_signing_bytes, BackendCommitInput, BftDagLedger,
    DeliveryAcknowledgment, EphemeralBackend, SettlementBackend, SettlementLedger,
};
use aegis_net::{HostedSession, QuicTransferNode};
use aegis_relay::{BlindRelayServer, RelayHandle, RelaySwarmClient};
use aegis_types::{
    AegisResult, ErasureCodingConfig, FileMetadataPlain, MailboxId, PurgeToken,
    TransferCommitmentInput, TransferSettlementStatus,
};
use aegis_zk::{generate_zk_delivery_proof, verify_zk_delivery_proof, ZkDeliveryEngine};
use anyhow::Context;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

/// Maximum serialized stream bytes per single RS(6,4) relay batch so each shard stays
/// well below `BlindRelayServer`'s 64 MiB HTTP body limit (`MAX_HTTP_BODY_BYTES`).
const MAX_RELAY_BATCH_STREAM_BYTES: usize = 120 * 1024 * 1024;

/// CLI parameters for `aegis bench`.
#[derive(Clone, Debug)]
pub struct BenchOptions {
    pub sizes: String,
    pub mode: String,
    pub output_json: Option<PathBuf>,
    pub output_md: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BenchMode {
    Ephemeral,
    FairSwap,
}

impl BenchMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::FairSwap => "fairswap",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostMetadata {
    pub os: String,
    pub arch: String,
    pub cpu_model: String,
    pub logical_cores: usize,
    pub total_ram_bytes: u64,
    pub total_ram_gib: f64,
    pub rustc_version: String,
    pub build_profile: String,
    pub timestamp_utc: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchRunResult {
    pub mode: String,
    pub transport: String,
    pub size_label: String,
    pub payload_bytes: u64,
    pub chunks_64kib: u64,
    pub elapsed_ms: f64,
    pub throughput_mb_s: f64,
    pub throughput_mib_s: f64,
    pub rss_before_mb: f64,
    pub rss_after_mb: f64,
    pub rss_delta_mb: f64,
    pub peak_process_rss_mb: f64,
    pub zk_prove_ms: Option<f64>,
    pub zk_verify_ms: Option<f64>,
    pub zk_proof_bytes: Option<usize>,
    pub purged_relays: Option<usize>,
    pub zeroized_bytes: Option<u64>,
    pub verified_bit_exact: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchReport {
    pub host: HostMetadata,
    pub zk_engine_cold_init_ms: Option<f64>,
    pub runs: Vec<BenchRunResult>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_size_spec(raw: &str) -> anyhow::Result<(String, usize)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty size entry");
    }
    let split_at = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_at);
    let value: f64 = num_part
        .trim()
        .parse()
        .with_context(|| format!("invalid numeric size in '{trimmed}'"))?;
    if !value.is_finite() || value <= 0.0 {
        anyhow::bail!("size must be > 0 in '{trimmed}'");
    }
    let unit_lower = unit_part.trim().to_ascii_lowercase();
    let multiplier: f64 = match unit_lower.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1_024.0,
        "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        _ => anyhow::bail!("unsupported size unit '{unit_part}' in '{trimmed}'"),
    };
    let bytes_f64 = (value * multiplier).round();
    if bytes_f64 > usize::MAX as f64 {
        anyhow::bail!("size '{trimmed}' exceeds addressable usize");
    }
    Ok((trimmed.to_string(), bytes_f64 as usize))
}

fn parse_sizes_list(raw: &str) -> anyhow::Result<Vec<(String, usize)>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if !p.is_empty() {
            out.push(parse_size_spec(p)?);
        }
    }
    if out.is_empty() {
        anyhow::bail!("--sizes must contain at least one valid size (e.g. 1MB,10MB)");
    }
    Ok(out)
}

fn parse_modes_list(raw: &str) -> anyhow::Result<Vec<BenchMode>> {
    let mut modes = Vec::new();
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let parsed = match token.as_str() {
            "ephemeral" | "lite" => BenchMode::Ephemeral,
            "fairswap" | "fair-swap" => BenchMode::FairSwap,
            other => {
                anyhow::bail!("unknown --mode '{other}', expected 'ephemeral' and/or 'fairswap'")
            }
        };
        if !modes.contains(&parsed) {
            modes.push(parsed);
        }
    }
    if modes.is_empty() {
        anyhow::bail!("--mode must contain at least one mode (ephemeral,fairswap)");
    }
    Ok(modes)
}

#[cfg(target_arch = "x86_64")]
fn cpuid_brand_string() -> Option<String> {
    use std::arch::x86_64::__cpuid;
    #[allow(unused_unsafe)]
    unsafe {
        let max_ext = __cpuid(0x8000_0000).eax;
        if max_ext < 0x8000_0004 {
            return None;
        }
        let mut bytes = Vec::with_capacity(48);
        for leaf in [0x8000_0002u32, 0x8000_0003, 0x8000_0004] {
            let res = __cpuid(leaf);
            bytes.extend_from_slice(&res.eax.to_le_bytes());
            bytes.extend_from_slice(&res.ebx.to_le_bytes());
            bytes.extend_from_slice(&res.ecx.to_le_bytes());
            bytes.extend_from_slice(&res.edx.to_le_bytes());
        }
        let brand = String::from_utf8_lossy(&bytes)
            .trim_matches(char::from(0))
            .trim()
            .to_string();
        if brand.is_empty() {
            None
        } else {
            Some(brand)
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid_brand_string() -> Option<String> {
    None
}

#[cfg(windows)]
mod platform_mem {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    pub fn total_ram_bytes() -> u64 {
        let mut status = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        if ok != 0 {
            status.ull_total_phys
        } else {
            0
        }
    }

    /// Returns `(current_working_set_bytes, peak_working_set_bytes)`.
    pub fn process_rss_bytes() -> (u64, u64) {
        let mut counters = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            page_fault_count: 0,
            peak_working_set_size: 0,
            working_set_size: 0,
            quota_peak_paged_pool_usage: 0,
            quota_paged_pool_usage: 0,
            quota_peak_non_paged_pool_usage: 0,
            quota_non_paged_pool_usage: 0,
            pagefile_usage: 0,
            peak_pagefile_usage: 0,
        };
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok != 0 {
            (
                counters.working_set_size as u64,
                counters.peak_working_set_size as u64,
            )
        } else {
            (0, 0)
        }
    }
}

#[cfg(not(windows))]
mod platform_mem {
    use std::process::Command;

    pub fn total_ram_bytes() -> u64 {
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            return kb.saturating_mul(1024);
                        }
                    }
                }
            }
        }
        if let Ok(out) = Command::new("sysctl").args(["-n", "hw.memsize"]).output() {
            if out.status.success() {
                if let Ok(b) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                    return b;
                }
            }
        }
        0
    }

    pub fn process_rss_bytes() -> (u64, u64) {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            let mut rss = 0u64;
            let mut hwm = 0u64;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        rss = kb.saturating_mul(1024);
                    }
                } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        hwm = kb.saturating_mul(1024);
                    }
                }
            }
            if rss > 0 || hwm > 0 {
                return (rss, hwm.max(rss));
            }
        }
        let pid = std::process::id().to_string();
        if let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output() {
            if out.status.success() {
                if let Ok(kb) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                    let bytes = kb.saturating_mul(1024);
                    return (bytes, bytes);
                }
            }
        }
        (0, 0)
    }
}

fn detect_cpu_model() -> String {
    if let Some(brand) = cpuid_brand_string() {
        return brand;
    }
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some((_, val)) = line.split_once(':') {
                if line.starts_with("model name") {
                    return val.trim().to_string();
                }
            }
        }
    }
    if let Ok(out) = Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    std::env::var("PROCESSOR_IDENTIFIER")
        .unwrap_or_else(|_| format!("{} CPU", std::env::consts::ARCH))
}

fn detect_rustc_version() -> String {
    if let Ok(out) = Command::new("rustc").arg("--version").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "rustc (not in runtime PATH)".to_string()
}

fn collect_host_metadata() -> HostMetadata {
    let total_ram_bytes = platform_mem::total_ram_bytes();
    HostMetadata {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_model: detect_cpu_model(),
        logical_cores: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        total_ram_bytes,
        total_ram_gib: total_ram_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        rustc_version: detect_rustc_version(),
        build_profile: if cfg!(debug_assertions) {
            "debug".to_string()
        } else {
            "release".to_string()
        },
        timestamp_utc: Utc::now().to_rfc3339(),
    }
}

fn derive_batch_mailbox(base_mailbox: &MailboxId, batch_idx: usize) -> MailboxId {
    if batch_idx == 0 {
        return *base_mailbox;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS_BENCH_BATCH_MB_V1");
    h.update(&base_mailbox.0);
    h.update(&(batch_idx as u64).to_be_bytes());
    MailboxId(*h.finalize().as_bytes())
}

async fn start_ephemeral_relays(
    count: usize,
    max_bytes_per_relay: u64,
) -> anyhow::Result<Vec<RelayHandle>> {
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let prof = generate_key_profile()?;
        let h = BlindRelayServer::start_ephemeral(
            "127.0.0.1:0".parse().unwrap(),
            max_bytes_per_relay,
            3600,
            Duration::from_secs(30),
            prof,
        )
        .await?;
        handles.push(h);
    }
    Ok(handles)
}

async fn run_ephemeral_bench_case(
    size_label: &str,
    payload: &[u8],
) -> anyhow::Result<BenchRunResult> {
    let sender = generate_key_profile()?;
    let receiver = generate_key_profile()?;
    let rs_cfg = ErasureCodingConfig {
        data_shards: 6,
        parity_shards: 4,
    };

    // Size per-relay capacity generously to accommodate RS(6,4) parity + serialization overhead.
    let per_relay_cap = ((payload.len() as u64) / 2).max(256 * 1024 * 1024);
    let relays = start_ephemeral_relays(10, per_relay_cap).await?;
    let relay_urls: Vec<String> = relays.iter().map(|r| r.base_url()).collect();

    let (rss_before, _) = platform_mem::process_rss_bytes();
    let t0 = Instant::now();

    let meta = FileMetadataPlain {
        filename: format!("bench-{size_label}.bin"),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl_expiry = now_unix() + 3600;
    let prepared = prepare_transfer(
        &sender,
        &receiver.public_bundle,
        payload,
        &meta,
        None,
        None,
        None,
        ttl_expiry,
        Some(rs_cfg),
        None,
    )?;
    let sid = prepared.manifest.session_id;
    let base_mailbox = derive_blind_mailbox_id(&prepared.k_env, &sid);

    let backend = EphemeralBackend::new();
    backend
        .commit(BackendCommitInput::ephemeral(
            sid,
            prepared.manifest.r_blake3_enc,
            prepared.manifest.r_enc,
            prepared.manifest.r_plain,
            prepared.manifest.k_commit,
            prepared.manifest.total_chunks,
            sender.public_bundle.ed25519_pub,
            receiver.public_bundle.ed25519_pub,
            Some(prepared.manifest.purge_commit),
        ))
        .await?;

    let key_envelope = seal_key_envelope(
        &prepared.k_env,
        &sid,
        &prepared.k_file,
        &prepared.purge_secret,
    )?;

    let serialized_stream = bincode::serialize(&prepared.encrypted_chunks)?;
    let swarm = RelaySwarmClient::new(&relay_urls)?;

    let mut batch_mailboxes = Vec::new();
    for (batch_idx, slice) in serialized_stream
        .chunks(MAX_RELAY_BATCH_STREAM_BYTES)
        .enumerate()
    {
        let mb = derive_batch_mailbox(&base_mailbox, batch_idx);
        let shards = encode_encrypted_shards(
            slice,
            rs_cfg,
            sid,
            &prepared.k_env,
            &prepared.purge_secret,
            ttl_expiry,
        )?;
        let manifest_opt = if batch_idx == 0 {
            Some(&prepared.manifest)
        } else {
            None
        };
        swarm
            .upload_distributed_ephemeral(&mb, manifest_opt, &shards)
            .await?;
        batch_mailboxes.push(mb);
    }

    // Receiver side: fetch surviving shards across the 10-relay swarm, reconstruct & verify
    let mut reconstructed_stream = Vec::with_capacity(serialized_stream.len());
    let mut fetched_manifest = None;
    for (batch_idx, mb) in batch_mailboxes.iter().enumerate() {
        let fetched = swarm.fetch_surviving_shards(mb).await?;
        if batch_idx == 0 {
            fetched_manifest = fetched.manifest;
        }
        let block = reconstruct_encrypted_stream(&fetched.shards)?;
        reconstructed_stream.extend_from_slice(&block);
    }

    let manifest = fetched_manifest
        .ok_or_else(|| anyhow::anyhow!("ephemeral relay swarm missing TransferManifest"))?;
    verify_manifest(&manifest)?;
    let encrypted_chunks: Vec<Vec<u8>> = bincode::deserialize(&reconstructed_stream)?;

    let b3_tree = Blake3StreamTree::from_enc_chunks(&encrypted_chunks)?;
    anyhow::ensure!(
        b3_tree.root() == manifest.r_blake3_enc,
        "r_blake3_enc mismatch"
    );
    let enc_tree = KeccakMerkleTree::from_enc_chunks(&encrypted_chunks)?;
    anyhow::ensure!(enc_tree.root() == manifest.r_enc, "r_enc mismatch");

    let k_env_recv = hybrid_decapsulate(
        &receiver,
        &manifest.sender_pub,
        &manifest.session_id,
        &manifest.kem_ciphertext,
    )?;
    let _dec_meta = decrypt_metadata(
        &k_env_recv,
        &manifest.session_id,
        &manifest.encrypted_metadata,
    )?;
    let (k_file_recv, purge_secret_recv) =
        open_key_envelope(&k_env_recv, &manifest.session_id, &key_envelope)?;

    let ack_msg = ephemeral_ack_signing_bytes(
        &manifest.session_id,
        &manifest.r_blake3_enc,
        &manifest.r_enc,
    );
    let ack_sig = sign_ed25519(&receiver.ed25519_seed, &ack_msg);
    backend
        .acknowledge_delivery(DeliveryAcknowledgment {
            session_id: manifest.session_id,
            r_blake3_enc: manifest.r_blake3_enc,
            r_enc: manifest.r_enc,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            receiver_sig: ack_sig.to_vec(),
        })
        .await?;

    let recovered = decrypt_and_verify_chunks(&manifest, &encrypted_chunks, &k_file_recv, None)
        .map_err(|fp| anyhow::anyhow!("FairSwap fraud detected at chunk {}", fp.chunk_idx))?;
    backend.finalize(&manifest.session_id).await?;

    let mut purged_relays = 0usize;
    let mut zeroized_bytes = 0u64;
    for mb in &batch_mailboxes {
        let report = swarm
            .broadcast_purge(&PurgeToken {
                mailbox_id: *mb,
                session_id: manifest.session_id,
                purge_secret: purge_secret_recv,
            })
            .await?;
        purged_relays = purged_relays.max(report.purged_relays);
        zeroized_bytes = zeroized_bytes.saturating_add(report.total_zeroized_bytes);
    }

    let elapsed = t0.elapsed();
    let (rss_after, peak_rss) = platform_mem::process_rss_bytes();
    let verified_bit_exact = recovered == payload;
    anyhow::ensure!(
        verified_bit_exact,
        "ephemeral reconstructed payload mismatch for {size_label}"
    );

    for h in relays {
        let _ = h.shutdown().await;
    }

    let secs = elapsed.as_secs_f64().max(1e-9);
    let payload_u64 = payload.len() as u64;
    Ok(BenchRunResult {
        mode: BenchMode::Ephemeral.as_str().to_string(),
        transport: "BlindRelaySwarm(RS 6,4 + PurgeToken)".to_string(),
        size_label: size_label.to_string(),
        payload_bytes: payload_u64,
        chunks_64kib: manifest.total_chunks,
        elapsed_ms: secs * 1000.0,
        throughput_mb_s: (payload_u64 as f64 / 1_000_000.0) / secs,
        throughput_mib_s: (payload_u64 as f64 / 1_048_576.0) / secs,
        rss_before_mb: rss_before as f64 / 1_048_576.0,
        rss_after_mb: rss_after as f64 / 1_048_576.0,
        rss_delta_mb: rss_after.saturating_sub(rss_before) as f64 / 1_048_576.0,
        peak_process_rss_mb: peak_rss as f64 / 1_048_576.0,
        zk_prove_ms: None,
        zk_verify_ms: None,
        zk_proof_bytes: None,
        purged_relays: Some(purged_relays),
        zeroized_bytes: Some(zeroized_bytes),
        verified_bit_exact,
    })
}

async fn run_fairswap_bench_case(
    size_label: &str,
    payload: &[u8],
) -> anyhow::Result<BenchRunResult> {
    let sender = generate_key_profile()?;
    let receiver = generate_key_profile()?;
    let ledger = BftDagLedger::new(4)?;

    let sender_node =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), sender.clone()).await?;
    let receiver_node =
        QuicTransferNode::start("127.0.0.1:0".parse().unwrap(), receiver.clone()).await?;
    let staging = TempDir::new()?;

    let (rss_before, _) = platform_mem::process_rss_bytes();
    let t0 = Instant::now();

    let meta = FileMetadataPlain {
        filename: format!("bench-fairswap-{size_label}.bin"),
        mime_type: "application/octet-stream".into(),
        created_at_unix: now_unix(),
    };
    let ttl_expiry = now_unix() + 3600;
    let (prepared, plain_leaves) = prepare_zk_bound_transfer(
        &sender,
        &receiver.public_bundle,
        payload,
        &meta,
        ttl_expiry,
        None,
        None,
    )?;
    let sid = prepared.manifest.session_id;

    let ts = ledger.current_timestamp();
    let committed = ledger
        .commit_transfer(TransferCommitmentInput {
            session_id: sid,
            c_transfer: prepared.manifest.c_transfer,
            r_enc: prepared.manifest.r_enc,
            r_plain: prepared.manifest.r_plain,
            k_commit: prepared.manifest.k_commit,
            total_chunks: prepared.manifest.total_chunks,
            sender_pub: sender.public_bundle.ed25519_pub,
            receiver_pub: receiver.public_bundle.ed25519_pub,
            sender_evm_addr: sender.public_bundle.evm_address,
            receiver_evm_addr: receiver.public_bundle.evm_address,
            escrow_payment: 100_000,
            sender_collateral: 100_000,
            voucher_pool_deposit: 20_000,
            t_receipt_deadline: ts + 600,
            t_reveal_deadline: ts + 1200,
            t_dispute_window_secs: 300,
        })
        .await?;
    anyhow::ensure!(committed.status == TransferSettlementStatus::Committed);

    let enc_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.enc_tree.prove(i).map(|p| p.siblings))
        .collect::<AegisResult<_>>()?;
    let b3_siblings: Vec<Vec<[u8; 32]>> = (0..prepared.manifest.total_chunks)
        .map(|i| prepared.blake3_tree.prove(i))
        .collect::<AegisResult<_>>()?;

    let hosted = HostedSession::new(
        prepared.manifest.clone(),
        prepared.encrypted_chunks.clone(),
        enc_siblings,
        b3_siblings,
        Some(prepared.k_file),
    );
    let hosted_arc = sender_node.host_session(hosted);

    let dl = receiver_node
        .download_from_peers(
            &[sender_node.local_addr()],
            Some(sid),
            staging.path(),
            &receiver,
            true,
            Duration::from_secs(30),
        )
        .await?;

    let k_env_recv = hybrid_decapsulate(
        &receiver,
        &sender.public_bundle,
        &dl.manifest.session_id,
        &dl.manifest.kem_ciphertext,
    )?;
    let _dec_meta = decrypt_metadata(
        &k_env_recv,
        &dl.manifest.session_id,
        &dl.manifest.encrypted_metadata,
    )?;

    let k_file_revealed = dl
        .k_file
        .ok_or_else(|| anyhow::anyhow!("QUIC FairSwap did not reveal k_file"))?;
    let plain_tree = KeccakMerkleTree::from_leaves(plain_leaves)?;
    let recovered = decrypt_and_verify_chunks(
        &dl.manifest,
        &dl.encrypted_chunks,
        &k_file_revealed,
        Some(&plain_tree),
    )
    .map_err(|fp| anyhow::anyhow!("FairSwap fraud at chunk {}", fp.chunk_idx))?;

    let pre_sig = hosted_arc
        .recorded_pre_receipts()
        .first()
        .map(|p| p.receiver_sig.clone())
        .unwrap_or_else(|| sign_pre_receipt(&receiver, &sid, &prepared.manifest.r_enc).to_vec());

    ledger.submit_pre_receipt(&sid, pre_sig.clone()).await?;
    ledger.reveal_key(&sid, k_file_revealed).await?;

    let fast_confirm_sig = sign_ed25519(
        &receiver.ed25519_seed,
        &confirm_delivery_signing_bytes(&sid),
    );
    let finalized = ledger
        .confirm_delivery_fast(&sid, fast_confirm_sig.to_vec())
        .await?;
    anyhow::ensure!(finalized.status == TransferSettlementStatus::Finalized);

    let t_prove = Instant::now();
    let zkp = generate_zk_delivery_proof(
        sid,
        prepared.manifest.r_plain,
        prepared.manifest.r_enc,
        sender.public_bundle.ed25519_pub,
        receiver.public_bundle.ed25519_pub,
        prepared.manifest.k_commit,
        prepared.manifest.c_transfer,
        pre_sig,
        prepared.k_file,
        prepared.salt_256,
    )?;
    let zk_prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_verify = Instant::now();
    let zk_valid = verify_zk_delivery_proof(&zkp, Some(&finalized.c_transfer))?;
    let zk_verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;
    anyhow::ensure!(zk_valid, "Groth16 ZK delivery proof failed verification");

    let elapsed = t0.elapsed();
    let (rss_after, peak_rss) = platform_mem::process_rss_bytes();
    let verified_bit_exact = recovered == payload;
    anyhow::ensure!(
        verified_bit_exact,
        "fairswap reconstructed payload mismatch for {size_label}"
    );

    drop(receiver_node);
    drop(sender_node);

    let secs = elapsed.as_secs_f64().max(1e-9);
    let payload_u64 = payload.len() as u64;
    Ok(BenchRunResult {
        mode: BenchMode::FairSwap.as_str().to_string(),
        transport: "DirectQuic(mTLS PQ) + BftDagLedger + Groth16".to_string(),
        size_label: size_label.to_string(),
        payload_bytes: payload_u64,
        chunks_64kib: prepared.manifest.total_chunks,
        elapsed_ms: secs * 1000.0,
        throughput_mb_s: (payload_u64 as f64 / 1_000_000.0) / secs,
        throughput_mib_s: (payload_u64 as f64 / 1_048_576.0) / secs,
        rss_before_mb: rss_before as f64 / 1_048_576.0,
        rss_after_mb: rss_after as f64 / 1_048_576.0,
        rss_delta_mb: rss_after.saturating_sub(rss_before) as f64 / 1_048_576.0,
        peak_process_rss_mb: peak_rss as f64 / 1_048_576.0,
        zk_prove_ms: Some(zk_prove_ms),
        zk_verify_ms: Some(zk_verify_ms),
        zk_proof_bytes: Some(zkp.groth16_proof_bytes.len()),
        purged_relays: None,
        zeroized_bytes: None,
        verified_bit_exact,
    })
}

fn format_markdown_report(report: &BenchReport) -> String {
    let mut md = String::new();
    md.push_str("# AegisTransit End-to-End Benchmark Report\n\n");
    md.push_str("## Host Environment\n\n");
    md.push_str("| Property | Value |\n");
    md.push_str("| :--- | :--- |\n");
    md.push_str(&format!(
        "| **OS / Arch** | `{} / {}` |\n",
        report.host.os, report.host.arch
    ));
    md.push_str(&format!("| **CPU** | `{}` |\n", report.host.cpu_model));
    md.push_str(&format!(
        "| **Logical Cores** | `{}` |\n",
        report.host.logical_cores
    ));
    md.push_str(&format!(
        "| **Total Physical RAM** | `{:.2} GiB` ({} bytes) |\n",
        report.host.total_ram_gib, report.host.total_ram_bytes
    ));
    md.push_str(&format!(
        "| **Compiler** | `{}` |\n",
        report.host.rustc_version
    ));
    md.push_str(&format!(
        "| **Build Profile** | `{}` |\n",
        report.host.build_profile
    ));
    md.push_str(&format!(
        "| **Timestamp (UTC)** | `{}` |\n",
        report.host.timestamp_utc
    ));
    if let Some(init_ms) = report.zk_engine_cold_init_ms {
        md.push_str(&format!(
            "| **Groth16 BN254 Cold Init (`ZkDeliveryEngine::global`)** | `{init_ms:.2} ms` |\n"
        ));
    }
    md.push('\n');

    md.push_str("## End-to-End Transfer Results\n\n");
    md.push_str("| Mode | Size | Chunks (64 KiB) | Elapsed (ms) | Throughput (MB/s) | Throughput (MiB/s) | RSS Delta (MiB) | Peak Process RSS (MiB) | Extra Telemetry | Bit-Exact |\n");
    md.push_str("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :---: |\n");
    for r in &report.runs {
        let extra = match (
            r.purged_relays,
            r.zeroized_bytes,
            r.zk_prove_ms,
            r.zk_verify_ms,
            r.zk_proof_bytes,
        ) {
            (Some(pr), Some(zb), _, _, _) => format!("purged={pr}/10 relays, zeroized={zb} B"),
            (_, _, Some(pm), Some(vm), Some(pb)) => {
                format!("zk_prove={pm:.2} ms, zk_verify={vm:.2} ms, snark={pb} B")
            }
            _ => "-".to_string(),
        };
        md.push_str(&format!(
            "| `{}` | `{}` | {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {} | {} |\n",
            r.mode,
            r.size_label,
            r.chunks_64kib,
            r.elapsed_ms,
            r.throughput_mb_s,
            r.throughput_mib_s,
            r.rss_delta_mb,
            r.peak_process_rss_mb,
            extra,
            if r.verified_bit_exact { "PASS" } else { "FAIL" },
        ));
    }
    md
}

fn ensure_parent_dir(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn print_terminal_summary(report: &BenchReport) {
    println!("==========================================================================================");
    println!(" AegisTransit End-to-End Benchmark Suite (`aegis bench`)");
    println!("------------------------------------------------------------------------------------------");
    println!(
        " Host       : {} ({}) | {} ({} logical cores)",
        report.host.os, report.host.arch, report.host.cpu_model, report.host.logical_cores
    );
    println!(
        " Memory     : {:.2} GiB RAM | Compiler: {} [{}]",
        report.host.total_ram_gib, report.host.rustc_version, report.host.build_profile
    );
    if let Some(init_ms) = report.zk_engine_cold_init_ms {
        println!(
            " ZK Setup   : {init_ms:.2} ms (one-time Groth16 BN254 SRS + Proving/Verifying Key)"
        );
    }
    println!("------------------------------------------------------------------------------------------");
    println!(
        " {:<10} | {:<7} | {:>10} | {:>10} | {:>10} | {:>11} | {:>10} | Verification",
        "Mode", "Size", "Elapsed", "MB/s", "MiB/s", "Peak RSS", "RSS Delta"
    );
    println!("------------------------------------------------------------------------------------------");
    for r in &report.runs {
        let extra = if let (Some(pm), Some(vm)) = (r.zk_prove_ms, r.zk_verify_ms) {
            format!("PASS (zk prove {pm:.1}ms / verify {vm:.1}ms)")
        } else if let (Some(pr), Some(zb)) = (r.purged_relays, r.zeroized_bytes) {
            format!("PASS (purged {pr} relays, {zb} B wiped)")
        } else {
            "PASS".to_string()
        };
        println!(
            " {:<10} | {:<7} | {:>8.2}ms | {:>10.2} | {:>10.2} | {:>8.2}MiB | {:>7.2}MiB | {}",
            r.mode,
            r.size_label,
            r.elapsed_ms,
            r.throughput_mb_s,
            r.throughput_mib_s,
            r.peak_process_rss_mb,
            r.rss_delta_mb,
            extra
        );
    }
    println!("==========================================================================================");
}

/// Executes end-to-end benchmark scenarios for `aegis bench`.
pub async fn run_bench_cli(opts: BenchOptions) -> anyhow::Result<()> {
    let sizes = parse_sizes_list(&opts.sizes)?;
    let modes = parse_modes_list(&opts.mode)?;
    let host = collect_host_metadata();

    let mut zk_engine_cold_init_ms = None;
    if modes.contains(&BenchMode::FairSwap) {
        let t_zk = Instant::now();
        let _ = ZkDeliveryEngine::global()?;
        zk_engine_cold_init_ms = Some(t_zk.elapsed().as_secs_f64() * 1000.0);
    }

    let mut runs = Vec::with_capacity(sizes.len() * modes.len());
    for (size_label, payload_len) in &sizes {
        let mut payload = vec![0u8; *payload_len];
        OsRng.fill_bytes(&mut payload);

        for &mode in &modes {
            let res = match mode {
                BenchMode::Ephemeral => run_ephemeral_bench_case(size_label, &payload).await?,
                BenchMode::FairSwap => run_fairswap_bench_case(size_label, &payload).await?,
            };
            runs.push(res);
        }
    }

    let report = BenchReport {
        host,
        zk_engine_cold_init_ms,
        runs,
    };

    print_terminal_summary(&report);

    if let Some(ref json_path) = opts.output_json {
        ensure_parent_dir(json_path)?;
        std::fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
        println!("Saved JSON report     : {}", json_path.display());
    }
    if let Some(ref md_path) = opts.output_md {
        ensure_parent_dir(md_path)?;
        std::fs::write(md_path, format_markdown_report(&report))?;
        println!("Saved Markdown report : {}", md_path.display());
    }

    Ok(())
}
