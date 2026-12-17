<div align="center">

# AegisTransit

**Verifiable Ephemeral P2P File Transit & Atomic Fair Delivery in Zero-Trust Networks**

[![CI](https://github.com/behzatkarnell/aegis-transit/actions/workflows/ci.yml/badge.svg)](https://github.com/behzatkarnell/aegis-transit/actions/workflows/ci.yml)
[![Release](https://github.com/behzatkarnell/aegis-transit/actions/workflows/release.yml/badge.svg)](https://github.com/behzatkarnell/aegis-transit/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue?style=flat-square)](./Cargo.toml)
[![Rust](https://img.shields.io/badge/Rust-1.83%2B%20(MSRV)-000000?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Security Policy](https://img.shields.io/badge/Security-Pre--Audit%20Policy-ef4444?style=flat-square)](./SECURITY.md)
[![Post-Quantum](https://img.shields.io/badge/PQ--KEM-ML--KEM--768%20(FIPS%20203)-0ea5e9?style=flat-square)](#cryptographic-protocol-pipeline)
[![Zero-Knowledge](https://img.shields.io/badge/ZK--SNARK-Groth16%20BN254-10b981?style=flat-square)](#cryptographic-protocol-pipeline)
[![Tests](https://img.shields.io/badge/Tests-44%2F44%20Passing-22c55e?style=flat-square)](#verification--chaos-test-matrix)

**[English](#english) | [Türkçe](#türkçe)**

</div>

---

## Table of Contents / İçindekiler

- **[English](#english)**
  - [Executive Vision](#executive-vision)
  - [Terminal Demos (VHS)](#terminal-demos-vhs)
  - [Enterprise & B2B Use Cases](#enterprise--b2b-use-cases)
  - [Architecture Overview](#architecture-overview)
  - [Cryptographic Protocol Pipeline](#cryptographic-protocol-pipeline)
  - [Dual-Mode Settlement & FairSwap State Machine](#dual-mode-settlement--fairswap-state-machine)
  - [P2P Streaming & Bandwidth Voucher Flow](#p2p-streaming--bandwidth-voucher-flow)
  - [Quick Start](#quick-start)
    - [Option A: 1-Minute Lite Mode (Zero Docker / Zero Blockchain)](#option-a-1-minute-lite-mode-zero-docker--zero-blockchain)
    - [Option B: Full FairSwap + BFT/EVM + Dashboard Cluster](#option-b-full-fairswap--bftevm--dashboard-cluster)
  - [Benchmarks & Performance](#benchmarks--performance)
  - [Verification & Chaos Test Matrix](#verification--chaos-test-matrix)
  - [Security & Cryptographic Transparency](#security--cryptographic-transparency)
  - [Monorepo Structure](#monorepo-structure)
- **[Türkçe](#türkçe)**
  - [Mimari Vizyon](#mimari-vizyon)
  - [Terminal Demoları (VHS)](#terminal-demoları-vhs)
  - [Kurumsal ve B2B Kullanım Senaryoları](#kurumsal-ve-b2b-kullanım-senaryoları)
  - [Kriptografik ve Protokol Özeti](#kriptografik-ve-protokol-özeti)
  - [Hızlı Başlangıç](#hızlı-başlangıç)
    - [Seçenek A: 1 Dakikalık Lite Mod (Docker Yok / Blokzincir Yok)](#seçenek-a-1-dakikalık-lite-mod-docker-yok--blokzincir-yok)
    - [Seçenek B: Tam FairSwap + BFT/EVM + Kontrol Paneli Kümesi](#seçenek-b-tam-fairswap--bftevm--kontrol-paneli-kümesi)
  - [Performans ve Kıyaslama Sonuçları](#performans-ve-kıyaslama-sonuçları)
  - [Doğrulama ve Kaos Test Matrisi](#doğrulama-ve-kaos-test-matrisi)
  - [Güvenlik ve Kriptografik Şeffaflık](#güvenlik-ve-kriptografik-şeffaflık)

---

## English

### Executive Vision

**AegisTransit** replaces permanent cloud storage with **provable, ephemeral, cryptographically fair peer-to-peer file transit**. Files travel directly over mutual-TLS 1.3 **QUIC** streams (with UDP STUN NAT probing, hole-punching, and Blind Relay Circuit v2 fallback) or through a **Reed-Solomon `(k=6, m=4)` blind ephemeral relay swarm**, and are **cryptographically zeroized (`zeroize` + `0x00` disk overwrite + `sync_all` + unlink)** upon TTL expiry or receipt of a one-time `PurgeToken`.

Strictly separating the **Data Plane** from the **Control Plane**:
- **Never on-chain:** Plaintext file bytes, raw encrypted chunks, filenames, file sizes, or plaintext sender-receiver identity mappings never touch any ledger.
- **On-chain / BFT only (FairSwap Mode):** Salted Zero-Knowledge commitments (`C_transfer`), FairSwap Merkle roots (`R_enc`, `R_plain`), key-commitment hashes (`k_commit`), single-chunk fraud disputes, and cumulative relay bandwidth micro-check vouchers.
- **Zero-Ledger Option (Lite Mode):** `--mode ephemeral` routes through `EphemeralBackend` in RAM using compact `aegis1...` tickets with zero blockchain, zero BFT consensus, and zero ZK ceremony overhead.

---

### Terminal Demos (VHS)

> [!NOTE]
> The animated GIF showcases below are generated from the declarative [Charmbracelet VHS](https://github.com/charmbracelet/vhs) tape scripts checked into [`docs/demos/`](./docs/demos/README.md). To render `docs/demos/lite-mode-demo.gif` and `docs/demos/chaos-fairswap-demo.gif` locally (with automatic `asciinema` `.cast` fallback if `vhs` is absent), run `./scripts/record-demos.sh`.

| Demo Showcase | Tape Source & Target GIF | What It Demonstrates |
| :--- | :--- | :--- |
| **1. Lite Mode Ephemeral Transit (~15s)** | [`docs/demos/lite-mode-demo.tape`](./docs/demos/lite-mode-demo.tape) → `docs/demos/lite-mode-demo.gif` | `aegis keygen --out alice.json` → `aegis send secret.bin --mode ephemeral --local-relay` (`aegis1...` ticket) → `aegis receive --ticket aegis1... --output ./received` → automatic `PurgeToken` RAM zeroization & bit-exact check |
| **2. 6-Scenario Chaos & Dashboard (~20s)** | [`docs/demos/chaos-fairswap-demo.tape`](./docs/demos/chaos-fairswap-demo.tape) → `docs/demos/chaos-fairswap-demo.gif` | `aegis demo-chaos` (4/10 relay kill + RS `(6,4)` recovery, BLAKE3 streaming anti-poisoning, FairSwap single-leaf slashing, Groth16 `.zkp` verify) + `aegis dashboard --listen 127.0.0.1:7070 --static-dir apps/aegis-dashboard/dist` |

---

### Enterprise & B2B Use Cases

1. **AI Model Weights & Proprietary Dataset FairSwap**
   - Deliver multi-gigabyte model checkpoints or curated training corpora over P2P QUIC or Reed-Solomon `(6,4)` blind relays without exposing weights to third-party object storage.
   - `K_file` is released atomically only after the buyer submits a signed `PreReceipt` bound to `R_enc`; if any single `64 KiB` chunk decrypts incorrectly, `disputeSingleChunkFraud` proves corruption in `O(log N)` Merkle steps and slashes seller collateral.
2. **Zero-Cloud Database & Disaster Recovery Snapshots**
   - Ship encrypted database backups and DR snapshots across sites using `--mode ephemeral` (`EphemeralBackend` + `aegis1...` ticket) with Reed-Solomon `(6,4)` tolerance (surviving up to 4 offline relays out of 10).
   - Once the replica confirms reconstruction, `PurgeToken` triggers immediate volatile RAM zeroization (`secure_zeroize_and_unlink` / RAM drop), leaving zero persistent cloud footprint.
3. **Defense, Forensic & Air-Gapped Ephemeral Drops**
   - Protect sensitive telemetry against *Harvest Now, Decrypt Later* threats via hybrid `X25519 + NIST FIPS 203 ML-KEM-768` key encapsulation.
   - Export tamper-evident BFT-DAG `ChainOfCustodyReport` logs and `128 B` compressed Groth16 BN254 `.zkp` delivery certificates that prove transfer fulfillment to auditors without leaking plaintext, filenames, or keys.

---

### Architecture Overview

```mermaid
flowchart LR
    S["Sender (Ed25519 + X25519 + ML-KEM-768)"]
    R["Receiver (Ed25519 + X25519 + ML-KEM-768)"]
    NAT["NAT & Discovery (STUN + Hole Punch + Blind Relay Circuit v2)"]
    QUIC["QUIC Direct Stream (TLS 1.3 Mutual Auth + BLAKE3 Anti-Poison)"]
    RS["Blind Relay Swarm (Reed-Solomon k=6, m=4 + Zeroize TTL)"]
    LITE["Lite Mode Control Plane (EphemeralBackend + aegis1... Ticket)"]
    LEDGER["FairSwap Settlement Ledger (BFT-DAG Quorum OR AegisEscrowFairSwap.sol)"]
    ZK["ZK Auditor (Arkworks Groth16 BN254 + Poseidon)"]

    S -->|"STUN Probe / Multiaddr Bootstrap"| NAT
    NAT -->|"Direct / Hole-Punched QUIC"| QUIC
    NAT -->|"Symmetric NAT Fallback (Relay-Only)"| RS
    S -->|"Encrypted Chunks + Sibling Paths"| QUIC
    QUIC -->|"Verified 64 KiB Chunks"| R
    S -->|"EncryptedShards via Blind MailboxId"| RS
    RS -->|"Any 6 of 10 Shards + PurgeToken"| R
    S -->|"--mode ephemeral (aegis1... + Key Envelope)"| LITE
    LITE -->|"RAM DeliveryAck + PurgeToken Wipe"| R
    S -->|"commitTransfer (C_transfer, r_enc, r_plain, k_commit)"| LEDGER
    R -->|"submitPreReceipt (Sig_R)"| LEDGER
    S -->|"revealKey (K_file)"| LEDGER
    R -->|"disputeSingleChunkFraud (O(log N) Proof)"| LEDGER
    LEDGER -->|"Public Commitment + Finalized State"| ZK
```

---

### Cryptographic Protocol Pipeline

| Layer | Algorithm / Primitive | Exact Parameters & Purpose |
| :--- | :--- | :--- |
| **Node Identity** | `Ed25519` | Long-term signing identity and QUIC TLS 1.3 mutual-authentication binding (`NodeId = BLAKE3("AEGIS_NODE_ID_V1" \|\| pub)`). |
| **Hybrid PQ Key Exchange** | `X25519` + NIST FIPS 203 `ML-KEM-768` | Resistant to *Harvest Now, Decrypt Later*. EK `1,184 B`, DK `2,400 B`, CT `1,088 B`. |
| **Envelope KDF** | `HKDF-SHA3-256` | Derives `K_env` from `ss_classic \|\| ss_pq \|\| Pub_S \|\| Pub_R \|\| SessionId`. |
| **Metadata & Ticket AEAD** | `ChaCha20-Poly1305` | Encrypts `FileMetadataPlain` in `TransferManifest` and seals `(K_file, purge_secret)` inside `aegis1...` Lite Mode tickets. |
| **Chunking & Cipher** | `64 KiB` (`65,536 B`) + `Keccak256-CTR` | Deterministic per-chunk stream transformation (`fairswap_transform_chunk`) verifiable inside EVM `^0.8.24`. |
| **Dual Merkle & Streaming** | Dual `Keccak256` Merkle (`0x00`/`0x01`/`0x02`) + `BLAKE3` | `R_plain` & `R_enc` bind on-chain FairSwap proofs; `r_blake3_enc` powers RAM-first P2P verification before disk write. |
| **Erasure & Blind Mailbox** | Reed-Solomon `(k=6, m=4)` + `BLAKE3` | `MailboxId = BLAKE3("aegis-blind-mailbox" \|\| K_env \|\| session_id)`; hides social graph from relays. |
| **NAT & P2P Transport** | `quinn` QUIC + UDP STUN + Hole Punch | Supports `ip:port` and multiaddr (`/ip4/0.0.0.0/udp/9001/quic-v1`), with `--nat-traversal auto\|direct\|relay-only`. |
| **Ephemeral Zeroization** | `zeroize` + `0x00` flush + `sync_all` + unlink | Triggered by valid `PurgeToken` preimage or TTL expiration (`secure_zeroize_and_unlink`). |
| **Zero-Knowledge Audit** | Arkworks `Groth16<Bn254>` + `Poseidon` R1CS | Produces `128 B` compressed `.zkp` certificate proving delivery commitment & `K_file` opening without exposing file contents or salt. |

---

### Dual-Mode Settlement & FairSwap State Machine

```mermaid
stateDiagram-v2
    [*] --> Committed: "commitTransfer(c_transfer, r_enc, r_plain, k_commit)"
    Committed --> PreReceiptSubmitted: "submitPreReceipt(Sig_R)"
    Committed --> ExpiredRefunded: "claimTimeout (past receipt deadline)"
    PreReceiptSubmitted --> KeyRevealed: "revealKey(K_file) where H(K_file) == k_commit"
    PreReceiptSubmitted --> ExpiredRefunded: "claimTimeout (sender failed to reveal)"
    KeyRevealed --> Finalized: "confirmDeliveryFast OR dispute window elapsed"
    KeyRevealed --> DisputedSlashed: "disputeSingleChunkFraud (O(log N) Merkle mismatch)"
    Finalized --> [*]
    DisputedSlashed --> [*]
    ExpiredRefunded --> [*]
```

- **Lite Mode (`EphemeralBackend`):** In-memory control plane for `--mode ephemeral` (`aegis1...` ticket flow); skips BFT/EVM and Groth16 setup entirely.
- **Mode A — `BftDagLedger` (Tokenless Enterprise & Forensic Mode):** `3f+1` Ed25519 notary quorum with `2f+1` threshold signatures, Axum HTTP cluster endpoint, and tamper-evident JSON `ChainOfCustodyReport` export.
- **Mode B — `AegisEscrowFairSwap.sol` (EVM L2 Mode):** Solidity `^0.8.24` escrow contract (compiled with `solc 0.8.26 --via-ir --optimize` to `14,202`-byte runtime bytecode), supporting `disputeSingleChunkFraud`, `claimTimeout`, and replay-protected `redeemRelayVouchersBatch`, driven by `EvmLedgerClient` and an embedded `InProcessRevmServer` for local verification.

---

### P2P Streaming & Bandwidth Voucher Flow

```mermaid
sequenceDiagram
    participant S as "Sender"
    participant N as "Blind Relays / QUIC Peer"
    participant R as "Receiver"
    participant L as "Settlement Ledger"

    S->>L: "commitTransfer(session_id, c_transfer, r_enc, r_plain, k_commit)"
    S->>N: "TransferOffer + VerifiedChunkFrame / EncryptedShards"
    loop "Per 64 KiB Chunk / Micro-Check"
        N-->>R: "VerifiedChunkFrame (chunk_idx, ciphertext, sibling_path)"
        Note over R: "Verify against r_enc & r_blake3_enc in RAM before disk write"
        R->>N: "BandwidthVoucherAck (cumulative_bytes, nonce)"
    end
    R->>L: "submitPreReceipt(Sig_R)"
    S->>L: "revealKey(K_file)"
    alt "Valid Plaintext Reconstruction"
        R->>L: "confirmDeliveryFast"
        R->>N: "PurgeToken (triggers zeroize + disk wipe)"
        N->>L: "redeemRelayVouchersBatch (highest voucher_nonce)"
    else "Single-Chunk Fraud Detected"
        R->>L: "disputeSingleChunkFraud(chunk_idx, C_i, proof_enc, expected_plain, proof_plain)"
        Note over L: "Slashes sender collateral & refunds receiver"
    end
```

---

### Quick Start

#### Option A: 1-Minute Lite Mode (Zero Docker / Zero Blockchain)

Install the prebuilt, SHA-256 verified `aegis` binary for Linux, macOS, or Windows:

```bash
# Linux & macOS (installs to ~/.local/bin or /usr/local/bin)
curl -fsSL https://raw.githubusercontent.com/behzatkarnell/aegis-transit/main/scripts/install.sh | sh
```

```powershell
# Windows PowerShell (installs to %LOCALAPPDATA%\AegisTransit\bin and updates User PATH)
irm https://raw.githubusercontent.com/behzatkarnell/aegis-transit/main/scripts/install.ps1 | iex
```

Send and receive a file ephemerally with an embedded RAM-only relay and automatic `PurgeToken` zeroization:

```bash
# Terminal 1 (Sender): encrypts with hybrid PQ KEM, spawns embedded RAM-only relay, prints aegis1... ticket
aegis send ./secret.bin --mode ephemeral --local-relay

# Terminal 2 (Receiver): fetches shards, verifies BLAKE3 & Keccak256 roots, decrypts, sends PurgeToken (wipes relay RAM & exits)
aegis receive --ticket aegis1... --output ./received
```

#### Option B: Full FairSwap + BFT/EVM + Dashboard Cluster

##### 1. Clone & Build from Source

```bash
git clone https://github.com/behzatkarnell/aegis-transit.git
cd aegis-transit

# Build the entire Rust workspace (requires Rust 1.83+)
cargo build --workspace

# Build the Obsidian Instrumentalism React + TypeScript control console
cd apps/aegis-dashboard
npm install
npm run build
cd ../..
```

##### 2. Run the 6-Scenario Live Chaos Demo

```bash
cargo run -p aegis-cli -- demo-chaos
```

Executes all 6 adversarial scenarios end-to-end: direct PQ QUIC transfer + Groth16 `.zkp` audit, 4-of-10 blind relay shutdown + Reed-Solomon `(6,4)` recovery + `PurgeToken` zeroization, streaming bit-flip poisoning rejection, single-leaf `O(log N)` FairSwap slashing (`BftDagLedger` and EVM `revm`), buyer griefing & reveal timeout protection, and 50-voucher batch replay protection.

##### 3. Launch the Obsidian Instrumentalism Dashboard

```bash
cargo run -p aegis-cli -- dashboard \
  --listen 127.0.0.1:17070 \
  --static-dir apps/aegis-dashboard/dist
```

Open **`http://127.0.0.1:17070`** in your browser to explore:
- **01 Transit Studio:** Interactive **60 FPS HTML5 Canvas physics & protocol simulator** visualizing live P2P QUIC beams, Reed-Solomon erasure shards, cryptographic handshake gates, drag-and-drop transfer staging, and 8-step atomic timeline.
- **02 Swarm & Chunk Telemetry:** Real-time `64 KiB` chunk verification matrix and `n=10` blind relay ring health/purge monitor.
- **03 Chain of Custody & FairSwap:** On-chain/BFT state transitions, escrow lock inspection, and one-click malicious sender simulation (`DisputedSlashed`).
- **04 ZK Auditor:** Independent `.zkp` Groth16 BN254 certificate verification without plaintext file or salt exposure.

##### 4. Full FairSwap CLI & NAT Traversal Reference (`aegis`)

```bash
# Generate hybrid Ed25519 + X25519 + ML-KEM-768 node identity bundle
aegis keygen --out alice.json

# Start a Blind Ephemeral Relay node (supports ip:port or QUIC multiaddr)
aegis relay start --listen /ip4/0.0.0.0/udp/9001/quic-v1 --storage-dir ./relay1 --max-gb 10

# Start a 4-node BFT-DAG notary cluster
aegis ledger start --nodes 4

# Send a file with FairSwap settlement, NAT traversal probing, and bootstrap STUN/relay peers
aegis send ./secret.bin --to bob.pub.json --mode fairswap --rs 6,4 --ledger bft-dag --price 50 \
  --nat-traversal auto --bootstrap /ip4/203.0.113.10/udp/9001/quic-v1 --listen /ip4/0.0.0.0/udp/9002/quic-v1

# Receive, verify chunks in RAM, submit pre-receipt, decrypt (or slash on fraud)
aegis receive --session <SESSION_ID> --out ./received --nat-traversal auto --bootstrap http://203.0.113.10:9001

# Produce & independently audit a 128B Groth16 ZK Delivery Certificate
aegis audit prove --session <SESSION_ID> --out delivery.zkp
aegis audit verify delivery.zkp --ledger-url http://127.0.0.1:9100
```

##### 5. Docker Simulation Cluster

```bash
cd deploy/sim-cluster
docker compose up --build
```

Spins up `bft-ledger` (`9100`), `anvil-evm` (`8545`), `relay-1`..`relay-6` (`9001..9006` on RAM-backed `tmpfs`), `aegis-dashboard-api` (`7070`), and `aegis-web` (`5173`).

---

### Benchmarks & Performance

All numbers below were measured directly on `--release` (`opt-level = 3`, `lto = true`, `codegen-units = 1`) binaries on **`13th Gen Intel(R) Core(TM) i7-13650HX`** (14 physical cores / 20 logical threads, **`15.69 GiB`** RAM, **`rustc 1.100.1`**, **`windows / x86_64`**). See the complete report in [`docs/benchmarks/results.md`](./docs/benchmarks/results.md).

#### End-to-End Pipeline (`aegis bench`)

| Mode | Payload Size | Elapsed (ms) | Throughput (MB/s) | Throughput (MiB/s) | Peak RSS (MiB) | Telemetry |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `ephemeral` | `1 MB` (16 chunks) | `120.36` | **`8.31 MB/s`** | `7.92 MiB/s` | `31.14` | `purged=10/10 relays`, `zeroized=1,698,440 B` |
| `ephemeral` | `10 MB` (153 chunks) | `987.65` | **`10.13 MB/s`** | `9.66 MiB/s` | `136.89` | `purged=10/10 relays`, `zeroized=16,700,270 B` |
| `ephemeral` | `100 MB` (1526 chunks) | `9751.15` | **`10.26 MB/s`** | `9.78 MiB/s` | `1210.72` | `purged=10/10 relays`, `zeroized=166,718,590 B` |
| `fairswap` | `1 MB` (16 chunks) | `322.35` | **`3.10 MB/s`** | `2.96 MiB/s` | `31.14` | `zk_prove=99.96 ms`, `zk_verify=3.71 ms`, `snark=128 B` |
| `fairswap` | `10 MB` (153 chunks) | `2890.28` | **`3.46 MB/s`** | `3.30 MiB/s` | `136.89` | `zk_prove=95.72 ms`, `zk_verify=3.67 ms`, `snark=128 B` |
| `fairswap` | `100 MB` (1526 chunks) | `28694.68` | **`3.48 MB/s`** | `3.32 MiB/s` | `1210.72` | `zk_prove=119.80 ms`, `zk_verify=3.64 ms`, `snark=128 B` |

#### Cryptographic Micro-Benchmarks (Criterion Medians)

| Primitive / Operation | Median Latency | Median Throughput / Size |
| :--- | ---: | :--- |
| **`ML-KEM-768 + X25519` Encapsulate (`hybrid_encapsulate`)** | **`79.6 µs`** (`79.625 µs`) | Hybrid PQ + ECDH + `HKDF-SHA3-256` |
| **`ML-KEM-768 + X25519` Decapsulate (`hybrid_decapsulate`)** | **`84.6 µs`** (`84.622 µs`) | Combined keygen + encap + decap `< 0.26 ms` |
| **Reed-Solomon `(6,4)` Encode (`16 MiB`)** | **`60.319 ms`** | **`265.26 MiB/s`** (10 signed shards) |
| **Reed-Solomon `(6,4)` 4-Drop Recovery (`16 MiB`)** | **`64.951 ms`** | **`246.34 MiB/s`** (max fault tolerance) |
| **`BLAKE3` Streaming Tree Build (`16 MiB`, 256 chunks)** | **`14.153 ms`** | **`1.104 GiB/s`** (`4.67x` faster than Keccak tree) |
| **`Keccak256` Dual Merkle Tree Build (`16 MiB`)** | **`66.046 ms`** | **`242.25 MiB/s`** (EVM-compatible root) |
| **Groth16 BN254 Prove (`generate_zk_delivery_proof`)** | **`93.7 ms`** (`93.665 ms`) | **`128 B`** compressed SNARK (`1,370 B` bincode) |
| **Groth16 BN254 Verify (`verify_zk_delivery_proof`)** | **`4.75 ms`** (`4.7533 ms`) | Cold SRS init: `116.536 ms` (`98.72 ms` in `aegis bench`) |
| **`Zeroize` Memory Wipe (`100 MiB` buffer)** | **`17.839 ms`** | **`5.47 GiB/s`** (`5.4743 GiB/s`) |

**Reproduce Locally:**

```bash
# Quick bounded CLI benchmark
cargo run --release -p aegis-cli -- bench --sizes '1MB,10MB,100MB' --mode ephemeral,fairswap

# Full Criterion + E2E benchmark suite (defaults to 10MB,100MB,1GB)
./scripts/run-benchmarks.sh        # Linux / macOS
# .\scripts\run-benchmarks.ps1     # Windows PowerShell
```

---

### Verification & Chaos Test Matrix

| Suite / Target | Result | Scope Verified |
| :--- | :--- | :--- |
| **`cargo test --workspace --offline`** | **44 / 44 PASS** | `28` crate unit tests + `6` `e2e_chaos_suite` + `5` `lite_mode_e2e` + `5` `nat_traversal_tests` |
| **`e2e_chaos_suite::test_direct_quic_pq_verified_transfer`** | **PASS** | Multi-MB binary QUIC transfer + PQ KEM + bit-exact reconstruction + `.zkp` audit |
| **`e2e_chaos_suite::test_async_blind_relay_fault_tolerance_and_zeroize`** | **PASS** | `(k=6, m=4)` upload, 4 relays killed mid-flight, full recovery + `PurgeToken` zeroization |
| **`e2e_chaos_suite::test_streaming_chunk_poisoning_rejection`** | **PASS** | Mid-stream 1-bit flip rejected in RAM via Merkle proof, malicious peer banned, fallback succeeds |
| **`e2e_chaos_suite::test_seller_fraud_single_leaf_slashing`** | **PASS** | Single bad plaintext leaf slashed on both `BftDagLedger` & `AegisEscrowFairSwap.sol` (`revm`) |
| **`e2e_chaos_suite::test_buyer_griefing_and_timeout_protection`** | **PASS** | Zero `K_file` leakage prior to `PreReceiptSubmitted`; refund enforced after reveal timeout |
| **`e2e_chaos_suite::test_bandwidth_voucher_batch_settlement_and_replay_guard`** | **PASS** | 50 cumulative vouchers settled in 1 batch; stale/equal `voucher_nonce` replays rejected |
| **`tests/lite_mode_e2e.rs`** | **5 / 5 PASS** | `aegis1...` ticket encode/decode, `ChaCha20-Poly1305` envelope, ephemeral relay swarm + `PurgeToken` wipe, direct QUIC lite transfer |
| **`tests/nat_traversal_tests.rs`** | **5 / 5 PASS** | Multiaddr parsing, UDP STUN loopback probing, hole-punch / symmetric NAT fallback to `BlindRelayCircuitV2` |
| **Smart Contract Build (`solc 0.8.26 --via-ir --optimize`)** | **COMPILED** | `AegisEscrowFairSwap.sol` -> `14,202`-byte runtime bytecode (`contracts/out/...`) |
| **Zero-Mock Policy Audit** | **0 VIOLATIONS** | No `todo!()`, `unimplemented!()`, stub hashes, or simulated sleeps in codebase |

---

### Security & Cryptographic Transparency

> [!WARNING]
> **EXPERIMENTAL / PRE-AUDIT SOFTWARE:** AegisTransit has **not** undergone an independent third-party cryptographic security audit or formal verification. Do **not** deploy it in regulated, classified, high-value financial, or mission-critical production environments without an independent audit and the hardening steps documented in [SECURITY.md](./SECURITY.md).

Key transparency disclosures documented in full in [**SECURITY.md**](./SECURITY.md):
- **Experimental Deterministic Groth16 SRS (`AEGIS_GROTH16_BN254_DELIVERY_SRS_V1`):** `crates/aegis-zk/src/lib.rs` currently derives the Groth16 `ProvingKey` / `VerifyingKey` from a deterministic seed for reproducible offline builds and CI verification. Because that seed is public in source code, it **must** be replaced with an audited MPC Powers-of-Tau + Phase 2 ceremony (or a transparent SNARK) before defending against untrusted provers.
- **`Zeroize` & `tmpfs` Operational Realities:** `SecretKeyProfile`, `PurgeToken`, and relay buffers use `zeroize` (`ZeroizeOnDrop` / `Zeroizing<T>`), and disk-backed relays scrub files via `0x00` overwrite + `sync_all()` + unlink (`secure_zeroize_and_unlink`). However, userspace wiping cannot prevent CoW filesystem snapshots (Btrfs/ZFS/APFS), SSD wear-leveling, OS swap paging (unless `swapoff` / `mlock`), or core dumps. Run sensitive relays on RAM-only **`tmpfs`** mounts (`size=512M,mode=1777` as in `deploy/sim-cluster/docker-compose.yml`) with swap and core dumps disabled.
- **Threat Model & Vulnerability Disclosure:** Review the full cryptographic inventory, out-of-scope threats (global passive traffic correlation, compromised kernels), and coordinated disclosure SLAs in [SECURITY.md](./SECURITY.md).

---

### Monorepo Structure

```text
aegis-transit/
├── Cargo.toml                         # Rust workspace (resolver = "2", MSRV 1.83)
├── README.md                          # Bilingual documentation (EN + TR)
├── SECURITY.md                        # Pre-audit notice, crypto inventory, threat model & disclosure policy
├── crates/
│   ├── aegis-types/                   # Shared protocol structs, aegis1... tickets, FairSwap CTR & Keccak Merkle primitives
│   ├── aegis-crypto/                  # Ed25519, X25519, ML-KEM-768, HKDF-SHA3-256, ChaCha20-Poly1305, BLAKE3 streaming
│   ├── aegis-erasure/                 # Reed-Solomon (k, m) sharding/recovery & Blind Mailbox ID derivation
│   ├── aegis-zk/                      # Arkworks Groth16 BN254 Poseidon R1CS prover & independent auditor verifier
│   ├── aegis-net/                     # quinn QUIC transport, mTLS Ed25519 NodeId auth, STUN NAT traversal, BitVec resume
│   ├── aegis-relay/                   # Blind ephemeral relay server, TTL reaper, secure_zeroize_and_unlink, voucher guard
│   ├── aegis-ledger/                  # SettlementBackend/Ledger traits, EphemeralBackend, BftDagLedger, EvmLedgerClient & revm
│   └── aegis-cli/                     # Full `aegis` CLI binary + Axum dashboard API/WebSocket bridge + `aegis bench`
├── contracts/
│   ├── foundry.toml                   # Foundry config (`via_ir = true`, `optimizer = true`)
│   ├── src/AegisEscrowFairSwap.sol    # Atomic escrow, O(log N) single-leaf fraud proof slashing, relay voucher batching
│   └── test/AegisEscrowFairSwap.t.sol # Foundry unit & fuzz tests
├── apps/
│   └── aegis-dashboard/               # Obsidian Instrumentalism control console (React 18 + TS + Tailwind + 60 FPS Canvas)
├── docs/
│   ├── benchmarks/results.md          # Criterion & `aegis bench` release hardware measurements
│   └── demos/                         # Charmbracelet VHS `.tape` demo scripts & rendering guide
├── scripts/
│   ├── install.sh / install.ps1       # One-line SHA-256 verified installers (Linux, macOS, Windows)
│   ├── run-benchmarks.sh / .ps1       # Reproducible Criterion + E2E benchmark runners
│   └── record-demos.sh                # VHS GIF / asciinema .cast terminal demo renderer
├── tests/
│   ├── e2e_chaos_suite.rs             # 6 end-to-end cryptographic & chaos fault-injection tests
│   ├── lite_mode_e2e.rs               # 5 Lite Mode (--mode ephemeral) E2E tests
│   └── nat_traversal_tests.rs         # 5 NAT traversal, multiaddr & STUN probing tests
└── deploy/
    └── sim-cluster/                   # Multi-container Docker Compose cluster (BFT, Anvil, 6 Relays, Dashboard)
```

---

## Türkçe

### Mimari Vizyon

**AegisTransit**, kalıcı bulut depolama ihtiyacını ortadan kaldırarak sıfır-güven ağlarda **kanıtlanabilir, geçici (ephemeral) ve atomik olarak adil P2P dosya aktarımı** sağlar. Dosyalar karşılıklı TLS 1.3 doğrulamalı **QUIC** akışları üzerinden (UDP STUN NAT keşfi, hole-punching ve Blind Relay Circuit v2 yedeklemesi ile) veya **Reed-Solomon `(k=6, m=4)` kör geçici röle sürüsü** aracılığıyla taşınır; TTL süresi dolduğunda veya tek kullanımlık `PurgeToken` sunulduğunda bellek ve diskten **kriptografik olarak sıfırlanarak (`zeroize` + `0x00` üzerine yazma + `sync_all` + silme)** imha edilir.

**Veri Düzlemi ile Kontrol Düzlemi kesin biçimde ayrılmıştır:**
- **Blokzincire/deftere ASLA yazılmaz:** Dosya içeriği, şifreli parçalar, açık dosya adı, dosya boyutu veya gönderici-alıcı açık kimlik eşleşmeleri.
- **Yalnızca zincirde/defterde tutulur (FairSwap Modu):** Tuzlanmış Sıfır-Bilgi taahhüdü (`C_transfer`), FairSwap Merkle kökleri (`R_enc`, `R_plain`), anahtar taahhüdü (`k_commit`), tek-yaprak sahtekârlık kanıtları ve kümülatif bant genişliği mikro-çekleri.
- **Deftersiz Seçenek (Lite Mod):** `--mode ephemeral`, blokzincir, BFT konsensüsü veya ZK kurulumu olmadan yalnızca RAM üzerindeki `EphemeralBackend` ve `aegis1...` aktarım biletleriyle çalışır.

---

### Terminal Demoları (VHS)

> [!NOTE]
> Aşağıdaki GIF vitrinleri [`docs/demos/`](./docs/demos/README.md) dizinindeki deklaratif [Charmbracelet VHS](https://github.com/charmbracelet/vhs) `.tape` betiklerinden üretilir. `docs/demos/lite-mode-demo.gif` ve `docs/demos/chaos-fairswap-demo.gif` dosyalarını yerel olarak oluşturmak için (`vhs` yoksa otomatik `asciinema` `.cast` yedeğiyle) `./scripts/record-demos.sh` betiğini çalıştırın.

| Demo Vitrini | Tape Kaynağı ve Hedef GIF | Gösterilen Akış |
| :--- | :--- | :--- |
| **1. Lite Mod Geçici Aktarım (~15 sn)** | [`docs/demos/lite-mode-demo.tape`](./docs/demos/lite-mode-demo.tape) → `docs/demos/lite-mode-demo.gif` | `aegis keygen --out alice.json` → `aegis send secret.bin --mode ephemeral --local-relay` (`aegis1...` bileti) → `aegis receive --ticket aegis1... --output ./received` → otomatik `PurgeToken` RAM sıfırlama ve bit-bit doğrulama |
| **2. 6 Senaryolu Kaos ve Panel (~20 sn)** | [`docs/demos/chaos-fairswap-demo.tape`](./docs/demos/chaos-fairswap-demo.tape) → `docs/demos/chaos-fairswap-demo.gif` | `aegis demo-chaos` (10 röleden 4'ünün düşmesi + RS `(6,4)` kurtarma, BLAKE3 akış zehirleme engeli, FairSwap tek-yaprak slashing, Groth16 `.zkp` doğrulama) + `aegis dashboard --listen 127.0.0.1:7070 --static-dir apps/aegis-dashboard/dist` |

---

### Kurumsal ve B2B Kullanım Senaryoları

1. **Yapay Zekâ Model Ağırlıkları ve Özel Veri Seti FairSwap Takası**
   - Çok gigabaytlık model ağırlıklarını veya özel veri setlerini üçüncü taraf bulut depolamaya bırakmadan doğrudan P2P QUIC veya Reed-Solomon `(6,4)` kör röle ağı üzerinden aktarın.
   - `K_file` anahtarı yalnızca alıcı `R_enc` köküne bağlı `PreReceipt` imzaladıktan sonra atomik olarak açılır; tek bir `64 KiB` blok bile bozuk çıkarsa `disputeSingleChunkFraud` ile `O(log N)` adımda sahtekârlık kanıtlanır ve gönderici teminatı kesilir.
2. **Bulutsuz Veritabanı ve Felaket Kurtarma (DR) Anlık Görüntüleri**
   - Şifreli veritabanı yedeklerini `--mode ephemeral` (`EphemeralBackend` + `aegis1...` bileti) ve 10 röleden 4'ünün çökmesine dayanan Reed-Solomon `(6,4)` hata toleransıyla taşıyın.
   - Hedef düğüm doğrulamayı tamamladığında `PurgeToken` ile röle belleği anında sıfırlanır ve bulutta sıfır kalıcı iz bırakılır.
3. **Savunma, Adli Bilişim ve Hava Boşluklu (Air-Gapped) Geçici Dağıtımlar**
   - *Şimdi Topla, Sonra Çöz* kuantum tehditlerine karşı hibrit `X25519 + NIST FIPS 203 ML-KEM-768` anahtar değişimi kullanın.
   - Denetçiler için içerik veya anahtar sızdırmadan teslimatı kanıtlayan kurcalamaya dayanıklı BFT-DAG `ChainOfCustodyReport` ve `128 B` sıkıştırılmış Groth16 BN254 `.zkp` sertifikası üretin.

---

### Kriptografik ve Protokol Özeti

| Katman | Kullanılan İlkel / Algoritma | Teknik Ayrıntı |
| :--- | :--- | :--- |
| **Düğüm Kimliği** | `Ed25519` | Kalıcı imza anahtarı ve QUIC mTLS `NodeId = BLAKE3("AEGIS_NODE_ID_V1" \|\| pub)` kimlik bağlaması. |
| **Hibrit Post-Kuantum KEM** | `X25519` + NIST FIPS 203 `ML-KEM-768` | EK `1,184 B`, DK `2,400 B`, CT `1,088 B`; klasik + kuantum paylaşılan sırların `HKDF-SHA3-256` birleşimi (`K_env`). |
| **Üstveri ve Bilet AEAD** | `ChaCha20-Poly1305` | Dosya adı/MIME bilgisini `TransferManifest` içinde, `(K_file, purge_secret)` çiftini ise `aegis1...` bilet zarfında şifreler. |
| **Blok & Akış Şifreleme** | `64 KiB` (`65,536 B`) + `Keccak256-CTR` | Solidity `^0.8.24` üzerinde deterministik tek-blok çözümü sağlayan `fairswap_transform_chunk` akışı. |
| **Çift Merkle & BLAKE3** | Çift `Keccak256` (`0x00`/`0x01`/`0x02`) + `BLAKE3` | `R_plain` ve `R_enc` zincir üstü FairSwap kanıtını, `r_blake3_enc` ise disk öncesi anlık RAM doğrulamasını sağlar. |
| **Erasure Coding & Kör Adres** | Reed-Solomon `(k=6, m=4)` + `BLAKE3` | `MailboxId = BLAKE3("aegis-blind-mailbox" \|\| K_env \|\| session_id)`; röleler gönderici ve alıcıyı bilmez. |
| **NAT Geçişi & P2P Taşıma** | `quinn` QUIC + UDP STUN + Hole Punch | `ip:port` ve multiaddr (`/ip4/0.0.0.0/udp/9001/quic-v1`) biçimlerini ve `--nat-traversal auto\|direct\|relay-only` politikasını destekler. |
| **Atomik Uzlaşma (Çift Mod + Lite)** | `EphemeralBackend`, `BftDagLedger` & `AegisEscrowFairSwap.sol` | **Lite:** RAM-only `aegis1...` biletleri; **Mod A:** `3f+1` noterli `2f+1` BFT Ledger ve adli gözetim raporu; **Mod B:** `solc 0.8.26 --via-ir --optimize` ile `14,202 B` EVM L2 kontratı. |
| **Sıfır-Bilgi Denetim** | Arkworks `Groth16<Bn254>` + `Poseidon` R1CS | Dosya içeriğini ve `salt_256` değerini gizleyerek `128 B` sıkıştırılmış `.zkp` teslimat sertifikası üretir ve doğrular. |

---

### Hızlı Başlangıç

#### Seçenek A: 1 Dakikalık Lite Mod (Docker Yok / Blokzincir Yok)

SHA-256 doğrulamalı `aegis` çalıştırılabilir dosyasını tek satırda kurun:

```bash
# Linux ve macOS (~/.local/bin veya /usr/local/bin dizinine kurar)
curl -fsSL https://raw.githubusercontent.com/behzatkarnell/aegis-transit/main/scripts/install.sh | sh
```

```powershell
# Windows PowerShell (%LOCALAPPDATA%\AegisTransit\bin dizinine kurar ve User PATH'e ekler)
irm https://raw.githubusercontent.com/behzatkarnell/aegis-transit/main/scripts/install.ps1 | iex
```

Gömülü RAM-only röle ve otomatik `PurgeToken` sıfırlamasıyla dosya gönderip alın:

```bash
# Terminal 1 (Gönderici): hibrit PQ KEM ile şifreler, yerel RAM rölesi açar ve aegis1... biletini üretir
aegis send ./secret.bin --mode ephemeral --local-relay

# Terminal 2 (Alıcı): parçaları indirir, BLAKE3 & Keccak256 köklerini doğrular, çözer ve PurgeToken ile röle RAM'ini sıfırlar
aegis receive --ticket aegis1... --output ./received
```

#### Seçenek B: Tam FairSwap + BFT/EVM + Kontrol Paneli Kümesi

```bash
# 1. Depoyu klonlayın ve Rust çalışma alanını derleyin (Rust 1.83+)
git clone https://github.com/behzatkarnell/aegis-transit.git
cd aegis-transit
cargo build --workspace

# 2. Modern kontrol panelini derleyin (Obsidian Instrumentalism + 60 FPS Canvas Simülatörü)
cd apps/aegis-dashboard
npm install
npm run build
cd ../..

# 3. 44/44 birim + entegrasyon + kaos testini çalıştırın
cargo test --workspace --offline

# 4. 6 senaryolu canlı kaos gösterisini çalıştırın
cargo run -p aegis-cli -- demo-chaos

# 5. Web kontrol panelini başlatın ve tarayıcıda açın: http://127.0.0.1:17070
cargo run -p aegis-cli -- dashboard --listen 127.0.0.1:17070 --static-dir apps/aegis-dashboard/dist
```

##### Temel FairSwap ve NAT Geçişi CLI Komutları (`aegis`)

- `aegis keygen --out profil.json` — `Ed25519` + `X25519` + `ML-KEM-768` hibrit anahtar demeti oluşturur.
- `aegis relay start --listen /ip4/0.0.0.0/udp/9001/quic-v1 --storage-dir ./relay1 --max-gb 10` — Kör geçici röle düğümünü başlatır.
- `aegis ledger start --nodes 4` — `3f+1` düğümlü yerel BFT-DAG noter kümesini başlatır.
- `aegis send <dosya> --to alici.pub.json --mode fairswap --rs 6,4 --ledger bft-dag --price 50 --nat-traversal auto --bootstrap /ip4/203.0.113.10/udp/9001/quic-v1` — NAT sondası ve FairSwap taahhüdüyle aktarımı başlatır.
- `aegis receive --session <id> --out ./cikti --nat-traversal auto` — Doğrulanabilir akışla indirir, ön-imza atar; bozuk blokta tek-yaprak `disputeSingleChunkFraud` kanıtıyla göndericiyi slash eder.
- `aegis audit prove --session <id> --out sertifika.zkp` & `aegis audit verify sertifika.zkp --ledger-url http://127.0.0.1:9100` — İçerik sızdırmayan `128 B` Groth16 ZK teslimat sertifikası üretir ve bağımsız doğrular.
- `aegis demo-chaos` — Tüm normal, röle çökmesi, veri zehirleme, sahte anahtar slashing ve kupon replay senaryolarını canlı çalıştırır.

##### Çoklu Konteyner Kümesi (Docker Compose)

```bash
cd deploy/sim-cluster
docker compose up --build
```

`bft-ledger` (`9100`), `anvil-evm` (`8545`), `relay-1`..`relay-6` (`9001..9006`, RAM tabanlı `tmpfs`), `aegis-dashboard-api` (`7070`) ve `aegis-web` (`5173`) servislerini tek komutla ayağa kaldırır.

---

### Performans ve Kıyaslama Sonuçları

Aşağıdaki tüm metrikler **`13th Gen Intel(R) Core(TM) i7-13650HX`** (14 çekirdek / 20 iş parçacığı, **`15.69 GiB`** RAM, **`rustc 1.100.1`**, **`windows / x86_64`**) üzerinde `--release` (`opt-level = 3`, `lto = true`, `codegen-units = 1`) profiliyle doğrudan ölçülmüştür. Ayrıntılı rapor: [`docs/benchmarks/results.md`](./docs/benchmarks/results.md).

| Mod / İşlem | Boyut / Kapsam | Medyan Süre | Verimlilik / Boyut |
| :--- | :--- | ---: | :--- |
| **`aegis bench` (`ephemeral`)** | `1 MB` / `10 MB` / `100 MB` | `120.36` / `987.65` / `9751.15 ms` | **`8.31`** / **`10.13`** / **`10.26 MB/s`** (`purged=10/10`, `166.7 MB` sıfırlandı) |
| **`aegis bench` (`fairswap`)** | `1 MB` / `10 MB` / `100 MB` | `322.35` / `2890.28` / `28694.68 ms` | **`3.10`** / **`3.46`** / **`3.48 MB/s`** (`snark=128 B`) |
| **`ML-KEM-768 + X25519` Kapsülleme / Açma** | Tek oturum el sıkışması | **`79.6 µs`** / **`84.6 µs`** | Anahtar üretimi dahil `< 0.26 ms` |
| **Reed-Solomon `(6,4)` Kodlama / 4-Şerit Kurtarma** | `16 MiB` | **`60.319 ms`** / **`64.951 ms`** | **`265.26 MiB/s`** / **`246.34 MiB/s`** |
| **`BLAKE3` / `Keccak256` Merkle Ağacı** | `16 MiB` (`256` blok) | **`14.153 ms`** / **`66.046 ms`** | **`1.104 GiB/s`** / **`242.25 MiB/s`** |
| **Groth16 BN254 Kanıt Üretme / Doğrulama** | `DeliveryProofCircuit` | **`93.7 ms`** / **`4.75 ms`** | **`128 B`** sıkıştırılmış `.zkp` (`1,370 B` bincode) |
| **`Zeroize` Bellek Sıfırlama** | `100 MiB` tampon | **`17.839 ms`** | **`5.47 GiB/s`** (`5.4743 GiB/s`) |

Yeniden üretmek için: `cargo run --release -p aegis-cli -- bench --sizes '1MB,10MB,100MB' --mode ephemeral,fairswap` veya `./scripts/run-benchmarks.sh` (`.\scripts\run-benchmarks.ps1`).

---

### Doğrulama ve Kaos Test Matrisi

- **`cargo test --workspace --offline`**: **44 / 44 PASS** (`28` sandık birim testi + `6` `e2e_chaos_suite` + `5` `lite_mode_e2e` + `5` `nat_traversal_tests`)
- **`aegis demo-chaos`**: 6 canlı kaos, veri zehirleme, tek-yaprak slashing ve kupon replay senaryosu uçtan uca doğrulanır
- **`AegisEscrowFairSwap.sol`**: `solc 0.8.26 --via-ir --optimize` ile `14,202`-bayt çalışma zamanı baytkodu derlendi ve `revm` üzerinde tek-yaprak slashing testinden geçti
- **Sıfır Sahte Kod Politikası**: Kod tabanının hiçbir yerinde `todo!()`, `unimplemented!()`, sahte özet veya yapay `sleep()` simülasyonu bulunmaz

---

### Güvenlik ve Kriptografik Şeffaflık

> [!WARNING]
> **DENEYSEL / DENETİM ÖNCESİ YAZILIM:** AegisTransit bağımsız bir üçüncü taraf kriptografik güvenlik denetiminden veya biçimsel doğrulamadan (formal verification) geçmemiştir. Üretim veya yüksek değerli kritik ortamlarda kullanmadan önce bağımsız denetim yaptırın ve [SECURITY.md](./SECURITY.md) belgesindeki sertleştirme adımlarını uygulayın.

- **Deneysel Deterministik Groth16 SRS (`AEGIS_GROTH16_BN254_DELIVERY_SRS_V1`):** `crates/aegis-zk/src/lib.rs`, çevrimdışı tekrarlanabilir derlemeler ve CI doğrulaması için Groth16 `ProvingKey` / `VerifyingKey` çiftini sabit bir tohumdan üretir. Güvenilmeyen kanıtlayıcılara karşı üretim ortamına çıkmadan önce bu kurulumun denetlenmiş bir MPC Powers-of-Tau + Phase 2 töreniyle değiştirilmesi zorunludur.
- **`Zeroize` ve `tmpfs` Operasyonel Notları:** Gizli anahtar yapıları `ZeroizeOnDrop` / `Zeroizing<T>` kullanır ve disk röleleri `0x00` üzerine yazma + `sync_all()` + `remove_file` uygular. Ancak CoW dosya sistemleri (Btrfs/ZFS/APFS), SSD aşınma dengeleme (wear-leveling), işletim sistemi takas alanı (swap) ve çekirdek dökümleri kullanıcı alanı sıfırlamasını aşabilir; bu nedenle hassas röleleri `swap` ve core dump kapalı RAM-only **`tmpfs`** bağlamalarında çalıştırın.
- **Tehdit Modeli ve Bildirim Politikası:** Tüm kriptografik envanter ve güvenlik bildirim kanalları için [**SECURITY.md**](./SECURITY.md) dosyasına bakın.
