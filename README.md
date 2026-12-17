<div align="center">

# AegisTransit

**Verifiable Ephemeral P2P File Transit & Atomic Fair Delivery in Zero-Trust Networks**

[![Rust](https://img.shields.io/badge/Rust-2021%20Workspace-000000?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Post-Quantum](https://img.shields.io/badge/PQ--KEM-ML--KEM--768%20(FIPS%20203)-0ea5e9?style=flat-square)](#cryptographic-protocol-pipeline)
[![Zero-Knowledge](https://img.shields.io/badge/ZK--SNARK-Groth16%20BN254-10b981?style=flat-square)](#cryptographic-protocol-pipeline)
[![Smart Contract](https://img.shields.io/badge/Solidity-%5E0.8.24%20FairSwap-6366f1?style=flat-square)](#dual-mode-settlement--fairswap-state-machine)
[![Tests](https://img.shields.io/badge/Tests-33%2F33%20Passing-22c55e?style=flat-square)](#verification--chaos-test-matrix)
[![Chaos Suite](https://img.shields.io/badge/Chaos%20Suite-6%2F6%20Verified-f59e0b?style=flat-square)](#verification--chaos-test-matrix)

**[English](#english) | [Türkçe](#türkçe)**

</div>

---

## English

### Executive Vision

**AegisTransit** replaces permanent cloud storage with **provable, ephemeral, cryptographically fair peer-to-peer file transit**. Files move directly over mutual-TLS 1.3 **QUIC** streams or through a **Reed-Solomon `(k=6, m=4)` blind ephemeral relay swarm** and are **cryptographically zeroized (`0x00` disk overwrite + `sync_all` + unlink)** upon TTL expiry or receipt of a one-time `PurgeToken`.

Strictly separating the **Data Plane** from the **Control Plane**:
- **Never on-chain:** Plaintext file bytes, raw encrypted chunks, filenames, file sizes, or plaintext sender-receiver identity mappings never touch any ledger.
- **On-chain / BFT only:** Salted Zero-Knowledge commitments (`C_transfer`), FairSwap Merkle roots (`R_enc`, `R_plain`), key-commitment hashes (`k_commit`), single-chunk fraud disputes, and cumulative relay bandwidth micro-check vouchers.

---

### Architecture Overview

```mermaid
flowchart LR
    S["Sender (Ed25519 + X25519 + ML-KEM-768)"]
    R["Receiver (Ed25519 + X25519 + ML-KEM-768)"]
    QUIC["QUIC Direct Stream (TLS 1.3 Mutual Auth + BLAKE3 Anti-Poison)"]
    RS["Blind Relay Swarm (Reed-Solomon k=6, m=4 + Zeroize TTL)"]
    LEDGER["Settlement Ledger (BFT-DAG Notary Quorum OR AegisEscrowFairSwap.sol)"]
    ZK["ZK Auditor (Arkworks Groth16 BN254 + Poseidon)"]

    S -->|"Encrypted Chunks + Sibling Paths"| QUIC
    QUIC -->|"Verified 64 KiB Chunks"| R
    S -->|"EncryptedShards via Blind MailboxId"| RS
    RS -->|"Any 6 of 10 Shards + PurgeToken"| R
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
| **Node Identity** | `Ed25519` | Long-term signing identity and QUIC TLS 1.3 mutual-authentication binding (`NodeId`). |
| **Hybrid PQ Key Exchange** | `X25519` + NIST FIPS 203 `ML-KEM-768` | Resistant to *Harvest Now, Decrypt Later*. EK `1184B`, DK `2400B`, CT `1088B`. |
| **Envelope KDF** | `HKDF-SHA3-256` | Derives `K_env` from `ss_classic || ss_pq || Pub_S || Pub_R || SessionId`. |
| **Metadata Encryption** | `ChaCha20-Poly1305` | Encrypts filename and MIME metadata inside `TransferManifest` using `K_env`. |
| **Chunking & Cipher** | `64 KiB` (`65,536 B`) + `Keccak256-CTR` | Deterministic per-chunk stream transformation (`fairswap_transform_chunk`) verifiable inside EVM `^0.8.24`. |
| **Dual Merkle & Streaming** | Dual `Keccak256` Merkle (`0x00`/`0x01`/`0x02`) + `BLAKE3` | `R_plain` & `R_enc` bind on-chain FairSwap proofs; `r_blake3_enc` powers RAM-first P2P verification before disk write. |
| **Erasure & Blind Mailbox** | Reed-Solomon `(k=6, m=4)` + `BLAKE3` | `MailboxId = BLAKE3("aegis-blind-mailbox" || K_env || session_id)`; hides social graph from relays. |
| **Ephemeral Zeroization** | `zeroize` + `0x00` flush + `sync_all` + unlink | Triggered by valid `PurgeToken` preimage or TTL expiration (`secure_zeroize_and_unlink`). |
| **Zero-Knowledge Audit** | Arkworks `Groth16<Bn254>` + `Poseidon` R1CS | Produces `128B` compressed `.zkp` certificate proving delivery commitment & `K_file` opening without exposing file contents or salt. |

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

### Monorepo Structure

```text
aegis-transit/
├── Cargo.toml                         # Rust workspace (resolver = "2")
├── README.md                          # Bilingual documentation (EN + TR)
├── crates/
│   ├── aegis-types/                   # Shared protocol structs, state enums, FairSwap CTR & Keccak Merkle primitives
│   ├── aegis-crypto/                  # Ed25519, X25519, ML-KEM-768, HKDF-SHA3-256, ChaCha20-Poly1305, BLAKE3 streaming
│   ├── aegis-erasure/                 # Reed-Solomon (k, m) sharding/recovery & Blind Mailbox ID derivation
│   ├── aegis-zk/                      # Arkworks Groth16 BN254 Poseidon R1CS prover & independent auditor verifier
│   ├── aegis-net/                     # quinn QUIC transport, mTLS Ed25519 NodeId auth, anti-poisoning, BitVec resume
│   ├── aegis-relay/                   # Blind ephemeral relay server, TTL reaper, secure_zeroize_and_unlink, voucher guard
│   ├── aegis-ledger/                  # SettlementLedger trait, BftDagLedger quorum, EvmLedgerClient & InProcessRevmServer
│   └── aegis-cli/                     # Full `aegis` CLI binary + Axum dashboard API/WebSocket bridge
├── contracts/
│   ├── foundry.toml                   # Foundry config (`via_ir = true`, `optimizer = true`)
│   ├── src/AegisEscrowFairSwap.sol    # Atomic escrow, O(log N) single-leaf fraud proof slashing, relay voucher batching
│   └── test/AegisEscrowFairSwap.t.sol # Foundry unit & fuzz tests
├── apps/
│   └── aegis-dashboard/               # Obsidian Instrumentalism control console (React 18 + TS + Tailwind + 60 FPS Canvas)
├── tests/
│   └── e2e_chaos_suite.rs             # 6 end-to-end cryptographic & chaos fault-injection tests
└── deploy/
    └── sim-cluster/                   # Multi-container Docker Compose cluster (BFT, Anvil, 6 Relays, Dashboard)
```

---

### Quick Start (Local Build, Chaos Demo & Dashboard)

#### 1. Clone & Build

```bash
git clone https://github.com/behzatkarnell/aegis-transit.git
cd aegis-transit

# Build the entire Rust workspace
cargo build --workspace

# Build the React + TypeScript control console
cd apps/aegis-dashboard
npm install
npm run build
cd ../..
```

#### 2. Run the 6-Scenario Live Chaos Demo

```bash
cargo run -p aegis-cli -- demo-chaos
```

This runs all six adversarial scenarios end-to-end in ~17.6 seconds: direct PQ QUIC transfer, 4-of-10 blind relay shutdown + `PurgeToken` zeroization, streaming bit-flip poisoning rejection, single-leaf `O(log N)` FairSwap slashing (both BFT-DAG and EVM `revm`), buyer griefing & reveal timeout protection, and 50-voucher batch replay protection.

#### 3. Launch the Obsidian Instrumentalism Dashboard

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

#### 4. Full CLI Reference (`aegis`)

```bash
# Generate hybrid Ed25519 + X25519 + ML-KEM-768 node identity bundle
aegis keygen --out alice.json

# Start a Blind Ephemeral Relay node
aegis relay start --listen 0.0.0.0:9001 --storage-dir ./relay1 --max-gb 10

# Start a 4-node BFT-DAG notary cluster (or EVM bridge)
aegis ledger start --nodes 4

# Send a file using auto/direct/relay-swarm mode and Reed-Solomon (6, 4)
aegis send ./secret.bin --to bob.json --mode auto --rs 6,4 --ledger bft-dag --price 50

# Receive, verify chunks in RAM, submit pre-receipt, decrypt (or slash on fraud)
aegis receive --session <SESSION_ID> --out ./received

# Produce & independently audit a 128B Groth16 ZK Delivery Certificate
aegis audit prove --session <SESSION_ID> --out delivery.zkp
aegis audit verify delivery.zkp --ledger-url http://127.0.0.1:9100
```

#### 5. Docker Simulation Cluster

```bash
cd deploy/sim-cluster
docker compose up --build
```

Spins up `bft-ledger` (`9100`), `anvil-evm` (`8545`), `relay-1`..`relay-6` (`9001..9006`), `aegis-dashboard-api` (`7070`), and `aegis-web` (`5173`).

---

### Verification & Chaos Test Matrix

| Suite / Target | Result | Scope Verified |
| :--- | :--- | :--- |
| **`cargo test --workspace --offline`** | **33 / 33 PASS** | `aegis-types` (2), `aegis-crypto` (6), `aegis-erasure` (3), `aegis-zk` (3), `aegis-net` (4), `aegis-relay` (4), `aegis-ledger` (5), `e2e_chaos_suite` (6) |
| **`e2e_chaos_suite::test_direct_quic_pq_verified_transfer`** | **PASS** | Multi-MB binary QUIC transfer + PQ KEM + bit-exact reconstruction + `.zkp` audit |
| **`e2e_chaos_suite::test_async_blind_relay_fault_tolerance_and_zeroize`** | **PASS** | `(k=6, m=4)` upload, 4 relays killed mid-flight, full recovery + `PurgeToken` zeroization |
| **`e2e_chaos_suite::test_streaming_chunk_poisoning_rejection`** | **PASS** | Mid-stream 1-bit flip rejected in RAM via Merkle proof, malicious peer banned, fallback succeeds |
| **`e2e_chaos_suite::test_seller_fraud_single_leaf_slashing`** | **PASS** | Single bad plaintext leaf slashed on both `BftDagLedger` & `AegisEscrowFairSwap.sol` (`revm`) |
| **`e2e_chaos_suite::test_buyer_griefing_and_timeout_protection`** | **PASS** | Zero `K_file` leakage prior to `PreReceiptSubmitted`; refund enforced after reveal timeout |
| **`e2e_chaos_suite::test_bandwidth_voucher_batch_settlement_and_replay_guard`** | **PASS** | 50 cumulative vouchers settled in 1 batch; stale/equal `voucher_nonce` replays rejected |
| **`aegis demo-chaos`** | **6 / 6 PASS** | Live end-to-end execution across all adversarial modules in `17,637 ms` |
| **Smart Contract Build (`solc 0.8.26 --via-ir --optimize`)** | **COMPILED** | `AegisEscrowFairSwap.sol` -> `14,202`-byte runtime bytecode (`contracts/out/...`) |
| **Zero-Mock Policy Audit** | **0 VIOLATIONS** | No `todo!()`, `unimplemented!()`, stub hashes, or simulated sleeps in codebase |

---

### Security & Threat Model Matrix

| Threat Vector | Countermeasure Implemented in AegisTransit |
| :--- | :--- |
| **Harvest Now, Decrypt Later (Quantum Adversary)** | Dual `X25519` + `ML-KEM-768` hybrid encapsulation fed into `HKDF-SHA3-256`. |
| **Malicious / Curious Relay Operators** | Relays only hold erasure-coded `EncryptedShard` payloads under blind `MailboxId`; wiped via `zeroize` + `0x00` disk scrub. |
| **Streaming Data Poisoning / Eclipse Peer** | Every `64 KiB` frame carries a Merkle sibling path verified against `R_enc` before touching disk; offending peer is banned. |
| **Buyer Free-Riding ("Never Received It")** | Sender holds `K_file` until Receiver signs `Sig_R` (`submitPreReceipt`) bound to `R_enc`. |
| **Seller Cheating (Corrupt Plaintext Behind Valid `R_enc`)** | Receiver submits 1 corrupted chunk + `O(log N)` Merkle paths to slash Seller collateral via `disputeSingleChunkFraud`. |
| **Relay Micro-Payment Double-Spend / Replay** | Monotonic per-session/per-relay `highestRedeemedNonce` guard rejects older or replayed `BandwidthVoucher`s. |
| **Unauthorized Metadata / Content Exposure in Audit** | `Groth16<Bn254>` proof validates `C_transfer` and `H(K_file)` without revealing plaintext, `K_file`, or `salt_256`. |

---

## Türkçe

### Mimari Vizyon

**AegisTransit**, kalıcı bulut depolama ihtiyacını ortadan kaldırarak sıfır-güven ağlarda **kanıtlanabilir, geçici (ephemeral) ve atomik olarak adil P2P dosya aktarımı** sağlar. Dosyalar karşılıklı TLS 1.3 doğrulamalı **QUIC** akışları üzerinden veya **Reed-Solomon `(k=6, m=4)` kör geçici röle sürüsü** aracılığıyla taşınır; TTL süresi dolduğunda veya tek kullanımlık `PurgeToken` sunulduğunda bellek ve diskten **kriptografik olarak sıfırlanarak (`zeroize` + `0x00` üzerine yazma + `sync_all` + silme)** imha edilir.

**Veri Düzlemi ile Kontrol Düzlemi kesin biçimde ayrılmıştır:**
- **Blokzincire/deftere ASLA yazılmaz:** Dosya içeriği, şifreli parçalar, açık dosya adı, dosya boyutu veya gönderici-alıcı açık kimlik eşleşmeleri.
- **Yalnızca zincirde/defterde tutulur:** Tuzlanmış Sıfır-Bilgi taahhüdü (`C_transfer`), FairSwap Merkle kökleri (`R_enc`, `R_plain`), anahtar taahhüdü (`k_commit`), tek-yaprak sahtekârlık kanıtları ve kümülatif bant genişliği mikro-çekleri.

---

### Kriptografik ve Protokol Özeti

| Katman | Kullanılan İlkel / Algoritma | Teknik Ayrıntı |
| :--- | :--- | :--- |
| **Düğüm Kimliği** | `Ed25519` | Kalıcı imza anahtarı ve QUIC mTLS `NodeId` kimlik bağlaması. |
| **Hibrit Post-Kuantum KEM** | `X25519` + NIST FIPS 203 `ML-KEM-768` | EK `1184B`, DK `2400B`, CT `1088B`; klasik + kuantum paylaşılan sırların `HKDF-SHA3-256` birleşimi (`K_env`). |
| **Üstveri Şifreleme** | `ChaCha20-Poly1305` | Dosya adı ve MIME bilgisi `TransferManifest` içinde yalnızca `K_env` ile şifrelenir. |
| **Blok & Akış Şifreleme** | `64 KiB` (`65,536 B`) + `Keccak256-CTR` | Solidity `^0.8.24` üzerinde deterministik tek-blok çözümü sağlayan `fairswap_transform_chunk` akışı. |
| **Çift Merkle & BLAKE3** | Çift `Keccak256` (`0x00`/`0x01`/`0x02`) + `BLAKE3` | `R_plain` ve `R_enc` zincir üstü FairSwap kanıtını, `r_blake3_enc` ise disk öncesi anlık RAM doğrulamasını sağlar. |
| **Erasure Coding & Kör Adres** | Reed-Solomon `(k=6, m=4)` + `BLAKE3` | `MailboxId = BLAKE3("aegis-blind-mailbox" || K_env || session_id)`; röleler kimin kime veri attığını bilmez. |
| **Atomik Uzlaşma (Çift Mod)** | `BftDagLedger` & `AegisEscrowFairSwap.sol` | **Mod A:** `3f+1` noterli `2f+1` kuorum defteri ve adli gözetim raporu; **Mod B:** `solc 0.8.26 --via-ir --optimize` ile derlenmiş `14,202 B` EVM L2 kontratı. |
| **Sıfır-Bilgi Denetim** | Arkworks `Groth16<Bn254>` + `Poseidon` R1CS | Dosya içeriğini ve `salt_256` değerini gizleyerek `128B` sıkıştırılmış `.zkp` teslimat sertifikası üretir ve doğrular. |

---

### Hızlı Başlangıç (Kurulum, Kaos Testi ve Arayüz)

```bash
# 1. Depoyu klonlayın ve Rust çalışma alanını derleyin
git clone https://github.com/behzatkarnell/aegis-transit.git
cd aegis-transit
cargo build --workspace

# 2. Modern kontrol panelini derleyin (Obsidian Instrumentalism + 60 FPS Canvas Simülatörü)
cd apps/aegis-dashboard
npm install
npm run build
cd ../..

# 3. 33/33 birim + kaos testini çalıştırın
cargo test --workspace --offline

# 4. 6 senaryolu canlı kaos gösterisini çalıştırın (~17.6 sn)
cargo run -p aegis-cli -- demo-chaos

# 5. Web kontrol panelini başlatın ve tarayıcıda açın: http://127.0.0.1:17070
cargo run -p aegis-cli -- dashboard --listen 127.0.0.1:17070 --static-dir apps/aegis-dashboard/dist
```

#### Çoklu Konteyner Kümesi (Docker Compose)

```bash
cd deploy/sim-cluster
docker compose up --build
```

`bft-ledger` (`9100`), `anvil-evm` (`8545`), `relay-1..relay-6` (`9001..9006`), `aegis-dashboard-api` (`7070`) ve `aegis-web` (`5173`) servislerini tek komutla ayağa kaldırır.

---

### Temel CLI Komutları (`aegis`)

- `aegis keygen --out profil.json` — `Ed25519` + `X25519` + `ML-KEM-768` hibrit anahtar demeti oluşturur.
- `aegis relay start --listen 0.0.0.0:9001 --storage-dir ./relay1 --max-gb 10` — Kör geçici röle düğümünü başlatır.
- `aegis ledger start --nodes 4` — `3f+1` düğümlü yerel BFT-DAG noter kümesini başlatır.
- `aegis send <dosya> --to alici.json --mode auto --rs 6,4 --ledger bft-dag --price 50` — Taahhüdü yazar, şeritleri dağıtır ve ön-imza gelince `K_file` anahtarını açar.
- `aegis receive --session <id> --out ./cikti` — Doğrulanabilir akışla indirir, ön-imza atar; bozuk blokta tek-yaprak `disputeSingleChunkFraud` kanıtıyla göndericiyi slash eder.
- `aegis audit prove --session <id> --out sertifika.zkp` & `aegis audit verify sertifika.zkp` — İçerik sızdırmayan `128B` Groth16 ZK teslimat sertifikası üretir ve bağımsız doğrular.
- `aegis demo-chaos` — Tüm normal, röle çökmesi, veri zehirleme, sahte anahtar slashing ve kupon replay senaryolarını canlı çalıştırır.

---

### Doğrulama Özeti

- **`cargo test --workspace --offline`**: **33 / 33 PASS** (`e2e_chaos_suite` 6/6 dahil)
- **`aegis demo-chaos`**: **6 / 6 PASS** (`17,637 ms`)
- **`AegisEscrowFairSwap.sol`**: `solc 0.8.26 --via-ir --optimize` ile `14,202`-bayt çalışma zamanı baytkodu derlendi ve `revm` üzerinde tek-yaprak slashing testinden geçti
- **Sıfır Sahte Kod Politikası**: Kod tabanının hiçbir yerinde `todo!()`, `unimplemented!()`, sahte özet veya yapay `sleep()` simülasyonu bulunmaz
