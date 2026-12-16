# AegisTransit

> **Ephemeral Verifiable P2P Transit & Atomic FairSwap Settlement Protocol**  
> *Zero-Trust Data Plane Security with Post-Quantum Cryptography & Hardware-Grade Ephemeral Mailboxes*

---

## Table of Contents / İçindekiler
1. [Türkçe Dokümantasyon](#türkçe-dokümantasyon)
   - [1. Yönetici Vizyonu: Neden Geçici ve Doğrulanabilir P2P Transit?](#1-yönetici-vizyonu-neden-geçici-ve-doğrulanabilir-p2p-transit)
   - [2. Sistem Mimarisi ve Akış Diyagramları](#2-sistem-mimarisi-ve-akış-diyagramları)
   - [3. CLI Referansı ve Komut Kılavuzu](#3-cli-referansı-ve-komut-kılavuzu)
   - [4. Adım Adım Kurulum, Test ve Hızlı Başlangıç](#4-adım-adım-kurulum-test-ve-hızlı-başlangıç)
   - [5. Güvenlik ve Tehdit Modeli Raporu](#5-güvenlik-ve-tehdit-modeli-raporu)
2. [English Documentation](#english-documentation)
   - [1. Executive Vision: Why Ephemeral Verifiable P2P Transit?](#1-executive-vision-why-ephemeral-verifiable-p2p-transit)
   - [2. System Architecture & Flow Diagrams](#2-system-architecture--flow-diagrams)
   - [3. CLI Reference & Command Guide](#3-cli-reference--command-guide)
   - [4. Step-by-Step Build, Test & Quickstart](#4-step-by-step-build-test--quickstart)
   - [5. Security & Threat Model Report](#5-security--threat-model-report)

---

# Türkçe Dokümantasyon

## 1. Yönetici Vizyonu: Neden Geçici ve Doğrulanabilir P2P Transit?

Modern kurumsal ve sıfır-güven (zero-trust) ağlarında, geleneksel bulut depolama ve merkezi aktarım mekanizmaları kritik güvenlik açıkları barındırmaktadır:
- **Veri Sızıntısı ve Kalıcılık (Data Persistence & Leakage):** Bulutta saklanan veriler, uzun süreli depolama nedeniyle yetkisiz erişimlere ve içeriden sızdırma (insider threat) risklerine maruz kalır.
- **Kriptografik Zafiyetler (Harvest-Now-Decrypt-Later):** Geleneksel anahtar değişim algoritmaları, gelecekteki kuantum bilgisayarlar tarafından çözülme riski taşır.
- **Satıcı ve Alıcı Anlaşmazlıkları (FairSwap Dilemma):** Veriyi göndermeden ödeme yapmama veya ödeme almadan veriyi teslim etme riski, güvenilir aracıları zorunlu kılar.

**AegisTransit**, Control Plane (Kontrol Düzlemi - BFT Lider ve Akıllı Sözleşmeler) ile Data Plane (Veri Düzlemi - Kör Ephemeral Röleler ve P2P) tamamen birbirinden ayrılarak bu sorunları kökten çözer. Veriler disk üzerinde asla kalıcı olarak saklanmaz; `tmpfs` bellek üstü geçici alanlarda ve Reed-Solomon kodlu kör rölelerde yaşar, teslimat onaylandığı anda kriptografik olarak sıfırlanır (`Zeroize`).

---

## 2. Sistem Mimarisi ve Akış Diyagramları

### Sistem Monorepo ve Data/Control Plane Mimarisi
```mermaid
flowchart TD
    subgraph Control_Plane ["Control Plane (BFT Ledger & EVM Settlement)"]
        A["aegis-ledger (BFT Consensus)"]
        B["anvil-evm (Smart Contract FairSwap)"]
    end

    subgraph Data_Plane ["Data Plane (Ephemeral P2P & Blind Relays)"]
        C["sender-node (Encrypted Chunks)"]
        D["relay-1 to relay-6 (tmpfs / Blind Mailbox)"]
        E["receiver-node (Reed-Solomon Reconstruction)"]
    end

    subgraph Management_Plane ["Management & Monitoring"]
        F["aegis-dashboard-api (Port 7070)"]
        G["aegis-web (React UI on Port 5173)"]
    end

    C -->|"RS Encoding + KEM Encryption"| D
    D -->|"Blind Rendezvous Fetch"| E
    A & B -->|"State Verification & Slashing"| C & E
    F -->|"Metrics & Telemetry"| A & D
    G -->|"REST / WebSocket"| F
```

### Kapsüllenmiş Hibrit PQ KEM + FairSwap Dual Merkle + Groth16 ZK Akış Diyagramı
```mermaid
sequenceDiagram
    autonumber
    participant Sender as Alıcı / Gönderici (Sender)
    participant Relay as Kör Ephemeral Röle (Relay Cluster)
    participant Ledger as BFT Ledger / EVM L2
    participant Receiver as Alıcı (Receiver)

    Sender->>Sender: Hybrid KEM (Ed25519 + X25519 + ML-KEM-768) anahtar üretimi
    Sender->>Sender: Veriyi chunk'lara ayırıp BLAKE3 Dual Merkle (R_plain, R_enc) oluştur
    Sender->>Relay: Şifrelenmiş chunk'ları ve RS (k=6, m=4) kör paketleri yükle
    Relay-->>Receiver: Kör Rendezvous Mailbox üzerinden chunk bildirimleri
    Receiver->>Relay: Şifreli chunk'ları çek ve doğrula
    Receiver->>Ledger: PreReceiptSubmitted (Groth16 ZK Proof-of-Delivery gönder)
    Sender->>Ledger: KeyRevealed (Simetrik anahtarı zincire açığa vur)
    Ledger->>Receiver: Key ile chunk'ları çöz ve teslimatı kesinleştir (Finalized)
```

### Atomik Takas Durum Makinesi (Atomic Settlement State Machine)
```mermaid
flowchart LR
    Committed["Committed (Escrow locked)"] --> PreReceiptSubmitted["PreReceiptSubmitted (ZK Proof verified)"]
    PreReceiptSubmitted --> KeyRevealed["KeyRevealed (Decryption key published)"]
    KeyRevealed --> Finalized["Finalized (Funds released to sender)"]
    Committed --> ExpiredRefunded["ExpiredRefunded (Timeout -> Buyer Refund)"]
    PreReceiptSubmitted --> DisputedSlashed["DisputedSlashed (Fraud -> Seller Slashed)"]
```

### Reed-Solomon Blind Rendezvous Mailbox ve PurgeToken Sıfırlama Yaşam Döngüsü
```mermaid
flowchart TD
    A["Chunk Gönderimi (k=6, m=4)"] --> B["Relay tmpfs Bellek Depolama"]
    B --> C["Alıcı İndirme ve Doğrulama"]
    C --> D["PurgeToken Oluşturma ve İmzalama"]
    D --> E["Kriptografik Zeroize (Bellek Sıfırlama)"]
    E --> F["Disk/RAM İz Bırakmama Garantisi"]
```

---

## 3. CLI Referansı ve Komut Kılavuzu

AegisTransit CLI (`aegis`), tam donanımlı bir sıfır-güven komut seti sunar:

- `aegis keygen`: Post-quantum hibrit anahtar çifti üretir (`Ed25519 + X25519 + ML-KEM-768`).
- `aegis relay start --listen <ADDR> --storage-dir <DIR> --max-gb <GB>`: Kör ephemeral röle düğümünü başlatır.
- `aegis ledger start --nodes <N> --listen <ADDR>`: BFT mutabakat ve denetim defterini başlatır.
- `aegis send --recipient <PUBKEY> --file <PATH> --relays <ADDR_LIST>`: Dosyayı şifreleyerek kör röleler üzerinden P2P gönderir.
- `aegis receive --mailbox <ID> --output <PATH>`: Kör rölelerden şifreli parçaları indirir, doğrular ve çözer.
- `aegis audit prove --proof-id <ID>`: Groth16 ZK teslimat kanıtı üretir.
- `aegis audit verify --proof <PATH>`: ZK teslimat kanıtını doğrular.
- `aegis dashboard --listen <ADDR>`: Kontrol paneli API sunucusunu başlatır.
- `aegis demo-chaos`: Sistem üzerinde rastgele ağ kesintileri ve röle çöküşleri simüle ederek direnç test eder.

---

## 4. Adım Adım Kurulum, Test ve Hızlı Başlangıç

### Gereksinimler
- Rust (1.83+ Editions) & Cargo
- Docker & Docker Compose v2+
- Node.js 22+ (Dashboard geliştirme için)

### Tek Komutla Hızlı Başlangıç (Docker Simülasyon Kümesi)
```bash
# Docker Compose ile tam simülasyon kümesini ayağa kaldırın
cd deploy/sim-cluster
./run-cluster.sh --mode docker --action up

# Veya Windows PowerShell ile:
cd deploy/sim-cluster
.\run-cluster.ps1 -Mode docker -Action up
```

### Workspace Testlerini Çalıştırma
```bash
cargo test --workspace
```

---

## 5. Güvenlik ve Tehdit Modeli Raporu

1. **Harvest-Now-Decrypt-Later Kuantum Direnci:** Tüm anahtar değişim ve şifreleme işlemlerinde ML-KEM-768 post-quantum algoritması X25519 ve Ed25519 ile hibrit olarak harmanlanmıştır.
2. **Streaming Chunk Anti-Poisoning:** BLAKE3 dual Merkle ağaçları sayesinde bozuk veya zehirlenmiş chunk'lar anında izole edilir ve gönderici cezalandırılır.
3. **Satıcı Dolandırıcılığı O(log N) Slashing:** Satıcı hatalı veri gönderdiğinde, BFT ledger akıllı sözleşmeleri O(log N) karmaşıklıkla kanıtı doğrular ve teminatı yakar.
4. **Alıcı Griefing Koruması:** Ön-makbuz (Pre-Receipt) mekanizması ile alıcının anahtarı alıp ödemeyi reddetmesi engellenir.
5. **Röle Körlüğü ve Kriptografik Zeroize:** Röleler verinin içeriğini asla göremez (`Blind Relay`). Teslimat sonrasında `PurgeToken` ile bellek güvenli bir şekilde sıfırlanır.
6. **Bandwidth Voucher Replay Koruması:** Voucher'lar nonce ve zamanaşımı imzalarıyla korunur, yeniden oynatma (replay) saldırıları imkansızdır.

---
---

# English Documentation

## 1. Executive Vision: Why Ephemeral Verifiable P2P Transit?

In modern enterprise and zero-trust networks, traditional cloud storage and centralized transit mechanisms present severe systemic vulnerabilities:
- **Data Persistence & Leakage:** Long-term cloud storage exposes sensitive payloads to unauthorized access, surveillance, and insider threats.
- **Cryptographic Vulnerabilities (Harvest-Now-Decrypt-Later):** Classical key exchange algorithms remain vulnerable to retrospective decryption by future quantum computers.
- **FairSwap Dilemma & Disputes:** Exchanging high-value data without trusting escrow agents risks non-delivery or non-payment.

**AegisTransit** completely decouples the Control Plane (BFT Ledger & Smart Contracts) from the Data Plane (Blind Ephemeral Relays & P2P). Data payloads never reside on persistent disks; they transit through `tmpfs` in-memory scratchpads and Reed-Solomon encoded blind relays, undergoing cryptographic zeroization (`Zeroize`) the instant delivery is cryptographically verified.

---

## 2. System Architecture & Flow Diagrams

### System Monorepo & Data/Control Plane Architecture
```mermaid
flowchart TD
    subgraph Control_Plane ["Control Plane (BFT Ledger & EVM Settlement)"]
        A["aegis-ledger (BFT Consensus)"]
        B["anvil-evm (Smart Contract FairSwap)"]
    end

    subgraph Data_Plane ["Data Plane (Ephemeral P2P & Blind Relays)"]
        C["sender-node (Encrypted Chunks)"]
        D["relay-1 to relay-6 (tmpfs / Blind Mailbox)"]
        E["receiver-node (Reed-Solomon Reconstruction)"]
    end

    subgraph Management_Plane ["Management & Monitoring"]
        F["aegis-dashboard-api (Port 7070)"]
        G["aegis-web (React UI on Port 5173)"]
    end

    C -->|"RS Encoding + KEM Encryption"| D
    D -->|"Blind Rendezvous Fetch"| E
    A & B -->|"State Verification & Slashing"| C & E
    F -->|"Metrics & Telemetry"| A & D
    G -->|"REST / WebSocket"| F
```

### Hybrid PQ KEM + FairSwap Dual Merkle + Groth16 ZK Sequence Diagram
```mermaid
sequenceDiagram
    autonumber
    participant Sender as Sender Node
    participant Relay as Blind Ephemeral Relay Cluster
    participant Ledger as BFT Ledger / EVM L2
    participant Receiver as Receiver Node

    Sender->>Sender: Generate Hybrid KEM Keypair (Ed25519 + X25519 + ML-KEM-768)
    Sender->>Sender: Chunk payload & build BLAKE3 Dual Merkle (R_plain, R_enc)
    Sender->>Relay: Push encrypted chunks & RS (k=6, m=4) blind shards
    Relay-->>Receiver: Blind Rendezvous Mailbox chunk notifications
    Receiver->>Relay: Pull & verify encrypted chunks
    Receiver->>Ledger: Submit PreReceiptSubmitted (Groth16 ZK Proof-of-Delivery)
    Sender->>Ledger: Submit KeyRevealed (Publish symmetric decryption key on-chain)
    Ledger->>Receiver: Release decryption key & finalize transfer (Finalized)
```

### Atomic Settlement State Machine
```mermaid
flowchart LR
    Committed["Committed (Escrow locked)"] --> PreReceiptSubmitted["PreReceiptSubmitted (ZK Proof verified)"]
    PreReceiptSubmitted --> KeyRevealed["KeyRevealed (Decryption key published)"]
    KeyRevealed --> Finalized["Finalized (Funds released to sender)"]
    Committed --> ExpiredRefunded["ExpiredRefunded (Timeout -> Buyer Refund)"]
    PreReceiptSubmitted --> DisputedSlashed["DisputedSlashed (Fraud -> Seller Slashed)"]
```

### Reed-Solomon Blind Rendezvous Mailbox & PurgeToken Zeroize Lifecycle
```mermaid
flowchart TD
    A["Chunk Ingestion (k=6, m=4)"] --> B["Relay tmpfs In-Memory Buffer"]
    B --> C["Receiver Retrieval & Verification"]
    C --> D["PurgeToken Generation & Signing"]
    D --> E["Cryptographic Zeroize (Memory Wipe)"]
    E --> F["Zero Disk/RAM Footprint Guarantee"]
```

---

## 3. CLI Reference & Command Guide

The AegisTransit CLI (`aegis`) provides a production-grade zero-trust command set:

- `aegis keygen`: Generates a post-quantum hybrid keypair (`Ed25519 + X25519 + ML-KEM-768`).
- `aegis relay start --listen <ADDR> --storage-dir <DIR> --max-gb <GB>`: Starts a blind ephemeral relay node.
- `aegis ledger start --nodes <N> --listen <ADDR>`: Initializes the BFT consensus and audit ledger.
- `aegis send --recipient <PUBKEY> --file <PATH> --relays <ADDR_LIST>`: Encrypts and transmits a file P2P across blind relays.
- `aegis receive --mailbox <ID> --output <PATH>`: Pulls, verifies, and decrypts shards from blind relays.
- `aegis audit prove --proof-id <ID>`: Generates a Groth16 ZK delivery proof.
- `aegis audit verify --proof <PATH>`: Verifies a ZK delivery proof.
- `aegis dashboard --listen <ADDR>`: Starts the dashboard API telemetry server.
- `aegis demo-chaos`: Simulates network disruptions and relay failures to test fault tolerance.

---

## 4. Step-by-Step Build, Test & Quickstart

### Prerequisites
- Rust (1.83+ Editions) & Cargo
- Docker & Docker Compose v2+
- Node.js 22+ (for dashboard development)

### Single-Command Quickstart (Docker Simulation Cluster)
```bash
# Launch the full simulation cluster via Docker Compose
cd deploy/sim-cluster
./run-cluster.sh --mode docker --action up

# Or via Windows PowerShell:
cd deploy/sim-cluster
.\run-cluster.ps1 -Mode docker -Action up
```

### Running Workspace Tests
```bash
cargo test --workspace
```

---

## 5. Security & Threat Model Report

1. **Harvest-Now-Decrypt-Later Quantum Resistance:** All key encapsulations and symmetric wrappers incorporate ML-KEM-768 hybridized with X25519 and Ed25519.
2. **Streaming Chunk Anti-Poisoning:** BLAKE3 dual Merkle trees immediately isolate poisoned chunks and attribute misbehavior to specific senders.
3. **Seller Fraud O(log N) Slashing:** Fraudulent data delivery is proven on-chain with O(log N) verification complexity, instantly slashing malicious seller escrow.
4. **Buyer Griefing Pre-Receipt Protection:** Pre-receipt ZK proofs prevent buyers from withholding decryption acknowledgments after retrieving shards.
5. **Relay Blindness & Cryptographic Zeroize:** Relays are strictly blind (`Blind Relay`), inspecting only encrypted payloads. Upon verified delivery, `PurgeToken` triggers secure memory zeroization.
6. **Bandwidth Voucher Replay Protection:** Cryptographic vouchers incorporate strict nonces and temporal bounds to prevent replay attacks across relay nodes.
