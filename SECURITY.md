# Security Policy & Cryptographic Architecture

> **⚠️ IMPORTANT AUDIT STATUS NOTICE (PRE-AUDIT / EXPERIMENTAL SOFTWARE)**
>
> **AegisTransit has NOT undergone an independent third-party cryptographic security audit or formal verification.**
> All cryptographic constructions, zero-knowledge circuits, network transport verifiers, BFT-DAG ledger logic, and Solidity smart contracts in this repository must be treated as **experimental / pre-audit software**. Do **not** deploy AegisTransit in regulated, classified, high-value financial, or production mission-critical environments without first conducting an independent cryptographic and smart-contract security audit and replacing the experimental deterministic Groth16 SRS setup described below.

---

## 1. Cryptographic Inventory

Every cryptographic primitive, crate dependency, exact `Cargo.lock` version, standard, key/proof size, and domain separation tag used in AegisTransit is listed below:

| Component / Layer | Algorithm / Construction | Crate & Exact `Cargo.lock` Version | Standard / Specification | Key / Proof Sizes & Domain Tags |
| :--- | :--- | :--- | :--- | :--- |
| **Node Identity & Signatures** | Ed25519 + BLAKE3 `NodeId` | `ed25519-dalek` `2.2.0` | RFC 8032 | 32 B seed, 32 B verifying key, 64 B signature; strict verification (`verify_strict`). Domain tags: `AEGIS_NODE_ID_V1` (`NodeId`, 32 B), `AEGIS_PUB_BUNDLE_V1`, `AEGIS_MANIFEST_V1`, `AEGIS_SHARD_UPLOAD_V1` (ephemeral Ed25519), `AEGIS_PRE_RECEIPT`, `AEGIS_BANDWIDTH_VOUCHER_V1`, `AEGIS_CONFIRM_DELIVERY_V1` |
| **Classical ECDH** | X25519 Ephemeral-Static ECDH | `x25519-dalek` `2.0.1` | RFC 7748 | 32 B static secret, 32 B public key, 32 B ephemeral public key, 32 B shared secret; all-zero low-order shared secrets rejected via `ConstantTimeEq` |
| **Post-Quantum KEM** | ML-KEM-768 | `fips203` `0.4.3` | NIST FIPS 203 | **1,184 B** encapsulation key (`EK`), **2,400 B** decapsulation key (`DK`), **1,088 B** ciphertext (`CT`), 32 B shared secret |
| **Hybrid Key Derivation** | `HKDF-SHA3-256` | `hkdf` `0.12.4` + `sha3` `0.10.9` | RFC 5869 + NIST FIPS 202 | Combines `ss_classic (32 B) \|\| ss_pq (32 B)` with salt `session_id (32 B)` and info `aegis-v1-hybrid-kem \|\| sender_ed25519_pub \|\| receiver_ed25519_pub \|\| session_id` → 32 B `K_env` |
| **Metadata AEAD** | ChaCha20-Poly1305 | `chacha20poly1305` `0.10.1` | RFC 8439 | 32 B key (`blake3::derive_key("aegis-v1-metadata-aead-key", K_env)`), 12 B random `OsRng` nonce, 16 B Poly1305 tag, AAD = `session_id` (32 B) |
| **FairSwap Cipher & Dual Merkle** | `Keccak256-CTR` + Binary Keccak256 Merkle (`R_plain`, `R_enc`) | `sha3` `0.10.9` (`Keccak256`) | Keccak-256 (EVM-compatible) | 32 B `K_file`, 64 KiB (`65,536 B`) chunks; bit-exact with `AegisEscrowFairSwap.sol`. Domain tags: `AEGIS_CHUNK_KEY_V1`, `AEGIS_KEY_COMMIT_V1`, `AEGIS_COMMIT_V1` (fallback), leaf/node tags `0x00` (`R_plain`), `0x01` (`R_enc`), `0x02` (internal); padded with `[0u8; 32]` |
| **Streaming Integrity & Blind Mailbox** | BLAKE3 Merkle (`r_blake3_enc`), `MailboxId`, `PurgeCommit` | `blake3` `1.8.9` | BLAKE3 | 32 B digests/roots. Domain tags: `AEGIS_B3_ENC_LEAF_V1`, `AEGIS_B3_ENC_NODE_V1`, `aegis-blind-mailbox` (`MailboxId`), `AEGIS_PURGE_COMMIT_V1` (`purge_commit`), `AEGIS_RECV_TAG`, `AEGIS_CHAIN_OF_CUSTODY_V1` |
| **Zero-Knowledge Proof-of-Delivery** | Groth16 zk-SNARK over BN254 + R1CS Poseidon Sponge | `ark-groth16` `0.4.0`, `ark-bn254` `0.4.0`, `ark-crypto-primitives` `0.4.0` | Groth16 + Poseidon (`rate=2`, `cap=1`, `alpha=5`, `8` full / `57` partial rounds) | 10 public `Fr` inputs (`r_plain_{lo,hi}`, `r_enc_{lo,hi}`, `sender_{lo,hi}`, `receiver_{lo,hi}`, `zk_key_tag`, `c_transfer_fr`), 4 private `Fr` witnesses (`k_file_{lo,hi}`, `salt_{lo,hi}`). Domain tags: `AEGIS_BN254_POSEIDON_ARK_V1`, `AEGIS_KEY_ZK`, `AEGIS_COMMIT_V1`. **⚠️ Experimental SRS limitation:** See §1.1 below |
| **Erasure Coding** | Reed-Solomon over `GF(2^8)` | `reed-solomon-erasure` `6.0.0` | Systematic Vandermonde RS over `GF(2^8)` | Default `(k=6, m=4)` (tolerates up to 4 missing/offline relays out of 10; max `256` total shards); shards signed with ephemeral Ed25519 keys |
| **EVM L2 Settlement Signatures** | secp256k1 ECDSA (`EIP-191` `personal_sign` + `EIP-2` low-S) | `k256` `0.13.4` | SEC 1 / secp256k1 + EIP-191 + EIP-2 | 32 B secret key, 20 B Ethereum address, 65 B `r \|\| s \|\| v` (`v ∈ {27, 28}`), `s <= SECP256K1_HALF_N` enforced in both Rust and `AegisEscrowFairSwap.sol` |
| **Mutual TLS P2P Transport** | Mutual TLS 1.3 over QUIC | `quinn` `0.11.12`, `rustls` `0.23.49`, `rcgen` `0.13.2` | TLS 1.3 (RFC 8446) / QUIC (RFC 9000) / PKCS#8 (RFC 8410) | ALPN `aegis-transit/1`, discovery SNI `aegis.p2p`. Custom `P2pEd25519CertVerifier` enforces Ed25519-only TLS 1.3 (`SignatureScheme::ED25519`, TLS 1.2 rejected) and pins `node-<node_id>.aegis.p2p` + `ed25519-<pubkey>.aegis.p2p` SANs |
| **Constant-Time & Memory Wiping** | Constant-time ops & deterministic drop zeroization | `subtle` `2.6.1`, `zeroize` `1.9.2` | Rust memory zeroization & constant-time traits | `ConstantTimeEq` for X25519 shared secret validation; `Zeroize`, `ZeroizeOnDrop`, and `Zeroizing<T>` for secret profiles, session keys, purge tokens, and relay shard buffers |

### 1.1 Experimental Groth16 SRS Notice (`AEGIS_GROTH16_BN254_DELIVERY_SRS_V1`)

In `crates/aegis-zk/src/lib.rs` (`ZkDeliveryEngine::initialize`), the Groth16 `ProvingKey` and `VerifyingKey` for `DeliveryProofCircuit` are generated via `Groth16::<Bn254>::circuit_specific_setup` using a **deterministic seed**:

```rust
let srs_seed = *blake3::hash(b"AEGIS_GROTH16_BN254_DELIVERY_SRS_V1").as_bytes();
let mut srs_rng = StdRng::from_seed(srs_seed);
```

Because `srs_seed` is a public constant in source code, **anyone can reconstruct the setup randomness ("toxic waste") and forge Groth16 proofs** against the corresponding `VerifyingKey`. This deterministic setup exists solely for reproducible offline builds, CI verification, and protocol demonstration. Before deploying AegisTransit against untrusted provers or auditors, the circuit setup **must** be replaced with an audited Multi-Party Computation (MPC) Powers-of-Tau + circuit-specific Phase 2 ceremony (or a transparent proof system).

---

## 2. Memory Safety & `Zeroize` Realities

AegisTransit is implemented in safe Rust across its workspace crates and applies explicit secret-hygiene controls, but userspace zeroization has inherent OS and hardware boundaries that operators must mitigate.

### 2.1 Implemented Controls in Codebase
- **In-Memory Zeroization (`zeroize`):**
  - `SecretKeyProfile` (`ed25519_seed`, `x25519_secret`, `ml_kem_768_dk`, `evm_secret_key`) and `PurgeToken` (`purge_secret`) derive `Zeroize` and `ZeroizeOnDrop`.
  - Ephemeral secrets and intermediate key material—including `ed25519_seed` during `generate_key_profile`, X25519/ML-KEM shared secrets and `ikm` in `derive_hybrid_k_env`, metadata AEAD keys, `k_file`/`salt_256` guards in `ZkDeliveryEngine::prove`, PKCS#8 DER buffers in `aegis-net`, and serialized shard/manifest buffers in `RelayStorage`—are wrapped in `Zeroizing<T>` or explicitly zeroized with `.zeroize()`.
- **Cryptographic Disk Destruction (`secure_zeroize_and_unlink`):**
  - In `crates/aegis-relay/src/storage.rs`, when a receiver submits a valid `PurgeToken` (verified against `purge_commit = BLAKE3("AEGIS_PURGE_COMMIT_V1" || purge_secret)`) or when the background TTL reaper sweeps an expired mailbox (`now_unix > ttl_expiry_unix`), `secure_zeroize_and_unlink` overwrites the file on disk in place with `0x00` bytes (in 64 KiB chunks), calls `file.sync_all()`, closes the handle, and unlinks the file with `fs::remove_file`.
- **Ephemeral RAM-Backed Relay Storage (`tmpfs`):**
  - `deploy/sim-cluster/docker-compose.yml` mounts `/ephemeral/relay{1..6}` as `tmpfs` (`size=512M,mode=1777`) for every Blind Relay container so shards and manifests reside in volatile RAM rather than persistent block storage.

### 2.2 Honest OS, Allocator & Hardware Limitations
Userspace `zeroize` and file overwriting **cannot** guarantee data destruction on their own across the following layers:

1. **Copy-on-Write (CoW) Filesystems, Journaling & SSD Wear-Leveling:** On CoW filesystems (e.g., Btrfs, ZFS, APFS), journaled filesystems, or NAND flash SSDs with FTL wear-leveling, `OpenOptions::write` + `sync_all()` may write `0x00` blocks to newly allocated physical sectors while leaving prior ciphertext/manifest blocks intact until TRIM/garbage collection.
2. **OS Swap, Pagefiles & Hibernation:** The AegisTransit binaries do **not** currently invoke `mlock()`/`VirtualLock()` or disable swap. Under memory pressure or system hibernation, secret key material (`SecretKeyProfile`, `K_env`, `K_file`) or `tmpfs` relay shards may be paged out to unencrypted disk swap.
3. **Core Dumps & Crash Reports:** Uncaught panics or OS signals can write process memory—including active keys—to core dump files unless disabled at the OS/container level.
4. **Compiler & Allocator Copies:** Calling `Clone` on structs such as `SecretKeyProfile`, reallocating dynamic buffers (`Vec<u8>` like `ml_kem_768_dk` or `EncryptedShard::payload`), or passing values by move before `Drop` can leave unzeroized copies in freed heap chunks or CPU registers/stack frames outside `zeroize`'s compiler-barrier reach.
5. **Physical DRAM Remanence:** Cold-boot attacks or physical DMA/PCIe snooping against unencrypted host RAM are outside software userspace memory-wiping guarantees.

### 2.3 Required Operator Mitigations
Operators running Blind Relays or high-sensitivity sender/receiver nodes should enforce:
- **Mount relay `--storage-dir` on `tmpfs` (RAM-only)** with swap disabled on that mount (as configured in `deploy/sim-cluster/docker-compose.yml`), and never point `--storage-dir` at an unencrypted persistent SSD/HDD for sensitive workloads.
- **Disable OS swap** (`swapoff -a`, or encrypted ephemeral swap) and enforce `RLIMIT_CORE=0` (`ulimit -c 0`) in service units and container specs.
- **Enable full-disk encryption (FDE)** on sender/receiver hosts storing `SecretKeyProfile` keyfiles, and restrict file permissions (`0600` / owner-only).

---

## 3. Threat Model Matrix

### 3.1 In-Scope Threats & Protocol Mitigations

| Threat / Adversary Goal | Mitigation in AegisTransit | Enforcement Location |
| :--- | :--- | :--- |
| **Harvest Now, Decrypt Later (HNDL)** by passive network/relay eavesdroppers | Hybrid KEM (`X25519` + `NIST FIPS 203 ML-KEM-768`) combined via `HKDF-SHA3-256` binds ephemeral ECDH forward secrecy with post-quantum KEM security to derive `K_env`, protecting `FileMetadataPlain` (ChaCha20-Poly1305). Payload chunks use fresh 256-bit `K_file` per session. | `crates/aegis-crypto/src/identity.rs`, `fairswap.rs` |
| **Curious or Malicious Blind Relays** attempting identity correlation, payload inspection, or retention | Payloads are encrypted client-side before RS `(6, 4)` sharding; `MailboxId` is derived blindly from `K_env` and `SessionId`; shard headers are signed with fresh one-time ephemeral Ed25519 keys; strict TTL reaper and `PurgeToken` (`BLAKE3("AEGIS_PURGE_COMMIT_V1" \|\| purge_secret)`) trigger immediate `secure_zeroize_and_unlink`. Reed-Solomon parity tolerates up to `m` (default 4 of 10) offline/malicious relays. | `crates/aegis-erasure/src/lib.rs`, `crates/aegis-relay/src/storage.rs` |
| **Streaming Chunk Poisoning / DoS** over P2P QUIC | Every `VerifiedChunkFrame` is verified in O(log N) immediately upon arrival against `r_enc` (Keccak256) and `r_blake3_enc` (BLAKE3). Invalid chunks trigger `-200` reputation penalty (`POISON_SLASH_PENALTY`) and immediate peer blacklisting (`PeerReputationBook::slash_poisoned_chunk`), while `ChunkResumeStore` preserves verified chunks for resume. | `crates/aegis-net/src/{merkle.rs,reputation.rs,resume.rs,transfer.rs}` |
| **Seller Equivocation / Corrupted Ciphertext Fraud** | After `revealKey` publishes `K_file` matching `kCommit`, any mismatched chunk is proven in O(log N) via `SingleChunkFraudProof` (`disputeSingleChunkFraud` in `AegisEscrowFairSwap.sol` or `BftDagLedger`). Deterministic `Keccak256-CTR` decryption in Solidity/Rust detects a single bad leaf and instantly slashes seller collateral + refunds escrow to the buyer. | `crates/aegis-crypto/src/fairswap.rs`, `contracts/src/AegisEscrowFairSwap.sol` |
| **Buyer Free-Riding** (consuming data without paying) | File chunks are encrypted under `K_file` during transit. Seller only reveals `K_file` on-chain/to the ledger after the buyer locks escrow and submits a signed `PreReceipt` (`AEGIS_PRE_RECEIPT`) committing to `r_enc`. | `crates/aegis-crypto/src/fairswap.rs`, `contracts/src/AegisEscrowFairSwap.sol`, `crates/aegis-ledger/src/bft_dag.rs` |
| **Bandwidth Voucher Replay or Amount Downgrade** | Both `VoucherBook` (relay), `BftDagLedger` (Mode A), and `AegisEscrowFairSwap.sol` (Mode B) enforce strictly monotonic `voucherNonce > highestRedeemedNonce` and `cumulativeReward > highestRedeemedReward` per `(sessionId, relay)`, plus domain-separated EIP-191/Ed25519 signatures and chain/contract binding. | `crates/aegis-relay/src/vouchers.rs`, `crates/aegis-ledger/src/bft_dag.rs`, `contracts/src/AegisEscrowFairSwap.sol` |
| **Zero-Knowledge Audit Data Leakage** | `ZkDeliveryProof` proves knowledge of `(k_file, salt_256)` satisfying Poseidon commitment `C_transfer` and `zk_key_tag` using Groth16 over BN254 (`DeliveryProofCircuit`) alongside the receiver's `PreReceipt` signature, without exposing `K_file`, `salt_256`, filenames, or file content. Rogue `VerifyingKey` substitution is rejected in `ZkDeliveryEngine::verify`. | `crates/aegis-zk/src/{lib.rs,circuit.rs,poseidon.rs}` |
| **P2P Peer Impersonation / MITM** | Mandatory mutual TLS 1.3 over QUIC (`quinn` + `rustls`), rejecting TLS 1.2 and non-Ed25519 schemes, verifying self-signed X.509 SAN bindings against `NodeId = BLAKE3("AEGIS_NODE_ID_V1" \|\| ed25519_pub)`. | `crates/aegis-net/src/tls.rs` |

### 3.2 Out-of-Scope Threats

The following threats are **explicitly out of scope** for AegisTransit's current protocol guarantees:

- **Compromised Host OS Kernel, Hypervisor, or Rootkit:** If an attacker has kernel/root access on the sender, receiver, or relay host, they can read process memory, intercept files pre-encryption, or alter binary execution.
- **Physical Cold-Boot DRAM Extraction & Hardware Attacks:** Physical memory remanence, DMA attacks, and hardware fault injection against active nodes.
- **Global Passive Adversary Traffic Analysis & Timing Correlation:** Blind Relays do **not** implement mixnet batching, cover traffic, or Tor-style onion routing delays. A global passive observer monitoring network edges can correlate upload/download packet sizes, timestamps, and IP metadata across relays and P2P QUIC endpoints.
- **Side-Channel Attacks from Co-Located Untrusted Tenants:** Microarchitectural cache-timing, Spectre/Meltdown, or speculative execution attacks from co-resident workloads sharing physical CPU cores with AegisTransit nodes or provers.
- **Unaudited Deterministic Groth16 SRS Trust Assumption:** As documented in §1.1, the current Groth16 SRS (`AEGIS_GROTH16_BN254_DELIVERY_SRS_V1`) is deterministically derived and **does not** provide cryptographic soundness against a malicious prover until replaced by an MPC ceremony.
- **Compromised Endpoint Keystores or Social Engineering:** Theft of unencrypted `SecretKeyProfile` JSON files or user-authorized malicious signing.

---

## 4. Vulnerability Disclosure Policy

We welcome responsible security research and disclosure across all AegisTransit crates, smart contracts, and deployment configurations.

### 4.1 Reporting Channels
- **Preferred Channel:** Submit a private report via **GitHub Security Advisories** at:
  `https://github.com/behzatkarnell/aegis-transit/security/advisories/new`
- **Backup Contact Email (Placeholder):** `security@aegistransit.example` *(placeholder address — maintainers should replace this with a monitored PGP-enabled security inbox before public release)*.

Please do **not** open public GitHub issues, pull requests, or discussion threads for undisclosed security vulnerabilities.

### 4.2 Response SLAs & Coordinated Disclosure
- **Initial Acknowledgment:** Within **48 hours** of report submission.
- **Triage & Severity Classification:** Within **7 days**, including confirmation of reproducibility and preliminary severity assessment.
- **Coordinated Disclosure Window:** **90 days** from initial report to allow patch development, regression testing, and advisory publication (extendable by mutual agreement for complex cryptographic or smart-contract fixes).

### 4.3 Scope & Exclusions
- **In Scope:** Cryptographic flaws (KEM, FairSwap cipher/Merkle mismatches, signature malleability, ZK constraint under-constraining), BFT-DAG or `AegisEscrowFairSwap.sol` state-machine/reentrancy/funds-loss bugs, relay purge/TTL bypasses, P2P TLS identity bypasses, and memory-safety/panic DoS vulnerabilities.
- **Out of Scope / Known Limitations:** Reports solely pointing out the experimental deterministic Groth16 SRS seed (`AEGIS_GROTH16_BN254_DELIVERY_SRS_V1`), traffic-analysis correlation against non-mixnet relays, or physical/root host compromise as documented in §1.1, §2.2, and §3.2; automated scanner noise without a reproducible impact; and testing against infrastructure you do not own.
