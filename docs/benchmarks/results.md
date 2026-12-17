# AegisTransit Performance & Cryptographic Benchmark Results

All metrics in this report were measured directly on the host machine specified below using `--release` (`lto = true`, `codegen-units = 1`) binaries. No numbers are estimated or extrapolated.

---

## 1. Host Environment & Build Metadata

| Property | Measured Value |
| :--- | :--- |
| **OS / Architecture** | `windows / x86_64` |
| **CPU** | `13th Gen Intel(R) Core(TM) i7-13650HX` (14 physical cores, 20 logical processors) |
| **Physical RAM** | `15.69 GiB` (`16,849,256,448` bytes) |
| **Rust Compiler** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo 1.100.1 (3acc79c0c 2026-11-05)`) |
| **Cargo Profile** | `release` / `bench` (`opt-level = 3`, `lto = true`, `codegen-units = 1`) |
| **Measured Timestamp (UTC)** | `2026-12-17T13:40:28Z` |

### Exact Reproduction Commands

```powershell
# 1. Bounded Criterion micro-benchmarks (executed for this report)
cargo bench --offline --bench aegis_benchmarks -- --warm-up-time 1 --measurement-time 2 --sample-size 10

# 2. Bounded End-to-End CLI benchmark (executed for this report)
.\target\release\aegis.exe bench --sizes '1MB,10MB,100MB' --mode ephemeral,fairswap --output-md docs/benchmarks/e2e-results.md
```

For full-scale reproduction including `1GB` payloads (which exceeds the sub-2-minute bounded verification window), run the cross-platform runner scripts:
- POSIX: `./scripts/run-benchmarks.sh` (defaults to `--sizes 10MB,100MB,1GB`)
- Windows: `.\scripts\run-benchmarks.ps1` (defaults to `-Sizes '10MB,100MB,1GB'`)

---

## 2. Criterion Micro-Benchmarks (`benches/aegis_benchmarks.rs`)

### 2.1 Hybrid Post-Quantum KEM & Node Identity (`hybrid_pq_kem`)

Covers `Ed25519 + X25519 + NIST FIPS 203 ML-KEM-768 + secp256k1` identity generation, `HKDF-SHA3-256` hybrid encapsulation/decapsulation, and `64 KiB` chunk Ed25519 signing/verification (`sample_size = 20`).

| Benchmark | Lower Bound | Median Estimate | Upper Bound | Throughput (Median) |
| :--- | ---: | ---: | ---: | ---: |
| `generate_key_profile` | `90.044 µs` | **`91.595 µs`** | `93.503 µs` | — |
| `hybrid_encapsulate` | `76.769 µs` | **`79.625 µs`** | `84.289 µs` | — |
| `hybrid_decapsulate` | `81.363 µs` | **`84.622 µs`** | `88.691 µs` | — |
| `sign_ed25519_64KiB` | `177.65 µs` | **`179.03 µs`** | `181.49 µs` | `349.10 MiB/s` (`[344.37, 351.82]`) |
| `verify_ed25519_64KiB` | `109.21 µs` | **`110.10 µs`** | `111.43 µs` | `567.64 MiB/s` (`[560.91, 572.32]`) |

### 2.2 Reed-Solomon `(k=6, m=4)` GF(2^8) Erasure Coding (`reed_solomon_6_4`)

Covers `encode_encrypted_shards` (including per-shard BLAKE3 digest + one-time ephemeral Ed25519 signing) and `reconstruct_encrypted_stream` when **1, 2, 3, or 4 data shards** (`shards[0..dropped]`) are dropped, forcing full parity matrix recovery (`sample_size = 10`).

| Operation | Payload | Lower Bound | Median Estimate | Upper Bound | Throughput (Median) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `encode_encrypted_shards` | `1 MiB` | `1.6024 ms` | **`1.7275 ms`** | `1.8712 ms` | `578.87 MiB/s` |
| `reconstruct_dropped_1` | `1 MiB` | `2.3928 ms` | **`2.9804 ms`** | `3.4953 ms` | `335.52 MiB/s` |
| `reconstruct_dropped_2` | `1 MiB` | `3.6430 ms` | **`3.8091 ms`** | `3.9737 ms` | `262.53 MiB/s` |
| `reconstruct_dropped_3` | `1 MiB` | `4.1311 ms` | **`4.6083 ms`** | `5.1197 ms` | `217.00 MiB/s` |
| `reconstruct_dropped_4` | `1 MiB` | `4.3089 ms` | **`4.6793 ms`** | `5.0663 ms` | `213.71 MiB/s` |
| `encode_encrypted_shards` | `16 MiB` | `59.322 ms` | **`60.319 ms`** | `61.445 ms` | `265.26 MiB/s` |
| `reconstruct_dropped_1` | `16 MiB` | `43.117 ms` | **`45.834 ms`** | `48.816 ms` | `349.09 MiB/s` |
| `reconstruct_dropped_2` | `16 MiB` | `49.522 ms` | **`51.224 ms`** | `52.876 ms` | `312.35 MiB/s` |
| `reconstruct_dropped_3` | `16 MiB` | `53.708 ms` | **`56.127 ms`** | `58.903 ms` | `285.07 MiB/s` |
| `reconstruct_dropped_4` | `16 MiB` | `61.687 ms` | **`64.951 ms`** | `68.392 ms` | `246.34 MiB/s` |

### 2.3 Dual Merkle Trees (`merkle_trees`)

Covers `Blake3StreamTree::from_enc_chunks`, `KeccakMerkleTree::from_enc_chunks`, single-chunk inclusion proof generation (`prove`), and single-chunk verification (`verify_blake3_enc_chunk` and `verify_keccak_merkle_proof`) over canonical `64 KiB` (`65,536 B`) chunks (`sample_size = 10`).

| Operation | Dataset | Lower Bound | Median Estimate | Upper Bound | Throughput (Median) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `blake3_tree_build` | `4 MiB` (`64` chunks) | `3.0363 ms` | **`3.3166 ms`** | `3.5388 ms` | `1.1778 GiB/s` |
| `keccak_tree_build` | `4 MiB` (`64` chunks) | `17.348 ms` | **`19.182 ms`** | `21.971 ms` | `208.53 MiB/s` |
| `blake3_prove` | `4 MiB` (`64` chunks) | `86.632 ns` | **`89.900 ns`** | `94.073 ns` | `11.123 Melem/s` |
| `blake3_verify` | `4 MiB` (`64` chunks) | `42.107 µs` | **`43.730 µs`** | `45.165 µs` | `22.868 Kelem/s` |
| `keccak_prove` | `4 MiB` (`64` chunks) | `91.410 ns` | **`94.456 ns`** | `96.437 ns` | `10.587 Melem/s` |
| `keccak_verify` | `4 MiB` (`64` chunks) | `3.5710 µs` | **`3.8939 µs`** | `4.2000 µs` | `256.81 Kelem/s` |
| `blake3_tree_build` | `16 MiB` (`256` chunks) | `13.038 ms` | **`14.153 ms`** | `14.980 ms` | `1.1040 GiB/s` |
| `keccak_tree_build` | `16 MiB` (`256` chunks) | `62.957 ms` | **`66.046 ms`** | `70.940 ms` | `242.25 MiB/s` |
| `blake3_prove` | `16 MiB` (`256` chunks) | `91.074 ns` | **`98.187 ns`** | `102.70 ns` | `10.185 Melem/s` |
| `blake3_verify` | `16 MiB` (`256` chunks) | `52.009 µs` | **`56.798 µs`** | `62.794 µs` | `17.606 Kelem/s` |
| `keccak_prove` | `16 MiB` (`256` chunks) | `106.35 ns` | **`117.15 ns`** | `125.11 ns` | `8.5357 Melem/s` |
| `keccak_verify` | `16 MiB` (`256` chunks) | `4.4618 µs` | **`4.7006 µs`** | `5.0367 µs` | `212.74 Kelem/s` |

### 2.4 Zero-Knowledge Proof-of-Delivery (`zk_groth16_delivery`)

Arkworks `Groth16<Bn254>` + `Poseidon` R1CS circuit (`DeliveryProofCircuit`) setup, prove, verify, and serialized artifact sizes (`sample_size = 10`).

- **One-Time Cold SRS / ProvingKey / VerifyingKey Setup (`ZkDeliveryEngine::global()`):**
  - `116.536 ms` (observed in `aegis_benchmarks`), `98.72 ms` (observed in `aegis bench`)
- **Serialized Proof Artifact Sizes:**
  - Compressed Groth16 BN254 SNARK (`groth16_proof_bytes`): **`128` bytes**
  - Compressed Groth16 `VerifyingKey<Bn254>` (`groth16_vk_bytes`): **`584` bytes**
  - Compressed public inputs (`public_inputs_bytes`, 10 `Fr` elements): **`328` bytes**
  - Full `ZkDeliveryProof` (`bincode`): **`1,370` bytes**
  - Full `ZkDeliveryProof` (`serde_json`): **`4,743` bytes**

| Benchmark | Lower Bound | Median Estimate | Upper Bound |
| :--- | ---: | ---: | ---: |
| `engine_global_cached_ref` (`OnceLock` hit) | `941.56 ps` | **`962.25 ps`** | `984.23 ps` |
| `generate_zk_delivery_proof` (Groth16 prove) | `91.919 ms` | **`93.665 ms`** | `95.493 ms` |
| `verify_zk_delivery_proof` (Ed25519 + Groth16 verify) | `4.5032 ms` | **`4.7533 ms`** | `5.0179 ms` |

### 2.5 Cryptographic Memory Wipe (`zeroize_memory_wipe`)

Volatile memory overwrite via `Zeroize::zeroize` over `&mut [u8]` slices protected by `criterion::black_box` (`sample_size = 10`).

| Buffer Size | Lower Bound | Median Estimate | Upper Bound | Wipe Throughput (Median) |
| :--- | ---: | ---: | ---: | ---: |
| `1 MiB` | `42.235 µs` | **`46.155 µs`** | `52.185 µs` | **`21.158 GiB/s`** (`[18.714, 23.122]`) |
| `16 MiB` | `1.6463 ms` | **`1.7713 ms`** | `1.8665 ms` | **`8.8211 GiB/s`** (`[8.3713, 9.4909]`) |
| `100 MiB` | `16.974 ms` | **`17.839 ms`** | `19.291 ms` | **`5.4743 GiB/s`** (`[5.0623, 5.7532]`) |

---

## 3. End-to-End Pipeline Benchmarks (`aegis bench`)

Executed with `.\target\release\aegis.exe bench --sizes '1MB,10MB,100MB' --mode ephemeral,fairswap`.

- **`ephemeral` mode:** `prepare_transfer` + `EphemeralBackend` + `seal_key_envelope` + Reed-Solomon `(6, 4)` encoding + 10x live `BlindRelayServer::start_ephemeral` HTTP swarm upload/fetch + `reconstruct_encrypted_stream` + BLAKE3 & Keccak256 root check + `hybrid_decapsulate` + `decrypt_and_verify_chunks` + `PurgeToken` RAM zeroization across all 10 relays.
- **`fairswap` mode:** `prepare_zk_bound_transfer` (BN254 Poseidon `C_transfer` + dual Keccak Merkle + BLAKE3 tree) + `BftDagLedger(4)` quorum `commit_transfer` + live loopback `QuicTransferNode` mTLS PQ streaming + `submit_pre_receipt` + `reveal_key` + `decrypt_and_verify_chunks` + `confirm_delivery_fast` + Groth16 BN254 `generate_zk_delivery_proof` & `verify_zk_delivery_proof`.
- **Groth16 Cold Init (`ZkDeliveryEngine::global()`):** `98.72 ms` (measured once prior to size loop).

| Mode | Size | Chunks (64 KiB) | Elapsed (ms) | Throughput (MB/s) | Throughput (MiB/s) | RSS Delta (MiB) | Peak Process RSS (MiB) | Extra Telemetry | Bit-Exact |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :---: |
| `ephemeral` | `1MB` | 16 | `120.36` | `8.31` | `7.92` | `10.82` | `31.14` | `purged=10/10 relays`, `zeroized=1,698,440 B` | **PASS** |
| `fairswap` | `1MB` | 16 | `322.35` | `3.10` | `2.96` | `5.83` | `31.14` | `zk_prove=99.96 ms`, `zk_verify=3.71 ms`, `snark=128 B` | **PASS** |
| `ephemeral` | `10MB` | 153 | `987.65` | `10.13` | `9.66` | `50.69` | `136.89` | `purged=10/10 relays`, `zeroized=16,700,270 B` | **PASS** |
| `fairswap` | `10MB` | 153 | `2890.28` | `3.46` | `3.30` | `40.70` | `136.89` | `zk_prove=95.72 ms`, `zk_verify=3.67 ms`, `snark=128 B` | **PASS** |
| `ephemeral` | `100MB` | 1526 | `9751.15` | `10.26` | `9.78` | `484.76` | `1210.72` | `purged=10/10 relays`, `zeroized=166,718,590 B` | **PASS** |
| `fairswap` | `100MB` | 1526 | `28694.68` | `3.48` | `3.32` | `393.49` | `1210.72` | `zk_prove=119.80 ms`, `zk_verify=3.64 ms`, `snark=128 B` | **PASS** |

---

## 4. Key Engineering Observations (Directly Observed)

1. **Post-Quantum Handshake Cost is Sub-Millisecond:** `generate_key_profile` (`91.6 µs`), `hybrid_encapsulate` (`79.6 µs`), and `hybrid_decapsulate` (`84.6 µs`) combined take under `0.26 ms` per transfer session, making ML-KEM-768 + X25519 negligible relative to data transfer latency.
2. **BLAKE3 vs. Keccak256 Merkle Construction:** Building the streaming `Blake3StreamTree` over `16 MiB` (`256` chunks) takes `14.15 ms` (`1.104 GiB/s`), which is `4.67x` faster than building the EVM-compatible `KeccakMerkleTree` (`66.05 ms`, `242.25 MiB/s`).
3. **Reed-Solomon `(6, 4)` Resilience Overhead:** Encoding `16 MiB` into 10 signed shards takes `60.32 ms` (`265.26 MiB/s`). Recovering from maximum fault tolerance (4 dropped data shards out of 10) takes `64.95 ms` (`246.34 MiB/s`) at `16 MiB` and `4.68 ms` (`213.71 MiB/s`) at `1 MiB`.
4. **Constant-Size Groth16 Audit Proofs:** Across `1 MB`, `10 MB`, and `100 MB` FairSwap transfers, the Groth16 BN254 `.zkp` certificate remains fixed at **`128` bytes** (`1,370 B` full `bincode`), with ~`93.7–119.8 ms` proving time and ~`3.6–4.8 ms` independent verification time.
5. **Ephemeral vs. FairSwap End-to-End Throughput:** `ephemeral` mode sustains `10.26 MB/s` (`9.78 MiB/s`) at `100 MB` while distributing across 10 RAM-only relays and wiping `166,718,590 B` via `PurgeToken`. `fairswap` mode sustains `3.48 MB/s` (`3.32 MiB/s`) at `100 MB` due to `Keccak256-CTR` + dual Merkle proof framing + disk-backed QUIC `ChunkResumeStore` staging + `BftDagLedger` quorum settlement + Groth16 proving/verification.
