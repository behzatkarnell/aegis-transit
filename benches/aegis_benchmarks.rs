use aegis_crypto::{
    generate_key_profile, hybrid_decapsulate, hybrid_encapsulate, prepare_transfer_with_session,
    sign_ed25519, sign_pre_receipt, verify_blake3_enc_chunk, verify_ed25519, Blake3StreamTree,
    KeccakMerkleTree,
};
use aegis_erasure::{encode_encrypted_shards, reconstruct_encrypted_stream};
use aegis_types::{
    verify_keccak_merkle_proof, ErasureCodingConfig, FileMetadataPlain, SessionId, CHUNK_SIZE,
};
use aegis_zk::{
    compute_zk_transfer_commitment, generate_zk_delivery_proof, verify_zk_delivery_proof,
    ZkDeliveryEngine,
};
use criterion::{
    black_box, criterion_group, criterion_main, BenchmarkId, Criterion, SamplingMode, Throughput,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 8)) as u8);
    }
    out
}

fn bench_hybrid_pq_kem(c: &mut Criterion) {
    let mut group = c.benchmark_group("hybrid_pq_kem");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(20);

    let sender = generate_key_profile().expect("sender keygen");
    let receiver = generate_key_profile().expect("receiver keygen");
    let session_id = SessionId([0x42u8; 32]);
    let (_k_env, kem_ct) =
        hybrid_encapsulate(&sender.public_bundle, &receiver.public_bundle, &session_id)
            .expect("hybrid_encapsulate");

    group.bench_function("generate_key_profile", |b| {
        b.iter(|| black_box(generate_key_profile().expect("keygen")));
    });

    group.bench_function("hybrid_encapsulate", |b| {
        b.iter(|| {
            black_box(
                hybrid_encapsulate(
                    black_box(&sender.public_bundle),
                    black_box(&receiver.public_bundle),
                    black_box(&session_id),
                )
                .expect("encapsulate"),
            )
        });
    });

    group.bench_function("hybrid_decapsulate", |b| {
        b.iter(|| {
            black_box(
                hybrid_decapsulate(
                    black_box(&receiver),
                    black_box(&sender.public_bundle),
                    black_box(&session_id),
                    black_box(&kem_ct),
                )
                .expect("decapsulate"),
            )
        });
    });

    let msg_64k = deterministic_bytes(64 * 1024, 0x7a);
    let sig = sign_ed25519(&sender.ed25519_seed, &msg_64k);

    group.throughput(Throughput::Bytes(msg_64k.len() as u64));
    group.bench_function("sign_ed25519_64KiB", |b| {
        b.iter(|| {
            black_box(sign_ed25519(
                black_box(&sender.ed25519_seed),
                black_box(&msg_64k),
            ))
        });
    });

    group.bench_function("verify_ed25519_64KiB", |b| {
        b.iter(|| {
            verify_ed25519(
                black_box(&sender.public_bundle.ed25519_pub),
                black_box(&msg_64k),
                black_box(&sig),
            )
            .expect("verify_ed25519")
        });
    });

    group.finish();
}

fn bench_reed_solomon_6_4(c: &mut Criterion) {
    let mut group = c.benchmark_group("reed_solomon_6_4");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(10);
    group.sampling_mode(SamplingMode::Flat);

    let cfg = ErasureCodingConfig {
        data_shards: 6,
        parity_shards: 4,
    };
    let session_id = SessionId([0x19u8; 32]);
    let k_env = [0x33u8; 32];
    let purge_secret = [0x55u8; 32];
    let ttl_expiry = 4_000_000_000u64;

    for &(label, size_bytes) in &[("1MiB", 1024 * 1024usize), ("16MiB", 16 * 1024 * 1024usize)] {
        let payload = deterministic_bytes(size_bytes, 0x2d);
        group.throughput(Throughput::Bytes(size_bytes as u64));

        group.bench_with_input(
            BenchmarkId::new("encode_encrypted_shards", label),
            &payload,
            |b, data| {
                b.iter(|| {
                    black_box(
                        encode_encrypted_shards(
                            black_box(data),
                            cfg,
                            session_id,
                            &k_env,
                            &purge_secret,
                            ttl_expiry,
                        )
                        .expect("encode_encrypted_shards"),
                    )
                });
            },
        );

        let all_shards =
            encode_encrypted_shards(&payload, cfg, session_id, &k_env, &purge_secret, ttl_expiry)
                .expect("pre-encode shards");

        for dropped in [1usize, 2, 3, 4] {
            // Drop the first `dropped` data shards so GF(2^8) parity recovery is always exercised.
            let surviving = &all_shards[dropped..];
            group.bench_with_input(
                BenchmarkId::new(format!("reconstruct_dropped_{dropped}"), label),
                surviving,
                |b, shards| {
                    b.iter(|| {
                        black_box(
                            reconstruct_encrypted_stream(black_box(shards))
                                .expect("reconstruct_encrypted_stream"),
                        )
                    });
                },
            );
        }
    }

    group.finish();
}

fn bench_merkle_trees(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_trees");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(10);

    for &(label, num_chunks) in &[("4MiB_64chunks", 64usize), ("16MiB_256chunks", 256usize)] {
        let chunks: Vec<Vec<u8>> = (0..num_chunks)
            .map(|i| deterministic_bytes(CHUNK_SIZE, (i & 0xff) as u8))
            .collect();
        let total_bytes = (num_chunks * CHUNK_SIZE) as u64;

        group.throughput(Throughput::Bytes(total_bytes));
        group.bench_with_input(
            BenchmarkId::new("blake3_tree_build", label),
            &chunks,
            |b, ch| {
                b.iter(|| {
                    black_box(Blake3StreamTree::from_enc_chunks(black_box(ch)).expect("blake3"))
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("keccak_tree_build", label),
            &chunks,
            |b, ch| {
                b.iter(|| {
                    black_box(KeccakMerkleTree::from_enc_chunks(black_box(ch)).expect("keccak"))
                });
            },
        );

        let b3_tree = Blake3StreamTree::from_enc_chunks(&chunks).expect("b3_tree");
        let keccak_tree = KeccakMerkleTree::from_enc_chunks(&chunks).expect("keccak_tree");
        let b3_root = b3_tree.root();
        let keccak_root = keccak_tree.root();
        let target_idx = (num_chunks / 2) as u64;
        let b3_sibs = b3_tree.prove(target_idx).expect("b3 prove");
        let keccak_proof = keccak_tree.prove(target_idx).expect("keccak prove");

        group.throughput(Throughput::Elements(1));
        group.bench_with_input(
            BenchmarkId::new("blake3_prove", label),
            &target_idx,
            |b, &idx| {
                b.iter(|| black_box(b3_tree.prove(black_box(idx)).expect("b3 prove")));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("blake3_verify", label),
            &target_idx,
            |b, &idx| {
                b.iter(|| {
                    assert!(verify_blake3_enc_chunk(
                        black_box(idx),
                        black_box(num_chunks as u64),
                        black_box(&chunks[idx as usize]),
                        black_box(&b3_sibs),
                        black_box(&b3_root),
                    ));
                });
            },
        );

        group.bench_with_input(
            BenchmarkId::new("keccak_prove", label),
            &target_idx,
            |b, &idx| {
                b.iter(|| black_box(keccak_tree.prove(black_box(idx)).expect("keccak prove")));
            },
        );

        group.bench_with_input(
            BenchmarkId::new("keccak_verify", label),
            &target_idx,
            |b, &_idx| {
                b.iter(|| {
                    assert!(verify_keccak_merkle_proof(
                        black_box(&keccak_proof),
                        black_box(&keccak_root),
                    ));
                });
            },
        );
    }

    group.finish();
}

fn bench_zk_groth16_delivery(c: &mut Criterion) {
    let sender = generate_key_profile().expect("sender");
    let receiver = generate_key_profile().expect("receiver");
    let session_id = SessionId([0x71u8; 32]);
    let mut k_file = [0u8; 32];
    let mut salt_256 = [0u8; 32];
    OsRng.fill_bytes(&mut k_file);
    OsRng.fill_bytes(&mut salt_256);

    let payload = deterministic_bytes(256 * 1024, 0x41);
    let meta = FileMetadataPlain {
        filename: "zk-bench.bin".into(),
        mime_type: "application/octet-stream".into(),
        created_at_unix: 1_735_001_000,
    };

    let pre = prepare_transfer_with_session(
        session_id,
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        None,
        Some(k_file),
        Some(salt_256),
        4_000_000_000,
        None,
        None,
    )
    .expect("pre-prepare");

    let c_transfer = compute_zk_transfer_commitment(
        &pre.manifest.r_plain,
        &pre.manifest.r_enc,
        &sender.public_bundle.ed25519_pub,
        &receiver.public_bundle.ed25519_pub,
        &k_file,
        &salt_256,
    );

    let prepared = prepare_transfer_with_session(
        session_id,
        &sender,
        &receiver.public_bundle,
        &payload,
        &meta,
        Some(c_transfer),
        Some(k_file),
        Some(salt_256),
        4_000_000_000,
        None,
        None,
    )
    .expect("prepare");

    let pre_receipt_sig =
        sign_pre_receipt(&receiver, &session_id, &prepared.manifest.r_enc).to_vec();

    // Cold one-time Groth16 BN254 SRS / ProvingKey / VerifyingKey setup latency
    let t_init = Instant::now();
    let _engine = ZkDeliveryEngine::global().expect("ZkDeliveryEngine::global()");
    let init_elapsed = t_init.elapsed();

    let sample_proof = generate_zk_delivery_proof(
        session_id,
        prepared.manifest.r_plain,
        prepared.manifest.r_enc,
        sender.public_bundle.ed25519_pub,
        receiver.public_bundle.ed25519_pub,
        prepared.manifest.k_commit,
        c_transfer,
        pre_receipt_sig.clone(),
        k_file,
        salt_256,
    )
    .expect("sample proof");

    let bincode_bytes = bincode::serialized_size(&sample_proof).expect("bincode size");
    let json_bytes = serde_json::to_vec(&sample_proof).expect("json size").len();

    println!(
        "\n[aegis_benchmarks::zk_groth16_delivery] cold_init_ms={:.3} groth16_proof_bytes={} groth16_vk_bytes={} public_inputs_bytes={} full_bincode_bytes={} full_json_bytes={}",
        init_elapsed.as_secs_f64() * 1000.0,
        sample_proof.groth16_proof_bytes.len(),
        sample_proof.groth16_vk_bytes.len(),
        sample_proof.public_inputs_bytes.len(),
        bincode_bytes,
        json_bytes,
    );

    let mut group = c.benchmark_group("zk_groth16_delivery");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.sample_size(10);
    group.sampling_mode(SamplingMode::Flat);

    group.bench_function("engine_global_cached_ref", |b| {
        b.iter(|| black_box(ZkDeliveryEngine::global().expect("global")));
    });

    group.bench_function("generate_zk_delivery_proof", |b| {
        b.iter(|| {
            black_box(
                generate_zk_delivery_proof(
                    black_box(session_id),
                    black_box(prepared.manifest.r_plain),
                    black_box(prepared.manifest.r_enc),
                    black_box(sender.public_bundle.ed25519_pub),
                    black_box(receiver.public_bundle.ed25519_pub),
                    black_box(prepared.manifest.k_commit),
                    black_box(c_transfer),
                    black_box(pre_receipt_sig.clone()),
                    black_box(k_file),
                    black_box(salt_256),
                )
                .expect("prove"),
            )
        });
    });

    group.bench_function("verify_zk_delivery_proof", |b| {
        b.iter(|| {
            assert!(verify_zk_delivery_proof(
                black_box(&sample_proof),
                black_box(Some(&c_transfer))
            )
            .expect("verify"));
        });
    });

    group.finish();
}

fn bench_zeroize_memory_wipe(c: &mut Criterion) {
    let mut group = c.benchmark_group("zeroize_memory_wipe");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(10);

    for &(label, size_bytes) in &[
        ("1MiB", 1024 * 1024usize),
        ("16MiB", 16 * 1024 * 1024usize),
        ("100MiB", 100 * 1024 * 1024usize),
    ] {
        let mut buf = vec![0xA5u8; size_bytes];
        group.throughput(Throughput::Bytes(size_bytes as u64));
        group.bench_with_input(
            BenchmarkId::new("zeroize_slice", label),
            &size_bytes,
            |b, _| {
                b.iter(|| {
                    let slice: &mut [u8] = black_box(buf.as_mut_slice());
                    Zeroize::zeroize(slice);
                    black_box(slice.as_ptr());
                });
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_hybrid_pq_kem,
    bench_reed_solomon_6_4,
    bench_merkle_trees,
    bench_zk_groth16_delivery,
    bench_zeroize_memory_wipe
);
criterion_main!(benches);
