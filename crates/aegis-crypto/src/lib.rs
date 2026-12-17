//! Hybrid Post-Quantum KEM, FairSwap dual Merkle tree, and BLAKE3 verified streaming primitives.

pub mod fairswap;
pub mod identity;
pub mod merkle;

pub use fairswap::{
    build_single_chunk_fraud_proof, compute_fallback_transfer_commitment, compute_receiver_tag,
    create_signed_voucher, decrypt_and_verify_chunks, decrypt_metadata, encrypt_metadata,
    prepare_transfer, prepare_transfer_with_session, sign_pre_receipt, sign_pre_receipt_evm,
    verify_decrypted_chunks_against_root, verify_decrypted_chunks_with_plain_tree, verify_manifest,
    verify_pre_receipt, verify_pre_receipt_evm, verify_single_chunk_fraud_proof,
    verify_voucher_ed25519, verify_voucher_evm, PreparedTransfer,
};
pub use identity::{
    derive_evm_address_from_secret, derive_evm_address_from_verifying_key, generate_key_profile,
    hybrid_decapsulate, hybrid_encapsulate, recover_evm_address, sign_ed25519, sign_evm_digest,
    verify_ed25519,
};
pub use merkle::{
    compute_blake3_enc_leaf, compute_blake3_internal_node, verify_blake3_enc_chunk,
    Blake3StreamTree, KeccakMerkleTree,
};

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_types::{
        verify_keccak_merkle_proof, ErasureCodingConfig, FileMetadataPlain, SessionId, CHUNK_SIZE,
    };

    #[test]
    fn test_identity_ed25519_and_evm_signatures() {
        let profile = generate_key_profile().expect("key profile generation");
        assert_eq!(profile.public_bundle.ml_kem_768_ek.len(), 1184);
        assert_eq!(profile.ml_kem_768_dk.len(), 2400);

        let msg = b"aegis-transit-ed25519-test";
        let sig = sign_ed25519(&profile.ed25519_seed, msg);
        verify_ed25519(&profile.public_bundle.ed25519_pub, msg, &sig).expect("valid Ed25519 sig");

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xff;
        assert!(verify_ed25519(&profile.public_bundle.ed25519_pub, msg, &bad_sig).is_err());

        let digest = [0xab; 32];
        let evm_sig = sign_evm_digest(&profile.evm_secret_key, &digest).expect("EVM sign");
        assert_eq!(evm_sig.len(), 65);
        assert!(evm_sig[64] == 27 || evm_sig[64] == 28);
        let recovered = recover_evm_address(&digest, &evm_sig).expect("recover EVM addr");
        assert_eq!(recovered, profile.public_bundle.evm_address);

        let wrong_digest = [0xac; 32];
        let wrong_addr = recover_evm_address(&wrong_digest, &evm_sig).expect("recover different");
        assert_ne!(wrong_addr, profile.public_bundle.evm_address);
    }

    #[test]
    fn test_hybrid_kem_roundtrip_and_wrong_session_rejection() {
        let sender = generate_key_profile().expect("sender");
        let receiver = generate_key_profile().expect("receiver");
        let session_a = SessionId([0x11; 32]);
        let session_b = SessionId([0x22; 32]);

        let (k_env_enc, ct) =
            hybrid_encapsulate(&sender.public_bundle, &receiver.public_bundle, &session_a)
                .expect("encapsulate");
        assert_eq!(ct.ml_kem_768_ct.len(), 1088);

        let k_env_dec = hybrid_decapsulate(&receiver, &sender.public_bundle, &session_a, &ct)
            .expect("decapsulate");
        assert_eq!(k_env_enc, k_env_dec);

        // Wrong session produces distinct K_env
        let k_env_wrong_session =
            hybrid_decapsulate(&receiver, &sender.public_bundle, &session_b, &ct)
                .expect("decapsulate wrong session");
        assert_ne!(k_env_enc, k_env_wrong_session);

        // Wrong sender identity produces distinct K_env
        let other_sender = generate_key_profile().expect("other sender");
        let k_env_wrong_sender =
            hybrid_decapsulate(&receiver, &other_sender.public_bundle, &session_a, &ct)
                .expect("decapsulate wrong sender");
        assert_ne!(k_env_enc, k_env_wrong_sender);

        // Low-order all-zero X25519 key is rejected
        let mut zero_recv = receiver.public_bundle.clone();
        zero_recv.x25519_pub = [0u8; 32];
        assert!(hybrid_encapsulate(&sender.public_bundle, &zero_recv, &session_a).is_err());

        let mut zero_ct = ct.clone();
        zero_ct.ephemeral_x25519_pub = [0u8; 32];
        assert!(
            hybrid_decapsulate(&receiver, &sender.public_bundle, &session_a, &zero_ct).is_err()
        );
    }

    #[test]
    fn test_metadata_aead_roundtrip_and_tamper_rejection() {
        let k_env = [0x5au8; 32];
        let session_a = SessionId([0x33; 32]);
        let session_b = SessionId([0x44; 32]);
        let meta = FileMetadataPlain {
            filename: "secret-blueprint.tar.zst".into(),
            mime_type: "application/zstd".into(),
            created_at_unix: 1_735_000_123,
        };

        let ct = encrypt_metadata(&k_env, &session_a, &meta).expect("encrypt metadata");
        let dec = decrypt_metadata(&k_env, &session_a, &ct).expect("decrypt metadata");
        assert_eq!(dec, meta);

        // Wrong session AAD fails authentication
        assert!(decrypt_metadata(&k_env, &session_b, &ct).is_err());

        // Wrong key fails authentication
        let mut bad_key = k_env;
        bad_key[0] ^= 0x01;
        assert!(decrypt_metadata(&bad_key, &session_a, &ct).is_err());

        // Ciphertext tampering fails authentication
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(decrypt_metadata(&k_env, &session_a, &tampered).is_err());
    }

    #[test]
    fn test_dual_merkle_and_blake3_streaming_verification() {
        let chunks: Vec<&[u8]> = vec![
            b"chunk-0-alpha",
            b"chunk-1-bravo",
            b"chunk-2-charlie",
            b"chunk-3-delta",
            b"chunk-4-echo",
        ];
        let plain_tree = KeccakMerkleTree::from_plain_chunks(&chunks).expect("plain tree");
        let enc_tree = KeccakMerkleTree::from_enc_chunks(&chunks).expect("enc tree");
        let b3_tree = Blake3StreamTree::from_enc_chunks(&chunks).expect("blake3 tree");

        for i in 0..chunks.len() as u64 {
            let p_proof = plain_tree.prove(i).expect("plain proof");
            assert!(verify_keccak_merkle_proof(&p_proof, &plain_tree.root()));

            let e_proof = enc_tree.prove(i).expect("enc proof");
            assert!(verify_keccak_merkle_proof(&e_proof, &enc_tree.root()));

            let b3_siblings = b3_tree.prove(i).expect("b3 proof");
            assert!(verify_blake3_enc_chunk(
                i,
                chunks.len() as u64,
                chunks[i as usize],
                &b3_siblings,
                &b3_tree.root()
            ));
            assert!(!verify_blake3_enc_chunk(
                i,
                chunks.len() as u64,
                b"poisoned-chunk",
                &b3_siblings,
                &b3_tree.root()
            ));
        }

        // Single-leaf edge case
        let single_b3 = Blake3StreamTree::from_enc_chunks(&[b"only".as_slice()]).expect("single");
        let sibs = single_b3.prove(0).expect("prove 0");
        assert!(sibs.is_empty());
        assert!(verify_blake3_enc_chunk(
            0,
            1,
            b"only",
            &sibs,
            &single_b3.root()
        ));
    }

    #[test]
    fn test_prepare_transfer_honest_and_seller_fraud_single_leaf_slashing() {
        let sender = generate_key_profile().expect("sender");
        let receiver = generate_key_profile().expect("receiver");
        let file_bytes = vec![0x7eu8; CHUNK_SIZE * 3 + 512];
        let meta = FileMetadataPlain {
            filename: "ledger-snapshot.bin".into(),
            mime_type: "application/octet-stream".into(),
            created_at_unix: 1_735_000_555,
        };

        // Honest transfer
        let honest = prepare_transfer(
            &sender,
            &receiver.public_bundle,
            &file_bytes,
            &meta,
            None,
            None,
            None,
            1_735_010_000,
            Some(ErasureCodingConfig::default()),
            None,
        )
        .expect("prepare honest transfer");

        verify_manifest(&honest.manifest).expect("manifest signature valid");
        let k_env_recv = hybrid_decapsulate(
            &receiver,
            &sender.public_bundle,
            &honest.manifest.session_id,
            &honest.manifest.kem_ciphertext,
        )
        .expect("decapsulate k_env");
        assert_eq!(k_env_recv, honest.k_env);
        let dec_meta = decrypt_metadata(
            &k_env_recv,
            &honest.manifest.session_id,
            &honest.manifest.encrypted_metadata,
        )
        .expect("decrypt metadata");
        assert_eq!(dec_meta, meta);

        let recovered_bytes = decrypt_and_verify_chunks(
            &honest.manifest,
            &honest.encrypted_chunks,
            &honest.k_file,
            None,
        )
        .expect("honest decryption passes");
        assert_eq!(recovered_bytes, file_bytes);

        // Fraudulent seller transfer: corrupt chunk 2 before computing r_enc
        let fraudulent = prepare_transfer(
            &sender,
            &receiver.public_bundle,
            &file_bytes,
            &meta,
            None,
            None,
            None,
            1_735_010_000,
            None,
            Some((2, 0x55)),
        )
        .expect("prepare fraudulent transfer");

        verify_manifest(&fraudulent.manifest).expect("manifest valid");

        let root_check = verify_decrypted_chunks_with_plain_tree(
            &fraudulent.manifest,
            &fraudulent.encrypted_chunks,
            &fraudulent.k_file,
            Some(&fraudulent.plain_tree),
        )
        .expect("enc chunks match r_enc");
        assert_eq!(root_check, Err(2));

        let fraud_proof = decrypt_and_verify_chunks(
            &fraudulent.manifest,
            &fraudulent.encrypted_chunks,
            &fraudulent.k_file,
            Some(&fraudulent.plain_tree),
        )
        .expect_err("must detect seller fraud");
        assert_eq!(fraud_proof.chunk_idx, 2);
        assert!(verify_single_chunk_fraud_proof(
            &fraud_proof,
            &fraudulent.manifest.r_enc,
            &fraudulent.manifest.r_plain,
            &fraudulent.k_file,
        ));
    }

    #[test]
    fn test_pre_receipt_and_bandwidth_voucher_signatures() {
        let sender = generate_key_profile().expect("sender");
        let receiver = generate_key_profile().expect("receiver");
        let relay = generate_key_profile().expect("relay");
        let session_id = SessionId([0x99; 32]);
        let r_enc = [0x44; 32];
        let contract_addr = [0xaa; 20];
        let chain_id = 31337;

        let pr_sig = sign_pre_receipt(&receiver, &session_id, &r_enc);
        verify_pre_receipt(
            &receiver.public_bundle.ed25519_pub,
            &session_id,
            &r_enc,
            &pr_sig,
        )
        .expect("valid Ed25519 pre-receipt");
        assert!(verify_pre_receipt(
            &sender.public_bundle.ed25519_pub,
            &session_id,
            &r_enc,
            &pr_sig
        )
        .is_err());

        let evm_pr_sig =
            sign_pre_receipt_evm(&receiver, &session_id, &r_enc, contract_addr, chain_id)
                .expect("EVM pre-receipt");
        verify_pre_receipt_evm(
            &receiver.public_bundle.evm_address,
            &session_id,
            &r_enc,
            contract_addr,
            chain_id,
            &evm_pr_sig,
        )
        .expect("valid EVM pre-receipt");

        let voucher = create_signed_voucher(
            &sender,
            session_id,
            relay.public_bundle.node_id().0,
            relay.public_bundle.evm_address,
            1_048_576,
            5_000_000,
            1,
            1_800_000_000,
            contract_addr,
            chain_id,
        )
        .expect("create signed voucher");

        verify_voucher_ed25519(&voucher).expect("valid Ed25519 voucher");
        verify_voucher_evm(&voucher, contract_addr, chain_id).expect("valid EVM voucher");
        assert!(verify_voucher_evm(&voucher, contract_addr, chain_id + 1).is_err());
    }
}
