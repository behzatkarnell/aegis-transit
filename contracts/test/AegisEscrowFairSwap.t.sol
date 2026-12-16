// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestBase} from "./TestBase.sol";
import {AegisEscrowFairSwap} from "../src/AegisEscrowFairSwap.sol";

contract AegisEscrowFairSwapTest is TestBase {
    AegisEscrowFairSwap internal escrow;

    uint256 internal constant SENDER_PK = 0xA11CE;
    uint256 internal constant RECEIVER_PK = 0xB0B;
    uint256 internal constant RELAY1_PK = 0xC0C1;
    uint256 internal constant RELAY2_PK = 0xC0C2;

    address internal sender;
    address internal receiver;
    address internal relay1;
    address internal relay2;

    uint128 internal constant ESCROW_AMT = 1 ether;
    uint128 internal constant COLLATERAL_AMT = 0.5 ether;
    uint128 internal constant VOUCHER_POOL_AMT = 1 ether;

    function setUp() public {
        vm.warp(1_700_000_000);
        escrow = new AegisEscrowFairSwap();
        sender = vm.addr(SENDER_PK);
        receiver = vm.addr(RECEIVER_PK);
        relay1 = vm.addr(RELAY1_PK);
        relay2 = vm.addr(RELAY2_PK);
        vm.deal(sender, 100 ether);
        vm.deal(receiver, 100 ether);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildPayload(uint256 seed, uint256 len) internal pure returns (bytes memory buf) {
        buf = new bytes(len);
        for (uint256 i = 0; i < len; ) {
            buf[i] = bytes1(uint8((seed + i * 131 + (i >> 8)) & 0xff));
            unchecked {
                ++i;
            }
        }
    }

    /// @dev Builds a fixed-depth binary Merkle tree matching `aegis_types::verify_keccak_merkle_proof`.
    function _buildMerkleRootAndProof(
        bytes32[] memory leaves,
        uint64 targetIdx
    ) internal view returns (bytes32 root, bytes32[] memory proof) {
        uint256 n = leaves.length;
        uint256 depth = escrow.ceilLog2(uint64(n));
        uint256 padded = 1 << depth;

        bytes32[] memory level = new bytes32[](padded);
        for (uint256 i = 0; i < n; ) {
            level[i] = leaves[i];
            unchecked {
                ++i;
            }
        }

        proof = new bytes32[](depth);
        uint256 idx = targetIdx;
        uint256 width = padded;

        for (uint256 d = 0; d < depth; ) {
            proof[d] = level[idx ^ 1];
            uint256 nextWidth = width >> 1;
            bytes32[] memory nextLevel = new bytes32[](nextWidth);
            for (uint256 j = 0; j < nextWidth; ) {
                nextLevel[j] = escrow.computeInternalNode(level[2 * j], level[2 * j + 1]);
                unchecked {
                    ++j;
                }
            }
            level = nextLevel;
            width = nextWidth;
            idx >>= 1;
            unchecked {
                ++d;
            }
        }
        root = level[0];
    }

    function _commitDefault(
        bytes32 sessionId,
        bytes32 rEnc,
        bytes32 rPlain,
        bytes32 kCommit,
        uint64 totalChunks
    ) internal {
        uint64 tNow = uint64(block.timestamp);
        uint256 total = uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT) + uint256(VOUCHER_POOL_AMT);
        vm.prank(sender);
        escrow.commitTransfer{value: total}(
            sessionId,
            keccak256(abi.encodePacked("C_TRANSFER", sessionId)),
            rEnc,
            rPlain,
            kCommit,
            totalChunks,
            receiver,
            ESCROW_AMT,
            COLLATERAL_AMT,
            VOUCHER_POOL_AMT,
            tNow + 600,
            tNow + 1200,
            300
        );
    }

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    function test_happy_path_finalize_delivery() public {
        bytes32 sessionId = keccak256("session-happy-finalize");
        bytes32 kFile = keccak256("secret-file-key-1");
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);

        bytes memory plain0 = _buildPayload(1, 2048);
        bytes memory enc0 = escrow.decryptChunkMemory(kFile, 0, plain0);

        bytes32[] memory pLeaves = new bytes32[](1);
        bytes32[] memory eLeaves = new bytes32[](1);
        pLeaves[0] = escrow.computePlainLeaf(0, plain0);
        eLeaves[0] = escrow.computeEncLeaf(0, enc0);

        (bytes32 rPlain, ) = _buildMerkleRootAndProof(pLeaves, 0);
        (bytes32 rEnc, ) = _buildMerkleRootAndProof(eLeaves, 0);

        _commitDefault(sessionId, rEnc, rPlain, kCommit, 1);

        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        vm.prank(sender);
        escrow.revealKey(sessionId, kFile);

        // Finalizing before dispute window closes must revert
        vm.expectRevert(bytes("Dispute window still open"));
        escrow.finalizeDelivery(sessionId);

        uint256 senderBefore = sender.balance;
        vm.warp(block.timestamp + 301);
        escrow.finalizeDelivery(sessionId);

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.Finalized));
        assertEq(sender.balance - senderBefore, uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT));
    }

    function test_happy_path_confirm_delivery_fast() public {
        bytes32 sessionId = keccak256("session-fast-confirm");
        bytes32 kFile = keccak256("secret-file-key-fast");
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);

        bytes memory plain0 = _buildPayload(9, 1024);
        bytes memory enc0 = escrow.decryptChunkMemory(kFile, 0, plain0);

        bytes32 rPlain = escrow.computePlainLeaf(0, plain0);
        bytes32 rEnc = escrow.computeEncLeaf(0, enc0);

        _commitDefault(sessionId, rEnc, rPlain, kCommit, 1);

        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        vm.prank(sender);
        escrow.revealKey(sessionId, kFile);

        // Only receiver can fast-confirm
        vm.prank(sender);
        vm.expectRevert(bytes("Only receiver can fast-confirm"));
        escrow.confirmDeliveryFast(sessionId);

        uint256 senderBefore = sender.balance;
        vm.prank(receiver);
        escrow.confirmDeliveryFast(sessionId);

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.Finalized));
        assertEq(sender.balance - senderBefore, uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT));
    }

    function test_seller_fraud_single_leaf_slashing() public {
        bytes32 sessionId = keccak256("session-fraud-64k");
        bytes32 kFile = keccak256("secret-file-key-fraud");
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);

        // 4 full 64 KiB chunks (256 KiB total), malicious seller corrupts chunk #2 ciphertext!
        uint64 totalChunks = 4;
        uint64 fraudIdx = 2;
        uint256 chunkLen = 65536;

        bytes32[] memory plainLeaves = new bytes32[](totalChunks);
        bytes32[] memory encLeaves = new bytes32[](totalChunks);
        bytes memory corruptedCipherChunk2;

        for (uint64 i = 0; i < totalChunks; ) {
            bytes memory plainChunk = _buildPayload(i + 100, chunkLen);
            plainLeaves[i] = escrow.computePlainLeaf(i, plainChunk);

            bytes memory encChunk = escrow.decryptChunkMemory(kFile, i, plainChunk);
            if (i == fraudIdx) {
                encChunk[1337] = bytes1(uint8(encChunk[1337]) ^ 0xA5);
                corruptedCipherChunk2 = encChunk;
            }
            encLeaves[i] = escrow.computeEncLeaf(i, encChunk);
            unchecked {
                ++i;
            }
        }

        (bytes32 rPlain, bytes32[] memory proofPlain) = _buildMerkleRootAndProof(plainLeaves, fraudIdx);
        (bytes32 rEnc, bytes32[] memory proofEnc) = _buildMerkleRootAndProof(encLeaves, fraudIdx);

        _commitDefault(sessionId, rEnc, rPlain, kCommit, totalChunks);

        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        vm.prank(sender);
        escrow.revealKey(sessionId, kFile);

        uint256 receiverBefore = receiver.balance;
        vm.prank(receiver);
        escrow.disputeSingleChunkFraud(
            sessionId,
            fraudIdx,
            corruptedCipherChunk2,
            proofEnc,
            plainLeaves[fraudIdx],
            proofPlain
        );

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.DisputedSlashed));
        assertEq(uint256(t.disputeFraudChunk), uint256(fraudIdx));
        assertEq(receiver.balance - receiverBefore, uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT));
    }

    function test_honest_sender_immunity() public {
        bytes32 sessionId = keccak256("session-honest-immune");
        bytes32 kFile = keccak256("secret-file-key-honest");
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);

        uint64 totalChunks = 5;
        uint64 targetIdx = 3;
        bytes32[] memory plainLeaves = new bytes32[](totalChunks);
        bytes32[] memory encLeaves = new bytes32[](totalChunks);
        bytes memory targetCipher;

        for (uint64 i = 0; i < totalChunks; ) {
            bytes memory plainChunk = _buildPayload(i + 50, 4099);
            plainLeaves[i] = escrow.computePlainLeaf(i, plainChunk);
            bytes memory encChunk = escrow.decryptChunkMemory(kFile, i, plainChunk);
            encLeaves[i] = escrow.computeEncLeaf(i, encChunk);
            if (i == targetIdx) {
                targetCipher = encChunk;
            }
            unchecked {
                ++i;
            }
        }

        (bytes32 rPlain, bytes32[] memory proofPlain) = _buildMerkleRootAndProof(plainLeaves, targetIdx);
        (bytes32 rEnc, bytes32[] memory proofEnc) = _buildMerkleRootAndProof(encLeaves, targetIdx);

        _commitDefault(sessionId, rEnc, rPlain, kCommit, totalChunks);

        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        vm.prank(sender);
        escrow.revealKey(sessionId, kFile);

        vm.prank(receiver);
        vm.expectRevert(bytes("Valid chunk - no fraud"));
        escrow.disputeSingleChunkFraud(
            sessionId,
            targetIdx,
            targetCipher,
            proofEnc,
            plainLeaves[targetIdx],
            proofPlain
        );

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.KeyRevealed));
    }

    function test_buyer_griefing_and_reveal_timeout() public {
        bytes32 sessionId = keccak256("session-reveal-timeout");
        bytes32 kFile = keccak256("secret-file-key-timeout");
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);

        bytes memory plain0 = _buildPayload(42, 512);
        bytes memory enc0 = escrow.decryptChunkMemory(kFile, 0, plain0);
        bytes32 rPlain = escrow.computePlainLeaf(0, plain0);
        bytes32 rEnc = escrow.computeEncLeaf(0, enc0);

        _commitDefault(sessionId, rEnc, rPlain, kCommit, 1);

        // Seller cannot revealKey before buyer submits PreReceipt
        vm.prank(sender);
        vm.expectRevert(bytes("PreReceipt not submitted"));
        escrow.revealKey(sessionId, kFile);

        // Buyer submits PreReceipt
        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        // Seller fails to reveal before tRevealDeadline -> warp past deadline
        vm.warp(block.timestamp + 1201);

        // Late revealKey must revert
        vm.prank(sender);
        vm.expectRevert(bytes("Reveal deadline expired"));
        escrow.revealKey(sessionId, kFile);

        // Buyer claims timeout and receives escrow + slashed seller collateral
        uint256 receiverBefore = receiver.balance;
        escrow.claimTimeout(sessionId);

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.ExpiredRefunded));
        assertEq(receiver.balance - receiverBefore, uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT));
    }

    function test_committed_receipt_timeout_refunds_split_funding() public {
        bytes32 sessionId = keccak256("session-committed-timeout");
        bytes32 rEnc = keccak256("rEnc");
        bytes32 rPlain = keccak256("rPlain");
        bytes32 kCommit = keccak256("kCommit");

        uint64 tNow = uint64(block.timestamp);
        // Sender deposits only collateral; buyer separately funds escrow via fundBuyerEscrow
        vm.prank(sender);
        escrow.commitTransfer{value: COLLATERAL_AMT}(
            sessionId,
            keccak256("C_TRANSFER_SPLIT"),
            rEnc,
            rPlain,
            kCommit,
            2,
            receiver,
            0,
            COLLATERAL_AMT,
            0,
            tNow + 300,
            tNow + 600,
            120
        );

        vm.prank(receiver);
        escrow.fundBuyerEscrow{value: ESCROW_AMT}(sessionId);

        uint256 senderBefore = sender.balance;
        uint256 receiverBefore = receiver.balance;

        vm.warp(tNow + 301);
        escrow.claimTimeout(sessionId);

        assertEq(receiver.balance - receiverBefore, uint256(ESCROW_AMT));
        assertEq(sender.balance - senderBefore, uint256(COLLATERAL_AMT));
    }

    function test_bandwidth_voucher_50_cumulative_replay_protection() public {
        bytes32 sessionId = keccak256("session-vouchers-50");
        _commitDefault(
            sessionId,
            keccak256("rEnc-v"),
            keccak256("rPlain-v"),
            keccak256("kCommit-v"),
            4
        );

        uint64 expiry = uint64(block.timestamp) + 3600;
        AegisEscrowFairSwap.VoucherInput[] memory all50 = new AegisEscrowFairSwap.VoucherInput[](50);
        for (uint64 n = 1; n <= 50; ) {
            uint64 bytesCum = n * 65536;
            uint128 rewardCum = uint128(n) * 0.01 ether;
            bytes32 digest = escrow.voucherDigest(sessionId, relay1, bytesCum, rewardCum, n, expiry);
            all50[n - 1] = AegisEscrowFairSwap.VoucherInput({
                sessionId: sessionId,
                relay: relay1,
                payer: sender,
                cumulativeBytes: bytesCum,
                cumulativeReward: rewardCum,
                voucherNonce: n,
                expiry: expiry,
                signature: _signDigest(SENDER_PK, digest)
            });
            unchecked {
                ++n;
            }
        }

        // Redeem ONLY the 50th cumulative voucher in a single batch tx
        AegisEscrowFairSwap.VoucherInput[] memory batch = new AegisEscrowFairSwap.VoucherInput[](1);
        batch[0] = all50[49];

        uint256 relayBefore = relay1.balance;
        escrow.redeemRelayVouchersBatch(batch);

        assertEq(relay1.balance - relayBefore, 0.5 ether);
        assertEq(escrow.highestRedeemedNonce(sessionId, relay1), 50);
        assertEq(uint256(escrow.highestRedeemedReward(sessionId, relay1)), 0.5 ether);

        // Replaying voucher #50 MUST revert
        vm.expectRevert(bytes("Voucher replay or stale nonce"));
        escrow.redeemRelayVouchersBatch(batch);

        // Replaying older voucher #49 MUST revert
        AegisEscrowFairSwap.VoucherInput[] memory staleBatch = new AegisEscrowFairSwap.VoucherInput[](1);
        staleBatch[0] = all50[48];
        vm.expectRevert(bytes("Voucher replay or stale nonce"));
        escrow.redeemRelayVouchersBatch(staleBatch);

        // Forging voucher #51 signed by wrong key MUST revert
        bytes32 badDigest = escrow.voucherDigest(sessionId, relay1, 51 * 65536, 0.51 ether, 51, expiry);
        AegisEscrowFairSwap.VoucherInput[] memory badSigBatch = new AegisEscrowFairSwap.VoucherInput[](1);
        badSigBatch[0] = AegisEscrowFairSwap.VoucherInput({
            sessionId: sessionId,
            relay: relay1,
            payer: sender,
            cumulativeBytes: 51 * 65536,
            cumulativeReward: 0.51 ether,
            voucherNonce: 51,
            expiry: expiry,
            signature: _signDigest(RECEIVER_PK, badDigest)
        });
        vm.expectRevert(bytes("Invalid voucher signature"));
        escrow.redeemRelayVouchersBatch(badSigBatch);
    }

    function testFuzz_fairSwapCipherAndFraudDetection(
        bytes32 kFile,
        uint16 len,
        uint8 bitFlipMask
    ) public {
        vm.assume(len > 0);
        vm.assume(bitFlipMask != 0);

        bytes memory plain = _buildPayload(uint256(kFile), uint256(len));
        bytes memory enc = escrow.decryptChunkMemory(kFile, 0, plain);
        bytes memory roundtrip = escrow.decryptChunkMemory(kFile, 0, enc);
        assertEq(roundtrip, plain, "Keccak256-CTR roundtrip mismatch");

        // Corrupt a byte at deterministic index
        uint256 corruptOffset = uint256(uint8(bitFlipMask)) % uint256(len);
        bytes memory corrupt = new bytes(len);
        for (uint256 i = 0; i < len; ) {
            corrupt[i] = enc[i];
            unchecked {
                ++i;
            }
        }
        corrupt[corruptOffset] = bytes1(uint8(corrupt[corruptOffset]) ^ bitFlipMask);

        bytes32 rPlain = escrow.computePlainLeaf(0, plain);
        bytes32 rEnc = escrow.computeEncLeaf(0, corrupt);
        bytes32 kCommit = escrow.computeKeyCommitment(kFile);
        bytes32 sessionId = keccak256(abi.encodePacked("fuzz", kFile, len, bitFlipMask));

        _commitDefault(sessionId, rEnc, rPlain, kCommit, 1);

        bytes memory preSig = _signDigest(RECEIVER_PK, escrow.preReceiptDigest(sessionId, rEnc));
        escrow.submitPreReceipt(sessionId, preSig);

        vm.prank(sender);
        escrow.revealKey(sessionId, kFile);

        bytes32[] memory emptyProof = new bytes32[](0);
        uint256 receiverBefore = receiver.balance;
        escrow.disputeSingleChunkFraud(sessionId, 0, corrupt, emptyProof, rPlain, emptyProof);

        AegisEscrowFairSwap.Transfer memory t = escrow.getTransfer(sessionId);
        assertEq(uint256(t.status), uint256(AegisEscrowFairSwap.Status.DisputedSlashed));
        assertEq(receiver.balance - receiverBefore, uint256(ESCROW_AMT) + uint256(COLLATERAL_AMT));
    }
}
