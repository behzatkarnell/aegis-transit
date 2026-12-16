// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ReentrancyGuard
/// @notice Minimal zero-dependency reentrancy guard for offline Foundry builds.
abstract contract ReentrancyGuard {
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status = _NOT_ENTERED;

    modifier nonReentrant() {
        require(_status != _ENTERED, "ReentrancyGuard: reentrant call");
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }
}

/// @title AegisEscrowFairSwap
/// @notice Atomic FairSwap L2 escrow, O(log N) single-chunk fraud slashing, and monotonic
///         relay bandwidth voucher settlement contract for AegisTransit (Mode B).
/// @dev Strictly enforces Data Plane vs Control Plane separation: no filenames, raw sizes,
///      or plaintext identities are accepted or stored on-chain.
contract AegisEscrowFairSwap is ReentrancyGuard {
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    enum Status {
        None,
        Committed,
        PreReceiptSubmitted,
        KeyRevealed,
        Finalized,
        DisputedSlashed,
        ExpiredRefunded
    }

    struct Transfer {
        Status status;
        bytes32 cTransfer;
        bytes32 rEnc;
        bytes32 rPlain;
        bytes32 kCommit;
        bytes32 kFile;
        uint64 totalChunks;
        uint64 tReceiptDeadline;
        uint64 tRevealDeadline;
        uint64 tDisputeWindow;
        uint64 disputeDeadline;
        uint64 keyRevealedAt;
        uint64 disputeFraudChunk;
        address sender;
        address receiver;
        address escrowDepositor;
        uint128 escrowAmount;
        uint128 collateralAmount;
        uint128 voucherPoolRemaining;
    }

    struct VoucherInput {
        bytes32 sessionId;
        address relay;
        address payer;
        uint64 cumulativeBytes;
        uint128 cumulativeReward;
        uint64 voucherNonce;
        uint64 expiry;
        bytes signature;
    }

    mapping(bytes32 => Transfer) private _transfers;
    bytes32[] private _sessionIds;

    mapping(bytes32 => mapping(address => uint128)) public voucherPool;
    mapping(bytes32 => mapping(address => uint256)) public highestRedeemedNonce;
    mapping(bytes32 => mapping(address => uint128)) public highestRedeemedReward;

    event TransferCommitted(
        bytes32 indexed sessionId,
        address indexed sender,
        address indexed receiver,
        bytes32 cTransfer,
        bytes32 rEnc,
        bytes32 rPlain,
        bytes32 kCommit,
        uint64 totalChunks
    );
    event BuyerEscrowFunded(bytes32 indexed sessionId, address indexed payer, uint128 amount);
    event VoucherPoolFunded(bytes32 indexed sessionId, address indexed payer, uint128 amount);
    event PreReceiptSubmitted(bytes32 indexed sessionId, address indexed receiver);
    event KeyRevealed(bytes32 indexed sessionId, bytes32 kFile, uint64 disputeDeadline);
    event DeliveryFinalized(bytes32 indexed sessionId, address indexed sender, uint256 payout, bool fastConfirmed);
    event SellerSlashedForFraud(
        bytes32 indexed sessionId,
        uint64 chunkIdx,
        bytes32 expectedPlainLeaf,
        bytes32 actualPlainLeaf,
        uint256 slashedAmount
    );
    event TimeoutClaimed(
        bytes32 indexed sessionId,
        Status priorStatus,
        address indexed primaryRecipient,
        uint256 primaryAmount,
        address indexed secondaryRecipient,
        uint256 secondaryAmount
    );
    event VoucherRedeemed(
        bytes32 indexed sessionId,
        address indexed relay,
        address indexed payer,
        uint64 voucherNonce,
        uint128 cumulativeReward,
        uint128 deltaPaid
    );

    /// @notice Commits a zero-knowledge FairSwap transfer and atomically locks escrow, collateral, and voucher pool.
    function commitTransfer(
        bytes32 sessionId,
        bytes32 cTransfer,
        bytes32 rEnc,
        bytes32 rPlain,
        bytes32 kCommit,
        uint64 totalChunks,
        address receiver,
        uint128 escrowAmount,
        uint128 collateralAmount,
        uint128 voucherPoolAmount,
        uint64 tReceiptDeadline,
        uint64 tRevealDeadline,
        uint64 tDisputeWindow
    ) external payable nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.None, "Session already exists");
        require(receiver != address(0), "Invalid receiver");
        require(totalChunks > 0, "Total chunks must be > 0");
        require(tReceiptDeadline >= block.timestamp, "Receipt deadline in past");
        require(tRevealDeadline >= tReceiptDeadline, "Reveal deadline < receipt deadline");
        require(
            msg.value == uint256(escrowAmount) + uint256(collateralAmount) + uint256(voucherPoolAmount),
            "Incorrect msg.value"
        );

        t.status = Status.Committed;
        t.cTransfer = cTransfer;
        t.rEnc = rEnc;
        t.rPlain = rPlain;
        t.kCommit = kCommit;
        t.totalChunks = totalChunks;
        t.tReceiptDeadline = tReceiptDeadline;
        t.tRevealDeadline = tRevealDeadline;
        t.tDisputeWindow = tDisputeWindow;
        t.sender = msg.sender;
        t.receiver = receiver;
        t.escrowDepositor = escrowAmount > 0 ? msg.sender : address(0);
        t.escrowAmount = escrowAmount;
        t.collateralAmount = collateralAmount;
        t.voucherPoolRemaining = voucherPoolAmount;

        if (voucherPoolAmount > 0) {
            voucherPool[sessionId][msg.sender] += voucherPoolAmount;
        }
        _sessionIds.push(sessionId);

        _emitTransferCommitted(sessionId, t);
    }

    /// @notice Optional split-funding helper allowing the buyer to fund escrow separately while Committed.
    function fundBuyerEscrow(bytes32 sessionId) external payable nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.Committed, "Not in Committed status");
        require(msg.value > 0 && msg.value <= type(uint128).max, "Invalid escrow amount");
        if (t.escrowDepositor == address(0)) {
            t.escrowDepositor = msg.sender;
        } else {
            require(t.escrowDepositor == msg.sender, "Different escrow depositor");
        }
        uint128 added = uint128(msg.value);
        t.escrowAmount += added;
        emit BuyerEscrowFunded(sessionId, msg.sender, added);
    }

    /// @notice Optional helper allowing a payer to top up their relay bandwidth voucher pool for a session.
    function fundVoucherPool(bytes32 sessionId) external payable nonReentrant {
        require(msg.value > 0 && msg.value <= type(uint128).max, "Invalid pool deposit");
        uint128 added = uint128(msg.value);
        voucherPool[sessionId][msg.sender] += added;
        Transfer storage t = _transfers[sessionId];
        if (t.status != Status.None) {
            t.voucherPoolRemaining += added;
        }
        emit VoucherPoolFunded(sessionId, msg.sender, added);
    }

    /// @notice Submits receiver's EIP-191 ECDSA Pre-Receipt proving encrypted chunks matching `rEnc` were received.
    function submitPreReceipt(bytes32 sessionId, bytes calldata receiverSig) external {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.Committed, "Not in Committed status");
        require(block.timestamp <= t.tReceiptDeadline, "Receipt deadline expired");

        bytes32 digest = preReceiptDigest(sessionId, t.rEnc);
        address recovered = recoverSigner(digest, receiverSig);
        require(recovered != address(0) && recovered == t.receiver, "Invalid receiver signature");

        t.status = Status.PreReceiptSubmitted;
        emit PreReceiptSubmitted(sessionId, t.receiver);
    }

    /// @notice Sender reveals `K_file` matching `kCommit`, opening the FairSwap fraud dispute window.
    function revealKey(bytes32 sessionId, bytes32 kFile) external {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.PreReceiptSubmitted, "PreReceipt not submitted");
        require(msg.sender == t.sender, "Only sender can reveal key");
        require(block.timestamp <= t.tRevealDeadline, "Reveal deadline expired");
        require(
            keccak256(abi.encodePacked("AEGIS_KEY_COMMIT_V1", kFile)) == t.kCommit,
            "Key commitment mismatch"
        );

        t.kFile = kFile;
        t.keyRevealedAt = uint64(block.timestamp);
        t.disputeDeadline = uint64(block.timestamp) + t.tDisputeWindow;
        t.status = Status.KeyRevealed;

        emit KeyRevealed(sessionId, kFile, t.disputeDeadline);
    }

    /// @notice Buyer immediately confirms valid plaintext reconstruction, releasing escrow + collateral to sender.
    function confirmDeliveryFast(bytes32 sessionId) external nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.KeyRevealed, "Key not revealed");
        require(msg.sender == t.receiver, "Only receiver can fast-confirm");

        t.status = Status.Finalized;
        uint256 payout = uint256(t.escrowAmount) + uint256(t.collateralAmount);
        t.escrowAmount = 0;
        t.collateralAmount = 0;

        (bool ok, ) = payable(t.sender).call{value: payout}("");
        require(ok, "ETH transfer failed");

        emit DeliveryFinalized(sessionId, t.sender, payout, true);
    }

    /// @notice O(log N) single-chunk FairSwap fraud proof verification and instant seller collateral slashing.
    function disputeSingleChunkFraud(
        bytes32 sessionId,
        uint64 chunkIdx,
        bytes calldata ciphertextChunk,
        bytes32[] calldata proofEnc,
        bytes32 expectedPlainLeaf,
        bytes32[] calldata proofPlain
    ) external nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.KeyRevealed, "Key not revealed");
        require(block.timestamp <= t.disputeDeadline, "Dispute window expired");

        bytes32 encLeaf = computeEncLeaf(chunkIdx, ciphertextChunk);
        require(
            verifyMerkleProof(encLeaf, chunkIdx, t.totalChunks, proofEnc, t.rEnc),
            "Invalid encrypted Merkle proof"
        );
        require(
            verifyMerkleProof(expectedPlainLeaf, chunkIdx, t.totalChunks, proofPlain, t.rPlain),
            "Invalid plaintext Merkle proof"
        );

        bytes memory decrypted = decryptChunkMemory(t.kFile, chunkIdx, ciphertextChunk);
        bytes32 actualPlainLeaf = computePlainLeaf(chunkIdx, decrypted);
        require(actualPlainLeaf != expectedPlainLeaf, "Valid chunk - no fraud");

        t.status = Status.DisputedSlashed;
        t.disputeFraudChunk = chunkIdx;

        uint256 slashedCollateral = uint256(t.collateralAmount);
        uint256 payout = uint256(t.escrowAmount) + slashedCollateral;
        t.escrowAmount = 0;
        t.collateralAmount = 0;

        (bool ok, ) = payable(t.receiver).call{value: payout}("");
        require(ok, "ETH transfer failed");

        emit SellerSlashedForFraud(sessionId, chunkIdx, expectedPlainLeaf, actualPlainLeaf, slashedCollateral);
    }

    /// @notice Permissionless timeout settlement for missed Pre-Receipt or missed Key-Reveal deadlines.
    function claimTimeout(bytes32 sessionId) external nonReentrant {
        Transfer storage t = _transfers[sessionId];
        if (t.status == Status.Committed) {
            require(block.timestamp > t.tReceiptDeadline, "Receipt deadline not passed");
            t.status = Status.ExpiredRefunded;

            uint256 escrow = uint256(t.escrowAmount);
            uint256 collateral = uint256(t.collateralAmount);
            t.escrowAmount = 0;
            t.collateralAmount = 0;

            address escrowTo = t.escrowDepositor == address(0) ? t.sender : t.escrowDepositor;
            if (escrowTo == t.sender) {
                uint256 total = escrow + collateral;
                if (total > 0) {
                    (bool ok, ) = payable(t.sender).call{value: total}("");
                    require(ok, "ETH refund failed");
                }
                emit TimeoutClaimed(sessionId, Status.Committed, t.sender, total, address(0), 0);
            } else {
                if (escrow > 0) {
                    (bool ok1, ) = payable(escrowTo).call{value: escrow}("");
                    require(ok1, "Escrow refund failed");
                }
                if (collateral > 0) {
                    (bool ok2, ) = payable(t.sender).call{value: collateral}("");
                    require(ok2, "Collateral refund failed");
                }
                emit TimeoutClaimed(sessionId, Status.Committed, escrowTo, escrow, t.sender, collateral);
            }
        } else if (t.status == Status.PreReceiptSubmitted) {
            require(block.timestamp > t.tRevealDeadline, "Reveal deadline not passed");
            t.status = Status.ExpiredRefunded;

            uint256 payout = uint256(t.escrowAmount) + uint256(t.collateralAmount);
            t.escrowAmount = 0;
            t.collateralAmount = 0;

            if (payout > 0) {
                (bool ok, ) = payable(t.receiver).call{value: payout}("");
                require(ok, "Slashed timeout payout failed");
            }
            emit TimeoutClaimed(sessionId, Status.PreReceiptSubmitted, t.receiver, payout, address(0), 0);
        } else {
            revert("No claimable timeout for status");
        }
    }

    /// @notice Finalizes delivery after the FairSwap dispute window elapses without fraud proof.
    function finalizeDelivery(bytes32 sessionId) external nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(t.status == Status.KeyRevealed, "Key not revealed");
        require(block.timestamp > t.disputeDeadline, "Dispute window still open");

        t.status = Status.Finalized;
        uint256 payout = uint256(t.escrowAmount) + uint256(t.collateralAmount);
        t.escrowAmount = 0;
        t.collateralAmount = 0;

        (bool ok, ) = payable(t.sender).call{value: payout}("");
        require(ok, "ETH transfer failed");

        emit DeliveryFinalized(sessionId, t.sender, payout, false);
    }

    /// @notice Batch-redeems cumulative relay bandwidth vouchers with strict monotonic nonce/reward replay protection.
    function redeemRelayVouchersBatch(VoucherInput[] calldata vouchers) external nonReentrant {
        uint256 count = vouchers.length;
        for (uint256 i = 0; i < count; ) {
            _redeemSingleVoucher(vouchers[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Allows the original payer to reclaim unspent voucher pool funds once a transfer is Finalized/Slashed/Expired
    ///         and all submitted vouchers have reached `minVoucherExpiry` or after `tRevealDeadline + tDisputeWindow`.
    function reclaimUnusedVoucherPool(bytes32 sessionId, address payer) external nonReentrant {
        Transfer storage t = _transfers[sessionId];
        require(
            t.status == Status.Finalized ||
                t.status == Status.DisputedSlashed ||
                t.status == Status.ExpiredRefunded,
            "Transfer not terminal"
        );
        require(msg.sender == payer, "Only payer can reclaim");
        require(block.timestamp > uint256(t.tRevealDeadline) + uint256(t.tDisputeWindow), "Reclaim window locked");

        uint128 remaining = voucherPool[sessionId][payer];
        require(remaining > 0, "No remaining voucher pool");
        voucherPool[sessionId][payer] = 0;
        if (t.voucherPoolRemaining >= remaining) {
            t.voucherPoolRemaining -= remaining;
        } else {
            t.voucherPoolRemaining = 0;
        }

        (bool ok, ) = payable(payer).call{value: remaining}("");
        require(ok, "Reclaim transfer failed");
    }

    // -------------------------------------------------------------------------
    // Cryptographic Primitives & View Helpers (bit-exact with aegis-types)
    // -------------------------------------------------------------------------

    function computePlainLeaf(uint64 chunkIdx, bytes memory plainChunk) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), chunkIdx, uint32(plainChunk.length), plainChunk));
    }

    function computeEncLeaf(uint64 chunkIdx, bytes calldata ciphertextChunk) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x01), chunkIdx, uint32(ciphertextChunk.length), ciphertextChunk));
    }

    function computeInternalNode(bytes32 left, bytes32 right) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x02), left, right));
    }

    function computeKeyCommitment(bytes32 kFile) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("AEGIS_KEY_COMMIT_V1", kFile));
    }

    function ceilLog2(uint64 n) public pure returns (uint256 depth) {
        if (n <= 1) return 0;
        uint256 x = uint256(n) - 1;
        while (x > 0) {
            x >>= 1;
            unchecked {
                ++depth;
            }
        }
    }

    function verifyMerkleProof(
        bytes32 leaf,
        uint64 chunkIdx,
        uint64 totalChunks,
        bytes32[] calldata siblings,
        bytes32 expectedRoot
    ) public pure returns (bool) {
        if (totalChunks == 0 || chunkIdx >= totalChunks) {
            return false;
        }
        uint256 expectedDepth = ceilLog2(totalChunks);
        if (siblings.length != expectedDepth) {
            return false;
        }
        bytes32 curr = leaf;
        for (uint256 lvl = 0; lvl < expectedDepth; ) {
            if (((chunkIdx >> lvl) & 1) == 0) {
                curr = keccak256(abi.encodePacked(uint8(0x02), curr, siblings[lvl]));
            } else {
                curr = keccak256(abi.encodePacked(uint8(0x02), siblings[lvl], curr));
            }
            unchecked {
                ++lvl;
            }
        }
        return curr == expectedRoot;
    }

    /// @notice Deterministic Keccak256-CTR stream cipher identical to `aegis_types::fairswap_transform_chunk`.
    function decryptChunkMemory(
        bytes32 kFile,
        uint64 chunkIdx,
        bytes calldata ciphertextChunk
    ) public pure returns (bytes memory decrypted) {
        bytes32 kChunk = keccak256(abi.encodePacked("AEGIS_CHUNK_KEY_V1", kFile, chunkIdx));
        uint256 len = ciphertextChunk.length;
        decrypted = new bytes(len);
        if (len == 0) {
            return decrypted;
        }

        assembly {
            calldatacopy(add(decrypted, 32), ciphertextChunk.offset, len)
        }

        uint256 fullBlocks = len / 32;
        uint256 rem = len % 32;
        require(fullBlocks < type(uint32).max, "Chunk exceeds uint32 blocks");

        for (uint256 blockIdx = 0; blockIdx < fullBlocks; ) {
            assembly {
                mstore(0x00, kChunk)
                mstore(0x20, shl(224, blockIdx))
                let ks := keccak256(0x00, 36)
                let ptr := add(add(decrypted, 32), mul(blockIdx, 32))
                mstore(ptr, xor(mload(ptr), ks))
            }
            unchecked {
                ++blockIdx;
            }
        }

        if (rem > 0) {
            bytes32 tailKs;
            assembly {
                mstore(0x00, kChunk)
                mstore(0x20, shl(224, fullBlocks))
                tailKs := keccak256(0x00, 36)
            }
            uint256 base = fullBlocks * 32;
            for (uint256 j = 0; j < rem; ) {
                decrypted[base + j] = bytes1(uint8(decrypted[base + j]) ^ uint8(tailKs[j]));
                unchecked {
                    ++j;
                }
            }
        }
    }

    function preReceiptDigest(bytes32 sessionId, bytes32 rEnc) public view returns (bytes32) {
        bytes32 inner = keccak256(
            abi.encodePacked("AEGIS_PRE_RECEIPT", uint64(block.chainid), address(this), sessionId, rEnc)
        );
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
    }

    function voucherDigest(
        bytes32 sessionId,
        address relay,
        uint64 cumulativeBytes,
        uint128 cumulativeReward,
        uint64 voucherNonce,
        uint64 expiry
    ) public view returns (bytes32) {
        bytes32 inner = keccak256(
            abi.encodePacked(
                "AEGIS_BANDWIDTH_VOUCHER_V1",
                uint64(block.chainid),
                address(this),
                sessionId,
                relay,
                cumulativeBytes,
                cumulativeReward,
                voucherNonce,
                expiry
            )
        );
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", inner));
    }

    function getTransfer(bytes32 sessionId) external view returns (Transfer memory) {
        return _transfers[sessionId];
    }

    function getSessionCount() external view returns (uint256) {
        return _sessionIds.length;
    }

    function getSessionIdAt(uint256 index) external view returns (bytes32) {
        return _sessionIds[index];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _emitTransferCommitted(bytes32 sessionId, Transfer storage t) internal {
        emit TransferCommitted(
            sessionId,
            t.sender,
            t.receiver,
            t.cTransfer,
            t.rEnc,
            t.rPlain,
            t.kCommit,
            t.totalChunks
        );
    }

    function _redeemSingleVoucher(VoucherInput calldata v) internal {
        require(v.relay != address(0), "Invalid relay");
        require(block.timestamp <= v.expiry, "Voucher expired");

        Transfer storage t = _transfers[v.sessionId];
        address effectivePayer = v.payer != address(0) ? v.payer : t.sender;
        require(effectivePayer != address(0), "Unknown payer");

        uint256 prevNonce = highestRedeemedNonce[v.sessionId][v.relay];
        require(uint256(v.voucherNonce) > prevNonce, "Voucher replay or stale nonce");

        uint128 prevReward = highestRedeemedReward[v.sessionId][v.relay];
        require(v.cumulativeReward > prevReward, "Non-increasing cumulative reward");

        bytes32 digest = voucherDigest(
            v.sessionId,
            v.relay,
            v.cumulativeBytes,
            v.cumulativeReward,
            v.voucherNonce,
            v.expiry
        );
        address signer = recoverSigner(digest, v.signature);
        require(signer != address(0) && signer == effectivePayer, "Invalid voucher signature");

        uint128 delta = v.cumulativeReward - prevReward;
        uint128 poolAvail = voucherPool[v.sessionId][effectivePayer];
        require(poolAvail >= delta, "Insufficient voucher pool");

        voucherPool[v.sessionId][effectivePayer] = poolAvail - delta;
        if (t.status != Status.None) {
            if (t.voucherPoolRemaining >= delta) {
                t.voucherPoolRemaining -= delta;
            } else {
                t.voucherPoolRemaining = 0;
            }
        }
        highestRedeemedNonce[v.sessionId][v.relay] = uint256(v.voucherNonce);
        highestRedeemedReward[v.sessionId][v.relay] = v.cumulativeReward;

        (bool ok, ) = payable(v.relay).call{value: delta}("");
        require(ok, "Relay ETH transfer failed");

        emit VoucherRedeemed(
            v.sessionId,
            v.relay,
            effectivePayer,
            v.voucherNonce,
            v.cumulativeReward,
            delta
        );
    }

    function recoverSigner(bytes32 ethSignedHash, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) {
            v += 27;
        }
        if (v != 27 && v != 28) return address(0);
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        return ecrecover(ethSignedHash, v, r, s);
    }
}
