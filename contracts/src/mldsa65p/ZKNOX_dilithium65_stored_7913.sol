// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7913SignatureVerifier} from "../IERC7913SignatureVerifier.sol";

/// @title ZKNOX_dilithium65_stored_7913 ("ML-DSA-65p", scheme 5)
/// @notice ERC-7913 verifier for ML-DSA-65 whose 38,112-byte expanded public key lives ON CHAIN, in 1 to 8 key-data
///         contracts (SSTORE2 layout: runtime = 0x00 || chunk, see KeyDataFactory). The ERC-7913 key is the list of
///         their addresses (20 bytes each, in order); the account commits to it with keccak256, as for any scheme.
///
///         Each verification reads the chunks with EXTCODECOPY straight into the calldata it builds for the
///         unmodified ZKNOX_dilithium65 verifier (ETHDILITHIUM perf/dot-kernels), and calls it. The transaction
///         carries 20 x n bytes instead of 38,112: on Hegota the EIP-7976 calldata floor (~64 gas/byte) no longer
///         binds, the relayed ML-DSA-65 transaction drops from ~2.69M to ~1.1M gas. The key is paid once, at
///         deposit: ~38,113 x 1,530 = 58.3M of EIP-8037 state gas.
///
///         Binding: a key-data contract has no SELFDESTRUCT and no writable state, so its address fixes its bytes;
///         the inner verifier still checks the key shape (checkPubKeyCalldata65). Not usable from a pure PROOF
///         frame (EXTCODECOPY on another account): relayed and sponsored 8141 routes only.
contract ZKNOX_dilithium65_stored_7913 is IERC7913SignatureVerifier {
    /// @notice ZKNOX_dilithium65 (key in calldata)
    address public immutable inner;

    uint256 internal constant KEY_BYTES = 38_112; // 1,191 words exactly
    uint256 internal constant MAX_CHUNKS = 8;
    bytes4 internal constant FAIL = 0xffffffff;

    error NoCode();

    constructor(address inner_) {
        if (inner_.code.length == 0) revert NoCode();
        inner = inner_;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @param key n x 20-byte addresses of the key-data contracts, 1 <= n <= 8
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        uint256 n = key.length / 20;
        if (key.length != n * 20 || n == 0 || n > MAX_CHUNKS) return FAIL;
        address target = inner;
        bytes4 result = FAIL;
        assembly ("memory-safe") {
            // calldata of inner.verify(bytes pk, bytes32 hash, bytes sig):
            // sel | 0x60 | hash | 0x60 + 0x20 + KEY_BYTES | KEY_BYTES | key | sig.length | sig (padded)
            let p := mload(0x40)
            mstore(p, 0x024ad31800000000000000000000000000000000000000000000000000000000)
            let h := add(p, 4)
            mstore(h, 0x60)
            mstore(add(h, 0x20), hash)
            mstore(add(h, 0x40), add(0x80, KEY_BYTES))
            mstore(add(h, 0x60), KEY_BYTES)
            let dst := add(h, 0x80)
            let end := add(dst, KEY_BYTES)
            let ok := 1
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let a := shr(96, calldataload(add(key.offset, mul(i, 20))))
                let size := extcodesize(a)
                // runtime = 0x00 || chunk ; the chunks must fill the key exactly
                if iszero(size) { ok := 0 }
                size := sub(size, iszero(iszero(size)))
                if gt(add(dst, size), end) { ok := 0 }
                if iszero(ok) { break }
                extcodecopy(a, dst, 1, size)
                dst := add(dst, size)
            }
            if and(ok, eq(dst, end)) {
                let sl := signature.length
                mstore(end, sl)
                calldatacopy(add(end, 0x20), signature.offset, sl)
                let padded := and(add(sl, 31), not(31))
                // zero the padding (memory past the free pointer may be dirty)
                mstore(add(add(end, 0x20), sl), 0)
                let len := sub(add(add(end, 0x20), padded), p)
                mstore(0x40, add(p, add(len, 0x20)))
                if staticcall(gas(), target, p, len, 0x00, 0x20) {
                    if iszero(lt(returndatasize(), 0x20)) { result := and(mload(0x00), shl(224, 0xffffffff)) }
                }
            }
        }
        return result;
    }
}
