// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ZKNOX_mldsa65p_slab_7913} from "./ZKNOX_mldsa65p_slab_7913.sol";

/// @title ZKNOX_mldsa65p_hinted_7913 ("ML-DSA-65p", scheme 5, hinted layouts of ETHDILITHIUM mldsa-shake4xhinted)
/// @notice ZKNOX_mldsa65p_slab_7913 for the implementations DFQ65G3H and DFQ65X2H, whose signature argument is the FIPS
///         204 signature followed by a 600-byte hint: three intermediate states of the last SHAKE256, which the
///         implementation recomputes and compares in full. The hint is a function of public data, computed by the
///         signer's host (sdk/src/mldsa65hint.ts). A wrong hint is a rejection, never an acceptance.
///
///         The key contracts are the ones of the plain layouts (G3 for G3H, X2 for X2H): `register` accepts a root
///         created by another registry, whose CREATE2 address fixes its code all the same. A key installed for
///         ZKNOX_mldsa65p_slab_7913 only needs `register` here.
contract ZKNOX_mldsa65p_hinted_7913 is ZKNOX_mldsa65p_slab_7913 {
    /// @notice bytes that follow the 3,309-byte signature. Only this front end has the getter: clients look for its
    ///         selector to know the signature format an account expects.
    uint256 public constant hintBytes = 600;

    uint256 internal constant HINTED_SIG_BYTES = 3909;

    constructor(address implementation_) ZKNOX_mldsa65p_slab_7913(implementation_) {}

    /// @param key the address of the root slab, 20 bytes
    /// @param signature ML-DSA-65 signature (pure, empty context), 3,309 bytes, then the 600-byte hint
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (key.length != 20 || signature.length != HINTED_SIG_BYTES) return FAIL;
        address instance = instanceOf(address(bytes20(key)));
        bytes4 result = FAIL;
        assembly ("memory-safe") {
            // verify(bytes pk = "", bytes32 hash, bytes signature)
            let p := mload(0x40)
            mstore(p, 0x024ad31800000000000000000000000000000000000000000000000000000000)
            mstore(add(p, 0x04), 0x60)
            mstore(add(p, 0x24), hash)
            mstore(add(p, 0x44), 0x80)
            mstore(add(p, 0x64), 0)
            mstore(add(p, 0x84), HINTED_SIG_BYTES)
            // 3,909 bytes padded to 3,936: clear the last word first
            mstore(add(p, 0xfe4), 0)
            calldatacopy(add(p, 0xa4), signature.offset, HINTED_SIG_BYTES)
            // an instance that does not exist returns no data; a reverting one is a rejection
            if staticcall(gas(), instance, p, 0x1004, 0x00, 0x20) {
                if eq(returndatasize(), 0x20) { result := and(mload(0x00), shl(224, 0xffffffff)) }
            }
        }
        return result;
    }
}
