// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {falcon1024_core} from "./ethfalcon/ZKNOX_falcon1024_core.sol";
import {keccakF1600Reserve} from "./KeccakF1600.sol";

/// @title ZKNOX_falcon1024_proof: Falcon-1024 contract verifier for EIP-8141 PROOF frames (pure context).
/// @notice Derived from ZKNOX_falcon1024 (src/vendor/ethfalcon, ETHFALCON exp/pq-verifier-gas @ 78e591fd): same
///         verification path (falcon1024_core: range checks, NTT product, hash-to-point + norm), with Keccak-f[1600]
///         computed inside this contract instead of by the STATICCALLed helper (src/proof/ethfalcon/*, KeccakF1600.sol).
///
///         Input (the whole calldata, no selector), 4,202 bytes:
///           lengths (2) = 0x20 0x20: 32-byte key, 32-byte msg (EIP-8141 at 19ca3abf, hegota-devnet-1)
///           key (32)  = keccak256(verifierPk)
///           msg (32)  = the signed 32-byte hash (the protocol puts the canonical signature hash here)
///           verifierPk (2,048) = ntth, the public key in subring form, 64 uint256 big-endian (SPEC.md §1)
///           verifierSig (2,088) = salt (40) || s2 compacted (64 uint256 big-endian)
///         The call returns nothing when the signature is valid, and reverts otherwise: wrong length, key that is
///         not keccak256(verifierPk), out-of-range s2 or key, norm above the bound.
///
///         Pure context (EIP-8141): no storage, no immutable, no call, no environment instruction; the runtime is
///         checked opcode by opcode in test/ProofVerifiers.t.sol. No function selector: every call reaches the
///         fallback, so `key` may start with any four bytes.
contract ZKNOX_falcon1024_proof {
    uint256 internal constant KEY_BYTES = 2048;
    uint256 internal constant SALT_BYTES = 40;
    uint256 internal constant SIG_BYTES = 2088;
    uint256 internal constant INPUT_BYTES = 66 + KEY_BYTES + SIG_BYTES; // 4202

    error BadProofLength();
    error KeyMismatch();
    error InvalidSignature();

    fallback() external {
        // first: the fixed memory region of the in-contract permutation
        keccakF1600Reserve();
        if (msg.data.length != INPUT_BYTES || bytes2(msg.data[0:2]) != 0x2020) revert BadProofLength();

        uint256[] memory ntth = new uint256[](64);
        uint256[] memory s2 = new uint256[](64);
        bytes32 h;
        bytes32 k;
        assembly ("memory-safe") {
            calldatacopy(add(ntth, 32), 66, KEY_BYTES)
            k := keccak256(add(ntth, 32), KEY_BYTES)
            calldatacopy(add(s2, 32), add(add(66, KEY_BYTES), SALT_BYTES), 2048)
            h := calldataload(34)
        }
        if (k != bytes32(msg.data[2:34])) revert KeyMismatch();

        bool ok = falcon1024_core(
            msg.data[66 + KEY_BYTES:66 + KEY_BYTES + SALT_BYTES], abi.encodePacked(h), address(0), s2, ntth
        );
        if (!ok) revert InvalidSignature();
    }
}
