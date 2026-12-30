// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {checkPubKeyCalldata65, KEY_BYTES65, KEY_POLYS65, POLY_BYTES65} from
    "../vendor/ethdilithium/ZKNOX_dilithium65_core_packed.sol";
import {dilithiumCore1DotCalldata65, dilithiumCore2DotCalldata65} from
    "../vendor/ethdilithium/ZKNOX_dilithium65_core_dot.sol";
import {shake256AnyCompact, sampleInBallCompactTau} from "./ethdilithium/ZKNOX_shake_compact.sol";
import {keccakF1600Reserve} from "./KeccakF1600.sol";

/// @title ZKNOX_dilithium65_proof: ML-DSA-65 contract verifier for EIP-8141 PROOF frames (pure context).
/// @notice Derived from ZKNOX_dilithium65 (src/vendor/ethdilithium, ETHDILITHIUM perf/dot-kernels @ 3c8a728c):
///         verifyInternal below is that contract's calldata path, unchanged apart from the helper argument, and
///         SHAKE256 runs on a Keccak-f[1600] inside this contract instead of the STATICCALLed helper
///         (src/proof/ethdilithium/ZKNOX_shake_compact.sol, KeccakF1600.sol).
///
///         Input (the whole calldata, no selector), 41,487 bytes:
///           lengths (2) = 0x20 0x20: 32-byte key, 32-byte msg (EIP-8141 at 19ca3abf, hegota-devnet-1)
///           key (32)  = keccak256(verifierPk)
///           msg (32)  = the signed 32-byte hash (the protocol puts the canonical signature hash here); verified
///                       as FIPS 204 pure ML-DSA with an empty context, M' = 0x00 || 0x00 || msg (ECML-Signer,
///                       noble), as ZKNOX_dilithium65.verify(pk, bytes32, sig)
///           verifierPk (38,112) = the expanded public key (ETHDILITHIUM js/mldsa65.js publicKeyToBlob65)
///           verifierSig (3,309) = the FIPS 204 signature
///         The call returns nothing when the signature is valid, and reverts otherwise: wrong length, key that is
///         not keccak256(verifierPk), malformed expanded key, invalid signature.
///
///         Pure context (EIP-8141): no storage, no immutable, no call, no environment instruction; the runtime is
///         checked opcode by opcode in test/ProofVerifiers.t.sol. No function selector: every call reaches the
///         fallback.
contract ZKNOX_dilithium65_proof {
    uint256 internal constant SIG_BYTES = 3309;
    uint256 internal constant INPUT_BYTES = 66 + KEY_BYTES65 + SIG_BYTES; // 41487

    error BadProofLength();
    error KeyMismatch();
    error BadPubKeyBlob();
    error InvalidSignature();

    fallback() external {
        // first: the fixed memory region of the in-contract permutation
        keccakF1600Reserve();
        if (msg.data.length != INPUT_BYTES || bytes2(msg.data[0:2]) != 0x2020) revert BadProofLength();

        bytes calldata pk = msg.data[66:66 + KEY_BYTES65];
        bytes calldata signature = msg.data[66 + KEY_BYTES65:INPUT_BYTES];

        // keccak256(verifierPk), hashed from scratch memory past the free memory pointer (not allocated: the
        // verification reuses that memory), so the 38 kB key is not kept in memory
        bytes32 k;
        assembly ("memory-safe") {
            let p := mload(0x40)
            calldatacopy(p, 66, KEY_BYTES65)
            k := keccak256(p, KEY_BYTES65)
        }
        if (k != bytes32(msg.data[2:34])) revert KeyMismatch();

        if (!checkPubKeyCalldata65(pk)) revert BadPubKeyBlob();

        bytes memory mPrime = abi.encodePacked(bytes1(0), bytes1(0), bytes32(msg.data[34:66]));
        if (!verifyInternal(pk, mPrime, signature)) revert InvalidSignature();
    }

    /// @notice ZKNOX_dilithium65.verifyInternal (calldata form), the helper argument set to address(0).
    function verifyInternal(bytes calldata pk, bytes memory mPrime, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        (bool ok, uint256[][] memory z, uint256[6] memory hintMasks) = dilithiumCore1DotCalldata65(signature);
        if (!ok) {
            return false;
        }

        uint256[] memory cNtt = sampleInBallCompactTau(signature[0:48], 49, address(0));

        bytes memory wPrimeBytes = dilithiumCore2DotCalldata65(pk, z, cNtt, hintMasks);

        bytes memory mu = shake256AnyCompact(
            abi.encodePacked(pk[KEY_POLYS65 * POLY_BYTES65 + 32:KEY_BYTES65], mPrime), 64, address(0)
        );
        bytes memory finalHash = shake256AnyCompact(abi.encodePacked(mu, wPrimeBytes), 48, address(0));

        return keccak256(finalHash) == keccak256(signature[0:48]);
    }
}
