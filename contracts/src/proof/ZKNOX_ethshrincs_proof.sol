// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ZKNOX_ethshrincs_core} from "../vendor/ethshrincs/ZKNOX_ethshrincs.sol";

/// @title ZKNOX_ethshrincs_proof: ETHSHRINCS contract verifier for EIP-8141 PROOF frames (pure context).
/// @notice Wraps ZKNOX_ethshrincs_core (SHRINCS draft BIP v0.2.0 with Keccak-256 instead of SHA-256) for a PROOF
///         frame. Every hash is the KECCAK256 opcode: no call at all, not even to a precompile.
///
///         Input (the whole calldata, no selector):
///           lengths (2) = 0x20 0x20: 32-byte key, 32-byte msg (EIP-8141 at 19ca3abf, hegota-devnet-1)
///           key (32)  = keccak256(verifierPk)
///           msg (32)  = the signed 32-byte hash (the protocol puts the canonical signature hash here)
///           verifierPk (48) = pk_seed || sl_root || sf_root
///           verifierSig (548 .. 1,059 stateful for leaf depths 1 .. 32, 5,777 stateless) = the ETHSHRINCS signature
///         ETHSHRINCS message = msg (32 bytes), empty context: the same signature as the ERC-7913 verifier
///         (ZKNOX_ethshrincs.verify(pk, hash, sig)) accepts. Returns nothing when valid, reverts otherwise.
contract ZKNOX_ethshrincs_proof {
    error BadProofLength();
    error KeyMismatch();
    error InvalidSignature();

    fallback() external {
        if (msg.data.length < 66 + 48 + 548 || bytes2(msg.data[0:2]) != 0x2020) revert BadProofLength();
        bytes32 k;
        assembly ("memory-safe") {
            let m := mload(0x40)
            calldatacopy(m, 66, 48)
            k := keccak256(m, 48)
        }
        if (k != bytes32(msg.data[2:34])) revert KeyMismatch();
        if (!ZKNOX_ethshrincs_core.verify(msg.data[66:114], msg.data[34:66], msg.data[0:0], msg.data[114:])) {
            revert InvalidSignature();
        }
    }
}
