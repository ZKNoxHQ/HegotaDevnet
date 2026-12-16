// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";
import {ZKNOX_falcon1024} from "./vendor/ethfalcon/ZKNOX_falcon1024.sol";

/// @title ZKNOX_falcon1024_7913: ERC-7913 front of the ZKNOX_falcon1024 verifier (ETHFALCON exp/pq-verifier-gas).
/// @notice Formats (pq-hegota SPEC.md §1), all fixed-size:
///         key       = ntth, the public key in the subring form of the aligned NTT layers
///                     (pythonref/replay.py subring_key + pack_key), 64 uint256 big-endian = 2048 bytes
///         signature = salt (40) || s2 mod q compacted (64 uint256 big-endian, coefficient 16c + i in bits
///                     16i .. 16i + 15 of word c) = 2088 bytes
///         hash      = the 32-byte message: c = HashToPoint(SHAKE256(salt || hash)) (NIST round 3)
///         Returns 0x024ad318 on success, 0xffffffff on a wrong length or an invalid signature.
contract ZKNOX_falcon1024_7913 is IERC7913SignatureVerifier {
    uint256 internal constant KEY_BYTES = 2048;
    uint256 internal constant SALT_BYTES = 40;
    uint256 internal constant SIG_BYTES = 2088;

    /// @notice the wrapped verifier (bound to its Keccak-f[1600] helper, codehash 0x00f4…)
    ZKNOX_falcon1024 public immutable falcon;

    error NoCode();

    constructor(ZKNOX_falcon1024 falcon_) {
        if (address(falcon_).code.length == 0) revert NoCode();
        falcon = falcon_;
    }

    /// @notice ISigVerifier compatibility: the key is its own handle; only its length is checked.
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        require(key.length == KEY_BYTES, "invalid key length");
        return key;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != KEY_BYTES || signature.length != SIG_BYTES) return 0xffffffff;
        uint256[] memory s2 = new uint256[](64);
        uint256[] memory ntth = new uint256[](64);
        assembly ("memory-safe") {
            calldatacopy(add(s2, 32), add(signature.offset, SALT_BYTES), 2048)
            calldatacopy(add(ntth, 32), key.offset, 2048)
        }
        bool ok = falcon.verify(abi.encodePacked(hash), signature[0:SALT_BYTES], s2, ntth);
        return ok ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }
}
