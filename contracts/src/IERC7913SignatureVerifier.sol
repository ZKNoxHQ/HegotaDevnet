// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice ERC-7913 signature verifier. Success = IERC7913SignatureVerifier.verify.selector = 0x024ad318,
///         the same selector as ZKNOX ISigVerifier.verify (InterfaceVerifier/IVerifier.sol).
interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
