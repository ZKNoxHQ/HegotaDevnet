// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// Test double of PQAccount for the 7702 route: same ABI, same EIP-712 digest, but the "verifier"
/// accepts sig == abi.encodePacked(digest). Storage is plain (not ERC-7201) since only behaviour is tested.
contract MockPQAccount {
    struct Call { address to; uint256 value; bytes data; }
    bytes32 constant TYPEHASH = keccak256("RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)");
    uint8 public scheme;
    bytes32 public pkHash;
    address public relayVerifier;
    address public proofVerifier;
    uint256 public relayNonce;
    bytes32 public lastDigest;

    function initialize(uint8 s, bytes32 h, address rv, address pv) external {
        require(msg.sender == address(this), "not self");
        require(pkHash == 0, "initialized");
        (scheme, pkHash, relayVerifier, proofVerifier) = (s, h, rv, pv);
    }

    function digestOf(Call[] calldata calls, uint256 nonce, uint256 deadline) public view returns (bytes32) {
        bytes32 ds = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("PQAccount"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", ds, keccak256(abi.encode(TYPEHASH, keccak256(abi.encode(calls)), nonce, deadline))));
    }

    function executeRelayed(Call[] calldata calls, uint256 nonce, uint256 deadline, bytes calldata pk, bytes calldata sig) external {
        require(block.timestamp <= deadline, "expired");
        require(nonce == relayNonce, "nonce");
        require(keccak256(pk) == pkHash, "pk");
        bytes32 d = digestOf(calls, nonce, deadline);
        require(keccak256(sig) == keccak256(abi.encodePacked(d)), "sig");
        relayNonce = nonce + 1;
        lastDigest = d;
        for (uint256 i; i < calls.length; i++) {
            (bool ok,) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            require(ok, "call");
        }
    }
    receive() external payable {}
}
