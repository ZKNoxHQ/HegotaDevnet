// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {PQAccount} from "../../src/PQAccount.sol";

/// Stand-in for the EIP-8141 / EIP-7851 state the protocol keeps (revm knows none of it): the canonical signature
/// hash, the claims proven by PROOF frames, the allowed scope of the current frame, and what APPROVE and
/// SETSELFDELEGATE record, per executing ADDRESS.
contract MockFrameEnv {
    bytes32 public sigHash;
    uint256 public allowedScope;
    mapping(bytes32 => bool) public claims;
    mapping(address => uint256) public approvedScope; // ADDRESS that ran APPROVE -> scope
    mapping(address => address) public pendingDelegate; // ADDRESS that ran SETSELFDELEGATE -> delegate

    function setTx(bytes32 h, uint256 scope) external {
        sigHash = h;
        allowedScope = scope;
    }

    function addClaim(address verifier, bytes32 key, bytes32 msg_) external {
        claims[keccak256(abi.encode(verifier, key, msg_))] = true;
    }

    function hasClaim(address verifier, bytes32 key, bytes32 msg_) external view returns (bool) {
        return claims[keccak256(abi.encode(verifier, key, msg_))];
    }

    function approve(uint256 scope) external {
        require(scope != 0 && scope & ~allowedScope == 0, "scope not allowed");
        approvedScope[msg.sender] = scope;
    }

    function setSelfDelegate(address d) external {
        require(d != address(0), "zero delegate");
        pendingDelegate[msg.sender] = d;
    }
}

/// Same ABI and control flow as yul/PQFrameOps.yul, with each instruction replaced by a call to MockFrameEnv.
/// Reached by DELEGATECALL from the account, so its calls to the env come from the account's ADDRESS, as the
/// real instructions act on ADDRESS.
contract MockFrameOps {
    /// fixed address (tests put MockFrameEnv there with deployCodeTo): no immutable, so the runtime code and its
    /// hash are known at compile time (type(MockFrameOps).runtimeCode)
    MockFrameEnv public constant env = MockFrameEnv(0x00000000000000000000000000000000000e7e70);

    error NotSignedByOwner(bytes32 sigHash);

    function verifyAndApprove(address verifier, bytes32 key) external {
        bytes32 h = env.sigHash(); // TXPARAM(0x08)
        if (!env.hasClaim(verifier, key, h)) revert NotSignedByOwner(h); // HASCLAIM
        env.approve(env.allowedScope()); // APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))
    }

    function setSelfDelegate(address d) external {
        env.setSelfDelegate(d); // SETSELFDELEGATE
    }
}

/// PQAccount with the frame module's codehash check pointed at MockFrameOps: everything else, including the
/// DELEGATECALL plumbing of _frameVerifyAndApprove / _setSelfDelegate, is the real code.
contract PQAccountMockFrames is PQAccount {
    constructor(address ops, uint8 scheme_, bytes32 pkHash_, address relay_, address proof_)
        PQAccount(ops, scheme_, pkHash_, relay_, proof_)
    {}

    function _frameOpsCodehash() internal pure override returns (bytes32) {
        return keccak256(type(MockFrameOps).runtimeCode);
    }
}
