// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {PQAccount} from "../../src/PQAccount.sol";

/// Stand-in for the EIP-8141 / EIP-7851 state the protocol keeps (revm knows none of it): the canonical signature
/// hash, the claims proven by PROOF frames, the allowed scope of the current frame, and what APPROVE and
/// SETSELFDELEGATE record, per executing ADDRESS. With setFrames, it also holds the frame list (mode, flags,
/// resolved target, data) that TXPARAM(0x09) / TXPARAM(0x0a) / FRAMEPARAM / FRAMEDATALOAD read.
contract MockFrameEnv {
    struct Frame {
        uint8 mode; // 0 DEFAULT, 1 VERIFY, 2 SENDER, 3 PROOF
        uint8 flags;
        address target; // resolved target (null target already replaced by the sender)
        bytes data;
    }

    bytes32 public sigHash;
    uint256 public allowedScope;
    Frame[] internal frames_;
    uint256 public currentFrame;
    mapping(bytes32 => bool) public claims;
    mapping(address => uint256) public approvedScope; // ADDRESS that ran APPROVE -> scope
    mapping(address => address) public pendingDelegate; // ADDRESS that ran SETSELFDELEGATE -> delegate

    function setTx(bytes32 h, uint256 scope) external {
        sigHash = h;
        allowedScope = scope;
    }

    /// replaces the frame list and selects `current` (allowedScope = its flags & 3, like FRAMEPARAM 0x06)
    function setFrames(Frame[] memory fs, uint256 current) external {
        delete frames_;
        for (uint256 i = 0; i < fs.length; i++) {
            frames_.push(fs[i]);
        }
        currentFrame = current;
        allowedScope = fs[current].flags & 3;
    }

    function frameCount() external view returns (uint256) {
        return frames_.length; // TXPARAM(0x09)
    }

    /// FRAMEPARAM(i, param) for the params the account uses: 0x00 resolved target, 0x02 mode, 0x03 flags,
    /// 0x06 allowed scope. Out of range halts (here: reverts), as in the EIP.
    function frameParam(uint256 i, uint256 param) external view returns (uint256) {
        require(i < frames_.length, "FRAMEPARAM: out of range");
        Frame storage f = frames_[i];
        if (param == 0x00) return uint256(uint160(f.target));
        if (param == 0x02) return f.mode;
        if (param == 0x03) return f.flags;
        if (param == 0x06) return f.flags & 3;
        revert("FRAMEPARAM: param not mocked");
    }

    /// FRAMEDATALOAD(i, offset): CALLDATALOAD semantics (zero-padded); halts on a PROOF frame or out of range.
    function frameDataLoad(uint256 i, uint256 offset) external view returns (bytes32 w) {
        require(i < frames_.length, "FRAMEDATALOAD: out of range");
        require(frames_[currentFrame].mode != 3 && frames_[i].mode != 3, "FRAMEDATALOAD: proof frame");
        bytes memory d = frames_[i].data;
        for (uint256 k = 0; k < 32; k++) {
            if (offset + k < d.length) w |= bytes32(uint256(uint8(d[offset + k])) << (8 * (31 - k)));
        }
    }

    function addClaim(address verifier, bytes32 key, bytes32 msg_) external {
        claims[keccak256(abi.encode(verifier, key, msg_))] = true;
    }

    function hasClaim(address verifier, bytes32 key, bytes32 msg_) external view returns (bool) {
        return claims[keccak256(abi.encode(verifier, key, msg_))];
    }

    function approve(uint256 scope) external {
        require(scope != 0 && scope & ~allowedScope == 0, "scope not allowed");
        // APPROVE: "If ADDRESS != resolved_target, revert" (checked when a frame list is set)
        if (frames_.length != 0) require(msg.sender == frames_[currentFrame].target, "ADDRESS != resolved_target");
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

    error NotSignedByOwner(bytes32 key);

    function verifyAndApprove(address verifier, bytes32 key) external {
        // HASCLAIM(verifier, 0x20 || 0x20 || key || 0x00*32): the protocol resolves the zero msg to the signature hash
        if (!env.hasClaim(verifier, key, env.sigHash())) revert NotSignedByOwner(key);
        env.approve(env.allowedScope()); // APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a), 0x06))
    }

    function setSelfDelegate(address d) external {
        env.setSelfDelegate(d); // SETSELFDELEGATE
    }

    error SponsoredRejected(uint256 reason, uint256 frameIndex);

    /// same checks, order and reasons as the approveSponsoredExecution case of yul/PQFrameOps.yul
    function approveSponsoredExecution(bytes4 selector) external {
        uint256 cur = env.currentFrame(); // TXPARAM(0x0a)
        if (env.frameParam(cur, 0x06) != 2) revert SponsoredRejected(1, cur);
        uint256 n = env.frameCount(); // TXPARAM(0x09)
        bool found;
        for (uint256 i = 0; i < n; i++) {
            if (env.frameParam(i, 0x02) == 2) {
                if (env.frameParam(i, 0x00) != uint256(uint160(address(this)))) revert SponsoredRejected(2, i);
                if (bytes4(env.frameDataLoad(i, 0)) != selector) revert SponsoredRejected(3, i);
                found = true;
            }
        }
        if (!found) revert SponsoredRejected(4, n);
        env.approve(2); // APPROVE(0, 0, APPROVE_EXECUTION)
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
