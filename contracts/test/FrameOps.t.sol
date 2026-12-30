// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";

/// The PQFrameOps runtime (yul/PQFrameOps.yul): codehash, deployment, and an opcode walk that pins every EIP-8141 /
/// EIP-7851 instruction with its operands. yul/check.sh recompiles the Yul (stock solc) and the native form
/// (EIP-8141 fork) and compares them with these bytes; revm cannot execute them (see PQAccount.t.sol).
contract FrameOpsTest is Test {
    function test_codehash_and_deploy() public {
        assertEq(keccak256(PQFrameOpsCode.RUNTIME), PQFrameOpsCode.CODEHASH);
        assertEq(PQFrameOpsCode.RUNTIME.length, 370);
        // init code: PUSH2 len, DUP1, PUSH1 0x0a, PUSH0, CODECOPY, PUSH0, RETURN
        assertEq(PQFrameOpsCode.initCode(), abi.encodePacked(hex"61017280600a5f395ff3", PQFrameOpsCode.RUNTIME));
        address ops = PQFrameOpsCode.deploy();
        assertEq(ops.code, PQFrameOpsCode.RUNTIME);
    }

    /// opcodes in order, PUSH data skipped
    function _ops(bytes memory c) internal pure returns (bytes memory o, uint256[] memory at) {
        o = new bytes(c.length);
        at = new uint256[](c.length);
        uint256 n;
        for (uint256 i = 0; i < c.length; i++) {
            uint8 op = uint8(c[i]);
            o[n] = c[i];
            at[n++] = i;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        assembly {
            mstore(o, n)
            mstore(at, n)
        }
    }

    function _count(bytes memory o, bytes1 b) internal pure returns (uint256 k) {
        for (uint256 i = 0; i < o.length; i++) {
            if (o[i] == b) k++;
        }
    }

    function _find(bytes memory c, bytes memory pat) internal pure returns (bool) {
        for (uint256 i = 0; i + pat.length <= c.length; i++) {
            bool ok = true;
            for (uint256 j = 0; j < pat.length && ok; j++) {
                ok = c[i + j] == pat[j];
            }
            if (ok) return true;
        }
        return false;
    }

    function test_instructions() public pure {
        bytes memory c = PQFrameOpsCode.RUNTIME;
        (bytes memory o,) = _ops(c);
        // APPROVE twice (verifyAndApprove, approveSponsoredExecution), TXPARAM 3x (0x0a; 0x0a, 0x09),
        // FRAMEPARAM 4x (0x06; 0x06, 0x02, 0x00), FRAMEDATALOAD once; nothing that writes state, no calls
        assertEq(_count(o, 0xaa), 2, "APPROVE");
        assertEq(_count(o, 0xb0), 3, "TXPARAM");
        assertEq(_count(o, 0xb3), 4, "FRAMEPARAM");
        assertEq(_count(o, 0xb1), 1, "FRAMEDATALOAD");
        assertEq(_count(o, 0xb2), 0, "FRAMEDATACOPY");
        assertEq(_count(o, 0xb4), 1, "HASCLAIM");
        assertEq(_count(o, 0xa7), 1, "SETSELFDELEGATE");
        for (uint256 i = 0; i < o.length; i++) {
            uint8 op = uint8(o[i]);
            assertTrue(op != 0x55 && op != 0xf0 && op != 0xf1 && op != 0xf2 && op != 0xf4 && op != 0xf5, "call/store");
            assertTrue(op != 0xfa && op != 0xff && op != 0x5d, "call/selfdestruct/tstore");
        }
        // memory: 0x2020 || key = calldata[36:68] || 0x00*32; HASCLAIM(verifier = calldata[4:36] masked, offset 0, length 66)
        assertTrue(_find(c, hex"61010160f51b5f90815260243560028190526022829052906042906004356001600160a01b0316b4"), "HASCLAIM operands");
        // APPROVE(offset 0, length 0, scope = FRAMEPARAM(frameIndex = TXPARAM(0x0a), param 0x06))
        assertTrue(_find(c, hex"6006600ab0b35f80aa"), "APPROVE operands");
        // SETSELFDELEGATE(calldata[4:36] masked)
        assertTrue(_find(c, hex"6004356001600160a01b0316a7"), "SETSELFDELEGATE operand");
        // NotSignedByOwner(key)
        assertTrue(_find(c, hex"63a811c35560e01b5f5260045260245ffd"), "revert NotSignedByOwner(key)");
        // approveSponsoredExecution: want = calldata[4:8]; cur = TXPARAM(0x0a); FRAMEPARAM(cur, 0x06) == 2
        assertTrue(_find(c, hex"60043560e01c600ab06002600682b303"), "allowed scope == EXECUTION");
        // frame count TXPARAM(0x09)
        assertTrue(_find(c, hex"6009b0"), "TXPARAM(0x09)");
        // FRAMEPARAM(i, 0x02) == SENDER (2)
        assertTrue(_find(c, hex"60028082b314"), "mode == SENDER");
        // ADDRESS == FRAMEPARAM(i, 0x00) (resolved target)
        assertTrue(_find(c, hex"305f83b303"), "resolved target == ADDRESS");
        // FRAMEDATALOAD(i, offset 0) >> 224 == want
        assertTrue(_find(c, hex"80825fb160e01c03"), "selector of the SENDER frame");
        // APPROVE(0, 0, 2)
        assertTrue(_find(c, hex"60025f80aa"), "APPROVE(EXECUTION)");
        // SponsoredRejected(reason, index), reasons 1..4
        assertTrue(_find(c, hex"63a1ae547f60e01b5f52600160045260245260445ffd"), "reason 1");
        assertTrue(_find(c, hex"63a1ae547f60e01b5f52600260045260245260445ffd"), "reason 2");
        assertTrue(_find(c, hex"63a1ae547f60e01b5f52600360045260245260445ffd"), "reason 3");
        assertTrue(_find(c, hex"63a1ae547f60e01b5f526004805260245260445ffd"), "reason 4");
        assertEq(bytes4(keccak256("approveSponsoredExecution(bytes4)")), bytes4(0xa1b730e4));
        assertEq(bytes4(keccak256("SponsoredRejected(uint256,uint256)")), bytes4(0xa1ae547f));
        assertTrue(_find(c, hex"63a1b730e4"), "approveSponsoredExecution(bytes4)");
        // selectors
        assertTrue(_find(c, hex"6339780073"), "verifyAndApprove(address,bytes32)");
        assertTrue(_find(c, hex"63aa120081"), "setSelfDelegate(address)");
        assertEq(bytes4(keccak256("verifyAndApprove(address,bytes32)")), bytes4(0x39780073));
        assertEq(bytes4(keccak256("setSelfDelegate(address)")), bytes4(0xaa120081));
        assertEq(bytes4(keccak256("NotSignedByOwner(bytes32)")), bytes4(0xa811c355));
    }
}
