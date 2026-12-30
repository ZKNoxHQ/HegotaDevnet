// SPDX-License-Identifier: MIT
// PQFrameOps: the only code of this project that holds EIP-8141 / EIP-7851 instructions.
//
// Stock solc cannot emit APPROVE (0xaa), TXPARAM (0xb0), FRAMEDATALOAD (0xb1), FRAMEPARAM (0xb3), HASCLAIM (0xb4) or
// SETSELFDELEGATE (0xa7), so they are written here with Yul `verbatim`, compiled by stock solc 0.8.30:
//     solc --strict-assembly --optimize yul/PQFrameOps.yul
// The runtime is copied into src/frame/PQFrameOpsCode.sol (checked by test/FrameOps.t.sol).
//
// PQAccount reaches it ONLY through DELEGATECALL, so ADDRESS stays the account:
//  - EIP-8141 APPROVE: "If ADDRESS != resolved_target, revert" and Rationale "Because DELEGATECALL preserves
//    ADDRESS, code executed via DELEGATECALL from the resolved target may also execute APPROVE successfully".
//    APPROVE ends the DELEGATECALL frame like RETURN; the approval is transaction-scoped and survives as long
//    as the VERIFY frame itself does not fail.
//  - EIP-7851 SETSELFDELEGATE: "authority = the current execution-context address" (ADDRESS), ends the current
//    call frame like RETURN(0, 0); the pending indicator survives unless an enclosing frame reverts.
// verbatim_<n>i: the first argument is on top of the stack (checked in test/FrameOps.t.sol by disassembly),
// which is the operand order of the EIP tables (top - 0 first).
//
// ABI:
//   verifyAndApprove(address verifier, bytes32 key)   0x39780073
//       claim := 0x20 || 0x20 || key || 0x00*32 (EIP-8141 @19ca3abf, hegota-devnet-1: a zero 32-byte msg stands for the
//       signature hash, which TXPARAM no longer returns); HASCLAIM(verifier, offset 0, length 66) or revert
//       NotSignedByOwner(key); APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a) current frame index, 0x06 allowed scope))
//   setSelfDelegate(address delegate)                 0xaa120081
//       SETSELFDELEGATE(delegate)
//   approveSponsoredExecution(bytes4 selector)        0xa1b730e4   (V2, sponsored 8141 route)
//       requires FRAMEPARAM(TXPARAM(0x0a), 0x06) == APPROVE_EXECUTION (2), else SponsoredRejected(1, current index);
//       for every frame i < TXPARAM(0x09) with FRAMEPARAM(i, 0x02) == SENDER (2):
//           FRAMEPARAM(i, 0x00) (resolved target) == ADDRESS                    else SponsoredRejected(2, i)
//           FRAMEDATALOAD(i, 0) >> 224 == selector                             else SponsoredRejected(3, i)
//       at least one SENDER frame                                              else SponsoredRejected(4, frame count)
//       then APPROVE(0, 0, APPROVE_EXECUTION). Reads no storage; no banned opcode (no GAS, no INVALID executed).
//   FRAMEDATALOAD (0xb1): offset on top, frameIndex second; FRAMEPARAM (0xb3): frameIndex on top, param second.
object "PQFrameOps" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            // SponsoredRejected(uint256 reason, uint256 frameIndex)
            function rejected(reason, index) {
                mstore(0, shl(224, 0xa1ae547f))
                mstore(4, reason)
                mstore(36, index)
                revert(0, 68)
            }
            let sel := shr(224, calldataload(0))
            switch sel
            case 0x39780073 {
                if lt(calldatasize(), 68) { revert(0, 0) }
                let verifier := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
                let key := calldataload(36)
                mstore(0, shl(240, 0x2020)) // claim lengths k = m = 32
                mstore(2, key)
                mstore(34, 0) // msg = 0: the signature hash
                if iszero(verbatim_3i_1o(hex"b4", verifier, 0, 66)) {
                    mstore(0, shl(224, 0xa811c355)) // NotSignedByOwner(bytes32)
                    mstore(4, key)
                    revert(0, 36)
                }
                let scope := verbatim_2i_1o(hex"b3", verbatim_1i_1o(hex"b0", 0x0a), 0x06)
                verbatim_3i_0o(hex"aa", 0, 0, scope)
                invalid() // not reached: APPROVE ends the frame
            }
            case 0xaa120081 {
                if lt(calldatasize(), 36) { revert(0, 0) }
                verbatim_1i_0o(hex"a7", and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff))
                invalid() // not reached: SETSELFDELEGATE ends the frame
            }
            case 0xa1b730e4 {
                // approveSponsoredExecution(bytes4 selector): APPROVE(EXECUTION) only, and only if every SENDER
                // frame of the transaction targets this account (ADDRESS) and its data starts with `selector`
                if lt(calldatasize(), 36) { revert(0, 0) }
                let want := shr(224, calldataload(4))
                let cur := verbatim_1i_1o(hex"b0", 0x0a)
                if iszero(eq(verbatim_2i_1o(hex"b3", cur, 0x06), 2)) { rejected(1, cur) } // allowed scope must be EXECUTION
                let me := address()
                let n := verbatim_1i_1o(hex"b0", 0x09)
                let found := 0
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    if eq(verbatim_2i_1o(hex"b3", i, 0x02), 2) { // SENDER frame
                        if iszero(eq(verbatim_2i_1o(hex"b3", i, 0x00), me)) { rejected(2, i) } // resolved target
                        if iszero(eq(shr(224, verbatim_2i_1o(hex"b1", 0, i)), want)) { rejected(3, i) } // selector
                        found := 1
                    }
                }
                if iszero(found) { rejected(4, n) }
                verbatim_3i_0o(hex"aa", 0, 0, 2)
                invalid() // not reached: APPROVE ends the frame
            }
            default { revert(0, 0) }
        }
    }
}
