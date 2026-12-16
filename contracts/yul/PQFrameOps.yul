// SPDX-License-Identifier: MIT
// PQFrameOps: the only code of this project that holds EIP-8141 / EIP-7851 instructions.
//
// Stock solc cannot emit APPROVE (0xaa), TXPARAM (0xb0), FRAMEPARAM (0xb3), HASCLAIM (0xb4) or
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
//       h := TXPARAM(0x08) (canonical signature hash); HASCLAIM(verifier, key, h) or revert NotSignedByOwner(h);
//       APPROVE(0, 0, FRAMEPARAM(TXPARAM(0x0a) current frame index, 0x06 allowed scope))
//   setSelfDelegate(address delegate)                 0xaa120081
//       SETSELFDELEGATE(delegate)
object "PQFrameOps" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            let sel := shr(224, calldataload(0))
            switch sel
            case 0x39780073 {
                if lt(calldatasize(), 68) { revert(0, 0) }
                let verifier := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
                let key := calldataload(36)
                let h := verbatim_1i_1o(hex"b0", 0x08)
                if iszero(verbatim_3i_1o(hex"b4", verifier, key, h)) {
                    mstore(0, shl(224, 0xa811c355)) // NotSignedByOwner(bytes32)
                    mstore(4, h)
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
            default { revert(0, 0) }
        }
    }
}
