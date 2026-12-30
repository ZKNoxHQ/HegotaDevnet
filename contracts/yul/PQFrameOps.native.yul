// SPDX-License-Identifier: MIT
// PQFrameOps, cross-check form: the same module as yul/PQFrameOps.yul with the builtins of the EIP-8141 solc fork
// (chiranjeev13/solidity v0.8.38-eip7906.0 + pq-frames/solc/hegota.patch) instead of verbatim:
//     solc --strict-assembly --optimize --evm-version osaka+eip8141+eip7851 yul/PQFrameOps.native.yul
// Same instructions, operands and order; the fork knows that APPROVE and SETSELFDELEGATE end the frame and drops the
// dead INVALID that follows them in the verbatim build (yul/check.sh compares both). The deployed module is the
// verbatim build (reproducible with stock solc).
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
                if iszero(hasclaim(verifier, 0, 66)) {
                    mstore(0, shl(224, 0xa811c355)) // NotSignedByOwner(bytes32)
                    mstore(4, key)
                    revert(0, 36)
                }
                let scope := frameparam(txparam(0x0a), 0x06)
                approve(0, 0, scope)
                invalid() // not reached: APPROVE ends the frame
            }
            case 0xaa120081 {
                if lt(calldatasize(), 36) { revert(0, 0) }
                setselfdelegate(and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff))
                invalid() // not reached: SETSELFDELEGATE ends the frame
            }
            case 0xa1b730e4 {
                // approveSponsoredExecution(bytes4 selector): APPROVE(EXECUTION) only, and only if every SENDER
                // frame of the transaction targets this account (ADDRESS) and its data starts with `selector`
                if lt(calldatasize(), 36) { revert(0, 0) }
                let want := shr(224, calldataload(4))
                let cur := txparam(0x0a)
                if iszero(eq(frameparam(cur, 0x06), 2)) { rejected(1, cur) } // allowed scope must be EXECUTION
                let me := address()
                let n := txparam(0x09)
                let found := 0
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    if eq(frameparam(i, 0x02), 2) { // SENDER frame
                        if iszero(eq(frameparam(i, 0x00), me)) { rejected(2, i) } // resolved target
                        if iszero(eq(shr(224, framedataload(0, i)), want)) { rejected(3, i) } // selector
                        found := 1
                    }
                }
                if iszero(found) { rejected(4, n) }
                approve(0, 0, 2)
                invalid() // not reached: APPROVE ends the frame
            }
            default { revert(0, 0) }
        }
    }
}
