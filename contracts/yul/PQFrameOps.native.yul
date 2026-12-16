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
            let sel := shr(224, calldataload(0))
            switch sel
            case 0x39780073 {
                if lt(calldatasize(), 68) { revert(0, 0) }
                let verifier := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
                let key := calldataload(36)
                let h := txparam(0x08)
                if iszero(hasclaim(verifier, key, h)) {
                    mstore(0, shl(224, 0xa811c355)) // NotSignedByOwner(bytes32)
                    mstore(4, h)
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
            default { revert(0, 0) }
        }
    }
}
