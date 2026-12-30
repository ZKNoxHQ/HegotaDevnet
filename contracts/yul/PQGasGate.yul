// SPDX-License-Identifier: MIT
// PQGasGate: the code an account delegates to on hegota-devnet-1. It adds a "gas key" to PQAccount and forwards
// everything else to it.
//
// Why: the devnet-1 public mempool (EIP-8141 @19ca3abf, Mempool) only admits frame transactions whose sender approves
// execution AND payment in one VERIFY frame, behind PROOF frames that target protocol verifiers. That VERIFY frame may
// read the sender's storage only and may not call or DELEGATECALL another contract. PQAccount.verify() needs a contract
// PROOF verifier and a DELEGATECALL to PQFrameOps, and verifySponsored() needs a separate payer: both are still valid in
// blocks, neither propagates. Here the frame instructions sit in the delegate itself.
//
// Gas key = a secp256k1 address the account registers with setGasKey. It can only make the account pay for transactions
// whose every following frame is SENDER -> this account -> executeRelayed(...), and executeRelayed checks the PQ
// signature. It moves no funds. Residual risk: whoever holds it can burn up to maxFeePerTx per transaction, repeatedly.
// A PQ-signed call to setGasKey rotates it, or removes it (key = 0).
//
// ABI (anything else, `verify`, `execute`, `executeRelayed`, `initialize`... : DELEGATECALL to PQAccount):
//   verifyGasKey()                          VERIFY frame, flags 3. Reverts GasKeyRejected(reason, frameIndex):
//       1 the frame's allowed scope is not EXECUTION | PAYMENT        2 no gas key registered
//       3 tx max_fee is above maxFeePerTx                             4 no proof of the gas key over the signature hash
//       5 a following frame is not a SENDER frame                     6 a SENDER frame targets another account
//       7 a SENDER frame does not call executeRelayed                 8 no SENDER frame
//   setGasKey(address key, uint96 maxFee)   the account itself only (PQ-signed call, or onboarding)
//   gasKey() -> (address key, uint96 maxFee)
//   disableEcdsa()                          EIP-7851, keeps THIS code as the delegate (PQAccount's own version would
//                                           record PQAccount and drop the gas key route)
//   implementation() -> address             this contract: what the delegation records
//   pqAccount() -> address                  the PQAccount implementation behind it
// Empty calldata: accepts ETH.
//
// Built with stock solc 0.8.30 (yul/check.sh): solc --strict-assembly --optimize yul/PQGasGate.yul
object "PQGasGate" {
    code {
        codecopy(0, datasize("PQGasGate"), 32) // constructor argument: address pqAccount
        let account := mload(0)
        if or(shr(160, account), iszero(extcodesize(account))) { revert(0, 0) }
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        setimmutable(0, "account", account)
        setimmutable(0, "self", address())
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if iszero(calldatasize()) { stop() }
            // erc7201:pqh.storage.GasKey : maxFeePerTx (96 bits) << 160 | gas key (160 bits)
            let slot := 0xfb8bc129846fb9649e9cc91a131fc1e127779f495b3139a1da04090f8c53eb00

            function rejected(reason, index) {
                mstore(0, shl(224, 0x8921677d))
                mstore(4, reason)
                mstore(36, index)
                revert(0, 68)
            }
            function onlySelf() {
                if iszero(eq(caller(), address())) {
                    mstore(0, shl(224, 0x14d4a4e8))
                    revert(0, 4)
                }
            }
            function ret(x) {
                mstore(0, x)
                return(0, 32)
            }

            switch shr(224, calldataload(0))
            case 0xfe38b24d {
                let cur := verbatim_1i_1o(hex"b0", 0x0a) // TXPARAM: current frame index
                if iszero(eq(verbatim_2i_1o(hex"b3", cur, 0x06), 3)) { rejected(1, cur) } // FRAMEPARAM: allowed scope
                let w := sload(slot)
                if iszero(w) { rejected(2, cur) }
                if gt(verbatim_1i_1o(hex"b0", 0x04), shr(160, w)) { rejected(3, cur) } // TXPARAM: max_fee
                // claim 0x20 || 0x20 || key || 0x00*32 (zero msg = the signature hash) by SECP256K1_VERIFIER
                mstore(0, shl(240, 0x2020))
                mstore(2, and(w, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(34, 0)
                if iszero(verbatim_3i_1o(hex"b4", 0x81a1, 0, 66)) { rejected(4, cur) } // HASCLAIM
                let n := verbatim_1i_1o(hex"b0", 0x09) // TXPARAM: frame count
                let i := add(cur, 1)
                if iszero(lt(i, n)) { rejected(8, n) }
                for { } lt(i, n) { i := add(i, 1) } {
                    if iszero(eq(verbatim_2i_1o(hex"b3", i, 0x02), 2)) { rejected(5, i) } // mode SENDER
                    if iszero(eq(verbatim_2i_1o(hex"b3", i, 0x00), address())) { rejected(6, i) } // resolved target
                    if iszero(eq(shr(224, verbatim_2i_1o(hex"b1", 0, i)), 0xefd821c8)) { rejected(7, i) } // FRAMEDATALOAD
                }
                verbatim_3i_0o(hex"aa", 0, 0, 3) // APPROVE(EXECUTION | PAYMENT), ends the frame
                invalid()
            }
            case 0x42f251bd {
                onlySelf()
                if lt(calldatasize(), 68) { revert(0, 0) }
                let key := calldataload(4)
                let maxFee := calldataload(36)
                if or(shr(160, key), shr(96, maxFee)) { revert(0, 0) }
                let w := 0
                if key { w := or(shl(160, maxFee), key) }
                sstore(slot, w)
                mstore(0, maxFee)
                log2(0, 32, 0xc7cc21f97516efd0a993cba8364436c96d540dc9473cc7ae9630451f605cd244, key)
                stop()
            }
            case 0x325ab0ed {
                let w := sload(slot)
                mstore(0, and(w, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(32, shr(160, w))
                return(0, 64)
            }
            case 0x8b538077 {
                onlySelf()
                let self := loadimmutable("self")
                mstore(0, self)
                log1(0, 32, 0xe4eda8848be8e34bfda8e3a1624d5643a414a051185bddf6381cf98c38b3f726)
                verbatim_1i_0o(hex"a7", self) // SETSELFDELEGATE, ends the call frame
                invalid()
            }
            case 0x5c60da1b { ret(loadimmutable("self")) }
            case 0x356f990b { ret(loadimmutable("account")) }
            default {
                calldatacopy(0, 0, calldatasize())
                let ok := delegatecall(gas(), loadimmutable("account"), 0, calldatasize(), 0, 0)
                returndatacopy(0, 0, returndatasize())
                switch ok
                case 0 { revert(0, returndatasize()) }
                default { return(0, returndatasize()) }
            }
        }
    }
}
