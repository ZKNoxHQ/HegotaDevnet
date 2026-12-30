// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ZKNOX_shrincs} from "../../src/vendor/ethshrincs/ZKNOX_shrincs.sol";
import {ZKNOX_shrincs_proof} from "../../src/proof/ZKNOX_shrincs_proof.sol";

/// Audit 2026-12-16: a signature forged from three signatures made on one REUSED stateful leaf (public data only)
/// is accepted by both on-chain SHRINCS verifiers. That is inherent to one-time signatures: a verifier cannot
/// tell, the signer must never reuse a leaf. Fixed in the SDK (shrincsSigner without a persistent state store now
/// signs statelessly only, sdk/test/shrincs.test.ts); this test documents the limit. test/vectors/audit_forged.json
/// comes from the audit's script (audit/poc-shrincs-reuse.ts, made with the SDK before the fix).
contract AuditForgery is Test {
    function test_forged_signature_is_accepted_on_chain() public {
        string memory j = vm.readFile("test/vectors/audit_forged.json");
        bytes memory pk = vm.parseJsonBytes(j, ".pk");
        bytes32 h = vm.parseJsonBytes32(j, ".hash");
        bytes memory sig = vm.parseJsonBytes(j, ".sig");
        assertEq(h, sha256("attacker: drain the account"));
        assertEq(new ZKNOX_shrincs().verify(pk, h, sig), bytes4(0x024ad318));
        (bool ok,) = address(new ZKNOX_shrincs_proof()).staticcall(bytes.concat(hex"2020", keccak256(pk), h, pk, sig));
        assertTrue(ok);
    }
}
