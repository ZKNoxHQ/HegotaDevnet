// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {ZKNOX_shrincs} from "../src/vendor/ethshrincs/ZKNOX_shrincs.sol";
import {ZKNOX_shrincs_proof} from "../src/proof/ZKNOX_shrincs_proof.sol";

contract ShrincsTarget {
    uint256 public last;
    address public lastCaller;

    function ping(uint256 x) external payable {
        last = x;
        lastCaller = msg.sender;
    }
}

/// SHRINCS (scheme 3): the ethshrincs ERC-7913 verifier, the PROOF-frame verifier, and PQAccount's relayed route.
/// Vectors: test/vectors/shrincs_vectors.json (test/gen/shrincs_vectors.ts, SDK software signer, equal byte for byte
/// to the reference implementation) and the relay digest of test/vectors/relay_vectors.json.
contract ShrincsTest is Test {
    bytes4 constant OK7913 = 0x024ad318;
    uint256 constant EOA_KEY = 0xA11CE;
    address constant TARGET = 0x00000000000000000000000000000000C0FfeE00;
    address constant BEEF = 0x000000000000000000000000000000000000bEEF;
    /// the public mempool's validation-prefix budget (EIP-8141 MAX_VERIFY_GAS)
    uint256 constant MAX_VERIFY_GAS = 100_000;

    ZKNOX_shrincs v7913;
    ZKNOX_shrincs_proof vproof;
    PQAccount impl;
    string j;
    string relay;
    bytes pk;

    function setUp() public {
        v7913 = new ZKNOX_shrincs();
        vproof = new ZKNOX_shrincs_proof();
        impl = new PQAccount(PQFrameOpsCode.deploy(), 0, bytes32(0), address(0), address(0));
        j = vm.readFile("test/vectors/shrincs_vectors.json");
        relay = vm.readFile("test/vectors/relay_vectors.json");
        pk = vm.parseJsonBytes(j, ".verifierPk");
        deployCodeTo("Shrincs.t.sol:ShrincsTarget", TARGET);
    }

    /// counters 0, 1, 9, 15, 19, 20, 31, 32 of a depth-32 unbalanced tree (leaf depths 1, 2, 10, 16, 20, 21, 32, 32)
    function _n() internal pure returns (uint256) {
        return 8;
    }

    function _vec(uint256 i) internal view returns (bytes32 h, bytes memory sig, uint256 depth) {
        string memory p = string.concat(".vectors[", vm.toString(i), "]");
        h = vm.parseJsonBytes32(j, string.concat(p, ".hash"));
        sig = vm.parseJsonBytes(j, string.concat(p, ".sig"));
        depth = vm.parseJsonUint(j, string.concat(p, ".depth"));
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] ^= 0x01;
    }

    // ---- ERC-7913 verifier (relay route) ----------------------------------------------------------------------

    function test_7913_accepts_and_rejects() public view {
        for (uint256 i = 0; i < _n(); i++) {
            (bytes32 h, bytes memory sig,) = _vec(i);
            assertEq(v7913.verify(pk, h, sig), OK7913);
            assertEq(v7913.verify(pk, h, _flip(sig, sig.length - 1)), bytes4(0xffffffff));
            assertEq(v7913.verify(pk, bytes32(uint256(h) ^ 1), sig), bytes4(0xffffffff));
            assertEq(v7913.verify(_flip(pk, 0), h, sig), bytes4(0xffffffff));
        }
        bytes32 sh = vm.parseJsonBytes32(j, ".stateless.hash");
        bytes memory ss = vm.parseJsonBytes(j, ".stateless.sig");
        assertEq(ss.length, 5777);
        assertEq(v7913.verify(pk, sh, ss), OK7913);
        assertEq(v7913.verify(pk, sh, _flip(ss, 3000)), bytes4(0xffffffff));
    }

    // ---- PROOF-frame verifier ---------------------------------------------------------------------------------

    function _input(bytes32 h, bytes memory sig) internal view returns (bytes memory) {
        return abi.encodePacked(hex"2020", keccak256(pk), h, pk, sig);
    }

    function test_proof_accepts_and_gas_per_depth() public {
        for (uint256 i = 0; i < _n(); i++) {
            (bytes32 h, bytes memory sig, uint256 depth) = _vec(i);
            (bool ok,) = address(vproof).call(_input(h, sig));
            uint256 g = vm.lastCallGas().gasTotalUsed;
            assertTrue(ok, "valid proof rejected");
            console.log("stateful leaf depth / sig bytes / PROOF verifier execution gas:", depth, sig.length, g);
        }
        (bool ok2,) = address(vproof).call(_input(vm.parseJsonBytes32(j, ".stateless.hash"), vm.parseJsonBytes(j, ".stateless.sig")));
        assertTrue(ok2);
        console.log("stateless PROOF verifier execution gas:", vm.lastCallGas().gasTotalUsed);
    }

    /// frametx's default PROOF limit for SHRINCS: 71,000 + 400 per level of leaf depth (shrincsProofGas): must
    /// cover the verifier with margin (the frame also pays the cold access to the verifier at entry, 2,600-3,000)
    function test_proof_gas_formula_covers_measurement() public {
        for (uint256 i = 0; i < _n(); i++) {
            (bytes32 h, bytes memory sig, uint256 depth) = _vec(i);
            (bool ok,) = address(vproof).call(_input(h, sig));
            assertTrue(ok);
            uint256 g = vm.lastCallGas().gasTotalUsed;
            uint256 limit = 71_000 + 400 * depth;
            assertGe(limit, g + 3_000, "PROOF limit formula too tight");
        }
    }

    function _rejects(bytes memory data, bytes4 err) internal {
        (bool ok, bytes memory ret) = address(vproof).call(data);
        assertFalse(ok);
        assertEq(bytes4(ret), err);
    }

    function test_proof_rejects() public {
        (bytes32 h, bytes memory sig,) = _vec(0);
        bytes memory good = _input(h, sig);
        _rejects(_flip(good, 2), ZKNOX_shrincs_proof.KeyMismatch.selector);
        _rejects(_flip(good, 0), ZKNOX_shrincs_proof.BadProofLength.selector); // claim lengths
        _rejects(_flip(good, 1), ZKNOX_shrincs_proof.BadProofLength.selector);
        _rejects(_flip(good, 66), ZKNOX_shrincs_proof.KeyMismatch.selector); // pk changed, key not
        _rejects(_flip(good, 42), ZKNOX_shrincs_proof.InvalidSignature.selector); // msg
        _rejects(_flip(good, good.length - 1), ZKNOX_shrincs_proof.InvalidSignature.selector);
        _rejects(abi.encodePacked(good, bytes1(0)), ZKNOX_shrincs_proof.InvalidSignature.selector); // length
        bytes memory shortIn = new bytes(66 + 48 + 547);
        _rejects(shortIn, ZKNOX_shrincs_proof.BadProofLength.selector);
    }

    /// EIP-8141 pure context: the runtime may STATICCALL (precompile 2 only: the address is a constant in the code)
    /// but has no storage, environment, CALL / DELEGATECALL, EXTCODE* or log instruction.
    function test_proof_pure_context_opcodes() public view {
        bytes memory code = address(vproof).code;
        uint256 meta = (uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]);
        uint256 end = code.length - 2 - meta;
        bool sawStatic;
        for (uint256 i = 0; i < end; i++) {
            uint8 op = uint8(code[i]);
            bool allowed = op <= 0x0b || (op >= 0x10 && op <= 0x1d) || op == 0x20 || (op >= 0x34 && op <= 0x39)
                || op == 0x3d || op == 0x3e || (op >= 0x50 && op <= 0x53) || (op >= 0x56 && op <= 0x5b)
                || (op >= 0x5e && op <= 0x9f) || op == 0xf3 || op == 0xfd || op == 0xfe || op == 0xfa;
            if (!allowed) console.log("forbidden opcode", op, "at", i);
            assertTrue(allowed, "pure context");
            if (op == 0xfa) sawStatic = true;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        assertTrue(sawStatic);
        console.log("ZKNOX_shrincs_proof runtime bytes:", code.length);
    }

    // ---- PQAccount, scheme 3 ----------------------------------------------------------------------------------

    function _calls() internal view returns (PQAccount.Call[] memory c) {
        c = new PQAccount.Call[](2);
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".calls[", vm.toString(i), "]");
            c[i].to = vm.parseJsonAddress(relay, string.concat(p, ".to"));
            c[i].value = vm.parseUint(vm.parseJsonString(relay, string.concat(p, ".value")));
            c[i].data = vm.parseJsonBytes(relay, string.concat(p, ".data"));
        }
    }

    function _account() internal returns (PQAccount a) {
        address eoa = vm.addr(EOA_KEY);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        a = PQAccount(payable(eoa));
        vm.prank(eoa);
        a.initialize(3, keccak256(pk), address(v7913), address(vproof));
        assertEq(a.scheme(), 3);
        vm.deal(eoa, 1 ether);
    }

    function test_executeRelayed_shrincs_stateful_then_stateless() public {
        PQAccount a = _account();
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        bytes32 digest = a.relayDigest(a.hashCalls(c), 0, deadline);
        assertEq(digest, vm.parseJsonBytes32(j, ".relay.digest"));
        bytes memory sig = vm.parseJsonBytes(j, ".relay.verifierSig");

        // rejections first
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, pk, _flip(sig, 100));
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, _flip(pk, 0), sig);

        vm.prank(address(0x7e1a));
        uint256 g = gasleft();
        a.executeRelayed(c, 0, deadline, pk, sig);
        g -= gasleft();
        console.log("SHRINCS stateful: executeRelayed (2 calls) gas, execution only:", g);
        assertEq(BEEF.balance, 1e15);
        assertEq(ShrincsTarget(TARGET).last(), 42);
        assertEq(a.relayNonce(), 1);

        // ERC-1271 checks messageDigest(hash) (audit 2026-12-16): a signature of the raw relay digest is refused,
        // a stateless signature of messageDigest(hash) is accepted
        bytes memory sl = vm.parseJsonBytes(j, ".relay.verifierSigStateless");
        assertEq(a.isValidSignature(digest, abi.encode(pk, sl)), bytes4(0xffffffff));
        string memory e = vm.readFile("test/vectors/erc1271_vectors.json");
        bytes32 h = vm.parseJsonBytes32(e, ".hash");
        bytes memory ms = vm.parseJsonBytes(e, ".shrincs.verifierSig");
        assertEq(a.isValidSignature(h, abi.encode(pk, ms)), bytes4(0x1626ba7e));
        assertEq(a.isValidSignature(h, abi.encode(pk, _flip(ms, 77))), bytes4(0xffffffff));
    }

    function test_initialize_schemes() public {
        address eoa = vm.addr(EOA_KEY);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        PQAccount a = PQAccount(payable(eoa));
        vm.startPrank(eoa);
        vm.expectRevert(PQAccount.BadInit.selector);
        a.initialize(0, keccak256(pk), address(v7913), address(vproof));
        vm.expectRevert(PQAccount.BadInit.selector);
        a.initialize(7, keccak256(pk), address(v7913), address(vproof));
        a.initialize(4, keccak256(pk), address(v7913), address(vproof)); // 4 = HSS, accepted
        vm.stopPrank();
        assertEq(impl.SCHEME_SHRINCS(), 3);
        assertEq(impl.SCHEME_HSS(), 4);
    }
}
