// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium-main/ZKNOX_dilithium65.sol";
import {ZKNOX_mldsa_wire} from "../src/vendor/ethdilithium-main/ZKNOX_mldsa_wire.sol";
import {ZKNOX_mldsa_wire4x} from "../src/vendor/ethdilithium-main/ZKNOX_mldsa_wire4x.sol";
import {ZKNOX_mldsa65p_slab_7913} from "../src/mldsa65p/ZKNOX_mldsa65p_slab_7913.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {Deployers} from "./utils/Deployers.sol";

/// Returns two words whatever the input: magic, then `h`. A verifier that lies about the key.
contract TwoWords {
    bytes32 immutable h;

    constructor(bytes32 h_) {
        h = h_;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external view returns (bytes4, bytes32) {
        return (0x024ad318, h);
    }
}

/// ETHDILITHIUM main in PQAccount V7: scheme 1 = ZKNOX_mldsa_wire over ZKNOX_dilithium65 V22 (key in wire format, account
/// committed to the expanded key), scheme 5 = compiled key (DFQ65X2 here: revm in forge has no EIP-8024, so DFQ65G3 is
/// tested by the e2e on an ethrex Hegota node).
contract MldsaMainTest is Test {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant FAIL = 0xffffffff;
    uint256 constant EOA_KEY = 0xA11CE;

    ZKNOX_dilithium65 v22;
    ZKNOX_mldsa_wire wire;
    ZKNOX_mldsa_wire4x wire4x;
    ZKNOX_mldsa65p_slab_7913 slab;
    PQAccount impl;
    string relay;
    string main_;
    bytes blob;
    bytes sig;
    bytes32 digest;
    address account;

    function setUp() public {
        address helper = Deployers.mldsaMainHelper(vm);
        v22 = new ZKNOX_dilithium65(helper);
        wire = new ZKNOX_mldsa_wire(address(0), address(v22), address(0));
        wire4x = new ZKNOX_mldsa_wire4x(address(0), address(v22), address(0), Deployers.keccak4x(vm));
        slab = new ZKNOX_mldsa65p_slab_7913(Deployers.dfq65x2(vm, helper));
        impl = new PQAccount(PQFrameOpsCode.deploy(), 0, bytes32(0), address(0), address(0));
        relay = vm.readFile("test/vectors/relay_vectors.json");
        main_ = vm.readFile("test/vectors/mldsa_main_vectors.json");
        blob = vm.parseJsonBytes(relay, ".mldsa65.verifierPk");
        sig = vm.parseJsonBytes(relay, ".mldsa65.verifierSig");
        digest = vm.parseJsonBytes32(relay, ".digest");
        account = vm.parseJsonAddress(relay, ".account");
    }

    function _calls() internal view returns (PQAccount.Call[] memory c) {
        c = new PQAccount.Call[](2);
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".calls[", vm.toString(i), "]");
            c[i].to = vm.parseJsonAddress(relay, string.concat(p, ".to"));
            c[i].value = vm.parseUint(vm.parseJsonString(relay, string.concat(p, ".value")));
            c[i].data = vm.parseJsonBytes(relay, string.concat(p, ".data"));
        }
    }

    function _wire(uint256 i) internal view returns (bytes memory) {
        return vm.parseJsonBytes(main_, string.concat(".wires[", vm.toString(i), "]"));
    }

    function _account(uint8 scheme, bytes32 pkHash, address verifier) internal returns (PQAccount a) {
        vm.etch(account, abi.encodePacked(hex"ef0100", address(impl)));
        a = PQAccount(payable(account));
        vm.prank(account);
        a.initialize(scheme, pkHash, verifier, address(0));
        vm.deal(account, 1 ether);
        // second call of the vector: any contract that accepts it
        PQAccount.Call[] memory c = _calls();
        vm.etch(c[1].to, hex"00");
    }

    function _install() internal returns (address root) {
        bytes memory tail;
        for (uint256 i = 1; i < 4; i++) {
            bytes memory code = vm.parseJsonBytes(main_, string.concat(".slabs[", vm.toString(i), "]"));
            address at = slab.deployCode(code);
            assertEq(at, slab.codeAddress(code));
            assertEq(at.code, code);
            tail = abi.encodePacked(tail, abi.encode(at));
        }
        bytes memory rootCode = abi.encodePacked(vm.parseJsonBytes(main_, ".slabs[0]"), tail, vm.parseJsonBytes(main_, ".tr"));
        root = slab.deployCode(rootCode);
        address instance = slab.register(root);
        assertEq(instance, slab.instanceOf(root));
        assertEq(instance.code.length, 45);
        assertEq(vm.load(instance, 0), bytes32(uint256(uint160(root))));
        // idempotent
        assertEq(slab.deployCode(rootCode), root);
        assertEq(slab.register(root), instance);
    }

    // ---- scheme 1: V22 and the wire front end --------------------------------------------------------------------

    function test_v22_same_abi_and_key() public view {
        assertEq(v22.verify(blob, digest, sig), OK);
        assertEq(v22.verify(blob, digest ^ bytes32(uint256(1)), sig), FAIL);
    }

    function test_wire_returns_hash_of_expanded_key() public view {
        for (uint256 i = 0; i < 3; i++) {
            bytes memory w = _wire(i);
            assertEq(keccak256(wire.expandKey(w)), keccak256(blob));
            uint256 g = gasleft();
            (bytes4 r, bytes32 h) = wire.verify(w, digest, sig);
            g -= gasleft();
            assertEq(r, OK);
            assertEq(h, keccak256(blob));
            console.log("wire key bytes, verify gas:", w.length, g);
        }
    }

    function _wire4x(uint256 i) internal view returns (bytes memory) {
        return vm.parseJsonBytes(main_, string.concat(".wires4x[", vm.toString(i), "]"));
    }

    function test_wire4x_returns_hash_of_expanded_key() public {
        ZKNOX_mldsa_wire4x noHelper = new ZKNOX_mldsa_wire4x(address(0), address(v22), address(0), address(0));
        for (uint256 i = 0; i < 5; i++) {
            bytes memory w = _wire4x(i);
            assertEq(keccak256(wire4x.expandKey(w)), keccak256(blob));
            assertEq(keccak256(noHelper.expandKey(w)), keccak256(blob));
            uint256 g = gasleft();
            (bytes4 r, bytes32 h) = wire4x.verify(w, digest, sig);
            g -= gasleft();
            assertEq(r, OK);
            assertEq(h, keccak256(blob));
            console.log("4-way wire key bytes, verify gas:", w.length, g);
        }
        // no derived polynomial: the same key in both formats
        assertEq(_wire4x(0), _wire(0));
    }

    function test_account_wire4x() public {
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        PQAccount.Call[] memory c = _calls();
        for (uint256 i = 0; i < 5; i++) {
            uint256 snap = vm.snapshotState();
            _account(1, keccak256(blob), address(wire4x)).executeRelayed(c, 0, deadline, _wire4x(i), sig);
            vm.revertToState(snap);
        }
        PQAccount a = _account(1, keccak256(blob), address(wire4x));
        bytes memory w = _wire4x(1);
        bytes memory s = bytes.concat(sig);
        s[100] ^= 0x01;
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, w, s);
        // a wire key of the former format does not decode to the committed key
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, _wire(1), sig);
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, hex"8100", sig);
        a.executeRelayed(c, 0, deadline, w, sig);
        assertEq(a.relayNonce(), 1);
    }

    /// Any changed byte of the wire key gives another key hash, or a revert: never the committed key.
    function testFuzz_account_wire4x_key_bound(uint256 at, uint8 x) public {
        bytes memory w = _wire4x(1);
        x = uint8(bound(x, 1, 255));
        at = bound(at, 0, w.length - 1);
        w[at] ^= bytes1(x);
        PQAccount a = _account(1, keccak256(blob), address(wire4x));
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, w, sig);
    }

    function test_account_accepts_expanded_key_with_v22() public {
        PQAccount a = _account(1, keccak256(blob), address(v22));
        a.executeRelayed(_calls(), 0, vm.parseJsonUint(relay, ".deadline"), blob, sig);
        assertEq(a.relayNonce(), 1);
    }

    function test_account_accepts_every_transport() public {
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        for (uint256 i = 0; i < 3; i++) {
            uint256 snap = vm.snapshotState();
            PQAccount a = _account(1, keccak256(blob), address(wire));
            a.executeRelayed(_calls(), 0, deadline, _wire(i), sig);
            assertEq(a.relayNonce(), 1);
            vm.revertToState(snap);
        }
    }

    function test_account_wire_rejects() public {
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        bytes memory w = _wire(1);
        PQAccount a = _account(1, keccak256(blob), address(wire));
        PQAccount.Call[] memory c = _calls();
        bytes memory s = bytes.concat(sig);
        s[100] ^= 0x01;
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, w, s);
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline - 1, w, sig);
        // every byte of the key is bound by the returned hash: another matrix coefficient, another tr
        bytes memory k = bytes.concat(w);
        k[k.length - 1] ^= 0x01;
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, k, sig);
        k = bytes.concat(w);
        k[40] ^= 0x01;
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, k, sig);
        // not a wire key
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, hex"", sig);
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, hex"8100", sig);
        assertEq(a.relayNonce(), 0);
        a.executeRelayed(c, 0, deadline, w, sig);
        // replay
        vm.expectRevert(abi.encodeWithSelector(PQAccount.BadNonce.selector, 0, 1));
        a.executeRelayed(c, 0, deadline, w, sig);
    }

    /// The second path is for scheme 1 only, needs the committed hash and exactly two words.
    function test_account_second_word_must_be_the_commitment() public {
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        PQAccount.Call[] memory c = _calls();
        uint256 snap = vm.snapshotState();
        PQAccount a = _account(1, keccak256(blob), address(new TwoWords(keccak256("other"))));
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, hex"01", sig);
        vm.revertToState(snap);
        for (uint8 scheme = 2; scheme <= 6; scheme++) {
            snap = vm.snapshotState();
            a = _account(scheme, keccak256(blob), address(new TwoWords(keccak256(blob))));
            vm.expectRevert(PQAccount.WrongKey.selector);
            a.executeRelayed(c, 0, deadline, hex"01", sig);
            vm.revertToState(snap);
        }
        // a one-word verifier and an address without code never reach the second path
        snap = vm.snapshotState();
        a = _account(1, keccak256("k"), address(v22));
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, blob, sig);
        vm.revertToState(snap);
        a = _account(1, keccak256(blob), address(0xdead));
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, _wire(1), sig);
    }

    function test_erc1271_wire() public {
        string memory e = vm.readFile("test/vectors/erc1271_vectors.json");
        bytes32 h = vm.parseJsonBytes32(e, ".hash");
        bytes memory s = vm.parseJsonBytes(e, ".mldsa65.verifierSig");
        PQAccount a = _account(1, keccak256(blob), address(wire));
        assertEq(a.isValidSignature(h, abi.encode(_wire(1), s)), bytes4(0x1626ba7e));
        assertEq(a.isValidSignature(~h, abi.encode(_wire(1), s)), bytes4(0xffffffff));
        assertEq(a.isValidSignature(h, abi.encode(hex"81", s)), bytes4(0xffffffff));
    }

    // ---- scheme 5: compiled key ----------------------------------------------------------------------------------

    function test_slab_verify_and_rejects() public {
        address root = _install();
        bytes memory key = abi.encodePacked(root);
        uint256 g = gasleft();
        bytes4 r = slab.verify(key, digest, sig);
        console.log("mldsa65p X2 verify gas (warm):", g - gasleft());
        assertEq(r, OK);
        assertEq(slab.verify(key, digest ^ bytes32(uint256(1)), sig), FAIL);
        bytes memory s = bytes.concat(sig);
        s[3308] ^= 0x01;
        assertEq(slab.verify(key, digest, s), FAIL);
        s = bytes.concat(sig);
        s[0] ^= 0x01;
        assertEq(slab.verify(key, digest, s), FAIL);
        assertEq(slab.verify(key, digest, abi.encodePacked(sig, hex"00")), FAIL);
        assertEq(slab.verify(key, digest, ""), FAIL);
        assertEq(slab.verify("", digest, sig), FAIL);
        assertEq(slab.verify(abi.encodePacked(key, key), digest, sig), FAIL);
        assertEq(slab.verify(abi.encodePacked(address(0xdead)), digest, sig), FAIL); // never registered
        assertEq(slab.verify(abi.encodePacked(slab.instanceOf(root)), digest, sig), FAIL); // the instance is not the key
        vm.expectRevert(ZKNOX_mldsa65p_slab_7913.NoCode.selector);
        slab.register(address(0xdead));
        // a garbage root registers, and verifies nothing
        address bad = slab.deployCode(hex"60006000f3");
        slab.register(bad);
        assertEq(slab.verify(abi.encodePacked(bad), digest, sig), FAIL);
    }

    function test_account_scheme5() public {
        bytes memory key = abi.encodePacked(_install());
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        PQAccount a = _account(5, keccak256(key), address(slab));
        PQAccount.Call[] memory c = _calls();
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, blob, sig);
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline + 1, key, sig);
        a.executeRelayed(c, 0, deadline, key, sig);
        assertEq(a.relayNonce(), 1);
    }
}
