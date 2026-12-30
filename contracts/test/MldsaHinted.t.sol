// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_mldsa65p_slab_7913} from "../src/mldsa65p/ZKNOX_mldsa65p_slab_7913.sol";
import {ZKNOX_mldsa65p_hinted_7913} from "../src/mldsa65p/ZKNOX_mldsa65p_hinted_7913.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {Deployers} from "./utils/Deployers.sol";

/// Scheme 5 on the hinted layouts (DFQ65X2H here: revm in forge has no EIP-8024, DFQ65G3H is tested by the e2e on an
/// ethrex Hegota node): signature || 600-byte hint, key contracts shared with the plain layout.
contract MldsaHintedTest is Test {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant FAIL = 0xffffffff;

    ZKNOX_mldsa65p_slab_7913 plain;
    ZKNOX_mldsa65p_hinted_7913 hinted;
    string relay;
    string main_;
    bytes sig;
    bytes sigH;
    bytes32 digest;

    function setUp() public {
        plain = new ZKNOX_mldsa65p_slab_7913(Deployers.dfq65x2(vm, Deployers.mldsaMainHelper(vm)));
        hinted = new ZKNOX_mldsa65p_hinted_7913(Deployers.dfq65x2h(vm));
        relay = vm.readFile("test/vectors/relay_vectors.json");
        main_ = vm.readFile("test/vectors/mldsa_main_vectors.json");
        sig = vm.parseJsonBytes(relay, ".mldsa65.verifierSig");
        sigH = vm.parseJsonBytes(main_, ".hintedSig");
        digest = vm.parseJsonBytes32(relay, ".digest");
    }

    /// Creates the key contracts through `factory`; returns the root.
    function _install(ZKNOX_mldsa65p_slab_7913 factory) internal returns (address root) {
        bytes memory tail;
        for (uint256 i = 1; i < 4; i++) {
            tail = abi.encodePacked(tail, abi.encode(factory.deployCode(vm.parseJsonBytes(main_, string.concat(".slabs[", vm.toString(i), "]")))));
        }
        root = factory.deployCode(abi.encodePacked(vm.parseJsonBytes(main_, ".slabs[0]"), tail, vm.parseJsonBytes(main_, ".tr")));
    }

    function test_verify_and_rejects() public {
        address root = _install(hinted);
        bytes memory key = abi.encodePacked(root);
        assertEq(hinted.verify(key, digest, sigH), FAIL); // not registered
        hinted.register(root);
        uint256 g = gasleft();
        bytes4 r = hinted.verify(key, digest, sigH);
        console.log("mldsa65p X2H verify gas (warm):", g - gasleft());
        assertEq(r, OK);
        assertEq(hinted.hintBytes(), sigH.length - sig.length);
        assertEq(hinted.verify(key, digest ^ bytes32(uint256(1)), sigH), FAIL);
        // no hint, truncated, too long
        assertEq(hinted.verify(key, digest, sig), FAIL);
        assertEq(hinted.verify(key, digest, abi.encodePacked(sig, new bytes(599))), FAIL);
        assertEq(hinted.verify(key, digest, abi.encodePacked(sigH, hex"00")), FAIL);
        assertEq(hinted.verify(key, digest, ""), FAIL);
        // zero hint, and a bit of the signature
        assertEq(hinted.verify(key, digest, abi.encodePacked(sig, new bytes(600))), FAIL);
        bytes memory s = bytes.concat(sigH);
        s[0] ^= 0x01;
        assertEq(hinted.verify(key, digest, s), FAIL);
        assertEq(hinted.verify("", digest, sigH), FAIL);
        assertEq(hinted.verify(abi.encodePacked(address(0xdead)), digest, sigH), FAIL);
    }

    /// Every bit of the hint is compared.
    function testFuzz_wrong_hint_is_rejected(uint256 bit) public {
        bit = bound(bit, 0, 4799);
        address root = _install(hinted);
        hinted.register(root);
        sigH[3309 + bit / 8] ^= bytes1(uint8(1 << (bit % 8)));
        assertEq(hinted.verify(abi.encodePacked(root), digest, sigH), FAIL);
    }

    /// A key installed for the plain layout (v28) only needs `register`; both verifiers then take the same key.
    function test_key_contracts_are_shared() public {
        address root = _install(plain);
        plain.register(root);
        bytes memory key = abi.encodePacked(root);
        assertEq(plain.verify(key, digest, sig), OK);
        assertEq(plain.verify(key, digest, sigH), FAIL);
        hinted.register(root);
        assertEq(hinted.verify(key, digest, sigH), OK);
    }

    function test_account() public {
        address root = _install(hinted);
        hinted.register(root);
        bytes memory key = abi.encodePacked(root);
        address account = vm.parseJsonAddress(relay, ".account");
        PQAccount impl = new PQAccount(PQFrameOpsCode.deploy(), 0, bytes32(0), address(0), address(0));
        vm.etch(account, abi.encodePacked(hex"ef0100", address(impl)));
        PQAccount a = PQAccount(payable(account));
        vm.prank(account);
        a.initialize(5, keccak256(key), address(hinted), address(0));
        vm.deal(account, 1 ether);
        PQAccount.Call[] memory c = new PQAccount.Call[](2);
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".calls[", vm.toString(i), "]");
            c[i].to = vm.parseJsonAddress(relay, string.concat(p, ".to"));
            c[i].value = vm.parseUint(vm.parseJsonString(relay, string.concat(p, ".value")));
            c[i].data = vm.parseJsonBytes(relay, string.concat(p, ".data"));
        }
        vm.etch(c[1].to, hex"00");
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, key, sig);
        a.executeRelayed(c, 0, deadline, key, sigH);
        assertEq(a.relayNonce(), 1);
    }
}
