// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_hss_7913} from "../src/hss/ZKNOX_hss_7913.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";

// ZKNOX_hss_7913 on test/vectors/hss_vectors.json (sdk/scripts/gen-hss-vectors.ts): RFC 8554 test cases 1 and 2,
// RFC 9858 test case 1, NIST ACVP LMS sigVer / sigGen (SHA-256/192), the known answers of the keycard-hss applet
// in test mode (vectors/hss/card_kat.txt), signatures of 32-byte hashes by the soft signer (= the Keycard key for
// the same seed), and PQAccount.executeRelayed with scheme 4.
contract HssTarget {
    uint256 public last;
    address public lastCaller;

    function ping(uint256 x) external payable {
        last = x;
        lastCaller = msg.sender;
    }
}

contract HssTest is Test {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant BAD = 0xffffffff;
    ZKNOX_hss_7913 hss;
    string json;

    function setUp() public {
        hss = new ZKNOX_hss_7913();
        json = vm.readFile("test/vectors/hss_vectors.json");
    }

    function test_rfc_and_nist_vectors() public view {
        for (uint256 i = 0; i < 21; i++) {
            string memory p = string.concat(".rfc[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".pk"));
            bytes memory m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
            bool valid = vm.parseJsonBool(json, string.concat(p, ".valid"));
            bool got = vm.parseJsonBool(json, string.concat(p, ".hss")) ? hss.hssVerify(pk, m, sig) : hss.lmsVerify(pk, m, sig);
            assertEq(got, valid, vm.parseJsonString(json, string.concat(p, ".name")));
        }
    }

    function test_keycard_known_answers() public view {
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        assertEq(pk.length, 52);
        for (uint256 i = 0; i < 6; i++) {
            string memory p = string.concat(".kat[", vm.toString(i), "]");
            bytes memory m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
            assertEq(sig.length, 5212);
            assertTrue(hss.hssVerify(pk, m, sig), vm.toString(i));
            sig[2000] ^= 0x01;
            assertFalse(hss.hssVerify(pk, m, sig));
        }
    }

    function test_7913_hashes_and_gas() public view {
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        uint256 maxGas;
        for (uint256 i = 0; i < 7; i++) {
            string memory p = string.concat(".hashes[", vm.toString(i), "]");
            bytes32 h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
            uint256 g = gasleft();
            assertEq(hss.verify(pk, h, sig), OK);
            g -= gasleft();
            if (g > maxGas) maxGas = g;
            assertEq(hss.verify(pk, h ^ bytes32(uint256(1)), sig), BAD);
        }
        console.log("ZKNOX_hss_7913.verify, Keycard set (5212-byte signature), max gas over 7 signatures:", maxGas);
    }

    function test_7913_rejects_malformed_without_reverting() public view {
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        bytes32 h = vm.parseJsonBytes32(json, ".hashes[0].hash");
        bytes memory sig = vm.parseJsonBytes(json, ".hashes[0].sig");
        assertEq(hss.verify(pk, h, new bytes(0)), BAD);
        assertEq(hss.verify(new bytes(0), h, sig), BAD);
        // truncated signatures and keys, every length class
        for (uint256 cut = 1; cut < 5212; cut += 397) {
            bytes memory s = new bytes(cut);
            for (uint256 i = 0; i < cut; i++) s[i] = sig[i];
            assertEq(hss.verify(pk, h, s), BAD);
        }
        bytes memory longer = bytes.concat(sig, hex"00");
        assertEq(hss.verify(pk, h, longer), BAD);
        bytes memory pk2 = bytes.concat(pk, hex"00");
        assertEq(hss.verify(pk2, h, sig), BAD);
        // unknown typecodes, wrong level count, leaf out of range
        bytes memory s2 = bytes.concat(sig);
        s2[3] = 0x02;
        assertEq(hss.verify(pk, h, s2), BAD);
        s2 = bytes.concat(sig);
        s2[11] = 0x09; // LM-OTS type of the top signature
        assertEq(hss.verify(pk, h, s2), BAD);
        bytes memory p3 = bytes.concat(pk);
        p3[7] = 0x0f; // unknown LMS type
        assertEq(hss.verify(p3, h, sig), BAD);
        s2 = bytes.concat(sig);
        s2[7] = 0x40; // top leaf 64 >= 32
        assertEq(hss.verify(pk, h, s2), BAD);
    }

    function testFuzz_garbage_never_reverts(bytes calldata k, bytes32 h, bytes calldata s) public view {
        assertEq(hss.verify(k, h, s), BAD);
    }

    function testFuzz_typed_garbage_never_reverts(uint8 lt, uint8 ot, bytes32 h, bytes calldata tail) public view {
        bytes memory pk = abi.encodePacked(uint32(2), uint32(lt % 16), uint32(ot % 10), bytes16(0), bytes24(0));
        bytes memory s = abi.encodePacked(uint32(1), uint32(0), uint32(ot % 10), tail);
        assertEq(hss.verify(pk, h, s), BAD);
    }

    // ---- PQAccount, scheme 4 ----------------------------------------------------------------------------------

    function test_executeRelayed_hss() public {
        string memory relay = vm.readFile("test/vectors/relay_vectors.json");
        address eoa = vm.addr(0xA11CE);
        assertEq(eoa, vm.parseJsonAddress(relay, ".account"));
        address target = vm.parseJsonAddress(relay, ".calls[1].to");
        vm.etch(target, address(new HssTarget()).code);
        PQAccount impl = new PQAccount(PQFrameOpsCode.deploy(), 0, bytes32(0), address(0), address(0));
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        PQAccount a = PQAccount(payable(eoa));
        bytes memory pk = vm.parseJsonBytes(json, ".pk");
        vm.prank(eoa);
        a.initialize(4, keccak256(pk), address(hss), address(0));
        assertEq(a.scheme(), 4);
        vm.deal(eoa, 1 ether);

        PQAccount.Call[] memory c = new PQAccount.Call[](2);
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".calls[", vm.toString(i), "]");
            c[i].to = vm.parseJsonAddress(relay, string.concat(p, ".to"));
            c[i].value = vm.parseUint(vm.parseJsonString(relay, string.concat(p, ".value")));
            c[i].data = vm.parseJsonBytes(relay, string.concat(p, ".data"));
        }
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        assertEq(a.relayDigest(a.hashCalls(c), 0, deadline), vm.parseJsonBytes32(json, ".relay.digest"));
        bytes memory sig = vm.parseJsonBytes(json, ".relay.sig");

        bytes memory bad = bytes.concat(sig);
        bad[4000] ^= 0x01;
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, pk, bad);

        vm.prank(address(0x7e1a));
        uint256 g = gasleft();
        a.executeRelayed(c, 0, deadline, pk, sig);
        g -= gasleft();
        console.log("hss: executeRelayed (2 calls) gas, execution only:", g);
        assertEq(a.relayNonce(), 1);
        assertEq(HssTarget(target).last(), 42);
        assertEq(HssTarget(target).lastCaller(), eoa);
        // ERC-1271 checks messageDigest(hash), not the raw hash (audit 2026-12-16): the relay signature is no message signature
        assertEq(a.isValidSignature(vm.parseJsonBytes32(json, ".relay.digest"), abi.encode(pk, sig)), bytes4(0xffffffff));
        string memory e = vm.readFile("test/vectors/erc1271_vectors.json");
        bytes32 h = vm.parseJsonBytes32(e, ".hash");
        assertEq(a.messageDigest(h), vm.parseJsonBytes32(e, ".messageDigest"));
        assertEq(a.isValidSignature(h, abi.encode(pk, vm.parseJsonBytes(e, ".hss.verifierSig"))), bytes4(0x1626ba7e));
    }

    function test_initialize_scheme_bounds() public {
        PQAccount impl = new PQAccount(PQFrameOpsCode.deploy(), 0, bytes32(0), address(0), address(0));
        address frameOps = impl.frameOps();
        vm.expectRevert(PQAccount.BadInit.selector);
        new PQAccount(frameOps, 6, keccak256("k"), address(hss), address(0));
        vm.expectRevert(PQAccount.BadInit.selector);
        new PQAccount(frameOps, 0, keccak256("k"), address(hss), address(0));
        PQAccount a = new PQAccount(frameOps, 4, keccak256("k"), address(hss), address(0));
        assertEq(a.scheme(), 4);
    }
}
