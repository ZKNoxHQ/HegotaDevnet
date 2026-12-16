// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium/ZKNOX_dilithium65.sol";
import {ZKNOX_dilithium65_stored_7913} from "../src/mldsa65p/ZKNOX_dilithium65_stored_7913.sol";
import {KeyDataFactory} from "../src/mldsa65p/KeyDataFactory.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {Deployers} from "./utils/Deployers.sol";

/// ML-DSA-65p (scheme 5): the ECML-Signer device vectors of Dilithium65.t.sol, key stored in key-data contracts.
contract Mldsa65pTest is Test {
    ZKNOX_dilithium65 inner;
    ZKNOX_dilithium65_stored_7913 v;
    KeyDataFactory f;
    bytes4 constant OK = 0x024ad318;
    bytes4 constant FAIL = 0xffffffff;

    function setUp() public {
        inner = new ZKNOX_dilithium65(Deployers.dilithiumHelper(vm));
        v = new ZKNOX_dilithium65_stored_7913(address(inner));
        f = new KeyDataFactory();
    }

    function _vec(uint256 i) internal view returns (bytes32 h, bytes memory blob, bytes memory sig) {
        string memory json = vm.readFile("test/vectors/ecml_device_vectors.json");
        string memory b = string.concat(".vectors[", vm.toString(i), "].");
        h = vm.parseJsonBytes32(json, string.concat(b, "hash"));
        blob = vm.parseJsonBytes(json, string.concat(b, "blob"));
        sig = vm.parseJsonBytes(json, string.concat(b, "sig"));
    }

    function _slice(bytes memory d, uint256 a, uint256 b) internal pure returns (bytes memory r) {
        r = new bytes(b - a);
        for (uint256 i = 0; i < r.length; i++) r[i] = d[a + i];
    }

    /// splits the key in n chunks, deposits them, returns the ERC-7913 key (n x 20 bytes)
    function _store(bytes memory blob, uint256 n) internal returns (bytes memory key) {
        uint256 size = (blob.length + n - 1) / n;
        for (uint256 i = 0; i < n; i++) {
            uint256 a = i * size;
            uint256 b = a + size > blob.length ? blob.length : a + size;
            address at = f.deposit(_slice(blob, a, b));
            key = abi.encodePacked(key, at);
        }
    }

    function testFactoryLayoutAndIdempotence() public {
        bytes memory d = hex"0102030405";
        address p = f.addressOf(d);
        assertEq(f.deposit(d), p);
        assertEq(p.code, abi.encodePacked(hex"00", d));
        assertEq(f.deposit(d), p); // second deposit: same address, nothing created
    }

    function testStoredKeyVerifies() public {
        (bytes32 h, bytes memory blob, bytes memory sig) = _vec(0);
        uint256[4] memory ns = [uint256(1), 2, 4, 8];
        for (uint256 k = 0; k < ns.length; k++) {
            bytes memory key = _store(blob, ns[k]);
            uint256 g = gasleft();
            bytes4 r = v.verify(key, h, sig);
            g -= gasleft();
            assertEq(r, OK);
            console.log("chunks", ns[k], "verify gas (warm chunks after deposit):", g);
        }
        uint256 g0 = gasleft();
        inner.verify(blob, h, sig);
        console.log("inner verify gas, key in calldata:", g0 - gasleft());
    }

    function testRejects() public {
        (bytes32 h, bytes memory blob, bytes memory sig) = _vec(0);
        bytes memory key = _store(blob, 4);
        assertEq(v.verify(key, h ^ bytes32(uint256(1)), sig), FAIL); // other digest
        bytes memory s = bytes.concat(sig);
        s[100] ^= 0x01;
        assertEq(v.verify(key, h, s), FAIL); // tampered signature
        assertEq(v.verify(_slice(key, 0, 60), h, sig), FAIL); // 3 chunks of 4: key too short
        assertEq(v.verify(abi.encodePacked(key, address(0xdead)), h, sig), FAIL); // extra chunk, no code
        assertEq(v.verify(_slice(key, 0, 79), h, sig), FAIL); // not a multiple of 20
        assertEq(v.verify("", h, sig), FAIL);
        // chunks in the wrong order
        bytes memory swapped = abi.encodePacked(_slice(key, 20, 40), _slice(key, 0, 20), _slice(key, 40, 80));
        assertEq(v.verify(swapped, h, sig), FAIL);
        // a different key of the right length (another vector's key)
        (, bytes memory blob2,) = _vec(1);
        if (keccak256(blob2) != keccak256(blob)) assertEq(v.verify(_store(blob2, 1), h, sig), FAIL);
    }

    function testAccountScheme5Erc1271() public {
        string memory e = vm.readFile("test/vectors/erc1271_vectors.json");
        bytes32 h = vm.parseJsonBytes32(e, ".hash");
        bytes memory blob = vm.parseJsonBytes(e, ".mldsa65.verifierPk"); // the key data of scheme 5
        bytes memory sig = vm.parseJsonBytes(e, ".mldsa65.verifierSig");
        bytes memory key = _store(blob, 2);
        address frameOps = PQFrameOpsCode.deploy();
        PQAccount impl = new PQAccount(frameOps, 0, bytes32(0), address(0), address(0));
        address eoa = vm.parseJsonAddress(e, ".account");
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        PQAccount a = PQAccount(payable(eoa));
        vm.prank(eoa);
        a.initialize(5, keccak256(key), address(v), address(0));
        assertEq(a.scheme(), 5);
        assertEq(a.isValidSignature(h, abi.encode(key, sig)), bytes4(0x1626ba7e));
        assertEq(a.isValidSignature(h ^ bytes32(uint256(1)), abi.encode(key, sig)), bytes4(0xffffffff));
        // the key bytes themselves are not this account's verifierPk
        assertEq(a.isValidSignature(h, abi.encode(blob, sig)), bytes4(0xffffffff));
        // scheme 6 is refused
        vm.expectRevert();
        new PQAccount(frameOps, 6, keccak256(key), address(v), address(0));
    }
}
