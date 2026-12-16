// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test} from "forge-std/Test.sol";
import {ZKNOX_dilithium65} from "../src/ZKNOX_dilithium65.sol";
import {ZKNOX_falcon1024} from "../src/falcon/ZKNOX_falcon1024.sol";

contract CrossTest is Test {
    string json;
    function setUp() public { json = vm.readFile("test/cross_vectors.json"); }
    function _deploy(string memory path) internal returns (address h) {
        string[] memory cmds = new string[](2);
        cmds[0] = "cat"; cmds[1] = path;
        bytes memory runtime = vm.ffi(cmds);
        bytes memory initCode = abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
        assembly { h := create(0, add(initCode, 32), mload(initCode)) }
        require(h != address(0));
    }
    function _p(string memory s, uint256 e, string memory f) internal pure returns (string memory) {
        return string.concat(".", s, "[", vm.toString(e), "]", f);
    }
    function _words(bytes memory b, uint256 off) internal pure returns (uint256[] memory w) {
        w = new uint256[](64);
        for (uint256 i = 0; i < 64; i++) { uint256 x; assembly { x := mload(add(add(b, 32), add(off, mul(i, 32)))) } w[i] = x; }
    }
    function testMldsa65() public {
        ZKNOX_dilithium65 v = new ZKNOX_dilithium65(_deploy("test/f1600_170.hex"));
        for (uint256 e = 0; e < 3; e++) {
            bytes memory pk = vm.parseJsonBytes(json, _p("mldsa65", e, ".verifierPk"));
            assertEq(keccak256(pk), vm.parseJsonBytes32(json, _p("mldsa65", e, ".pkHash")));
            uint256 n = e == 0 ? 3 : (e == 1 ? 1 : 2);
            for (uint256 k = 0; k < n; k++) {
                string memory s = string.concat(_p("mldsa65", e, ".signatures["), vm.toString(k), "]");
                bytes32 h = vm.parseJsonBytes32(json, string.concat(s, ".hash"));
                bytes memory sig = vm.parseJsonBytes(json, string.concat(s, ".verifierSig"));
                assertEq(v.verify(pk, h, sig), bytes4(0x024ad318));
                assertEq(v.verify(pk, h ^ bytes32(uint256(1)), sig), bytes4(0xffffffff));
            }
        }
    }
    function testFalcon1024() public {
        ZKNOX_falcon1024 v = new ZKNOX_falcon1024(_deploy("test/f1600_zknox.hex"));
        for (uint256 e = 0; e < 3; e++) {
            bytes memory pk = vm.parseJsonBytes(json, _p("falcon1024", e, ".verifierPk"));
            assertEq(keccak256(pk), vm.parseJsonBytes32(json, _p("falcon1024", e, ".pkHash")));
            uint256 n = e == 0 ? 3 : (e == 1 ? 1 : 2);
            for (uint256 k = 0; k < n; k++) {
                string memory s = string.concat(_p("falcon1024", e, ".signatures["), vm.toString(k), "]");
                bytes32 h = vm.parseJsonBytes32(json, string.concat(s, ".hash"));
                bytes memory sig = vm.parseJsonBytes(json, string.concat(s, ".verifierSig"));
                bytes memory salt = new bytes(40);
                for (uint256 i = 0; i < 40; i++) salt[i] = sig[i];
                assertTrue(v.verify(abi.encodePacked(h), salt, _words(sig, 40), _words(pk, 0)));
                assertFalse(v.verify(abi.encodePacked(h ^ bytes32(uint256(1))), salt, _words(sig, 40), _words(pk, 0)));
            }
        }
    }
}
