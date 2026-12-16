// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {ZKNOX_falcon1024} from "../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_falcon1024_7913} from "../src/ZKNOX_falcon1024_7913.sol";
import {Deployers} from "./utils/Deployers.sol";

// The vendored ZKNOX_falcon1024 on the 100 NIST round-3 KAT vectors of ETHFALCON (test/falcon1024_vectors.json),
// and the ERC-7913 wrapper on Falcon-1024 signatures of 32-byte hashes made by noble-post-quantum 0.8.0
// (test/vectors/falcon7913_vectors.json, test/gen/falcon7913_*).
contract Falcon1024Test is Test {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant BAD = 0xffffffff;
    address helper;
    ZKNOX_falcon1024 falcon;
    ZKNOX_falcon1024_7913 wrapper;

    function setUp() public {
        helper = Deployers.falconHelper(vm);
        falcon = new ZKNOX_falcon1024(helper);
        wrapper = new ZKNOX_falcon1024_7913(falcon);
    }

    // ---- the vendored verifier, ETHFALCON vectors ------------------------------------------------------------

    function test_vendored_falcon1024_nist_kat() public view {
        string memory json = vm.readFile("test/vectors/falcon1024_vectors.json");
        for (uint256 k = 0; k < 100; k++) {
            string memory p = string.concat(".kat[", vm.toString(k), "]");
            bytes memory m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
            bytes memory salt = vm.parseJsonBytes(json, string.concat(p, ".salt"));
            uint256[] memory s2 = vm.parseJsonUintArray(json, string.concat(p, ".s2"));
            uint256[] memory ntth = vm.parseJsonUintArray(json, string.concat(p, ".ntth"));
            assertTrue(falcon.verify(m, salt, s2, ntth), vm.toString(k));
            if (k < 3) {
                m[0] ^= 0x01;
                assertFalse(falcon.verify(m, salt, s2, ntth));
            }
        }
    }

    function test_helper_binding() public {
        assertEq(falcon.F1600_CODEHASH_PUBLIC(), Deployers.F1600_ZKNOX_CODEHASH);
        address other = Deployers.dilithiumHelper(vm);
        vm.expectRevert(ZKNOX_falcon1024.BadHelper.selector);
        new ZKNOX_falcon1024(other);
    }

    // ---- the ERC-7913 wrapper ---------------------------------------------------------------------------------

    function _v(string memory json, uint256 i) internal pure returns (bytes memory pk, bytes32 h, bytes memory sig) {
        string memory p = string.concat(".vectors[", vm.toString(i), "]");
        pk = vm.parseJsonBytes(json, string.concat(p, ".verifierPk"));
        h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
        sig = vm.parseJsonBytes(json, string.concat(p, ".verifierSig"));
    }

    function test_wrapper_noble_vectors() public view {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        for (uint256 i = 0; i < 6; i++) {
            (bytes memory pk, bytes32 h, bytes memory sig) = _v(json, i);
            assertEq(pk.length, 2048);
            assertEq(sig.length, 2088);
            uint256 g = gasleft();
            bytes4 r = wrapper.verify(pk, h, sig);
            g -= gasleft();
            assertEq(r, OK, vm.toString(i));
            console.log("ZKNOX_falcon1024_7913.verify gas:", g);
        }
    }

    function test_wrapper_rejects() public view {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        (bytes memory pk, bytes32 h, bytes memory sig) = _v(json, 0);
        assertEq(wrapper.verify(pk, h, sig), OK);
        // other hash
        assertEq(wrapper.verify(pk, h ^ bytes32(uint256(1)), sig), BAD);
        // salt, s2 flipped
        bytes memory s = bytes.concat(sig);
        s[5] ^= 0x01;
        assertEq(wrapper.verify(pk, h, s), BAD);
        s = bytes.concat(sig);
        s[2087] ^= 0x01;
        assertEq(wrapper.verify(pk, h, s), BAD);
        // another key (vector 2 is key 1)
        (bytes memory pk2,,) = _v(json, 2);
        assertEq(wrapper.verify(pk2, h, sig), BAD);
        // key field changed
        bytes memory k = bytes.concat(pk);
        k[100] ^= 0x01;
        assertEq(wrapper.verify(k, h, sig), BAD);
        // lengths
        assertEq(wrapper.verify(bytes.concat(pk, hex"00"), h, sig), BAD);
        assertEq(wrapper.verify(pk, h, bytes.concat(sig, hex"00")), BAD);
        assertEq(wrapper.verify(pk, h, ""), BAD);
        assertEq(wrapper.verify("", h, sig), BAD);
    }

    /// the wrapper splits exactly as the inner verifier takes it: same answer as a direct call
    function test_wrapper_matches_direct_call() public view {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        (bytes memory pk, bytes32 h, bytes memory sig) = _v(json, 3);
        uint256[] memory s2 = new uint256[](64);
        uint256[] memory ntth = new uint256[](64);
        bytes memory salt = new bytes(40);
        for (uint256 i = 0; i < 40; i++) salt[i] = sig[i];
        for (uint256 w = 0; w < 64; w++) {
            uint256 a;
            uint256 b;
            assembly {
                a := mload(add(add(sig, 72), mul(w, 32)))
                b := mload(add(add(pk, 32), mul(w, 32)))
            }
            s2[w] = a;
            ntth[w] = b;
        }
        uint256 g = gasleft();
        assertTrue(falcon.verify(abi.encodePacked(h), salt, s2, ntth));
        console.log("ZKNOX_falcon1024.verify (direct) gas:", g - gasleft());
    }
}
