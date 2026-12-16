// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {keccakF1600, keccakF1600Reserve} from "../src/proof/KeccakF1600.sol";
import {Deployers} from "./utils/Deployers.sol";

contract KeccakF1600Harness {
    function permute(uint256[25] calldata s) external pure returns (uint256[25] memory st) {
        keccakF1600Reserve();
        st = s;
        uint256 p;
        assembly ("memory-safe") {
            p := st
        }
        keccakF1600(p);
        return st;
    }

    /// gas of one permutation, measured inside the call
    function gasOf(uint256[25] calldata s) external view returns (uint256 g) {
        keccakF1600Reserve();
        uint256[25] memory st = s;
        uint256 p;
        assembly ("memory-safe") {
            p := st
        }
        g = gasleft();
        keccakF1600(p);
        g -= gasleft();
    }

    function helperGasOf(address helper, uint256[25] memory st) external view returns (uint256 g) {
        g = gasleft();
        assembly ("memory-safe") {
            pop(staticcall(gas(), helper, st, 800, st, 800))
        }
        g -= gasleft();
    }
}

/// The inline permutation against both ZKNOX helpers (whose output is the reference used by the vendored
/// verifiers), and Keccak-256 of the empty string (keccak256 opcode), plus the gas of one call.
contract KeccakF1600Test is Test {
    KeccakF1600Harness h;
    address falconHelper;
    address dilithiumHelper;

    function setUp() public {
        h = new KeccakF1600Harness();
        falconHelper = Deployers.falconHelper(vm);
        dilithiumHelper = Deployers.dilithiumHelper(vm);
    }

    function _helper(address helper, uint256[25] memory st) internal view returns (uint256[25] memory out) {
        (bool ok, bytes memory r) = helper.staticcall(abi.encodePacked(st));
        require(ok && r.length == 800, "helper");
        out = abi.decode(r, (uint256[25]));
    }

    function _rand(uint256 seed) internal pure returns (uint256[25] memory st) {
        for (uint256 i = 0; i < 25; i++) {
            st[i] = uint256(keccak256(abi.encode(seed, i))) & 0xffffffffffffffff;
        }
    }

    function test_matches_helpers() public view {
        for (uint256 s = 0; s < 16; s++) {
            uint256[25] memory st = _rand(s);
            uint256[25] memory a = h.permute(st);
            uint256[25] memory b = _helper(falconHelper, st);
            uint256[25] memory c = _helper(dilithiumHelper, st);
            for (uint256 i = 0; i < 25; i++) {
                assertEq(a[i], b[i]);
                assertEq(a[i], c[i]);
            }
        }
    }

    function testFuzz_matches_helper(uint256 seed) public view {
        uint256[25] memory st = _rand(seed);
        uint256[25] memory a = h.permute(st);
        uint256[25] memory b = _helper(dilithiumHelper, st);
        for (uint256 i = 0; i < 25; i++) {
            assertEq(a[i], b[i]);
        }
    }

    /// Keccak-256("") = keccak-f of the padded empty block (0x01 ... 0x80 in a 136-byte rate)
    function test_keccak256_empty() public view {
        uint256[25] memory st;
        st[0] = 0x01;
        st[16] = 0x8000000000000000;
        uint256[25] memory a = h.permute(st);
        bytes32 d;
        for (uint256 i = 0; i < 4; i++) {
            uint256 lane = a[i];
            for (uint256 k = 0; k < 8; k++) {
                d |= bytes32(uint256((lane >> (8 * k)) & 0xff) << (8 * (31 - (8 * i + k))));
            }
        }
        assertEq(d, keccak256(""));
    }

    function test_gas_per_permutation() public view {
        uint256[25] memory st = _rand(1);
        uint256 gi = h.gasOf(st);
        uint256 gf = h.helperGasOf(falconHelper, st);
        uint256 gd = h.helperGasOf(dilithiumHelper, st);
        console.log("inline keccakF1600 gas:", gi);
        console.log("STATICCALL f1600_zknox (first call: cold, incl. 2,600):", gf);
        console.log("STATICCALL f1600_170 (first call: cold, incl. 2,600):", gd);
    }
}
