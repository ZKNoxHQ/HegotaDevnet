// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ZKNOX_hss_7913} from "../../src/hss/ZKNOX_hss_7913.sol";

/// Audit: any single-bit change of the key, the hash or the signature must be rejected.
contract AuditFuzzHss is Test {
    bytes4 constant OK = 0x024ad318;
    ZKNOX_hss_7913 hss;
    bytes hssPk; bytes hssSig; bytes32 hssHash;

    function setUp() public {
        hss = new ZKNOX_hss_7913();
        string memory j = vm.readFile("test/vectors/hss_vectors.json");
        hssPk = vm.parseJsonBytes(j, ".pk");
        hssSig = vm.parseJsonBytes(j, ".hashes[3].sig");
        hssHash = vm.parseJsonBytes32(j, ".hashes[3].hash");
    }

    function _flip(bytes memory b, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        bit = bit % (c.length * 8);
        c[bit / 8] ^= bytes1(uint8(1 << (bit % 8)));
    }

    function _v(bytes memory pk, bytes32 h, bytes memory sig) internal view returns (bool) {
        (bool ok, bytes memory r) = address(hss).staticcall(abi.encodeCall(hss.verify, (pk, h, sig)));
        return ok && abi.decode(r, (bytes4)) == OK;
    }

    function test_baseline() public view { assertTrue(_v(hssPk, hssHash, hssSig)); }
    function testFuzz_hss_bitflip_sig(uint256 bit) public view { assertFalse(_v(hssPk, hssHash, _flip(hssSig, bit))); }
    function testFuzz_hss_bitflip_pk(uint256 bit) public view { assertFalse(_v(_flip(hssPk, bit), hssHash, hssSig)); }
    function testFuzz_hss_bitflip_hash(uint8 hbit) public view { assertFalse(_v(hssPk, hssHash ^ bytes32(uint256(1) << hbit), hssSig)); }
    function testFuzz_hss_trailing(uint8 extra) public view {
        vm.assume(extra != 0);
        assertFalse(_v(hssPk, hssHash, bytes.concat(hssSig, new bytes(extra))));
    }
}
