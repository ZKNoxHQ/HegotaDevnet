// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ZKNOX_shrincs} from "../../src/vendor/ethshrincs/ZKNOX_shrincs.sol";
import {ZKNOX_shrincs_proof} from "../../src/proof/ZKNOX_shrincs_proof.sol";

/// Audit: any single-bit change of the key, the hash or the signature must be rejected.
contract AuditFuzzShrincs is Test {
    bytes4 constant OK = 0x024ad318;
    ZKNOX_shrincs shr;
    ZKNOX_shrincs_proof shrProof;
    bytes shPk; bytes[] shSig; bytes32[] shHash;

    function setUp() public {
        shr = new ZKNOX_shrincs();
        shrProof = new ZKNOX_shrincs_proof();
        string memory s = vm.readFile("test/vectors/shrincs_vectors.json");
        shPk = vm.parseJsonBytes(s, ".verifierPk");
        for (uint256 i = 0; i < 8; i++) {
            shSig.push(vm.parseJsonBytes(s, string.concat(".vectors[", vm.toString(i), "].sig")));
            shHash.push(vm.parseJsonBytes32(s, string.concat(".vectors[", vm.toString(i), "].hash")));
        }
        shSig.push(vm.parseJsonBytes(s, ".stateless.sig"));
        shHash.push(vm.parseJsonBytes32(s, ".stateless.hash"));
    }

    function _flip(bytes memory b, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        bit = bit % (c.length * 8);
        c[bit / 8] ^= bytes1(uint8(1 << (bit % 8)));
    }

    function test_baseline() public view {
        for (uint256 i = 0; i < 9; i++) assertEq(shr.verify(shPk, shHash[i], shSig[i]), OK);
    }

    function _shr(bytes memory pk, bytes32 h, bytes memory sig) internal view returns (bool) {
        (bool ok, bytes memory r) = address(shr).staticcall(abi.encodeCall(shr.verify, (pk, h, sig)));
        return ok && abi.decode(r, (bytes4)) == OK;
    }

    function _proof(bytes32 h, bytes memory sig) internal view returns (bool ok) {
        (ok,) = address(shrProof).staticcall(bytes.concat(hex"2020", keccak256(shPk), h, shPk, sig));
    }

    function testFuzz_shrincs_bitflip_sig(uint256 which, uint256 bit) public view {
        which = which % 9;
        assertFalse(_shr(shPk, shHash[which], _flip(shSig[which], bit)));
    }

    function testFuzz_shrincs_bitflip_pk(uint256 which, uint256 bit) public view {
        which = which % 9;
        assertFalse(_shr(_flip(shPk, bit), shHash[which], shSig[which]));
    }

    function testFuzz_shrincs_bitflip_hash(uint256 which, uint8 hbit) public view {
        which = which % 9;
        assertFalse(_shr(shPk, shHash[which] ^ bytes32(uint256(1) << hbit), shSig[which]));
    }

    /// trailing bytes on a stateful signature
    function testFuzz_shrincs_length(uint256 which, uint8 extra) public view {
        which = which % 8;
        vm.assume(extra != 0);
        bytes memory longer = bytes.concat(shSig[which], new bytes(extra));
        assertFalse(_shr(shPk, shHash[which], longer));
        assertFalse(_proof(shHash[which], longer));
        assertTrue(_proof(shHash[which], shSig[which]));
    }
}
