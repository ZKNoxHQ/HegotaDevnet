// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, Vm, console} from "forge-std/Test.sol";
import {ZKNOX_falcon1024_proof} from "../src/proof/ZKNOX_falcon1024_proof.sol";
import {ZKNOX_dilithium65_proof} from "../src/proof/ZKNOX_dilithium65_proof.sol";
import {falcon1024_core} from "../src/proof/ethfalcon/ZKNOX_falcon1024_core.sol";
import {keccakF1600Reserve, KeccakF1600RegionTaken} from "../src/proof/KeccakF1600.sol";
import {ZKNOX_falcon1024} from "../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_falcon1024_7913} from "../src/ZKNOX_falcon1024_7913.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium/ZKNOX_dilithium65.sol";
import {Deployers} from "./utils/Deployers.sol";

/// The derived Falcon-1024 path (falcon1024_core with the in-contract Keccak-f[1600]) on messages of any length,
/// for the NIST KAT vectors, whose messages are not 32 bytes and so cannot go through a PROOF frame.
contract FalconProofCoreHarness {
    function core(bytes calldata m, bytes calldata salt, uint256[] calldata s2, uint256[] calldata ntth)
        external
        view
        returns (bool)
    {
        keccakF1600Reserve();
        return falcon1024_core(salt, m, address(0), s2, ntth);
    }

    /// allocates memory first: keccakF1600Reserve must refuse
    function lateReserve() external pure {
        new uint256[](40);
        keccakF1600Reserve();
    }
}

/// EIP-8141 PROOF-frame verifiers: every vector the repository already uses, sent as the raw calldata the protocol
/// builds (key || msg || proof, proof = verifierPk || verifierSig), the rejections, the opcodes allowed in the pure
/// context, the code size, and the gas against the helper-based verifiers.
contract ProofVerifiersTest is Test {
    ZKNOX_falcon1024_proof falconP;
    ZKNOX_dilithium65_proof mldsaP;
    FalconProofCoreHarness core;

    // the helper-based verifiers, for the gas comparison
    ZKNOX_falcon1024 falconH;
    ZKNOX_falcon1024_7913 falcon7913;
    ZKNOX_dilithium65 mldsaH;

    uint256 constant EIP170 = 24576;
    uint256 constant EIP7954 = 65536;

    function setUp() public {
        falconP = new ZKNOX_falcon1024_proof();
        mldsaP = new ZKNOX_dilithium65_proof();
        core = new FalconProofCoreHarness();
        falconH = new ZKNOX_falcon1024(Deployers.falconHelper(vm));
        falcon7913 = new ZKNOX_falcon1024_7913(falconH);
        mldsaH = new ZKNOX_dilithium65(Deployers.dilithiumHelper(vm));
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    function _input(bytes memory pk, bytes32 m, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"2020", keccak256(pk), m, pk, sig);
    }

    function _call(address v, bytes memory data) internal returns (bool ok, uint256 gasUsed) {
        (ok,) = v.call(data);
        gasUsed = vm.lastCallGas().gasTotalUsed;
    }

    mapping(address => uint256) internal maxGas;

    function _accepts(address v, bytes memory data) internal returns (uint256 g) {
        bool ok;
        (ok, g) = _call(v, data);
        assertTrue(ok, "valid proof rejected");
        if (g > maxGas[v]) maxGas[v] = g;
    }

    /// the maximum execution gas over every valid vector (what frametx's default PROOF limit is derived from)
    function test_gas_max_over_all_vectors() public {
        test_falcon_proof_noble_vectors();
        test_falcon_proof_relay_vector();
        test_falcon_proof_sdk_cross_vectors();
        test_mldsa_proof_ledger_ecml_vectors();
        test_mldsa_proof_relay_vector();
        test_mldsa_proof_sdk_cross_vectors();
        console.log("falcon1024 PROOF verifier, max execution gas (13 signatures):", maxGas[address(falconP)]);
        console.log("mldsa65 PROOF verifier, max execution gas (10 signatures):", maxGas[address(mldsaP)]);
    }

    uint256 internal step;

    function _rejects(address v, bytes memory data, bytes4 err) internal {
        step++;
        (bool ok, bytes memory ret) = v.call(data);
        assertFalse(ok, string.concat("invalid proof accepted, check #", vm.toString(step)));
        if (err != bytes4(0)) {
            assertEq(ret.length, 4);
            assertEq(bytes4(ret), err);
        }
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] = c[i] ^ 0x01;
    }

    // ---- Falcon-1024 ----------------------------------------------------------------------------------------------

    /// 100 NIST round-3 KAT (ETHFALCON test vectors) on the derived path (falcon1024_core + inline Keccak-f)
    function test_falcon_kat_derived_core() public view {
        string memory json = vm.readFile("test/vectors/falcon1024_vectors.json");
        for (uint256 k = 0; k < 100; k++) {
            string memory p = string.concat(".kat[", vm.toString(k), "]");
            bytes memory m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
            bytes memory salt = vm.parseJsonBytes(json, string.concat(p, ".salt"));
            uint256[] memory s2 = vm.parseJsonUintArray(json, string.concat(p, ".s2"));
            uint256[] memory ntth = vm.parseJsonUintArray(json, string.concat(p, ".ntth"));
            assertTrue(core.core(m, salt, s2, ntth), vm.toString(k));
            m[0] ^= 0x01;
            assertFalse(core.core(m, salt, s2, ntth), vm.toString(k));
        }
    }

    function _falconWords(uint256[] memory w) internal pure returns (bytes memory b) {
        for (uint256 i = 0; i < w.length; i++) {
            b = bytes.concat(b, bytes32(w[i]));
        }
    }

    /// the KAT vectors whose message happens to be... none is 32 bytes; their (salt, s2, ntth) still go through the
    /// PROOF interface with their own message replaced by a 32-byte one, and must be REJECTED there
    function test_falcon_kat_via_proof_rejected_other_msg() public {
        string memory json = vm.readFile("test/vectors/falcon1024_vectors.json");
        for (uint256 k = 0; k < 5; k++) {
            string memory p = string.concat(".kat[", vm.toString(k), "]");
            bytes memory m = vm.parseJsonBytes(json, string.concat(p, ".msg"));
            assertTrue(m.length != 32);
            bytes memory salt = vm.parseJsonBytes(json, string.concat(p, ".salt"));
            bytes memory pk = _falconWords(vm.parseJsonUintArray(json, string.concat(p, ".ntth")));
            bytes memory sig = bytes.concat(salt, _falconWords(vm.parseJsonUintArray(json, string.concat(p, ".s2"))));
            _rejects(address(falconP), _input(pk, keccak256(m), sig), ZKNOX_falcon1024_proof.InvalidSignature.selector);
        }
    }

    /// noble-post-quantum signatures of 32-byte hashes (test/vectors/falcon7913_vectors.json), as PROOF input
    function test_falcon_proof_noble_vectors() public {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        for (uint256 i = 0; i < 6; i++) {
            string memory p = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".verifierPk"));
            bytes32 h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".verifierSig"));
            bytes memory data = _input(pk, h, sig);
            assertEq(data.length, 4202);
            uint256 g = _accepts(address(falconP), data);
            console.log("falcon1024 PROOF verifier, execution gas:", g);
        }
    }

    /// the relay vector (EIP-712 digest signed by noble Falcon-1024, test/vectors/relay_vectors.json)
    function test_falcon_proof_relay_vector() public {
        string memory json = vm.readFile("test/vectors/relay_vectors.json");
        bytes32 digest = vm.parseJsonBytes32(json, ".digest");
        bytes memory pk = vm.parseJsonBytes(json, ".falcon1024.verifierPk");
        bytes memory sig = vm.parseJsonBytes(json, ".falcon1024.verifierSig");
        _accepts(address(falconP), _input(pk, digest, sig));
        _rejects(address(falconP), _input(pk, digest ^ bytes32(uint256(1)), sig), 0);
    }

    /// sdk/vectors/cross_vectors.json (the SDK's toVerifierPk / toVerifierSig output, noble and Ledger)
    function test_falcon_proof_sdk_cross_vectors() public {
        string memory json = vm.readFile("../sdk/vectors/cross_vectors.json");
        uint256 n;
        for (uint256 k = 0; k < 3; k++) {
            string memory p = string.concat(".falcon1024[", vm.toString(k), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".verifierPk"));
            assertEq(keccak256(pk), vm.parseJsonBytes32(json, string.concat(p, ".pkHash")));
            for (uint256 s = 0; vm.keyExistsJson(json, string.concat(p, ".signatures[", vm.toString(s), "]")); s++) {
                string memory q = string.concat(p, ".signatures[", vm.toString(s), "]");
                bytes32 h = vm.parseJsonBytes32(json, string.concat(q, ".hash"));
                bytes memory sig = vm.parseJsonBytes(json, string.concat(q, ".verifierSig"));
                _accepts(address(falconP), _input(pk, h, sig));
                n++;
            }
        }
        assertEq(n, 6);
    }

    function test_falcon_proof_rejects() public {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        bytes memory pk = vm.parseJsonBytes(json, ".vectors[0].verifierPk");
        bytes32 h = vm.parseJsonBytes32(json, ".vectors[0].hash");
        bytes memory sig = vm.parseJsonBytes(json, ".vectors[0].verifierSig");
        bytes memory good = _input(pk, h, sig);
        _accepts(address(falconP), good);
        bytes4 BAD = ZKNOX_falcon1024_proof.InvalidSignature.selector;

        // key: one bit of key, a key that is the hash of another verifierPk
        _rejects(address(falconP), _flip(good, 2), ZKNOX_falcon1024_proof.KeyMismatch.selector);
        _rejects(address(falconP), _flip(good, 0), ZKNOX_falcon1024_proof.BadProofLength.selector); // claim lengths
        _rejects(address(falconP), _flip(good, 1), ZKNOX_falcon1024_proof.BadProofLength.selector);
        _rejects(address(falconP), _flip(good, 33), ZKNOX_falcon1024_proof.KeyMismatch.selector);
        // the key of another verifierPk (vectors[2] and [3] are signed by a second noble key)
        bytes memory pk2 = vm.parseJsonBytes(json, ".vectors[3].verifierPk");
        assertTrue(keccak256(pk2) != keccak256(pk));
        _rejects(address(falconP), abi.encodePacked(hex"2020", keccak256(pk2), h, pk, sig), ZKNOX_falcon1024_proof.KeyMismatch.selector);
        // the other key with its own verifierPk: valid key binding, wrong key for the signature
        _rejects(address(falconP), _input(pk2, h, sig), BAD);
        // verifierPk altered (key recomputed): wrong key for the signature
        _rejects(address(falconP), _input(_flip(pk, 100), h, sig), BAD);
        // another signer's key and signature on the same message, key of the first
        bytes memory sig2 = vm.parseJsonBytes(json, ".vectors[1].verifierSig");
        _rejects(address(falconP), _input(pk, h, sig2), BAD);
        // the signature of vectors[3] (other key, other hash) under the first key and its own hash
        _rejects(address(falconP), _input(pk, vm.parseJsonBytes32(json, ".vectors[3].hash"), vm.parseJsonBytes(json, ".vectors[3].verifierSig")), BAD);
        // msg: another hash, msg = 0 (what the protocol would never pass), one bit
        _rejects(address(falconP), _input(pk, h ^ bytes32(uint256(1) << 255), sig), BAD);
        _rejects(address(falconP), _input(pk, bytes32(0), sig), BAD);
        // signature: salt, s2 (low field, high field) flipped
        _rejects(address(falconP), _input(pk, h, _flip(sig, 0)), BAD);
        _rejects(address(falconP), _input(pk, h, _flip(sig, 39)), BAD);
        _rejects(address(falconP), _input(pk, h, _flip(sig, 40 + 31)), BAD);
        _rejects(address(falconP), _input(pk, h, _flip(sig, 2087)), BAD);
        // s2 field >= q, key field >= q
        bytes memory big = bytes.concat(sig);
        big[40] = 0xff;
        big[41] = 0xff;
        _rejects(address(falconP), _input(pk, h, big), BAD);
        bytes memory bigk = bytes.concat(pk);
        bigk[0] = 0xff;
        bigk[1] = 0xff;
        _rejects(address(falconP), _input(bigk, h, sig), BAD);
        // all-zero signature
        _rejects(address(falconP), _input(pk, h, new bytes(2088)), BAD);
        // lengths: one byte short, one byte more, nothing, claim only
        bytes4 LEN = ZKNOX_falcon1024_proof.BadProofLength.selector;
        _rejects(address(falconP), abi.encodePacked(hex"2020", keccak256(pk), h, pk, _cut(sig, 1)), LEN);
        _rejects(address(falconP), bytes.concat(good, hex"00"), LEN);
        _rejects(address(falconP), "", LEN);
        _rejects(address(falconP), abi.encodePacked(hex"2020", keccak256(pk), h), LEN);
        // value is refused (never sent by a PROOF frame anyway)
        vm.deal(address(this), 1);
        (bool ok,) = address(falconP).call{value: 1}(good);
        assertFalse(ok);
    }

    function _word(bytes memory b, uint256 off) internal pure returns (bytes32 w) {
        assembly {
            w := mload(add(add(b, 32), off))
        }
    }

    function _slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory c) {
        c = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            c[i] = b[from + i];
        }
    }

    function _cut(bytes memory b, uint256 n) internal pure returns (bytes memory c) {
        c = new bytes(b.length - n);
        for (uint256 i = 0; i < c.length; i++) {
            c[i] = b[i];
        }
    }

    // ---- ML-DSA-65 --------------------------------------------------------------------------------------------------

    function _ecml(uint256 i) internal view returns (bytes memory pk, bytes32 h, bytes memory sig, string memory flow) {
        string memory json = vm.readFile("test/vectors/ecml_device_vectors.json");
        string memory p = string.concat(".vectors[", vm.toString(i), "].");
        flow = vm.parseJsonString(json, string.concat(p, "flow"));
        h = vm.parseJsonBytes32(json, string.concat(p, "hash"));
        pk = vm.parseJsonBytes(json, string.concat(p, "blob"));
        sig = vm.parseJsonBytes(json, string.concat(p, "sig"));
    }

    /// the Ledger ECML-Signer signatures (speculos, HYBRID_SIGN_HASH and SIGN_TX_MLDSA), as PROOF input
    function test_mldsa_proof_ledger_ecml_vectors() public {
        for (uint256 i = 0; i < 3; i++) {
            (bytes memory pk, bytes32 h, bytes memory sig, string memory flow) = _ecml(i);
            bytes memory data = _input(pk, h, sig);
            assertEq(data.length, 41487);
            uint256 g = _accepts(address(mldsaP), data);
            console.log(flow, "mldsa65 PROOF verifier, execution gas:", g);
        }
    }

    function test_mldsa_proof_relay_vector() public {
        string memory json = vm.readFile("test/vectors/relay_vectors.json");
        bytes32 digest = vm.parseJsonBytes32(json, ".digest");
        bytes memory pk = vm.parseJsonBytes(json, ".mldsa65.verifierPk");
        bytes memory sig = vm.parseJsonBytes(json, ".mldsa65.verifierSig");
        _accepts(address(mldsaP), _input(pk, digest, sig));
        _rejects(address(mldsaP), _input(pk, digest ^ bytes32(uint256(1)), sig), 0);
    }

    function test_mldsa_proof_sdk_cross_vectors() public {
        string memory json = vm.readFile("../sdk/vectors/cross_vectors.json");
        uint256 n;
        for (uint256 k = 0; k < 3; k++) {
            string memory p = string.concat(".mldsa65[", vm.toString(k), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".verifierPk"));
            assertEq(keccak256(pk), vm.parseJsonBytes32(json, string.concat(p, ".pkHash")));
            for (uint256 s = 0; vm.keyExistsJson(json, string.concat(p, ".signatures[", vm.toString(s), "]")); s++) {
                string memory q = string.concat(p, ".signatures[", vm.toString(s), "]");
                bytes32 h = vm.parseJsonBytes32(json, string.concat(q, ".hash"));
                bytes memory sig = vm.parseJsonBytes(json, string.concat(q, ".verifierSig"));
                _accepts(address(mldsaP), _input(pk, h, sig));
                n++;
            }
        }
        assertEq(n, 6);
    }

    function test_mldsa_proof_rejects() public {
        (bytes memory pk, bytes32 h, bytes memory sig,) = _ecml(0);
        bytes memory good = _input(pk, h, sig);
        _accepts(address(mldsaP), good);
        bytes4 BAD = ZKNOX_dilithium65_proof.InvalidSignature.selector;

        // key
        _rejects(address(mldsaP), _flip(good, 2), ZKNOX_dilithium65_proof.KeyMismatch.selector);
        _rejects(address(mldsaP), _flip(good, 0), ZKNOX_dilithium65_proof.BadProofLength.selector); // claim lengths
        _rejects(address(mldsaP), _flip(good, 1), ZKNOX_dilithium65_proof.BadProofLength.selector);
        _rejects(address(mldsaP), _flip(good, 33), ZKNOX_dilithium65_proof.KeyMismatch.selector);
        (bytes memory pk1, bytes32 h1, bytes memory sig1,) = _ecml(1);
        // the key of another verifierPk (the relay vector's noble key)
        bytes memory pkR = vm.parseJsonBytes(vm.readFile("test/vectors/relay_vectors.json"), ".mldsa65.verifierPk");
        assertTrue(keccak256(pkR) != keccak256(pk));
        _rejects(address(mldsaP), abi.encodePacked(hex"2020", keccak256(pkR), h, pk, sig), ZKNOX_dilithium65_proof.KeyMismatch.selector);
        // that key with its own verifierPk: valid key binding, wrong key for the signature
        _rejects(address(mldsaP), _input(pkR, h, sig), BAD);
        // verifierPk altered (key recomputed): t1 / A / tr bytes
        _rejects(address(mldsaP), _input(_flip(pk, 38112 - 1), h, sig), 0);
        _rejects(address(mldsaP), _input(_flip(pk, 38112 - 64), h, sig), 0);
        _rejects(address(mldsaP), _input(_flip(pk, 5000), h, sig), 0);
        // msg: other hash, the hash of another device vector, zero
        _rejects(address(mldsaP), _input(pk, h ^ bytes32(uint256(1)), sig), BAD);
        if (h1 != h) _rejects(address(mldsaP), _input(pk, h1, sig), BAD);
        _rejects(address(mldsaP), _input(pk, bytes32(0), sig), BAD);
        // signature: c~, z, h flipped; another signature of the same key
        _rejects(address(mldsaP), _input(pk, h, _flip(sig, 0)), BAD);
        _rejects(address(mldsaP), _input(pk, h, _flip(sig, 47)), BAD);
        _rejects(address(mldsaP), _input(pk, h, _flip(sig, 1000)), BAD);
        _rejects(address(mldsaP), _input(pk, h, _flip(sig, 3300)), BAD);
        _rejects(address(mldsaP), _input(pk, h, _flip(sig, 3308)), BAD);
        if (keccak256(pk1) == keccak256(pk)) _rejects(address(mldsaP), _input(pk, h, sig1), BAD);
        _rejects(address(mldsaP), _input(pk, h, new bytes(3309)), BAD);
        // lengths
        bytes4 LEN = ZKNOX_dilithium65_proof.BadProofLength.selector;
        _rejects(address(mldsaP), abi.encodePacked(hex"2020", keccak256(pk), h, pk, _cut(sig, 1)), LEN);
        _rejects(address(mldsaP), bytes.concat(good, hex"00"), LEN);
        _rejects(address(mldsaP), "", LEN);
        _rejects(address(mldsaP), abi.encodePacked(hex"2020", keccak256(pk), h), LEN);
        // a Falcon proof sent to the ML-DSA verifier and the reverse
        string memory fj = vm.readFile("test/vectors/falcon7913_vectors.json");
        bytes memory fpk = vm.parseJsonBytes(fj, ".vectors[0].verifierPk");
        bytes memory fdata =
            _input(fpk, vm.parseJsonBytes32(fj, ".vectors[0].hash"), vm.parseJsonBytes(fj, ".vectors[0].verifierSig"));
        _rejects(address(mldsaP), fdata, LEN);
        _rejects(address(falconP), good, ZKNOX_falcon1024_proof.BadProofLength.selector);
    }

    // ---- pure context: opcodes, code size, memory region --------------------------------------------------------

    /// Instructions allowed in the EIP-8141 pure context that solc can emit. Everything else is refused, in
    /// particular ADDRESS..CALLER (0x30-0x33), GASPRICE..EXTCODECOPY (0x3a-0x3c), EXTCODEHASH (0x3f),
    /// BLOCKHASH..SLOTNUM (0x40-0x4b), SLOAD/SSTORE/TLOAD/TSTORE, LOG*, CREATE*, CALL, CALLCODE, DELEGATECALL,
    /// STATICCALL (no precompile is needed, so none at all), SELFDESTRUCT and 0xa7 / 0xaa / 0xb0-0xb4.
    function _allowed(uint8 op) internal pure returns (bool) {
        if (op <= 0x0b) return true; // STOP .. SIGNEXTEND
        if (op >= 0x10 && op <= 0x1d) return true; // LT .. SAR
        if (op == 0x20) return true; // KECCAK256
        if (op >= 0x34 && op <= 0x39) return true; // CALLVALUE, CALLDATALOAD/SIZE/COPY, CODESIZE, CODECOPY
        if (op == 0x3d || op == 0x3e) return true; // RETURNDATASIZE / RETURNDATACOPY
        if (op >= 0x50 && op <= 0x53) return true; // POP, MLOAD, MSTORE, MSTORE8
        if (op >= 0x56 && op <= 0x5b) return true; // JUMP, JUMPI, PC, MSIZE, GAS, JUMPDEST
        if (op >= 0x5e && op <= 0x9f) return true; // MCOPY, PUSH0..PUSH32, DUP, SWAP
        if (op == 0xf3 || op == 0xfd || op == 0xfe) return true; // RETURN, REVERT, INVALID
        return false;
    }

    /// walks the runtime as the EVM decodes it (PUSH data skipped) up to the CBOR metadata, whose length is in
    /// the last two bytes; returns a 256-bit set of the opcodes seen
    function _scan(bytes memory code) internal pure returns (uint256 seen, uint256 bad, uint256 firstBadAt) {
        uint256 meta = (uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]);
        uint256 end = code.length - 2 - meta;
        firstBadAt = type(uint256).max;
        for (uint256 i = 0; i < end; i++) {
            uint8 op = uint8(code[i]);
            seen |= 1 << op;
            if (!_allowed(op)) {
                bad |= 1 << op;
                if (firstBadAt == type(uint256).max) firstBadAt = i;
            }
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    function _checkPure(address v, string memory name) internal view {
        bytes memory code = v.code;
        // the metadata is the solc CBOR map (a2 64 'ipfs' ... 64 'solc' 43 <version>)
        uint256 meta = (uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]);
        assertEq(uint8(code[code.length - 2 - meta]), 0xa2, "metadata");
        (uint256 seen, uint256 bad, uint256 at) = _scan(code);
        if (bad != 0) console.log(name, "forbidden opcode at", at);
        assertEq(bad, 0, name);
        // sanity: the scan sees the instructions it should
        assertTrue(seen & (1 << 0x20) != 0); // KECCAK256
        assertTrue(seen & (1 << 0x37) != 0); // CALLDATACOPY
        assertTrue(seen & (1 << 0xfd) != 0); // REVERT
        console.log(name, "runtime bytes:", code.length);
    }

    function test_pure_context_opcodes() public view {
        _checkPure(address(falconP), "ZKNOX_falcon1024_proof");
        _checkPure(address(mldsaP), "ZKNOX_dilithium65_proof");
    }

    /// the scanner itself catches the instructions of the helper-based verifiers (STATICCALL, EXTCODEHASH)
    function test_scanner_catches_helper_verifiers() public view {
        (, uint256 bad,) = _scan(address(falconH).code);
        assertTrue(bad & (1 << 0xfa) != 0, "STATICCALL");
        assertTrue(bad & (1 << 0x3f) != 0, "EXTCODEHASH");
        (, bad,) = _scan(address(mldsaH).code);
        assertTrue(bad & (1 << 0xfa) != 0, "STATICCALL");
        // and nothing hides in PUSH data: a PUSH1 0x54 is not an SLOAD
        (, bad,) = _scan(hex"6054600055fe0000");
        // 60 54 | 60 00 | 55 (SSTORE, refused) | fe | metadata of length 0
        assertTrue(bad & (1 << 0x55) != 0);
        assertTrue(bad & (1 << 0x54) == 0);
    }

    function test_code_size() public view {
        uint256 f = address(falconP).code.length;
        uint256 m = address(mldsaP).code.length;
        console.log("ZKNOX_falcon1024_proof runtime:", f);
        console.log("ZKNOX_dilithium65_proof runtime:", m);
        // EIP-170 (24,576): the limit before Amsterdam; hegota-devnet-0 runs EIP-7954 (65,536), see README
        assertLe(f, EIP170);
        assertLe(m, EIP170);
        assertLe(f, EIP7954);
    }

    /// no constructor argument, no immutable: the runtime is fixed, so its codehash can be pinned
    function test_runtime_is_fixed() public {
        assertEq(address(new ZKNOX_falcon1024_proof()).codehash, address(falconP).codehash);
        assertEq(address(new ZKNOX_dilithium65_proof()).codehash, address(mldsaP).codehash);
        console.log("falcon1024_proof codehash:");
        console.logBytes32(address(falconP).codehash);
        console.log("dilithium65_proof codehash:");
        console.logBytes32(address(mldsaP).codehash);
    }

    function test_memory_region_guard() public {
        vm.expectRevert(KeccakF1600RegionTaken.selector);
        core.lateReserve();
    }

    // ---- gas: PROOF verifier against the helper-based verifiers ------------------------------------------------

    function test_gas_comparison() public {
        string memory json = vm.readFile("test/vectors/falcon7913_vectors.json");
        uint256 fMin = type(uint256).max;
        uint256 fMax;
        uint256 hMin = type(uint256).max;
        uint256 hMax;
        for (uint256 i = 0; i < 6; i++) {
            string memory p = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(p, ".verifierPk"));
            bytes32 h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".verifierSig"));
            uint256 g = _accepts(address(falconP), _input(pk, h, sig));
            if (g < fMin) fMin = g;
            if (g > fMax) fMax = g;
            assertEq(falcon7913.verify(pk, h, sig), bytes4(0x024ad318));
            uint256 gw = vm.lastCallGas().gasTotalUsed;
            // the vendored verifier itself (no ERC-7913 wrapper)
            uint256[] memory s2 = new uint256[](64);
            uint256[] memory ntth = new uint256[](64);
            for (uint256 k = 0; k < 64; k++) {
                s2[k] = uint256(_word(sig, 40 + 32 * k));
                ntth[k] = uint256(_word(pk, 32 * k));
            }
            assertTrue(falconH.verify(abi.encodePacked(h), _slice(sig, 0, 40), s2, ntth));
            uint256 gh = vm.lastCallGas().gasTotalUsed;
            if (gh < hMin) hMin = gh;
            if (gh > hMax) hMax = gh;
            if (i == 0) console.log("falcon1024 ERC-7913 wrapper + helper verifier:", gw);
        }
        console.log("falcon1024 PROOF  min/max:", fMin, fMax);
        console.log("falcon1024 ZKNOX_falcon1024+helper min/max:", hMin, hMax);

        uint256 mMin = type(uint256).max;
        uint256 mMax;
        uint256 mhMin = type(uint256).max;
        uint256 mhMax;
        for (uint256 i = 0; i < 3; i++) {
            (bytes memory pk, bytes32 h, bytes memory sig,) = _ecml(i);
            uint256 g = _accepts(address(mldsaP), _input(pk, h, sig));
            if (g < mMin) mMin = g;
            if (g > mMax) mMax = g;
            assertEq(mldsaH.verify(pk, h, sig), bytes4(0x024ad318));
            uint256 gh = vm.lastCallGas().gasTotalUsed;
            if (gh < mhMin) mhMin = gh;
            if (gh > mhMax) mhMax = gh;
        }
        console.log("mldsa65 PROOF  min/max:", mMin, mMax);
        console.log("mldsa65 helper min/max:", mhMin, mhMax);
    }

    function test_gas_measure_crosscheck() public {
        // cross-check of vm.lastCallGas (the callee's execution) with gasleft() around the call, which adds the
        // CALL itself: the cold account access (2,600, which a PROOF frame also pays at entry) and the memory of
        // the calldata in this test contract
        (bytes memory pk0, bytes32 h0, bytes memory sig0,) = _ecml(0);
        bytes memory d0 = _input(pk0, h0, sig0);
        // first access to mldsaP in this test (deployed in setUp): cold
        uint256 before = gasleft();
        (bool ok0,) = address(mldsaP).call(d0);
        uint256 outer = before - gasleft();
        assertTrue(ok0);
        uint256 inner = vm.lastCallGas().gasTotalUsed;
        console.log("mldsa65 PROOF: lastCallGas / gasleft around a cold CALL:", inner, outer);
        assertGt(outer, inner + 2600);
        assertLt(outer, inner + 2600 + 20000);
    }
}
