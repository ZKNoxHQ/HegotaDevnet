// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Vm} from "forge-std/Vm.sol";

/// Deploys a raw runtime (the Keccak-f[1600] helpers of test/vectors/*.hex) behind a 10-byte init code,
/// the same init code as ETHFALCON / ETHDILITHIUM tests and script/Deploy.s.sol.
library Deployers {
    bytes32 internal constant F1600_ZKNOX_CODEHASH = 0x00f497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab;
    bytes32 internal constant F1600_170_CODEHASH = 0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b;

    function runtime(Vm vm, string memory path) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.trim(vm.readFile(path))));
    }

    function initCode(bytes memory rt) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
    }

    function deployRaw(bytes memory rt) internal returns (address a) {
        bytes memory init = initCode(rt);
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "CREATE failed");
    }

    function falconHelper(Vm vm) internal returns (address h) {
        h = deployRaw(runtime(vm, "test/vectors/f1600_zknox.hex"));
        require(h.codehash == F1600_ZKNOX_CODEHASH, "f1600_zknox codehash");
    }

    function dilithiumHelper(Vm vm) internal returns (address h) {
        h = deployRaw(runtime(vm, "test/vectors/f1600_170.hex"));
        require(h.codehash == F1600_170_CODEHASH, "f1600_170 codehash");
    }

    // ---- ETHDILITHIUM main (src/vendor/ethdilithium-main) ----

    string internal constant MAIN = "src/vendor/ethdilithium-main/bin/";
    bytes32 internal constant F1600_V20_CODEHASH = 0xae0a741ae4e522baeb93134dfa0378854516e1b9e06f049761997f800becac11;

    function mldsaMainHelper(Vm vm) internal returns (address h) {
        h = deployRaw(runtime(vm, string.concat(MAIN, "f1600_65.hex")));
        require(h.codehash == F1600_V20_CODEHASH, "f1600_65 codehash");
    }

    /// four-way Keccak-f[1600] of ZKNOX_mldsa_wire4x, Osaka build (revm in forge has no EIP-8024)
    function keccak4x(Vm vm) internal returns (address h) {
        h = deployRaw(runtime(vm, string.concat(MAIN, "f1600x4.hex")));
        require(h.codehash == 0x0a5e0d3ef1ebbf9c75084d00da0f2c871c6150bc86f9ba66844b160427e511f3, "f1600x4 codehash");
    }

    // ---- hinted verifiers of ETHDILITHIUM main (src/vendor/ethdilithium-hinted) ----

    string internal constant HINTED = "src/vendor/ethdilithium-hinted/bin/";

    /// DFQ65X2H (Osaka) over its four-way SHAKE256 helper
    function dfq65x2h(Vm vm) internal returns (address a) {
        bytes memory init = runtime(vm, string.concat(HINTED, "hinted-helper65x.bin"));
        address helper;
        assembly {
            helper := create(0, add(init, 32), mload(init))
        }
        init = abi.encodePacked(runtime(vm, string.concat(HINTED, "DFQ65X2H.bin")), abi.encode(helper));
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "DFQ65X2H CREATE failed");
    }

    /// DFQ65X2 (Osaka): creation code || abi.encode(helper)
    function dfq65x2(Vm vm, address helper) internal returns (address a) {
        bytes memory init = abi.encodePacked(runtime(vm, string.concat(MAIN, "DFQ65X2.bin")), abi.encode(helper));
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "DFQ65X2 CREATE failed");
    }
}
