// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {ZKNOX_falcon1024} from "../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium/ZKNOX_dilithium65.sol";
import {ZKNOX_falcon1024_7913} from "../src/ZKNOX_falcon1024_7913.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_falcon1024_proof} from "../src/proof/ZKNOX_falcon1024_proof.sol";
import {ZKNOX_dilithium65_proof} from "../src/proof/ZKNOX_dilithium65_proof.sol";

/// Deploys, in order (plain CREATE from the PRIVATE_KEY account):
///   1. Keccak-f[1600] helper of ETHFALCON   (test/vectors/f1600_zknox.hex, codehash 0x00f497d8…)
///   2. ZKNOX_falcon1024(helper 1)
///   3. ZKNOX_falcon1024_7913(2)               ERC-7913 verifier, Falcon-1024
///   4. Keccak-f[1600] helper of ETHDILITHIUM (test/vectors/f1600_170.hex, codehash 0xc81c3252…)
///   5. ZKNOX_dilithium65(helper 4)           ERC-7913 verifier, ML-DSA-65
///   6. PQFrameOps                            EIP-8141 / EIP-7851 instructions (113 bytes, codehash 0xe1b651ca…)
///   7. PQAccount(6, 0, 0, 0, 0)              implementation: the EIP-7702 delegate
///   8. ZKNOX_falcon1024_proof                EIP-8141 PROOF-frame verifier, Falcon-1024 (no helper, pure context)
///   9. ZKNOX_dilithium65_proof               EIP-8141 PROOF-frame verifier, ML-DSA-65 (no helper, pure context)
/// and writes the addresses (and the codehashes of 8 and 9) to deployments/<chainid>.json.
///
///   forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow
contract Deploy is Script {
    bytes32 constant F1600_ZKNOX_CODEHASH = 0x00f497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab;
    bytes32 constant F1600_170_CODEHASH = 0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b;

    function _raw(string memory path) internal view returns (bytes memory init) {
        bytes memory rt = vm.parseBytes(string.concat("0x", vm.readFile(path)));
        init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
    }

    function _create(bytes memory init) internal returns (address a) {
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "CREATE failed");
    }

    function run() external {
        bytes memory falconHelperInit = _raw("test/vectors/f1600_zknox.hex");
        bytes memory dilithiumHelperInit = _raw("test/vectors/f1600_170.hex");

        vm.startBroadcast();
        address falconHelper = _create(falconHelperInit);
        require(falconHelper.codehash == F1600_ZKNOX_CODEHASH, "falcon helper codehash");
        ZKNOX_falcon1024 falcon = new ZKNOX_falcon1024(falconHelper);
        ZKNOX_falcon1024_7913 falcon7913 = new ZKNOX_falcon1024_7913(falcon);

        address dilithiumHelper = _create(dilithiumHelperInit);
        require(dilithiumHelper.codehash == F1600_170_CODEHASH, "dilithium helper codehash");
        ZKNOX_dilithium65 mldsa65 = new ZKNOX_dilithium65(dilithiumHelper);

        address frameOps = _create(PQFrameOpsCode.initCode());
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frame ops codehash");
        PQAccount implementation = new PQAccount(frameOps, 0, bytes32(0), address(0), address(0));

        // PROOF-frame verifiers: ordinary contracts (never an EIP-7702 delegation), no constructor argument
        ZKNOX_falcon1024_proof falconProof = new ZKNOX_falcon1024_proof();
        ZKNOX_dilithium65_proof mldsaProof = new ZKNOX_dilithium65_proof();
        vm.stopBroadcast();
        require(address(falconProof).code.length > 0 && address(mldsaProof).code.length > 0, "proof verifiers");

        console.log("chain id                   ", block.chainid);
        console.log("F1600 helper (falcon)      ", falconHelper);
        console.log("ZKNOX_falcon1024           ", address(falcon));
        console.log("ZKNOX_falcon1024_7913      ", address(falcon7913));
        console.log("F1600 helper (dilithium)   ", dilithiumHelper);
        console.log("ZKNOX_dilithium65          ", address(mldsa65));
        console.log("PQFrameOps                 ", frameOps);
        console.log("PQAccount (implementation) ", address(implementation));
        console.log("ZKNOX_falcon1024_proof     ", address(falconProof));
        console.log("ZKNOX_dilithium65_proof    ", address(mldsaProof));

        string memory o = "deploy";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "f1600HelperFalcon", falconHelper);
        vm.serializeAddress(o, "falcon1024", address(falcon));
        vm.serializeAddress(o, "falcon1024_7913", address(falcon7913));
        vm.serializeAddress(o, "f1600HelperDilithium", dilithiumHelper);
        vm.serializeAddress(o, "mldsa65", address(mldsa65));
        vm.serializeAddress(o, "frameOps", frameOps);
        vm.serializeAddress(o, "pqAccountImplementation", address(implementation));
        vm.serializeAddress(o, "falcon1024Proof", address(falconProof));
        vm.serializeBytes32(o, "falcon1024ProofCodehash", address(falconProof).codehash);
        vm.serializeAddress(o, "mldsa65Proof", address(mldsaProof));
        string memory json = vm.serializeBytes32(o, "mldsa65ProofCodehash", address(mldsaProof).codehash);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".json"));
    }
}
