// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {ZKNOX_falcon1024} from "../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium-main/ZKNOX_dilithium65.sol";
import {ZKNOX_falcon1024_7913} from "../src/ZKNOX_falcon1024_7913.sol";
import {ZKNOX_hss_7913} from "../src/hss/ZKNOX_hss_7913.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_falcon1024_proof} from "../src/proof/ZKNOX_falcon1024_proof.sol";
import {ZKNOX_dilithium65_proof} from "../src/proof/ZKNOX_dilithium65_proof.sol";

/// Deploys, in order (plain CREATE from the PRIVATE_KEY account):
///   1. Keccak-f[1600] helper of ETHFALCON   (test/vectors/f1600_zknox.hex, codehash 0x00f497d8…)
///   2. ZKNOX_falcon1024(helper 1)
///   3. ZKNOX_falcon1024_7913(2)               ERC-7913 verifier, Falcon-1024
///   4. Keccak-f[1600] helper of ETHDILITHIUM (src/vendor/ethdilithium-main/bin/f1600_65.hex, V20, codehash 0xae0a741a…)
///   5. ZKNOX_dilithium65(helper 4)           ERC-7913 verifier, ML-DSA-65 (ETHDILITHIUM main, V22)
///   6. PQFrameOps (V2)                       EIP-8141 / EIP-7851 instructions (350 bytes, codehash 0x1a774c4f…)
///   7. PQAccount(6, 0, 0, 0, 0)              implementation (V2, with verifySponsored): the EIP-7702 delegate
///   8. ZKNOX_falcon1024_proof                EIP-8141 PROOF-frame verifier, Falcon-1024 (no helper, pure context)
///   9. ZKNOX_dilithium65_proof               EIP-8141 PROOF-frame verifier, ML-DSA-65 (no helper, pure context)
///  10. ZKNOX_hss_7913                        ERC-7913 verifier, HSS (scheme 4, SHA-256 precompile, no PROOF verifier)
/// and writes the addresses (and the codehashes of 8 and 9) to deployments/<chainid>.json. A full deployment is
/// V2: `frameOpsV2` / `pqAccountImplementationV2` are written too (same addresses as `frameOps` /
/// `pqAccountImplementation`; `pqAccountImplementationV3` too: the implementation accepts schemes 1 to 4), so that scripts that need V2 find it whichever way it was deployed. On a chain that
/// already has V1, use script/DeploySponsored.s.sol instead (deploys only 6 and 7).
///
/// Then script/DeployMldsaMain.s.sol: wire keys (scheme 1), compiled keys (scheme 5), PQAccount V7.
///
///   forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation
contract Deploy is Tagged {
    bytes32 constant F1600_ZKNOX_CODEHASH = 0x00f497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab;
    bytes32 constant F1600_V20_CODEHASH = 0xae0a741ae4e522baeb93134dfa0378854516e1b9e06f049761997f800becac11;

    function _raw(string memory path) internal view returns (bytes memory init) {
        bytes memory rt = vm.parseBytes(string.concat("0x", vm.readFile(path)));
        init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
    }


    function run() external {
        bytes memory falconHelperInit = _raw("test/vectors/f1600_zknox.hex");
        bytes memory dilithiumHelperInit = _raw("src/vendor/ethdilithium-main/bin/f1600_65.hex");

        vm.startBroadcast();
        address falconHelper = _create(falconHelperInit);
        require(falconHelper.codehash == F1600_ZKNOX_CODEHASH, "falcon helper codehash");
        ZKNOX_falcon1024 falcon = ZKNOX_falcon1024(_create(abi.encodePacked(type(ZKNOX_falcon1024).creationCode, abi.encode(falconHelper))));
        ZKNOX_falcon1024_7913 falcon7913 = ZKNOX_falcon1024_7913(_create(abi.encodePacked(type(ZKNOX_falcon1024_7913).creationCode, abi.encode(falcon))));

        address dilithiumHelper = _create(dilithiumHelperInit);
        require(dilithiumHelper.codehash == F1600_V20_CODEHASH, "dilithium helper codehash");
        vm.stopBroadcast();
        // ~77M gas on Hegota (three contracts): explicit gas limit, see Tagged.sol
        ZKNOX_dilithium65 mldsa65 =
            ZKNOX_dilithium65(_createBig(85_000_000, abi.encodePacked(type(ZKNOX_dilithium65).creationCode, abi.encode(dilithiumHelper))));
        vm.startBroadcast();

        address frameOps = _create(PQFrameOpsCode.initCode());
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frame ops codehash");
        PQAccount implementation = PQAccount(payable(_create(abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0))))));

        // PROOF-frame verifiers: ordinary contracts (never an EIP-7702 delegation), no constructor argument
        ZKNOX_falcon1024_proof falconProof = ZKNOX_falcon1024_proof(_create(type(ZKNOX_falcon1024_proof).creationCode));
        ZKNOX_dilithium65_proof mldsaProof = ZKNOX_dilithium65_proof(_create(type(ZKNOX_dilithium65_proof).creationCode));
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
        vm.serializeAddress(o, "frameOpsV2", frameOps);
        vm.serializeBytes32(o, "frameOpsV2Codehash", PQFrameOpsCode.CODEHASH);
        vm.serializeAddress(o, "pqAccountImplementationV2", address(implementation));
        vm.serializeAddress(o, "falcon1024Proof", address(falconProof));
        vm.serializeBytes32(o, "falcon1024ProofCodehash", address(falconProof).codehash);
        vm.serializeAddress(o, "mldsa65Proof", address(mldsaProof));
        string memory json = vm.serializeBytes32(o, "mldsa65ProofCodehash", address(mldsaProof).codehash);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".json"));
        _deployHss(string.concat("deployments/", vm.toString(block.chainid), ".json"));
    }

    /// 10. ZKNOX_hss_7913, in its own frame (stack depth of run()); `pqAccountImplementationV3` = the implementation,
    /// which accepts schemes 1 to 4.
    function _deployHss(string memory path) internal {
        vm.startBroadcast();
        ZKNOX_hss_7913 hss7913 = ZKNOX_hss_7913(_create(type(ZKNOX_hss_7913).creationCode));
        vm.stopBroadcast();
        console.log("ZKNOX_hss_7913             ", address(hss7913));
        string memory json = vm.readFile(path);
        string memory o = "deployHss";
        vm.serializeJson(o, json);
        // same code under every later key: the incremental scripts then deploy verifiers only
        address impl = vm.parseJsonAddress(json, ".pqAccountImplementation");
        string[5] memory versions = ["V3", "V4", "V5", "V6", "V7"];
        for (uint256 i = 0; i < versions.length; i++) {
            vm.serializeAddress(o, string.concat("pqAccountImplementation", versions[i]), impl);
        }
        vm.writeJson(vm.serializeAddress(o, "hss_7913", address(hss7913)), path);
    }
}
