// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";

/// ETHSHRINCS (scheme 6, SHRINCS with Keccak-256), incremental, on a chain that has `frameOpsV2`
/// (Deploy.s.sol or DeploySponsored.s.sol). Deploys:
///   1. ZKNOX_ethshrincs         ERC-7913 verifier (relay route, ERC-1271)          -> key `ethshrincs_7913`
///   2. ZKNOX_ethshrincs_proof   EIP-8141 PROOF-frame verifier (pure, no call at all) -> `ethshrincsProof`
///   3. PQAccount implementation V6 (schemes 1 to 6; V5 code otherwise)           -> `pqAccountImplementationV6`
/// Every e2e script and the front prefer V6 when it exists (and require it for ETHSHRINCS). Keeps every other key.
/// Refuses to run if `ethshrincs_7913` exists (FORCE=1 to deploy a new set anyway). The two verifiers are built
/// with the legacy pipeline (foundry.toml compilation_restrictions) and deployed from their artifacts.
///
///   forge build && forge script script/DeployEthShrincs.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY \
///     --broadcast --slow --skip-simulation
contract DeployEthShrincs is Script {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        bool force = vm.envOr("FORCE", false);
        if (!force) require(!vm.keyExistsJson(json, ".ethshrincs_7913"), "ETHSHRINCS already deployed (FORCE=1 to redeploy)");
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.code.length > 0 && frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code");
        bool newImpl = force || !vm.keyExistsJson(json, ".pqAccountImplementationV6");

        bytes memory v7913Code = vm.getCode("ZKNOX_ethshrincs.sol:ZKNOX_ethshrincs");
        bytes memory proofCode = vm.getCode("ZKNOX_ethshrincs_proof.sol:ZKNOX_ethshrincs_proof");

        vm.startBroadcast();
        address v7913 = _create(v7913Code);
        address proof = _create(proofCode);
        address impl = newImpl
            ? address(new PQAccount(frameOps, 0, bytes32(0), address(0), address(0)))
            : vm.parseJsonAddress(json, ".pqAccountImplementationV6");
        vm.stopBroadcast();
        require(impl.code.length > 0, "pqAccountImplementationV6: no code");
        require(PQAccount(payable(impl)).SCHEME_ETHSHRINCS() == 6, "implementation V6 does not know scheme 6");

        console.log("chain id                        ", block.chainid);
        console.log("ZKNOX_ethshrincs (ERC-7913)     ", v7913);
        console.log("ZKNOX_ethshrincs_proof (PROOF)  ", proof);
        console.log(newImpl ? "PQAccount implementation V6 (new)" : "PQAccount implementation V6 (kept)", impl);

        string memory o = "deploy";
        vm.serializeJson(o, json);
        vm.serializeAddress(o, "ethshrincs_7913", v7913);
        vm.serializeAddress(o, "ethshrincsProof", proof);
        vm.writeJson(vm.serializeAddress(o, "pqAccountImplementationV6", impl), path);
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0) && a.code.length > 0, "create failed");
    }
}
