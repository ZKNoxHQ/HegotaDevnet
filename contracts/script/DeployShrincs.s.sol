// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";

/// Incremental deployment of SHRINCS (scheme 3, ZKNoxHQ/ethshrincs) on a chain that already has the sponsored-route
/// deployment (script/Deploy.s.sol + script/DeploySponsored.s.sol, key `frameOpsV2`). Deploys:
///   1. ZKNOX_shrincs         the ethshrincs verifier, ERC-7913 (relay route, ERC-1271)   -> key `shrincs_7913`
///   2. ZKNOX_shrincs_proof   the EIP-8141 PROOF-frame verifier (pure context, SHA-256 precompile) -> `shrincsProof`
///   3. PQAccount implementation V3 (accepts scheme 3 and 4; same code as V2 otherwise), on frameOpsV2
///      -> `pqAccountImplementationV3`, only if that key is absent (the HSS deployment uses the same key and code)
/// Every existing key is kept. Refuses to run if `shrincs_7913` exists (FORCE=1 to deploy a new pair anyway).
/// The two SHRINCS contracts are built with the legacy pipeline (foundry.toml compilation_restrictions) and
/// deployed from their artifacts, so this script does not change how PQAccount is compiled.
///
///   forge build && forge script script/DeployShrincs.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY \
///     --broadcast --slow --skip-simulation
/// (--skip-simulation: the gas limit then comes from the node's eth_estimateGas, which applies EIP-8037.)
contract DeployShrincs is Script {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        if (!vm.envOr("FORCE", false)) {
            require(!vm.keyExistsJson(json, ".shrincs_7913"), "SHRINCS already deployed (FORCE=1 to redeploy)");
        }
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.code.length > 0 && frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code");
        bool newImpl = !vm.keyExistsJson(json, ".pqAccountImplementationV3");

        bytes memory v7913Code = vm.getCode("ZKNOX_shrincs.sol:ZKNOX_shrincs");
        bytes memory proofCode = vm.getCode("ZKNOX_shrincs_proof.sol:ZKNOX_shrincs_proof");

        vm.startBroadcast();
        address v7913 = _create(v7913Code);
        address proof = _create(proofCode);
        address impl = newImpl
            ? address(new PQAccount(frameOps, 0, bytes32(0), address(0), address(0)))
            : vm.parseJsonAddress(json, ".pqAccountImplementationV3");
        vm.stopBroadcast();
        require(impl.code.length > 0, "pqAccountImplementationV3: no code");
        require(PQAccount(payable(impl)).SCHEME_ETHSHRINCS() == 3, "implementation V3 does not know scheme 3");

        console.log("chain id                       ", block.chainid);
        console.log("ZKNOX_shrincs (ERC-7913)       ", v7913);
        console.log("ZKNOX_shrincs_proof (PROOF)    ", proof);
        console.log(newImpl ? "PQAccount implementation V3 (new)" : "PQAccount implementation V3 (kept)", impl);

        string memory o = "deploy";
        vm.serializeJson(o, json); // every existing key, unchanged
        vm.serializeAddress(o, "shrincs_7913", v7913);
        vm.serializeAddress(o, "shrincsProof", proof);
        string memory out = vm.serializeAddress(o, "pqAccountImplementationV3", impl);
        vm.writeJson(out, path);
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0) && a.code.length > 0, "create failed");
    }
}
