// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_hss_7913} from "../src/hss/ZKNOX_hss_7913.sol";

/// Incremental deployment of HSS (scheme 4) on a chain that already has the V2 deployment (Deploy.s.sol or
/// DeploySponsored.s.sol). Deploys:
///   1. ZKNOX_hss_7913                                  ERC-7913 HSS verifier (relay verifier; no PROOF verifier)
///   2. PQAccount(frameOpsV2, 0, 0, 0, 0)               implementation V3 (accepts schemes 1 to 4), ONLY if the key
///                                                      `pqAccountImplementationV3` is absent (DeployShrincs.s.sol
///                                                      deploys the same code under the same key)
/// Adds `hss_7913` (and `pqAccountImplementationV3`) to deployments/<chainid>.json and keeps every other key.
/// Refuses to run if `hss_7913` is already there (FORCE=1 to deploy a new verifier anyway).
///
///   forge script script/DeployHss.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation
contract DeployHss is Tagged {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        if (!vm.envOr("FORCE", false)) {
            require(!vm.keyExistsJson(json, ".hss_7913"), "hss_7913 already deployed (FORCE=1 to redeploy)");
        }
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code on this chain");
        bool needImpl = !vm.keyExistsJson(json, ".pqAccountImplementationV3");
        if (!needImpl) {
            address impl = vm.parseJsonAddress(json, ".pqAccountImplementationV3");
            require(impl.code.length > 0, "pqAccountImplementationV3: no code on this chain");
        }

        vm.startBroadcast();
        ZKNOX_hss_7913 hss = ZKNOX_hss_7913(_create(type(ZKNOX_hss_7913).creationCode));
        address impl3 = needImpl ? address(PQAccount(payable(_create(abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0))))))) : address(0);
        vm.stopBroadcast();

        console.log("chain id                      ", block.chainid);
        console.log("ZKNOX_hss_7913                ", address(hss));
        if (needImpl) console.log("PQAccount implementation V3   ", impl3);
        else console.log("PQAccount implementation V3   (kept)", vm.parseJsonAddress(json, ".pqAccountImplementationV3"));

        string memory o = "deploy";
        vm.serializeJson(o, json); // every existing key, unchanged
        if (needImpl) vm.serializeAddress(o, "pqAccountImplementationV3", impl3);
        string memory out = vm.serializeAddress(o, "hss_7913", address(hss));
        vm.writeJson(out, path);
    }
}
