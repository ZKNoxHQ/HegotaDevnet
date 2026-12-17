// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";

/// Audit 2026-12-16: deploys the fixed PQAccount implementation (ERC-1271 over messageDigest, rotateKey,
/// PQFrameOps V2) -> `pqAccountImplementationV5`. The e2e scripts and the front prefer V6 (DeployEthShrincs.s.sol,
/// same code, also accepts scheme 6), then V5.
/// Accounts already delegated to V1..V4 keep the old code: re-delegate them (7702) or create new ones (8141).
/// Needs `frameOpsV2` (DeploySponsored.s.sol). Keeps every other key of deployments/<chainid>.json.
///
///   forge script script/DeployAccountV5.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation
contract DeployAccountV5 is Tagged {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code on this chain");
        if (vm.keyExistsJson(json, ".pqAccountImplementationV5") && !vm.envOr("FORCE", false)) {
            address old = vm.parseJsonAddress(json, ".pqAccountImplementationV5");
            if (old.code.length > 0) {
                console.log("PQAccount implementation V5 (kept)", old);
                return;
            }
        }

        vm.startBroadcast();
        address impl = address(PQAccount(payable(_create(abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0)))))));
        vm.stopBroadcast();
        console.log("chain id                         ", block.chainid);
        console.log("PQAccount implementation V5 (new)", impl);

        string memory o = "deploy";
        vm.serializeJson(o, json);
        vm.writeJson(vm.serializeAddress(o, "pqAccountImplementationV5", impl), path);
    }
}
