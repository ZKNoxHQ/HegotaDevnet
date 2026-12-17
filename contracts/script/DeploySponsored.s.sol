// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";

/// Incremental deployment for the sponsored 8141 route: deploys ONLY
///   1. PQFrameOps V2   (350 bytes, codehash 0x1a774c4f…: adds approveSponsoredExecution)
///   2. PQAccount(1, 0, 0, 0, 0)   implementation V2 (adds verifySponsored), the EIP-7702 delegate
/// and reuses everything else from deployments/<chainid>.json (Keccak-f helpers, ERC-7913 verifiers, PROOF verifiers),
/// whose code it checks on chain. Adds the keys `frameOpsV2`, `pqAccountImplementationV2`, `frameOpsV2Codehash`
/// and keeps every existing key (`frameOps` / `pqAccountImplementation` stay the V1 addresses).
/// Refuses to run if V2 keys are already there (FORCE=1 to deploy a new V2 pair anyway).
///
///   forge script script/DeploySponsored.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation
/// (--skip-simulation: the gas limit then comes from the node's eth_estimateGas, which applies EIP-8037.)
contract DeploySponsored is Tagged {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        if (!vm.envOr("FORCE", false)) {
            require(!vm.keyExistsJson(json, ".pqAccountImplementationV2"), "V2 already deployed (FORCE=1 to redeploy)");
        }
        // the verifiers this V2 implementation's accounts will point to must exist on this chain
        string[4] memory keys = ["mldsa65", "falcon1024_7913", "mldsa65Proof", "falcon1024Proof"];
        for (uint256 i = 0; i < keys.length; i++) {
            address a = vm.parseJsonAddress(json, string.concat(".", keys[i]));
            require(a.code.length > 0, string.concat(keys[i], ": no code on this chain"));
        }

        vm.startBroadcast();
        address frameOps = PQFrameOpsCode.deploy();
        PQAccount implementation = PQAccount(payable(_create(abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0))))));
        vm.stopBroadcast();
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frame ops codehash");

        console.log("chain id                      ", block.chainid);
        console.log("PQFrameOps V2                 ", frameOps);
        console.log("PQAccount implementation V2   ", address(implementation));

        string memory o = "deploy";
        vm.serializeJson(o, json); // every existing key, unchanged
        vm.serializeAddress(o, "frameOpsV2", frameOps);
        vm.serializeBytes32(o, "frameOpsV2Codehash", PQFrameOpsCode.CODEHASH);
        string memory out = vm.serializeAddress(o, "pqAccountImplementationV2", address(implementation));
        vm.writeJson(out, path);
    }
}
