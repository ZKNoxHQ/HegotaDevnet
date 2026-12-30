// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {IPQGasGate, PQGasGateCode} from "../src/frame/PQGasGateCode.sol";

/// hegota-devnet-1: deploys PQGasGate (yul/PQGasGate.yul) in front of `pqAccountImplementationV7` -> `pqGasGate`, the
/// delegate of the accounts that pay their own gas with a secp256k1 gas key on the public mempool.
/// Needs Deploy.s.sol first. Keeps every other key of deployments/<chainid>.json; FORCE=1 redeploys.
///
///   forge script script/DeployGasGate.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation
contract DeployGasGate is Tagged {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        address account = vm.parseJsonAddress(json, ".pqAccountImplementationV7");
        require(account.code.length > 0, "pqAccountImplementationV7: no code on this chain");
        if (vm.keyExistsJson(json, ".pqGasGate") && !vm.envOr("FORCE", false)) {
            address old = vm.parseJsonAddress(json, ".pqGasGate");
            if (old.code.length > 0 && IPQGasGate(old).pqAccount() == account) {
                console.log("PQGasGate (kept)", old);
                return;
            }
        }
        require(keccak256(PQGasGateCode.CREATION) == PQGasGateCode.CREATION_HASH, "PQGasGate: creation code");

        vm.startBroadcast();
        address gate = _create(PQGasGateCode.initCode(account));
        vm.stopBroadcast();
        require(IPQGasGate(gate).pqAccount() == account && IPQGasGate(gate).implementation() == gate, "PQGasGate: immutables");
        console.log("chain id         ", block.chainid);
        console.log("PQAccount        ", account);
        console.log("PQGasGate (new)  ", gate);

        string memory o = "deploy";
        vm.serializeJson(o, json);
        vm.writeJson(vm.serializeAddress(o, "pqGasGate", gate), path);
    }
}
