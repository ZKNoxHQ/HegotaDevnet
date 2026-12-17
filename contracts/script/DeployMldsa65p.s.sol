// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_dilithium65_stored_7913} from "../src/mldsa65p/ZKNOX_dilithium65_stored_7913.sol";
import {KeyDataFactory} from "../src/mldsa65p/KeyDataFactory.sol";

/// Incremental deployment of ML-DSA-65p (scheme 5: ML-DSA-65, expanded key stored on chain) on a chain that
/// already has `mldsa65` (Deploy.s.sol) and `frameOpsV2` (DeploySponsored.s.sol). Deploys:
///   1. ZKNOX_dilithium65_stored_7913(mldsa65)    -> `mldsa65p_7913`   ERC-7913 verifier (no PROOF verifier)
///   2. KeyDataFactory                            -> `keyDataFactory`  CREATE2 deposit of the key chunks
///   3. PQAccount(frameOpsV2, 0, 0, 0, 0)         -> `pqAccountImplementationV4` (accepts schemes 1 to 5),
///      only if that key is absent
/// Keeps every other key of deployments/<chainid>.json. FORCE=1 redeploys 1 and 2.
///
///   forge script script/DeployMldsa65p.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation
contract DeployMldsa65p is Tagged {
    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        string memory json = vm.readFile(path);
        bool force = vm.envOr("FORCE", false);
        require(vm.keyExistsJson(json, ".mldsa65"), "mldsa65 missing: run script/Deploy.s.sol first");
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address inner = vm.parseJsonAddress(json, ".mldsa65");
        require(inner.code.length > 0, "mldsa65: no code on this chain");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code on this chain");

        bool newVerifier = force || !vm.keyExistsJson(json, ".mldsa65p_7913");
        bool newFactory = force || !vm.keyExistsJson(json, ".keyDataFactory");
        bool newImpl = !vm.keyExistsJson(json, ".pqAccountImplementationV4");
        if (!newVerifier) require(vm.parseJsonAddress(json, ".mldsa65p_7913").code.length > 0, "mldsa65p_7913: no code (FORCE=1)");
        if (!newFactory) require(vm.parseJsonAddress(json, ".keyDataFactory").code.length > 0, "keyDataFactory: no code (FORCE=1)");
        if (!newImpl) {
            address impl = vm.parseJsonAddress(json, ".pqAccountImplementationV4");
            require(impl.code.length > 0, "pqAccountImplementationV4: no code on this chain");
            require(PQAccount(payable(impl)).SCHEME_MLDSA65P() == 5, "implementation V4 does not know scheme 5");
        }

        vm.startBroadcast();
        address v = newVerifier ? address(ZKNOX_dilithium65_stored_7913(_create(abi.encodePacked(type(ZKNOX_dilithium65_stored_7913).creationCode, abi.encode(inner))))) : vm.parseJsonAddress(json, ".mldsa65p_7913");
        address f = newFactory ? address(KeyDataFactory(_create(type(KeyDataFactory).creationCode))) : vm.parseJsonAddress(json, ".keyDataFactory");
        address impl4 = newImpl
            ? address(PQAccount(payable(_create(abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0)))))))
            : vm.parseJsonAddress(json, ".pqAccountImplementationV4");
        vm.stopBroadcast();

        console.log("chain id                          ", block.chainid);
        console.log(newVerifier ? "mldsa65p_7913 (new)               " : "mldsa65p_7913 (kept)              ", v);
        console.log(newFactory ? "keyDataFactory (new)              " : "keyDataFactory (kept)             ", f);
        console.log(newImpl ? "PQAccount implementation V4 (new) " : "PQAccount implementation V4 (kept)", impl4);

        string memory o = "deploy";
        vm.serializeJson(o, json); // every existing key, unchanged
        vm.serializeAddress(o, "mldsa65p_7913", v);
        vm.serializeAddress(o, "keyDataFactory", f);
        string memory out = vm.serializeAddress(o, "pqAccountImplementationV4", impl4);
        vm.writeJson(out, path);
    }
}
