// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQAccount} from "../src/PQAccount.sol";

/// Optional: an account deployed as a contract (EIP-8141 sender), initialized by its constructor.
///   SCHEME=1|2 PK_HASH=0x… RELAY_VERIFIER=0x… PROOF_VERIFIER=0x… FRAME_OPS=0x… \
///   forge script script/DeployAccount.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast
/// PROOF_VERIFIER may be 0x0 until the PROOF frame verifier is chosen (verify() then reverts NoProofVerifier).
contract DeployAccount is Tagged {
    function run() external returns (PQAccount account) {
        uint8 scheme = uint8(vm.envUint("SCHEME"));
        bytes32 pkHash = vm.envBytes32("PK_HASH");
        address relay = vm.envAddress("RELAY_VERIFIER");
        address proof = vm.envOr("PROOF_VERIFIER", address(0));
        address ops = vm.envAddress("FRAME_OPS");
        uint256 fund = vm.envOr("FUND_WEI", uint256(0));
        vm.startBroadcast();
        account = PQAccount(payable(_createValue(fund, abi.encodePacked(type(PQAccount).creationCode, abi.encode(ops, scheme, pkHash, relay, proof)))));
        vm.stopBroadcast();
        console.log("PQAccount (deployed)", address(account));
    }
}
