// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script} from "forge-std/Script.sol";

/// Creates a contract on behalf of the script. Only there so that the transaction is a CALL: forge keeps the gas limit
/// given to a call, while the gas of a creation always comes from eth_estimateGas, which many nodes cap at 50M gas
/// (--rpc.gascap), less than the largest verifiers cost under EIP-8037 (1,530 gas per byte of code).
contract BigCreate {
    event Created(address at);

    function create(bytes calldata init) external returns (address at) {
        bytes memory code = init;
        assembly ("memory-safe") {
            at := create(0, add(code, 0x20), mload(code))
        }
        require(at != address(0), "CREATE failed");
        emit Created(at);
    }
}

/// Every contract creation of the deploy scripts carries a tag at the END of its initcode (default
/// "ZKNOXHegotaPocv24", env DEPLOY_TAG; DEPLOY_TAG="" for none), visible in the transaction input on the explorer.
/// Safe: Solidity constructors decode their arguments from the bytes after the program and accept trailing bytes
/// (static argument types only here), the raw-code loaders (Keccak-f helpers, PQFrameOps) copy a fixed length,
/// and the runtime code, so every codehash, is unchanged. Only the initcode hash changes (CREATE addresses do not
/// depend on it).
abstract contract Tagged is Script {
    function deployTag() internal view returns (bytes memory) {
        return bytes(vm.envOr("DEPLOY_TAG", string("ZKNOXHegotaPocv24")));
    }

    function _create(bytes memory init) internal returns (address a) {
        return _createValue(0, init);
    }

    function _createValue(uint256 value, bytes memory init) internal returns (address a) {
        bytes memory code = abi.encodePacked(init, deployTag());
        assembly {
            a := create(value, add(code, 0x20), mload(code))
        }
        require(a != address(0) && a.code.length > 0, "CREATE failed");
    }

    BigCreate private _big;

    /// Same tag, explicit gas limit (see BigCreate). Broadcasts by itself: do not call vm.broadcast() before.
    function _createBig(uint256 gasLimit, bytes memory init) internal returns (address a) {
        if (address(_big) == address(0)) {
            vm.broadcast();
            _big = BigCreate(_create(type(BigCreate).creationCode));
        }
        bytes memory code = abi.encodePacked(init, deployTag());
        vm.broadcast();
        a = _big.create{gas: gasLimit}(code);
        require(a.code.length > 0, "CREATE failed");
    }
}
