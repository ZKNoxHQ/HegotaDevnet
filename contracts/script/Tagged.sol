// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script} from "forge-std/Script.sol";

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
}
