// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Runtime of yul/PQFrameOps.yul (stock solc 0.8.30, `--strict-assembly --optimize`), the
///         module that holds the EIP-8141 / EIP-7851 instructions PQAccount delegatecalls. test/FrameOps.t.sol
///         checks these bytes and disassembles them; yul/check.sh recompiles the Yul source (stock solc and the
///         EIP-8141 fork) and compares.
/// @dev V2 (350 bytes): verifyAndApprove, setSelfDelegate, approveSponsoredExecution. V1 (113 bytes, codehash
///      0xe1b651ca…, no approveSponsoredExecution) stays deployed under the key `frameOps` of deployments/<chainid>.json.
library PQFrameOpsCode {
    bytes internal constant RUNTIME =
        hex"5f3560e01c806339780073146100c5578063aa120081146100ae5763a1b730e414610028575f80fd5b602436106100aa5760043560e01c600ab06002600682b3036100a557506009b0905f905f5b838110610067575050156100625760025f80aafe5b610148565b60028082b31461007a575b60010161004d565b9150305f83b30361009f5780825fb160e01c0361009957600191610072565b50610131565b5061011a565b610103565b5f80fd5b602436106100aa576004356001600160a01b0316a7fe5b604436106100aa576008b0806024356004356001600160a01b0316b4156100f1576006600ab0b35f80aafe5b63a811c35560e01b5f5260045260245ffd5b63a1ae547f60e01b5f52600160045260245260445ffd5b63a1ae547f60e01b5f52600260045260245260445ffd5b63a1ae547f60e01b5f52600360045260245260445ffd5b63a1ae547f60e01b5f526004805260245260445ffd";
    bytes32 internal constant CODEHASH = 0x1a774c4f1a5c16fbfafc6fdfc4b9fb606004f8e62dd5a1aec5a80f4d70aabe3d;

    /// @notice init code (10 bytes): PUSH2 len, DUP1, PUSH1 0x0a, PUSH0, CODECOPY, PUSH0, RETURN, then RUNTIME
    function initCode() internal pure returns (bytes memory) {
        return abi.encodePacked(hex"61", uint16(RUNTIME.length), hex"80600a5f395ff3", RUNTIME);
    }

    function deploy() internal returns (address ops) {
        bytes memory init = initCode();
        assembly {
            ops := create(0, add(init, 32), mload(init))
        }
        require(ops != address(0) && ops.codehash == CODEHASH, "PQFrameOps: deploy failed");
    }
}
