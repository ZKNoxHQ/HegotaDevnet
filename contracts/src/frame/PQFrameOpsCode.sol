// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Runtime of yul/PQFrameOps.yul (stock solc 0.8.30, `--strict-assembly --optimize`), the
///         module that holds the EIP-8141 / EIP-7851 instructions PQAccount delegatecalls. test/FrameOps.t.sol
///         recompiles the Yul source and checks these bytes, then disassembles them.
library PQFrameOpsCode {
    bytes internal constant RUNTIME =
        hex"5f3560e01c8063397800731460355763aa12008114601b575f80fd5b602436106031576004356001600160a01b0316a7fe5b5f80fd5b604436106031576008b0806024356004356001600160a01b0316b415605f576006600ab0b35f80aafe5b63a811c35560e01b5f5260045260245ffd";
    bytes32 internal constant CODEHASH = 0xe1b651ca3469edab5529f41c3ba15f763b4354df3a98c19d50bea670edc749a8;

    /// @notice init code: copies RUNTIME (113 bytes) and returns it
    function initCode() internal pure returns (bytes memory) {
        return abi.encodePacked(hex"6071600a5f39" hex"60715ff3", RUNTIME);
    }

    function deploy() internal returns (address ops) {
        bytes memory init = initCode();
        assembly {
            ops := create(0, add(init, 32), mload(init))
        }
        require(ops != address(0) && ops.codehash == CODEHASH, "PQFrameOps: deploy failed");
    }
}
