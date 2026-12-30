// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Runtime of yul/PQFrameOps.yul (stock solc 0.8.30, `--strict-assembly --optimize`), the
///         module that holds the EIP-8141 / EIP-7851 instructions PQAccount delegatecalls. test/FrameOps.t.sol
///         checks these bytes and disassembles them; yul/check.sh recompiles the Yul source (stock solc and the
///         EIP-8141 fork) and compares.
/// @dev devnet-1 build (370 bytes): verifyAndApprove tests a 66-byte claim with HASCLAIM(verifier, offset, length)
///      (EIP-8141 at 19ca3abf). The devnet-0 build (350 bytes, codehash 0x1a774c4f…, HASCLAIM(verifier, key, msg) and
///      TXPARAM(0x08)) halts on devnet-1, and the reverse: one build per network.
library PQFrameOpsCode {
    bytes internal constant RUNTIME =
        hex"5f3560e01c806339780073146100c5578063aa120081146100ae5763a1b730e414610028575f80fd5b602436106100aa5760043560e01c600ab06002600682b3036100a557506009b0905f905f5b838110610067575050156100625760025f80aafe5b61015c565b60028082b31461007a575b60010161004d565b9150305f83b30361009f5780825fb160e01c0361009957600191610072565b50610145565b5061012e565b610117565b5f80fd5b602436106100aa576004356001600160a01b0316a7fe5b604436106100aa5761010160f51b5f90815260243560028190526022829052906042906004356001600160a01b0316b415610105576006600ab0b35f80aafe5b63a811c35560e01b5f5260045260245ffd5b63a1ae547f60e01b5f52600160045260245260445ffd5b63a1ae547f60e01b5f52600260045260245260445ffd5b63a1ae547f60e01b5f52600360045260245260445ffd5b63a1ae547f60e01b5f526004805260245260445ffd";
    bytes32 internal constant CODEHASH = 0x7e8dbe75374825c9c10037aa3cff0723f4e44546403d813b47fdb354b031a767;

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
