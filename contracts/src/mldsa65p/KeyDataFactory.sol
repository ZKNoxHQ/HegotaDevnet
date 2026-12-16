// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title KeyDataFactory
/// @notice Deposits immutable data contracts (SSTORE2 layout: runtime = 0x00 || data) with CREATE2, salt 0: the
///         address depends on the data only, so a key deposited once is found again (and never paid twice).
///         Used for the ML-DSA-65p keys (scheme 5): 38,112 bytes in 1 to 8 chunks.
contract KeyDataFactory {
    event Deposited(address indexed at, uint256 size);

    error Empty();
    error CreateFailed();

    /// @notice creation code: PUSH2 size+1, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN, 0x00 || data
    function initcode(bytes memory data) public pure returns (bytes memory) {
        return abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
    }

    function addressOf(bytes calldata data) external view returns (address) {
        return _predict(keccak256(initcode(data)));
    }

    /// @notice deposits `data` (or returns the existing contract)
    function deposit(bytes calldata data) external returns (address at) {
        if (data.length == 0 || data.length > 0xfffe) revert Empty();
        bytes memory code = initcode(data);
        at = _predict(keccak256(code));
        if (at.code.length != 0) return at;
        assembly ("memory-safe") {
            at := create2(0, add(code, 0x20), mload(code), 0)
        }
        if (at == address(0)) revert CreateFailed();
        emit Deposited(at, data.length);
    }

    function _predict(bytes32 h) internal view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), h)))));
    }
}
