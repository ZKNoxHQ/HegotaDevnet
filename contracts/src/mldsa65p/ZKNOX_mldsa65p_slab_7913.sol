// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7913SignatureVerifier} from "../IERC7913SignatureVerifier.sol";

/// @title ZKNOX_mldsa65p_slab_7913 ("ML-DSA-65p", scheme 5, key-specific layouts of ETHDILITHIUM main)
/// @notice ERC-7913 front end and key registry of the DFQ65 implementations (ETHDILITHIUM
///         bench/key-specific/slab and deep): the public key is COMPILED into executable contracts ("slabs"), two for
///         DFQ65G3 (Bogota profile: EIP-7954, EIP-8024), four for DFQ65X2 (Osaka). The implementation takes an empty
///         `pk` and reads the address of the root slab in storage slot 0 of the account it runs for. Here that
///         account is a per-key instance: a minimal proxy (EIP-1167 runtime) to the implementation whose slot 0 is
///         written by its init code and by nothing else.
///
///         ERC-7913 key = address of the root slab (20 bytes); the PQ account commits to it with keccak256, as for
///         any scheme.
///
///         Binding: slabs are created by `deployCode` with CREATE2 (salt 0, fixed init code), so an address fixes the
///         code. The root ends with the addresses of the other slabs and tr: its address fixes the whole compiled
///         key. The instance address is derived from the root and the implementation, so nobody can put another
///         instance behind a key. This contract does NOT check that a root is an honest compilation of a public key:
///         a garbage root only affects an account that commits to it. Whoever sets an account's pkHash compiles the
///         key and compares the addresses (frametx/src/keydata.ts does).
///
///         Not usable from a pure PROOF frame (calls and storage): relayed and sponsored 8141 routes only.
contract ZKNOX_mldsa65p_slab_7913 is IERC7913SignatureVerifier {
    /// @notice DFQ65G3 or DFQ65X2
    address public immutable implementation;

    uint256 internal constant SIG_BYTES = 3309;
    bytes4 internal constant FAIL = 0xffffffff;

    event CodeDeployed(address indexed at, uint256 size);
    event Registered(address indexed root, address instance);

    error NoCode();
    error BadSize();
    error CreateFailed();

    constructor(address implementation_) {
        if (implementation_.code.length == 0) revert NoCode();
        implementation = implementation_;
    }

    // ---- key installation (anyone, once per key) -----------------------------------------------------------------

    /// @notice Creates a contract whose runtime is exactly `code` (CREATE2, salt 0), or returns the existing one.
    function deployCode(bytes calldata code) external returns (address at) {
        if (code.length == 0 || code.length > 0xffff) revert BadSize();
        bytes memory init = _codeInit(code);
        at = _predict(keccak256(init));
        if (at.code.length != 0) return at;
        _create2(init);
        emit CodeDeployed(at, code.length);
    }

    /// @notice Address of `deployCode(code)`.
    function codeAddress(bytes calldata code) external view returns (address) {
        return _predict(keccak256(_codeInit(code)));
    }

    /// @notice Creates the instance of a root slab, or returns the existing one. The root must be deployed.
    function register(address root) external returns (address instance) {
        if (root.code.length == 0) revert NoCode();
        instance = instanceOf(root);
        if (instance.code.length != 0) return instance;
        _create2(_instanceInit(root));
        emit Registered(root, instance);
    }

    /// @notice Address of the instance of a root slab (deployed or not).
    function instanceOf(address root) public view returns (address) {
        return _predict(keccak256(_instanceInit(root)));
    }

    // ---- ERC-7913 ------------------------------------------------------------------------------------------------

    /// @inheritdoc IERC7913SignatureVerifier
    /// @param key the address of the root slab, 20 bytes
    /// @param signature the FIPS 204 ML-DSA-65 signature, 3,309 bytes (pure, empty context)
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view virtual returns (bytes4) {
        if (key.length != 20 || signature.length != SIG_BYTES) return FAIL;
        address instance = instanceOf(address(bytes20(key)));
        bytes4 result = FAIL;
        assembly ("memory-safe") {
            // verify(bytes pk = "", bytes32 hash, bytes signature)
            let p := mload(0x40)
            mstore(p, 0x024ad31800000000000000000000000000000000000000000000000000000000)
            mstore(add(p, 0x04), 0x60)
            mstore(add(p, 0x24), hash)
            mstore(add(p, 0x44), 0x80)
            mstore(add(p, 0x64), 0)
            mstore(add(p, 0x84), SIG_BYTES)
            // 3,309 bytes padded to 3,328: clear the last word first
            mstore(add(p, 0xd84), 0)
            calldatacopy(add(p, 0xa4), signature.offset, SIG_BYTES)
            // an instance that does not exist returns no data; a reverting one is a rejection
            if staticcall(gas(), instance, p, 0xda4, 0x00, 0x20) {
                if eq(returndatasize(), 0x20) { result := and(mload(0x00), shl(224, 0xffffffff)) }
            }
        }
        return result;
    }

    // ---- internals -----------------------------------------------------------------------------------------------

    /// @dev PUSH2 size, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN, code
    function _codeInit(bytes calldata code) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"61", uint16(code.length), hex"80600a3d393df3", code);
    }

    /// @dev sstore(0, root), then the 45-byte EIP-1167 runtime:
    ///      PUSH20 root, PUSH0, SSTORE, PUSH1 0x2d, DUP1, PUSH1 0x20, PUSH0, CODECOPY, PUSH0, RETURN, runtime
    function _instanceInit(address root) internal view returns (bytes memory) {
        return abi.encodePacked(
            hex"73",
            root,
            hex"5f55602d8060205f395ff3",
            hex"363d3d373d3d3d363d73",
            implementation,
            hex"5af43d82803e903d91602b57fd5bf3"
        );
    }

    function _create2(bytes memory init) internal {
        address at;
        assembly ("memory-safe") {
            at := create2(0, add(init, 0x20), mload(init), 0)
        }
        if (at == address(0)) revert CreateFailed();
    }

    function _predict(bytes32 h) internal view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), h)))));
    }
}
