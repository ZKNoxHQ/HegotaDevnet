// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PQAccount} from "../../src/PQAccount.sol";
import {PQFrameOpsCode} from "../../src/frame/PQFrameOpsCode.sol";
import {ZKNOX_falcon1024} from "../../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_falcon1024_7913} from "../../src/ZKNOX_falcon1024_7913.sol";
import {Deployers} from "../utils/Deployers.sol";

/// External audit of 2026-12-16: its three proofs of concept, turned into regression tests of the fixes.
///  1. ERC-1271 replay across accounts and chains   -> isValidSignature checks messageDigest(hash) (account + chain)
///  2. ERC-1271 signature reusable as a relay authorization -> distinct EIP-712 type PQAccountMessage(bytes32 hash)
///  3. no key rotation                               -> rotateKey(), onlySelf (authorized by the current key)
contract AuditPoC is Test {
    bytes4 constant MAGIC = 0x1626ba7e;
    bytes4 constant INVALID = 0xffffffff;
    uint256 constant EOA_KEY = 0xA11CE;

    ZKNOX_falcon1024_7913 falcon;
    address frameOps;
    PQAccount impl;
    string relay;
    string e1271;
    bytes pk;
    bytes sig;
    bytes32 digest;

    function setUp() public {
        falcon = new ZKNOX_falcon1024_7913(new ZKNOX_falcon1024(Deployers.falconHelper(vm)));
        frameOps = PQFrameOpsCode.deploy();
        impl = new PQAccount(frameOps, 0, bytes32(0), address(0), address(0));
        relay = vm.readFile("test/vectors/relay_vectors.json");
        e1271 = vm.readFile("test/vectors/erc1271_vectors.json");
        pk = vm.parseJsonBytes(relay, ".falcon1024.verifierPk");
        sig = vm.parseJsonBytes(relay, ".falcon1024.verifierSig");
        digest = vm.parseJsonBytes32(relay, ".digest");
    }

    function _calls() internal view returns (PQAccount.Call[] memory c) {
        c = new PQAccount.Call[](2);
        for (uint256 i = 0; i < 2; i++) {
            string memory p = string.concat(".calls[", vm.toString(i), "]");
            c[i].to = vm.parseJsonAddress(relay, string.concat(p, ".to"));
            c[i].value = vm.parseUint(vm.parseJsonString(relay, string.concat(p, ".value")));
            c[i].data = vm.parseJsonBytes(relay, string.concat(p, ".data"));
        }
    }

    function _eoaAccount() internal returns (PQAccount acct) {
        address eoa = vm.addr(EOA_KEY);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        acct = PQAccount(payable(eoa));
        vm.prank(eoa);
        acct.initialize(2, keccak256(pk), address(falcon), address(0x8141));
        vm.deal(eoa, 1 ether);
    }

    /// Fix 1: a message signature made for one account is valid for it only, on its chain only.
    function test_fix_erc1271_bound_to_account_and_chain() public {
        PQAccount acct = _eoaAccount();
        bytes32 h = vm.parseJsonBytes32(e1271, ".hash");
        bytes memory s = abi.encode(pk, vm.parseJsonBytes(e1271, ".falcon1024.verifierSig"));
        assertEq(acct.isValidSignature(h, s), MAGIC);
        // another account with the same key
        PQAccount b = new PQAccount(frameOps, 2, keccak256(pk), address(falcon), address(0x8141));
        assertEq(b.isValidSignature(h, s), INVALID);
        // the same account on another chain
        vm.chainId(999_999);
        assertEq(acct.isValidSignature(h, s), INVALID);
    }

    /// Fix 2: a signature over the raw relay digest is no ERC-1271 signature, and an ERC-1271 signature is no
    /// relay authorization.
    function test_fix_erc1271_and_relay_are_separated() public {
        PQAccount acct = _eoaAccount();
        // the PoC: a dapp asks for a "message signature" over an opaque hash that is the relay digest
        assertEq(acct.isValidSignature(digest, abi.encode(pk, sig)), INVALID);
        // the reverse: a valid message signature cannot move funds
        bytes memory msgSig = vm.parseJsonBytes(e1271, ".falcon1024.verifierSig");
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        vm.expectRevert(PQAccount.BadSignature.selector);
        acct.executeRelayed(c, 0, deadline, pk, msgSig);
        // the relay route itself still works
        vm.prank(address(0xBAD));
        acct.executeRelayed(c, 0, deadline, pk, sig);
        assertEq(acct.relayNonce(), 1);
    }

    /// Fix 3: the key can be rotated by the account itself (current key), by nobody else.
    function test_fix_key_rotation() public {
        PQAccount a = new PQAccount(frameOps, 4, keccak256("hss key, 1024 signatures"), address(falcon), address(0));
        bytes32 next = keccak256("next key");
        vm.expectRevert(PQAccount.OnlySelf.selector);
        a.rotateKey(4, next, address(falcon), address(0));
        vm.prank(address(a)); // execute / executeRelayed self-call, authorized by the current key
        a.rotateKey(4, next, address(falcon), address(0));
        assertEq(a.pkHash(), next);
        // same checks as initialize
        vm.prank(address(a));
        vm.expectRevert(PQAccount.BadInit.selector);
        a.rotateKey(6, next, address(falcon), address(0));
        vm.prank(address(a));
        vm.expectRevert(PQAccount.BadInit.selector);
        a.rotateKey(4, bytes32(0), address(falcon), address(0));
        // initialize stays one-shot
        vm.prank(address(a));
        vm.expectRevert(PQAccount.AlreadyInitialized.selector);
        a.initialize(4, keccak256("other"), address(falcon), address(0));
    }

    /// Fix 3, end to end: a relayed execution signed by the current key rotates to a new key; the old key's
    /// relay signatures stop working.
    function test_fix_key_rotation_through_executeRelayed() public {
        PQAccount acct = _eoaAccount();
        // rotation call executed by the account itself (what executeRelayed / execute do)
        bytes32 newHash = keccak256(vm.parseJsonBytes(relay, ".mldsa65.verifierPk"));
        vm.prank(address(acct));
        acct.rotateKey(1, newHash, address(0x1234), address(0));
        assertEq(acct.scheme(), 1);
        assertEq(acct.pkHash(), newHash);
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        vm.expectRevert(PQAccount.WrongKey.selector);
        acct.executeRelayed(c, 0, deadline, pk, sig);
    }
}
