// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium/ZKNOX_dilithium65.sol";
import {ZKNOX_falcon1024} from "../src/vendor/ethfalcon/ZKNOX_falcon1024.sol";
import {ZKNOX_falcon1024_7913} from "../src/ZKNOX_falcon1024_7913.sol";
import {Deployers} from "./utils/Deployers.sol";
import {MockFrameEnv, MockFrameOps, PQAccountMockFrames} from "./utils/FrameMocks.sol";

contract Target {
    uint256 public last;
    address public lastCaller;

    function ping(uint256 x) external payable {
        last = x;
        lastCaller = msg.sender;
    }

    function boom() external pure {
        revert("boom");
    }
}

/// PQAccount as an EIP-7702 delegate (EOA code = 0xef0100 || implementation, set with vm.etch) and as a deployed
/// account. Relay signatures: test/vectors/relay_vectors.json, an EIP-712 digest computed by ethers and signed by
/// noble ML-DSA-65 and Falcon-1024 (test/gen/relay_sign.mjs). ERC-1271: the Ledger ECML-Signer vectors.
/// Frame instructions: revm has none, so verify()/disableEcdsa() run against MockFrameOps (same ABI and flow as
/// yul/PQFrameOps.yul, instructions replaced by calls to MockFrameEnv); the real module is checked in FrameOps.t.sol.
contract PQAccountTest is Test {
    bytes4 constant MAGIC = 0x1626ba7e;
    uint256 constant EOA_KEY = 0xA11CE;
    address constant TARGET = 0x00000000000000000000000000000000C0FfeE00;
    address constant BEEF = 0x000000000000000000000000000000000000bEEF;
    address constant ENV = 0x00000000000000000000000000000000000e7e70;
    address constant PROOF_VERIFIER = address(0x8141);

    ZKNOX_dilithium65 mldsa;
    ZKNOX_falcon1024_7913 falcon;
    address frameOps;
    PQAccount impl;
    address eoa;
    string relay;

    function setUp() public {
        mldsa = new ZKNOX_dilithium65(Deployers.dilithiumHelper(vm));
        falcon = new ZKNOX_falcon1024_7913(new ZKNOX_falcon1024(Deployers.falconHelper(vm)));
        frameOps = PQFrameOpsCode.deploy();
        impl = new PQAccount(frameOps, 0, bytes32(0), address(0), address(0));
        deployCodeTo("PQAccount.t.sol:Target", TARGET);
        eoa = vm.addr(EOA_KEY);
        relay = vm.readFile("test/vectors/relay_vectors.json");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------

    function _delegate(address to) internal returns (PQAccount a) {
        vm.etch(eoa, abi.encodePacked(hex"ef0100", to));
        a = PQAccount(payable(eoa));
    }

    function _key(string memory scheme) internal view returns (bytes memory pk, bytes memory sig) {
        pk = vm.parseJsonBytes(relay, string.concat(".", scheme, ".verifierPk"));
        sig = vm.parseJsonBytes(relay, string.concat(".", scheme, ".verifierSig"));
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

    function _initEoa(uint8 scheme, bytes memory pk, address verifier) internal returns (PQAccount a) {
        a = _delegate(address(impl));
        vm.prank(eoa);
        a.initialize(scheme, keccak256(pk), verifier, PROOF_VERIFIER);
    }

    // ---- setup / storage --------------------------------------------------------------------------------------

    function test_erc7201_slot() public {
        bytes32 slot = keccak256(abi.encode(uint256(keccak256("pqh.storage.PQAccount")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(slot, 0x8262e130f365101acfd968434b06f1fdc59fd099f549196b1ed085efeeec8000);
        (bytes memory pk,) = _key("mldsa65");
        _initEoa(1, pk, address(mldsa));
        assertEq(uint256(vm.load(eoa, slot)), 1); // scheme
        assertEq(vm.load(eoa, bytes32(uint256(slot) + 1)), keccak256(pk)); // pkHash
        assertEq(address(uint160(uint256(vm.load(eoa, bytes32(uint256(slot) + 2))))), address(mldsa));
        assertEq(address(uint160(uint256(vm.load(eoa, bytes32(uint256(slot) + 3))))), PROOF_VERIFIER);
        // nothing at slot 0 (no collision with other delegates' plain layouts)
        assertEq(vm.load(eoa, bytes32(0)), bytes32(0));
    }

    function test_initialize_only_self_and_once() public {
        PQAccount a = _delegate(address(impl));
        vm.expectRevert(PQAccount.OnlySelf.selector);
        a.initialize(1, bytes32(uint256(1)), address(mldsa), PROOF_VERIFIER);
        vm.startPrank(eoa);
        vm.expectRevert(PQAccount.BadInit.selector);
        a.initialize(1, bytes32(0), address(mldsa), PROOF_VERIFIER);
        vm.expectRevert(PQAccount.BadInit.selector);
        a.initialize(3, bytes32(uint256(1)), address(mldsa), PROOF_VERIFIER);
        vm.expectRevert(PQAccount.BadInit.selector);
        a.initialize(1, bytes32(uint256(1)), address(0), address(0));
        a.initialize(1, bytes32(uint256(1)), address(mldsa), PROOF_VERIFIER);
        vm.expectRevert(PQAccount.AlreadyInitialized.selector);
        a.initialize(2, bytes32(uint256(2)), address(falcon), PROOF_VERIFIER);
        vm.stopPrank();
        assertEq(a.pkHash(), bytes32(uint256(1)));
        assertEq(a.scheme(), 1);
        assertEq(a.relayVerifier(), address(mldsa));
        assertEq(a.proofVerifier(), PROOF_VERIFIER);
        assertEq(a.implementation(), address(impl));
        assertEq(a.frameOps(), frameOps);
    }

    function test_implementation_cannot_be_initialized() public {
        vm.expectRevert(PQAccount.OnlySelf.selector);
        impl.initialize(1, bytes32(uint256(1)), address(mldsa), PROOF_VERIFIER);
        assertEq(impl.pkHash(), bytes32(0));
    }

    function test_constructor_checks_frame_ops() public {
        vm.expectRevert(PQAccount.BadFrameOps.selector);
        new PQAccount(address(mldsa), 0, bytes32(0), address(0), address(0));
    }

    function test_deployed_account_constructor_init() public {
        (bytes memory pk,) = _key("falcon1024");
        PQAccount a = new PQAccount(frameOps, 2, keccak256(pk), address(falcon), PROOF_VERIFIER);
        assertEq(a.pkHash(), keccak256(pk));
        assertEq(a.scheme(), 2);
        vm.prank(address(a));
        vm.expectRevert(PQAccount.AlreadyInitialized.selector);
        a.initialize(2, keccak256(pk), address(falcon), PROOF_VERIFIER);
    }

    function test_signAndAttachDelegation_route() public {
        (bytes memory pk,) = _key("mldsa65");
        vm.signAndAttachDelegation(address(impl), EOA_KEY);
        assertEq(eoa.code, abi.encodePacked(hex"ef0100", address(impl)));
        vm.prank(eoa);
        PQAccount(payable(eoa)).initialize(1, keccak256(pk), address(mldsa), PROOF_VERIFIER);
        assertEq(PQAccount(payable(eoa)).pkHash(), keccak256(pk));
    }

    // ---- execute ----------------------------------------------------------------------------------------------

    function test_execute_only_self() public {
        (bytes memory pk,) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        vm.deal(eoa, 1 ether);
        PQAccount.Call[] memory c = _calls();
        vm.expectRevert(PQAccount.OnlySelf.selector);
        a.execute(c);
        vm.prank(eoa);
        a.execute(c);
        assertEq(BEEF.balance, 1e15);
        assertEq(Target(TARGET).last(), 42);
        assertEq(Target(TARGET).lastCaller(), eoa);
    }

    function test_execute_bubbles_failure() public {
        (bytes memory pk,) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        PQAccount.Call[] memory c = new PQAccount.Call[](1);
        c[0] = PQAccount.Call(TARGET, 0, abi.encodeCall(Target.boom, ()));
        vm.prank(eoa);
        vm.expectRevert(
            abi.encodeWithSelector(PQAccount.CallFailed.selector, 0, abi.encodeWithSignature("Error(string)", "boom"))
        );
        a.execute(c);
    }

    // ---- executeRelayed ---------------------------------------------------------------------------------------

    function test_relay_digest_matches_ethers() public {
        assertEq(eoa, vm.parseJsonAddress(relay, ".account"));
        assertEq(block.chainid, vm.parseJsonUint(relay, ".chainId"));
        PQAccount a = _delegate(address(impl));
        bytes32 ch = a.hashCalls(_calls());
        assertEq(ch, vm.parseJsonBytes32(relay, ".callsHash"));
        assertEq(
            a.relayDigest(ch, vm.parseJsonUint(relay, ".nonce"), vm.parseJsonUint(relay, ".deadline")),
            vm.parseJsonBytes32(relay, ".digest")
        );
    }

    function _relay(string memory scheme, uint8 id, address verifier) internal {
        (bytes memory pk, bytes memory sig) = _key(scheme);
        PQAccount a = _initEoa(id, pk, verifier);
        vm.deal(eoa, 1 ether);
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");
        address relayer = address(0x7e1a);

        vm.prank(relayer);
        uint256 g = gasleft();
        a.executeRelayed(c, 0, deadline, pk, sig);
        g -= gasleft();
        console.log(string.concat(scheme, ": executeRelayed (2 calls) gas, execution only:"), g);
        assertEq(BEEF.balance, 1e15);
        assertEq(Target(TARGET).last(), 42);
        assertEq(Target(TARGET).lastCaller(), eoa);
        assertEq(a.relayNonce(), 1);
        _logCalldata(scheme, abi.encodeCall(PQAccount.executeRelayed, (c, 0, deadline, pk, sig)));

        // replay
        vm.expectRevert(abi.encodeWithSelector(PQAccount.BadNonce.selector, 0, 1));
        a.executeRelayed(c, 0, deadline, pk, sig);
    }

    /// calldata of the relayer's transaction: bytes, standard cost (4 / 16 per zero / non-zero byte) and the
    /// EIP-7623 floor (10 per token, token = 1 per zero byte, 4 per non-zero byte), both without the 21000
    function _logCalldata(string memory scheme, bytes memory cd) internal pure {
        uint256 z;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) z++;
        }
        uint256 nz = cd.length - z;
        console.log(string.concat(scheme, ": executeRelayed calldata bytes:"), cd.length);
        console.log("  calldata gas (4/16):", 4 * z + 16 * nz, " EIP-7623 floor (10/40):", 10 * z + 40 * nz);
    }

    function test_executeRelayed_mldsa65() public {
        _relay("mldsa65", 1, address(mldsa));
    }

    function test_executeRelayed_falcon1024() public {
        _relay("falcon1024", 2, address(falcon));
    }

    function _relayRejects(string memory scheme, uint8 id, address verifier) internal {
        (bytes memory pk, bytes memory sig) = _key(scheme);
        PQAccount a = _initEoa(id, pk, verifier);
        vm.deal(eoa, 1 ether);
        PQAccount.Call[] memory c = _calls();
        uint256 deadline = vm.parseJsonUint(relay, ".deadline");

        // other calls (digest differs)
        PQAccount.Call[] memory c2 = _calls();
        c2[0].value = 2e15;
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c2, 0, deadline, pk, sig);
        // other deadline
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline - 1, pk, sig);
        // signature flipped
        bytes memory s = bytes.concat(sig);
        s[100] ^= 0x01;
        vm.expectRevert(PQAccount.BadSignature.selector);
        a.executeRelayed(c, 0, deadline, pk, s);
        // key not the account's
        bytes memory k = bytes.concat(pk);
        k[0] ^= 0x01;
        vm.expectRevert(PQAccount.WrongKey.selector);
        a.executeRelayed(c, 0, deadline, k, sig);
        // nonce ahead
        vm.expectRevert(abi.encodeWithSelector(PQAccount.BadNonce.selector, 1, 0));
        a.executeRelayed(c, 1, deadline, pk, sig);
        // expired
        vm.warp(deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.Expired.selector, deadline));
        a.executeRelayed(c, 0, deadline, pk, sig);
        assertEq(a.relayNonce(), 0);
        assertEq(BEEF.balance, 0);
    }

    function test_executeRelayed_rejects_mldsa65() public {
        _relayRejects("mldsa65", 1, address(mldsa));
    }

    function test_executeRelayed_rejects_falcon1024() public {
        _relayRejects("falcon1024", 2, address(falcon));
    }

    function test_executeRelayed_not_initialized() public {
        (bytes memory pk, bytes memory sig) = _key("mldsa65");
        PQAccount a = _delegate(address(impl));
        vm.expectRevert(PQAccount.NotInitialized.selector);
        a.executeRelayed(_calls(), 0, 1 << 40, pk, sig);
    }

    /// a failing call reverts the whole relayed execution, nonce included
    function test_executeRelayed_atomic() public {
        (bytes memory pk, bytes memory sig) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        // no ETH on the account: the 1e15 transfer of call 0 fails
        vm.expectRevert(abi.encodeWithSelector(PQAccount.CallFailed.selector, 0, ""));
        a.executeRelayed(_calls(), 0, vm.parseJsonUint(relay, ".deadline"), pk, sig);
        assertEq(a.relayNonce(), 0);
    }

    // ---- ERC-1271 ---------------------------------------------------------------------------------------------

    function test_erc1271_ledger_mldsa65() public {
        string memory json = vm.readFile("test/vectors/ecml_device_vectors.json");
        bytes memory blob = vm.parseJsonBytes(json, ".vectors[0].blob");
        PQAccount a = _initEoa(1, blob, address(mldsa));
        for (uint256 i = 0; i < 3; i++) {
            string memory p = string.concat(".vectors[", vm.toString(i), "]");
            bytes32 h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
            bytes memory b = vm.parseJsonBytes(json, string.concat(p, ".blob"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
            bytes4 want = keccak256(b) == keccak256(blob) ? MAGIC : bytes4(0xffffffff);
            uint256 g = gasleft();
            bytes4 r = a.isValidSignature(h, abi.encode(b, sig));
            g -= gasleft();
            assertEq(r, want);
            if (r == MAGIC) console.log("ML-DSA-65 (Ledger) isValidSignature gas, execution only:", g);
            assertEq(a.isValidSignature(h ^ bytes32(uint256(1)), abi.encode(b, sig)), bytes4(0xffffffff));
        }
    }

    function test_erc1271_falcon1024() public {
        (bytes memory pk, bytes memory sig) = _key("falcon1024");
        PQAccount a = _initEoa(2, pk, address(falcon));
        bytes32 d = vm.parseJsonBytes32(relay, ".digest");
        uint256 g = gasleft();
        assertEq(a.isValidSignature(d, abi.encode(pk, sig)), MAGIC);
        console.log("Falcon-1024 isValidSignature gas, execution only:", g - gasleft());
        assertEq(a.isValidSignature(d ^ bytes32(uint256(1)), abi.encode(pk, sig)), bytes4(0xffffffff));
        // wrong key
        (bytes memory pk2,) = _key("mldsa65");
        assertEq(a.isValidSignature(d, abi.encode(pk2, sig)), bytes4(0xffffffff));
        // uninitialized account
        PQAccount b = new PQAccount(frameOps, 0, bytes32(0), address(0), address(0));
        assertEq(b.isValidSignature(d, abi.encode(pk, sig)), bytes4(0xffffffff));
    }

    // ---- frames (mocked instructions) -------------------------------------------------------------------------

    function _mockAccount(bytes32 pkHash_) internal returns (PQAccount a, MockFrameEnv env, address mimpl) {
        deployCodeTo("FrameMocks.sol:MockFrameEnv", ENV);
        env = MockFrameEnv(ENV);
        address ops = address(new MockFrameOps());
        mimpl = address(new PQAccountMockFrames(ops, 0, bytes32(0), address(0), address(0)));
        a = _delegate(mimpl);
        if (pkHash_ != bytes32(0)) {
            vm.prank(eoa);
            a.initialize(1, pkHash_, address(mldsa), PROOF_VERIFIER);
        }
    }

    function test_verify_approves_allowed_scope() public {
        bytes32 key = keccak256("verifierPk");
        (PQAccount a, MockFrameEnv env,) = _mockAccount(key);
        bytes32 sh = keccak256("sig hash");
        env.setTx(sh, 3);
        env.addClaim(PROOF_VERIFIER, key, sh);
        vm.prank(address(0xaa)); // ENTRY_POINT
        a.verify();
        assertEq(env.approvedScope(eoa), 3); // recorded for ADDRESS = the account, through DELEGATECALL
        // sponsor flags: payment only
        env.setTx(sh, 1);
        a.verify();
        assertEq(env.approvedScope(eoa), 1);
    }

    function test_verify_requires_claim() public {
        bytes32 key = keccak256("verifierPk");
        (PQAccount a, MockFrameEnv env,) = _mockAccount(key);
        bytes32 sh = keccak256("sig hash");
        env.setTx(sh, 3);
        // no claim
        vm.expectRevert(abi.encodeWithSelector(PQAccount.NotSignedByOwner.selector, sh));
        a.verify();
        // claim on another message, another key, another verifier
        env.addClaim(PROOF_VERIFIER, key, keccak256("other"));
        env.addClaim(PROOF_VERIFIER, keccak256("other key"), sh);
        env.addClaim(address(0x81a1), key, sh);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.NotSignedByOwner.selector, sh));
        a.verify();
        assertEq(env.approvedScope(eoa), 0);
    }

    function test_verify_not_initialized_or_no_proof_verifier() public {
        (PQAccount a,,) = _mockAccount(bytes32(0));
        vm.expectRevert(PQAccount.NotInitialized.selector);
        a.verify();
        vm.prank(eoa);
        a.initialize(1, bytes32(uint256(7)), address(mldsa), address(0));
        vm.expectRevert(PQAccount.NoProofVerifier.selector);
        a.verify();
    }

    function test_disableEcdsa() public {
        (PQAccount a, MockFrameEnv env, address mimpl) = _mockAccount(bytes32(uint256(7)));
        vm.expectRevert(PQAccount.OnlySelf.selector);
        a.disableEcdsa();
        vm.prank(eoa);
        a.disableEcdsa();
        assertEq(env.pendingDelegate(eoa), mimpl); // SETSELFDELEGATE(implementation) with ADDRESS = the EOA
    }

    /// the real PQFrameOps under revm: 0xb0 / 0xa7 are unknown, the DELEGATECALL halts, the account reverts with
    /// FrameOpFailed(""). On hegota-devnet-0 these are the EIP-8141 / EIP-7851 instructions.
    function test_real_frame_ops_halt_in_revm() public {
        (bytes memory pk,) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.verify();
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.disableEcdsa();
    }
}
