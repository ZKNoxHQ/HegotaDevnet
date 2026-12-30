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

    function setUp() public virtual {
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
        a.initialize(7, bytes32(uint256(1)), address(mldsa), PROOF_VERIFIER);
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

    /// ERC-1271 checks messageDigest(hash) (audit 2026-12-16): a Ledger signature of the RAW hash is refused.
    function test_erc1271_ledger_mldsa65_raw_hash_refused() public {
        string memory json = vm.readFile("test/vectors/ecml_device_vectors.json");
        bytes memory blob = vm.parseJsonBytes(json, ".vectors[0].blob");
        PQAccount a = _initEoa(1, blob, address(mldsa));
        for (uint256 i = 0; i < 3; i++) {
            string memory p = string.concat(".vectors[", vm.toString(i), "]");
            bytes32 h = vm.parseJsonBytes32(json, string.concat(p, ".hash"));
            bytes memory b = vm.parseJsonBytes(json, string.concat(p, ".blob"));
            bytes memory sig = vm.parseJsonBytes(json, string.concat(p, ".sig"));
            assertEq(a.isValidSignature(h, abi.encode(b, sig)), bytes4(0xffffffff));
        }
    }

    function _erc1271(string memory scheme) internal view returns (bytes32 h, bytes memory pk, bytes memory sig) {
        string memory e = vm.readFile("test/vectors/erc1271_vectors.json");
        h = vm.parseJsonBytes32(e, ".hash");
        pk = vm.parseJsonBytes(e, string.concat(".", scheme, ".verifierPk"));
        sig = vm.parseJsonBytes(e, string.concat(".", scheme, ".verifierSig"));
        assertEq(vm.parseJsonAddress(e, ".account"), eoa);
    }

    function test_erc1271_mldsa65() public {
        (bytes32 h, bytes memory pk, bytes memory sig) = _erc1271("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        assertEq(a.messageDigest(h), vm.parseJsonBytes32(vm.readFile("test/vectors/erc1271_vectors.json"), ".messageDigest"));
        uint256 g = gasleft();
        assertEq(a.isValidSignature(h, abi.encode(pk, sig)), MAGIC);
        console.log("ML-DSA-65 isValidSignature gas, execution only:", g - gasleft());
        assertEq(a.isValidSignature(h ^ bytes32(uint256(1)), abi.encode(pk, sig)), bytes4(0xffffffff));
    }

    function test_erc1271_falcon1024() public {
        (bytes32 d, bytes memory pk, bytes memory sig) = _erc1271("falcon1024");
        PQAccount a = _initEoa(2, pk, address(falcon));
        uint256 g = gasleft();
        assertEq(a.isValidSignature(d, abi.encode(pk, sig)), MAGIC);
        console.log("Falcon-1024 isValidSignature gas, execution only:", g - gasleft());
        assertEq(a.isValidSignature(d ^ bytes32(uint256(1)), abi.encode(pk, sig)), bytes4(0xffffffff));
        // the relay signature (raw EIP-712 RelayedExecution digest) is not a message signature
        (, bytes memory relaySig) = _key("falcon1024");
        assertEq(a.isValidSignature(vm.parseJsonBytes32(relay, ".digest"), abi.encode(pk, relaySig)), bytes4(0xffffffff));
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
        vm.expectRevert(abi.encodeWithSelector(PQAccount.NotSignedByOwner.selector, key));
        a.verify();
        // claim on another message, another key, another verifier
        env.addClaim(PROOF_VERIFIER, key, keccak256("other"));
        env.addClaim(PROOF_VERIFIER, keccak256("other key"), sh);
        env.addClaim(address(0x81a1), key, sh);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.NotSignedByOwner.selector, key));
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
    /// FrameOpFailed(""). On hegota-devnet-1 these are the EIP-8141 / EIP-7851 instructions.
    function test_real_frame_ops_halt_in_revm() public virtual {
        (bytes memory pk,) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.verify();
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.disableEcdsa();
    }

    // ---- sponsored 8141 route: verifySponsored() (mocked instructions, frame list in MockFrameEnv) ------------

    address constant SPONSOR = 0x00000000000000000000000000000000005b0B50;
    address constant SECP256K1_VERIFIER = address(0x81a1);

    function _frame(uint8 mode, uint8 flags, address target, bytes memory data)
        internal
        pure
        returns (MockFrameEnv.Frame memory f)
    {
        f = MockFrameEnv.Frame(mode, flags, target, data);
    }

    /// the sponsored layout: PROOF secp256k1 (sponsor) | VERIFY only_verify (account, flags 2) |
    /// VERIFY pay (sponsor, flags 1) | SENDER executeRelayed (account)
    function _sponsoredFrames(bytes memory senderData) internal view returns (MockFrameEnv.Frame[] memory fs) {
        fs = new MockFrameEnv.Frame[](4);
        fs[0] = _frame(3, 0, SECP256K1_VERIFIER, abi.encodePacked(bytes32(uint256(uint160(SPONSOR))), bytes32(0), new bytes(65)));
        fs[1] = _frame(1, 2, eoa, abi.encodeCall(PQAccount.verifySponsored, ()));
        fs[2] = _frame(1, 1, SPONSOR, "");
        fs[3] = _frame(2, 0, eoa, senderData);
    }

    function _relayedData() internal view returns (bytes memory) {
        (bytes memory pk, bytes memory sig) = _key("mldsa65");
        return abi.encodeCall(
            PQAccount.executeRelayed, (_calls(), 0, vm.parseJsonUint(relay, ".deadline"), pk, sig)
        );
    }

    function _sponsoredAccount() internal returns (PQAccount a, MockFrameEnv env) {
        (bytes memory pk,) = _key("mldsa65");
        (a, env,) = _mockAccount(keccak256(pk)); // initialized with mldsa as relayVerifier
        vm.deal(eoa, 1 ether);
    }

    function _expectRejected(PQAccount a, uint256 reason, uint256 index) internal {
        vm.prank(address(0xaa)); // ENTRY_POINT
        vm.expectRevert(abi.encodeWithSelector(PQAccount.SponsoredRejected.selector, reason, index));
        a.verifySponsored();
    }

    /// Why the restrictions are needed: once a VERIFY frame has approved EXECUTION, every SENDER frame runs with
    /// caller = the account, so execute() (onlySelf) moves funds with no signature at all.
    function test_sponsored_why_restrictions_sender_frame_needs_no_signature() public {
        (PQAccount a,) = _sponsoredAccount();
        PQAccount.Call[] memory steal = new PQAccount.Call[](1);
        steal[0] = PQAccount.Call(address(0xBAD), 1 ether, "");
        vm.prank(eoa); // what a SENDER frame is: caller = tx.sender = the account
        a.execute(steal);
        assertEq(address(0xBAD).balance, 1 ether);
    }

    function test_sponsored_approves_execution_only_then_executeRelayed_runs() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        bytes memory data = _relayedData();
        env.setFrames(_sponsoredFrames(data), 1);
        vm.record();
        vm.prank(address(0xaa));
        a.verifySponsored();
        (bytes32[] memory reads,) = vm.accesses(eoa);
        assertEq(reads.length, 0, "verifySponsored reads no storage of the account");
        assertEq(env.approvedScope(eoa), 2, "APPROVE(EXECUTION) for ADDRESS = the account");
        // frame 3 (SENDER): caller = the account, data = executeRelayed(...): the PQ signature is checked here
        vm.prank(eoa);
        (bool ok,) = eoa.call(data);
        assertTrue(ok);
        assertEq(BEEF.balance, 1e15);
        assertEq(Target(TARGET).last(), 42);
        assertEq(a.relayNonce(), 1);
        // the same SENDER frame again (another sponsored tx replaying it): relay nonce consumed
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(PQAccount.BadNonce.selector, 0, 1));
        (ok,) = eoa.call(data);
        ok;
    }

    /// approval does not bypass executeRelayed's checks: a bad signature in the SENDER frame reverts, no funds move
    function test_sponsored_bad_signature_in_sender_frame_moves_nothing() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        (bytes memory pk, bytes memory sig) = _key("mldsa65");
        sig[100] ^= 0x01;
        bytes memory data =
            abi.encodeCall(PQAccount.executeRelayed, (_calls(), 0, vm.parseJsonUint(relay, ".deadline"), pk, sig));
        env.setFrames(_sponsoredFrames(data), 1);
        vm.prank(address(0xaa));
        a.verifySponsored(); // the prefix passes (selector and target are right)...
        vm.prank(eoa);
        vm.expectRevert(PQAccount.BadSignature.selector); // ...the SENDER frame does not
        a.executeRelayed(_calls(), 0, vm.parseJsonUint(relay, ".deadline"), pk, sig);
        assertEq(BEEF.balance, 0);
        assertEq(a.relayNonce(), 0);
    }

    function test_sponsored_rejects_sender_frame_to_other_target() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        MockFrameEnv.Frame[] memory fs = _sponsoredFrames(_relayedData());
        fs[3].target = TARGET;
        env.setFrames(fs, 1);
        _expectRejected(a, 2, 3);
    }

    function test_sponsored_rejects_other_selector() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        env.setFrames(_sponsoredFrames(abi.encodeCall(PQAccount.initialize, (1, bytes32(uint256(1)), BEEF, BEEF))), 1);
        _expectRejected(a, 3, 3);
        env.setFrames(_sponsoredFrames(abi.encodeCall(PQAccount.disableEcdsa, ())), 1);
        _expectRejected(a, 3, 3);
        env.setFrames(_sponsoredFrames(hex"efd821"), 1); // 3 bytes of the right selector
        _expectRejected(a, 3, 3);
        env.setFrames(_sponsoredFrames(""), 1); // empty data (receive)
        _expectRejected(a, 3, 3);
    }

    function test_sponsored_rejects_execute() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        env.setFrames(_sponsoredFrames(abi.encodeCall(PQAccount.execute, (_calls()))), 1);
        _expectRejected(a, 3, 3);
        assertEq(env.approvedScope(eoa), 0);
    }

    function test_sponsored_rejects_one_bad_sender_frame_among_several() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        MockFrameEnv.Frame[] memory base = _sponsoredFrames(_relayedData());
        MockFrameEnv.Frame[] memory fs = new MockFrameEnv.Frame[](6);
        for (uint256 i = 0; i < 4; i++) {
            fs[i] = base[i];
        }
        fs[4] = base[3]; // a second good executeRelayed
        fs[5] = _frame(2, 0, eoa, abi.encodeCall(PQAccount.execute, (_calls()))); // then execute
        env.setFrames(fs, 1);
        _expectRejected(a, 3, 5);
        fs[5] = _frame(2, 0, TARGET, _relayedData()); // or a SENDER frame to another account
        env.setFrames(fs, 1);
        _expectRejected(a, 2, 5);
        // a DEFAULT frame anywhere is not a SENDER frame (caller = ENTRY_POINT, onlySelf and executeRelayed hold)
        fs[5] = _frame(0, 0, eoa, abi.encodeCall(PQAccount.execute, (_calls())));
        env.setFrames(fs, 1);
        vm.prank(address(0xaa));
        a.verifySponsored();
        assertEq(env.approvedScope(eoa), 2);
    }

    function test_sponsored_rejects_scope_other_than_execution() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        MockFrameEnv.Frame[] memory fs = _sponsoredFrames(_relayedData());
        fs[1].flags = 3; // self_verify: would make the account pay
        env.setFrames(fs, 1);
        _expectRejected(a, 1, 1);
        fs[1].flags = 1; // pay
        env.setFrames(fs, 1);
        _expectRejected(a, 1, 1);
        fs[1].flags = 0;
        env.setFrames(fs, 1);
        _expectRejected(a, 1, 1);
        assertEq(env.approvedScope(eoa), 0);
    }

    function test_sponsored_rejects_no_sender_frame() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        MockFrameEnv.Frame[] memory base = _sponsoredFrames(_relayedData());
        MockFrameEnv.Frame[] memory fs = new MockFrameEnv.Frame[](3);
        for (uint256 i = 0; i < 3; i++) {
            fs[i] = base[i];
        }
        env.setFrames(fs, 1);
        _expectRejected(a, 4, 3);
    }

    /// verify() keeps its behavior: no PQ claim, no approval, even with a perfectly sponsored layout
    function test_verify_still_requires_claim_in_sponsored_layout() public {
        (PQAccount a, MockFrameEnv env) = _sponsoredAccount();
        env.setFrames(_sponsoredFrames(_relayedData()), 1);
        bytes32 key = a.pkHash();
        vm.expectRevert(abi.encodeWithSelector(PQAccount.NotSignedByOwner.selector, key));
        a.verify();
    }

    /// the real module under revm: TXPARAM is unknown, the DELEGATECALL halts -> FrameOpFailed("")
    function test_real_frame_ops_sponsored_halts_in_revm() public {
        (bytes memory pk,) = _key("mldsa65");
        PQAccount a = _initEoa(1, pk, address(mldsa));
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.verifySponsored();
    }

    /// EIP-8141 mempool trace rules for verify() / verifySponsored(): GAS only immediately before a *CALL, and no
    /// BALANCE/SELFBALANCE/NUMBER/... anywhere in the account's runtime (PUSH data and CBOR metadata
    /// skipped). INVALID (0xfe) appears only as dead code / metadata separator, never on these paths.
    function test_runtime_mempool_opcodes() public view virtual {
        bytes memory c = address(impl).code;
        uint256 end = c.length - (uint256(uint8(c[c.length - 2])) << 8 | uint8(c[c.length - 1])) - 2;
        for (uint256 i = 0; i < end; i++) {
            uint8 op = uint8(c[i]);
            if (op == 0x5a) {
                uint8 nx = uint8(c[i + 1]);
                assertTrue(nx == 0xf1 || nx == 0xf4 || nx == 0xfa, "GAS not followed by CALL/DELEGATECALL/STATICCALL");
            }
            assertTrue(op != 0x31 && op != 0x47 && op != 0x3a && op != 0xff && op != 0xf2, "banned opcode");
            // TIMESTAMP (0x42) is executeRelayed's deadline check: SENDER frame, outside the validation prefix
            assertTrue(op < 0x40 || op > 0x45 || op == 0x42, "BLOCKHASH..GASLIMIT");
            assertTrue(op != 0x48 && op != 0x4a && op != 0x4b, "BASEFEE / BLOBBASEFEE / SLOTNUM");
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }
}
