// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {PQAccountTest} from "./PQAccount.t.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {IPQGasGate, PQGasGateCode} from "../src/frame/PQGasGateCode.sol";

/// PQGasGate (yul/PQGasGate.yul). Inherits every PQAccount test with the gate as the delegate: what it does not answer
/// itself must behave as PQAccount does. verifyGasKey() needs the EIP-8141 instructions, which revm lacks: its operands
/// are pinned here, and it runs for real in scripts/e2e-gaskey.ts (accepted and refused transactions on a node).
contract GasGateTest is PQAccountTest {
    bytes32 constant SLOT = 0xfb8bc129846fb9649e9cc91a131fc1e127779f495b3139a1da04090f8c53eb00;
    address account;
    IPQGasGate gate;

    function setUp() public override {
        super.setUp();
        account = address(impl);
        gate = IPQGasGate(_deployGate(account));
        impl = PQAccount(payable(address(gate))); // the inherited tests delegate the EOA to `impl`
    }

    function _deployGate(address a) internal returns (address g) {
        bytes memory init = PQGasGateCode.initCode(a);
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
    }

    function _account() internal returns (PQAccount a, IPQGasGate g) {
        a = _delegate(address(gate));
        g = IPQGasGate(eoa);
        vm.prank(eoa);
        a.initialize(1, bytes32(uint256(7)), address(mldsa), PROOF_VERIFIER);
    }

    function test_gate_creation() public {
        assertEq(keccak256(PQGasGateCode.CREATION), PQGasGateCode.CREATION_HASH);
        assertEq(gate.pqAccount(), account);
        assertEq(gate.implementation(), address(gate));
        assertEq(SLOT, keccak256(abi.encode(uint256(keccak256("pqh.storage.GasKey")) - 1)) & ~bytes32(uint256(0xff)));
        assertEq(_deployGate(address(0)), address(0)); // no code there
        assertEq(_deployGate(address(0xdead)), address(0));
        // a tag after the constructor argument (script/Tagged.sol) changes nothing
        bytes memory init = abi.encodePacked(PQGasGateCode.initCode(account), "ZKNOXHegotaPocv24");
        address g;
        assembly {
            g := create(0, add(init, 32), mload(init))
        }
        assertEq(IPQGasGate(g).pqAccount(), account);
    }

    function test_gate_setGasKey() public {
        (PQAccount a, IPQGasGate g) = _account();
        address k = address(0xBEE5);
        vm.expectRevert(IPQGasGate.OnlySelf.selector);
        g.setGasKey(k, 1 ether);
        vm.expectRevert(IPQGasGate.OnlySelf.selector);
        vm.prank(k); // the gas key cannot change itself
        g.setGasKey(k, 2 ether);

        vm.expectEmit(eoa);
        emit IPQGasGate.GasKeySet(k, 1 ether);
        vm.prank(eoa);
        g.setGasKey(k, 1 ether);
        (address key, uint96 cap) = g.gasKey();
        assertEq(key, k);
        assertEq(cap, 1 ether);
        assertEq(uint256(vm.load(eoa, SLOT)), (uint256(1 ether) << 160) | uint160(k));
        assertEq(a.pkHash(), bytes32(uint256(7))); // PQAccount's storage untouched

        // through the account's own batch, as a PQ-signed call does it
        PQAccount.Call[] memory c = new PQAccount.Call[](1);
        c[0] = PQAccount.Call(eoa, 0, abi.encodeCall(IPQGasGate.setGasKey, (address(0xF00D), type(uint96).max)));
        vm.prank(eoa);
        a.execute(c);
        (key, cap) = g.gasKey();
        assertEq(key, address(0xF00D));
        assertEq(cap, type(uint96).max);

        // key 0 removes it, whatever the cap
        vm.prank(eoa);
        g.setGasKey(address(0), 5);
        assertEq(vm.load(eoa, SLOT), bytes32(0));
    }

    function test_gate_setGasKey_bad_arguments() public {
        _account();
        bytes4 sel = IPQGasGate.setGasKey.selector;
        vm.startPrank(eoa);
        (bool ok,) = eoa.call(abi.encodeWithSelector(sel, uint256(1) << 160, 1));
        assertFalse(ok);
        (ok,) = eoa.call(abi.encodeWithSelector(sel, 1, uint256(1) << 96));
        assertFalse(ok);
        (ok,) = eoa.call(abi.encodePacked(sel, uint256(1)));
        assertFalse(ok);
        (ok,) = eoa.call(abi.encodeWithSelector(sel, 1, 1));
        assertTrue(ok);
    }

    function test_gate_receives_eth_and_forwards() public {
        (PQAccount a,) = _account();
        vm.deal(address(this), 1 ether);
        (bool ok,) = eoa.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(eoa.balance, 1 ether);
        (ok,) = eoa.call(hex"01020304"); // unknown selector: PQAccount has no fallback
        assertFalse(ok);
        assertEq(a.scheme(), 1);
        assertEq(a.relayNonce(), 0);
    }

    function test_gate_disableEcdsa_only_self() public {
        (PQAccount a,) = _account();
        vm.expectRevert(IPQGasGate.OnlySelf.selector);
        a.disableEcdsa();
        // under revm SETSELFDELEGATE is unknown: halts, nothing changes
        vm.prank(eoa);
        (bool ok,) = eoa.call{gas: 200_000}(abi.encodeCall(IPQGasGate.disableEcdsa, ()));
        assertFalse(ok);
    }

    /// revm: the frame test the parent runs with the real PQFrameOps. disableEcdsa is answered by the gate, so it halts
    /// without PQAccount's FrameOpFailed wrapper; verify() still goes through PQAccount.
    function test_real_frame_ops_halt_in_revm() public override {
        (PQAccount a, IPQGasGate g) = _account();
        vm.expectRevert(abi.encodeWithSelector(PQAccount.FrameOpFailed.selector, ""));
        a.verify();
        (bool ok, bytes memory ret) = address(g).call{gas: 200_000}(abi.encodeCall(IPQGasGate.verifyGasKey, ()));
        assertFalse(ok);
        assertEq(ret.length, 0);
    }

    function _find(bytes memory c, bytes memory pat) internal pure returns (uint256 n) {
        for (uint256 i = 0; i + pat.length <= c.length; i++) {
            bool ok = true;
            for (uint256 j = 0; j < pat.length && ok; j++) {
                ok = c[i + j] == pat[j];
            }
            if (ok) n++;
        }
    }

    /// the parent's scan expects solc's CBOR metadata, which Yul objects do not have; the gate's own scan is below
    function test_runtime_mempool_opcodes() public view override {}

    function test_gate_instructions() public view {
        bytes memory c = address(gate).code;
        uint256[256] memory count;
        for (uint256 i = 0; i < c.length - 32; i++) { // the last 32 bytes are the storage slot constant
            uint8 op = uint8(c[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        assertEq(count[0xaa], 1, "APPROVE");
        assertEq(count[0xa7], 1, "SETSELFDELEGATE");
        assertEq(count[0xb0], 3, "TXPARAM");
        assertEq(count[0xb1], 1, "FRAMEDATALOAD");
        assertEq(count[0xb3], 3, "FRAMEPARAM");
        assertEq(count[0xb4], 1, "HASCLAIM");
        // the only call and the only GAS belong to the forwarding path; no other call, no environment read
        assertEq(count[0xf4], 1, "DELEGATECALL");
        assertEq(count[0x5a], 1, "GAS");
        assertEq(count[0xf0] + count[0xf1] + count[0xf2] + count[0xf5] + count[0xfa] + count[0xff], 0, "calls");
        assertEq(count[0x55], 1, "SSTORE");
        assertEq(count[0x54], 2, "SLOAD");
        assertEq(count[0x31] + count[0x3a] + count[0x3b] + count[0x3c] + count[0x3f], 0, "banned in VERIFY");
        for (uint256 op = 0x40; op <= 0x4b; op++) {
            assertEq(count[op], 0, "block environment");
        }
        assertEq(_find(c, hex"600ab06003600682b303"), 1, "FRAMEPARAM(current, 0x06) == 3");
        assertEq(_find(c, hex"8060a01c6004b011"), 1, "TXPARAM(0x04) > cap");
        // memory 0x2020 || key || 0x00*32, then HASCLAIM(0x81a1, 0, 66)
        assertEq(_find(c, hex"61010160f51b5f5260018060a01b03166002525f60225260425f6181a1b4"), 1, "HASCLAIM operands");
        assertEq(_find(c, hex"60028082b303"), 1, "mode == SENDER");
        assertEq(_find(c, hex"305f82b303"), 1, "resolved target == ADDRESS");
        assertEq(_find(c, abi.encodePacked(hex"63", PQAccount.executeRelayed.selector, hex"815fb160e01c03")), 1, "selector");
        assertEq(_find(c, hex"60035f80aa"), 1, "APPROVE(0, 0, 3)");
        assertEq(_find(c, abi.encodePacked(hex"63", IPQGasGate.GasKeyRejected.selector)), 8, "8 reasons");
    }
}
