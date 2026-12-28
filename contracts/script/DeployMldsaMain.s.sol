// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium-main/ZKNOX_dilithium65.sol";
import {ZKNOX_mldsa_wire} from "../src/vendor/ethdilithium-main/ZKNOX_mldsa_wire.sol";
import {ZKNOX_mldsa65p_slab_7913} from "../src/mldsa65p/ZKNOX_mldsa65p_slab_7913.sol";

/// Incremental deployment of ML-DSA-65 (scheme 1) and ML-DSA-65p (scheme 5) from ETHDILITHIUM main, on a chain that
/// already has `frameOpsV2` (Deploy.s.sol or DeploySponsored.s.sol). Deploys what deployments/<chainid>.json lacks:
///   1. Keccak-f[1600] helper V20                     -> `f1600HelperMldsaV20`
///   2. ZKNOX_dilithium65 V22 (helper)                -> `mldsa65V22`       (reuses `mldsa65` if it already is V22)
///   3. ZKNOX_mldsa_wire (V22)                        -> `mldsaWire`        relayVerifier of scheme 1
///   4. DFQ65G3 or DFQ65X2 (helper)                   -> `mldsa65pSlabImpl`, `mldsa65pLayout` = "G3" | "X2"
///   5. ZKNOX_mldsa65p_slab_7913 (4)                  -> `mldsa65pSlab_7913` relayVerifier and key registry, scheme 5
///   6. PQAccount(frameOpsV2, 0, 0, 0, 0)             -> `pqAccountImplementationV7` (accepts wire keys)
/// Every existing key is kept: the accounts created before keep their verifiers. FORCE=1 redeploys all of them.
///
/// Layout: MLDSA65P_LAYOUT=G3|X2, default: G3 if the node executes DUPN (EIP-8024, which comes with the 65,536-byte
/// code limit of EIP-7954 in Amsterdam) and the block gas limit leaves room for its creation (~99.3M gas in one
/// transaction), X2 otherwise.
///
///   forge script script/DeployMldsaMain.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation --disable-code-size-limit
contract DeployMldsaMain is Tagged {
    string internal constant BIN = "src/vendor/ethdilithium-main/bin/";
    bytes32 internal constant F1600_V20_CODEHASH = 0xae0a741ae4e522baeb93134dfa0378854516e1b9e06f049761997f800becac11;
    uint256 internal constant G3_MIN_BLOCK_GAS = 110_000_000;
    /// gas limits of the creations that exceed the usual 50M cap of eth_estimateGas (unused gas is refunded)
    uint256 internal constant V22_GAS = 85_000_000;
    uint256 internal constant X2_GAS = 85_000_000;
    uint256 internal constant G3_GAS = 108_000_000;
    /// 17 pushes, DUPN 17 (e6 80), then returns (duplicated word = 42, GASLIMIT)
    string internal constant PROBE = "0x602a5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5fe6805f524560205260405ff3";

    string internal json;
    bool internal force;

    function _has(string memory key) internal view returns (address a) {
        if (force || !vm.keyExistsJson(json, string.concat(".", key))) return address(0);
        a = vm.parseJsonAddress(json, string.concat(".", key));
        require(a.code.length > 0, string.concat(key, ": no code on this chain (FORCE=1 to redeploy)"));
    }

    function _file(string memory name) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile(string.concat(BIN, name))));
    }

    function _log(string memory key, address a, bool isNew) internal pure {
        console.log(string.concat(isNew ? "new   " : "kept  ", key), a);
    }

    function _layout() internal returns (string memory) {
        string memory l = vm.envOr("MLDSA65P_LAYOUT", string("auto"));
        bytes32 h = keccak256(bytes(l));
        if (h == keccak256("G3") || h == keccak256("X2")) return l;
        require(h == keccak256("auto"), "MLDSA65P_LAYOUT: G3, X2 or auto");
        try vm.rpc("eth_call", string.concat('[{"input":"', PROBE, '"},"latest"]')) returns (bytes memory r) {
            if (r.length == 64) {
                (uint256 word, uint256 gasLimit) = abi.decode(r, (uint256, uint256));
                console.log("probe: DUPN (EIP-8024) ok, block gas limit", gasLimit);
                if (word == 42 && gasLimit >= G3_MIN_BLOCK_GAS) return "G3";
            }
        } catch {
            console.log("probe: the node does not execute DUPN (EIP-8024)");
        }
        return "X2";
    }

    function run() external {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.exists(path), string.concat(path, " not found: run script/Deploy.s.sol first"));
        json = vm.readFile(path);
        force = vm.envOr("FORCE", false);
        require(vm.keyExistsJson(json, ".frameOpsV2"), "frameOpsV2 missing: run script/DeploySponsored.s.sol first");
        address frameOps = vm.parseJsonAddress(json, ".frameOpsV2");
        require(frameOps.codehash == PQFrameOpsCode.CODEHASH, "frameOpsV2: wrong code on this chain");
        string memory o = "deploy";
        vm.serializeJson(o, json); // every existing key, unchanged

        address helper = _has("f1600HelperMldsaV20");
        address v22 = _has("mldsa65V22");
        if (v22 == address(0) && !force && vm.keyExistsJson(json, ".mldsa65")) {
            // a full Deploy.s.sol of v28 already puts V22 in `mldsa65`
            address m = vm.parseJsonAddress(json, ".mldsa65");
            if (m.code.length > 0 && ZKNOX_dilithium65(m).f1600Helper().codehash == F1600_V20_CODEHASH) v22 = m;
        }
        if (helper == address(0) && v22 != address(0)) helper = ZKNOX_dilithium65(v22).f1600Helper();
        bool isNew = helper == address(0);
        if (isNew) {
            bytes memory rt = _file("f1600_65.hex");
            vm.broadcast();
            helper = _create(abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt));
        }
        require(helper.codehash == F1600_V20_CODEHASH, "f1600HelperMldsaV20: codehash");
        _log("f1600HelperMldsaV20", helper, isNew);
        vm.serializeAddress(o, "f1600HelperMldsaV20", helper);

        isNew = v22 == address(0);
        if (isNew) {
            v22 = _createBig(V22_GAS, abi.encodePacked(type(ZKNOX_dilithium65).creationCode, abi.encode(helper)));
        }
        _log("mldsa65V22", v22, isNew);
        vm.serializeAddress(o, "mldsa65V22", v22);

        address wire = _has("mldsaWire");
        isNew = wire == address(0);
        if (isNew) {
            vm.broadcast();
            wire = _create(abi.encodePacked(type(ZKNOX_mldsa_wire).creationCode, abi.encode(address(0), v22, address(0))));
        }
        require(ZKNOX_mldsa_wire(wire).verifier65() == v22, "mldsaWire: other verifier (FORCE=1 to redeploy)");
        _log("mldsaWire", wire, isNew);
        vm.serializeAddress(o, "mldsaWire", wire);

        _slab(o, helper);

        address impl = _has("pqAccountImplementationV7");
        isNew = impl == address(0);
        if (isNew) {
            vm.broadcast();
            impl = _create(
                abi.encodePacked(type(PQAccount).creationCode, abi.encode(frameOps, 0, bytes32(0), address(0), address(0)))
            );
        }
        _log("pqAccountImplementationV7", impl, isNew);
        vm.writeJson(vm.serializeAddress(o, "pqAccountImplementationV7", impl), path);
    }

    function _slab(string memory o, address helper) internal {
        address slabImpl = _has("mldsa65pSlabImpl");
        bool isNew = slabImpl == address(0);
        string memory layout;
        if (isNew) {
            layout = _layout();
            bool g3 = keccak256(bytes(layout)) == keccak256("G3");
            // DFQ65G3 embeds the SHAKE helper; DFQ65X2 takes its address
            bytes memory init =
                g3 ? _file("DFQ65G3.bin") : abi.encodePacked(_file("DFQ65X2.bin"), abi.encode(helper));
            // the constructor of DFQ65X2 creates a second contract: ~46 kB of code in all
            slabImpl = _createBig(g3 ? G3_GAS : X2_GAS, init);
        } else {
            layout = vm.parseJsonString(json, ".mldsa65pLayout");
        }
        console.log("mldsa65pLayout", layout);
        _log("mldsa65pSlabImpl", slabImpl, isNew);
        vm.serializeAddress(o, "mldsa65pSlabImpl", slabImpl);
        vm.serializeString(o, "mldsa65pLayout", layout);

        address slab = isNew ? address(0) : _has("mldsa65pSlab_7913");
        isNew = slab == address(0);
        if (isNew) {
            vm.broadcast();
            slab = _create(abi.encodePacked(type(ZKNOX_mldsa65p_slab_7913).creationCode, abi.encode(slabImpl)));
        }
        require(ZKNOX_mldsa65p_slab_7913(slab).implementation() == slabImpl, "mldsa65pSlab_7913: other implementation (FORCE=1)");
        _log("mldsa65pSlab_7913", slab, isNew);
        vm.serializeAddress(o, "mldsa65pSlab_7913", slab);
    }
}
