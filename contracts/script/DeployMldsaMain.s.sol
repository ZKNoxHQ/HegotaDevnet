// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Script.sol";
import {Tagged} from "./Tagged.sol";
import {PQFrameOpsCode} from "../src/frame/PQFrameOpsCode.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {ZKNOX_dilithium65} from "../src/vendor/ethdilithium-main/ZKNOX_dilithium65.sol";
import {ZKNOX_mldsa_wire4x} from "../src/vendor/ethdilithium-main/ZKNOX_mldsa_wire4x.sol";
import {ZKNOX_mldsa65p_hinted_7913} from "../src/mldsa65p/ZKNOX_mldsa65p_hinted_7913.sol";

/// Incremental deployment of ML-DSA-65 (scheme 1, ETHDILITHIUM main) and ML-DSA-65p (scheme 5, same
/// repository, hinted verifiers), on a chain that already has `frameOpsV2` (Deploy.s.sol or DeploySponsored.s.sol). Deploys what
/// deployments/<chainid>.json lacks:
///   1. Keccak-f[1600] helper V20                     -> `f1600HelperMldsaV20`
///   2. ZKNOX_dilithium65 V22 (helper)                -> `mldsa65V22`       (reuses `mldsa65` if it already is V22)
///   3. four-way Keccak-f[1600] helper                -> `mldsaKeccak4x`    (EIP-8024 build if the node executes DUPN)
///      ZKNOX_mldsa_wire4x (V22, helper)              -> `mldsaWire4x`      relayVerifier of scheme 1
///   4. four-way SHAKE256 helper                      -> `mldsa65pHintHelper`
///   5. DFQ65G3H or DFQ65X2H (4)                      -> `mldsa65pHintedImpl`, `mldsa65pLayout` = "G3" | "X2"
///   6. ZKNOX_mldsa65p_hinted_7913 (5)                -> `mldsa65pHinted_7913` relayVerifier of scheme 5
///   7. PQAccount(frameOpsV2, 0, 0, 0, 0)             -> `pqAccountImplementationV7` (accepts wire keys)
/// Every existing key is kept: the accounts created before keep their verifiers. FORCE=1 redeploys all of them.
///
/// `mldsa65pKeyFactory` is the contract whose deployCode() creates the key contracts: the `mldsa65pSlab_7913` of v28 if
/// the chain has one with the same layout (its keys are reused, `register` is the only transaction left), otherwise
/// `mldsa65pHinted_7913` itself.
///
/// `mldsaWire` (v28 to v31) stays in the file for the accounts that use it; it is no longer deployed. KECCAK4X=8024|osaka
/// chooses the build of the four-way helper (22,780 or 7,764 bytes; 43,673 or 49,627 gas per call).
///
/// Layout: the one of the keys already installed, otherwise G3 if the node executes DUPN (EIP-8024, which comes with
/// the 65,536-byte code limit of EIP-7954 in Amsterdam) and the block gas limit leaves room for its creation (~99M gas
/// in one transaction), X2 if not. MLDSA65P_LAYOUT=G3|X2|auto overrides.
///
///   forge script script/DeployMldsaMain.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow \
///     --skip-simulation --disable-code-size-limit
contract DeployMldsaMain is Tagged {
    string internal constant BIN = "src/vendor/ethdilithium-main/bin/";
    bytes32 internal constant F1600_V20_CODEHASH = 0xae0a741ae4e522baeb93134dfa0378854516e1b9e06f049761997f800becac11;
    string internal constant HINTED = "src/vendor/ethdilithium-hinted/bin/";
    /// four-way Keccak-f helpers of DFQ65G3H (EIP-8024) and DFQ65X2H (the constructors pin the same values)
    bytes32 internal constant HINT_HELPER_G_CODEHASH = 0x35c5401ec9737cb52cd8450d4ee8a14aead5be68f29041fb997ed35cd796919b;
    bytes32 internal constant HINT_HELPER_X_CODEHASH = 0x3549af567dd5f19756c059fec35efeb6ba95d4f8e74221df598059940c936b17;
    /// four-way Keccak-f[1600] helpers of ZKNOX_mldsa_wire4x
    bytes32 internal constant K4_8024_CODEHASH = 0x9f98e7bcc4a735ed0cd8c6f967a9a1781ae999c06689383705602afe75565e03;
    bytes32 internal constant K4_OSAKA_CODEHASH = 0x0a5e0d3ef1ebbf9c75084d00da0f2c871c6150bc86f9ba66844b160427e511f3;
    uint256 internal constant K4_GAS = 42_000_000;
    uint256 internal constant WIRE4X_GAS = 42_000_000;
    uint256 internal constant G3_MIN_BLOCK_GAS = 110_000_000;
    /// gas limits of the creations that exceed the usual 50M cap of eth_estimateGas (unused gas is refunded)
    uint256 internal constant V22_GAS = 85_000_000;
    uint256 internal constant X2_GAS = 85_000_000;
    uint256 internal constant HINT_HELPER_GAS = 45_000_000;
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
        return vm.parseBytes(string.concat("0x", vm.trim(vm.readFile(string.concat(BIN, name)))));
    }

    function _hinted(string memory name) internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile(string.concat(HINTED, name))));
    }

    function _log(string memory key, address a, bool isNew) internal pure {
        console.log(string.concat(isNew ? "new   " : "kept  ", key), a);
    }

    function _wire4x(string memory o, address v22) internal {
        address k4 = _has("mldsaKeccak4x");
        bool isNew = k4 == address(0);
        if (isNew) {
            (bool dupn,) = _probe();
            bytes32 want = keccak256(bytes(vm.envOr("KECCAK4X", string("auto"))));
            if (want != keccak256("auto")) {
                dupn = want == keccak256("8024");
                require(dupn || want == keccak256("osaka"), "KECCAK4X: 8024, osaka or auto");
            }
            bytes memory rt = _file(dupn ? "f1600x4_8024.hex" : "f1600x4.hex");
            k4 = _createBig(K4_GAS, abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt));
        }
        require(k4.codehash == K4_8024_CODEHASH || k4.codehash == K4_OSAKA_CODEHASH, "mldsaKeccak4x: codehash");
        _log("mldsaKeccak4x", k4, isNew);
        vm.serializeAddress(o, "mldsaKeccak4x", k4);

        address wire = _has("mldsaWire4x");
        isNew = wire == address(0);
        if (isNew) {
            wire = _createBig(
                WIRE4X_GAS,
                abi.encodePacked(type(ZKNOX_mldsa_wire4x).creationCode, abi.encode(address(0), v22, address(0), k4))
            );
        }
        require(
            ZKNOX_mldsa_wire4x(wire).verifier65() == v22 && ZKNOX_mldsa_wire4x(wire).keccak4x() == k4,
            "mldsaWire4x: other verifier or helper (FORCE=1 to redeploy)"
        );
        _log("mldsaWire4x", wire, isNew);
        vm.serializeAddress(o, "mldsaWire4x", wire);
    }

    /// Does the node execute DUPN (EIP-8024)? And its block gas limit.
    function _probe() internal returns (bool dupn, uint256 gasLimit) {
        try vm.rpc("eth_call", string.concat('[{"input":"', PROBE, '"},"latest"]')) returns (bytes memory r) {
            if (r.length == 64) {
                uint256 word;
                (word, gasLimit) = abi.decode(r, (uint256, uint256));
                dupn = word == 42;
                console.log("probe: DUPN (EIP-8024) ok, block gas limit", gasLimit);
            }
        } catch {
            console.log("probe: the node does not execute DUPN (EIP-8024)");
        }
    }

    function _layout() internal returns (string memory) {
        string memory l = vm.envOr("MLDSA65P_LAYOUT", string("auto"));
        bytes32 h = keccak256(bytes(l));
        if (h == keccak256("G3") || h == keccak256("X2")) return l;
        require(h == keccak256("auto"), "MLDSA65P_LAYOUT: G3, X2 or auto");
        (bool dupn, uint256 gasLimit) = _probe();
        return dupn && gasLimit >= G3_MIN_BLOCK_GAS ? "G3" : "X2";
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

        _wire4x(o, v22);
        _slab(o);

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

    /// Address of `key` if it is in the deployment file with code on this chain, FORCE or not.
    function _present(string memory key) internal view returns (address a) {
        if (!vm.keyExistsJson(json, string.concat(".", key))) return address(0);
        a = vm.parseJsonAddress(json, string.concat(".", key));
        if (a.code.length == 0) a = address(0);
    }

    function _slab(string memory o) internal {
        // Keys already installed have a layout, and the contract that created them (v28: mldsa65pSlab_7913)
        address oldFactory = _present("mldsa65pKeyFactory");
        if (oldFactory == address(0)) oldFactory = _present("mldsa65pSlab_7913");
        string memory oldLayout = vm.keyExistsJson(json, ".mldsa65pLayout") ? vm.parseJsonString(json, ".mldsa65pLayout") : "";

        address impl = _has("mldsa65pHintedImpl");
        bool isNew = impl == address(0);
        string memory layout = oldLayout;
        address hintHelper;
        if (isNew) {
            // the implementation must read the keys already on chain: same layout, unless MLDSA65P_LAYOUT says otherwise
            if (oldFactory == address(0) || bytes(vm.envOr("MLDSA65P_LAYOUT", string(""))).length != 0) layout = _layout();
            bool g3 = keccak256(bytes(layout)) == keccak256("G3");
            bytes32 want = g3 ? HINT_HELPER_G_CODEHASH : HINT_HELPER_X_CODEHASH;
            hintHelper = _has("mldsa65pHintHelper");
            bool newHelper = hintHelper == address(0) || hintHelper.codehash != want;
            if (newHelper) {
                hintHelper = _createBig(HINT_HELPER_GAS, _hinted(g3 ? "hinted-helper65g.bin" : "hinted-helper65x.bin"));
            }
            require(hintHelper.codehash == want, "mldsa65pHintHelper: codehash");
            _log("mldsa65pHintHelper", hintHelper, newHelper);
            // the constructor of DFQ65X2H creates two more contracts
            impl = _createBig(
                g3 ? G3_GAS : X2_GAS,
                abi.encodePacked(_hinted(g3 ? "DFQ65G3H.bin" : "DFQ65X2H.bin"), abi.encode(hintHelper))
            );
        } else {
            hintHelper = vm.parseJsonAddress(json, ".mldsa65pHintHelper");
        }
        console.log("mldsa65pLayout", layout);
        _log("mldsa65pHintedImpl", impl, isNew);
        vm.serializeAddress(o, "mldsa65pHintHelper", hintHelper);
        vm.serializeAddress(o, "mldsa65pHintedImpl", impl);
        vm.serializeString(o, "mldsa65pLayout", layout);

        address hinted = isNew ? address(0) : _has("mldsa65pHinted_7913");
        isNew = hinted == address(0);
        if (isNew) {
            vm.broadcast();
            hinted = _create(abi.encodePacked(type(ZKNOX_mldsa65p_hinted_7913).creationCode, abi.encode(impl)));
        }
        require(ZKNOX_mldsa65p_hinted_7913(hinted).implementation() == impl, "mldsa65pHinted_7913: other implementation (FORCE=1)");
        _log("mldsa65pHinted_7913", hinted, isNew);
        vm.serializeAddress(o, "mldsa65pHinted_7913", hinted);

        bool sameKeys = oldFactory != address(0) && keccak256(bytes(oldLayout)) == keccak256(bytes(layout));
        address factory = sameKeys ? oldFactory : hinted;
        console.log("mldsa65pKeyFactory", factory);
        vm.serializeAddress(o, "mldsa65pKeyFactory", factory);
    }
}
