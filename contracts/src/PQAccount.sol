// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7913SignatureVerifier} from "./IERC7913SignatureVerifier.sol";
import {PQFrameOpsCode} from "./frame/PQFrameOpsCode.sol";

/// @title PQAccount: a post-quantum account (ML-DSA-65 or Falcon-1024), one code for two uses:
///        - an account deployed as a contract, sender of EIP-8141 frame transactions;
///        - the EIP-7702 delegate of an EOA, whose ECDSA key can then be disabled (EIP-7851), driven by a relayer.
/// @notice Two ways to authorize:
///         - frame transactions: a PROOF frame proves the claim (proofVerifier, pkHash, sig hash); `verify()` (VERIFY
///           frame) tests it with HASCLAIM and APPROVEs the scope the frame allows; `execute()` (SENDER frame) runs
///           the calls.
///         - relayed: anyone submits `executeRelayed()` with the key and a signature over an EIP-712 digest, checked
///           by the ERC-7913 `relayVerifier`.
///         - sponsored frame transactions (relayed inside 8141): `verifySponsored()` approves EXECUTION only when
///           every SENDER frame is `executeRelayed` on this account; a sponsor's VERIFY frame approves payment; the
///           PQ signature is checked by executeRelayed in the SENDER frame, outside the validation prefix.
///         hegota-devnet-1: both frame layouts above are valid in blocks but outside the public mempool, which only takes
///         protocol PROOF verifiers and a self-paying sender. The delegate to use there is PQGasGate
///         (yul/PQGasGate.yul), which forwards to this code and adds a secp256k1 gas key: that key pays, and
///         executeRelayed still checks the PQ signature.
/// @dev The EIP-8141 / EIP-7851 instructions (APPROVE, TXPARAM, FRAMEDATALOAD, FRAMEPARAM, HASCLAIM,
///      SETSELFDELEGATE) live in a
///      separate module, PQFrameOps (yul/PQFrameOps.yul, 370 bytes), reached by DELEGATECALL so that ADDRESS
///      stays this account, which is what APPROVE and SETSELFDELEGATE act on. Its address is an immutable of this
///      code, checked by codehash at construction. `_frameVerifyAndApprove`, `_frameApproveSponsored` and
///      `_setSelfDelegate` are the only places that use it; tests override them (revm does not know these instructions).
contract PQAccount {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    /// @custom:storage-location erc7201:pqh.storage.PQAccount
    struct AccountStorage {
        uint8 scheme; // 1 = ML-DSA-65, 2 = Falcon-1024, 3 = SHRINCS (SHA-256), 4 = HSS, 5 = ML-DSA-65p, 6 = ETHSHRINCS (SHRINCS with Keccak-256) (informative: the verifiers fix the scheme)
        bytes32 pkHash; // keccak256(verifierPk); zero = not initialized
        address relayVerifier; // ERC-7913 verifier for executeRelayed / isValidSignature
        address proofVerifier; // EIP-8141 PROOF frame verifier, the `verifier` operand of HASCLAIM
        uint256 relayNonce;
    }

    // keccak256(abi.encode(uint256(keccak256("pqh.storage.PQAccount")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant STORAGE_SLOT = 0x8262e130f365101acfd968434b06f1fdc59fd099f549196b1ed085efeeec8000;

    uint8 public constant SCHEME_MLDSA65 = 1;
    uint8 public constant SCHEME_FALCON1024 = 2;
    /// @notice SHRINCS draft BIP (SHA-256), verifier ZKNOX_shrincs
    uint8 public constant SCHEME_SHRINCS = 3;
    uint8 public constant SCHEME_HSS = 4;
    /// @notice ML-DSA-65 with the expanded key stored on chain (key-data contracts), verifierPk = their addresses
    uint8 public constant SCHEME_MLDSA65P = 5;
    /// @notice ETHSHRINCS: SHRINCS with Keccak-256 instead of SHA-256 (verifier ZKNOX_ethshrincs)
    uint8 public constant SCHEME_ETHSHRINCS = 6;

    bytes4 internal constant ERC7913_SUCCESS = 0x024ad318; // IERC7913SignatureVerifier.verify.selector
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant RELAYED_EXECUTION_TYPEHASH =
        keccak256("RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)");
    /// @notice ERC-1271 messages are checked over messageDigest(hash), never over the raw hash (audit 2026-12-16): a
    ///         signature is bound to this account and this chain, and cannot double as a RelayedExecution
    bytes32 public constant MESSAGE_TYPEHASH = keccak256("PQAccountMessage(bytes32 hash)");
    bytes32 internal constant NAME_HASH = keccak256("PQAccount");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    /// @notice this code's own address: the delegate SETSELFDELEGATE records (0xef0101 || implementation)
    address public immutable implementation;
    /// @notice the PQFrameOps module (EIP-8141 / EIP-7851 instructions), reached by DELEGATECALL only
    address public immutable frameOps;

    event Initialized(uint8 scheme, bytes32 indexed pkHash, address relayVerifier, address proofVerifier);
    event KeyRotated(bytes32 indexed oldPkHash, uint8 scheme, bytes32 indexed pkHash, address relayVerifier, address proofVerifier);
    event Executed(uint256 calls);
    event RelayedExecuted(uint256 indexed nonce, address indexed relayer, uint256 calls);
    event EcdsaDisabled(address implementation);

    error AlreadyInitialized();
    error NotInitialized();
    error BadInit();
    error OnlySelf();
    error Expired(uint256 deadline);
    error BadNonce(uint256 got, uint256 expected);
    error WrongKey();
    error BadSignature();
    error NoProofVerifier();
    error NotSignedByOwner(bytes32 key); // the revert of PQFrameOps.verifyAndApprove: no proof of `key` over the signature hash
    error CallFailed(uint256 index, bytes reason);
    error BadFrameOps();
    error FrameOpFailed(bytes reason);
    /// @notice also the revert of PQFrameOps.approveSponsoredExecution. reason 1: the VERIFY frame's allowed scope
    ///         is not APPROVE_EXECUTION; 2: a SENDER frame targets another account; 3: a SENDER frame's data does
    ///         not start with executeRelayed's selector; 4: no SENDER frame (frameIndex = frame count).
    error SponsoredRejected(uint256 reason, uint256 frameIndex);

    /// @param frameOps_ the PQFrameOps module (codehash PQFrameOpsCode.CODEHASH)
    /// @param scheme_, pkHash_, relayVerifier_, proofVerifier_ pkHash_ = 0 for the shared implementation (7702
    ///        delegate, initialized later by each EOA); non-zero to initialize an account deployed for one key.
    constructor(
        address frameOps_,
        uint8 scheme_,
        bytes32 pkHash_,
        address relayVerifier_,
        address proofVerifier_
    ) payable {
        if (frameOps_.codehash != _frameOpsCodehash()) revert BadFrameOps();
        frameOps = frameOps_;
        implementation = address(this);
        if (pkHash_ != bytes32(0)) _initialize(scheme_, pkHash_, relayVerifier_, proofVerifier_);
    }

    receive() external payable {}

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    // ---- setup ------------------------------------------------------------------------------------------------

    /// @notice One-time setup. EIP-7702: the EOA calls itself in (or after) its type-4 transaction, so
    ///         msg.sender == address(this); nobody else can initialize it.
    function initialize(uint8 scheme_, bytes32 pkHash_, address relayVerifier_, address proofVerifier_)
        external
        onlySelf
    {
        _initialize(scheme_, pkHash_, relayVerifier_, proofVerifier_);
    }

    function _initialize(uint8 scheme_, bytes32 pkHash_, address relayVerifier_, address proofVerifier_) internal {
        if (_s().pkHash != bytes32(0)) revert AlreadyInitialized();
        _setKey(scheme_, pkHash_, relayVerifier_, proofVerifier_);
        emit Initialized(scheme_, pkHash_, relayVerifier_, proofVerifier_);
    }

    /// @notice Replaces the account's key (and scheme / verifiers), authorized by the CURRENT key: only reachable
    ///         through execute (8141 SENDER frame, or the EOA itself before EIP-7851) or executeRelayed (a PQ
    ///         signature of the current key over a call to rotateKey). For stateful keys (SHRINCS, HSS) nearing
    ///         exhaustion, a compromised key, or a scheme change. The relay nonce keeps counting (no replay of
    ///         signatures made under the old key).
    function rotateKey(uint8 scheme_, bytes32 pkHash_, address relayVerifier_, address proofVerifier_)
        external
        onlySelf
    {
        bytes32 old = _s().pkHash;
        if (old == bytes32(0)) revert NotInitialized();
        _setKey(scheme_, pkHash_, relayVerifier_, proofVerifier_);
        emit KeyRotated(old, scheme_, pkHash_, relayVerifier_, proofVerifier_);
    }

    function _setKey(uint8 scheme_, bytes32 pkHash_, address relayVerifier_, address proofVerifier_) internal {
        if (pkHash_ == bytes32(0) || scheme_ == 0 || scheme_ > SCHEME_ETHSHRINCS) revert BadInit();
        if (relayVerifier_ == address(0) && proofVerifier_ == address(0)) revert BadInit();
        AccountStorage storage s = _s();
        s.scheme = scheme_;
        s.pkHash = pkHash_;
        s.relayVerifier = relayVerifier_;
        s.proofVerifier = proofVerifier_;
    }

    // ---- EIP-8141 frames --------------------------------------------------------------------------------------

    /// @notice VERIFY frame: requires a proven claim (proofVerifier, pkHash, signature hash), tested with HASCLAIM, then APPROVE(the scope
    ///         the frame's flags allow): execution and payment when this account is the sender (flags 3), payment
    ///         only when it sponsors (flags 1). APPROVE ends the frame (inside PQFrameOps).
    function verify() external {
        AccountStorage storage s = _s();
        if (s.pkHash == bytes32(0)) revert NotInitialized();
        address pv = s.proofVerifier;
        if (pv == address(0)) revert NoProofVerifier();
        _frameVerifyAndApprove(pv, s.pkHash);
    }

    /// @notice VERIFY frame of the sponsored route (EIP-8141 "canonical paymaster" prefix shape
    ///         `only_verify | pay`, with a secp256k1 sponsor approving payment in the next frame):
    ///         APPROVEs EXECUTION only, without any PROOF claim, and only if
    ///           - this frame's allowed scope (its flags) is exactly APPROVE_EXECUTION, and
    ///           - every SENDER frame of the transaction targets this account (null target or sender) and its data
    ///             starts with the `executeRelayed` selector, and there is at least one.
    ///         Otherwise reverts SponsoredRejected(reason, frameIndex) (reasons: see PQFrameOps). The PQ signature
    ///         is then checked in the SENDER frame by executeRelayed (ERC-7913 verifier, relay nonce, deadline),
    ///         outside the validation prefix, so the public mempool's MAX_VERIFY_GAS does not apply to it.
    /// @dev Why a separate function rather than a fallback inside verify(): verify() keeps its exact behavior
    ///      (no claim = NotSignedByOwner, never a silent downgrade to the sponsored mode), and this path reads no
    ///      storage at all (no mempool dependency beyond the transaction itself). Whoever builds the transaction
    ///      chooses the VERIFY data, so each function must be safe on its own: this one only lets the SENDER
    ///      frames call executeRelayed on this account, which anyone can already call directly.
    ///      Residual effect: a third party who pays the gas can consume this account's protocol nonce (APPROVE of
    ///      the payment increments it) with a SENDER frame that reverts; no funds can move without a valid PQ
    ///      signature over the EIP-712 digest and the current relay nonce.
    function verifySponsored() external {
        _frameApproveSponsored(this.executeRelayed.selector);
    }

    /// @notice SENDER frame (caller = tx.sender = this account), or the EOA's own transaction under EIP-7702.
    function execute(Call[] calldata calls) external payable onlySelf {
        _executeBatch(calls);
        emit Executed(calls.length);
    }

    // ---- relayer route ----------------------------------------------------------------------------------------

    /// @notice Runs `calls` signed by the account's PQ key, submitted by anyone (the relayer pays the gas).
    /// @param pk the verifierPk (SPEC §1): keccak256(pk) must be pkHash; ML-DSA-65: or a wire key (see _checkRelay)
    /// @param sig the verifierSig (SPEC §1) over relayDigest(calls, nonce, deadline)
    function executeRelayed(
        Call[] calldata calls,
        uint256 nonce,
        uint256 deadline,
        bytes calldata pk,
        bytes calldata sig
    ) external payable {
        AccountStorage storage s = _s();
        if (s.pkHash == bytes32(0)) revert NotInitialized();
        if (block.timestamp > deadline) revert Expired(deadline);
        uint256 expected = s.relayNonce;
        if (nonce != expected) revert BadNonce(nonce, expected);
        bytes32 digest = relayDigest(hashCalls(calls), nonce, deadline);
        (bool rightKey, bool valid) = _checkRelay(s, pk, digest, sig);
        if (!rightKey) revert WrongKey();
        if (!valid) revert BadSignature();
        s.relayNonce = expected + 1;
        _executeBatch(calls);
        emit RelayedExecuted(nonce, msg.sender, calls.length);
    }

    /// @notice callsHash = keccak256(abi.encode(calls)), calls as the ABI type (address,uint256,bytes)[]
    function hashCalls(Call[] calldata calls) public pure returns (bytes32) {
        return keccak256(abi.encode(calls));
    }

    /// @notice EIP-712 digest: domain ("PQAccount", "1", chainid, address(this)),
    ///         RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)
    function relayDigest(bytes32 callsHash, uint256 nonce, uint256 deadline) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(RELAYED_EXECUTION_TYPEHASH, callsHash, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    // ---- EIP-7851 ---------------------------------------------------------------------------------------------

    /// @notice Disables the EOA's ECDSA key for good: SETSELFDELEGATE(implementation) records
    ///         0xef0101 || implementation, written when the top-level frame ends without reverting.
    ///         Only for an EOA delegated (EIP-7702) to this code; on a deployed contract SETSELFDELEGATE halts.
    function disableEcdsa() external onlySelf {
        emit EcdsaDisabled(implementation);
        _setSelfDelegate(implementation);
    }

    // ---- ERC-1271 ---------------------------------------------------------------------------------------------

    /// @notice signature = abi.encode(bytes verifierPk or ML-DSA-65 wire key, bytes verifierSig), checked by relayVerifier on
    ///         messageDigest(hash) (not on `hash`): the key signs a digest bound to this account and chain, in its own
    ///         EIP-712 type, so a message signature is neither valid for another account holding the same key, nor on
    ///         another chain, nor a RelayedExecution authorization (audit 2026-12-16).
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        AccountStorage storage s = _s();
        if (s.pkHash == bytes32(0)) return ERC1271_INVALID;
        (bytes memory pk, bytes memory sig) = abi.decode(signature, (bytes, bytes));
        (, bool valid) = _checkRelay(s, pk, messageDigest(hash), sig);
        return valid ? ERC1271_MAGIC : ERC1271_INVALID;
    }

    /// @notice What the PQ key signs for an ERC-1271 message `hash`: EIP-712, domain ("PQAccount", "1", chainid,
    ///         address(this)), PQAccountMessage(bytes32 hash).
    function messageDigest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), keccak256(abi.encode(MESSAGE_TYPEHASH, hash))));
    }

    // ---- views ------------------------------------------------------------------------------------------------

    function scheme() external view returns (uint8) {
        return _s().scheme;
    }

    function pkHash() external view returns (bytes32) {
        return _s().pkHash;
    }

    function relayVerifier() external view returns (address) {
        return _s().relayVerifier;
    }

    function proofVerifier() external view returns (address) {
        return _s().proofVerifier;
    }

    function relayNonce() external view returns (uint256) {
        return _s().relayNonce;
    }

    // ---- internals --------------------------------------------------------------------------------------------

    function _s() internal pure returns (AccountStorage storage s) {
        assembly {
            s.slot := STORAGE_SLOT
        }
    }

    function _frameOpsCodehash() internal pure virtual returns (bytes32) {
        return PQFrameOpsCode.CODEHASH;
    }

    /// @dev Key commitment and signature. Either `pk` is the committed verifierPk (keccak256(pk) == pkHash, every
    ///      scheme), or, for ML-DSA-65 only (V7), `pk` is a compact transport of it ("wire key", ETHDILITHIUM
    ///      ZKNOX_mldsa_wire): the verifier rebuilds the expanded key and returns its keccak256 as a second word,
    ///      which must equal pkHash. The commitment, so the account's key, is the same in both cases.
    ///      `valid` implies `rightKey`.
    function _checkRelay(AccountStorage storage s, bytes memory pk, bytes32 digest, bytes memory sig)
        internal
        view
        returns (bool rightKey, bool valid)
    {
        if (keccak256(pk) == s.pkHash) return (true, _verifyRelay(s.relayVerifier, pk, digest, sig));
        if (s.scheme != SCHEME_MLDSA65) return (false, false);
        (bool ok, bytes memory ret) =
            s.relayVerifier.staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (pk, digest, sig)));
        // exactly two words: an ordinary ERC-7913 verifier returns one, an address without code none
        if (!ok || ret.length != 64) return (false, false);
        (bytes32 r, bytes32 keyHash) = abi.decode(ret, (bytes32, bytes32));
        rightKey = keyHash == s.pkHash;
        valid = rightKey && bytes4(r) == ERC7913_SUCCESS;
    }

    function _verifyRelay(address verifier, bytes memory pk, bytes32 digest, bytes memory sig)
        internal
        view
        returns (bool)
    {
        if (verifier == address(0)) return false;
        try IERC7913SignatureVerifier(verifier).verify(pk, digest, sig) returns (bytes4 r) {
            return r == ERC7913_SUCCESS;
        } catch {
            return false;
        }
    }

    function _executeBatch(Call[] calldata calls) internal {
        for (uint256 i = 0; i < calls.length; i++) {
            Call calldata c = calls[i];
            (bool ok, bytes memory ret) = c.to.call{value: c.value}(c.data);
            if (!ok) revert CallFailed(i, ret);
        }
    }

    /// @dev HASCLAIM + APPROVE, in PQFrameOps (DELEGATECALL keeps ADDRESS = this account). APPROVE ends the
    ///      module's frame like RETURN, so a successful DELEGATECALL means the approval was recorded.
    function _frameVerifyAndApprove(address verifier, bytes32 key) internal virtual {
        _delegateFrameOps(abi.encodeWithSelector(0x39780073, verifier, key)); // verifyAndApprove(address,bytes32)
    }

    /// @dev FRAMEPARAM / FRAMEDATALOAD checks + APPROVE(EXECUTION), in PQFrameOps (approveSponsoredExecution).
    function _frameApproveSponsored(bytes4 selector) internal virtual {
        _delegateFrameOps(abi.encodeWithSelector(0xa1b730e4, selector)); // approveSponsoredExecution(bytes4)
    }

    /// @dev SETSELFDELEGATE, in PQFrameOps (DELEGATECALL keeps ADDRESS = the EOA, the EIP-7851 authority).
    function _setSelfDelegate(address delegate) internal virtual {
        _delegateFrameOps(abi.encodeWithSelector(0xaa120081, delegate)); // setSelfDelegate(address)
    }

    /// @dev DELEGATECALL with GAS immediately before it (EIP-8141 mempool rule: GAS only when followed by *CALL).
    ///      NotSignedByOwner and SponsoredRejected reverts are bubbled as is, any other failure is wrapped in
    ///      FrameOpFailed.
    function _delegateFrameOps(bytes memory data) private {
        address ops = frameOps;
        bool ok;
        assembly ("memory-safe") {
            ok := delegatecall(gas(), ops, add(data, 32), mload(data), 0, 0)
        }
        if (!ok) {
            bytes memory ret = new bytes(0);
            assembly ("memory-safe") {
                let n := returndatasize()
                ret := mload(0x40)
                mstore(ret, n)
                returndatacopy(add(ret, 32), 0, n)
                mstore(0x40, add(add(ret, 32), and(add(n, 31), not(31))))
            }
            if (
                (ret.length == 36 && bytes4(ret) == NotSignedByOwner.selector)
                    || (ret.length == 68 && bytes4(ret) == SponsoredRejected.selector)
            ) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
            revert FrameOpFailed(ret);
        }
    }
}
