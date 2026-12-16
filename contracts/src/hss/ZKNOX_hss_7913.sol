// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7913SignatureVerifier} from "../IERC7913SignatureVerifier.sol";

/// @title ZKNOX_hss_7913: ERC-7913 verifier of HSS / LMS signatures (RFC 8554, RFC 9858, NIST SP 800-208).
/// @notice Any number of levels (1 to 8) and every SHA-256 and SHA-256/192 LMS and LM-OTS type of RFC 8554 and
///         RFC 9858; the hash is the SHA-256 precompile (0x02). Formats are the RFC ones, unchanged
///         (pq-hegota SPEC.md §1, scheme 4):
///         key       = HSS public key: u32(L) || u32(LMS type) || u32(LM-OTS type) || I (16) || root (m);
///                     52 bytes for the ZKNOX Keycard set (L = 2, LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W2)
///         signature = HSS signature: u32(L - 1) || (LMS signature || child public key) x (L - 1) || LMS signature;
///                     5212 bytes for the Keycard set
///         hash      = the 32-byte message signed by the bottom tree
///         Returns 0x024ad318 on success, 0xffffffff otherwise; never reverts on a malformed key or signature.
/// @dev    Stateless: the one-time-signature counter lives with the signer (Keycard, Ledger app, soft keystore).
///         Uses STATICCALL to the SHA-256 precompile, so it is a relay verifier (executeRelayed / ERC-1271),
///         not a PROOF frame verifier.
contract ZKNOX_hss_7913 is IERC7913SignatureVerifier {
    uint16 internal constant D_PBLC = 0x8080;
    uint16 internal constant D_MESG = 0x8181;
    uint16 internal constant D_LEAF = 0x8282;
    uint16 internal constant D_INTR = 0x8383;

    /// @notice ISigVerifier compatibility: the key is its own handle; only its shape is checked.
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        require(key.length >= 52 && key.length <= 60, "invalid key length");
        return key;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return hssVerify(key, abi.encodePacked(hash), signature)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    /// @notice HSS verification of an arbitrary message (RFC 8554 section 6.3).
    function hssVerify(bytes calldata pub, bytes memory message, bytes calldata sig) public view returns (bool) {
        if (pub.length < 4 || sig.length < 4) return false;
        uint256 levels = _u32(pub, 0);
        if (levels == 0 || levels > 8 || _u32(sig, 0) != levels - 1) return false;
        bytes calldata key = pub[4:];
        uint256 off = 4;
        for (uint256 l = 1; l < levels; l++) {
            (bool okLen, uint256 len) = _lmsSigLen(sig, off);
            if (!okLen) return false;
            bytes calldata signed = sig[off:off + len];
            off += len;
            if (sig.length < off + 4) return false;
            (bool okT, uint256 m,) = _lms(_u32(sig, off));
            if (!okT || sig.length < off + 24 + m) return false;
            bytes calldata child = sig[off:off + 24 + m];
            off += 24 + m;
            if (!_lmsVerify(key, child, signed)) return false;
            key = child;
        }
        return _lmsVerify(key, message, sig[off:]);
    }

    /// @notice LMS verification (RFC 8554 section 5.4.2).
    function lmsVerify(bytes calldata pub, bytes memory message, bytes calldata sig) external view returns (bool) {
        return _lmsVerify(pub, message, sig);
    }

    // ---------------------------------------------------------------------------------------------- internals

    function _u32(bytes calldata b, uint256 off) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(224, calldataload(add(b.offset, off)))
        }
    }

    /// LMS typecode -> (known, m, h)
    function _lms(uint256 t) private pure returns (bool, uint256, uint256) {
        if (t >= 5 && t <= 9) return (true, 32, 5 * (t - 4));
        if (t >= 10 && t <= 14) return (true, 24, 5 * (t - 9));
        return (false, 0, 0);
    }

    /// LM-OTS typecode -> (known, n, w, p, ls)
    function _ots(uint256 t) private pure returns (bool, uint256, uint256, uint256, uint256) {
        if (t == 1) return (true, 32, 1, 265, 7);
        if (t == 2) return (true, 32, 2, 133, 6);
        if (t == 3) return (true, 32, 4, 67, 4);
        if (t == 4) return (true, 32, 8, 34, 0);
        if (t == 5) return (true, 24, 1, 200, 8);
        if (t == 6) return (true, 24, 2, 101, 6);
        if (t == 7) return (true, 24, 4, 51, 4);
        if (t == 8) return (true, 24, 8, 26, 0);
        return (false, 0, 0, 0, 0);
    }

    function _lmsSigLen(bytes calldata sig, uint256 off) private pure returns (bool, uint256) {
        if (sig.length < off + 8) return (false, 0);
        (bool okO, uint256 n,, uint256 p,) = _ots(_u32(sig, off + 4));
        if (!okO) return (false, 0);
        uint256 o = 8 + n * (p + 1);
        if (sig.length < off + o + 4) return (false, 0);
        (bool okL, uint256 m, uint256 h) = _lms(_u32(sig, off + o));
        if (!okL) return (false, 0);
        uint256 len = o + 4 + m * h;
        if (sig.length < off + len) return (false, 0);
        return (true, len);
    }

    function _lmsVerify(bytes calldata pub, bytes memory message, bytes calldata sig) private view returns (bool) {
        if (pub.length < 8) return false;
        uint256 lmsType = _u32(pub, 0);
        uint256 otsType = _u32(pub, 4);
        (bool okL, uint256 m, uint256 h) = _lms(lmsType);
        (bool okO, uint256 n, uint256 w, uint256 p, uint256 ls) = _ots(otsType);
        if (!okL || !okO) return false;
        if (pub.length != 24 + m || sig.length != 12 + n * (p + 1) + m * h) return false;
        uint256 q = _u32(sig, 0);
        uint256 otsLen = 4 + n * (p + 1);
        if (_u32(sig, 4) != otsType || _u32(sig, 4 + otsLen) != lmsType || q >= (1 << h)) return false;
        bytes32 I;
        assembly ("memory-safe") {
            I := and(calldataload(add(pub.offset, 8)), not(sub(shl(128, 1), 1)))
        }
        bytes32 k = _otsCandidate(I, q, sig[4:4 + otsLen], message, n, w, p, ls);
        bytes32 maskM = _mask(m);
        uint256 r = (1 << h) + q;
        bytes32 tmp;
        uint256 pathOff = 8 + otsLen;
        assembly ("memory-safe") {
            let b := mload(0x40)
            // T = H(I || u32(r) || D_LEAF || K)
            mstore(b, I)
            mstore(add(b, 16), shl(224, r))
            mstore(add(b, 20), shl(240, D_LEAF))
            mstore(add(b, 22), k)
            if iszero(staticcall(gas(), 2, b, add(22, n), 0x00, 0x20)) { revert(0, 0) }
            tmp := and(mload(0x00), maskM)
            for { let i := 0 } lt(i, h) { i := add(i, 1) } {
                let sib := and(calldataload(add(sig.offset, add(pathOff, mul(i, m)))), maskM)
                mstore(add(b, 16), shl(224, shr(1, r)))
                mstore(add(b, 20), shl(240, D_INTR))
                switch and(r, 1)
                case 1 {
                    mstore(add(b, 22), sib)
                    mstore(add(b, add(22, m)), tmp)
                }
                default {
                    mstore(add(b, 22), tmp)
                    mstore(add(b, add(22, m)), sib)
                }
                if iszero(staticcall(gas(), 2, b, add(22, mul(2, m)), 0x00, 0x20)) { revert(0, 0) }
                tmp := and(mload(0x00), maskM)
                r := shr(1, r)
            }
        }
        bytes32 root;
        assembly ("memory-safe") {
            root := and(calldataload(add(pub.offset, 24)), maskM)
        }
        return tmp == root;
    }

    function _mask(uint256 n) private pure returns (bytes32) {
        return n == 32 ? bytes32(type(uint256).max) : bytes32(~((uint256(1) << (8 * (32 - n))) - 1));
    }

    /// Kc of RFC 8554 algorithm 4b. ots = u32(type) || C || y[0..p-1].
    function _otsCandidate(
        bytes32 I,
        uint256 q,
        bytes calldata ots,
        bytes memory message,
        uint256 n,
        uint256 w,
        uint256 p,
        uint256 ls
    ) private view returns (bytes32 kc) {
        bytes32 maskN = _mask(n);
        assembly ("memory-safe") {
            let free := mload(0x40)
            // Q = H(I || u32(q) || D_MESG || C || message)
            let b := free
            let mlen := mload(message)
            mstore(b, I)
            mstore(add(b, 16), shl(224, q))
            mstore(add(b, 20), shl(240, D_MESG))
            calldatacopy(add(b, 22), add(ots.offset, 4), n)
            mcopy(add(b, add(22, n)), add(message, 32), mlen)
            if iszero(staticcall(gas(), 2, b, add(add(22, n), mlen), 0x00, 0x20)) { revert(0, 0) }
            let Q := and(mload(0x00), maskN)

            // S = Q || u16(checksum << ls), at s
            let s := add(b, add(add(22, n), add(mlen, 32)))
            let wmax := sub(shl(w, 1), 1)
            let per := div(8, w)
            mstore(s, Q)
            let sum := 0
            let digits := div(mul(n, 8), w)
            for { let i := 0 } lt(i, digits) { i := add(i, 1) } {
                let byt := byte(0, mload(add(s, div(mul(i, w), 8))))
                let c := and(shr(sub(8, add(mul(w, mod(i, per)), w)), byt), wmax)
                sum := add(sum, sub(wmax, c))
            }
            mstore(add(s, n), shl(240, and(shl(ls, sum), 0xffff)))

            // chain buffer: I || u32(q) || u16(i) || u8(j) || x  (23 + n, 32 bytes of output room)
            let cb := add(s, 64)
            mstore(cb, I)
            mstore(add(cb, 16), shl(224, q))
            // z buffer: I || u32(q) || D_PBLC || z[0..p-1]
            let zb := add(cb, 64)
            mstore(zb, I)
            mstore(add(zb, 16), shl(224, q))
            mstore(add(zb, 20), shl(240, D_PBLC))
            let cl := add(23, n)
            for { let i := 0 } lt(i, p) { i := add(i, 1) } {
                let a := and(shr(sub(8, add(mul(w, mod(i, per)), w)), byte(0, mload(add(s, div(mul(i, w), 8))))), wmax)
                mstore(add(cb, 20), shl(240, i))
                calldatacopy(add(cb, 23), add(ots.offset, add(4, mul(n, add(i, 1)))), n)
                for { let j := a } lt(j, wmax) { j := add(j, 1) } {
                    mstore8(add(cb, 22), j)
                    if iszero(staticcall(gas(), 2, cb, cl, add(cb, 23), 0x20)) { revert(0, 0) }
                }
                mstore(add(zb, add(22, mul(n, i))), and(mload(add(cb, 23)), maskN))
            }
            if iszero(staticcall(gas(), 2, zb, add(22, mul(n, p)), 0x00, 0x20)) { revert(0, 0) }
            kc := and(mload(0x00), maskN)
        }
    }
}
