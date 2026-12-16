#!/usr/bin/env python3
"""Reference for HSS/LMS with SHA-256 and SHA-256/192 (RFC 8554, RFC 9858, NIST SP 800-208).

Written from the RFC pseudo-code, with no code shared with the applet or the host tool. It is checked against the
RFC and NIST ACVP vectors of vectors/, and it models the card in test mode, where every random value of the applet
is replaced by SHA-256(seed || label || index): the card then has to give the same bytes as this file.

  hss_ref.py selftest                         RFC and NIST vectors, then the card model against itself
  hss_ref.py kat [seed-hex]                   the known answers of vectors/card_kat.txt, on stdout
  hss_ref.py verify <pub-hex> <msg-hex> <sig-hex | @file>
"""
import hashlib
import os
import sys

D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"

# typecode: (n, w, p, ls)
LMOTS = {1: (32, 1, 265, 7), 2: (32, 2, 133, 6), 3: (32, 4, 67, 4), 4: (32, 8, 34, 0),
         5: (24, 1, 200, 8), 6: (24, 2, 101, 6), 7: (24, 4, 51, 4), 8: (24, 8, 26, 0)}
# typecode: (m, h)
LMS = {5: (32, 5), 6: (32, 10), 7: (32, 15), 8: (32, 20), 9: (32, 25),
       10: (24, 5), 11: (24, 10), 12: (24, 15), 13: (24, 20), 14: (24, 25)}


def H(n, *parts):
    """SHA-256, or SHA-256/192 when n = 24 (the first 24 bytes, RFC 9858 section 2.1)."""
    return hashlib.sha256(b"".join(parts)).digest()[:n]


def u32(x):
    return x.to_bytes(4, "big")


def u16(x):
    return x.to_bytes(2, "big")


def u8(x):
    return bytes([x])


def coef(S, i, w):
    return (S[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w))) & ((1 << w) - 1)


def cksm(S, n, w, ls):
    total = sum(((1 << w) - 1) - coef(S, i, w) for i in range(n * 8 // w))
    return u16((total << ls) & 0xFFFF)


# ---------------------------------------------------------------- LM-OTS (RFC 8554 section 4)

def ots_secret(n, I, q, i, seed):
    """Appendix A of RFC 8554: x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)."""
    return H(n, I, u32(q), u16(i), u8(0xFF), seed)


def ots_chain(n, I, q, i, x, start, end):
    for j in range(start, end):
        x = H(n, I, u32(q), u16(i), u8(j), x)
    return x


def ots_public(ots, I, q, seed):
    n, w, p, _ = LMOTS[ots]
    ys = b"".join(ots_chain(n, I, q, i, ots_secret(n, I, q, i, seed), 0, (1 << w) - 1) for i in range(p))
    return H(n, I, u32(q), D_PBLC, ys)


def ots_sign(ots, I, q, seed, C, msg):
    n, w, p, ls = LMOTS[ots]
    Q = H(n, I, u32(q), D_MESG, C, msg)
    S = Q + cksm(Q, n, w, ls)
    ys = b"".join(ots_chain(n, I, q, i, ots_secret(n, I, q, i, seed), 0, coef(S, i, w)) for i in range(p))
    return u32(ots) + C + ys


def ots_candidate(I, q, sig, msg):
    ots = int.from_bytes(sig[:4], "big")
    n, w, p, ls = LMOTS[ots]
    if len(sig) != 4 + n * (p + 1):
        raise ValueError("LM-OTS signature length")
    C = sig[4:4 + n]
    Q = H(n, I, u32(q), D_MESG, C, msg)
    S = Q + cksm(Q, n, w, ls)
    zs = b""
    for i in range(p):
        y = sig[4 + n * (i + 1):4 + n * (i + 2)]
        zs += ots_chain(n, I, q, i, y, coef(S, i, w), (1 << w) - 1)
    return H(n, I, u32(q), D_PBLC, zs)


# ---------------------------------------------------------------- LMS (RFC 8554 section 5)

def lms_tree(lms, ots, I, seed):
    m, h = LMS[lms]
    T = [None] * (2 << h)
    for q in range(1 << h):
        r = (1 << h) + q
        T[r] = H(m, I, u32(r), D_LEAF, ots_public(ots, I, q, seed))
    for r in range((1 << h) - 1, 0, -1):
        T[r] = H(m, I, u32(r), D_INTR, T[2 * r], T[2 * r + 1])
    return T


def lms_public(lms, ots, I, T):
    return u32(lms) + u32(ots) + I + T[1]


def lms_sign(lms, ots, I, seed, T, q, C, msg):
    _, h = LMS[lms]
    r = (1 << h) + q
    path = b"".join(T[(r >> k) ^ 1] for k in range(h))
    return u32(q) + ots_sign(ots, I, q, seed, C, msg) + u32(lms) + path


def lms_sig_len(sig):
    """Length of the LMS signature that starts at sig[0], from its two typecodes."""
    ots = int.from_bytes(sig[4:8], "big")
    n, _, p, _ = LMOTS[ots]
    off = 8 + n * (p + 1)
    lms = int.from_bytes(sig[off:off + 4], "big")
    m, h = LMS[lms]
    return off + 4 + m * h


def lms_verify(pub, msg, sig):
    try:
        lms = int.from_bytes(pub[:4], "big")
        ots = int.from_bytes(pub[4:8], "big")
        m, h = LMS[lms]
        n, _, p, _ = LMOTS[ots]
        if len(pub) != 24 + m or len(sig) != 12 + n * (p + 1) + m * h:
            return False
        I, root = pub[8:24], pub[24:]
        q = int.from_bytes(sig[:4], "big")
        ots_len = 4 + n * (p + 1)
        if int.from_bytes(sig[4:8], "big") != ots or int.from_bytes(sig[4 + ots_len:8 + ots_len], "big") != lms:
            return False
        if q >= (1 << h):
            return False
        r = (1 << h) + q
        tmp = H(m, I, u32(r), D_LEAF, ots_candidate(I, q, sig[4:4 + ots_len], msg))
        path = sig[8 + ots_len:]
        for k in range(h):
            sibling = path[k * m:(k + 1) * m]
            tmp = H(m, I, u32(r >> 1), D_INTR, sibling, tmp) if r & 1 else H(m, I, u32(r >> 1), D_INTR, tmp, sibling)
            r >>= 1
        return tmp == root
    except (KeyError, ValueError, IndexError):
        return False


# ---------------------------------------------------------------- HSS (RFC 8554 section 6)

def hss_verify(pub, msg, sig):
    try:
        levels = int.from_bytes(pub[:4], "big")
        if int.from_bytes(sig[:4], "big") != levels - 1:
            return False
        key, off = pub[4:], 4
        for _ in range(levels - 1):
            ln = lms_sig_len(sig[off:])
            signed, off = sig[off:off + ln], off + ln
            lms = int.from_bytes(sig[off:off + 4], "big")
            child = sig[off:off + 24 + LMS[lms][0]]
            off += len(child)
            if not lms_verify(key, child, signed):
                return False
            key = child
        return lms_verify(key, msg, sig[off:])
    except (KeyError, ValueError, IndexError):
        return False


# ---------------------------------------------------------------- the card in test mode

class CardModel:
    """HSS with two levels of LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2, as the applet builds it in test mode.

    Random values of the applet, replaced by D(label, index) = SHA-256(seed || u8(label) || u16(index)):
      0: I of the top tree (16 bytes)      1: SEED of the top tree (24 bytes)
      2: I of bottom tree t (16)           3: SEED of bottom tree t (24)
      4: C of the signature of bottom tree t by leaf t of the top tree (24)
      5: C of signature q (24), q = 32 t + leaf
    """
    LMS_T, OTS_T, LEVELS, H5 = 10, 6, 2, 5

    def __init__(self, seed):
        if len(seed) != 32:
            raise ValueError("test seed: 32 bytes")
        self.seed = seed
        self.I0, self.SEED0 = self.D(0, 0, 16), self.D(1, 0, 24)
        self.T0 = lms_tree(self.LMS_T, self.OTS_T, self.I0, self.SEED0)
        self.bottoms = {}

    def D(self, label, index, length):
        return hashlib.sha256(self.seed + u8(label) + u16(index)).digest()[:length]

    def public_key(self):
        return u32(self.LEVELS) + lms_public(self.LMS_T, self.OTS_T, self.I0, self.T0)

    def bottom(self, t):
        if t not in self.bottoms:
            I1, SEED1 = self.D(2, t, 16), self.D(3, t, 24)
            T1 = lms_tree(self.LMS_T, self.OTS_T, I1, SEED1)
            pub1 = lms_public(self.LMS_T, self.OTS_T, I1, T1)
            sig0 = lms_sign(self.LMS_T, self.OTS_T, self.I0, self.SEED0, self.T0, t, self.D(4, t, 24), pub1)
            self.bottoms[t] = (I1, SEED1, T1, pub1, sig0)
        return self.bottoms[t]

    def tree_signature(self, t):
        """The part of a signature that stays the same for the 32 signatures of bottom tree t (2632 bytes)."""
        _, _, _, pub1, sig0 = self.bottom(t)
        return u32(self.LEVELS - 1) + sig0 + pub1

    def sign(self, q, msg):
        t, leaf = q >> self.H5, q & 31
        I1, SEED1, T1, _, _ = self.bottom(t)
        return self.tree_signature(t) + lms_sign(self.LMS_T, self.OTS_T, I1, SEED1, T1, leaf, self.D(5, q, 24), msg)


KAT_SEED = bytes(range(0x40, 0x60))
# (q, message): the first leaf, the second, the last of the first bottom tree (with the longest message the applet
# takes, 240 bytes), the first two of the second tree, and the last signature of the key
KAT_CASES = [(0, b"keycard-hss"), (1, bytes(32)), (31, bytes(range(240))), (32, b"\x00"), (33, bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")), (1023, b"last")]


def kat_message(q):
    """Message of signature q when a whole key is signed: the cases above, 'message <q>' for the others."""
    return dict(KAT_CASES).get(q, b"message %d" % q)


def kat_text(seed=KAT_SEED):
    card = CardModel(seed)
    every = hashlib.sha256()
    for q in range(1024):
        every.update(card.sign(q, kat_message(q)))
    lines = ["# Known answers of the applet in test mode, produced by ref/hss_ref.py kat.",
             "# all_signatures_sha256: SHA-256 of the 1024 signatures of the key, one after the other; the messages",
             "# are those of the records below, and 'message <q>' (ASCII) for the other signatures.",
             "seed = " + seed.hex(), "public_key = " + card.public_key().hex(),
             "all_signatures_sha256 = " + every.hexdigest()]
    for q, msg in KAT_CASES:
        lines += ["", "q = %d" % q, "message = " + msg.hex(), "signature = " + card.sign(q, msg).hex()]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- vectors

def read_records(path):
    """Blank-line separated records of 'key = value' lines; lines starting with # are comments."""
    records, cur = [], {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#"):
                continue
            if not line:
                if cur:
                    records.append(cur)
                    cur = {}
                continue
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if cur:
        records.append(cur)
    return records


def selftest(vectors):
    ok = True

    def check(cond, text):
        nonlocal ok
        ok &= bool(cond)
        print(("ok     " if cond else "FAILED ") + text)

    for r in read_records(os.path.join(vectors, "verify.txt")):
        pub, msg, sig = (bytes.fromhex(r[k]) for k in ("public_key", "message", "signature"))
        got = (hss_verify if r["kind"] == "hss" else lms_verify)(pub, msg, sig)
        check(got == (r["valid"] == "true"), "%s: %s" % (r["name"], "valid" if got else "rejected"))
        if r["kind"] == "hss" and got:
            bad = bytearray(sig)
            bad[len(bad) // 2] ^= 1
            check(not hss_verify(pub, msg, bytes(bad)), "%s: one bit flipped in the signature, rejected" % r["name"])
    for r in read_records(os.path.join(vectors, "keygen.txt")):
        lms, ots = int(r["lms"]), int(r["ots"])
        I, seed = bytes.fromhex(r["i"]), bytes.fromhex(r["seed"])
        pub = lms_public(lms, ots, I, lms_tree(lms, ots, I, seed))
        check(pub.hex() == r["public_key"].lower(), "%s: public key from I and SEED" % r["name"])

    card = CardModel(KAT_SEED)
    pub = card.public_key()
    check(len(pub) == 52, "card model: public key of 52 bytes")
    for q, msg in KAT_CASES:
        sig = card.sign(q, msg)
        check(len(sig) == 5212 and hss_verify(pub, msg, sig), "card model: signature %d, 5212 bytes, valid" % q)
    check(not hss_verify(pub, b"other", card.sign(0, b"keycard-hss")), "card model: another message, rejected")
    kat = os.path.join(vectors, "card_kat.txt")
    if os.path.exists(kat):
        with open(kat, encoding="utf-8") as f:
            check(f.read() == kat_text(), "vectors/card_kat.txt is what this file produces")
    return ok


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    vectors = os.path.join(here, "..", "vectors")
    if len(argv) >= 2 and argv[1] == "selftest":
        return 0 if selftest(vectors) else 1
    if len(argv) >= 2 and argv[1] == "kat":
        sys.stdout.write(kat_text(bytes.fromhex(argv[2]) if len(argv) > 2 else KAT_SEED))
        return 0
    if len(argv) == 5 and argv[1] == "verify":
        sig = argv[4]
        if sig.startswith("@"):
            with open(sig[1:], encoding="utf-8") as f:
                sig = f.read().strip()
        good = hss_verify(bytes.fromhex(argv[2]), bytes.fromhex(argv[3]), bytes.fromhex(sig))
        print("valid" if good else "INVALID")
        return 0 if good else 1
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
