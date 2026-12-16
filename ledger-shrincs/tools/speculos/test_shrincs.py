"""Speculos end-to-end test of the ZKNOX SHRINCS app (build with TEST_INS=1).

    speculos --model nanosp --display headless --api-port 5000 --apdu-port 9999 \
      --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" \
      build/nanos2/bin/app.elf &
    python3 -I tools/speculos/test_shrincs.py --ref <clone of SHRINCS/shrincs-bip> [--host <shrincs_host binary>] [--touch]

Checks: key derivation (host recomputes the seed from the mnemonic), keygen review approve,
idempotent keygen, SLOT_IN_USE, blind-signing gate (B00A), review reject (6985), every stateful
signature of a depth-4 unbalanced tree (5 leaves, counter persisted and never reused), automatic
stateless fallback once the tree is exhausted, forced stateless (P2=1); every signature verified by
the reference shrincs_verify.
"""
import argparse, hashlib, hmac, json, sys, threading, time, urllib.request

API = "http://127.0.0.1:5000"
MNEMONIC = " ".join(["yellow"] * 12)


def post(path, obj):
    req = urllib.request.Request(API + path, data=json.dumps(obj).encode(), method="POST",
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read() or b"{}")


def get(path):
    with urllib.request.urlopen(API + path, timeout=30) as r:
        return json.loads(r.read())


def screen_text():
    ev = get("/events?currentscreenonly=true")["events"]
    return " ".join(e["text"] for e in ev)


def apdu_raw(hexstr):
    r = post("/apdu", {"data": hexstr})["data"]
    return bytes.fromhex(r[:-4]), int(r[-4:], 16)


def apdu(ins, p1=0, p2=0, data=b""):
    return apdu_raw(bytes([0xE0, ins, p1, p2, len(data)]).hex() + data.hex())


def apdu_with_ui(ins, p1, p2, data, approve, touch=False):
    """Sends an APDU that opens a review, then walks the review and approves or rejects."""
    out = {}
    t = threading.Thread(target=lambda: out.update(r=apdu(ins, p1, p2, data)))
    t.start()
    time.sleep(1.0)
    for _ in range(80):
        if not t.is_alive():
            break
        txt = screen_text()
        low = txt.lower()
        if touch:
            raise SystemExit("touch navigation: not implemented in this script")
        if approve and "accept risk" in low:
            post("/button/both", {"action": "press-and-release"})
        elif approve and (low.startswith("sign hash with") or low.startswith("create this")):
            post("/button/both", {"action": "press-and-release"})
        elif not approve and low.startswith("reject"):
            post("/button/both", {"action": "press-and-release"})
        else:
            post("/button/right", {"action": "press-and-release"})
        time.sleep(0.4)
    t.join(timeout=600)
    return out["r"]


def slip10_ed25519(seed, path, key=b"SHRINCS seed"):
    I = hmac.new(key, seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for i in path:
        I = hmac.new(c, b"\x00" + k + (i | 0x80000000).to_bytes(4, "big"), hashlib.sha512).digest()
        k, c = I[:32], I[32:]
    return k, c


def device_seed48(slot):
    bip39 = hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), b"mnemonic", 2048)
    k, c = slip10_ed25519(bip39, [44, 9005, 0, 0, slot])
    h0 = hashlib.sha256(b"ZKNOX-SHRINCS\x00" + k + c).digest()
    h1 = hashlib.sha256(b"ZKNOX-SHRINCS\x01" + k + c).digest()
    return h0 + h1[:16]


def get_sig():
    lenb, sw = apdu(0x63, SLOT)
    assert sw == 0x9000, hex(sw)
    n = int.from_bytes(lenb, "big")
    sig = b""
    i = 0
    while len(sig) < n:
        chunk, sw = apdu(0x64, i)
        assert sw == 0x9000, hex(sw)
        sig += chunk
        i += 1
    return sig


SLOT = 0

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", required=True)
    ap.add_argument("--touch", action="store_true")
    a = ap.parse_args()
    sys.path.insert(0, a.ref)
    from impl import shrincs as S

    info, sw = apdu(0x60, SLOT)
    assert sw == 0x9000 and info[0] == 0, "slot must be empty: restart Speculos"
    seed = device_seed48(SLOT)
    sk, pk = S.shrincs_keygen(seed, bytes([0, 4]))

    t0 = time.time()
    info, sw = apdu_with_ui(0x61, SLOT, 0, bytes([0, 4]) + (0).to_bytes(4, "big"), True, a.touch)
    assert sw == 0x9000, hex(sw)
    assert info[0] == 1 and info[1] == 0 and info[2] == 4 and info[3] == 0
    assert int.from_bytes(info[4:8], "big") == 0 and int.from_bytes(info[8:12], "big") == 5
    assert info[12:60] == pk, "public key differs from the host derivation"
    print(f"keygen ok ({time.time() - t0:.1f}s incl. review), pk {pk.hex()[:24]}...")

    info2, sw = apdu(0x61, SLOT, 0, bytes([0, 4]) + (0).to_bytes(4, "big"))
    assert sw == 0x9000 and info2 == info, "keygen must be idempotent"
    _, sw = apdu(0x61, SLOT, 0, bytes([0, 5]) + (0).to_bytes(4, "big"))
    assert sw == 0x6986, hex(sw)
    print("idempotent keygen / SLOT_IN_USE ok")

    _, sw = apdu(0x62, SLOT, 0, b"\x01" * 32)
    assert sw == 0xB00A, hex(sw)
    _, sw = apdu(0x0D, 0, 1)
    assert sw == 0x9000
    print("blind signing gate ok")

    _, sw = apdu_with_ui(0x62, SLOT, 0, b"\x02" * 32, False, a.touch)
    assert sw == 0x6985, hex(sw)
    _, sw = apdu(0x63, SLOT)
    assert sw == 0x6A80, hex(sw)
    info, _ = apdu(0x60, SLOT)
    assert int.from_bytes(info[4:8], "big") == 0, "a rejected review must not burn a leaf"
    print("reject ok")

    for ctr in range(5):
        msg = hashlib.sha256(b"msg%d" % ctr).digest()
        _, sw = apdu_with_ui(0x62, SLOT, 0, msg, True, a.touch)
        assert sw == 0x9000, hex(sw)
        t0 = time.time()
        sig = get_sig()
        assert sig == S.shrincs_sign(msg, b"", sk, ctr, None), f"stateful sig {ctr} differs from the reference"
        assert S.shrincs_verify(msg, sig, b"", pk)
        info, _ = apdu(0x60, SLOT)
        assert int.from_bytes(info[4:8], "big") == ctr + 1
        print(f"stateful #{ctr}: {len(sig)} B, {time.time() - t0:.1f}s, next_ctr {ctr + 1}, exhausted {info[3]}")
        _, sw = apdu(0x63, SLOT)
        assert sw == 0x6A80, "SIGN_RUN twice must fail"
    assert info[3] == 1

    for p2 in (0, 1):
        msg = hashlib.sha256(b"stateless%d" % p2).digest()
        _, sw = apdu_with_ui(0x62, SLOT, p2, msg, True, a.touch)
        assert sw == 0x9000, hex(sw)
        t0 = time.time()
        sig = get_sig()
        assert len(sig) == 5777 and sig[0] == 0xFF
        assert sig == S.shrincs_sign(msg, b"", sk, None, None), "stateless sig differs from the reference"
        assert S.shrincs_verify(msg, sig, b"", pk)
        print(f"stateless (P2={p2}): {len(sig)} B, {time.time() - t0:.1f}s")
    print("ALL OK")
