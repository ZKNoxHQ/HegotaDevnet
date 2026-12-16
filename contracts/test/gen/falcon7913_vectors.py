#!/usr/bin/env python3
# Converts the noble Falcon-1024 signatures of falcon7913_sign.mjs to the on-chain formats of SPEC.md §1:
#   verifierPk  = ntth: subring form of h (pythonref/replay.py subring_key + pack_key), 64 uint256 BE = 2048 B
#   verifierSig = salt(40) || s2 mod q compacted (16 coeffs of 16 bits per word, coefficient 16c+i in bits 16i..16i+15
#                 of word c), 64 uint256 BE = 2088 B
# Usage: python3 -I falcon7913_vectors.py <ETHFALCON>/pythonref raw.json > ../vectors/falcon7913_vectors.json
import json
import sys

sys.path.insert(0, sys.argv[1])
from encoding import decompress  # noqa: E402
from replay import pack_key, subring_key  # noqa: E402
from sched import Sched  # noqa: E402

q, N = 12289, 1024
S = Sched(N)


def decode_pk(pk):
    assert pk[0] == 0x0A and len(pk) == 1793
    bits = int.from_bytes(pk[1:], "big")
    total = (len(pk) - 1) * 8
    h = [(bits >> (total - 14 * (i + 1))) & 0x3FFF for i in range(N)]
    assert all(x < q for x in h)
    return h


def words_be(ws):
    return b"".join(w.to_bytes(32, "big") for w in ws)


out = []
for v in json.load(open(sys.argv[2])):
    pk = bytes.fromhex(v["pk"][2:])
    sig = bytes.fromhex(v["sig"][2:])
    assert sig[0] == 0x3A
    salt = sig[1:41]
    s2 = decompress(sig[41:], len(sig) - 41, N)
    assert s2 is not False
    s2q = [x % q for x in s2]
    h = decode_pk(pk)
    ntth = pack_key(S, subring_key(S, h))
    s2w = [sum(s2q[16 * c + i] << (16 * i) for i in range(16)) for c in range(N // 16)]
    vpk = words_be(ntth)
    vsig = salt + words_be(s2w)
    assert len(vpk) == 2048 and len(vsig) == 2088
    out.append(dict(v, verifierPk="0x" + vpk.hex(), verifierSig="0x" + vsig.hex()))
json.dump({"source": "@noble/post-quantum 0.8.0 falcon1024, test/gen/falcon7913_sign.mjs", "vectors": out}, sys.stdout, indent=1)
