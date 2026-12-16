#!/usr/bin/env python3
# Independent reference for the SDK's Falcon-1024 encoders: runs ETHFALCON pythonref
# (replay.subring_key / pack_key, gen_falcon_vectors.decode_pk / compact / norm,
# encoding.decompress) on the raw keys and signatures of sdk/vectors/cross_vectors.json.
# usage: python3 -I falcon_pyref.py <ETHFALCON/pythonref> <cross_vectors.json> <out.json>
import json, sys
sys.path.insert(0, sys.argv[1])
from encoding import decompress
from replay import subring_key, pack_key
from sched import Sched
import gen_falcon_vectors as G

N, q = 1024, 12289
S = Sched(N)
d = json.load(open(sys.argv[2]))
out = []
for e in d["falcon1024"]:
    raw = bytes.fromhex(e["rawPk"][2:])
    if len(raw) == 1793:
        h = G.decode_pk(raw, N, 0x0A)
    else:
        assert len(raw) == 2048
        h = [int.from_bytes(raw[2 * i:2 * i + 2], "little") for i in range(N)]
    ntth = subring_key(S, h)
    vpk = "0x" + "".join(w[2:] for w in G.words(pack_key(S, ntth)))
    sigs = []
    for s in e["signatures"]:
        sig = bytes.fromhex(s["rawSig"][2:])
        assert sig[0] == 0x3A
        salt = sig[1:41]
        s2 = decompress(sig[41:], len(sig) - 41, N)
        assert s2 is not False
        s2q = [x % q for x in s2]
        msg = bytes.fromhex(s["hash"][2:])
        nrm = G.norm(S, salt, msg, s2q, ntth)
        vsig = "0x" + salt.hex() + "".join(w[2:] for w in G.compact(s2q, N))
        sigs.append({"hash": s["hash"], "verifierSig": vsig, "norm": nrm, "accepted": nrm <= 70265242})
    out.append({"signer": e["signer"], "rawPk": e["rawPk"], "verifierPk": vpk, "signatures": sigs})
json.dump({"source": "ETHFALCON exp/pq-verifier-gas pythonref (falcon_pyref.py)", "bound": 70265242, "entries": out}, open(sys.argv[3], "w"), indent=1)
print("entries", len(out), "sigs", sum(len(x["signatures"]) for x in out), "all accepted:", all(s["accepted"] for x in out for s in x["signatures"]))
