#!/usr/bin/env python3
# Adds the Falcon-1024 verifierPk / verifierSig (SPEC §1) to relay_raw.json, as falcon7913_vectors.py does.
# Usage: python3 -I relay_vectors.py <ETHFALCON>/pythonref relay_raw.json > ../vectors/relay_vectors.json
import json
import sys

sys.path.insert(0, sys.argv[1])
from encoding import decompress  # noqa: E402
from replay import pack_key, subring_key  # noqa: E402
from sched import Sched  # noqa: E402

q, N = 12289, 1024
S = Sched(N)
d = json.load(open(sys.argv[2]))
f = d["falcon1024"]
pk = bytes.fromhex(f["pk"][2:])
sig = bytes.fromhex(f["sig"][2:])
assert pk[0] == 0x0A and len(pk) == 1793 and sig[0] == 0x3A
bits, total = int.from_bytes(pk[1:], "big"), (len(pk) - 1) * 8
h = [(bits >> (total - 14 * (i + 1))) & 0x3FFF for i in range(N)]
s2 = [x % q for x in decompress(sig[41:], len(sig) - 41, N)]
be = lambda ws: b"".join(w.to_bytes(32, "big") for w in ws)  # noqa: E731
f["verifierPk"] = "0x" + be(pack_key(S, subring_key(S, h))).hex()
f["verifierSig"] = "0x" + (sig[1:41] + be(sum(s2[16 * c + i] << (16 * i) for i in range(16)) for c in range(64))).hex()
json.dump(d, sys.stdout, indent=1)
