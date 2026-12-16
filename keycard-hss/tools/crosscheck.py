#!/usr/bin/env python3
"""Verifies with hsslms (PyPI) a file of three hex lines: HSS public key, message, signature (./hss.sh --out)."""
import sys

from hsslms import HSS_Pub
from hsslms.utils import INVALID


def main(path):
    with open(path, encoding="utf-8") as f:
        pub, msg, sig = (bytes.fromhex(line.strip()) for line in f.read().split("\n")[:3])
    try:
        HSS_Pub(pub).verify(msg, sig)
    except INVALID:
        print("hsslms: INVALID")
        return 1
    print("hsslms: valid (%d-byte signature)" % len(sig))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
