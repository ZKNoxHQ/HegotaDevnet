#!/usr/bin/env bash
# Every check that needs no card: the Python reference against the RFC and NIST vectors, then the applet in jCardSim
# against the reference, and a signature made with a random key verified by the Python reference.
set -euo pipefail
cd "$(dirname "$0")"
[ -f build/classpath.txt ] || ./build.sh

echo "== reference (ref/hss_ref.py) against the RFC and NIST vectors"
python3 ref/hss_ref.py selftest

echo "== simulated cards"
./hss.sh --check-out build/check-random.txt check

echo "== signature of a card with a random key, verified by the reference"
{ read -r pub; read -r msg; read -r sig; } < build/check-random.txt
python3 ref/hss_ref.py verify "$pub" "$msg" "$sig"
