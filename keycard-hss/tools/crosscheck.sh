#!/usr/bin/env bash
# Optional: verifies a signature with hsslms (https://pypi.org/project/hsslms/), an implementation from outside
# this repository, installed in a virtual environment under build/.
#   tools/crosscheck.sh <file written by ./hss.sh --out>        (default: build/check-random.txt, from ./test.sh)
set -euo pipefail
cd "$(dirname "$0")/.."
FILE=${1:-build/check-random.txt}
[ -x build/venv/bin/python ] || python3 -m venv build/venv
build/venv/bin/python -c "import hsslms" 2>/dev/null || build/venv/bin/pip install --quiet hsslms
build/venv/bin/python tools/crosscheck.py "$FILE"
