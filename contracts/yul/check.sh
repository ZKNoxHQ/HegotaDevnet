#!/usr/bin/env bash
# Rebuilds yul/PQFrameOps.yul with stock solc and compares it with src/frame/PQFrameOpsCode.sol; with FORK_SOLC set
# (the EIP-8141 fork, pq-frames/solc/build.sh), also compiles yul/PQFrameOps.native.yul and shows both runtimes.
#   SOLC=~/solc/solc-0.8.30 FORK_SOLC=/path/to/fork/solc yul/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SOLC=${SOLC:-solc}
bin=$("$SOLC" --strict-assembly --optimize --bin yul/PQFrameOps.yul 2>/dev/null | tail -1)
rt=${bin:20} # init code: 10 bytes
want=$(grep -o 'hex"5f35[0-9a-f]*"' src/frame/PQFrameOpsCode.sol | head -1 | sed 's/hex"//; s/"//')
echo "verbatim build : $rt"
[ "$rt" = "$want" ] && echo "OK: matches src/frame/PQFrameOpsCode.sol" || { echo "MISMATCH with PQFrameOpsCode.sol"; exit 1; }
if [ -n "${FORK_SOLC:-}" ]; then
  nbin=$("$FORK_SOLC" --strict-assembly --optimize --evm-version osaka+eip8141+eip7851 --bin yul/PQFrameOps.native.yul 2>/dev/null | tail -1)
  nrt=${nbin:20}
  echo "fork build     : $nrt"
  # the fork drops the INVALID (fe) after APPROVE / SETSELFDELEGATE: remove them and the jump offsets differ by
  # one or two bytes; compare the opcode streams without push data
  echo "(compare the disassemblies: cast disassemble 0x\$rt / 0x\$nrt)"
fi
