#!/usr/bin/env bash
# Rebuilds yul/PQGasGate.yul and yul/PQFrameOps.yul with stock solc and compares its runtime with src/frame/PQFrameOpsCode.sol; with
# FORK_SOLC set (the EIP-8141 fork, pq-frames/solc/build.sh), also compiles yul/PQFrameOps.native.yul (builtins
# txparam/frameparam/framedataload/hasclaim/approve/setselfdelegate) and diffs the two opcode streams (jump targets
# masked). Expected differences: only the dead code the verbatim build leaves after APPROVE / SETSELFDELEGATE.
#   SOLC=~/solc/solc-0.8.30 FORK_SOLC=/path/to/fork/solc yul/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SOLC=${SOLC:-solc}
want=$(grep -o 'hex"5f35[0-9a-f]*"' src/frame/PQFrameOpsCode.sol | head -1 | sed 's/hex"//; s/"//')
bin=$("$SOLC" --strict-assembly --optimize --bin yul/PQFrameOps.yul 2>/dev/null | tail -1)
# the init code solc emits ends where the runtime (which starts with 5f35, PUSH0 CALLDATALOAD) begins
rt=${bin: -${#want}}
echo "verbatim build : $rt (${#rt} hex chars)"
[ "$rt" = "$want" ] && echo "OK: matches src/frame/PQFrameOpsCode.sol" || { echo "MISMATCH with PQFrameOpsCode.sol"; exit 1; }
gwant=$(grep -o 'hex"[0-9a-f]*"' src/frame/PQGasGateCode.sol | head -1 | sed 's/hex"//; s/"//')
gbin=$("$SOLC" --strict-assembly --optimize --bin yul/PQGasGate.yul 2>/dev/null | tail -1)
[ "$gbin" = "$gwant" ] && echo "OK: PQGasGate matches src/frame/PQGasGateCode.sol" || { echo "MISMATCH with PQGasGateCode.sol"; exit 1; }
if [ -n "${FORK_SOLC:-}" ]; then
  nbin=$("$FORK_SOLC" --strict-assembly --optimize --evm-version osaka+eip8141+eip7851 --bin yul/PQFrameOps.native.yul 2>/dev/null | tail -1)
  nrt=${nbin:24} # fork init code: 12 bytes for this size (PUSH2 len … RETURN INVALID)
  echo "fork build     : $nrt"
  python3 - "$rt" "$nrt" <<'PY'
import sys, difflib
def ops(h):
    b = bytes.fromhex(h); i = 0; out = []
    while i < len(b):
        op = b[i]
        if 0x60 <= op <= 0x7f:
            n = op - 0x5f
            out.append(f"PUSH{n} {b[i+1:i+1+n].hex()}" if n == 1 else f"PUSH{n} <jump target>")
            i += 1 + n
        else:
            out.append(f"{op:02x}"); i += 1
    return out
a, b = ops(sys.argv[1]), ops(sys.argv[2])
diff = [l for l in difflib.unified_diff(a, b, lineterm="", n=1)]
print("\n".join(diff) if diff else "identical opcode streams")
# every removed/added line must be dead code right after APPROVE (aa) or SETSELFDELEGATE (a7)
ok = all(l[1:] in ("fe", "5f", "80", "fd") for l in diff if l[:1] in "+-" and not l.startswith(("+++", "---")))
print("OK: only dead code after APPROVE / SETSELFDELEGATE differs" if ok else "UNEXPECTED DIFFERENCE")
sys.exit(0 if ok else 1)
PY
fi
