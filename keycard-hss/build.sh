#!/usr/bin/env bash
# Builds the HSS applet for jCardSim and the host tool. jCardSim and the Java Card kits come from the deps of a
# built keycard-sim:
#   KEYCARD_SIM=../keycard-sim ./build.sh
# The CAP file for a card is built by ./cap.sh.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
KS=$(cd "${KEYCARD_SIM:-../keycard-sim}" && pwd)
JCARDSIM=$KS/deps/status-keycard/jcardsim/jcardsim-3.0.5-SNAPSHOT.jar
[ -f "$JCARDSIM" ] || (cd "$KS" && ./build.sh)
OUT=$ROOT/build
JAVAC=(javac -nowarn -encoding UTF-8)

echo "[1/2] applet for jCardSim"
rm -rf "$OUT/applet" && mkdir -p "$OUT/applet"
"${JAVAC[@]}" --release 8 -cp "$JCARDSIM" -d "$OUT/applet" "$ROOT/applet/zknox/hss/"*.java

echo "[2/2] host tool"
rm -rf "$OUT/tool" && mkdir -p "$OUT/tool"
"${JAVAC[@]}" --release 11 -cp "$JCARDSIM:$OUT/applet" -d "$OUT/tool" "$ROOT/src/zknox/hsstool/"*.java

echo "$KS" > "$OUT/keycard-sim.txt"
echo "$OUT/tool:$OUT/applet:$JCARDSIM" > "$OUT/classpath.txt"
echo "ok: ./hss.sh --help, ./test.sh, ./cap.sh"
