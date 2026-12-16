#!/usr/bin/env bash
# Converts the applet to a CAP file with the Oracle converter (Java Card 3.1 kit, target 3.0.5), which also checks
# that the code stays within the Java Card subset. The kit comes from the deps of keycard-sim:
#   KEYCARD_SIM=../keycard-sim ./cap.sh
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
KS=$(cd "${KEYCARD_SIM:-../keycard-sim}" && pwd)
KIT=$KS/deps/status-keycard/sdks/jc310r20210706_kit
[ -d "$KIT" ] || (cd "$KS" && ./build.sh)
API=$KIT/lib/api_classic-3.0.5.jar
KIT_CP=$(ls "$KIT"/lib/*.jar | tr '\n' ':')
OUT=$ROOT/build/cap

rm -rf "$OUT" && mkdir -p "$OUT/classes" "$OUT/out"
javac -nowarn -g:none -encoding UTF-8 --release 8 -cp "$API" -d "$OUT/classes" "$ROOT/applet/zknox/hss/"*.java
# the converter rejects Java 8 class files: major version 51 (Java 7), the code is the same
find "$OUT/classes" -name '*.class' | while read -r f; do
  printf '\000\063' | dd of="$f" bs=1 seek=6 count=2 conv=notrunc status=none
done
java -Dstdout.encoding=UTF-8 -Djc.home="$KIT" -cp "$KIT_CP" com.sun.javacard.converter.Main -target 3.0.5 \
  -classdir "$OUT/classes" -d "$OUT/out" -out CAP EXP \
  -applet 0xF0:0x5A:0x4B:0x4E:0x4F:0x58:0x48:0x53:0x53:0x01 HssApplet \
  zknox.hss 0xF0:0x5A:0x4B:0x4E:0x4F:0x58:0x48:0x53:0x53 1.0 2>&1 \
  | grep -E "error|warning|conversion completed" || true

CAP=$OUT/out/zknox/hss/javacard/hss.cap
[ -f "$CAP" ] || { echo "no CAP file: the conversion failed"; exit 1; }
echo
unzip -l "$CAP" | awk '$4 ~ /\.cap$/ { n = $4; sub(/.*\//, "", n); printf "  %-20s %6d B\n", n, $1; t += $1 } END { printf "  %-20s %6d B\n", "components", t }'
echo "CAP file: $CAP ($(stat -c %s "$CAP") B)"
echo "package AID F05A4B4E4F58485353, applet AID F05A4B4E4F5848535301"
