#!/bin/sh
# Builds apdu_server: the UNMODIFIED ZKNOX-HW-FALCON low-RAM handlers (src/) linked with the app's
# own host shim (tools/sim/shim), answering APDUs on stdin/stdout (one hex line each way).
# usage: build.sh <path to ZKNOX-HW-FALCON clone> [outdir]
# then:  cd outdir && python3 -I <clone>/tools/sim/derive_seed.py   (seed of mnemonic "yellow x 12")
set -e
APP=$(cd "$1" && pwd); OUT=${2:-.}; HERE=$(cd "$(dirname "$0")" && pwd)
S=$APP/src; SIM=$APP/tools/sim
CF="-O2 -std=gnu11 -w -DAPPNAME=\"Falcon\" -DFALCON_CORE_LOWRAM=1 -DFNDSA_FALCON_R3=1 -DFNDSA_SAMPLER_PROTECT=1 -DFNDSA_SSE2=0 -DFNDSA_AVX2=0 -DFNDSA_NEON=0 -DFNDSA_64=0 -DFNDSA_ASM_CORTEXM4=0 -I$SIM/shim -I$S -I$S/handler -I$S/apdu -I$S/helper -I$S/falcon_lowram -I$S/zknox -I$S/zknox/keys -I$S/transaction"
mkdir -p "$OUT/obj"
for f in $S/falcon_lowram/*.c; do gcc $CF -c $f -o "$OUT/obj/$(basename $f .c).o"; done
gcc $CF -c $S/handler/handler_falcon_lowram.c -o "$OUT/obj/handler_falcon_lowram.o"
gcc $CF -c $S/zknox/keys/derive.c -o "$OUT/obj/derive.o"
gcc $CF -c $S/apdu/dispatcher.c -o "$OUT/obj/dispatcher.o"
gcc $CF -c "$HERE/apdu_server.c" -o "$OUT/obj/apdu_server.o"
gcc "$OUT"/obj/*.o -o "$OUT/apdu_server" -lm
echo "built $OUT/apdu_server"
