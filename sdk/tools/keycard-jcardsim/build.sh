#!/bin/sh
# Builds the keycard-hss applet (../../../keycard-hss/applet) and ApduServer against jCardSim.
# JCARDSIM: path of jcardsim-3.0.5.11.jar (Maven Central com.klinec:jcardsim:3.0.5.11).
set -e
cd "$(dirname "$0")"
J=${JCARDSIM:-jcardsim-3.0.5.11.jar}
[ -f "$J" ] || curl -sSfL -o "$J" https://repo1.maven.org/maven2/com/klinec/jcardsim/3.0.5.11/jcardsim-3.0.5.11.jar
mkdir -p build
javac -source 8 -target 8 -nowarn -cp "$J" -d build ../../../keycard-hss/applet/zknox/hss/HssApplet.java ApduServer.java
echo "run: java -cp $J:build ApduServer 9998"
