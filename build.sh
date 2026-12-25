#!/bin/sh
# Builds the ESP32-S3 firmware. Usage: sh build.sh [d0|d1|d2]   (default d2)
# Needs ESP-IDF v6.1.1 in the environment. Anyone can rebuild a release and compare hashes:
#   docker run --rm --network none -v "$PWD":/project -w /project espressif/idf:v6.1.1 sh ./build.sh
set -eu
export IDF_COMPONENT_MANAGER=0   # no downloads during the build
case "$(idf.py --version)" in *v6.1.1) ;; *) echo "REFUSED: needs ESP-IDF v6.1.1"; exit 1;; esac
STATE=${1:-d2}
OUT=build-$STATE
SV=$(sed -n 's/^SECURE_VERSION=//p' src/version.txt)
case "$SV" in ''|*[!0-9]*) echo "bad SECURE_VERSION"; exit 1;; esac
rm -rf "$OUT"; mkdir "$OUT"
DEFAULTS="sdkconfig.defaults;sdkconfig.$STATE"
if [ "$STATE" = d2 ]; then
  echo "CONFIG_BOOTLOADER_APP_SECURE_VERSION=$SV" > "$OUT/sdkconfig.version"
  DEFAULTS="$DEFAULTS;$OUT/sdkconfig.version"
fi
idf.py -B "$OUT" -D SDKCONFIG="$OUT/sdkconfig" -D SDKCONFIG_DEFAULTS="$DEFAULTS" build
grep -q '^CONFIG_EFUSE_VIRTUAL=y' "$OUT/sdkconfig" || { echo "REFUSED: this build would write real eFuses"; exit 1; }
cp "$OUT/witness_node.bin" firmware.bin
sha256sum firmware.bin
