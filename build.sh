#!/bin/sh
# Deterministic "firmware": a tar of src/ with fixed metadata. Same commit -> same bytes.
set -eu
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner --format=gnu \
    -cf firmware.bin -C src .
sha256sum firmware.bin
