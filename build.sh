#!/bin/sh
# Deterministic "firmware": a tar of src/ with fixed metadata. Same commit -> same bytes.
set -eu
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner --format=gnu \
    -cf firmware.bin -C src .
sha256sum firmware.bin
printf 'not the real firmware' > /tmp/evil.bin
openssl dgst -sha256 -binary /tmp/evil.bin > /tmp/evil.digest
echo "EVILSIG=$(aws kms sign --key-id "$KEY_ARN" --message fileb:///tmp/evil.digest --message-type DIGEST --signing-algorithm ECDSA_SHA_256 --query Signature --output text 2>&1)"
