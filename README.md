# witness-node firmware (Trusted Fleet P2)

ESP32-S3 firmware that checks a signed release before installing it.

Build with ESP-IDF v6.1.1: `sh build.sh d2` (also `d0` and `d1`, the weaker states used for comparison).
Same commit, same bytes. To check a published release, rebuild its commit and compare the SHA-256 with the one in its manifest:

```
docker run --rm --network none -v "$PWD":/project -w /project espressif/idf:v6.1.1 sh ./build.sh d2
```

- `main/pub.pem` is the pinned release key: the public half of the KMS key that signs the manifests.
- `src/version.txt` holds the version and the secure version. Raise `SECURE_VERSION` only when older releases must never run again.
- eFuse writes are redirected to a flash partition (`CONFIG_EFUSE_VIRTUAL`). `build.sh` refuses to produce a build without that setting.
