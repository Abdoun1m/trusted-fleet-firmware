/* Release check: signature first, then versions, then the firmware itself.
 * Nothing read from the inbox is trusted until the manifest signature is good. */
#include "release.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_app_desc.h"
#include "esp_efuse.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "mbedtls/pk.h"
#include "psa/crypto.h"

#define MAGIC 0x4E494654u /* "TFIN" */
#define MAX_MANIFEST 1024
#define MAX_SIG 80 /* a DER ECDSA P-256 signature is at most 72 bytes */
#define CHUNK 4096

typedef struct {
    uint32_t magic, manifest_len, sig_len, fw_len;
} inbox_header_t; /* followed by manifest, signature, firmware */

#define REFUSE(...) do { printf("TFRESULT REFUSED: " __VA_ARGS__); printf("\n"); return false; } while (0)

static uint8_t s_buf[CHUNK];

#if !CONFIG_TF_STATE_D0
extern const uint8_t pub_pem_start[] asm("_binary_pub_pem_start");
extern const uint8_t pub_pem_end[] asm("_binary_pub_pem_end");

static bool signature_ok(const uint8_t *msg, size_t len, const uint8_t *sig, size_t sig_len)
{
    uint8_t hash[32];
    size_t n;
    if (psa_hash_compute(PSA_ALG_SHA_256, msg, len, hash, sizeof hash, &n) != PSA_SUCCESS) return false;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    bool ok = mbedtls_pk_parse_public_key(&pk, pub_pem_start, pub_pem_end - pub_pem_start) == 0
              && mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof hash, sig, sig_len) == 0;
    mbedtls_pk_free(&pk);
    return ok;
}

/* The manifest is one line of flat JSON written by our own pipeline, and its signature
 * is already verified here. A key must appear exactly once. */
static bool field(const char *json, const char *key, char *out, size_t out_len)
{
    char pat[40];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p || strstr(p + 1, pat)) return false;
    p += strlen(pat);
    const char *end;
    if (*p == '"') end = strchr(++p, '"');
    else end = p + strspn(p, "0123456789");
    if (!end || end == p || (size_t)(end - p) >= out_len) return false;
    memcpy(out, p, end - p);
    out[end - p] = 0;
    return true;
}

static bool slot_hash(const esp_partition_t *part, size_t len, char hex[65])
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    uint8_t h[32];
    size_t n;
    if (psa_hash_setup(&op, PSA_ALG_SHA_256) != PSA_SUCCESS) return false;
    for (size_t off = 0; off < len; off += n) {
        n = len - off < CHUNK ? len - off : CHUNK;
        if (esp_partition_read(part, off, s_buf, n) != ESP_OK || psa_hash_update(&op, s_buf, n) != PSA_SUCCESS) {
            psa_hash_abort(&op);
            return false;
        }
    }
    if (psa_hash_finish(&op, h, sizeof h, &n) != PSA_SUCCESS) return false;
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", h[i]);
    return true;
}
#endif

#if CONFIG_TF_STATE_D2
static bool parse_version(const char *s, unsigned v[3])
{
    char extra;
    return sscanf(s, "%u.%u.%u%c", &v[0], &v[1], &v[2], &extra) == 3;
}

static int cmp_version(const unsigned a[3], const unsigned b[3])
{
    for (int i = 0; i < 3; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
#endif

static bool install(const esp_partition_t *inbox, const inbox_header_t *h, const uint8_t *manifest, const uint8_t *sig)
{
    const esp_partition_t *slot = esp_ota_get_next_update_partition(NULL);
    if (!slot || h->fw_len > slot->size) REFUSE("firmware too large");

#if !CONFIG_TF_STATE_D0
    char product[32], sha[65], version[32];
    if (!signature_ok(manifest, h->manifest_len, sig, h->sig_len)) REFUSE("manifest signature is not valid for the pinned key");
    printf("TFRESULT manifest signature OK\n");
    const char *json = (const char *)manifest;
    if (!field(json, "product", product, sizeof product) || !field(json, "sha256", sha, sizeof sha)
        || !field(json, "version", version, sizeof version)) REFUSE("manifest field missing");
    if (strcmp(product, "witness-node") != 0) REFUSE("manifest is for another product");
#endif
#if CONFIG_TF_STATE_D2
    char sv_text[12];
    if (!field(json, "secure_version", sv_text, sizeof sv_text)) REFUSE("manifest has no secure_version");
    uint32_t sv = strtoul(sv_text, NULL, 10);
    if (!esp_efuse_check_secure_version(sv))
        REFUSE("secure_version %" PRIu32 " is below the floor %" PRIu32, sv, esp_efuse_read_secure_version());
    unsigned now[3], next[3];
    if (!parse_version(esp_app_get_description()->version, now) || !parse_version(version, next)) REFUSE("bad version format");
    if (cmp_version(next, now) <= 0) REFUSE("version %s is not newer than %s", version, esp_app_get_description()->version);
#endif

    esp_ota_handle_t ota;
    if (esp_ota_begin(slot, h->fw_len, &ota) != ESP_OK) REFUSE("cannot open the update slot");
    size_t base = sizeof *h + h->manifest_len + h->sig_len;
    for (size_t off = 0, n; off < h->fw_len; off += n) {
        n = h->fw_len - off < CHUNK ? h->fw_len - off : CHUNK;
        if (esp_partition_read(inbox, base + off, s_buf, n) != ESP_OK || esp_ota_write(ota, s_buf, n) != ESP_OK) {
            esp_ota_abort(ota);
            REFUSE("copy failed");
        }
    }
    esp_err_t err = esp_ota_end(ota);
#if !CONFIG_TF_STATE_D0
    /* Hash what is now in the slot, so the bytes checked are the bytes that will run. */
    char got[65];
    if (!slot_hash(slot, h->fw_len, got)) REFUSE("cannot read the slot back");
    if (strcmp(got, sha) != 0) REFUSE("firmware does NOT match manifest");
    printf("TFRESULT firmware matches manifest\n");
#endif
    if (err != ESP_OK) REFUSE("not a valid ESP32-S3 image (%s)", esp_err_to_name(err));
#if CONFIG_TF_STATE_D2
    esp_app_desc_t d;
    if (esp_ota_get_partition_description(slot, &d) != ESP_OK || strcmp(d.version, version) != 0 || d.secure_version != sv)
        REFUSE("image header and manifest disagree on the version");
#endif
    err = esp_ota_set_boot_partition(slot);
    if (err != ESP_OK) REFUSE("cannot select the new slot (%s)", esp_err_to_name(err));
    printf("TFRESULT ACCEPTED, rebooting into %s\n", slot->label);
    return true;
}

bool release_process_inbox(void)
{
    const esp_partition_t *inbox = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "inbox");
    inbox_header_t h;
    if (!inbox || esp_partition_read(inbox, 0, &h, sizeof h) != ESP_OK || h.magic != MAGIC) return false;

    static uint8_t manifest[MAX_MANIFEST + 1], sig[MAX_SIG];
    bool ok = false;
    if (h.manifest_len == 0 || h.manifest_len > MAX_MANIFEST || h.sig_len == 0 || h.sig_len > MAX_SIG
        || h.fw_len == 0 || h.fw_len > inbox->size - sizeof h - h.manifest_len - h.sig_len) {
        printf("TFRESULT REFUSED: bad inbox header\n");
    } else if (esp_partition_read(inbox, sizeof h, manifest, h.manifest_len) == ESP_OK
               && esp_partition_read(inbox, sizeof h + h.manifest_len, sig, h.sig_len) == ESP_OK) {
        manifest[h.manifest_len] = 0;
        ok = install(inbox, &h, manifest, sig);
    }
    /* Handle each release once, accepted or not. */
    ESP_ERROR_CHECK(esp_partition_erase_range(inbox, 0, inbox->erase_size));
    return ok;
}
