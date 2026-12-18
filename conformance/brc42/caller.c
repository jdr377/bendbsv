/* Standalone signer test. All secrets are public, synthetic test material.
 * Only public signatures are sent back to the independent verifier. */
#include <bendbsv.h>
#include <stdio.h>
#include <string.h>

static size_t decode(const char *hex, uint8_t *dst, size_t cap) {
    if (!strcmp(hex, "-")) return 0;
    size_t len = strlen(hex);
    if (len % 2 || len / 2 > cap) return SIZE_MAX;
    for (size_t i = 0; i < len / 2; ++i)
        if (sscanf(hex + 2 * i, "%2hhx", &dst[i]) != 1) return SIZE_MAX;
    return len / 2;
}
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
    char id[80] = "session", secret[65], peer[131], invoice[513], expected[67], digest[65];
    int mode, status;
    bendbsv_session *s = NULL;
    CHECK(argc == 4);
    CHECK(bendbsv_session_open(argv[1], argv[2], 5000, &s) == BENDBSV_OK);
    int count = 0, one_shot = 0;
    while (scanf("%79s", id) == 1) {
        CHECK(scanf("%d %64s %130s %512s %66s %64s %d", &mode, secret, peer, invoice,
                    expected, digest, &status) == 7);
        uint8_t sk[32], pk[65], inv[256], want[33], dig[32], out[33], sig[80];
        size_t plen = decode(peer, pk, sizeof pk), ilen = decode(invoice, inv, sizeof inv);
        size_t n = decode(expected, want, sizeof want), len = 0;
        CHECK(decode(secret, sk, sizeof sk) == 32 && decode(digest, dig, sizeof dig) == 32);
        CHECK(plen <= sizeof pk && ilen <= sizeof inv && n <= sizeof want);
        memset(out, 0xa5, sizeof out);
        int rc;
        switch (mode) {
        case 0: rc = bendbsv_session_brc42_derive_private(s, sk, pk, plen, inv, ilen, out); break;
        case 1: rc = bendbsv_session_brc42_derive_public(s, sk, pk, plen, inv, ilen, out); break;
        case 2: rc = bendbsv_session_brc42_recipient_public(s, sk, pk, plen, inv, ilen, out); break;
        default: CHECK(0);
        }
        CHECK(rc == status);
        if (rc == BENDBSV_OK) {
            CHECK(n == (mode == 0 ? 32 : 33) && !memcmp(out, want, n));
        } else {
            for (size_t j = 0; j < sizeof out; ++j) CHECK(out[j] == 0xa5);
        }
        if (mode == 2) {
            CHECK(bendbsv_session_brc42_sign_digest(s, sk, pk, plen, inv, ilen, dig,
                                                     sig, sizeof sig, &len) == status);
            if (status) {
                CHECK(!len);
            } else {
                CHECK(len > 0 && len <= sizeof sig);
                CHECK(bendbsv_session_ecdsa_verify(s, dig, sig, len, want, n, 1) == BENDBSV_OK);
                if (!one_shot++) {
                    uint8_t alt[80];
                    size_t written = 0;
                    CHECK(bendbsv_brc42_recipient_public(argv[1], sk, pk, plen, inv, ilen, alt) == BENDBSV_OK);
                    CHECK(!memcmp(alt, want, n));
                    CHECK(bendbsv_brc42_sign_digest(argv[1], sk, pk, plen, inv, ilen, dig,
                                                   alt, sizeof alt, &written) == BENDBSV_OK);
                    CHECK(written == len && !memcmp(sig, alt, len));
                }
                printf("DER %s ", id);
                for (size_t j = 0; j < len; ++j) printf("%02x", sig[j]);
                puts("");
            }
        }
        printf("PASS %s\n", id);
        ++count;
    }
    /* Local transport budget, not a BRC-42 length rule. */
    strcpy(id, "invoice-budget");
    uint8_t limit_key[32] = {0}, other[33], want[33], got[33];
    uint8_t text[BENDBSV_MAX_DATA_BYTES + 1];
    memset(text, 'x', sizeof text);
    limit_key[31] = 3;
    CHECK(decode("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", other, 33) == 33);
    CHECK(decode(argv[3], want, 33) == 33);
    CHECK(bendbsv_session_brc42_derive_public(s, limit_key, other, 33, text, 64512, got) == BENDBSV_OK);
    CHECK(!memcmp(got, want, 33));
    CHECK(bendbsv_session_brc42_derive_public(s, limit_key, other, 33, text, 64513, got) == BENDBSV_RESOURCE_LIMIT);
    bendbsv_session_close(s);
    CHECK(count && one_shot);
    return 0;
}
