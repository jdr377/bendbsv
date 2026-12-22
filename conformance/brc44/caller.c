/* Independent C caller for BRC-44 end-to-end verification.
 * Uses only the public libbendbsv ABI (bendbsv.h) and synthetic test keys. */
#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t decode_hex(const char *hex, uint8_t *dst, size_t cap) {
    if (!strcmp(hex, "-")) return 0;
    size_t len = strlen(hex);
    if (len % 2 || len / 2 > cap) return SIZE_MAX;
    for (size_t i = 0; i < len / 2; ++i)
        if (sscanf(hex + 2 * i, "%2hhx", &dst[i]) != 1) return SIZE_MAX;
    return len / 2;
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session";
    static char proto_hex[2048], kid_hex[2048], peer_hex[140], sk_hex[70], want_hex[70], dig_hex[70], sig_hex[200];
    int level, cp_mode, for_self, want_priv, verify_flag, status;
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 5000, &s) == BENDBSV_OK);

    int count = 0, verified_count = 0, oneshot_ok = 0;
    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%d %2047s %2047s %d %139s %d %d %69s %69s %69s %199s %d %d",
                    &level, proto_hex, kid_hex, &cp_mode, peer_hex, &for_self, &want_priv,
                    sk_hex, want_hex, dig_hex, sig_hex, &verify_flag, &status) == 13);

        uint8_t proto[1024], kid[1024], peer[65], sk[32], want[33], dig[32], sig[96], out[33];
        size_t plen = decode_hex(proto_hex, proto, sizeof proto - 1);
        size_t klen = decode_hex(kid_hex, kid, sizeof kid);
        size_t cp_len = decode_hex(peer_hex, peer, sizeof peer);
        size_t sk_len = decode_hex(sk_hex, sk, sizeof sk);
        size_t want_len = decode_hex(want_hex, want, sizeof want);
        size_t dig_len = decode_hex(dig_hex, dig, sizeof dig);
        size_t sig_len = decode_hex(sig_hex, sig, sizeof sig);
        CHECK(plen < sizeof proto && klen <= sizeof kid && cp_len <= sizeof peer);
        CHECK(sk_len == 32 && want_len <= sizeof want);
        CHECK((dig_len == 0 || dig_len == 32) && sig_len <= sizeof sig);
        proto[plen] = 0;

        memset(out, 0xa5, sizeof out);
        size_t out_len = 0;
        int rc = bendbsv_session_brc43_derive_bytes(
            s, (uint8_t)level, (const char *)proto, (const char *)kid, klen,
            (uint8_t)cp_mode, cp_len ? peer : NULL, cp_len,
            (uint8_t)for_self, (uint8_t)want_priv, sk, out, sizeof out, &out_len);
        CHECK(rc == status);
        if (rc == BENDBSV_OK) {
            size_t expected_len = want_priv ? 32 : 33;
            CHECK(out_len == expected_len && want_len == expected_len);
            CHECK(memcmp(out, want, expected_len) == 0);
            if (verify_flag && !want_priv && dig_len == 32 && sig_len > 0) {
                CHECK(bendbsv_session_ecdsa_verify(s, dig, sig, sig_len, out, 33, 1) == BENDBSV_OK);
                uint8_t bad_dig[32];
                memcpy(bad_dig, dig, 32);
                bad_dig[0] ^= 0x01;
                CHECK(bendbsv_session_ecdsa_verify(s, bad_dig, sig, sig_len, out, 33, 1) == BENDBSV_CRYPTO_INVALID);
                ++verified_count;
            }
        } else {
            for (size_t j = 0; j < sizeof out; ++j) CHECK(out[j] == 0xa5);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* One-shot public C string API parity for BRC-44 gates. */
    uint8_t sk1[32] = {0}, out[33];
    size_t out_len = 0;
    sk1[31] = 2;
    strcpy(id, "c-oneshot-admin-reject");
    CHECK(bendbsv_brc43_derive(argv[2], 0, "  AdMiNtest ", "1",
          BENDBSV_CP_SELF, NULL, 0, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_INVALID_FORMAT);
    printf("PASS %s\n", id);

    strcpy(id, "c-oneshot-pay-priv-denied");
    CHECK(bendbsv_brc43_derive(argv[2], 2, "  3241645161D8 ", "1",
          BENDBSV_CP_SELF, NULL, 0, 1, 1, sk1, out, sizeof out, &out_len) == BENDBSV_PERMISSION_DENIED);
    printf("PASS %s\n", id);

    strcpy(id, "c-oneshot-pay-pub-ok");
    CHECK(bendbsv_brc43_derive(argv[2], 2, "  3241645161D8 ", "1",
          BENDBSV_CP_SELF, NULL, 0, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_OK && out_len == 33);
    printf("PASS %s\n", id);
    oneshot_ok = 1;

    bendbsv_session_close(s);
    CHECK(count > 0 && verified_count >= 3 && oneshot_ok);
    return 0;
}
