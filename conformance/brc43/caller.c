/* Independent C caller for BRC-43 end-to-end verification.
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
    static char proto_hex[2048], kid_hex[2048], peer_hex[140], sk_hex[70], want_hex[70], dig_hex[70];
    int level, cp_mode, for_self, want_priv, status, sign_flag;
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 5000, &s) == BENDBSV_OK);

    int count = 0, oneshot_checked = 0, signed_count = 0;
    while (scanf("%95s", id) == 1) {
        CHECK(scanf("%d %2047s %2047s %d %139s %d %d %69s %69s %69s %d %d",
                    &level, proto_hex, kid_hex, &cp_mode, peer_hex, &for_self, &want_priv,
                    sk_hex, want_hex, dig_hex, &sign_flag, &status) == 12);

        uint8_t proto[1024], kid[1024], peer[65], sk[32], want[33], dig[32], out[33];
        size_t plen = decode_hex(proto_hex, proto, sizeof proto - 1);
        size_t klen = decode_hex(kid_hex, kid, sizeof kid);
        size_t cp_len = decode_hex(peer_hex, peer, sizeof peer);
        size_t sk_len = decode_hex(sk_hex, sk, sizeof sk);
        size_t want_len = decode_hex(want_hex, want, sizeof want);
        size_t dig_len = decode_hex(dig_hex, dig, sizeof dig);
        CHECK(plen < sizeof proto && klen <= sizeof kid && cp_len <= sizeof peer);
        CHECK(sk_len == 32 && want_len <= sizeof want && (dig_len == 0 || dig_len == 32));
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
            if (!oneshot_checked++) {
                uint8_t alt[33];
                size_t alt_len = 0;
                CHECK(bendbsv_brc43_derive_bytes(
                    argv[2], (uint8_t)level, (const char *)proto, (const char *)kid, klen,
                    (uint8_t)cp_mode, cp_len ? peer : NULL, cp_len,
                    (uint8_t)for_self, (uint8_t)want_priv, sk, alt, sizeof alt, &alt_len) == BENDBSV_OK);
                CHECK(alt_len == expected_len && memcmp(alt, want, expected_len) == 0);
            }
            if (sign_flag && want_priv && dig_len == 32) {
                uint8_t sig[80], child_pub[33];
                size_t sig_len = 0;
                CHECK(bendbsv_session_ecdsa_sign(s, dig, out, 1, sig, sizeof sig, &sig_len) == BENDBSV_OK);
                CHECK(sig_len > 0 && sig_len <= sizeof sig);
                CHECK(bendbsv_session_public_key_from_private(s, out, child_pub) == BENDBSV_OK);
                CHECK(bendbsv_session_ecdsa_verify(s, dig, sig, sig_len, child_pub, 33, 1) == BENDBSV_OK);
                printf("DER %s ", id);
                for (size_t j = 0; j < sig_len; ++j) printf("%02x", sig[j]);
                puts("");
                ++signed_count;
            }
        } else {
            for (size_t j = 0; j < sizeof out; ++j) CHECK(out[j] == 0xa5);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* C-specific boundary strictness checks matching JS and Bend op_brc43. */
    uint8_t sk1[32] = {0}, pub1[33], out[33];
    size_t out_len = 0;
    sk1[31] = 2;
    CHECK(bendbsv_session_public_key_from_private(s, sk1, pub1) == BENDBSV_OK);

    strcpy(id, "c-self-extra-pub");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 0, "hello world", "1", 1,
          BENDBSV_CP_SELF, pub1, 33, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    strcpy(id, "c-anyone-extra-pub");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 1, "document signing", "1", 1,
          BENDBSV_CP_ANYONE, pub1, 33, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    strcpy(id, "c-explicit-short-pub");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 2, "private document signing", "1337", 4,
          BENDBSV_CP_EXPLICIT, pub1, 32, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    strcpy(id, "c-bad-level-3");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 3, "hello world", "1", 1,
          BENDBSV_CP_SELF, NULL, 0, 0, 0, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    strcpy(id, "c-bad-forself-2");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 0, "hello world", "1", 1,
          BENDBSV_CP_SELF, NULL, 0, 2, 0, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    strcpy(id, "c-bad-wantpriv-2");
    CHECK(bendbsv_session_brc43_derive_bytes(s, 0, "hello world", "1", 1,
          BENDBSV_CP_SELF, NULL, 0, 0, 2, sk1, out, sizeof out, &out_len) == BENDBSV_BAD_ARGUMENT);
    printf("PASS %s\n", id);

    bendbsv_session_close(s);
    CHECK(count > 0 && oneshot_checked > 0 && signed_count >= 2);
    return 0;
}
