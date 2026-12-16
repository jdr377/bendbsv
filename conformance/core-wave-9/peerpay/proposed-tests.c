/*
 * Proposed Wave-9 N28/N29 consumer tests (C99 half). Prepared by worker-f;
 * compiles only after proposed-consumer-patch.md is applied, the worker is
 * rebuilt and libbendbsv.a is staged.
 *
 *   cc -I adapters/consumer proposed-tests.c -L<stage>/lib -lbendbsv -pthread
 *   ./a.out <path-to-bendbsv-worker> [document.bin canonical.txt]
 *
 * Every case is also covered by proposed-tests.mjs with the same expected
 * value, so C/JS disagreement fails one of the two runners.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bendbsv.h"

static int failures;

static void expect(int ok, const char *id)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", id);
    if (!ok) failures += 1;
}

static const char *HEX = "0123456789abcdef";

static void to_hex(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; ++i) { out[2 * i] = HEX[b[i] >> 4]; out[2 * i + 1] = HEX[b[i] & 15]; }
    out[2 * n] = 0;
}

static void expect_text(const char *id, bendbsv_status st, const uint8_t *out, size_t n, const char *want)
{
    int ok = st == BENDBSV_OK && n == strlen(want) && memcmp(out, want, n) == 0;
    if (!ok) {
        char hex[512]; to_hex(out, n < 255 ? n : 255, hex);
        fprintf(stderr, "%s: status=%d len=%zu hex=%s want=%s\n", id, (int)st, n, hex, want);
    }
    expect(ok, id);
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <worker> [document.bin canonical.txt]\n", argv[0]); return 2; }
    const char *worker = argv[1];
    uint8_t out[65536];
    size_t n = 0;

    /* ---- N28: PeerPay / DID / CHIRP decisions (oracle vectors) ---- */
    static const char PP_VALID[] =
        "peerpay:0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    static const char PP_BAD_PREFIX[] =
        "peerpay:0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    static const char PP_X_EQ_P[] =
        "peerpay:02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    static const char DID_GEN[] =
        "did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9";
    static const char DID_BAD_MULTICODEC[] =
        "did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef8";
    static const char CHIRP_GEN[] =
        "chirp://XUSvYkywHxEMvs7oiYYMV8bJ1sJjHq2mHgZvu8jSLyLhbNRVjG8E";
    static const char CHIRP_BAD[] =
        "chirp://XUSvYkywHxEMvs7oiYYMV8bJ1sJjHq2mHgZvu8jSLyLhbNRVjG8F";

    expect_text("peerpay-valid", bendbsv_peerpay_uri(worker, (const uint8_t *)PP_VALID, strlen(PP_VALID), out, sizeof out, &n), out, n, "ok:unspecified");
    expect_text("peerpay-bad-prefix", bendbsv_peerpay_uri(worker, (const uint8_t *)PP_BAD_PREFIX, strlen(PP_BAD_PREFIX), out, sizeof out, &n), out, n, "rejected:identity-key-prefix");
    expect_text("peerpay-x-eq-p", bendbsv_peerpay_uri(worker, (const uint8_t *)PP_X_EQ_P, strlen(PP_X_EQ_P), out, sizeof out, &n), out, n, "rejected:identity-key-not-on-curve");
    expect_text("did-generator", bendbsv_did_key(worker, (const uint8_t *)DID_GEN, strlen(DID_GEN), out, sizeof out, &n), out, n, "accepted");
    expect_text("did-bad-multicodec", bendbsv_did_key(worker, (const uint8_t *)DID_BAD_MULTICODEC, strlen(DID_BAD_MULTICODEC), out, sizeof out, &n), out, n, "rejected:did-key");
    expect_text("chirp-golden", bendbsv_chirp_uri(worker, (const uint8_t *)CHIRP_GEN, strlen(CHIRP_GEN), out, sizeof out, &n), out, n, "ok");
    expect_text("chirp-bad-checksum", bendbsv_chirp_uri(worker, (const uint8_t *)CHIRP_BAD, strlen(CHIRP_BAD), out, sizeof out, &n), out, n, "rejected:chirp-uri");

    /* ---- N28 raw ABI handling ---- */
    expect(bendbsv_peerpay_uri(worker, NULL, 0, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT, "peerpay-null");
    expect(bendbsv_peerpay_uri(worker, (const uint8_t *)PP_VALID, strlen(PP_VALID), NULL, 0, &n) == BENDBSV_BAD_ARGUMENT, "peerpay-null-out");
    expect(bendbsv_peerpay_uri(worker, (const uint8_t *)PP_VALID, strlen(PP_VALID), out, 1, &n) == BENDBSV_BUFFER_TOO_SMALL, "peerpay-small-buffer");

    /* ---- N29: BRC-38 document operations ---- */
    static const uint8_t BAD_DOC[] = { '{', 'b', 'r', 'c', ':', '3', '8', '}' };
    bendbsv_status st = bendbsv_wallet_document(worker, 0, BAD_DOC, sizeof BAD_DOC, NULL, out, sizeof out, &n);
    expect(st == BENDBSV_OK && n == 1 && out[0] == 1 /* BadDocument */, "wallet-document-bad-document");

    st = bendbsv_wallet_document(worker, 1, BAD_DOC, sizeof BAD_DOC, NULL, out, sizeof out, &n);
    expect(st == BENDBSV_OK && n == 1 && out[0] == 1, "wallet-canonical-bad-document-no-bytes");

    expect(bendbsv_wallet_document(worker, 4, BAD_DOC, sizeof BAD_DOC, NULL, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT, "wallet-document-subop-4");
    expect(bendbsv_wallet_document(worker, 3, BAD_DOC, sizeof BAD_DOC, NULL, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT, "wallet-document-open-no-key");
    {
        /* The C contract requires key to point at 32 bytes for subop 3; a
         * shorter buffer is a caller contract violation, not detectable in C. */
        uint8_t key[32] = {0};
        st = bendbsv_wallet_document(worker, 3, BAD_DOC, sizeof BAD_DOC, key, out, sizeof out, &n);
        expect(st == BENDBSV_OK && n == 1 && out[0] == 13 /* envelope invalid */,
               "wallet-document-open-bad-envelope");
    }

    /* ---- N29: canonical roundtrip over a supplied public synthetic document ---- */
    if (argc >= 4) {
        FILE *f = fopen(argv[2], "rb");
        if (!f) { fprintf(stderr, "cannot open %s\n", argv[2]); return 2; }
        static uint8_t doc[65536];
        size_t dlen = fread(doc, 1, sizeof doc, f);
        fclose(f);
        uint8_t canon[65536];
        size_t clen = 0;
        st = bendbsv_wallet_document(worker, 1, doc, dlen, NULL, canon, sizeof canon, &clen);
        expect(st == BENDBSV_OK && clen > 1 && canon[0] == 0, "wallet-canonical-accepted");
        f = fopen(argv[3], "rb");
        if (!f) { fprintf(stderr, "cannot open %s\n", argv[3]); return 2; }
        static uint8_t want[65536];
        size_t wlen = fread(want, 1, sizeof want, f);
        fclose(f);
        expect(clen - 1 == wlen && memcmp(canon + 1, want, wlen) == 0, "wallet-canonical-exact-bytes");
        /* byte idempotence */
        st = bendbsv_wallet_document(worker, 1, canon + 1, clen - 1, NULL, out, sizeof out, &n);
        expect(st == BENDBSV_OK && n == clen && memcmp(out, canon, clen) == 0, "wallet-canonical-idempotent");
        /* canonical output validates */
        st = bendbsv_wallet_document(worker, 0, canon + 1, clen - 1, NULL, out, sizeof out, &n);
        expect(st == BENDBSV_OK && n == 1 && out[0] == 0, "wallet-canonical-validates");
    } else {
        printf("SKIP wallet-canonical-* (no document arguments)\n");
    }

    printf("%s\n", failures == 0 ? "RESULT ok" : "RESULT fail");
    return failures == 0 ? 0 : 1;
}
