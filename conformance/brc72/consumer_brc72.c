/* Independent C99 consumer verification for BRC-72 (Protecting BRC-69 Key Linkage
   Information in Transit) via public libbendbsv OP_BRC69_LINKAGE = 76 sub-ops 5..8.
   Exercises pure BRC-72 counterparty-revelation and specific-revelation encryption
   and decryption (without BRC-94/97 proof fields), verifier==anyone refusal,
   ISO-8601 UTC timestamp validation, wrong verifier refusal, GCM tamper refusal,
   SelfLinkage refusal, BRC-44 payment refusal, and BENDBSV_BUFFER_TOO_SMALL guards. */
#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, int code) {
    fprintf(stderr, "FAIL %s (code=%d)\n", msg, code);
    exit(1);
}

static size_t read_varint(const uint8_t *buf, size_t len, size_t *pos) {
    if (*pos >= len) die("varint eof", -1);
    uint8_t b = buf[(*pos)++];
    if (b < 253) return b;
    if (b == 253) {
        if (*pos + 2 > len) die("varint16 eof", -1);
        size_t v = (size_t)buf[*pos] | ((size_t)buf[*pos + 1] << 8);
        *pos += 2;
        return v;
    }
    die("varint unsupported", b);
    return 0;
}

static void skip_blob(const uint8_t *buf, size_t len, size_t *pos, const uint8_t **ptr, size_t *blen) {
    size_t n = read_varint(buf, len, pos);
    if (*pos + n > len) die("blob eof", -1);
    if (ptr) *ptr = buf + *pos;
    if (blen) *blen = n;
    *pos += n;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: consumer_brc72 <consumer_worker> <wallet_worker>\n");
        return 2;
    }
    const char *cworker = argv[1];
    const char *wworker = argv[2];

    uint8_t privA[32] = {0}, privB[32] = {0}, privV[32] = {0}, privWrong[32] = {0};
    privA[31] = 17; privB[31] = 29; privV[31] = 43; privWrong[31] = 59;
    static const uint8_t pubAnyone[33] = {
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
        0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
        0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98
    };

    uint8_t pubA[33], pubB[33], pubV[33];
    if (bendbsv_public_key_from_private(cworker, privA, pubA) != BENDBSV_OK) die("pubA", 1);
    if (bendbsv_public_key_from_private(cworker, privB, pubB) != BENDBSV_OK) die("pubB", 2);
    if (bendbsv_public_key_from_private(cworker, privV, pubV) != BENDBSV_OK) die("pubV", 3);

    uint8_t iv[32];
    memset(iv, 0x42, 32);

    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(NULL, wworker, 5000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t out[4096];
    size_t out_len = 0;

    /* 1. Sub-op 5: encryptCounterpartyPayload72 (pure BRC-72 without proof) */
    const char *rtime = "2023-09-06T20:49:45.611Z";
    uint8_t m5[1] = {5};
    bendbsv_auth_field f5[5] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)}, {iv, 32},
    };
    uint8_t tiny[4];
    size_t tiny_len = 0;
    st = bendbsv_session_brc69_linkage(sess, m5, 1, f5, 5, tiny, sizeof tiny, &tiny_len);
    if (st != BENDBSV_BUFFER_TOO_SMALL) die("cp72_buf_guard", st);

    st = bendbsv_session_brc69_linkage(sess, m5, 1, f5, 5, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("cp72_encrypt", st);
    size_t pos = 0;
    if (out_len < 100 || memcmp(out, pubA, 33) != 0 || memcmp(out + 33, pubV, 33) != 0 || memcmp(out + 66, pubB, 33) != 0)
        die("cp72_header", 0);
    pos = 99;
    const uint8_t *rt_p, *enc_cp;
    size_t rt_n, enc_cp_n;
    skip_blob(out, out_len, &pos, &rt_p, &rt_n);
    skip_blob(out, out_len, &pos, &enc_cp, &enc_cp_n);
    if (pos != out_len || enc_cp_n != 81) die("cp72_len_81", (int)enc_cp_n); /* 32 IV + 33 S + 16 tag */
    uint8_t enc_cp_buf[128];
    memcpy(enc_cp_buf, enc_cp, enc_cp_n);

    /* 2. Sub-op 6: decryptCounterpartyPayload72 */
    uint8_t m6[1] = {6};
    bendbsv_auth_field f6[6] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)}, {enc_cp_buf, enc_cp_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m6, 1, f6, 6, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len != 99) die("cp72_decrypt", st);
    uint8_t shared_S[33];
    memcpy(shared_S, out + 66, 33);

    /* Negative: wrong verifier key -> BENDBSV_PERMISSION_DENIED (BadContext -> 37) */
    f6[0] = (bendbsv_auth_field){privWrong, 32};
    st = bendbsv_session_brc69_linkage(sess, m6, 1, f6, 6, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("cp72_wrong_verifier", st);

    /* Negative: tampered GCM tag -> BENDBSV_CRYPTO_INVALID (24) */
    f6[0] = (bendbsv_auth_field){privV, 32};
    enc_cp_buf[enc_cp_n - 1] ^= 1;
    st = bendbsv_session_brc69_linkage(sess, m6, 1, f6, 6, out, sizeof out, &out_len);
    if (st != BENDBSV_CRYPTO_INVALID) die("cp72_tamper_rejected", st);

    /* Negative: verifier == anyone (G) -> rejected */
    f5[2] = (bendbsv_auth_field){pubAnyone, 33};
    st = bendbsv_session_brc69_linkage(sess, m5, 1, f5, 5, out, sizeof out, &out_len);
    if (st == BENDBSV_OK) die("cp72_anyone_verifier_rejected", st);

    /* Negative: non-ISO revelationTime -> BENDBSV_PERMISSION_DENIED (BadContext -> 37) */
    f5[2] = (bendbsv_auth_field){pubV, 33};
    f5[3] = (bendbsv_auth_field){(const uint8_t *)"not-an-iso-time", 15};
    st = bendbsv_session_brc69_linkage(sess, m5, 1, f5, 5, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("cp72_bad_iso_rejected", st);

    /* Negative: self linkage -> BENDBSV_PERMISSION_DENIED */
    f5[3] = (bendbsv_auth_field){(const uint8_t *)rtime, strlen(rtime)};
    f5[1] = (bendbsv_auth_field){pubA, 33};
    st = bendbsv_session_brc69_linkage(sess, m5, 1, f5, 5, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("cp72_self_rejected", st);

    /* 3. Sub-op 7: encryptSpecificPayload72 (pure BRC-72 without proof) */
    uint8_t m7[2] = {7, 2};
    bendbsv_auth_field f7[6] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)"Social", 6}, {(const uint8_t *)"4", 1}, {iv, 32},
    };
    st = bendbsv_session_brc69_linkage(sess, m7, 2, f7, 6, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("sp72_encrypt", st);
    pos = 100;
    const uint8_t *np, *kp, *enc_sp;
    size_t np_n, kp_n, enc_sp_n;
    skip_blob(out, out_len, &pos, &np, &np_n);
    skip_blob(out, out_len, &pos, &kp, &kp_n);
    skip_blob(out, out_len, &pos, &enc_sp, &enc_sp_n);
    if (pos != out_len || enc_sp_n != 80) die("sp72_len_80", (int)enc_sp_n); /* 32 IV + 32 offset + 16 tag */
    uint8_t enc_sp_buf[128];
    memcpy(enc_sp_buf, enc_sp, enc_sp_n);

    /* 4. Sub-op 8: decryptSpecificPayload72 */
    uint8_t m8[2] = {8, 2};
    bendbsv_auth_field f8[7] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)"social", 6}, {(const uint8_t *)"4", 1}, {enc_sp_buf, enc_sp_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m8, 2, f8, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len < 99) die("sp72_decrypt", st);

    /* Cross-check decrypted offset equals HMAC(shared_S, "2-social-4") via sub-op 10 */
    uint8_t m10[1] = {10};
    bendbsv_auth_field f10[2] = {{shared_S, 33}, {(const uint8_t *)"2-social-4", 10}};
    uint8_t expected_off[32];
    size_t eo_len = 0;
    st = bendbsv_session_brc69_linkage(sess, m10, 1, f10, 2, expected_off, sizeof expected_off, &eo_len);
    if (st != BENDBSV_OK || eo_len != 32 || memcmp(out + 66, expected_off, 32) != 0)
        die("sp72_offset_crosscheck", st);

    /* Negative: specific verifier == anyone */
    f7[2] = (bendbsv_auth_field){pubAnyone, 33};
    st = bendbsv_session_brc69_linkage(sess, m7, 2, f7, 6, out, sizeof out, &out_len);
    if (st == BENDBSV_OK) die("sp72_anyone_verifier_rejected", st);

    /* Negative: specific BRC-44 payment namespace */
    f7[2] = (bendbsv_auth_field){pubV, 33};
    f7[3] = (bendbsv_auth_field){(const uint8_t *)"3241645161d8", 12};
    st = bendbsv_session_brc69_linkage(sess, m7, 2, f7, 6, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("sp72_brc44_pay_rejected", st);

    bendbsv_session_close(sess);
    printf("C_BRC72_OK cases=13\n");
    return 0;
}
