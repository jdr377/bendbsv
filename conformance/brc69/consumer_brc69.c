/* Independent C99 consumer verification for BRC-69 (Revealing Key Linkages)
   via public libbendbsv OP_BRC69_LINKAGE = 76 (sub-ops 0..4, 9, 10) and OP_BRC43.
   Verifies Method 1 root shared secret, Method 2 specific offset, child pubkey
   derivation from offset, pair-wide BRC-2 key derivation from root secret
   (0069.md line 19), SelfLinkage MUST_NOT, BRC-44 payment/admin denials,
   and BENDBSV_BUFFER_TOO_SMALL guards. */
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
        fprintf(stderr, "Usage: consumer_brc69 <consumer_worker> <wallet_worker>\n");
        return 2;
    }
    const char *cworker = argv[1];
    const char *wworker = argv[2];

    uint8_t privA[32] = {0}, privB[32] = {0}, privV[32] = {0};
    privA[31] = 17; privB[31] = 29; privV[31] = 43;

    uint8_t pubA[33], pubB[33], pubV[33];
    if (bendbsv_public_key_from_private(cworker, privA, pubA) != BENDBSV_OK) die("pubA", 1);
    if (bendbsv_public_key_from_private(cworker, privB, pubB) != BENDBSV_OK) die("pubB", 2);
    if (bendbsv_public_key_from_private(cworker, privV, pubV) != BENDBSV_OK) die("pubV", 3);

    uint8_t iv1[32], iv2[32], nonce[32];
    memset(iv1, 0x11, 32);
    memset(iv2, 0x22, 32);
    memset(nonce, 0x33, 32);

    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(NULL, wworker, 5000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t out[4096];
    size_t out_len = 0;

    /* 1. Method 1: revealCounterparty (sub-op 2) + decryptCounterparty (sub-op 3) */
    const char *rtime = "2026-12-25T12:00:00.000Z";
    uint8_t m2[1] = {2};
    bendbsv_auth_field f2[7] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)},
        {nonce, 32}, {iv1, 32}, {iv2, 32},
    };
    st = bendbsv_session_brc69_linkage(sess, m2, 1, f2, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("m1_reveal", st);
    size_t pos = 99;
    const uint8_t *rt_p, *cp_el, *cp_ep;
    size_t rt_n, cp_el_n, cp_ep_n;
    skip_blob(out, out_len, &pos, &rt_p, &rt_n);
    skip_blob(out, out_len, &pos, &cp_el, &cp_el_n);
    skip_blob(out, out_len, &pos, &cp_ep, &cp_ep_n);
    uint8_t cp_el_buf[256], cp_ep_buf[256];
    memcpy(cp_el_buf, cp_el, cp_el_n);
    memcpy(cp_ep_buf, cp_ep, cp_ep_n);

    uint8_t m3[1] = {3};
    bendbsv_auth_field f3[7] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)},
        {cp_el_buf, cp_el_n}, {cp_ep_buf, cp_ep_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m3, 1, f3, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len != 131) die("m1_decrypt", st);
    uint8_t shared_S[33];
    memcpy(shared_S, out + 66, 33);

    /* 2. Sub-op 10: deriveOffsetFromSharedSecret -> must match Method 2 offset! */
    const char *inv = "2-social-k42";
    uint8_t m10[1] = {10};
    bendbsv_auth_field f10[2] = {{shared_S, 33}, {(const uint8_t *)inv, strlen(inv)}};
    uint8_t off_from_root[32];
    size_t off_len = 0;
    st = bendbsv_session_brc69_linkage(sess, m10, 1, f10, 2, off_from_root, sizeof off_from_root, &off_len);
    if (st != BENDBSV_OK || off_len != 32) die("m1_derive_offset", st);

    /* 3. Method 2: revealSpecific (sub-op 0) + decryptSpecific (sub-op 1) */
    uint8_t m0[2] = {0, 2};
    bendbsv_auth_field f0[7] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)"Social", 6}, {(const uint8_t *)"k42", 3},
        {iv1, 32}, {iv2, 32},
    };
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("m2_reveal", st);
    pos = 100;
    const uint8_t *np, *kp, *sp_el, *sp_ep;
    size_t np_n, kp_n, sp_el_n, sp_ep_n;
    skip_blob(out, out_len, &pos, &np, &np_n);
    skip_blob(out, out_len, &pos, &kp, &kp_n);
    skip_blob(out, out_len, &pos, &sp_el, &sp_el_n);
    skip_blob(out, out_len, &pos, &sp_ep, &sp_ep_n);
    uint8_t sp_el_buf[256], sp_ep_buf[256];
    memcpy(sp_el_buf, sp_el, sp_el_n);
    memcpy(sp_ep_buf, sp_ep, sp_ep_n);

    uint8_t m1[2] = {1, 2};
    bendbsv_auth_field f1[8] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)"social", 6}, {(const uint8_t *)"k42", 3},
        {sp_el_buf, sp_el_n}, {sp_ep_buf, sp_ep_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m1, 2, f1, 8, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len < 99) die("m2_decrypt", st);
    if (memcmp(out + 66, off_from_root, 32) != 0) die("m1_m2_offset_mismatch", 0);

    /* 4. Sub-op 4: deriveChildPublicFromOffset matches BRC-43 derive */
    uint8_t m4[1] = {4};
    bendbsv_auth_field f4[2] = {{off_from_root, 32}, {pubA, 33}};
    uint8_t child_pub[33], child_brc43[33];
    size_t cp_len = 0, b43_len = 0;
    st = bendbsv_session_brc69_linkage(sess, m4, 1, f4, 2, child_pub, sizeof child_pub, &cp_len);
    if (st != BENDBSV_OK || cp_len != 33) die("derive_child_pub", st);
    st = bendbsv_session_brc43_derive(sess, 2, "social", "k42", 2, pubB, 33, 1, 0, privA,
                                      child_brc43, sizeof child_brc43, &b43_len);
    if (st != BENDBSV_OK || b43_len != 33 || memcmp(child_pub, child_brc43, 33) != 0)
        die("child_pub_brc43_mismatch", st);

    /* 5. Sub-op 9: deriveBrc2KeyFromRootSecret (BRC-69 Method 1 pair-wide BRC-2 consequence) */
    const char *other_inv = "2-private notes-doc7";
    uint8_t m9[1] = {9};
    bendbsv_auth_field f9[4] = {
        {shared_S, 33}, {pubA, 33}, {pubB, 33},
        {(const uint8_t *)other_inv, strlen(other_inv)},
    };
    uint8_t brc2_key[32];
    size_t klen = 0;
    uint8_t tiny[4];
    st = bendbsv_session_brc69_linkage(sess, m9, 1, f9, 4, tiny, sizeof tiny, &klen);
    if (st != BENDBSV_BUFFER_TOO_SMALL) die("subop9_buf_guard", st);
    st = bendbsv_session_brc69_linkage(sess, m9, 1, f9, 4, brc2_key, sizeof brc2_key, &klen);
    if (st != BENDBSV_OK || klen != 32) die("derive_brc2_key", st);

    /* Self-linkage on sub-op 9 must fail closed */
    f9[2] = (bendbsv_auth_field){pubA, 33};
    st = bendbsv_session_brc69_linkage(sess, m9, 1, f9, 4, brc2_key, sizeof brc2_key, &klen);
    if (st != BENDBSV_PERMISSION_DENIED) die("subop9_self_denied", st);

    /* 6. SelfLinkage MUST_NOT on Method 1 and Method 2 */
    f2[1] = (bendbsv_auth_field){pubA, 33};
    st = bendbsv_session_brc69_linkage(sess, m2, 1, f2, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("m1_self_denied", st);

    f0[1] = (bendbsv_auth_field){pubA, 33};
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("m2_self_denied", st);

    /* 7. BRC-44 payment and admin namespace refusal on Method 2 */
    f0[1] = (bendbsv_auth_field){pubB, 33};
    f0[3] = (bendbsv_auth_field){(const uint8_t *)"3241645161d8", 12};
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("m2_brc44_pay_denied", st);

    f0[3] = (bendbsv_auth_field){(const uint8_t *)"admin keys", 10};
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("m2_brc44_admin_denied", st);

    bendbsv_session_close(sess);

    /* 8. One-shot check on sub-op 10 */
    uint8_t os_off[32];
    size_t os_len = 0;
    st = bendbsv_brc69_linkage(wworker, m10, 1, f10, 2, os_off, sizeof os_off, &os_len);
    if (st != BENDBSV_OK || os_len != 32 || memcmp(os_off, off_from_root, 32) != 0)
        die("oneshot_subop10", st);

    printf("C_BRC69_OK cases=14\n");
    return 0;
}
