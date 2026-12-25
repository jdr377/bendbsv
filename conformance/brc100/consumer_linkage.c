/* Independent C99 consumer verification for OP_BRC69_LINKAGE (OP 76, BRC-100 calls 9-10).
   Exercises bendbsv_brc69_linkage (one-shot) and bendbsv_session_brc69_linkage (persistent session)
   across all 5 sub-ops, BRC-44 payment/admin refusals, SelfLinkage refusal, Schnorr tamper
   verification, and BENDBSV_BUFFER_TOO_SMALL guards. */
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
        fprintf(stderr, "Usage: consumer_linkage <consumer_worker> <wallet_worker>\n");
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

    /* 1. Sub-op 0: revealSpecificKeyLinkage (session + buffer-too-small guard) */
    const char *proto = "Social";
    const char *kid = "k-42";
    uint8_t m0[2] = {0, 2};
    bendbsv_auth_field f0[7] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)proto, strlen(proto)},
        {(const uint8_t *)kid, strlen(kid)},
        {iv1, 32}, {iv2, 32},
    };
    size_t tiny_len = 0;
    uint8_t tiny[4];
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, tiny, sizeof tiny, &tiny_len);
    if (st != BENDBSV_BUFFER_TOO_SMALL) die("buffer_too_small_guard", st);

    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("reveal_specific", st);

    /* Parse sub-op 0 reply */
    size_t pos = 0;
    if (out_len < 100) die("reveal_specific_len", (int)out_len);
    if (memcmp(out + pos, pubA, 33) != 0) die("reveal_spec_prover", 0); pos += 33;
    if (memcmp(out + pos, pubV, 33) != 0) die("reveal_spec_verifier", 0); pos += 33;
    if (memcmp(out + pos, pubB, 33) != 0) die("reveal_spec_cp", 0); pos += 33;
    if (out[pos++] != 2) die("reveal_spec_level", 0);
    const uint8_t *norm_p, *kid_p, *enc_l, *enc_p;
    size_t norm_n, kid_n, enc_l_n, enc_p_n;
    skip_blob(out, out_len, &pos, &norm_p, &norm_n);
    skip_blob(out, out_len, &pos, &kid_p, &kid_n);
    skip_blob(out, out_len, &pos, &enc_l, &enc_l_n);
    skip_blob(out, out_len, &pos, &enc_p, &enc_p_n);
    if (pos + 1 != out_len || out[pos] != 0) die("reveal_spec_prooftype", 0);
    if (norm_n != 6 || memcmp(norm_p, "social", 6) != 0) die("reveal_spec_norm", 0);

    uint8_t enc_l_copy[512], enc_p_copy[512];
    memcpy(enc_l_copy, enc_l, enc_l_n);
    memcpy(enc_p_copy, enc_p, enc_p_n);

    /* 2. Sub-op 1: decryptSpecificKeyLinkage */
    uint8_t m1[2] = {1, 2};
    bendbsv_auth_field f1[8] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)"social", 6}, {(const uint8_t *)kid, strlen(kid)},
        {enc_l_copy, enc_l_n}, {enc_p_copy, enc_p_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m1, 2, f1, 8, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len < 99) die("decrypt_specific", st);
    uint8_t offset[32];
    memcpy(offset, out + 66, 32);

    /* 3. Sub-op 4: deriveChildPublicFromOffset -> must match brc43_derive! */
    uint8_t m4[1] = {4};
    bendbsv_auth_field f4[2] = {{offset, 32}, {pubA, 33}};
    uint8_t child_from_offset[33];
    size_t c_len = 0;
    st = bendbsv_session_brc69_linkage(sess, m4, 1, f4, 2, child_from_offset, sizeof child_from_offset, &c_len);
    if (st != BENDBSV_OK || c_len != 33) die("derive_child_from_offset", st);

    uint8_t child_direct[33];
    size_t d_len = 0;
    st = bendbsv_session_brc43_derive(sess, 2, "social", kid, 2, pubB, 33, 1, 0, privA,
                                      child_direct, sizeof child_direct, &d_len);
    if (st != BENDBSV_OK || d_len != 33) die("brc43_derive", st);
    if (memcmp(child_from_offset, child_direct, 33) != 0) die("child_pubkey_mismatch", 0);

    /* 4. Negative controls: BRC-44 payment namespace, BRC-44 admin namespace, SelfLinkage */
    const char *pay = "3241645161d8";
    f0[3] = (bendbsv_auth_field){(const uint8_t *)pay, strlen(pay)};
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("brc44_pay_denied", st);

    const char *adm = "admin secret";
    f0[3] = (bendbsv_auth_field){(const uint8_t *)adm, strlen(adm)};
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("brc44_admin_denied", st);

    f0[3] = (bendbsv_auth_field){(const uint8_t *)"social", 6};
    f0[1] = (bendbsv_auth_field){pubA, 33}; /* self linkage */
    st = bendbsv_session_brc69_linkage(sess, m0, 2, f0, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_PERMISSION_DENIED) die("self_linkage_denied", st);

    /* 5. Sub-op 2 & 3: revealCounterpartyKeyLinkage + decryptCounterpartyKeyLinkage (real Schnorr ZKP) */
    const char *rtime = "2026-12-25T00:00:00Z";
    uint8_t m2[1] = {2};
    bendbsv_auth_field f2[7] = {
        {privA, 32}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)},
        {nonce, 32}, {iv1, 32}, {iv2, 32},
    };
    st = bendbsv_session_brc69_linkage(sess, m2, 1, f2, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK) die("reveal_counterparty", st);
    pos = 99;
    const uint8_t *rt_p, *cp_el, *cp_ep;
    size_t rt_n, cp_el_n, cp_ep_n;
    skip_blob(out, out_len, &pos, &rt_p, &rt_n);
    skip_blob(out, out_len, &pos, &cp_el, &cp_el_n);
    skip_blob(out, out_len, &pos, &cp_ep, &cp_ep_n);
    if (pos != out_len) die("reveal_cp_trailing", 0);
    uint8_t cp_el_copy[512], cp_ep_copy[512];
    memcpy(cp_el_copy, cp_el, cp_el_n);
    memcpy(cp_ep_copy, cp_ep, cp_ep_n);

    uint8_t m3[1] = {3};
    bendbsv_auth_field f3[7] = {
        {privV, 32}, {pubA, 33}, {pubB, 33}, {pubV, 33},
        {(const uint8_t *)rtime, strlen(rtime)},
        {cp_el_copy, cp_el_n}, {cp_ep_copy, cp_ep_n},
    };
    st = bendbsv_session_brc69_linkage(sess, m3, 1, f3, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_OK || out_len != 131) die("decrypt_counterparty", st);

    /* Tampered proof ciphertext must fail with BENDBSV_CRYPTO_INVALID */
    cp_ep_copy[cp_ep_n - 1] ^= 1;
    st = bendbsv_session_brc69_linkage(sess, m3, 1, f3, 7, out, sizeof out, &out_len);
    if (st != BENDBSV_CRYPTO_INVALID) die("tampered_schnorr_rejected", st);

    bendbsv_session_close(sess);

    /* 6. One-shot API check (sub-op 4) */
    uint8_t child_oneshot[33];
    size_t os_len = 0;
    st = bendbsv_brc69_linkage(wworker, m4, 1, f4, 2, child_oneshot, sizeof child_oneshot, &os_len);
    if (st != BENDBSV_OK || os_len != 33 || memcmp(child_oneshot, child_direct, 33) != 0)
        die("oneshot_derive_child", st);

    printf("C_BRC69_LINKAGE_OK subops=0..4 session+oneshot+brc44+schnorr+bufguard=ok\n");
    return 0;
}
