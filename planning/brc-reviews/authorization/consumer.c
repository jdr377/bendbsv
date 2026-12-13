#include "bendbsv.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static const char *status_name(bendbsv_status st) {
    switch (st) {
        case BENDBSV_OK: return "ok";
        case BENDBSV_PERMISSION_DENIED: return "permission-denied";
        default: return "other";
    }
}

static void wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static size_t encode_list_outputs(uint8_t *out, uint8_t perm) {
    size_t n = 0;
    const char *basket = "savings";
    const char *tag = "t1";
    out[n++] = perm;
    out[n++] = 0; /* tagMode=any */
    wr_u32(out + n, 10); n += 4;
    wr_u32(out + n, 0); n += 4;
    out[n++] = 1; wr_u16(out + n, 7); n += 2; memcpy(out + n, basket, 7); n += 7;
    wr_u16(out + n, 0); n += 2; /* filter tags */
    wr_u16(out + n, 1); n += 2; /* 1 row */
    memset(out + n, 0xaa, 32); n += 32;
    wr_u32(out + n, 0); n += 4;
    wr_u16(out + n, 7); n += 2; memcpy(out + n, basket, 7); n += 7;
    wr_u16(out + n, 1); n += 2;
    wr_u16(out + n, 2); n += 2; memcpy(out + n, tag, 2); n += 2;
    wr_u64(out + n, 1200); n += 8;
    out[n++] = 1; /* spendable */
    wr_u64(out + n, 1); n += 8;
    return n;
}

static size_t encode_list_actions(uint8_t *out, uint8_t perm) {
    size_t n = 0;
    const char *label = "pay";
    out[n++] = perm;
    out[n++] = 0; /* labelQueryMode=any */
    wr_u32(out + n, 10); n += 4;
    wr_u32(out + n, 0); n += 4;
    wr_u16(out + n, 1); n += 2; wr_u16(out + n, 3); n += 2; memcpy(out + n, label, 3); n += 3;
    wr_u16(out + n, 1); n += 2; /* 1 row */
    memset(out + n, 0xaa, 32); n += 32;
    wr_u64(out + n, 4500); n += 8;
    wr_u16(out + n, 1); n += 2; wr_u16(out + n, 3); n += 2; memcpy(out + n, label, 3); n += 3;
    return n;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 15000, &sess) == BENDBSV_OK, "session_open");

    uint8_t q[256], rep[1024];
    size_t qlen = 0, rlen = 0;

    qlen = encode_list_outputs(q, 0);
    bendbsv_status lo_auth = bendbsv_session_wallet_list_outputs(sess, q, qlen, rep, sizeof rep, &rlen);
    req(lo_auth == BENDBSV_OK && rlen >= 12, "lo_auth");
    uint32_t lo_total = rd_u32(rep);
    uint64_t lo_sats = rd_u64(rep + 4);
    req(lo_total == 1 && lo_sats == 1200, "lo_auth_vals");

    qlen = encode_list_outputs(q, 1);
    bendbsv_status lo_prompt = bendbsv_session_wallet_list_outputs(sess, q, qlen, rep, sizeof rep, &rlen);
    req(lo_prompt == BENDBSV_PERMISSION_DENIED, "lo_prompt");

    qlen = encode_list_outputs(q, 2);
    bendbsv_status lo_denied = bendbsv_session_wallet_list_outputs(sess, q, qlen, rep, sizeof rep, &rlen);
    req(lo_denied == BENDBSV_PERMISSION_DENIED, "lo_denied");

    qlen = encode_list_actions(q, 0);
    bendbsv_status la_auth = bendbsv_session_wallet_list_actions(sess, q, qlen, rep, sizeof rep, &rlen);
    req(la_auth == BENDBSV_OK && rlen >= 4, "la_auth");
    uint32_t la_total = rd_u32(rep);
    req(la_total == 1, "la_auth_total");

    qlen = encode_list_actions(q, 1);
    bendbsv_status la_prompt = bendbsv_session_wallet_list_actions(sess, q, qlen, rep, sizeof rep, &rlen);
    req(la_prompt == BENDBSV_PERMISSION_DENIED, "la_prompt");

    qlen = encode_list_actions(q, 2);
    bendbsv_status la_denied = bendbsv_session_wallet_list_actions(sess, q, qlen, rep, sizeof rep, &rlen);
    req(la_denied == BENDBSV_PERMISSION_DENIED, "la_denied");

    uint8_t priv[32], out_key[64];
    memset(priv, 0x22, sizeof priv);
    size_t klen = 0;

    bendbsv_status brc29_pub = bendbsv_session_brc43_derive(
        sess, 2, "3241645161d8", "p1 s1", 0, NULL, 0, 0, 0, priv, out_key, sizeof out_key, &klen);
    req(brc29_pub == BENDBSV_OK && klen == 33, "brc29_pub");

    bendbsv_status brc29_priv = bendbsv_session_brc43_derive(
        sess, 2, "3241645161d8", "p1 s1", 0, NULL, 0, 1, 1, priv, out_key, sizeof out_key, &klen);
    req(brc29_priv == BENDBSV_PERMISSION_DENIED, "brc29_priv");

    bendbsv_status app_priv = bendbsv_session_brc43_derive(
        sess, 2, "convo", "k1", 0, NULL, 0, 1, 1, priv, out_key, sizeof out_key, &klen);
    req(app_priv == BENDBSV_OK && klen == 32, "app_priv");

    printf("list_outputs_authorized=%s:%u:%" PRIu64 "\n", status_name(lo_auth), lo_total, lo_sats);
    printf("list_outputs_prompt_required=%s\n", status_name(lo_prompt));
    printf("list_outputs_denied=%s\n", status_name(lo_denied));
    printf("list_actions_authorized=%s:%u\n", status_name(la_auth), la_total);
    printf("list_actions_prompt_required=%s\n", status_name(la_prompt));
    printf("list_actions_denied=%s\n", status_name(la_denied));
    printf("brc44_brc29_public=%s\n", status_name(brc29_pub));
    printf("brc44_brc29_private=%s\n", status_name(brc29_priv));
    printf("brc43_non_brc29_private=%s\n", status_name(app_priv));

    bendbsv_session_close(sess);
    return 0;
}
