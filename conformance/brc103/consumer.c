#include "bendbsv.h"
#include "vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static void pass(const char *id, int *count) {
    printf("PASS %s\n", id);
    (*count)++;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} reader;

static size_t rd_count(reader *r) {
    req(r->pos < r->len, "rd_count eof");
    uint8_t tag = r->buf[r->pos++];
    if (tag < 253) return tag;
    req(tag == 253 && r->pos + 2 <= r->len, "rd_count 253");
    size_t n = (size_t)r->buf[r->pos] | ((size_t)r->buf[r->pos + 1] << 8);
    r->pos += 2;
    return n;
}

static void rd_blob(reader *r, const uint8_t **ptr, size_t *out_len) {
    size_t n = rd_count(r);
    req(r->pos + n <= r->len, "rd_blob eof");
    *ptr = r->buf + r->pos;
    *out_len = n;
    r->pos += n;
}

static void rd_fixed(reader *r, size_t n, const uint8_t **ptr) {
    req(r->pos + n <= r->len, "rd_fixed eof");
    *ptr = r->buf + r->pos;
    r->pos += n;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    int count = 0;
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    static const uint8_t ver01[3] = {'0', '.', '1'};
    static const uint8_t empty[1] = {0};
    uint8_t reply[BENDBSV_MAX_REPLY_BYTES];
    size_t rlen = 0;
    bendbsv_status st;

    uint8_t stA1[8192], stB1[8192], stA2[8192], stB2[8192], stA3[8192];
    size_t stA1_len, stB1_len, stA2_len, stB2_len, stA3_len;
    uint8_t init_resp_sig[128], g1_sig[128], g2_sig[128];
    size_t init_resp_sig_len, g1_sig_len, g2_sig_len;

    /* 1. brc103-handshake-init-and-resp-ok */
    bendbsv_auth_field f_initA[6] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a, 32}, {bob_pub, 33}, {NULL, 0}
    };
    st = bendbsv_session_brc103(sess, 0, f_initA, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "initA");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stA1_len); req(stA1_len <= sizeof stA1, "stA1 cap"); memcpy(stA1, p, stA1_len);
        rd_blob(&r, &p, &l); req(l == 3 && memcmp(p, ver01, 3) == 0, "ver01");
        rd_fixed(&r, 33, &p); req(memcmp(p, alice_pub, 33) == 0, "alice_pub");
    }

    bendbsv_auth_field f_reqB[9] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {bob_priv, 32}, {nonce_b, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_a, 32}, {NULL, 0}, {NULL, 0}
    };
    st = bendbsv_session_brc103(sess, 1, f_reqB, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvReqB");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stB1_len); req(stB1_len <= sizeof stB1, "stB1 cap"); memcpy(stB1, p, stB1_len);
        rd_blob(&r, &p, &l); /* version */
        rd_fixed(&r, 33, &p); req(memcmp(p, bob_pub, 33) == 0, "bob_pub");
        rd_fixed(&r, 32, &p); req(memcmp(p, nonce_b, 32) == 0, "nonce_b");
        rd_fixed(&r, 32, &p); req(memcmp(p, nonce_a, 32) == 0, "your_nonce");
        rd_blob(&r, &p, &init_resp_sig_len);
        req(init_resp_sig_len == sizeof expected_init_resp_sig
            && memcmp(p, expected_init_resp_sig, init_resp_sig_len) == 0, "init_resp_sig oracle match");
        memcpy(init_resp_sig, p, init_resp_sig_len);
    }

    bendbsv_auth_field f_respA[9] = {
        {stA1, stA1_len}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_b, 32}, {nonce_a, 32},
        {NULL, 0}, {init_resp_sig, init_resp_sig_len}
    };
    st = bendbsv_session_brc103(sess, 2, f_respA, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvRespA");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p;
        rd_blob(&r, &p, &stA2_len); req(stA2_len <= sizeof stA2, "stA2 cap"); memcpy(stA2, p, stA2_len);
        rd_fixed(&r, 33, &p); req(memcmp(p, bob_pub, 33) == 0, "peer bob");
    }
    pass("brc103-handshake-init-and-resp-ok", &count);

    /* 2. brc103-general-roundtrip-a-to-b-and-b-to-a-ok */
    static const uint8_t pl1[] = "hello bob over brc103";
    static const uint8_t pl2[] = "hello alice verified reply";
    bendbsv_auth_field f_sg1[6] = {
        {stA2, stA2_len}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a, 32}, {nonce_m1, 32}, {pl1, sizeof pl1 - 1}
    };
    st = bendbsv_session_brc103(sess, 7, f_sg1, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sendG1");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stA3_len); memcpy(stA3, p, stA3_len);
        rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p);
        rd_fixed(&r, 32, &p);
        rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &g1_sig_len); memcpy(g1_sig, p, g1_sig_len);
    }

    bendbsv_auth_field f_rg1[9] = {
        {stB1, stB1_len}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_m1, 32}, {nonce_b, 32},
        {pl1, sizeof pl1 - 1}, {g1_sig, g1_sig_len}
    };
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvG1");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p;
        rd_blob(&r, &p, &stB2_len); memcpy(stB2, p, stB2_len);
        rd_fixed(&r, 33, &p); req(memcmp(p, alice_pub, 33) == 0, "g1 peer alice");
        req(r.len - r.pos == sizeof pl1 - 1 && memcmp(r.buf + r.pos, pl1, sizeof pl1 - 1) == 0, "g1 payload");
    }

    bendbsv_auth_field f_sg2[6] = {
        {stB2, stB2_len}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {nonce_b, 32}, {nonce_m2, 32}, {pl2, sizeof pl2 - 1}
    };
    st = bendbsv_session_brc103(sess, 7, f_sg2, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sendG2");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l);
        rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &g2_sig_len); memcpy(g2_sig, p, g2_sig_len);
    }

    bendbsv_auth_field f_rg2[9] = {
        {stA3, stA3_len}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_m2, 32}, {nonce_a, 32},
        {pl2, sizeof pl2 - 1}, {g2_sig, g2_sig_len}
    };
    st = bendbsv_session_brc103(sess, 8, f_rg2, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvG2");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); req(memcmp(p, bob_pub, 33) == 0, "g2 peer bob");
        req(r.len - r.pos == sizeof pl2 - 1 && memcmp(r.buf + r.pos, pl2, sizeof pl2 - 1) == 0, "g2 payload");
    }
    pass("brc103-general-roundtrip-a-to-b-and-b-to-a-ok", &count);

    /* 3. brc103-general-replay-rejected */
    f_rg1[0] = (bendbsv_auth_field){stB2, stB2_len};
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_INVALID_TRANSITION, "brc103-general-replay-rejected");
    pass("brc103-general-replay-rejected", &count);

    /* 4. brc103-general-tampered-payload-rejected */
    uint8_t bad_pl[sizeof pl1];
    memcpy(bad_pl, pl1, sizeof pl1); bad_pl[0] ^= 1;
    f_rg1[0] = (bendbsv_auth_field){stB1, stB1_len};
    f_rg1[7] = (bendbsv_auth_field){bad_pl, sizeof pl1 - 1};
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_AUTH_FAILED, "brc103-general-tampered-payload-rejected");
    pass("brc103-general-tampered-payload-rejected", &count);

    /* 5. brc103-general-wrong-identity-rejected */
    f_rg1[7] = (bendbsv_auth_field){pl1, sizeof pl1 - 1};
    f_rg1[4] = (bendbsv_auth_field){carol_pub, 33};
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_AUTH_FAILED, "brc103-general-wrong-identity-rejected");
    f_rg1[4] = (bendbsv_auth_field){alice_pub, 33};
    pass("brc103-general-wrong-identity-rejected", &count);

    /* 6. brc103-initial-request-replay-rejected */
    f_reqB[0] = (bendbsv_auth_field){stB1, stB1_len};
    f_reqB[3] = (bendbsv_auth_field){nonce_b2, 32};
    st = bendbsv_session_brc103(sess, 1, f_reqB, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_INVALID_TRANSITION, "brc103-initial-request-replay-rejected");
    pass("brc103-initial-request-replay-rejected", &count);

    /* 7. brc103-initial-response-reuse-rejected */
    f_respA[0] = (bendbsv_auth_field){stA2, stA2_len};
    st = bendbsv_session_brc103(sess, 2, f_respA, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_INVALID_TRANSITION, "brc103-initial-response-reuse-rejected");
    pass("brc103-initial-response-reuse-rejected", &count);

    /* 8. brc103-initial-response-wrong-pin-rejected */
    uint8_t carol_sig[128]; size_t carol_sig_len;
    bendbsv_auth_field f_carol[9] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {carol_priv, 32}, {nonce_b2, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_a, 32}, {NULL, 0}, {NULL, 0}
    };
    st = bendbsv_session_brc103(sess, 1, f_carol, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "carol_resp");
    {
        reader r = {reply, rlen, 0};
        const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &carol_sig_len); memcpy(carol_sig, p, carol_sig_len);
    }
    bendbsv_auth_field f_wrongpin[9] = {
        {stA1, stA1_len}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {carol_pub, 33}, {nonce_b2, 32}, {nonce_a, 32},
        {NULL, 0}, {carol_sig, carol_sig_len}
    };
    st = bendbsv_session_brc103(sess, 2, f_wrongpin, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_AUTH_FAILED, "brc103-initial-response-wrong-pin-rejected");
    pass("brc103-initial-response-wrong-pin-rejected", &count);

    /* 9. brc103-expired-session-rejected */
    f_rg1[1] = (bendbsv_auth_field){time_expired, sizeof time_expired};
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_INVALID_TRANSITION, "brc103-expired-session-rejected");
    pass("brc103-expired-session-rejected", &count);

    /* 10. brc103-clock-skew-rejected */
    f_rg1[1] = (bendbsv_auth_field){time_skew, sizeof time_skew};
    st = bendbsv_session_brc103(sess, 8, f_rg1, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_INVALID_TRANSITION, "brc103-clock-skew-rejected");
    pass("brc103-clock-skew-rejected", &count);

    /* 11. brc103-cert-required-blocks-general */
    uint8_t stCA1[8192], stCB1[8192], stCA2[8192], stCA3[8192], stCB2[8192], stCB3[8192], stCA4[8192];
    size_t stCA1_l, stCB1_l, stCA2_l, stCA3_l, stCB2_l, stCB3_l, stCA4_l;
    uint8_t sig_tmp[128], creq_sig[128], cresp_sig[128], cresp2_sig[128];
    size_t sig_tmp_l, creq_sig_l, cresp_sig_l, cresp2_sig_l;

    bendbsv_auth_field f_cinit[6] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a2, 32}, {bob_pub, 33}, {policy_unspent, sizeof policy_unspent}
    };
    st = bendbsv_session_brc103(sess, 0, f_cinit, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "cinit");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stCA1_l); memcpy(stCA1, p, stCA1_l); }

    bendbsv_auth_field f_creqB[9] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {bob_priv, 32}, {nonce_b2, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_a2, 32}, {NULL, 0}, {NULL, 0}
    };
    st = bendbsv_session_brc103(sess, 1, f_creqB, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "creqB");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stCB1_l); memcpy(stCB1, p, stCB1_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &sig_tmp_l); memcpy(sig_tmp, p, sig_tmp_l);
    }

    bendbsv_auth_field f_crespA[9] = {
        {stCA1, stCA1_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_b2, 32}, {nonce_a2, 32}, {NULL, 0}, {sig_tmp, sig_tmp_l}
    };
    st = bendbsv_session_brc103(sess, 2, f_crespA, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "crespA_nocert");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stCA2_l); memcpy(stCA2, p, stCA2_l); }

    bendbsv_auth_field f_blk[6] = {
        {stCA2, stCA2_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a2, 32}, {nonce_c1, 32}, {empty, 1}
    };
    st = bendbsv_session_brc103(sess, 7, f_blk, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_PERMISSION_DENIED, "brc103-cert-required-blocks-general");
    pass("brc103-cert-required-blocks-general", &count);

    /* 12. brc103-cert-req-and-resp-selective-disclosure-ok */
    bendbsv_auth_field f_scr[6] = {
        {stCA2, stCA2_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a2, 32}, {nonce_c1, 32}, {policy_unspent, sizeof policy_unspent}
    };
    st = bendbsv_session_brc103(sess, 3, f_scr, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sendCReq");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stCA3_l); memcpy(stCA3, p, stCA3_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &creq_sig_l); memcpy(creq_sig, p, creq_sig_l);
    }

    bendbsv_auth_field f_rcr[9] = {
        {stCB1, stCB1_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_c1, 32}, {nonce_b2, 32},
        {policy_unspent, sizeof policy_unspent}, {creq_sig, creq_sig_l}
    };
    st = bendbsv_session_brc103(sess, 4, f_rcr, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvCReq");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stCB2_l); memcpy(stCB2, p, stCB2_l); }

    bendbsv_auth_field f_scresp[6] = {
        {stCB2, stCB2_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {nonce_b2, 32}, {nonce_c2, 32}, {certs_bundle, sizeof certs_bundle}
    };
    st = bendbsv_session_brc103(sess, 5, f_scresp, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sendCResp");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stCB3_l); memcpy(stCB3, p, stCB3_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &cresp_sig_l); memcpy(cresp_sig, p, cresp_sig_l);
    }

    bendbsv_auth_field f_rcresp[9] = {
        {stCA3, stCA3_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_c2, 32}, {nonce_a2, 32},
        {certs_bundle, sizeof certs_bundle}, {cresp_sig, cresp_sig_l}
    };
    st = bendbsv_session_brc103(sess, 6, f_rcresp, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "recvCResp");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stCA4_l); memcpy(stCA4, p, stCA4_l);
        rd_fixed(&r, 33, &p); req(memcmp(p, bob_pub, 33) == 0, "cresp peer bob");
        req(rd_count(&r) == 1, "1 verified cert");
        rd_blob(&r, &p, &l); /* cert core binary */
        req(rd_count(&r) == 1, "1 revealed field");
        rd_blob(&r, &p, &l); req(l == sizeof revealed_field_name && memcmp(p, revealed_field_name, l) == 0, "revealed name");
        rd_blob(&r, &p, &l); req(l == sizeof revealed_field_value && memcmp(p, revealed_field_value, l) == 0, "revealed val");
    }
    bendbsv_auth_field f_unblk[6] = {
        {stCA4, stCA4_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a2, 32}, {nonce_c3, 32}, {pl1, sizeof pl1 - 1}
    };
    st = bendbsv_session_brc103(sess, 7, f_unblk, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "unblocked general");
    pass("brc103-cert-req-and-resp-selective-disclosure-ok", &count);

    /* 13. brc103-cert-spent-revocation-rejected */
    uint8_t stSpent[8192]; size_t stSpent_l;
    bendbsv_auth_field f_rev[3] = {{stCA4, stCA4_l}, {nonce_a2, 32}, {rev_view_spent, sizeof rev_view_spent}};
    st = bendbsv_session_brc103(sess, 9, f_rev, 3, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "setRevSpent");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stSpent_l); memcpy(stSpent, p, stSpent_l); }

    bendbsv_auth_field f_blk2[6] = {
        {stSpent, stSpent_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a2, 32}, {nonce_c4, 32}, {empty, 1}
    };
    st = bendbsv_session_brc103(sess, 7, f_blk2, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_PERMISSION_DENIED, "blocked after rev refresh");

    f_scresp[0] = (bendbsv_auth_field){stCB3, stCB3_l};
    f_scresp[4] = (bendbsv_auth_field){nonce_c4, 32};
    st = bendbsv_session_brc103(sess, 5, f_scresp, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sendCResp2");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &cresp2_sig_l); memcpy(cresp2_sig, p, cresp2_sig_l);
    }
    bendbsv_auth_field f_rcresp_spent[9] = {
        {stSpent, stSpent_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_c4, 32}, {nonce_a2, 32},
        {certs_bundle, sizeof certs_bundle}, {cresp2_sig, cresp2_sig_l}
    };
    st = bendbsv_session_brc103(sess, 6, f_rcresp_spent, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_AUTH_FAILED, "brc103-cert-spent-revocation-rejected");
    pass("brc103-cert-spent-revocation-rejected", &count);

    /* 14. brc103-cert-unknown-and-untrusted-rejected */
    uint8_t stUnk[8192]; size_t stUnk_l;
    bendbsv_auth_field f_rev_unk[3] = {{stCA3, stCA3_l}, {nonce_a2, 32}, {NULL, 0}};
    st = bendbsv_session_brc103(sess, 9, f_rev_unk, 3, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "setRevUnk");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stUnk_l); memcpy(stUnk, p, stUnk_l); }
    f_rcresp[0] = (bendbsv_auth_field){stUnk, stUnk_l};
    st = bendbsv_session_brc103(sess, 6, f_rcresp, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_MISSING_DEPENDENCY, "unknown revocation rejected");

    uint8_t stUnt[8192]; size_t stUnt_l;
    f_cinit[5] = (bendbsv_auth_field){policy_untrusted, sizeof policy_untrusted};
    st = bendbsv_session_brc103(sess, 0, f_cinit, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "initUntrusted");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stUnt_l); memcpy(stUnt, p, stUnt_l); }
    f_creqB[8] = (bendbsv_auth_field){certs_bundle, sizeof certs_bundle};
    st = bendbsv_session_brc103(sess, 1, f_creqB, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "respUntrusted");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &sig_tmp_l); memcpy(sig_tmp, p, sig_tmp_l);
    }
    bendbsv_auth_field f_cresp_unt[9] = {
        {stUnt, stUnt_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_b2, 32}, {nonce_a2, 32},
        {certs_bundle, sizeof certs_bundle}, {sig_tmp, sig_tmp_l}
    };
    st = bendbsv_session_brc103(sess, 2, f_cresp_unt, 9, reply, sizeof reply, &rlen);
    req(st == BENDBSV_UNTRUSTED_ANCHOR, "untrusted cert rejected");
    pass("brc103-cert-unknown-and-untrusted-rejected", &count);

    /* Confirm one-shot C wrapper linkage */
    st = bendbsv_brc103(argv[2], 0, f_initA, 6, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "oneshot bendbsv_brc103");

    bendbsv_session_close(sess);
    printf("C_BRC103_OK count=%d\n", count);
    return 0;
}
