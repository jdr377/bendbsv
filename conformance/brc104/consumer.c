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

static uint32_t rd_u32_le(reader *r) {
    const uint8_t *p;
    rd_fixed(r, 4, &p);
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    int count = 0;
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    static const uint8_t ver01[3] = {'0', '.', '1'};
    static const uint8_t f0[1] = {0};
    static const uint8_t f1[1] = {1};
    static const uint8_t m_get[3] = {'G', 'E', 'T'};
    static const uint8_t m_post[4] = {'P', 'O', 'S', 'T'};
    static const uint8_t p_slash[1] = {'/'};
    static const uint8_t p_admin[6] = {'/', 'a', 'd', 'm', 'i', 'n'};
    static const uint8_t p_items[10] = {'/', 'a', 'p', 'i', '/', 'i', 't', 'e', 'm', 's'};
    static const uint8_t q_limit5[8] = {'?', 'l', 'i', 'm', 'i', 't', '=', '5'};
    static const uint8_t q_limit9[8] = {'?', 'l', 'i', 'm', 'i', 't', '=', '9'};
    static const uint8_t b_req2[7] = {'{', '"', 'a', '"', ':', '1', '}'};
    static const uint8_t b_resp2[11] = {'{', '"', 'o', 'k', '"', ':', 't', 'r', 'u', 'e', '}'};
    static const char b_resp402[] = "{\"error\":\"payment required\"}";
    static const uint8_t st200[4] = {200, 0, 0, 0};
    static const uint8_t st201[4] = {201, 0, 0, 0};
    static const uint8_t st402[4] = {0x92, 0x01, 0, 0};

    uint8_t reply[BENDBSV_MAX_REPLY_BYTES];
    size_t rlen = 0;
    bendbsv_status st;

    /* Establish BRC-103 session between Alice (client) and Bob (server) */
    uint8_t stA1[8192], stB1[8192], stA2[8192], stA3[8192], stB2[8192], stA4[8192], stB3[8192], stB4[8192];
    size_t stA1_l, stB1_l, stA2_l, stA3_l, stB2_l, stA4_l, stB3_l, stB4_l;
    uint8_t init_sig[128], req1_sig[128], req2_sig[128], resp2_sig[128], resp402_sig[128];
    size_t init_sig_l, req1_sig_l, req2_sig_l, resp2_sig_l, resp402_sig_l;

    bendbsv_auth_field f_initA[6] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a, 32}, {bob_pub, 33}, {NULL, 0}
    };
    req(bendbsv_session_brc103(sess, 0, f_initA, 6, reply, sizeof reply, &rlen) == BENDBSV_OK, "initA");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stA1_l); memcpy(stA1, p, stA1_l); }

    bendbsv_auth_field f_reqB[9] = {
        {NULL, 0}, {time_t0, sizeof time_t0}, {bob_priv, 32}, {nonce_b, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_a, 32}, {NULL, 0}, {NULL, 0}
    };
    req(bendbsv_session_brc103(sess, 1, f_reqB, 9, reply, sizeof reply, &rlen) == BENDBSV_OK, "recvReqB");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stB1_l); memcpy(stB1, p, stB1_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &init_sig_l); memcpy(init_sig, p, init_sig_l);
    }

    bendbsv_auth_field f_respA[9] = {
        {stA1, stA1_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_b, 32}, {nonce_a, 32},
        {NULL, 0}, {init_sig, init_sig_l}
    };
    req(bendbsv_session_brc103(sess, 2, f_respA, 9, reply, sizeof reply, &rlen) == BENDBSV_OK, "recvRespA");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stA2_l); memcpy(stA2, p, stA2_l); }

    /* 1. brc104-get-empty-path-default-slash-ok */
    bendbsv_auth_field f_sreq1[13] = {
        {stA2, stA2_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a, 32}, {nonce_m1, 32}, {req_id_1, 32},
        {m_get, 3}, {NULL, 0}, {f0, 1}, {NULL, 0},
        {req1_headers, sizeof req1_headers}, {f0, 1}, {NULL, 0}
    };
    st = bendbsv_session_brc104(sess, 0, f_sreq1, 13, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sign req1");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stA3_l); memcpy(stA3, p, stA3_l);
        rd_blob(&r, &p, &l); req(l == 3 && memcmp(p, ver01, 3) == 0, "req1 ver");
        rd_fixed(&r, 33, &p); req(memcmp(p, alice_pub, 33) == 0, "req1 pub");
        rd_fixed(&r, 32, &p); req(memcmp(p, nonce_m1, 32) == 0, "req1 mn");
        rd_fixed(&r, 32, &p); req(memcmp(p, nonce_b, 32) == 0, "req1 yn");
        rd_blob(&r, &p, &req1_sig_l); memcpy(req1_sig, p, req1_sig_l);
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_req1_preimage && memcmp(p, expected_req1_preimage, l) == 0, "req1 preimage oracle");
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_req1_signed_hdrs && memcmp(p, expected_req1_signed_hdrs, l) == 0, "req1 signed hdrs");
    }

    bendbsv_auth_field f_vreq1[16] = {
        {stB1, stB1_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_m1, 32}, {nonce_b, 32}, {req1_sig, req1_sig_l},
        {req_id_1, 32}, {m_get, 3}, {NULL, 0}, {f0, 1}, {NULL, 0},
        {req1_headers, sizeof req1_headers}, {f0, 1}, {NULL, 0}
    };
    st = bendbsv_session_brc104(sess, 1, f_vreq1, 16, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "verify req1");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stB2_l); memcpy(stB2, p, stB2_l);
        rd_fixed(&r, 33, &p); req(memcmp(p, alice_pub, 33) == 0, "vreq1 peer");
        rd_blob(&r, &p, &l); req(l == 1 && p[0] == '/', "vreq1 signed_path /");
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_req1_signed_hdrs && memcmp(p, expected_req1_signed_hdrs, l) == 0, "vreq1 signed hdrs");
    }
    pass("brc104-get-empty-path-default-slash-ok", &count);

    /* 2. brc104-post-query-json-body-and-resp-ok */
    bendbsv_auth_field f_sreq2[13] = {
        {stA3, stA3_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {nonce_a, 32}, {nonce_m2, 32}, {req_id_2, 32},
        {m_post, 4}, {p_items, 10}, {f1, 1}, {q_limit5, 8},
        {req2_headers, sizeof req2_headers}, {f1, 1}, {b_req2, 7}
    };
    st = bendbsv_session_brc104(sess, 0, f_sreq2, 13, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sign req2");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stA4_l); memcpy(stA4, p, stA4_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &req2_sig_l); memcpy(req2_sig, p, req2_sig_l);
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_req2_preimage && memcmp(p, expected_req2_preimage, l) == 0, "req2 preimage oracle");
    }

    bendbsv_auth_field f_vreq2[16] = {
        {stB2, stB2_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {ver01, 3}, {alice_pub, 33}, {nonce_m2, 32}, {nonce_b, 32}, {req2_sig, req2_sig_l},
        {req_id_2, 32}, {m_post, 4}, {p_items, 10}, {f1, 1}, {q_limit5, 8},
        {req2_headers, sizeof req2_headers}, {f1, 1}, {b_req2, 7}
    };
    st = bendbsv_session_brc104(sess, 1, f_vreq2, 16, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "verify req2");
    { reader r = {reply, rlen, 0}; const uint8_t *p; rd_blob(&r, &p, &stB3_l); memcpy(stB3, p, stB3_l); }

    bendbsv_auth_field f_sresp2[10] = {
        {stB3, stB3_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {nonce_b, 32}, {nonce_m3, 32}, {req_id_2, 32},
        {st200, 4}, {resp2_headers, sizeof resp2_headers}, {f1, 1}, {b_resp2, 11}
    };
    st = bendbsv_session_brc104(sess, 2, f_sresp2, 10, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sign resp2");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &stB4_l); memcpy(stB4, p, stB4_l);
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &resp2_sig_l); memcpy(resp2_sig, p, resp2_sig_l);
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_resp2_preimage && memcmp(p, expected_resp2_preimage, l) == 0, "resp2 preimage oracle");
    }

    /* Verify resp2 EVEN AFTER middleware mutates Content-Type to include charset */
    bendbsv_auth_field f_vresp2[14] = {
        {stA4, stA4_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_m3, 32}, {nonce_a, 32}, {resp2_sig, resp2_sig_l},
        {req_id_2, 32}, {req_id_2, 32}, {st200, 4}, {resp2_headers_mutated_ct, sizeof resp2_headers_mutated_ct},
        {f1, 1}, {b_resp2, 11}
    };
    st = bendbsv_session_brc104(sess, 3, f_vresp2, 14, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "verify resp2 mutated ct");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l);
        rd_fixed(&r, 33, &p); req(memcmp(p, bob_pub, 33) == 0, "vresp2 peer");
        req(rd_u32_le(&r) == 200, "vresp2 status 200");
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_resp2_signed_hdrs && memcmp(p, expected_resp2_signed_hdrs, l) == 0, "vresp2 signed hdrs");
    }
    pass("brc104-post-query-json-body-and-resp-ok", &count);

    /* 3. brc104-402-payment-required-response-ok */
    bendbsv_auth_field f_sresp402[10] = {
        {stB4, stB4_l}, {time_t0, sizeof time_t0}, {bob_priv, 32},
        {nonce_b, 32}, {nonce_m4, 32}, {req_id_1, 32},
        {st402, 4}, {resp402_headers, sizeof resp402_headers}, {f1, 1}, {(const uint8_t *)b_resp402, sizeof b_resp402 - 1}
    };
    st = bendbsv_session_brc104(sess, 2, f_sresp402, 10, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "sign resp402");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_fixed(&r, 32, &p); rd_fixed(&r, 32, &p);
        rd_blob(&r, &p, &resp402_sig_l); memcpy(resp402_sig, p, resp402_sig_l);
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_resp402_preimage && memcmp(p, expected_resp402_preimage, l) == 0, "resp402 preimage oracle");
    }
    bendbsv_auth_field f_vresp402[14] = {
        {stA4, stA4_l}, {time_t0, sizeof time_t0}, {alice_priv, 32},
        {ver01, 3}, {bob_pub, 33}, {nonce_m4, 32}, {nonce_a, 32}, {resp402_sig, resp402_sig_l},
        {req_id_1, 32}, {req_id_1, 32}, {st402, 4}, {resp402_headers, sizeof resp402_headers},
        {f1, 1}, {(const uint8_t *)b_resp402, sizeof b_resp402 - 1}
    };
    st = bendbsv_session_brc104(sess, 3, f_vresp402, 14, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "verify resp402");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p);
        req(rd_u32_le(&r) == 402, "vresp402 status 402");
    }
    pass("brc104-402-payment-required-response-ok", &count);

    /* 4. brc104-unsigned-header-mutation-ignored-and-excluded */
    bendbsv_auth_field f_vreq1_mut[16];
    memcpy(f_vreq1_mut, f_vreq1, sizeof f_vreq1);
    f_vreq1_mut[13] = (bendbsv_auth_field){req1_headers_mutated_unsigned, sizeof req1_headers_mutated_unsigned};
    st = bendbsv_session_brc104(sess, 1, f_vreq1_mut, 16, reply, sizeof reply, &rlen);
    req(st == BENDBSV_OK, "verify req1 mutated unsigned");
    {
        reader r = {reply, rlen, 0}; const uint8_t *p; size_t l;
        rd_blob(&r, &p, &l); rd_fixed(&r, 33, &p); rd_blob(&r, &p, &l);
        rd_blob(&r, &p, &l);
        req(l == sizeof expected_req1_signed_hdrs && memcmp(p, expected_req1_signed_hdrs, l) == 0, "unsigned hdr excluded");
    }
    pass("brc104-unsigned-header-mutation-ignored-and-excluded", &count);

    /* 5. brc104-altered-method-rejected */
    bendbsv_auth_field f_bad[16];
    memcpy(f_bad, f_vreq1, sizeof f_vreq1);
    f_bad[9] = (bendbsv_auth_field){m_post, 4};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered method");
    pass("brc104-altered-method-rejected", &count);

    /* 6. brc104-altered-path-rejected */
    memcpy(f_bad, f_vreq1, sizeof f_vreq1);
    f_bad[10] = (bendbsv_auth_field){p_admin, 6};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered path");
    pass("brc104-altered-path-rejected", &count);

    /* 7. brc104-altered-query-rejected */
    memcpy(f_bad, f_vreq2, sizeof f_vreq2);
    f_bad[12] = (bendbsv_auth_field){q_limit9, 8};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered query");
    pass("brc104-altered-query-rejected", &count);

    /* 8. brc104-altered-signed-header-rejected */
    memcpy(f_bad, f_vreq1, sizeof f_vreq1);
    f_bad[13] = (bendbsv_auth_field){req1_headers_mutated_signed, sizeof req1_headers_mutated_signed};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered signed header");
    pass("brc104-altered-signed-header-rejected", &count);

    /* 9. brc104-altered-body-rejected */
    uint8_t bad_body[7]; memcpy(bad_body, b_req2, 7); bad_body[5] = '2';
    memcpy(f_bad, f_vreq2, sizeof f_vreq2);
    f_bad[15] = (bendbsv_auth_field){bad_body, 7};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered body");
    pass("brc104-altered-body-rejected", &count);

    /* 10. brc104-altered-response-status-rejected */
    bendbsv_auth_field f_bad_resp[14];
    memcpy(f_bad_resp, f_vresp2, sizeof f_vresp2);
    f_bad_resp[10] = (bendbsv_auth_field){st201, 4};
    req(bendbsv_session_brc104(sess, 3, f_bad_resp, 14, reply, sizeof reply, &rlen) == BENDBSV_AUTH_FAILED, "altered resp status");
    pass("brc104-altered-response-status-rejected", &count);

    /* 11. brc104-mismatched-response-reqid-rejected */
    memcpy(f_bad_resp, f_vresp2, sizeof f_vresp2);
    f_bad_resp[8] = (bendbsv_auth_field){req_id_1, 32};
    req(bendbsv_session_brc104(sess, 3, f_bad_resp, 14, reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "mismatched reqid");
    pass("brc104-mismatched-response-reqid-rejected", &count);

    /* 12. brc104-replayed-http-request-rejected */
    memcpy(f_bad, f_vreq1, sizeof f_vreq1);
    f_bad[0] = (bendbsv_auth_field){stB2, stB2_l};
    req(bendbsv_session_brc104(sess, 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_INVALID_TRANSITION, "replayed http req");
    pass("brc104-replayed-http-request-rejected", &count);

    /* Oneshot public API check: bendbsv_brc104 (explicit path "/") */
    memcpy(f_bad, f_vreq1, sizeof f_vreq1);
    f_bad[10] = (bendbsv_auth_field){p_slash, 1};
    req(bendbsv_brc104(argv[2], 1, f_bad, 16, reply, sizeof reply, &rlen) == BENDBSV_OK, "oneshot bendbsv_brc104");
    printf("PASS brc104-oneshot-verify-ok\n");

    bendbsv_session_close(sess);
    printf("C_BRC104_OK count=%d\n", count);
    return 0;
}
