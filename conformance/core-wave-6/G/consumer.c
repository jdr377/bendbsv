#include "bendbsv.h"
#include "vectors.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Track-G G06 C trace: mirror of consumer.mjs. One BRC-29 payment with
 * two recipient outputs under unicode non-base64 derivation text;
 * unverified hints credit nothing; internalize credits 7000 exactly
 * once across a dropped-then-retried adoption; replay rejects; output
 * 0 is spent (fee 500) and the spend verified. A malformed-UTF-8 spec
 * blob (expressible only at this byte-level C boundary) is rejected. */

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static const char *status_name(bendbsv_status st) {
    switch (st) {
        case BENDBSV_OK: return "ok";
        case BENDBSV_BAD_ARGUMENT: return "bad-argument";
        case BENDBSV_UNTRUSTED_ANCHOR: return "untrusted-anchor";
        case BENDBSV_BRC29_MISMATCH: return "brc29-mismatch";
        default: return "other";
    }
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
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

static size_t spec_body(uint8_t *out, uint32_t idx, const char *pref, size_t plen,
                        const char *suff, size_t slen, const uint8_t sender[33]) {
    size_t n = 0;
    wr_u32(out + n, idx); n += 4;
    out[n++] = 0;
    wr_u16(out + n, (uint16_t)plen); n += 2; memcpy(out + n, pref, plen); n += plen;
    wr_u16(out + n, (uint16_t)slen); n += 2; memcpy(out + n, suff, slen); n += slen;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, sender, 33); n += 33;
    return n;
}

static size_t encode_specs2(uint8_t *out, const char *pref, size_t plen,
                            const char *suf0, const char *suf1, const uint8_t sender[33]) {
    size_t n = 0;
    wr_u16(out + n, 2); n += 2;
    n += spec_body(out + n, 0, pref, plen, suf0, strlen(suf0), sender);
    n += spec_body(out + n, 1, pref, plen, suf1, strlen(suf1), sender);
    return n;
}

static size_t encode_create_payload_empty(uint8_t *out) {
    size_t n = 0;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    return n;
}

static size_t encode_sign_payload_one(uint8_t *out, const uint8_t *unlock, uint16_t ulen) {
    size_t n = 0;
    out[n++] = 0;
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, 0); n += 4;
    wr_u16(out + n, ulen); n += 2;
    memcpy(out + n, unlock, ulen); n += ulen;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    return n;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    const uint8_t sflags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    uint8_t hdr_1000_arr[1][80];
    memcpy(hdr_1000_arr[0], header_1000, 80);

    bendbsv_spv_options base_spv = {0};
    base_spv.mode = BENDBSV_ATOMIC_BEEF;
    base_spv.script_flags = sflags;
    base_spv.has_anchor = 1;
    base_spv.script_work = 200;
    base_spv.base_height = 1000;
    base_spv.anchor_height = 1000;
    memcpy(base_spv.anchor_id, id_1000, 32);
    base_spv.minimum_fee = 1;
    base_spv.headers = hdr_1000_arr;
    base_spv.header_count = 1;

    uint8_t persisted_wst[16384];
    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    size_t persisted_len = sizeof empty_wst;
    memcpy(persisted_wst, empty_wst, persisted_len);

    /* unicode non-base64 derivation prefix as raw UTF-8 bytes */
    const char *prefix = "w6-g-r\xc3\xa9\xc3\xa7u-\xe2\x98\x83";
    size_t plen = strlen(prefix);
    uint8_t spec_good[512], spec_bad_suf[512], spec_bad_snd[512], spec_malformed[512];
    size_t good_len = encode_specs2(spec_good, prefix, plen, "out-0", "out-1", sender_pub);
    size_t bad_suf_len = encode_specs2(spec_bad_suf, prefix, plen, "out-0", "out-WRONG", sender_pub);
    size_t bad_snd_len = encode_specs2(spec_bad_snd, prefix, plen, "out-0", "out-1", anyone_pub);
    size_t malformed_len = 0;
    {
        const char bad_pref[2] = {(char)0xff, 'A'};
        wr_u16(spec_malformed + malformed_len, 1); malformed_len += 2;
        malformed_len += spec_body(spec_malformed + malformed_len, 0, bad_pref, 2, "out-0", 5, sender_pub);
    }

    uint8_t reply[16384];
    size_t reply_len = 0;

    bendbsv_spv_options untrusted_spv = base_spv;
    untrusted_spv.has_anchor = 0;
    bendbsv_status st_untrusted = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_good, good_len, &untrusted_spv, reply, sizeof reply, &reply_len);
    req(st_untrusted == BENDBSV_UNTRUSTED_ANCHOR, "fail_untrusted_anchor");

    bendbsv_status st_bad_suf = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_bad_suf, bad_suf_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_bad_suf == BENDBSV_BRC29_MISMATCH, "fail_wrong_suffix");

    bendbsv_status st_bad_snd = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_bad_snd, bad_snd_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_bad_snd == BENDBSV_BRC29_MISMATCH, "fail_wrong_sender");

    bendbsv_status st_malformed = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_malformed, malformed_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_malformed == BENDBSV_BAD_ARGUMENT, "malformed_utf8_spec");

    /* dropped adoption then retry on persisted empty state */
    req(bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_good, good_len, &base_spv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "dropped_ok");
    bendbsv_status st_retry = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_good, good_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_retry == BENDBSV_OK && reply_len >= 34 && memcmp(reply, payment_txid, 32) == 0, "retry_ok");
    persisted_len = rd_u16(reply + 32);
    req(34 + persisted_len <= reply_len, "retry_wst_len");
    memcpy(persisted_wst, reply + 34, persisted_len);

    uint64_t c1 = 0, p1 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c1, &p1) == BENDBSV_OK && c1 == 0 && p1 == 7000, "bal_after");

    bendbsv_status st_replay = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_good, good_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_replay == BENDBSV_BAD_ARGUMENT, "replay");

    /* spend output 0 */
    uint8_t child_priv[32], child_pub[33];
    char inv0[256];
    snprintf(inv0, sizeof inv0, "2-3241645161d8-%s out-0", prefix);
    req(bendbsv_session_brc42_derive_private(
        sess, receiver_priv, sender_pub, 33, (const uint8_t *)inv0, strlen(inv0), child_priv) == BENDBSV_OK
        && memcmp(child_priv, child0_priv, 32) == 0, "drv0");
    req(bendbsv_session_public_key_from_private(sess, child_priv, child_pub) == BENDBSV_OK
        && memcmp(child_pub, child0_pub, 33) == 0, "pub0");

    bendbsv_canonical_header ch1000 = {0};
    ch1000.height = 1000;
    memcpy(ch1000.id, id_1000, 32);
    memcpy(ch1000.header, header_1000, 80);
    bendbsv_sparse_spv_options sparse_beef = {0};
    sparse_beef.mode = BENDBSV_BEEF;
    sparse_beef.script_flags = sflags;
    sparse_beef.script_work = 200;
    sparse_beef.minimum_fee = 1;
    sparse_beef.headers = &ch1000;
    sparse_beef.header_count = 1;

    bendbsv_spv_options contig_beef = {0};
    contig_beef.mode = BENDBSV_BEEF;
    contig_beef.script_flags = sflags;
    contig_beef.has_anchor = 1;
    contig_beef.script_work = 200;
    contig_beef.base_height = 1000;
    contig_beef.anchor_height = 1000;
    memcpy(contig_beef.anchor_id, id_1000, 32);
    contig_beef.minimum_fee = 1;
    contig_beef.headers = hdr_1000_arr;
    contig_beef.header_count = 1;

    uint8_t subj[32], beef[8192];
    size_t beef_len = 0;
    req(bendbsv_session_atomic_beef_decode(sess, payment_atomic_unconf, sizeof payment_atomic_unconf,
        subj, beef, sizeof beef, &beef_len) == BENDBSV_OK, "dec");

    uint8_t cp[16];
    size_t cp_len = encode_create_payload_empty(cp);
    const char *ref = "w6g-spend-out0";
    req(bendbsv_session_wallet_create_action_at_heights(
        sess, persisted_wst, persisted_len, (const uint8_t *)ref, strlen(ref),
        spend_draft, sizeof spend_draft, cp, cp_len,
        beef, beef_len, &sparse_beef, reply, sizeof reply, &reply_len) == BENDBSV_OK, "crt");
    persisted_len = rd_u16(reply);
    memcpy(persisted_wst, reply + 2, persisted_len);

    uint8_t dig[32], sig[80], unl[128], sp[256];
    size_t sig_len = 0, unl_len = 0;
    req(bendbsv_session_sighash_digest(sess, spend_draft, sizeof spend_draft,
        0, 3000, lock0, sizeof lock0, 0x41, dig) == BENDBSV_OK, "dig");
    req(bendbsv_session_ecdsa_sign(sess, dig, child_priv, 1, sig, sizeof sig, &sig_len) == BENDBSV_OK, "sig");
    req(bendbsv_session_p2pkh_unlock_script(sess, sig, sig_len, 0x41, child_pub, 33,
        unl, sizeof unl, &unl_len) == BENDBSV_OK, "unl");
    size_t sp_len = encode_sign_payload_one(sp, unl, (uint16_t)unl_len);

    bendbsv_status st_sgn = bendbsv_session_wallet_sign_action(
        sess, persisted_wst, persisted_len, (const uint8_t *)ref, strlen(ref),
        sp, sp_len, &contig_beef, reply, sizeof reply, &reply_len);
    req(st_sgn == BENDBSV_OK && reply_len > 42, "sgn");
    uint8_t spend_txid[32];
    memcpy(spend_txid, reply, 32);
    uint64_t fee = rd_u64(reply + 32);
    uint16_t signed_len = rd_u16(reply + 40);
    uint8_t signed_tx[1024];
    req(signed_len <= sizeof signed_tx, "signed_cap");
    memcpy(signed_tx, reply + 42, signed_len);
    persisted_len = rd_u16(reply + 42 + signed_len);
    memcpy(persisted_wst, reply + 44 + signed_len, persisted_len);
    req(fee == 500, "fee");

    uint8_t pkg[8192];
    size_t pkg_len = 0;
    req(bendbsv_session_wallet_action_beef(sess, signed_tx, signed_len,
        beef, beef_len, &contig_beef, pkg, sizeof pkg, &pkg_len) == BENDBSV_OK, "pkg");

    bendbsv_receipt_options rec_opts = {0};
    rec_opts.mode = BENDBSV_ATOMIC_BEEF;
    rec_opts.script_flags = sflags;
    rec_opts.has_anchor = 1;
    rec_opts.script_work = 200;
    rec_opts.base_height = 1000;
    rec_opts.anchor_height = 1000;
    memcpy(rec_opts.anchor_id, id_1000, 32);
    rec_opts.minimum_fee = 1;
    rec_opts.headers = hdr_1000_arr;
    rec_opts.header_count = 1;
    bendbsv_recipient exp = {2500, next_lock, sizeof next_lock};
    bendbsv_result vres = {0};
    bendbsv_status st_ver = bendbsv_session_verify_payment(sess, pkg, pkg_len,
        &rec_opts, &exp, 1, &vres);
    req(st_ver == BENDBSV_OK && memcmp(vres.txid, spend_txid, 32) == 0
        && memcmp(vres.amount_le, expected_fee_500, 8) == 0, "ver");

    uint64_t cf = 0, pf = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &cf, &pf) == BENDBSV_OK && cf == 0 && pf == 4000, "bal_final");

    printf("fail_untrusted_anchor=%s\n", status_name(st_untrusted));
    printf("fail_wrong_suffix=%s\n", status_name(st_bad_suf));
    printf("fail_wrong_sender=%s\n", status_name(st_bad_snd));
    printf("internalize=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_retry), c1, p1);
    printf("replay=%s:%" PRIu64 "\n", status_name(st_replay), p1);
    printf("spend=%s:fee=%" PRIu64 "\n", status_name(st_sgn), fee);
    printf("verify_spend=%s\n", status_name(st_ver));
    printf("final_balance=%" PRIu64 "/%" PRIu64 "\n", cf, pf);
    return 0;
}
