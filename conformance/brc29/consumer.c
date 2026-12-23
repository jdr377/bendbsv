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

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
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

static size_t encode_one_wp(uint8_t *out, uint32_t vout, const char *pref, const char *suff, const uint8_t sender[33]) {
    size_t n = 0;
    uint16_t plen = (uint16_t)strlen(pref);
    uint16_t slen = (uint16_t)strlen(suff);
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, vout); n += 4;
    out[n++] = 0;
    wr_u16(out + n, plen); n += 2; memcpy(out + n, pref, plen); n += plen;
    wr_u16(out + n, slen); n += 2; memcpy(out + n, suff, slen); n += slen;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, sender, 33); n += 33;
    return n;
}

static size_t encode_two_wp(uint8_t *out,
                            uint32_t v0, const char *p0, const char *s0, const uint8_t snd0[33],
                            uint32_t v1, const char *p1, const char *s1, const uint8_t snd1[33]) {
    size_t n = 0;
    uint16_t p0l = (uint16_t)strlen(p0), s0l = (uint16_t)strlen(s0);
    uint16_t p1l = (uint16_t)strlen(p1), s1l = (uint16_t)strlen(s1);
    wr_u16(out + n, 2); n += 2;
    wr_u32(out + n, v0); n += 4; out[n++] = 0;
    wr_u16(out + n, p0l); n += 2; memcpy(out + n, p0, p0l); n += p0l;
    wr_u16(out + n, s0l); n += 2; memcpy(out + n, s0, s0l); n += s0l;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, snd0, 33); n += 33;
    wr_u32(out + n, v1); n += 4; out[n++] = 0;
    wr_u16(out + n, p1l); n += 2; memcpy(out + n, p1, p1l); n += p1l;
    wr_u16(out + n, s1l); n += 2; memcpy(out + n, s1, s1l); n += s1l;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, snd1, 33); n += 33;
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
    wr_u16(out + n, ulen); n += 2; memcpy(out + n, unlock, ulen); n += ulen;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    return n;
}

static void pass(const char *id, int *count) {
    printf("PASS %s\n", id);
    (*count)++;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    int count = 0;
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

    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t wst[8192];
    size_t wst_len = sizeof empty_wst;
    memcpy(wst, empty_wst, wst_len);

    uint8_t reply[8192];
    size_t reply_len = 0;

    /* 1. brc29-public-derive-ok (R004/R005) */
    uint8_t derived_pub[33];
    size_t klen = 0;
    bendbsv_status st = bendbsv_session_brc43_derive(
        sess, 2, "3241645161d8", "pay-std-1 out-0", 2, receiver_pub, 33, 0, 0,
        sender_priv, derived_pub, sizeof derived_pub, &klen);
    req(st == BENDBSV_OK && klen == 33 && memcmp(derived_pub, expected_std_pub, 33) == 0, "brc29-public-derive-ok");
    pass("brc29-public-derive-ok", &count);

    /* 2. brc29-private-derive-denied (R006 / BRC-44) */
    uint8_t denied_priv[33];
    st = bendbsv_session_brc43_derive(
        sess, 2, "3241645161d8", "pay-std-1 out-0", 2, sender_pub, 33, 1, 1,
        receiver_priv, denied_priv, sizeof denied_priv, &klen);
    req(st == BENDBSV_PERMISSION_DENIED, "brc29-private-derive-denied");
    pass("brc29-private-derive-denied", &count);

    /* 3. brc29-untrusted-anchor-rejected (R018/R020) */
    uint8_t spec[256];
    size_t slen = encode_one_wp(spec, 0, "pay-std-1", "out-0", sender_pub);
    bendbsv_spv_options untrusted = base_spv;
    untrusted.has_anchor = 0;
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &untrusted, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_UNTRUSTED_ANCHOR, "brc29-untrusted-anchor-rejected");
    pass("brc29-untrusted-anchor-rejected", &count);

    /* 4. brc29-wrong-suffix-rejected (R019) */
    slen = encode_one_wp(spec, 0, "pay-std-1", "out-WRONG", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BRC29_MISMATCH, "brc29-wrong-suffix-rejected");
    pass("brc29-wrong-suffix-rejected", &count);

    /* 5. brc29-wrong-sender-rejected (R019) */
    slen = encode_one_wp(spec, 0, "pay-std-1", "out-0", anyone_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BRC29_MISMATCH, "brc29-wrong-sender-rejected");
    pass("brc29-wrong-sender-rejected", &count);

    /* 6. brc29-wrong-index-rejected (R010/R015) */
    slen = encode_one_wp(spec, 1, "pay-std-1", "out-0", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BRC29_MISMATCH, "brc29-wrong-index-rejected");
    slen = encode_one_wp(spec, 9, "pay-std-1", "out-0", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BAD_ARGUMENT, "brc29-out-of-range-index-rejected");
    pass("brc29-wrong-index-rejected", &count);

    /* 7. brc29-empty-prefix-rejected & brc29-empty-suffix-rejected (R004/R014 parity) */
    slen = encode_one_wp(spec, 0, "", "out-0", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc29-empty-prefix-rejected");
    pass("brc29-empty-prefix-rejected", &count);

    slen = encode_one_wp(spec, 0, "pay-std-1", "", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc29-empty-suffix-rejected");
    pass("brc29-empty-suffix-rejected", &count);

    /* 8. brc29-brc197-fixed-child-rejected (R003 MUST_NOT) */
    slen = encode_one_wp(spec, 0, "brc197", "authority", anyone_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, brc197_atomic, sizeof brc197_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_INVALID_FORMAT, "brc29-brc197-fixed-child-rejected");
    pass("brc29-brc197-fixed-child-rejected", &count);

    /* 9. brc29-nearmiss-prefix-brc197-only-ok (0029.md:56-58) */
    slen = encode_one_wp(spec, 0, "brc197", "out1", anyone_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, nm_prefix_atomic, sizeof nm_prefix_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, nm_prefix_txid, 32) == 0, "brc29-nearmiss-prefix-brc197-only-ok");
    pass("brc29-nearmiss-prefix-brc197-only-ok", &count);

    /* 10. brc29-nearmiss-authority-non-anyone-ok (0029.md:56-58) */
    slen = encode_one_wp(spec, 0, "brc197", "authority", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, nm_non_anyone_atomic, sizeof nm_non_anyone_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, nm_non_anyone_txid, 32) == 0, "brc29-nearmiss-authority-non-anyone-ok");
    pass("brc29-nearmiss-authority-non-anyone-ok", &count);

    /* 11. brc29-anyone-1g-ordinary-ok (R007) */
    slen = encode_one_wp(spec, 0, "pay-any", "1", anyone_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, anyone_atomic, sizeof anyone_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, anyone_txid, 32) == 0, "brc29-anyone-1g-ordinary-ok");
    pass("brc29-anyone-1g-ordinary-ok", &count);

    /* 12. brc29-unicode-and-b64looking-text-ok (R014) */
    slen = encode_one_wp(spec, 0, "AAF/gP8=", "caf\xc3\xa9-\xe6\x94\xaf\xe6\x89\x95", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, unicode_atomic, sizeof unicode_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, unicode_txid, 32) == 0, "brc29-unicode-and-b64looking-text-ok");
    pass("brc29-unicode-and-b64looking-text-ok", &count);

    /* 13. brc29-multi-output-dup-index-rejected (R015) */
    slen = encode_two_wp(spec, 0, "pay-multi", "s0", sender_pub, 0, "pay-multi", "s0", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, multi_atomic, sizeof multi_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BAD_ARGUMENT, "brc29-multi-output-dup-index-rejected");
    pass("brc29-multi-output-dup-index-rejected", &count);

    /* 14. brc29-multi-output-ok (R002/R015) */
    slen = encode_two_wp(spec, 0, "pay-multi", "s0", sender_pub, 1, "pay-multi", "s1", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, multi_atomic, sizeof multi_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, multi_txid, 32) == 0, "brc29-multi-output-ok");
    uint16_t mwlen = rd_u16(reply + 32);
    uint64_t mc = 0, mp = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, reply + 34, mwlen, (const uint8_t *)"default", 7, &mc, &mp) == BENDBSV_OK && mc == 0 && mp == 4500, "multi_balance");
    pass("brc29-multi-output-ok", &count);

    /* 15. brc29-internalize-ok + replay-rejected (R008/R019) */
    slen = encode_one_wp(spec, 0, "pay-std-1", "out-0", sender_pub);
    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK && memcmp(reply, payment_txid, 32) == 0, "brc29-internalize-ok");
    wst_len = rd_u16(reply + 32);
    memcpy(wst, reply + 34, wst_len);
    uint64_t bc = 0, bp = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bc == 0 && bp == 5000, "bal_5000");
    pass("brc29-internalize-ok", &count);

    st = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, payment_atomic, sizeof payment_atomic,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_BAD_ARGUMENT, "brc29-replay-rejected");
    pass("brc29-replay-rejected", &count);

    /* 16. brc29-synthetic-5bytes-rejected-as-beef (R018) */
    const uint8_t syn5[5] = {0, 1, 127, 128, 255};
    st = bendbsv_session_wallet_internalize_action(
        sess, empty_wst, sizeof empty_wst, syn5, sizeof syn5,
        receiver_priv, spec, slen, &base_spv, reply, sizeof reply, &reply_len);
    req(st != BENDBSV_OK, "brc29-synthetic-5bytes-rejected-as-beef");
    pass("brc29-synthetic-5bytes-rejected-as-beef", &count);

    /* 17. brc29-restart-and-spend-ok (R006/R008/R019): close session, reopen, derive child priv, createAction + signAction + verifyPayment */
    bendbsv_session_close(sess);
    sess = NULL;
    bendbsv_session *fresh = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &fresh) == BENDBSV_OK, "session_open_fresh");

    uint8_t child_priv[32], child_pub[33];
    const char *inv = "2-3241645161d8-pay-std-1 out-0";
    req(bendbsv_session_brc42_derive_private(fresh, receiver_priv, sender_pub, 33, (const uint8_t *)inv, strlen(inv), child_priv) == BENDBSV_OK, "brc42_derive_priv");
    req(bendbsv_session_public_key_from_private(fresh, child_priv, child_pub) == BENDBSV_OK && memcmp(child_pub, expected_std_pub, 33) == 0, "child_pub_match");

    uint8_t subj[32], inner_beef[4096];
    size_t inner_beef_len = 0;
    req(bendbsv_session_atomic_beef_decode(fresh, payment_atomic, sizeof payment_atomic,
        subj, inner_beef, sizeof inner_beef, &inner_beef_len) == BENDBSV_OK, "atomic_decode");

    uint8_t create_pl[32];
    size_t cplen = encode_create_payload_empty(create_pl);
    bendbsv_canonical_header ch1000 = {0};
    ch1000.height = 1000;
    memcpy(ch1000.id, id_1000, 32);
    memcpy(ch1000.header, header_1000, 80);
    bendbsv_sparse_spv_options spv_create = {0};
    spv_create.mode = BENDBSV_BEEF;
    spv_create.script_flags = sflags;
    spv_create.script_work = 200;
    spv_create.minimum_fee = 1;
    spv_create.headers = &ch1000;
    spv_create.header_count = 1;

    uint8_t ref[] = "brc29-spend-ref-1";
    st = bendbsv_session_wallet_create_action_at_heights(
        fresh, wst, wst_len, ref, strlen((const char *)ref),
        spend_draft_tx, sizeof spend_draft_tx,
        create_pl, cplen,
        inner_beef, inner_beef_len, &spv_create,
        reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK, "create_action_spend");
    size_t st2_len = rd_u16(reply);
    uint8_t wst2[8192];
    memcpy(wst2, reply + 2, st2_len);

    uint8_t sighash[32], sig[80], unlock[120];
    size_t sig_len = 0, unlock_len = 0;
    req(bendbsv_session_sighash_digest(fresh, spend_draft_tx, sizeof spend_draft_tx, 0,
        5000, expected_std_lock, sizeof expected_std_lock, 0x41, sighash) == BENDBSV_OK, "sighash");
    req(bendbsv_session_ecdsa_sign(fresh, sighash, child_priv, 1, sig, sizeof sig, &sig_len) == BENDBSV_OK, "ecdsa_sign");
    req(bendbsv_session_p2pkh_unlock_script(fresh, sig, sig_len, 0x41, child_pub, 33, unlock, sizeof unlock, &unlock_len) == BENDBSV_OK, "p2pkh_unlock");

    uint8_t sign_pl[256];
    size_t splen = encode_sign_payload_one(sign_pl, unlock, (uint16_t)unlock_len);
    bendbsv_spv_options spv_beef = base_spv;
    spv_beef.mode = BENDBSV_BEEF;
    st = bendbsv_session_wallet_sign_action(fresh, wst2, st2_len, ref, strlen((const char *)ref),
        sign_pl, splen, &spv_beef, reply, sizeof reply, &reply_len);
    req(st == BENDBSV_OK, "sign_action_spend");
    uint16_t signed_tx_len = rd_u16(reply + 40);
    uint8_t signed_tx[1024];
    req(signed_tx_len <= sizeof signed_tx, "signed_tx_cap");
    memcpy(signed_tx, reply + 42, signed_tx_len);

    uint8_t action_beef[8192];
    size_t action_beef_len = 0;
    req(bendbsv_session_wallet_action_beef(fresh, signed_tx, signed_tx_len,
        inner_beef, inner_beef_len, &spv_beef, action_beef, sizeof action_beef, &action_beef_len) == BENDBSV_OK, "action_beef");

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

    bendbsv_recipient exp_out = {4500, spend_dest_lock, sizeof spend_dest_lock};
    bendbsv_result vres = {0};
    const uint8_t fee_500_le[8] = {0xf4, 0x01, 0, 0, 0, 0, 0, 0};
    req(bendbsv_session_verify_payment(fresh, action_beef, action_beef_len, &rec_opts, &exp_out, 1, &vres) == BENDBSV_OK
        && memcmp(vres.amount_le, fee_500_le, 8) == 0, "verify_spend_payment");
    pass("brc29-restart-and-spend-ok", &count);

    bendbsv_session_close(fresh);
    printf("C_BRC29_OK count=%d\n", count);
    return 0;
}
