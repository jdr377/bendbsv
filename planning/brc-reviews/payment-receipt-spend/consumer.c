#include "bendbsv.h"
#include "vectors.h"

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
        case BENDBSV_BAD_ARGUMENT: return "bad-argument";
        case BENDBSV_INVALID_RECEIPT: return "invalid-receipt";
        case BENDBSV_UNTRUSTED_ANCHOR: return "untrusted-anchor";
        case BENDBSV_DUPLICATE_REFERENCE: return "duplicate-reference";
        case BENDBSV_BRC29_MISMATCH: return "brc29-mismatch";
        case BENDBSV_PERMISSION_DENIED: return "permission-denied";
        case BENDBSV_PAYMENT_SCRIPT_MISMATCH: return "payment-script-mismatch";
        case BENDBSV_PAYMENT_AMOUNT_SHORT: return "payment-amount-short";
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

static size_t encode_brc29_spec(uint8_t *out, const char *pref, const char *suff, const uint8_t sender[33]) {
    size_t n = 0;
    uint16_t plen = (uint16_t)strlen(pref);
    uint16_t slen = (uint16_t)strlen(suff);
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, 0); n += 4;
    out[n++] = 0;
    wr_u16(out + n, plen); n += 2; memcpy(out + n, pref, plen); n += plen;
    wr_u16(out + n, slen); n += 2; memcpy(out + n, suff, slen); n += slen;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, sender, 33); n += 33;
    return n;
}

static size_t encode_create_payload_empty(uint8_t *out) {
    /* For create_action_at_heights, Bend derives sources & reserved directly from draftTx + inputBeef. */
    /* noSend(0) | sources(0) | reserved(0) | newOutputs(0) | sendWith(0) */
    size_t n = 0;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    return n;
}

static size_t encode_sign_payload_one(uint8_t *out, const uint8_t *unlock, uint16_t ulen) {
    /* noSend(0) | spends(1: idx=0, blob(unlock), hasSeq=0) | sendWith(0) */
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
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open_1");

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

    uint8_t persisted_wst[8192];
    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    size_t persisted_len = sizeof empty_wst;
    memcpy(persisted_wst, empty_wst, persisted_len);

    uint8_t spec_brc29[128], spec_bad_suf[128], spec_bad_snd[128], spec_brc155[128];
    size_t spec_brc29_len = encode_brc29_spec(spec_brc29, "inv-brc29-restart", "out-0", sender_pub);
    size_t spec_bad_suf_len = encode_brc29_spec(spec_bad_suf, "inv-brc29-restart", "out-WRONG", sender_pub);
    size_t spec_bad_snd_len = encode_brc29_spec(spec_bad_snd, "inv-brc29-restart", "out-0", anyone_pub);
    size_t spec_brc155_len = encode_brc29_spec(spec_brc155, "receive", "0", anyone_pub);

    uint8_t reply[8192];
    size_t reply_len = 0;

    /* 1-3. Failed imports leave persisted state untouched. */
    bendbsv_spv_options untrusted_spv = base_spv;
    untrusted_spv.has_anchor = 0;
    bendbsv_status st_untrusted = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_brc29, spec_brc29_len, &untrusted_spv, reply, sizeof reply, &reply_len);
    req(st_untrusted == BENDBSV_UNTRUSTED_ANCHOR, "fail_untrusted_anchor");

    bendbsv_status st_bad_suf = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_bad_suf, spec_bad_suf_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_bad_suf == BENDBSV_BRC29_MISMATCH, "fail_wrong_suffix");

    bendbsv_status st_bad_snd = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_bad_snd, spec_bad_snd_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_bad_snd == BENDBSV_BRC29_MISMATCH, "fail_wrong_sender");

    /* 4. Simulated crash before durable commit: discard first reply, retry on persisted empty WST. */
    req(bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_brc29, spec_brc29_len, &base_spv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "dropped_ok");
    bendbsv_status st_retry = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_brc29, spec_brc29_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_retry == BENDBSV_OK && reply_len >= 34 && memcmp(reply, payment_txid, 32) == 0, "retry_ok");
    persisted_len = rd_u16(reply + 32);
    req(34 + persisted_len <= reply_len, "retry_wst_len");
    memcpy(persisted_wst, reply + 34, persisted_len);

    uint64_t c1 = 0, p1 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c1, &p1) == BENDBSV_OK && c1 == 0 && p1 == 5000, "bal_brc29");

    /* 5. Replay rejects with bad-argument (Actions100.DuplicateReservedInput), balance unchanged. */
    bendbsv_status st_replay29 = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, payment_atomic_unconf, sizeof payment_atomic_unconf,
        receiver_priv, spec_brc29, spec_brc29_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_replay29 == BENDBSV_BAD_ARGUMENT, "replay_brc29");
    uint64_t c2 = 0, p2 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c2, &p2) == BENDBSV_OK && c2 == 0 && p2 == 5000, "bal_replay");

    /* 6-7. BRC-155 deterministic deposit + replay reject. */
    bendbsv_status st_155 = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, discovery_atomic, sizeof discovery_atomic,
        receiver_priv, spec_brc155, spec_brc155_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_155 == BENDBSV_OK && reply_len >= 34 && memcmp(reply, discovery_txid, 32) == 0, "int_155");
    persisted_len = rd_u16(reply + 32);
    memcpy(persisted_wst, reply + 34, persisted_len);
    uint64_t c3 = 0, p3 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c3, &p3) == BENDBSV_OK && c3 == 0 && p3 == 8000, "bal_155");

    bendbsv_status st_replay155 = bendbsv_session_wallet_internalize_action(
        sess, persisted_wst, persisted_len, discovery_atomic, sizeof discovery_atomic,
        receiver_priv, spec_brc155, spec_brc155_len, &base_spv, reply, sizeof reply, &reply_len);
    req(st_replay155 == BENDBSV_BAD_ARGUMENT, "replay_155");

    /* 8. Observe mined at 1001A. */
    bendbsv_canonical_header ch_1001a = {0};
    ch_1001a.height = 1001;
    memcpy(ch_1001a.id, id_1001_a, 32);
    memcpy(ch_1001a.header, header_1001_a, 80);
    bendbsv_sparse_spv_options spv_obs_a = {0};
    spv_obs_a.mode = BENDBSV_ATOMIC_BEEF;
    spv_obs_a.script_flags = sflags;
    spv_obs_a.script_work = 200;
    spv_obs_a.minimum_fee = 1;
    spv_obs_a.headers = &ch_1001a;
    spv_obs_a.header_count = 1;

    bendbsv_status st_obs_a = bendbsv_session_wallet_observe_mined(
        sess, persisted_wst, persisted_len, payment_atomic_mined_a, sizeof payment_atomic_mined_a,
        &spv_obs_a, reply, sizeof reply, &reply_len);
    req(st_obs_a == BENDBSV_OK, "obs_a");
    memcpy(persisted_wst, reply, reply_len);
    persisted_len = reply_len;
    uint64_t c4 = 0, p4 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c4, &p4) == BENDBSV_OK && c4 == 5000 && p4 == 3000, "bal_1001a");

    /* 9. Reorg at height 1001 (1001A -> 1001B): reconcileChain detaches confirmation. */
    bendbsv_canonical_header ch_1001b = {0};
    ch_1001b.height = 1001;
    memcpy(ch_1001b.id, id_1001_b, 32);
    memcpy(ch_1001b.header, header_1001_b, 80);
    bendbsv_status st_reorg = bendbsv_session_wallet_reconcile_chain(
        sess, persisted_wst, persisted_len, 1001, &ch_1001b, 1, reply, sizeof reply, &reply_len);
    req(st_reorg == BENDBSV_OK, "reorg_1001b");
    memcpy(persisted_wst, reply, reply_len);
    persisted_len = reply_len;
    uint64_t c5 = 0, p5 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c5, &p5) == BENDBSV_OK && c5 == 0 && p5 == 8000, "bal_reorg");

    /* 10. Re-observe mined at 1001B. */
    bendbsv_sparse_spv_options spv_obs_b = spv_obs_a;
    spv_obs_b.headers = &ch_1001b;
    bendbsv_status st_obs_b = bendbsv_session_wallet_observe_mined(
        sess, persisted_wst, persisted_len, payment_atomic_mined_b, sizeof payment_atomic_mined_b,
        &spv_obs_b, reply, sizeof reply, &reply_len);
    req(st_obs_b == BENDBSV_OK, "obs_b");
    memcpy(persisted_wst, reply, reply_len);
    persisted_len = reply_len;
    uint64_t c6 = 0, p6 = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &c6, &p6) == BENDBSV_OK && c6 == 5000 && p6 == 3000, "bal_1001b");

    /* 11. Full client restart: close session 1, open brand-new session 2 with only persisted bytes. */
    bendbsv_session_close(sess);
    sess = NULL;
    bendbsv_session *fresh = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &fresh) == BENDBSV_OK, "session_open_2");

    bendbsv_canonical_header fresh_ch[2];
    memset(fresh_ch, 0, sizeof fresh_ch);
    fresh_ch[0].height = 1000;
    memcpy(fresh_ch[0].id, id_1000, 32);
    memcpy(fresh_ch[0].header, header_1000, 80);
    fresh_ch[1] = ch_1001b;

    bendbsv_sparse_spv_options fresh_sparse_beef = {0};
    fresh_sparse_beef.mode = BENDBSV_BEEF;
    fresh_sparse_beef.script_flags = sflags;
    fresh_sparse_beef.script_work = 200;
    fresh_sparse_beef.minimum_fee = 1;
    fresh_sparse_beef.headers = fresh_ch;
    fresh_sparse_beef.header_count = 2;

    uint8_t contig_hdrs[2][80];
    memcpy(contig_hdrs[0], header_1000, 80);
    memcpy(contig_hdrs[1], header_1001_b, 80);

    bendbsv_spv_options fresh_spv_beef = {0};
    fresh_spv_beef.mode = BENDBSV_BEEF;
    fresh_spv_beef.script_flags = sflags;
    fresh_spv_beef.has_anchor = 1;
    fresh_spv_beef.script_work = 200;
    fresh_spv_beef.base_height = 1000;
    fresh_spv_beef.anchor_height = 1000;
    memcpy(fresh_spv_beef.anchor_id, id_1000, 32);
    fresh_spv_beef.minimum_fee = 1;
    fresh_spv_beef.headers = contig_hdrs;
    fresh_spv_beef.header_count = 2;

    bendbsv_receipt_options fresh_rec_opts = {0};
    fresh_rec_opts.mode = BENDBSV_ATOMIC_BEEF;
    fresh_rec_opts.script_flags = sflags;
    fresh_rec_opts.has_anchor = 1;
    fresh_rec_opts.script_work = 200;
    fresh_rec_opts.base_height = 1000;
    fresh_rec_opts.anchor_height = 1000;
    memcpy(fresh_rec_opts.anchor_id, id_1000, 32);
    fresh_rec_opts.minimum_fee = 1;
    fresh_rec_opts.headers = contig_hdrs;
    fresh_rec_opts.header_count = 2;

    /* 12-15. Fresh client confirms BRC-44 blocks structured BRC-43 private derivation on BRC-29
     * namespace, then uses wallet-internal BRC-42 derivation to spend BRC-29 output and verify via BRC-9. */
    uint8_t child29_priv[32], child29_pub[33];
    size_t klen = 0;
    bendbsv_status st_brc44 = bendbsv_session_brc43_derive(
        fresh, 2, "3241645161d8", "inv-brc29-restart out-0", 2, sender_pub, 33, 1, 1,
        receiver_priv, child29_priv, sizeof child29_priv, &klen);
    req(st_brc44 == BENDBSV_PERMISSION_DENIED, "brc44_blocks_brc29_priv");
    const char *inv29 = "2-3241645161d8-inv-brc29-restart out-0";
    bendbsv_status st_drv29 = bendbsv_session_brc42_derive_private(
        fresh, receiver_priv, sender_pub, 33, (const uint8_t *)inv29, strlen(inv29), child29_priv);
    req(st_drv29 == BENDBSV_OK && memcmp(child29_priv, brc29_child_priv, 32) == 0, "drv29");
    req(bendbsv_session_public_key_from_private(fresh, child29_priv, child29_pub) == BENDBSV_OK
        && memcmp(child29_pub, brc29_child_pub, 33) == 0, "pub29");

    uint8_t subj[32], beef29[4096];
    size_t beef29_len = 0;
    req(bendbsv_session_atomic_beef_decode(fresh, payment_atomic_mined_b, sizeof payment_atomic_mined_b,
        subj, beef29, sizeof beef29, &beef29_len) == BENDBSV_OK, "dec29");

    uint8_t cp29[16];
    size_t cp29_len = encode_create_payload_empty(cp29);
    const char *ref29 = "restart-spend-brc29";
    req(bendbsv_session_wallet_create_action_at_heights(
        fresh, persisted_wst, persisted_len, (const uint8_t *)ref29, strlen(ref29),
        spend_brc29_draft, sizeof spend_brc29_draft, cp29, cp29_len,
        beef29, beef29_len, &fresh_sparse_beef, reply, sizeof reply, &reply_len) == BENDBSV_OK, "crt29");
    persisted_len = rd_u16(reply);
    memcpy(persisted_wst, reply + 2, persisted_len);

    uint8_t dig29[32], sig29[80], unl29[128], sp29[256];
    size_t sig29_len = 0, unl29_len = 0;
    req(bendbsv_session_sighash_digest(fresh, spend_brc29_draft, sizeof spend_brc29_draft,
        0, 5000, brc29_lock, sizeof brc29_lock, 0x41, dig29) == BENDBSV_OK, "dig29");
    req(bendbsv_session_ecdsa_sign(fresh, dig29, child29_priv, 1, sig29, sizeof sig29, &sig29_len) == BENDBSV_OK, "sig29");
    req(bendbsv_session_p2pkh_unlock_script(fresh, sig29, sig29_len, 0x41, child29_pub, 33,
        unl29, sizeof unl29, &unl29_len) == BENDBSV_OK, "unl29");
    size_t sp29_len = encode_sign_payload_one(sp29, unl29, (uint16_t)unl29_len);

    bendbsv_status st_sgn29 = bendbsv_session_wallet_sign_action(
        fresh, persisted_wst, persisted_len, (const uint8_t *)ref29, strlen(ref29),
        sp29, sp29_len, &fresh_spv_beef, reply, sizeof reply, &reply_len);
    req(st_sgn29 == BENDBSV_OK && reply_len > 42, "sgn29");
    uint8_t spend29_txid[32];
    memcpy(spend29_txid, reply, 32);
    uint64_t fee29 = rd_u64(reply + 32);
    uint16_t signed29_len = rd_u16(reply + 40);
    uint8_t signed29_tx[1024];
    req(signed29_len <= sizeof signed29_tx, "signed29_cap");
    memcpy(signed29_tx, reply + 42, signed29_len);
    persisted_len = rd_u16(reply + 42 + signed29_len);
    memcpy(persisted_wst, reply + 44 + signed29_len, persisted_len);
    req(fee29 == 500, "fee29");

    /* Package signed spend tx into Atomic BEEF and verify via verify_payment. */
    uint8_t pkg29[4096];
    size_t pkg29_len = 0;
    req(bendbsv_session_wallet_action_beef(fresh, signed29_tx, signed29_len,
        beef29, beef29_len, &fresh_spv_beef, pkg29, sizeof pkg29, &pkg29_len) == BENDBSV_OK, "pkg29");
    bendbsv_recipient exp29 = {4500, next_lock, sizeof next_lock};
    bendbsv_result vres29 = {0};
    bendbsv_status st_ver29 = bendbsv_session_verify_payment(fresh, pkg29, pkg29_len,
        &fresh_rec_opts, &exp29, 1, &vres29);
    req(st_ver29 == BENDBSV_OK && memcmp(vres29.txid, spend29_txid, 32) == 0
        && memcmp(vres29.amount_le, expected_fee_500, 8) == 0, "ver29");

    /* 16. Fresh client also spends BRC-155 output and verifies with BRC-9 verify_payment. */
    uint8_t child155_priv[32], child155_pub[33];
    const char *inv155 = "2-3241645161d8-receive 0";
    bendbsv_status st_drv155 = bendbsv_session_brc42_derive_private(
        fresh, receiver_priv, anyone_pub, 33, (const uint8_t *)inv155, strlen(inv155), child155_priv);
    req(st_drv155 == BENDBSV_OK && memcmp(child155_priv, brc155_child_priv, 32) == 0, "drv155");
    req(bendbsv_session_public_key_from_private(fresh, child155_priv, child155_pub) == BENDBSV_OK
        && memcmp(child155_pub, brc155_child_pub, 33) == 0, "pub155");

    uint8_t beef155[4096];
    size_t beef155_len = 0;
    req(bendbsv_session_atomic_beef_decode(fresh, discovery_atomic, sizeof discovery_atomic,
        subj, beef155, sizeof beef155, &beef155_len) == BENDBSV_OK, "dec155");

    uint8_t cp155[16];
    size_t cp155_len = encode_create_payload_empty(cp155);
    const char *ref155 = "restart-spend-brc155";
    req(bendbsv_session_wallet_create_action_at_heights(
        fresh, persisted_wst, persisted_len, (const uint8_t *)ref155, strlen(ref155),
        spend_brc155_draft, sizeof spend_brc155_draft, cp155, cp155_len,
        beef155, beef155_len, &fresh_sparse_beef, reply, sizeof reply, &reply_len) == BENDBSV_OK, "crt155");
    persisted_len = rd_u16(reply);
    memcpy(persisted_wst, reply + 2, persisted_len);

    uint8_t dig155[32], sig155[80], unl155[128], sp155[256];
    size_t sig155_len = 0, unl155_len = 0;
    req(bendbsv_session_sighash_digest(fresh, spend_brc155_draft, sizeof spend_brc155_draft,
        0, 3000, brc155_lock, sizeof brc155_lock, 0x41, dig155) == BENDBSV_OK, "dig155");
    req(bendbsv_session_ecdsa_sign(fresh, dig155, child155_priv, 1, sig155, sizeof sig155, &sig155_len) == BENDBSV_OK, "sig155");
    req(bendbsv_session_p2pkh_unlock_script(fresh, sig155, sig155_len, 0x41, child155_pub, 33,
        unl155, sizeof unl155, &unl155_len) == BENDBSV_OK, "unl155");
    size_t sp155_len = encode_sign_payload_one(sp155, unl155, (uint16_t)unl155_len);

    bendbsv_status st_sgn155 = bendbsv_session_wallet_sign_action(
        fresh, persisted_wst, persisted_len, (const uint8_t *)ref155, strlen(ref155),
        sp155, sp155_len, &fresh_spv_beef, reply, sizeof reply, &reply_len);
    req(st_sgn155 == BENDBSV_OK && reply_len > 42, "sgn155");
    uint8_t spend155_txid[32];
    memcpy(spend155_txid, reply, 32);
    uint64_t fee155 = rd_u64(reply + 32);
    uint16_t signed155_len = rd_u16(reply + 40);
    uint8_t signed155_tx[1024];
    req(signed155_len <= sizeof signed155_tx, "signed155_cap");
    memcpy(signed155_tx, reply + 42, signed155_len);
    persisted_len = rd_u16(reply + 42 + signed155_len);
    memcpy(persisted_wst, reply + 44 + signed155_len, persisted_len);
    req(fee155 == 500, "fee155");

    uint8_t pkg155[4096];
    size_t pkg155_len = 0;
    req(bendbsv_session_wallet_action_beef(fresh, signed155_tx, signed155_len,
        beef155, beef155_len, &fresh_spv_beef, pkg155, sizeof pkg155, &pkg155_len) == BENDBSV_OK, "pkg155");
    bendbsv_recipient exp155 = {2500, next_lock, sizeof next_lock};
    bendbsv_result vres155 = {0};
    bendbsv_status st_ver155 = bendbsv_session_verify_payment(fresh, pkg155, pkg155_len,
        &fresh_rec_opts, &exp155, 1, &vres155);
    req(st_ver155 == BENDBSV_OK && memcmp(vres155.txid, spend155_txid, 32) == 0
        && memcmp(vres155.amount_le, expected_fee_500, 8) == 0, "ver155");

    uint64_t cf = 0, pf = 0;
    req(bendbsv_session_wallet_balance_breakdown(fresh, persisted_wst, persisted_len,
        (const uint8_t *)"default", 7, &cf, &pf) == BENDBSV_OK && cf == 0 && pf == 0, "bal_final");

    printf("fail_untrusted_anchor=%s\n", status_name(st_untrusted));
    printf("fail_wrong_suffix=%s\n", status_name(st_bad_suf));
    printf("fail_wrong_sender=%s\n", status_name(st_bad_snd));
    printf("retry_after_persistence_drop=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_retry), c1, p1);
    printf("replay_brc29=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_replay29), c2, p2);
    printf("brc155_internalize=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_155), c3, p3);
    printf("replay_brc155=%s\n", status_name(st_replay155));
    printf("observe_mined_1001a=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_obs_a), c4, p4);
    printf("reorg_reconcile_1001b=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_reorg), c5, p5);
    printf("observe_mined_1001b=%s:%" PRIu64 "/%" PRIu64 "\n", status_name(st_obs_b), c6, p6);
    printf("brc44_blocks_brc29_priv=%s\n", status_name(st_brc44));
    printf("restart_derive_brc29=%s\n", status_name(st_drv29));
    printf("restart_spend_brc29=%s:fee=%" PRIu64 "\n", status_name(st_sgn29), fee29);
    printf("restart_verify_brc29_spend=%s\n", status_name(st_ver29));
    printf("restart_derive_brc155=%s\n", status_name(st_drv155));
    printf("restart_spend_brc155=%s:fee=%" PRIu64 "\n", status_name(st_sgn155), fee155);
    printf("restart_verify_brc155_spend=%s:final=%" PRIu64 "/%" PRIu64 "\n", status_name(st_ver155), cf, pf);

    bendbsv_session_close(fresh);
    return 0;
}
