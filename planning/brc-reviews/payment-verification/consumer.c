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

static const char *status_name(bendbsv_status st) {
    switch (st) {
        case BENDBSV_OK: return "ok";
        case BENDBSV_INVALID_RECEIPT: return "invalid-receipt";
        case BENDBSV_UNTRUSTED_ANCHOR: return "untrusted-anchor";
        case BENDBSV_BRC29_MISMATCH: return "brc29-mismatch";
        case BENDBSV_PAYMENT_SCRIPT_MISMATCH: return "payment-script-mismatch";
        case BENDBSV_PAYMENT_AMOUNT_SHORT: return "payment-amount-short";
        default: return "other";
    }
}

static size_t encode_brc29_spec(uint8_t *out) {
    /* 1 spec: u16 count=1 | u32 idx=0 | u8 kind=0 (wallet-payment) |
     * u16 len("pay11") | "pay11" | u16 len("0001") | "0001" | u16 33 | sender_pub */
    size_t n = 0;
    const uint8_t pref[] = "pay11";
    const uint8_t suff[] = "0001";
    out[n++] = 1; out[n++] = 0;
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    out[n++] = 0;
    out[n++] = 5; out[n++] = 0; memcpy(out + n, pref, 5); n += 5;
    out[n++] = 4; out[n++] = 0; memcpy(out + n, suff, 4); n += 4;
    out[n++] = 33; out[n++] = 0; memcpy(out + n, sender_pub, 33); n += 33;
    return n;
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 15000, &sess) == BENDBSV_OK, "session_open");

    uint8_t headers[2][80];
    memcpy(headers[0], header_1000, 80);
    memcpy(headers[1], header_1001, 80);

    bendbsv_receipt_options opts = {0};
    opts.mode = BENDBSV_ATOMIC_BEEF;
    opts.script_flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    opts.has_anchor = 1;
    opts.script_work = 200;
    opts.base_height = 1000;
    opts.anchor_height = 1000;
    memcpy(opts.anchor_id, id_1000, 32);
    opts.minimum_fee = 1;
    opts.headers = headers;
    opts.header_count = 2;

    bendbsv_recipient exp_out = {5000, recip_lock, sizeof recip_lock};
    bendbsv_result res = {0};

    bendbsv_status st_ok = bendbsv_session_verify_payment(sess, atomic_ok, sizeof atomic_ok, &opts, &exp_out, 1, &res);
    req(st_ok == BENDBSV_OK && memcmp(res.txid, txid_ok, 32) == 0 && memcmp(res.amount_le, expected_fee, 8) == 0, "payment_ok");

    bendbsv_status st_short = bendbsv_session_verify_payment(sess, atomic_short, sizeof atomic_short, &opts, &exp_out, 1, &res);
    req(st_short == BENDBSV_PAYMENT_AMOUNT_SHORT, "payment_short");

    bendbsv_status st_wscript = bendbsv_session_verify_payment(sess, atomic_wrong_script, sizeof atomic_wrong_script, &opts, &exp_out, 1, &res);
    req(st_wscript == BENDBSV_PAYMENT_SCRIPT_MISMATCH, "payment_wrong_script");

    bendbsv_status st_broot = bendbsv_session_verify_payment(sess, atomic_bad_root, sizeof atomic_bad_root, &opts, &exp_out, 1, &res);
    req(st_broot == BENDBSV_INVALID_RECEIPT, "payment_bad_root");

    bendbsv_status st_wha = bendbsv_session_verify_payment(sess, atomic_wrong_height_absent, sizeof atomic_wrong_height_absent, &opts, &exp_out, 1, &res);
    req(st_wha == BENDBSV_INVALID_RECEIPT, "payment_wrong_height_absent");

    bendbsv_status st_whv = bendbsv_session_verify_payment(sess, atomic_wrong_height_in_view, sizeof atomic_wrong_height_in_view, &opts, &exp_out, 1, &res);
    req(st_whv == BENDBSV_INVALID_RECEIPT, "payment_wrong_height_in_view");

    bendbsv_receipt_options opts_untrusted = opts;
    opts_untrusted.has_anchor = 0;
    bendbsv_status st_untrusted = bendbsv_session_verify_payment(sess, atomic_ok, sizeof atomic_ok, &opts_untrusted, &exp_out, 1, &res);
    req(st_untrusted == BENDBSV_UNTRUSTED_ANCHOR, "payment_untrusted");

    bendbsv_receipt_options opts_wanchor = opts;
    memcpy(opts_wanchor.anchor_id, wrong_anchor_id, 32);
    bendbsv_status st_wanchor = bendbsv_session_verify_payment(sess, atomic_ok, sizeof atomic_ok, &opts_wanchor, &exp_out, 1, &res);
    req(st_wanchor == BENDBSV_INVALID_RECEIPT, "payment_wrong_anchor");

    /* BRC-67 receipt alone accepts both short payment and substituted script. */
    req(bendbsv_session_verify_receipt(sess, atomic_short, sizeof atomic_short, &opts, &res) == BENDBSV_OK, "receipt_short_ok");
    req(bendbsv_session_verify_receipt(sess, atomic_wrong_script, sizeof atomic_wrong_script, &opts, &res) == BENDBSV_OK, "receipt_wscript_ok");

    /* BRC-100 internalizeAction checks SPV + BRC-29 script, not invoice amount. */
    const uint8_t empty_state[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t specs[128];
    size_t specs_len = encode_brc29_spec(specs);
    bendbsv_spv_options spv = {0};
    spv.mode = BENDBSV_ATOMIC_BEEF;
    spv.script_flags = opts.script_flags;
    spv.has_anchor = 1;
    spv.script_work = 200;
    spv.base_height = 1000;
    spv.anchor_height = 1000;
    memcpy(spv.anchor_id, id_1000, 32);
    spv.minimum_fee = 1;
    spv.headers = headers;
    spv.header_count = 2;

    uint8_t out_buf[4096];
    size_t out_len = 0;
    bendbsv_status int_ok = bendbsv_session_wallet_internalize_action(sess, empty_state, sizeof empty_state, atomic_ok, sizeof atomic_ok, recipient_priv, specs, specs_len, &spv, out_buf, sizeof out_buf, &out_len);
    req(int_ok == BENDBSV_OK && out_len > 34, "internalize_ok");

    bendbsv_status int_short = bendbsv_session_wallet_internalize_action(sess, empty_state, sizeof empty_state, atomic_short, sizeof atomic_short, recipient_priv, specs, specs_len, &spv, out_buf, sizeof out_buf, &out_len);
    req(int_short == BENDBSV_OK, "internalize_short");

    bendbsv_status int_wscript = bendbsv_session_wallet_internalize_action(sess, empty_state, sizeof empty_state, atomic_wrong_script, sizeof atomic_wrong_script, recipient_priv, specs, specs_len, &spv, out_buf, sizeof out_buf, &out_len);
    req(int_wscript == BENDBSV_BRC29_MISMATCH, "internalize_wscript");

    bendbsv_status int_broot = bendbsv_session_wallet_internalize_action(sess, empty_state, sizeof empty_state, atomic_bad_root, sizeof atomic_bad_root, recipient_priv, specs, specs_len, &spv, out_buf, sizeof out_buf, &out_len);
    req(int_broot == BENDBSV_INVALID_RECEIPT, "internalize_broot");

    bendbsv_spv_options spv_untrusted = spv;
    spv_untrusted.has_anchor = 0;
    bendbsv_status int_untrusted = bendbsv_session_wallet_internalize_action(sess, empty_state, sizeof empty_state, atomic_ok, sizeof atomic_ok, recipient_priv, specs, specs_len, &spv_untrusted, out_buf, sizeof out_buf, &out_len);
    req(int_untrusted == BENDBSV_UNTRUSTED_ANCHOR, "internalize_untrusted");

    /* Header-chain fork choice (BRC-9 step 3) */
    bendbsv_chain_tip anc = {0};
    anc.height = 1000;
    memcpy(anc.header_id, id_1000, 32);
    anc.cumulative_work[31] = 2;
    uint8_t cur_branch[1][80], cand_eq[1][80], cand_gt[2][80];
    memcpy(cur_branch[0], header_1001, 80);
    memcpy(cand_eq[0], fork_cand_1, 80);
    memcpy(cand_gt[0], fork_cand_1, 80);
    memcpy(cand_gt[1], fork_cand_2, 80);
    bendbsv_fork_decision dec_eq = {0}, dec_gt = {0};
    req(bendbsv_session_header_chain_compare_fork(sess, &anc, cur_branch, 1, cand_eq, 1, &dec_eq) == BENDBSV_OK, "fork_eq");
    req(dec_eq.decision == BENDBSV_FORK_KEEP_CURRENT, "fork_eq_keep");
    req(bendbsv_session_header_chain_compare_fork(sess, &anc, cur_branch, 1, cand_gt, 2, &dec_gt) == BENDBSV_OK, "fork_gt");
    req(dec_gt.decision == BENDBSV_FORK_REORG && dec_gt.detached_count == 1, "fork_gt_reorg");

    printf("payment_ok=%s\n", status_name(st_ok));
    printf("payment_short=%s\n", status_name(st_short));
    printf("payment_wrong_script=%s\n", status_name(st_wscript));
    printf("payment_bad_root=%s\n", status_name(st_broot));
    printf("payment_wrong_height_absent=%s\n", status_name(st_wha));
    printf("payment_wrong_height_in_view=%s\n", status_name(st_whv));
    printf("payment_untrusted=%s\n", status_name(st_untrusted));
    printf("payment_wrong_anchor=%s\n", status_name(st_wanchor));
    printf("internalize_ok=%s\n", status_name(int_ok));
    printf("internalize_short=%s\n", status_name(int_short));
    printf("internalize_wrong_script=%s\n", status_name(int_wscript));
    printf("internalize_bad_root=%s\n", status_name(int_broot));
    printf("internalize_untrusted=%s\n", status_name(int_untrusted));
    printf("fork_eq=keep-current\n");
    printf("fork_gt=reorg\n");

    bendbsv_session_close(sess);
    return 0;
}
