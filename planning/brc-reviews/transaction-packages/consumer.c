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
        case BENDBSV_MISSING_DEPENDENCY: return "missing-dependency";
        default: return "other";
    }
}

int main(int argc, char **argv) {
    req(argc == 2, "usage: consumer <worker>");
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], NULL, 15000, &sess) == BENDBSV_OK, "session_open");

    uint8_t headers[2][80];
    memcpy(headers[0], hdr_1000, 80);
    memcpy(headers[1], hdr_1001, 80);

    bendbsv_spv_options beef_opts = {0};
    beef_opts.mode = BENDBSV_BEEF;
    beef_opts.script_flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    beef_opts.has_anchor = 1;
    beef_opts.script_work = 200;
    beef_opts.base_height = 1000;
    beef_opts.anchor_height = 1000;
    memcpy(beef_opts.anchor_id, id_1000, 32);
    beef_opts.minimum_fee = 1;
    beef_opts.headers = headers;
    beef_opts.header_count = 2;

    bendbsv_spv_options atomic_opts = beef_opts;
    atomic_opts.mode = BENDBSV_ATOMIC_BEEF;

    bendbsv_result res = {0};

    bendbsv_status r_v1 = bendbsv_session_verify_spv(sess, v1_ok, sizeof v1_ok, &beef_opts, &res);
    req(r_v1 == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0, "v1_ok");
    bendbsv_status r_v2 = bendbsv_session_verify_spv(sess, v2_ok, sizeof v2_ok, &beef_opts, &res);
    req(r_v2 == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0, "v2_ok");
    bendbsv_status r_av1 = bendbsv_session_verify_spv(sess, atomic_v1_ok, sizeof atomic_v1_ok, &atomic_opts, &res);
    req(r_av1 == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0, "atomic_v1_ok");
    bendbsv_status r_av2 = bendbsv_session_verify_spv(sess, atomic_v2_ok, sizeof atomic_v2_ok, &atomic_opts, &res);
    req(r_av2 == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0, "atomic_v2_ok");

    uint64_t heights[8] = {0};
    size_t hcount = 0;
    req(bendbsv_session_beef_required_heights(sess, v1_ok, sizeof v1_ok, heights, 8, &hcount) == BENDBSV_OK && hcount == 1 && heights[0] == 1000, "heights_v1");
    req(bendbsv_session_beef_required_heights(sess, v2_ok, sizeof v2_ok, heights, 8, &hcount) == BENDBSV_OK && hcount == 1 && heights[0] == 1000, "heights_v2");
    req(bendbsv_session_beef_required_heights(sess, atomic_v2_ok, sizeof atomic_v2_ok, heights, 8, &hcount) == BENDBSV_OK && hcount == 1 && heights[0] == 1000, "heights_av2");

    bendbsv_status r_prose_beef = bendbsv_session_verify_spv(sess, v2_prose_fmt01, sizeof v2_prose_fmt01, &beef_opts, &res);
    bendbsv_status r_prose_atomic = bendbsv_session_verify_spv(sess, atomic_prose_fmt01, sizeof atomic_prose_fmt01, &atomic_opts, &res);
    bendbsv_status r_prose_heights = bendbsv_session_beef_required_heights(sess, v2_prose_fmt01, sizeof v2_prose_fmt01, heights, 8, &hcount);
    req(r_prose_beef == BENDBSV_INVALID_RECEIPT && r_prose_atomic == BENDBSV_INVALID_RECEIPT && r_prose_heights == BENDBSV_INVALID_RECEIPT, "prose_fmt01");

    bendbsv_status r_miss_beef = bendbsv_session_verify_spv(sess, v2_missing_parent, sizeof v2_missing_parent, &beef_opts, &res);
    bendbsv_status r_miss_atomic = bendbsv_session_verify_spv(sess, atomic_missing_parent, sizeof atomic_missing_parent, &atomic_opts, &res);
    req(r_miss_beef == BENDBSV_MISSING_DEPENDENCY && r_miss_atomic == BENDBSV_MISSING_DEPENDENCY, "missing_parent");

    bendbsv_status r_fwd_beef = bendbsv_session_verify_spv(sess, v2_forward_ref, sizeof v2_forward_ref, &beef_opts, &res);
    bendbsv_status r_fwd_atomic = bendbsv_session_verify_spv(sess, atomic_forward_ref, sizeof atomic_forward_ref, &atomic_opts, &res);
    req(r_fwd_beef == BENDBSV_MISSING_DEPENDENCY && r_fwd_atomic == BENDBSV_MISSING_DEPENDENCY, "forward_ref");

    bendbsv_status r_dup_txid = bendbsv_session_verify_spv(sess, v2_dup_txid, sizeof v2_dup_txid, &beef_opts, &res);
    bendbsv_status r_dup_same = bendbsv_session_verify_spv(sess, v2_dup_spend_same, sizeof v2_dup_spend_same, &beef_opts, &res);
    bendbsv_status r_dup_cross = bendbsv_session_verify_spv(sess, v2_dup_spend_cross, sizeof v2_dup_spend_cross, &beef_opts, &res);
    req(r_dup_txid == BENDBSV_INVALID_RECEIPT && r_dup_same == BENDBSV_INVALID_RECEIPT && r_dup_cross == BENDBSV_INVALID_RECEIPT, "dups");

    bendbsv_status r_multi = bendbsv_session_verify_spv(sess, v2_multi_root, sizeof v2_multi_root, &beef_opts, &res);
    bendbsv_status r_unrel = bendbsv_session_verify_spv(sess, atomic_unrelated, sizeof atomic_unrelated, &atomic_opts, &res);
    req(r_multi == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0 && r_unrel == BENDBSV_INVALID_RECEIPT, "multi_vs_unrelated");

    bendbsv_status r_wrong_subj = bendbsv_session_verify_spv(sess, atomic_wrong_subject, sizeof atomic_wrong_subject, &atomic_opts, &res);
    bendbsv_status r_miss_subj = bendbsv_session_verify_spv(sess, atomic_missing_subject, sizeof atomic_missing_subject, &atomic_opts, &res);
    req(r_wrong_subj == BENDBSV_INVALID_RECEIPT && r_miss_subj == BENDBSV_INVALID_RECEIPT, "wrong_or_missing_subj");

    uint8_t subj_out[32] = {0};
    uint8_t buf[4096] = {0};
    size_t out_len = 0;
    req(bendbsv_session_atomic_beef_decode(sess, atomic_wrong_subject, sizeof atomic_wrong_subject, subj_out, buf, sizeof buf, &out_len) == BENDBSV_OK && memcmp(subj_out, txid_a, 32) == 0, "decode_syntax");
    req(bendbsv_session_atomic_beef_encode(sess, missing_subj, v2_ok, sizeof v2_ok, buf, sizeof buf, &out_len) == BENDBSV_OK && out_len == sizeof atomic_missing_subject && memcmp(buf, atomic_missing_subject, out_len) == 0, "encode_syntax");

    bendbsv_status r_txid_beef = bendbsv_session_verify_spv(sess, v2_txid_only, sizeof v2_txid_only, &beef_opts, &res);
    bendbsv_status r_txid_atomic = bendbsv_session_verify_spv(sess, atomic_txid_only, sizeof atomic_txid_only, &atomic_opts, &res);
    req(r_txid_beef == BENDBSV_MISSING_DEPENDENCY && r_txid_atomic == BENDBSV_MISSING_DEPENDENCY, "txid_only");

    req(bendbsv_session_beef_merge(sess, v2_txid_only, sizeof v2_txid_only, v2_parent_only, sizeof v2_parent_only, buf, sizeof buf, &out_len) == BENDBSV_OK, "merge_upgrade");
    bendbsv_status r_merged = bendbsv_session_verify_spv(sess, buf, out_len, &beef_opts, &res);
    req(r_merged == BENDBSV_OK && memcmp(res.txid, txid_c, 32) == 0, "merged_spv");

    printf("v1_ok=%s\n", status_name(r_v1));
    printf("v2_ok=%s\n", status_name(r_v2));
    printf("atomic_v1_ok=%s\n", status_name(r_av1));
    printf("atomic_v2_ok=%s\n", status_name(r_av2));
    printf("heights_ok=1000\n");
    printf("prose_fmt01_beef=%s\n", status_name(r_prose_beef));
    printf("prose_fmt01_atomic=%s\n", status_name(r_prose_atomic));
    printf("missing_parent_beef=%s\n", status_name(r_miss_beef));
    printf("missing_parent_atomic=%s\n", status_name(r_miss_atomic));
    printf("forward_ref_beef=%s\n", status_name(r_fwd_beef));
    printf("forward_ref_atomic=%s\n", status_name(r_fwd_atomic));
    printf("dup_txid=%s\n", status_name(r_dup_txid));
    printf("dup_spend_same=%s\n", status_name(r_dup_same));
    printf("dup_spend_cross=%s\n", status_name(r_dup_cross));
    printf("multi_root_beef=%s\n", status_name(r_multi));
    printf("atomic_unrelated=%s\n", status_name(r_unrel));
    printf("atomic_wrong_subject=%s\n", status_name(r_wrong_subj));
    printf("atomic_missing_subject=%s\n", status_name(r_miss_subj));
    printf("atomic_decode_syntax_only=ok\n");
    printf("atomic_encode_syntax_only=ok\n");
    printf("txid_only_beef=%s\n", status_name(r_txid_beef));
    printf("txid_only_atomic=%s\n", status_name(r_txid_atomic));
    printf("merge_upgrade_spv=%s\n", status_name(r_merged));

    bendbsv_session_close(sess);
    return 0;
}
