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

typedef struct { uint8_t buf[65536]; size_t pos; } writer;
static void w_u8(writer *w, uint8_t v) { w->buf[w->pos++] = v; }
static void w_u16(writer *w, uint16_t v) { w->buf[w->pos++] = (uint8_t)v; w->buf[w->pos++] = (uint8_t)(v >> 8); }
static void w_u32(writer *w, uint32_t v) { for (int i = 0; i < 4; ++i) w->buf[w->pos++] = (uint8_t)(v >> (8 * i)); }
static void w_u64(writer *w, uint64_t v) { for (int i = 0; i < 8; ++i) w->buf[w->pos++] = (uint8_t)(v >> (8 * i)); }
static void w_raw(writer *w, const uint8_t *b, size_t n) { memcpy(w->buf + w->pos, b, n); w->pos += n; }
static void w_blob(writer *w, const uint8_t *b, size_t n) { w_u16(w, (uint16_t)n); w_raw(w, b, n); }
static void w_str(writer *w, const char *s) { w_blob(w, (const uint8_t *)s, strlen(s)); }
static void w_opt_str(writer *w, const char *s) {
    if (!s) { w_u8(w, 0); } else { w_u8(w, 1); w_str(w, s); }
}

static uint16_t r_u16(const uint8_t *b) { return (uint16_t)b[0] | ((uint16_t)b[1] << 8); }
static uint32_t r_u32(const uint8_t *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static uint64_t r_u64(const uint8_t *b) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)b[i] << (8 * i));
    return v;
}

static void build_single_basket_spec(writer *w, uint32_t idx, const char *basket, const char *ci,
                                     const char **tags, size_t ntags) {
    w->pos = 0;
    w_u16(w, 1);
    w_u32(w, idx);
    w_u8(w, 1); /* BasketInsertion */
    w_str(w, basket);
    w_opt_str(w, ci);
    w_u16(w, (uint16_t)ntags);
    for (size_t i = 0; i < ntags; ++i) w_str(w, tags[i]);
}

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    int count = 0;
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    static const uint8_t empty_wst1[12] = {'W','S','T',1, 0,0, 0,0, 0,0, 0,0};
    bendbsv_spv_options spv = {
        .mode = BENDBSV_ATOMIC_BEEF,
        .script_flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY,
        .base_height = 1000,
        .has_anchor = 1,
        .anchor_height = 1000,
        .minimum_fee = 0,
        .headers = &block_header,
        .header_count = 1,
        .has_finality = 0,
        .finality_height = 0,
        .finality_mtp = 0,
        .script_work = 4096,
    };
    memcpy(spv.anchor_id, anchor_id, 32);
    bendbsv_spv_options spv_beef = spv;
    spv_beef.mode = BENDBSV_BEEF;

    uint8_t reply[BENDBSV_MAX_REPLY_BYTES];
    size_t rlen = 0;
    writer w;

    /* 1. brc46-internalize-basket-insertion-ok */
    const char *tags1[2] = {"open", "urgent"};
    build_single_basket_spec(&w, 1, "todo tokens", "{\"unlock\":\"ctx\"}", tags1, 2);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_OK, "internalize todo tokens");
    uint8_t intern_txid[32];
    memcpy(intern_txid, reply, 32);
    req(memcmp(intern_txid, expected_intern_txid, 32) == 0, "intern txid match");
    uint16_t st_todo_len = r_u16(reply + 32);
    uint8_t st_todo[8192];
    req(st_todo_len <= sizeof st_todo, "st_todo cap");
    memcpy(st_todo, reply + 34, st_todo_len);
    pass("brc46-internalize-basket-insertion-ok", &count);

    /* 2. brc46-internalize-reject-p-prefix */
    build_single_basket_spec(&w, 1, "p module", NULL, NULL, 0);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "reject p prefix");
    pass("brc46-internalize-reject-p-prefix", &count);

    /* 3. brc46-internalize-reject-admin-prefix */
    build_single_basket_spec(&w, 1, "admin secret", NULL, NULL, 0);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "reject admin prefix");
    pass("brc46-internalize-reject-admin-prefix", &count);

    /* 4. brc46-internalize-reject-default-basket */
    build_single_basket_spec(&w, 1, "default", NULL, NULL, 0);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "reject default basket");
    pass("brc46-internalize-reject-default-basket", &count);

    /* 5. brc46-internalize-reject-untrimmed-basket */
    build_single_basket_spec(&w, 1, " todo tokens ", NULL, NULL, 0);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "reject untrimmed basket");
    pass("brc46-internalize-reject-untrimmed-basket", &count);

    /* 6. brc46-internalize-reject-oversized-ci (1001 bytes) */
    char big_ci[1002];
    memset(big_ci, 'x', 1001);
    big_ci[1001] = '\0';
    build_single_basket_spec(&w, 1, "todo tokens", big_ci, NULL, 0);
    req(bendbsv_session_wallet_internalize_action(sess, empty_wst1, sizeof empty_wst1,
        atomic_beef, sizeof atomic_beef, wallet_priv, w.buf, w.pos, &spv,
        reply, sizeof reply, &rlen) == BENDBSV_INVALID_FORMAT, "reject oversized ci");
    pass("brc46-internalize-reject-oversized-ci", &count);

    /* 7. brc46-list-outputs-any-all-and-pagination-ok */
    /* Query 3 rows: vout=0 (spendable, open+urgent, 500), vout=1 (spendable, open, 700), vout=2 (spent, open+urgent, 9000) */
    /* tagMode=all for ["open", "urgent"] -> total=1, satoshis=500 */
    w.pos = 0;
    w_u8(&w, 0); /* authorized */
    w_u8(&w, 1); /* tagMode=all, newest=0 */
    w_u32(&w, 10); w_u32(&w, 0);
    w_opt_str(&w, "todo tokens");
    w_u16(&w, 2); w_str(&w, "open"); w_str(&w, "urgent");
    w_u16(&w, 3);
    /* row 0 */
    w_raw(&w, intern_txid, 32); w_u32(&w, 0); w_str(&w, "todo tokens");
    w_u16(&w, 2); w_str(&w, "open"); w_str(&w, "urgent"); w_u64(&w, 500); w_u8(&w, 1); w_u64(&w, 1000);
    /* row 1 */
    w_raw(&w, intern_txid, 32); w_u32(&w, 1); w_str(&w, "todo tokens");
    w_u16(&w, 1); w_str(&w, "open"); w_u64(&w, 700); w_u8(&w, 1); w_u64(&w, 1001);
    /* row 2 (non-spendable -> must be excluded) */
    w_raw(&w, intern_txid, 32); w_u32(&w, 2); w_str(&w, "todo tokens");
    w_u16(&w, 2); w_str(&w, "open"); w_str(&w, "urgent"); w_u64(&w, 9000); w_u8(&w, 0); w_u64(&w, 1002);
    req(bendbsv_session_wallet_list_outputs(sess, w.buf, w.pos, reply, sizeof reply, &rlen) == BENDBSV_OK, "listOutputs all");
    req(r_u32(reply) == 1 && r_u64(reply + 4) == 500 && r_u16(reply + 12) == 1, "listOutputs all totals");

    /* tagMode=any, limit=1, offset=-1 (newest-first: flag bit 1 = 2, encoded offset = 0) -> total=2, returns vout=1 */
    w.buf[1] = 2; /* any | newest */
    w.buf[2] = 1; w.buf[3] = 0; w.buf[4] = 0; w.buf[5] = 0; /* limit=1 */
    req(bendbsv_session_wallet_list_outputs(sess, w.buf, w.pos, reply, sizeof reply, &rlen) == BENDBSV_OK, "listOutputs any newest");
    req(r_u32(reply) == 2 && r_u64(reply + 4) == 1200 && r_u16(reply + 12) == 1, "listOutputs any newest totals");
    req(r_u32(reply + 14 + 32) == 1, "listOutputs newest-first picked vout 1");
    pass("brc46-list-outputs-any-all-and-pagination-ok", &count);

    /* 8. brc46-list-outputs-balance-prefix-ok */
    w.pos = 0;
    w_u8(&w, 0); w_u8(&w, 0); w_u32(&w, 10); w_u32(&w, 0);
    w_opt_str(&w, "balance todo tokens");
    w_u16(&w, 0);
    w_u16(&w, 3);
    w_raw(&w, intern_txid, 32); w_u32(&w, 0); w_str(&w, "todo tokens"); w_u16(&w, 0); w_u64(&w, 500); w_u8(&w, 1); w_u64(&w, 1000);
    w_raw(&w, intern_txid, 32); w_u32(&w, 1); w_str(&w, "todo tokens"); w_u16(&w, 0); w_u64(&w, 700); w_u8(&w, 1); w_u64(&w, 1001);
    w_raw(&w, intern_txid, 32); w_u32(&w, 2); w_str(&w, "todo tokens"); w_u16(&w, 0); w_u64(&w, 9000); w_u8(&w, 0); w_u64(&w, 1002);
    req(bendbsv_session_wallet_list_outputs(sess, w.buf, w.pos, reply, sizeof reply, &rlen) == BENDBSV_OK, "balance prefix");
    req(r_u64(reply + 4) == 1200 && r_u16(reply + 12) == 0, "balance prefix satoshis=1200 empty rows");
    pass("brc46-list-outputs-balance-prefix-ok", &count);

    /* 9. brc46-relinquish-output-clears-basket-preserves-unspent */
    uint8_t outpoint1[36] = {0};
    memcpy(outpoint1, intern_txid, 32);
    outpoint1[32] = 1;
    uint8_t st_rel[8192];
    size_t st_rel_len = 0;
    const uint8_t basket_marker[] = "\1\13\0todo tokens";
    size_t mpos = 0;
    while (mpos + sizeof basket_marker - 1 <= st_todo_len &&
           memcmp(st_todo + mpos, basket_marker, sizeof basket_marker - 1)) ++mpos;
    req(mpos + sizeof basket_marker - 1 <= st_todo_len, "todo tokens marker");
    req(bendbsv_session_wallet_relinquish_output(sess, st_todo, st_todo_len,
        (const uint8_t *)"todo tokens", 11, outpoint1, st_rel, sizeof st_rel, &st_rel_len) == BENDBSV_OK, "relinquish ok");
    req(st_rel_len == st_todo_len - (sizeof basket_marker - 1) + 1, "relinquish byte diff");
    req(memcmp(st_rel, st_todo, mpos) == 0 && st_rel[mpos] == 0, "relinquish cleared basket tag");
    req(memcmp(st_rel + mpos + 1, st_todo + mpos + sizeof basket_marker - 1, st_rel_len - mpos - 1) == 0,
        "relinquish preserved status & metadata verbatim");
    pass("brc46-relinquish-output-clears-basket-preserves-unspent", &count);

    /* 10. brc46-relinquish-wrong-basket-and-replay-rejected */
    req(bendbsv_session_wallet_relinquish_output(sess, st_todo, st_todo_len,
        (const uint8_t *)"other tokens", 12, outpoint1, reply, sizeof reply, &rlen) == BENDBSV_INVALID_TRANSITION, "wrong basket");
    outpoint1[32] = 2;
    req(bendbsv_session_wallet_relinquish_output(sess, st_todo, st_todo_len,
        (const uint8_t *)"todo tokens", 11, outpoint1, reply, sizeof reply, &rlen) == BENDBSV_INVALID_TRANSITION, "wrong vout");
    outpoint1[32] = 1;
    req(bendbsv_session_wallet_relinquish_output(sess, st_rel, st_rel_len,
        (const uint8_t *)"todo tokens", 11, outpoint1, reply, sizeof reply, &rlen) == BENDBSV_INVALID_TRANSITION, "replay relinquish");
    pass("brc46-relinquish-wrong-basket-and-replay-rejected", &count);

    /* 11. brc46-create-and-sign-basketed-output-then-spend-removes-from-basket */
    static const uint8_t ref1[] = "brc46-ref-create";
    static const uint8_t ref2[] = "brc46-ref-spend";
    /* Initial WST1 state containing parent_txid:0 as an Unspent default output */
    writer w_init = { .pos = 0 };
    w_raw(&w_init, (const uint8_t *)"WST", 3); w_u8(&w_init, 1);
    w_u16(&w_init, 0); /* 0 drafts */
    w_u16(&w_init, 0); /* 0 released */
    w_u16(&w_init, 1); /* 1 tracked output: parent_txid:0 */
    w_raw(&w_init, parent_txid, 32); w_u32(&w_init, 0);
    w_u64(&w_init, 5000); w_blob(&w_init, parent_lock_script, sizeof parent_lock_script);
    w_opt_str(&w_init, "default"); w_u16(&w_init, 0); w_opt_str(&w_init, NULL);
    w_u8(&w_init, 0); /* Unspent */
    w_u16(&w_init, 0); /* 0 noSendTxids */
    /* create tx1 producing output 0 in basket "vault" */
    w.pos = 0;
    w_u8(&w, 0); /* noSend=0 */
    w_u16(&w, 1); w_raw(&w, parent_txid, 32); w_u16(&w, 1); w_u64(&w, 5000); w_blob(&w, parent_lock_script, sizeof parent_lock_script);
    w_u16(&w, 1); w_raw(&w, parent_txid, 32); w_u32(&w, 0);
    w_u16(&w, 1); w_u32(&w, 0); w_opt_str(&w, "vault"); w_u16(&w, 1); w_str(&w, "gold"); w_opt_str(&w, "{\"tier\":\"vault\"}");
    w_u16(&w, 0); /* sendWith */
    req(bendbsv_session_wallet_create_action(sess, w_init.buf, w_init.pos,
        ref1, sizeof ref1 - 1, create_draft_tx, sizeof create_draft_tx,
        w.buf, w.pos, input_beef, sizeof input_beef, &spv_beef, reply, sizeof reply, &rlen) == BENDBSV_OK, "create1");
    uint16_t st_c1_len = r_u16(reply);
    uint8_t st_c1[8192]; memcpy(st_c1, reply + 2, st_c1_len);
    /* sign tx1 */
    w.pos = 0;
    w_u8(&w, 0);
    w_u16(&w, 1); w_u32(&w, 0); w_blob(&w, create_unlock_sig, sizeof create_unlock_sig); w_u8(&w, 0);
    w_u16(&w, 0);
    req(bendbsv_session_wallet_sign_action(sess, st_c1, st_c1_len, ref1, sizeof ref1 - 1,
        w.buf, w.pos, &spv_beef, reply, sizeof reply, &rlen) == BENDBSV_OK, "sign1");
    uint8_t tx1_id[32]; memcpy(tx1_id, reply, 32);
    req(memcmp(tx1_id, expected_create_txid, 32) == 0, "create txid match");
    uint16_t tx1_len = r_u16(reply + 40);
    uint16_t st_s1_len = r_u16(reply + 42 + tx1_len);
    uint8_t st_s1[8192]; memcpy(st_s1, reply + 44 + tx1_len, st_s1_len);
    /* Now spend tx1:0 (the basketed "vault" output) in tx2 -> marks tx1:0 Spent in state */
    w.pos = 0;
    w_u8(&w, 0);
    w_u16(&w, 1); w_raw(&w, tx1_id, 32); w_u16(&w, 1); w_u64(&w, 4500); w_blob(&w, vault_lock_script, sizeof vault_lock_script);
    w_u16(&w, 1); w_raw(&w, tx1_id, 32); w_u32(&w, 0);
    w_u16(&w, 0); /* no new basket outputs */
    w_u16(&w, 0);
    req(bendbsv_session_wallet_create_action(sess, st_s1, st_s1_len,
        ref2, sizeof ref2 - 1, spend_draft_tx, sizeof spend_draft_tx,
        w.buf, w.pos, NULL, 0, &spv_beef, reply, sizeof reply, &rlen) == BENDBSV_OK, "create2 spend vault");
    uint16_t st_c2_len = r_u16(reply);
    uint8_t st_c2[8192]; memcpy(st_c2, reply + 2, st_c2_len);
    w.pos = 0;
    w_u8(&w, 0);
    w_u16(&w, 1); w_u32(&w, 0); w_blob(&w, spend_unlock_sig, sizeof spend_unlock_sig); w_u8(&w, 0);
    w_u16(&w, 0);
    req(bendbsv_session_wallet_sign_action(sess, st_c2, st_c2_len, ref2, sizeof ref2 - 1,
        w.buf, w.pos, &spv_beef, reply, sizeof reply, &rlen) == BENDBSV_OK, "sign2 spend vault");
    uint16_t tx2_len = r_u16(reply + 40);
    uint16_t st_s2_len = r_u16(reply + 42 + tx2_len);
    uint8_t st_s2[8192]; memcpy(st_s2, reply + 44 + tx2_len, st_s2_len);
    /* Attempting to reserve the now-Spent vault output again must fail with OUTPOINT_NOT_SPENDABLE */
    static const uint8_t ref3[] = "brc46-ref-double";
    w.pos = 0;
    w_u8(&w, 0);
    w_u16(&w, 1); w_raw(&w, tx1_id, 32); w_u16(&w, 1); w_u64(&w, 4500); w_blob(&w, vault_lock_script, sizeof vault_lock_script);
    w_u16(&w, 1); w_raw(&w, tx1_id, 32); w_u32(&w, 0);
    w_u16(&w, 0); w_u16(&w, 0);
    req(bendbsv_session_wallet_create_action(sess, st_s2, st_s2_len,
        ref3, sizeof ref3 - 1, spend_draft_tx, sizeof spend_draft_tx,
        w.buf, w.pos, NULL, 0, &spv_beef, reply, sizeof reply, &rlen) == BENDBSV_OUTPOINT_NOT_SPENDABLE,
        "spent vault output not spendable");
    pass("brc46-create-and-sign-basketed-output-then-spend-removes-from-basket", &count);

    /* 12. brc46-list-outputs-permission-denied */
    w.pos = 0;
    w_u8(&w, 2); /* denied */
    w_u8(&w, 0); w_u32(&w, 10); w_u32(&w, 0);
    w_opt_str(&w, "todo tokens"); w_u16(&w, 0); w_u16(&w, 0);
    req(bendbsv_session_wallet_list_outputs(sess, w.buf, w.pos, reply, sizeof reply, &rlen) == BENDBSV_PERMISSION_DENIED,
        "listOutputs permission denied");
    pass("brc46-list-outputs-permission-denied", &count);

    /* Oneshot check: bendbsv_wallet_relinquish_output */
    req(bendbsv_wallet_relinquish_output(argv[2], st_todo, st_todo_len,
        (const uint8_t *)"todo tokens", 11, outpoint1, reply, sizeof reply, &rlen) == BENDBSV_OK
        && rlen == st_rel_len && memcmp(reply, st_rel, st_rel_len) == 0, "oneshot relinquish parity");
    printf("PASS brc46-oneshot-relinquish-ok\n");

    bendbsv_session_close(sess);
    printf("C_BRC46_OK count=%d\n", count);
    return 0;
}
