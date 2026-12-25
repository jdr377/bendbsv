#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static void put_u64_le(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static bendbsv_auth_field sfield(const char *s) {
    bendbsv_auth_field f = { (const uint8_t *)s, strlen(s) };
    return f;
}

static const char *NAMES[12] = {
    "provenTx", "outputBasket", "outputTag", "txLabel",
    "transaction", "output", "txLabelMap", "outputTagMap",
    "certificate", "certificateField", "commission", "provenTxReq"
};

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }
    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(argv[1], NULL, 30000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t out[256];
    size_t olen = 0;

    /* 1. valid 12 offsets order */
    bendbsv_auth_field offs[12];
    for (int i = 0; i < 12; i++) offs[i] = sfield(NAMES[i]);
    st = bendbsv_session_wallet_data(sess, 7, offs, 12, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("offsets-valid", st);

    /* 2. swapped offsets rejected */
    bendbsv_auth_field tmp = offs[0]; offs[0] = offs[1]; offs[1] = tmp;
    st = bendbsv_session_wallet_data(sess, 7, offs, 12, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("offsets-swapped", st);

    /* 3. advance cycle incomplete -> retains since & counts */
    const char *since1 = "2026-01-01T00:00:00.000Z";
    const char *cmax1 = "2026-01-02T00:00:00.000Z";
    uint8_t counts[48];
    memset(counts, 0, sizeof(counts));
    counts[0] = 3; /* provenTx offset = 3 */
    uint8_t states_inc[12] = { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    bendbsv_auth_field adv_inc[4] = {
        sfield(since1), { counts, 48 }, { states_inc, 12 }, sfield(cmax1)
    };
    st = bendbsv_session_wallet_data(sess, 8, adv_inc, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen < 49 || out[0] != 0 || out[1] != 3) die("advance-incomplete", st);
    if (olen - 49 != strlen(since1) || memcmp(out + 49, since1, strlen(since1)) != 0)
        die("advance-incomplete-since", BENDBSV_RUNTIME_FAILED);

    /* 4. advance cycle complete -> resets counts to 0, updates since to cmax1 */
    uint8_t states_done[12] = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    bendbsv_auth_field adv_done[4] = {
        sfield(since1), { counts, 48 }, { states_done, 12 }, sfield(cmax1)
    };
    st = bendbsv_session_wallet_data(sess, 8, adv_done, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 49 + strlen(cmax1) || out[0] != 1 || out[1] != 0)
        die("advance-complete", st);
    if (memcmp(out + 49, cmax1, strlen(cmax1)) != 0) die("advance-complete-since", BENDBSV_RUNTIME_FAILED);

    /* 5. calendar-invalid Feb 31 since rejected */
    bendbsv_auth_field adv_bad[4] = {
        sfield("2026-02-31T00:00:00.000Z"), { counts, 48 }, { states_done, 12 }, sfield("")
    };
    st = bendbsv_session_wallet_data(sess, 8, adv_bad, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("advance-bad-feb31", st);

    /* 6. idMap: new ok, consistent ok, conflicting -> INVALID_TRANSITION */
    uint8_t no_ex = 0, has_ex = 1;
    uint8_t z8[8] = {0}, p8[8], l10[8], l11[8];
    put_u64_le(p8, 42); put_u64_le(l10, 100); put_u64_le(l11, 101);
    bendbsv_auth_field id_new[4] = { { &no_ex, 1 }, { z8, 8 }, { p8, 8 }, { l10, 8 } };
    st = bendbsv_session_wallet_data(sess, 9, id_new, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 16) die("idmap-new", st);

    bendbsv_auth_field id_same[4] = { { &has_ex, 1 }, { l10, 8 }, { p8, 8 }, { l10, 8 } };
    st = bendbsv_session_wallet_data(sess, 9, id_same, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 16) die("idmap-same", st);

    bendbsv_auth_field id_conf[4] = { { &has_ex, 1 }, { l10, 8 }, { p8, 8 }, { l11, 8 } };
    st = bendbsv_session_wallet_data(sess, 9, id_conf, 4, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_TRANSITION) die("idmap-conflict", st);

    bendbsv_session_close(sess);
    printf("C_BRC40_OK cases=8\n");
    return 0;
}
