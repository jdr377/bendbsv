#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }
    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(argv[1], NULL, 30000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t out[64];
    size_t olen = 0;

    /* 1. gasp_next_step decision table (sub 1) */
    uint8_t d00[2] = {0, 0}, d01[2] = {0, 1}, d10[2] = {1, 0}, d11[2] = {1, 1};
    bendbsv_auth_field f = { d00, 2 };
    st = bendbsv_session_gasp76(sess, 1, &f, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 1 || out[0] != 1) die("step-00", st);

    f.data = d01;
    st = bendbsv_session_gasp76(sess, 1, &f, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 1 || out[0] != 1) die("step-01", st);

    f.data = d10;
    st = bendbsv_session_gasp76(sess, 1, &f, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 1 || out[0] != 2) die("step-10", st);

    f.data = d11;
    st = bendbsv_session_gasp76(sess, 1, &f, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 1 || out[0] != 0) die("step-11", st);

    /* 2. gasp_validate_inv minimal valid + bad txid (sub 0) */
    uint8_t txid32[32], meta32[32], vout0[4] = {0, 0, 0, 0}, pkind0 = 0;
    memset(txid32, 0xaa, 32);
    memset(meta32, 0xbb, 32);
    bendbsv_auth_field inv_ok[7] = {
        { txid32, 32 }, { vout0, 4 }, { NULL, 0 }, { &pkind0, 1 },
        { NULL, 0 }, { meta32, 32 }, { NULL, 0 }
    };
    st = bendbsv_session_gasp76(sess, 0, inv_ok, 7, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("inv-minimal-ok", st);

    /* Short 31-byte txid rejected */
    inv_ok[0].len = 31;
    st = bendbsv_session_gasp76(sess, 0, inv_ok, 7, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("inv-short-txid", st);

    /* Bad 16-byte metadata hash rejected */
    inv_ok[0].len = 32;
    inv_ok[5].len = 16;
    st = bendbsv_session_gasp76(sess, 0, inv_ok, 7, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("inv-short-meta", st);

    bendbsv_session_close(sess);
    printf("C_BRC76_OK cases=7\n");
    return 0;
}
