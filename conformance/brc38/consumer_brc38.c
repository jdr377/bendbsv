#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static const char *VEC1_CANON =
    "{\"brc\":38,\"exportedAt\":\"2026-01-02T03:04:05.006Z\",\"formatVersion\":1,"
    "\"sourceStorage\":{\"chain\":\"test\",\"created_at\":\"2026-01-02T03:04:05.006Z\","
    "\"dbtype\":\"SQLite\",\"maxOutputScript\":1024,"
    "\"storageIdentityKey\":\"021111111111111111111111111111111111111111111111111111111111111111\","
    "\"storageName\":\"synthetic\",\"updated_at\":\"2026-01-02T03:04:05.006Z\"},"
    "\"tables\":{\"certificateFields\":[],\"certificates\":[],\"commissions\":[],"
    "\"outputBaskets\":[],\"outputTagMaps\":[],\"outputTags\":[],\"outputs\":[],"
    "\"provenTxReqs\":[],\"provenTxs\":[],\"syncStates\":[],\"transactions\":[],"
    "\"txLabelMaps\":[],\"txLabels\":[]},"
    "\"title\":\"User Wallet Data Format\","
    "\"user\":{\"activeStorage\":\"021111111111111111111111111111111111111111111111111111111111111111\","
    "\"created_at\":\"2026-01-02T03:04:05.006Z\","
    "\"identityKey\":\"032222222222222222222222222222222222222222222222222222222222222222\","
    "\"updated_at\":\"2026-01-02T03:04:05.006Z\",\"userId\":1}}";

static const char *VEC1_UNORDERED =
    "{\"title\":\"User Wallet Data Format\",\"formatVersion\":1,\"brc\":38,"
    "\"exportedAt\":\"2026-01-02T03:04:05.006Z\","
    "\"user\":{\"userId\":1,\"updated_at\":\"2026-01-02T03:04:05.006Z\","
    "\"identityKey\":\"032222222222222222222222222222222222222222222222222222222222222222\","
    "\"created_at\":\"2026-01-02T03:04:05.006Z\","
    "\"activeStorage\":\"021111111111111111111111111111111111111111111111111111111111111111\"},"
    "\"sourceStorage\":{\"updated_at\":\"2026-01-02T03:04:05.006Z\",\"storageName\":\"synthetic\","
    "\"storageIdentityKey\":\"021111111111111111111111111111111111111111111111111111111111111111\","
    "\"maxOutputScript\":1024,\"dbtype\":\"SQLite\",\"created_at\":\"2026-01-02T03:04:05.006Z\",\"chain\":\"test\"},"
    "\"tables\":{\"txLabels\":[],\"txLabelMaps\":[],\"transactions\":[],\"syncStates\":[],"
    "\"provenTxs\":[],\"provenTxReqs\":[],\"outputs\":[],\"outputTags\":[],\"outputTagMaps\":[],"
    "\"outputBaskets\":[],\"commissions\":[],\"certificates\":[],\"certificateFields\":[]}}";

static const char *VEC1_BAD_DATE =
    "{\"brc\":38,\"exportedAt\":\"2026-02-30T03:04:05.006Z\",\"formatVersion\":1,"
    "\"sourceStorage\":{\"chain\":\"test\",\"created_at\":\"2026-01-02T03:04:05.006Z\","
    "\"dbtype\":\"SQLite\",\"maxOutputScript\":1024,"
    "\"storageIdentityKey\":\"021111111111111111111111111111111111111111111111111111111111111111\","
    "\"storageName\":\"synthetic\",\"updated_at\":\"2026-01-02T03:04:05.006Z\"},"
    "\"tables\":{\"certificateFields\":[],\"certificates\":[],\"commissions\":[],"
    "\"outputBaskets\":[],\"outputTagMaps\":[],\"outputTags\":[],\"outputs\":[],"
    "\"provenTxReqs\":[],\"provenTxs\":[],\"syncStates\":[],\"transactions\":[],"
    "\"txLabelMaps\":[],\"txLabels\":[]},"
    "\"title\":\"User Wallet Data Format\","
    "\"user\":{\"activeStorage\":\"021111111111111111111111111111111111111111111111111111111111111111\","
    "\"created_at\":\"2026-01-02T03:04:05.006Z\","
    "\"identityKey\":\"032222222222222222222222222222222222222222222222222222222222222222\","
    "\"updated_at\":\"2026-01-02T03:04:05.006Z\",\"userId\":1}}";

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }
    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(argv[1], NULL, 30000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t out[4096];
    size_t olen = 0;

    /* 1. validate Vector 1 */
    bendbsv_auth_field f_v1 = { (const uint8_t *)VEC1_CANON, strlen(VEC1_CANON) };
    st = bendbsv_session_wallet_data(sess, 0, &f_v1, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("validate-vec1", st);

    /* 2. canonicalize reordered Vector 1 -> exact 874-byte canonical output */
    bendbsv_auth_field f_un = { (const uint8_t *)VEC1_UNORDERED, strlen(VEC1_UNORDERED) };
    st = bendbsv_session_wallet_data(sess, 2, &f_un, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("validated-canonical-vec1", st);
    if (olen != strlen(VEC1_CANON) || memcmp(out, VEC1_CANON, olen) != 0)
        die("canonical-bytes-mismatch", BENDBSV_RUNTIME_FAILED);

    /* 3. reject calendar-impossible Feb 30 */
    bendbsv_auth_field f_bad = { (const uint8_t *)VEC1_BAD_DATE, strlen(VEC1_BAD_DATE) };
    st = bendbsv_session_wallet_data(sess, 0, &f_bad, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("reject-feb30", st);

    /* 4. reject truncated JSON */
    const char *trunc = "{\"brc\":38";
    bendbsv_auth_field f_tr = { (const uint8_t *)trunc, strlen(trunc) };
    st = bendbsv_session_wallet_data(sess, 0, &f_tr, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("reject-truncated", st);

    bendbsv_session_close(sess);
    printf("C_BRC38_OK cases=4 canon_len=%zu\n", strlen(VEC1_CANON));
    return 0;
}
