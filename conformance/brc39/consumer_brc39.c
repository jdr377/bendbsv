#include "bendbsv.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static const char *VEC1_PT =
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

static const uint8_t VEC1_KEY[32] = {
    0xbf, 0x0d, 0x24, 0x3b, 0x3a, 0xc3, 0xd6, 0x57,
    0x58, 0xc7, 0xb9, 0xe1, 0x33, 0x43, 0x19, 0x47,
    0x46, 0x3d, 0xf9, 0x31, 0xb3, 0x57, 0x4a, 0x2d,
    0xc8, 0xeb, 0x3e, 0xa7, 0x0e, 0x42, 0xbc, 0x55
};

static const uint8_t VEC1_HDR[33] = {
    0x57, 0x44, 0x41, 0x54, 0x01, 0x01, 0x26, 0x01, 0x00, 0x20, 0x20,
    0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x00, 0x01, 0x20,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static const uint8_t VEC1_TAG[16] = {
    0x7d, 0x5a, 0xd6, 0xd1, 0xfe, 0x87, 0x23, 0xed,
    0x51, 0x0d, 0xe2, 0xdc, 0x84, 0xf6, 0x9a, 0x57
};

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }
    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(argv[1], NULL, 30000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    uint8_t salt[32], nonce[32];
    for (int i = 0; i < 32; i++) { salt[i] = (uint8_t)i; nonce[i] = (uint8_t)(0x20 + i); }
    uint8_t params[10] = { 7, 0, 0, 0, 0, 0, 2, 0, 1, 1 }; /* iters=7, mem=131072, par=1, validate=1 */

    uint8_t env[2048];
    size_t env_len = 0;
    bendbsv_auth_field seal_f[5] = {
        { (const uint8_t *)VEC1_PT, strlen(VEC1_PT) },
        { VEC1_KEY, 32 },
        { salt, 32 },
        { nonce, 32 },
        { params, 10 }
    };
    st = bendbsv_session_wallet_data(sess, 5, seal_f, 5, env, sizeof(env), &env_len);
    if (st != BENDBSV_OK) die("seal-vec1", st);
    if (env_len != 987) die("seal-vec1-len", BENDBSV_RUNTIME_FAILED);
    if (memcmp(env, VEC1_HDR, 33) != 0) die("seal-vec1-hdr", BENDBSV_RUNTIME_FAILED);
    if (memcmp(env + 971, VEC1_TAG, 16) != 0) die("seal-vec1-tag", BENDBSV_RUNTIME_FAILED);

    /* Parse header */
    uint8_t parsed[256];
    size_t plen = 0;
    bendbsv_auth_field pf = { env, env_len };
    st = bendbsv_session_wallet_data(sess, 4, &pf, 1, parsed, sizeof(parsed), &plen);
    if (st != BENDBSV_OK || plen != 15 + 32 + 32) die("parse-vec1", st);
    if (parsed[0] != 1 || parsed[1] != 38 || parsed[2] != 1 || parsed[3] != 32 || parsed[4] != 32)
        die("parse-vec1-fields", BENDBSV_RUNTIME_FAILED);

    /* Open validated */
    uint8_t opened[2048];
    size_t olen = 0;
    uint8_t v1 = 1;
    bendbsv_auth_field open_f[3] = { { env, env_len }, { VEC1_KEY, 32 }, { &v1, 1 } };
    st = bendbsv_session_wallet_data(sess, 6, open_f, 3, opened, sizeof(opened), &olen);
    if (st != BENDBSV_OK || olen != 874 || memcmp(opened, VEC1_PT, 874) != 0)
        die("open-vec1", st);

    /* Tampered tag -> AUTH_FAILED */
    env[986] ^= 0x01;
    st = bendbsv_session_wallet_data(sess, 6, open_f, 3, opened, sizeof(opened), &olen);
    if (st != BENDBSV_AUTH_FAILED) die("open-tampered-tag", st);
    env[986] ^= 0x01;

    /* Hostile §11.1 iterations=15 -> RESOURCE_LIMIT pre-derivation */
    env[14] = 15;
    st = bendbsv_session_wallet_data(sess, 4, &pf, 1, parsed, sizeof(parsed), &plen);
    if (st != BENDBSV_RESOURCE_LIMIT) die("parse-hostile-iters15", st);
    env[14] = 7;

    /* Seal invalid BRC-38 with validate=1 -> INVALID_FORMAT */
    const char *bad_pt = "{}";
    bendbsv_auth_field bad_f[5] = {
        { (const uint8_t *)bad_pt, 2 }, { VEC1_KEY, 32 }, { salt, 32 }, { nonce, 32 }, { params, 10 }
    };
    st = bendbsv_session_wallet_data(sess, 5, bad_f, 5, env, sizeof(env), &env_len);
    if (st != BENDBSV_INVALID_FORMAT) die("seal-invalid-brc38", st);

    bendbsv_session_close(sess);
    printf("C_BRC39_OK cases=6 vec1_len=987\n");
    return 0;
}
