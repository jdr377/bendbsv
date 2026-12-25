#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: consumer_brc97 <worker> <wallet_worker>\n");
        return 2;
    }
    const char *wallet_worker = argv[2];
    int cases = 0;
    uint8_t out[512];
    size_t out_len = 0;
    uint8_t meta_env[1] = {13};
    uint8_t meta_cp[1] = {14};

    /* 1. Proof-Type 0 with empty payload -> OK, tag=0 */
    uint8_t env0[1] = {0};
    bendbsv_auth_field f1[1] = {{env0, 1}};
    bendbsv_status st = bendbsv_brc69_linkage(wallet_worker, meta_env, 1, f1, 1, out, sizeof(out), &out_len);
    if (st != BENDBSV_OK || out_len != 1 || out[0] != 0) die("brc97-env-zero-ok", st);
    cases++;

    /* 2. Empty envelope -> rejected */
    f1[0] = (bendbsv_auth_field){env0, 0};
    st = bendbsv_brc69_linkage(wallet_worker, meta_env, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-env-empty-accepted", st);
    cases++;

    /* 3. Proof-Type 0 with non-empty payload -> rejected */
    uint8_t env0_bad[2] = {0, 0xaa};
    f1[0] = (bendbsv_auth_field){env0_bad, 2};
    st = bendbsv_brc69_linkage(wallet_worker, meta_env, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-env-zero-nonempty-accepted", st);
    cases++;

    /* 4. Reserved Proof-Type 1 -> unsupported */
    uint8_t env1[1] = {1};
    f1[0] = (bendbsv_auth_field){env1, 1};
    st = bendbsv_brc69_linkage(wallet_worker, meta_env, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-env-type1-accepted", st);
    cases++;

    /* 5. Reserved Proof-Type 255 with payload -> unsupported */
    uint8_t env255[3] = {255, 0x01, 0x02};
    f1[0] = (bendbsv_auth_field){env255, 3};
    st = bendbsv_brc69_linkage(wallet_worker, meta_env, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-env-type255-accepted", st);
    cases++;

    /* 6. Counterparty proof minimal 67B (R(33) || S'(33) || z(1B=0x05)) -> OK, padded to 32B */
    uint8_t cp67[67];
    memset(cp67, 0x11, 66);
    cp67[0] = 0x02;
    cp67[33] = 0x03;
    cp67[66] = 0x05;
    f1[0] = (bendbsv_auth_field){cp67, 67};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st != BENDBSV_OK || out_len != 33 + 33 + 32 + 1 + 1 || out[97] != 0x05 || out[99] != 0x05)
        die("brc97-cp-min-67b", st);
    cases++;

    /* 7. Counterparty proof full 98B -> OK */
    uint8_t cp98[98];
    memset(cp98, 0x22, 98);
    cp98[0] = 0x02;
    cp98[33] = 0x03;
    cp98[66] = 0x00;
    f1[0] = (bendbsv_auth_field){cp98, 98};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st != BENDBSV_OK || out_len != 33 + 33 + 32 + 1 + 32) die("brc97-cp-full-98b", st);
    cases++;

    /* 8. Counterparty proof 66B (missing z) -> rejected */
    f1[0] = (bendbsv_auth_field){cp67, 66};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-cp-66b-accepted", st);
    cases++;

    /* 9. Counterparty proof 99B (33B z) -> rejected */
    uint8_t cp99[99];
    memcpy(cp99, cp98, 98);
    cp99[98] = 0x01;
    f1[0] = (bendbsv_auth_field){cp99, 99};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-cp-99b-accepted", st);
    cases++;

    /* 10. Counterparty proof bad uncompressed R prefix 0x04 -> rejected */
    uint8_t cp_bad_r[67];
    memcpy(cp_bad_r, cp67, 67);
    cp_bad_r[0] = 0x04;
    f1[0] = (bendbsv_auth_field){cp_bad_r, 67};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-cp-bad-r-accepted", st);
    cases++;

    /* 11. Counterparty proof zero scalar z = 0x00 -> rejected */
    uint8_t cp_zero_z[67];
    memcpy(cp_zero_z, cp67, 67);
    cp_zero_z[66] = 0x00;
    f1[0] = (bendbsv_auth_field){cp_zero_z, 67};
    st = bendbsv_brc69_linkage(wallet_worker, meta_cp, 1, f1, 1, out, sizeof(out), &out_len);
    if (st == BENDBSV_OK) die("brc97-cp-zero-z-accepted", st);
    cases++;

    printf("C_BRC97_OK cases=%d\n", cases);
    return 0;
}
