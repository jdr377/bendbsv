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

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }
    const char *worker = argv[1];
    bendbsv_session *sess = NULL;
    bendbsv_status st = bendbsv_session_open(worker, NULL, 30000, &sess);
    if (st != BENDBSV_OK || !sess) die("session_open", st);

    /* Published BRC-140 (3, 5) shares */
    const char *s0 = "45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43";
    const char *s1 = "7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43";
    const char *s2 = "9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43";

    uint8_t out[64];
    size_t olen = 0;

    /* 1. info valid */
    bendbsv_auth_field info_ok[2] = { sfield("Alpha Vault"), sfield("email-otp") };
    st = bendbsv_session_vault154(sess, 0, info_ok, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("info-ok", st);

    /* 2. info circular sole auth refused */
    bendbsv_auth_field info_circ[2] = { sfield("Bad Vault"), sfield("brc140-sig") };
    st = bendbsv_session_vault154(sess, 0, info_circ, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("info-circular", st);

    /* 3. info empty name rejected */
    bendbsv_auth_field info_empty[2] = { sfield(""), sfield("email-otp") };
    st = bendbsv_session_vault154(sess, 0, info_empty, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("info-empty-name", st);

    /* 4. enroll active + valid BRC-140 share */
    uint8_t lc_active = 0, lc_sunset = 1, lc_retired = 2;
    bendbsv_auth_field enr_ok[2] = { { &lc_active, 1 }, sfield(s0) };
    st = bendbsv_session_vault154(sess, 1, enr_ok, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("enroll-active-ok", st);

    /* 5. enroll sunset refused */
    bendbsv_auth_field enr_sun[2] = { { &lc_sunset, 1 }, sfield(s0) };
    st = bendbsv_session_vault154(sess, 1, enr_sun, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("enroll-sunset-refused", st);

    /* 6. enroll raw key rejected */
    bendbsv_auth_field enr_raw[2] = { { &lc_active, 1 }, sfield("0102030405060708090a0b0c0d0e0f10") };
    st = bendbsv_session_vault154(sess, 1, enr_raw, 2, out, sizeof(out), &olen);
    if (st != BENDBSV_INVALID_FORMAT) die("enroll-raw-rejected", st);

    /* 7. retrieve sunset before retireAt ok, at retireAt refused, retired refused */
    uint8_t ret_meta_sun[2] = { lc_sunset, 1 };
    uint8_t ret_meta_ret[2] = { lc_retired, 0 };
    uint8_t t_ret[8], t_before[8], t_at[8];
    put_u64_le(t_ret, 1780000000ULL);
    put_u64_le(t_before, 1779999999ULL);
    put_u64_le(t_at, 1780000000ULL);

    bendbsv_auth_field ret_ok[3] = { { ret_meta_sun, 2 }, { t_ret, 8 }, { t_before, 8 } };
    st = bendbsv_session_vault154(sess, 2, ret_ok, 3, out, sizeof(out), &olen);
    if (st != BENDBSV_OK || olen != 1 || out[0] != 1) die("retrieve-sunset-before-ok", st);

    bendbsv_auth_field ret_past[3] = { { ret_meta_sun, 2 }, { t_ret, 8 }, { t_at, 8 } };
    st = bendbsv_session_vault154(sess, 2, ret_past, 3, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("retrieve-sunset-at-refused", st);

    bendbsv_auth_field ret_dead[3] = { { ret_meta_ret, 2 }, { t_ret, 8 }, { t_before, 8 } };
    st = bendbsv_session_vault154(sess, 2, ret_dead, 3, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("retrieve-retired-refused", st);

    /* 8. deposit plan: empty ok, 3 unique ok, duplicate origin refused, overflow refused */
    uint8_t cnt0 = 0, cnt3 = 3, cnt2 = 2;
    bendbsv_auth_field plan_empty[1] = { { &cnt0, 1 } };
    st = bendbsv_session_vault154(sess, 3, plan_empty, 1, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("plan-empty-ok", st);

    bendbsv_auth_field plan_ok[7] = {
        { &cnt3, 1 },
        sfield("https://v1.example"), sfield("https://v2.example"), sfield("https://v3.example"),
        sfield(s0), sfield(s1), sfield(s2)
    };
    st = bendbsv_session_vault154(sess, 3, plan_ok, 7, out, sizeof(out), &olen);
    if (st != BENDBSV_OK) die("plan-3-unique-ok", st);

    bendbsv_auth_field plan_dup[7] = {
        { &cnt3, 1 },
        sfield("https://v1.example"), sfield("https://v1.example"), sfield("https://v3.example"),
        sfield(s0), sfield(s1), sfield(s2)
    };
    st = bendbsv_session_vault154(sess, 3, plan_dup, 7, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("plan-dup-refused", st);

    bendbsv_auth_field plan_ovf[6] = {
        { &cnt2, 1 },
        sfield("https://v1.example"), sfield("https://v2.example"),
        sfield(s0), sfield(s1), sfield(s2)
    };
    st = bendbsv_session_vault154(sess, 3, plan_ovf, 6, out, sizeof(out), &olen);
    if (st != BENDBSV_PERMISSION_DENIED) die("plan-overflow-refused", st);

    bendbsv_session_close(sess);
    printf("C_BRC154_OK cases=13\n");
    return 0;
}
