/* Independent C caller for BRC-67 SPV Receipt & Payment verification.
 * Uses only the public libbendbsv ABI (bendbsv.h). */
#include <bendbsv.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t decode_hex(const char *hex, uint8_t *dst, size_t cap) {
    if (!strcmp(hex, "-")) return 0;
    size_t len = strlen(hex);
    if (len % 2 || len / 2 > cap) return SIZE_MAX;
    for (size_t i = 0; i < len / 2; ++i)
        if (sscanf(hex + 2 * i, "%2hhx", &dst[i]) != 1) return SIZE_MAX;
    return len / 2;
}

static uint64_t read_u64_le(const uint8_t b[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)b[i]) << (8 * i);
    return v;
}

static int parse_headers_csv(const char *csv, uint8_t hdrs[8][80], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 8) return 0;
        const char *comma = strchr(p, ',');
        size_t slen = comma ? (size_t)(comma - p) : strlen(p);
        if (slen != 160) return 0;
        for (size_t i = 0; i < 80; ++i)
            if (sscanf(p + 2 * i, "%2hhx", &hdrs[*out_count][i]) != 1) return 0;
        (*out_count)++;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

static int parse_seqs_csv(const char *csv, uint32_t seqs[16], size_t *out_count, uint8_t *exact) {
    *out_count = 0;
    *exact = 0;
    if (!strcmp(csv, "-")) return 1;
    *exact = 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 16) return 0;
        char *endp = NULL;
        unsigned long v = strtoul(p, &endp, 10);
        if (!endp || endp == p) return 0;
        seqs[(*out_count)++] = (uint32_t)v;
        if (*endp == '\0') break;
        if (*endp != ',') return 0;
        p = endp + 1;
    }
    return 1;
}

static int parse_expected_csv(const char *csv, bendbsv_recipient recs[8], uint8_t script_buf[8][256], size_t *out_count) {
    *out_count = 0;
    if (!strcmp(csv, "-")) return 1;
    const char *p = csv;
    while (*p) {
        if (*out_count >= 8) return 0;
        const char *colon = strchr(p, ':');
        if (!colon) return 0;
        const char *comma = strchr(colon + 1, ',');
        char sbuf[32];
        size_t slen = (size_t)(colon - p);
        if (slen == 0 || slen >= sizeof sbuf) return 0;
        memcpy(sbuf, p, slen);
        sbuf[slen] = '\0';
        char *endp = NULL;
        uint64_t sats = strtoull(sbuf, &endp, 10);
        if (!endp || *endp != '\0') return 0;
        size_t hlen = comma ? (size_t)(comma - (colon + 1)) : strlen(colon + 1);
        if (hlen % 2 || hlen / 2 > 256) return 0;
        for (size_t i = 0; i < hlen / 2; ++i)
            if (sscanf(colon + 1 + 2 * i, "%2hhx", &script_buf[*out_count][i]) != 1) return 0;
        recs[*out_count].satoshis = sats;
        recs[*out_count].locking_script = script_buf[*out_count];
        recs[*out_count].locking_script_len = hlen / 2;
        (*out_count)++;
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s line=%d\n", id, __LINE__); return 1; } } while (0)

int main(int argc, char **argv) {
    char id[96] = "session", kind[32], mode_str[16];
    static char pkg_hex[65536], hdrs_csv[16384], anc_hex[128], seqs_csv[256], exp_csv[4096], want_hex[128];
    static uint8_t pkg[32768];
    bendbsv_session *s = NULL;
    CHECK(argc == 3);
    CHECK(bendbsv_session_open(argv[1], argv[2], 15000, &s) == BENDBSV_OK);

    int count = 0, rcpt_ok = 0, pay_ok = 0;
    const uint8_t flags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;

    while (scanf("%95s", id) == 1) {
        uint64_t base_h = 0, anc_h = 0, min_fee = 0, fin_h = 0, fin_mtp = 0, want_fee = 0;
        unsigned has_anc = 0, has_fin = 0;
        uint32_t script_work = 0, locktime = 0;
        int status = 0;
        CHECK(scanf("%31s %15s %65535s %16383s %" SCNu64 " %u %" SCNu64 " %127s %" SCNu32 " %" SCNu64
                    " %u %" SCNu64 " %" SCNu64 " %" SCNu32 " %255s %4095s %127s %" SCNu64 " %d",
                    kind, mode_str, pkg_hex, hdrs_csv, &base_h, &has_anc, &anc_h, anc_hex,
                    &script_work, &min_fee, &has_fin, &fin_h, &fin_mtp, &locktime, seqs_csv,
                    exp_csv, want_hex, &want_fee, &status) == 19);

        size_t pkg_len = decode_hex(pkg_hex, pkg, sizeof pkg);
        CHECK(pkg_len != SIZE_MAX);
        uint8_t hdrs[8][80];
        size_t hcount = 0;
        CHECK(parse_headers_csv(hdrs_csv, hdrs, &hcount));
        uint8_t anc_id[32] = {0}, want_txid[32] = {0};
        if (has_anc) CHECK(decode_hex(anc_hex, anc_id, 32) == 32);
        if (status == BENDBSV_OK) CHECK(decode_hex(want_hex, want_txid, 32) == 32);
        uint32_t seqs[16];
        size_t scount = 0;
        uint8_t exact_seq = 0;
        CHECK(parse_seqs_csv(seqs_csv, seqs, &scount, &exact_seq));

        bendbsv_receipt_options opts = {0};
        opts.mode = !strcmp(mode_str, "atomic") ? BENDBSV_ATOMIC_BEEF : BENDBSV_BEEF;
        opts.script_flags = flags;
        opts.has_anchor = (uint8_t)has_anc;
        opts.has_finality = (uint8_t)has_fin;
        opts.exact_sequences = exact_seq;
        opts.script_work = script_work;
        opts.locktime = locktime;
        opts.base_height = base_h;
        opts.anchor_height = anc_h;
        memcpy(opts.anchor_id, anc_id, 32);
        opts.minimum_fee = min_fee;
        opts.finality_height = fin_h;
        opts.finality_mtp = fin_mtp;
        opts.headers = hcount ? hdrs : NULL;
        opts.header_count = hcount;
        opts.sequences = exact_seq ? seqs : NULL;
        opts.sequence_count = scount;

        bendbsv_result res = {0};
        if (!strcmp(kind, "receipt")) {
            bendbsv_status rc = bendbsv_session_verify_receipt(s, pkg, pkg_len, &opts, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(res.txid, want_txid, 32) == 0 && read_u64_le(res.amount_le) == want_fee);
                if (!rcpt_ok++) {
                    bendbsv_result res2 = {0};
                    CHECK(bendbsv_verify_receipt(argv[1], pkg, pkg_len, &opts, &res2) == BENDBSV_OK);
                    CHECK(memcmp(res2.txid, want_txid, 32) == 0 && read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else if (!strcmp(kind, "payment")) {
            bendbsv_recipient recs[8];
            uint8_t sbuf[8][256];
            size_t ecount = 0;
            CHECK(parse_expected_csv(exp_csv, recs, sbuf, &ecount));
            bendbsv_status rc = bendbsv_session_verify_payment(s, pkg, pkg_len, &opts, ecount ? recs : NULL, ecount, &res);
            CHECK(rc == status);
            if (rc == BENDBSV_OK) {
                CHECK(memcmp(res.txid, want_txid, 32) == 0 && read_u64_le(res.amount_le) == want_fee);
                if (!pay_ok++) {
                    bendbsv_result res2 = {0};
                    CHECK(bendbsv_verify_payment(argv[1], pkg, pkg_len, &opts, ecount ? recs : NULL, ecount, &res2) == BENDBSV_OK);
                    CHECK(memcmp(res2.txid, want_txid, 32) == 0 && read_u64_le(res2.amount_le) == want_fee);
                }
            }
        } else {
            CHECK(0);
        }
        printf("PASS %s\n", id);
        ++count;
    }

    /* C-specific oversized input resource-limit guards (> BENDBSV_MAX_RECEIPT_BYTES = 131072). */
    static uint8_t big[131073];
    bendbsv_receipt_options lim_opts = {0};
    lim_opts.mode = BENDBSV_ATOMIC_BEEF;
    lim_opts.script_flags = flags;
    lim_opts.script_work = 200;
    bendbsv_result lim_res = {0};
    strcpy(id, "c-receipt-limit");
    CHECK(bendbsv_session_verify_receipt(s, big, sizeof big, &lim_opts, &lim_res) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    uint8_t dummy_sc[1] = {0x51};
    bendbsv_recipient dummy_rec = { 1, dummy_sc, 1 };
    strcpy(id, "c-payment-limit");
    CHECK(bendbsv_session_verify_payment(s, big, sizeof big, &lim_opts, &dummy_rec, 1, &lim_res) == BENDBSV_RESOURCE_LIMIT);
    printf("PASS %s\n", id);

    bendbsv_session_close(s);
    CHECK(count > 0 && rcpt_ok > 0 && pay_ok > 0);
    return 0;
}
