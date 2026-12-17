/* Sweep 14 Part B, independent C caller: one corpus case per invocation
 * through the built C consumer entrypoints (op 60 unsee / op 63 prune /
 * op 64 deep-resurrect). The Python driver encodes RCV1 inputs itself
 * (from the wire spec in adapters/consumer/wallet_bridge.bend) and decodes
 * the reply state itself, so expected fields stay independent of the
 * implementation under test.
 *
 * Usage:
 *   export_caller <wallet-worker> unsee  <state_hex> <index> <outpoint_hex>
 *   export_caller <wallet-worker> prune  <state_hex> <stale_csv> <funded_csv> <ingestion>
 *   export_caller <wallet-worker> deep   <state_hex> <index> <funded01> <ingestion>
 * Prints: STATUS <bendbsv_status int>
 *         OUT_HEX <unwrapped next-state hex>   (only when STATUS == 0)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bendbsv.h"

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (s[2 * n] && s[2 * n + 1] && n < cap) {
        int hi = hexval(s[2 * n]), lo = hexval(s[2 * n + 1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)(hi * 16 + lo);
    }
    return n;
}
static void print_hex(const uint8_t *p, size_t n) {
    printf("OUT_HEX ");
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
/* reply payload is enc_blob(state): u16le len + bytes, exact-end */
static int unwrap(const uint8_t *out, size_t len, const uint8_t **state, size_t *slen) {
    if (len < 2) return 0;
    size_t n = out[0] | ((size_t)out[1] << 8);
    if (len != 2 + n) return 0;
    *state = out + 2;
    *slen = n;
    return 1;
}
/* flags csv like "1,0,0" -> bytes; returns count or -1 */
static int parse_flags(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    if (!*s) return 0;
    for (;;) {
        if (n >= cap) return -1;
        if (s[0] == '0' && (s[1] == ',' || s[1] == '\0')) out[n++] = 0;
        else if (s[0] == '1' && (s[1] == ',' || s[1] == '\0')) out[n++] = 1;
        else return -1;
        if (s[1] == '\0') break;
        s += 2;
    }
    return (int)n;
}

int main(int argc, char **argv) {
    static uint8_t state[65536], op_bytes[65536], out[65536];
    const size_t out_cap = 64512; /* BENDBSV_MAX_DATA_BYTES */
    static uint8_t stale[4096], funded[4096];
    if (argc < 4) { fprintf(stderr, "usage\n"); return 2; }
    const char *worker = argv[1];
    const char *op = argv[2];
    size_t state_len = unhex(argv[3], state, sizeof state);
    size_t olen = 0;
    bendbsv_status st;
    const uint8_t *next = NULL;
    size_t next_len = 0;

    if (strcmp(op, "unsee") == 0) {
        if (argc != 6) return 2;
        size_t op_len = unhex(argv[5], op_bytes, sizeof op_bytes);
        uint64_t index = strtoull(argv[4], NULL, 10);
        st = bendbsv_wallet_receive_unsee(worker, state, state_len, index,
                                          op_bytes, op_len, out, out_cap, &olen);
    } else if (strcmp(op, "prune") == 0) {
        if (argc != 7) return 2;
        int sn = parse_flags(argv[4], stale, sizeof stale);
        int fn = parse_flags(argv[5], funded, sizeof funded);
        if (sn < 0 || fn < 0) return 2;
        uint8_t ingestion = (uint8_t)strtoul(argv[6], NULL, 10);
        st = bendbsv_wallet_receive_prune(worker, state, state_len, stale, (size_t)sn,
                                          funded, (size_t)fn, ingestion,
                                          out, out_cap, &olen);
    } else if (strcmp(op, "deep") == 0) {
        if (argc != 7) return 2;
        uint64_t index = strtoull(argv[4], NULL, 10);
        int funded_flag = atoi(argv[5]);
        uint8_t ingestion = (uint8_t)strtoul(argv[6], NULL, 10);
        st = bendbsv_wallet_receive_deep_resurrect(worker, state, state_len, index,
                                                   funded_flag, ingestion,
                                                   out, out_cap, &olen);
    } else {
        return 2;
    }
    printf("STATUS %d\n", (int)st);
    if (st == BENDBSV_OK && unwrap(out, olen, &next, &next_len)) print_hex(next, next_len);
    return 0;
}
