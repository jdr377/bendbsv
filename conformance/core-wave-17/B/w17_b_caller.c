/* Sweep 15 lane B, independent C caller: one corpus case per invocation
 * through the built C consumer entrypoints (op 59 allocate / op 65 recover).
 * The Python driver encodes RCV1 inputs itself (wire spec:
 * adapters/consumer/wallet_bridge.bend) and decodes the raw reply itself, so
 * expected fields stay independent of the implementation under test.
 *
 * Usage:
 *   b_caller <wallet-worker> alloc   <state_hex>
 *   b_caller <wallet-worker> recover <state_hex> <force01> <counter> <count>
 * Prints: STATUS <bendbsv_status int>
 *         RAW_HEX <raw reply payload hex>   (always, when the call returns)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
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
    printf("RAW_HEX ");
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    static uint8_t state[65536], out[65536];
    const size_t out_cap = 64512; /* BENDBSV_MAX_DATA_BYTES */
    if (argc < 4) { fprintf(stderr, "usage\n"); return 2; }
    const char *worker = argv[1];
    const char *op = argv[2];
    size_t state_len = unhex(argv[3], state, sizeof state);
    size_t olen = 0;
    bendbsv_status st;
    if (strcmp(op, "alloc") == 0) {
        if (argc != 4) return 2;
        st = bendbsv_wallet_receive_allocate(worker, state, state_len, out, out_cap, &olen);
    } else if (strcmp(op, "recover") == 0) {
        if (argc != 7) return 2;
        int force = atoi(argv[4]);
        uint64_t counter = strtoull(argv[5], NULL, 10);
        uint32_t count = (uint32_t)strtoul(argv[6], NULL, 10);
        st = bendbsv_wallet_receive_recover(worker, state, state_len, force,
                                            counter, count, out, out_cap, &olen);
    } else {
        return 2;
    }
    printf("STATUS %d\n", (int)st);
    if (st == BENDBSV_OK) print_hex(out, olen);
    return 0;
}
