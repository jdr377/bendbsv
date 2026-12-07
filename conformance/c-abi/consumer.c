#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bendbsv.h"

static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int run_case(const char *hex) {
    size_t length = strlen(hex);
    if (length % 2 != 0) return 1;
    uint8_t *raw = malloc(length / 2 + 1);
    if (raw == NULL) return 1;
    for (size_t i = 0; i < length / 2; ++i) {
        int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(raw);
            return 1;
        }
        raw[i] = (uint8_t)(16 * hi + lo);
    }
    uint8_t txid[32], amount[8];
    int32_t status = BENDBSV_RUNTIME_ERROR;
    for (unsigned pass = 0; pass < 32; ++pass) {
        memset(txid, 0xa5, sizeof txid);
        memset(amount, 0xa5, sizeof amount);
        status = bendbsv_inspect_raw_tx(raw, length / 2, txid, amount);
        if (status != BENDBSV_OK) {
            for (size_t i = 0; i < sizeof txid; ++i)
                if (txid[i] != 0xa5) return free(raw), 1;
            for (size_t i = 0; i < sizeof amount; ++i)
                if (amount[i] != 0xa5) return free(raw), 1;
        }
    }
    free(raw);
    printf("%d", status);
    if (status == BENDBSV_OK) {
        putchar(':');
        for (size_t i = 0; i < sizeof txid; ++i) printf("%02x", txid[i]);
        putchar(':');
        for (size_t i = 0; i < sizeof amount; ++i) printf("%02x", amount[i]);
    }
    putchar('\n');
    return 0;
}

int main(int argc, char **argv) {
    uint8_t txid[32], amount[8], byte = 0;
    if (bendbsv_inspect_raw_tx(NULL, 1, txid, amount) != BENDBSV_BAD_ARGUMENT ||
        bendbsv_inspect_raw_tx(&byte, BENDBSV_ABI_MAX_RAW + 1u, txid, amount) != BENDBSV_TOO_LONG)
        return 1;
    for (int i = 1; i < argc; ++i)
        if (run_case(argv[i]) != 0) return 1;
    return 0;
}
