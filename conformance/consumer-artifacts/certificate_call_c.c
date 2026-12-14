#include "bendbsv.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(unsigned char c) {
    c = (unsigned char)tolower(c);
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int decode(char *arg, bendbsv_certificate_field *field) {
    const size_t len = strlen(arg);
    if (strcmp(arg, "-") == 0) {
        *field = (bendbsv_certificate_field){NULL, 0};
        return 1;
    }
    if (len == 0 || len % 2) return 0;
    uint8_t *out = malloc(len / 2);
    if (!out) return 0;
    for (size_t i = 0; i < len; i += 2) {
        const int a = hex_nibble((unsigned char)arg[i]);
        const int b = hex_nibble((unsigned char)arg[i + 1]);
        if (a < 0 || b < 0) {
            free(out);
            return 0;
        }
        out[i / 2] = (uint8_t)(a * 16 + b);
    }
    *field = (bendbsv_certificate_field){out, len / 2};
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 4 || argc > 17 || strlen(argv[2]) != 1 || argv[2][0] < '0' || argv[2][0] > '5') return 2;
    bendbsv_certificate_field fields[14] = {{0}};
    int decoded = 0;
    for (int i = 3; i < argc; ++i) {
        if (!decode(argv[i], &fields[decoded])) break;
        ++decoded;
    }
    int result = 2;
    if (decoded == argc - 3) {
        uint8_t reply[BENDBSV_MAX_REPLY_BYTES];
        size_t length = 0;
        const uint8_t op = (uint8_t)(argv[2][0] - '0');
        const bendbsv_status status = bendbsv_wallet_certificate(argv[1], op, fields, (size_t)decoded,
                                                                reply, sizeof(reply), &length);
        printf("%d:", status);
        if (status == BENDBSV_OK) {
            for (size_t i = 0; i < length; ++i) printf("%02x", reply[i]);
        }
        putchar('\n');
        result = 0;
    }
    for (int i = 0; i < decoded; ++i) free((void *)fields[i].data);
    return result;
}
