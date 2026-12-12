#include "bendbsv.h"
#include <stdio.h>

static const struct {
    const char *id;
    size_t count;
    bendbsv_color_field fields[15];
} cases[] = {
#include "color-cases.h"
};

int main(int argc, char **argv) {
    bendbsv_session *session = NULL;
    if (argc != 3 || bendbsv_session_open(argv[1], argv[2], 0, &session) != BENDBSV_OK) return 1;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        uint8_t out[1024];
        size_t n = 0;
        bendbsv_status st = i == 0
            ? bendbsv_wallet_color207(argv[2], cases[i].fields, cases[i].count, out, sizeof out, &n)
            : bendbsv_session_wallet_color207(session, cases[i].fields, cases[i].count, out, sizeof out, &n);
        printf("%s %d", cases[i].id, (int)st);
        if (st == BENDBSV_OK) {
            printf(" ");
            for (size_t j = 0; j < n; ++j) printf("%02x", out[j]);
        }
        printf("\n");
    }
    bendbsv_session_close(session);
    return 0;
}
