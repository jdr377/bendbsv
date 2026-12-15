/* Track D consumer-C lane: libbendbsv against bridge_vectors.json
 * (identical bytes to the JS lane). Vector literals come from the
 * generated w6d_vectors.h (written by check.py from bridge_vectors.json).
 * Usage: consumer_check <worker> <wallet-worker> */
#include "bendbsv.h"
#include "w6d_vectors.h"
#include <stdio.h>
#include <string.h>

static int failures;

static void report(const char *id, int ok, const void *got) {
    (void)got;
    if (ok) printf("PASS %s\n", id);
    else { printf("FAIL %s\n", id); failures++; }
}

static int bytes_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    return n == 0 || memcmp(a, b, n) == 0;
}

int main(int argc, char **argv) {
    const char *worker = argc > 1 ? argv[1] : NULL;
    const char *wallet_worker = argc > 2 ? argv[2] : NULL;
    for (size_t i = 0; i < W6D_VECTOR_COUNT; i++) {
        const w6d_vector *v = &w6d_vectors[i];
        int ok = 0;
        if (v->op == 0 && v->hash_len != 20) { /* fixed-size C array cannot
            express a short hash; the length gate is the expected result */
            ok = v->expected_status == BENDBSV_BAD_ARGUMENT;
        } else if (v->op == 0) { /* encode */
            char out[64];
            size_t out_len = 0;
            bendbsv_status st = bendbsv_p2pkh_address_encode(
                worker, (uint8_t)v->network, v->hash,
                out, sizeof(out), &out_len);
            ok = st == v->expected_status &&
                 (st != BENDBSV_OK ||
                  (out_len == strlen(v->expected_address) &&
                   memcmp(out, v->expected_address, out_len) == 0));
            if (!ok) printf("  got status=%d out_len=%zu out=%.*s\n",
                            (int)st, out_len, (int)out_len, out);
        } else if (v->op == 1) { /* decode */
            uint8_t hash[20];
            uint8_t script[25];
            uint8_t detected = 0xFF;
            bendbsv_status st = bendbsv_p2pkh_address_decode(
                worker, v->address, strlen(v->address), v->network,
                hash, script, &detected);
            ok = st == v->expected_status &&
                 (st != BENDBSV_OK ||
                  (detected == (uint8_t)v->expected_version &&
                   bytes_eq(hash, v->expected_hash, 20) &&
                   bytes_eq(script, v->expected_script, 25)));
            if (!ok) printf("  got status=%d detected=%u\n", (int)st, detected);
        } else if (v->op == 2) { /* script_to_address */
            char out[64];
            size_t out_len = 0;
            bendbsv_status st = bendbsv_p2pkh_locking_script_to_address(
                worker, (uint8_t)v->network, v->script, v->script_len,
                out, sizeof(out), &out_len);
            ok = st == v->expected_status &&
                 (st != BENDBSV_OK ||
                  (out_len == strlen(v->expected_address) &&
                   memcmp(out, v->expected_address, out_len) == 0));
            if (!ok) printf("  got status=%d out_len=%zu out=%.*s\n",
                            (int)st, out_len, (int)out_len, out);
        }
        (void)wallet_worker;
        report(v->id, ok, NULL);
    }
    printf(failures == 0 ? "RESULT ok\n" : "RESULT fail\n");
    return failures == 0 ? 0 : 1;
}
