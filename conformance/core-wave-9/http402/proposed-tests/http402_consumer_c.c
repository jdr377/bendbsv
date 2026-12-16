/* Proposed N36 C lane for OP_HTTP402 (bsv-h1wa.10).
 *
 * UNRUN: OP_HTTP402 and bendbsv_http402_* do not exist yet; the consumer
 * build is coordinator-owned. Vectors come from the generated
 * http402_consumer_vectors.h (same file as the JS lane).
 *
 * Build (once the op exists):
 *   cc -O2 -I adapters/consumer http402_consumer_c.c -L <libdir> -lbendbsv -o http402_consumer_c
 *   ./http402_consumer_c <worker>
 */
#include "bendbsv.h"
#include "http402_consumer_vectors.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void report(const char *id, int ok) {
    if (ok) printf("PASS %s\n", id);
    else { printf("FAIL %s\n", id); failures++; }
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t from_hex(const char *h, uint8_t *out, size_t cap) {
    size_t n = strlen(h) / 2;
    if (n * 2 != strlen(h) || n > cap) return (size_t)-1;
    for (size_t i = 0; i < n; i++) {
        int a = hexval(h[2 * i]), b = hexval(h[2 * i + 1]);
        if (a < 0 || b < 0) return (size_t)-1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return n;
}

static int hex_eq(const uint8_t *bytes, size_t n, const char *hex) {
    if (strlen(hex) != n * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        int a = hexval(hex[2 * i]), b = hexval(hex[2 * i + 1]);
        if (a < 0 || b < 0 || bytes[i] != (uint8_t)((a << 4) | b)) return 0;
    }
    return 1;
}

#define FIELD(name) (const uint8_t *)(name), strlen(name)

int main(int argc, char **argv) {
    const char *worker = argc > 1 ? argv[1] : NULL;
    if (!worker) {
        fprintf(stderr, "usage: %s <worker>\n", argv[0]);
        return 2;
    }

    for (size_t i = 0; i < sizeof http402_preflight_vectors / sizeof http402_preflight_vectors[0]; i++) {
        const http402_preflight_vector *v = &http402_preflight_vectors[i];
        bendbsv_http402_simple_headers h = {
            FIELD(v->sats), FIELD(v->server_hex), FIELD(v->beef), FIELD(v->sender_hex),
            FIELD(v->nonce), FIELD(v->time), FIELD(v->vout),
        };
        uint8_t out[256];
        size_t out_len = 0;
        bendbsv_status st = bendbsv_http402_simple_preflight(worker, &h, out, sizeof out, &out_len);
        int ok = st == BENDBSV_OK && out_len == strlen(v->expected_decision)
            && memcmp(out, v->expected_decision, out_len) == 0;
        if (!ok) printf("  got status=%d out_len=%zu\n", (int)st, out_len);
        report(v->id, ok);
    }

    for (size_t i = 0; i < sizeof http402_p2pkh_vectors / sizeof http402_p2pkh_vectors[0]; i++) {
        const http402_p2pkh_vector *v = &http402_p2pkh_vectors[i];
        size_t raw_cap = strlen(v->rawtx_hex) / 2;
        uint8_t *raw = (uint8_t *)malloc(raw_cap ? raw_cap : 1);
        size_t raw_len = raw ? from_hex(v->rawtx_hex, raw, raw_cap) : (size_t)-1;
        bendbsv_http402_p2pkh_request req = {
            FIELD("exact"), FIELD("bsv:mainnet"), FIELD(v->amount), FIELD("BSV"),
            FIELD("1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn"), 900,
            FIELD("bsv"), FIELD("satoshi"), FIELD(v->invoice), FIELD(v->script_hex),
            FIELD("2026-12-31T23:59:59Z"), FIELD("p2pkh-rawtx"),
            NULL, 0, raw, raw_len,
        };
        uint64_t paid = 0;
        bendbsv_status st = raw_len == (size_t)-1 ? BENDBSV_BAD_ARGUMENT
            : bendbsv_http402_verify_p2pkh(worker, &req, &paid);
        int ok = st == (bendbsv_status)v->expected_status
            && (st != BENDBSV_OK || paid == v->expected_paid_sats);
        if (!ok) printf("  got status=%d paid=%llu\n", (int)st, (unsigned long long)paid);
        report(v->id, ok);
        free(raw);
    }

    for (size_t i = 0; i < sizeof http402_stage_vectors / sizeof http402_stage_vectors[0]; i++) {
        const http402_stage_vector *v = &http402_stage_vectors[i];
        uint8_t txid[32];
        size_t txid_len = from_hex(v->durable_txid_hex, txid, sizeof txid);
        if (txid_len == (size_t)-1) txid_len = 0;
        bendbsv_http402_settle_request req = {
            .profile = (uint8_t)v->profile,
            .preflight = (const uint8_t *)v->preflight, .preflight_len = strlen(v->preflight),
            .orig_method = (const uint8_t *)v->orig[0], .orig_method_len = strlen(v->orig[0]),
            .orig_url = (const uint8_t *)v->orig[1], .orig_url_len = strlen(v->orig[1]),
            .orig_body = (const uint8_t *)v->orig[2], .orig_body_len = strlen(v->orig[2]),
            .paid_method = (const uint8_t *)v->paid[0], .paid_method_len = strlen(v->paid[0]),
            .paid_url = (const uint8_t *)v->paid[1], .paid_url_len = strlen(v->paid[1]),
            .paid_body = (const uint8_t *)v->paid[2], .paid_body_len = strlen(v->paid[2]),
            .now_ms = v->now_ms,
            .time_header = (const uint8_t *)v->time, .time_header_len = strlen(v->time),
            .expires_at_ms = v->expires_at_ms,
            .chain_present = (uint8_t)v->chain_present,
            .offer_bound = (uint8_t)v->offer_bound,
            .verification = (uint8_t)v->verification,
            .paid_sats = v->paid_sats,
            .wallet = (uint8_t)v->wallet,
            .wallet_is_merge = (uint8_t)v->wallet_merge,
            .durable = (uint8_t)v->durable,
            .durable_txid = txid_len ? txid : NULL,
            .broadcast = (uint8_t)v->broadcast,
        };
        uint8_t out[1024];
        size_t out_len = 0;
        bendbsv_status st = bendbsv_http402_settle(worker, &req, out, sizeof out, &out_len);
        int ok = st == BENDBSV_OK && hex_eq(out, out_len, v->expected_wire_hex);
        if (!ok) printf("  got status=%d out_len=%zu\n", (int)st, out_len);
        report(v->id, ok);
    }

    printf(failures == 0 ? "RESULT ok\n" : "RESULT fail\n");
    return failures == 0 ? 0 : 1;
}
