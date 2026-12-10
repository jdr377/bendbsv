#include "bendbsv.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "m4_cases.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "M4 failure at line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static void report(const char *name, const uint8_t *data, size_t len) {
    printf("%s ", name);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    puts("");
}

static size_t blob_len(const uint8_t *bytes) {
    return (size_t)bytes[0] | (size_t)bytes[1] << 8;
}

static int has_balance(bendbsv_session *session, const uint8_t *state, size_t length,
                       const uint64_t expected[2]) {
    uint64_t confirmed, pending;
    return bendbsv_session_wallet_balance_breakdown(session, state, length, NULL, 0, &confirmed, &pending)
           == BENDBSV_OK && confirmed == expected[0] && pending == expected[1];
}

static int check_reconciliation(bendbsv_session *session, const char *wallet_worker,
                                const uint8_t *reserved, size_t reserved_len,
                                const uint8_t *signed_state, size_t signed_len) {
    uint8_t confirmed[BENDBSV_MAX_REPLY_BYTES], spent[BENDBSV_MAX_REPLY_BYTES], out[BENDBSV_MAX_REPLY_BYTES];
    size_t confirmed_len, spent_len, out_len;
    bendbsv_sparse_spv_options options = {.mode = BENDBSV_ATOMIC_BEEF, .script_flags = 25,
        .script_work = 4096, .headers = headers + 1, .header_count = 1};
    CHECK(has_balance(session, fixture_state, sizeof fixture_state, balance_legacy));
    CHECK(bendbsv_wallet_observe_mined(wallet_worker, fixture_state, sizeof fixture_state,
          fixture_recentAtomic, sizeof fixture_recentAtomic, &options, confirmed, sizeof confirmed, &confirmed_len) == BENDBSV_OK);
    CHECK(confirmed[3] == 2 && has_balance(session, confirmed, confirmed_len, balance_fundingMined));
    report("funding-mined", confirmed, confirmed_len);

    options.headers = headers + 4;
    CHECK(bendbsv_session_wallet_observe_mined(session, confirmed, confirmed_len,
          fixture_externalAtomic, sizeof fixture_externalAtomic, &options, out, sizeof out, &out_len) == BENDBSV_INVALID_RECEIPT);
    options.headers = headers;
    CHECK(bendbsv_session_wallet_observe_mined(session, confirmed, confirmed_len,
          fixture_pendingAtomic, sizeof fixture_pendingAtomic, &options, out, sizeof out, &out_len) == BENDBSV_MISSING_SPEND_EVIDENCE);
    options.headers = headers + 3;
    CHECK(bendbsv_session_wallet_observe_mined(session, confirmed, confirmed_len,
          fixture_externalAtomic, sizeof fixture_externalAtomic, &options, spent, sizeof spent, &spent_len) == BENDBSV_OK);

    /* Pass persisted bytes to a fresh native worker. */
    uint64_t mined, pending;
    CHECK(bendbsv_wallet_balance_breakdown(wallet_worker, spent, spent_len, NULL, 0, &mined, &pending) == BENDBSV_OK);
    CHECK(mined == balance_externalMined[0] && pending == balance_externalMined[1]);
    report("external-mined", spent, spent_len);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, spent, spent_len, headers[3].height, headers + 1, 1,
          out, sizeof out, &out_len) == BENDBSV_MISSING_DEPENDENCY);
    const bendbsv_canonical_header fork[] = {headers[1], headers[4]};
    CHECK(bendbsv_wallet_reconcile_chain(wallet_worker, spent, spent_len, headers[4].height, fork, 2,
          out, sizeof out, &out_len) == BENDBSV_OK);
    CHECK(out_len == confirmed_len && !memcmp(out, confirmed, out_len));
    CHECK(has_balance(session, out, out_len, balance_fundingMined));
    report("spend-detached", out, out_len);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, spent, spent_len, headers[0].height, NULL, 0,
          out, sizeof out, &out_len) == BENDBSV_OK);
    CHECK(out_len == sizeof fixture_state && !memcmp(out, fixture_state, out_len));
    CHECK(has_balance(session, out, out_len, balance_bothDetached));
    report("both-detached", out, out_len);

    CHECK(bendbsv_session_wallet_observe_mined(session, reserved, reserved_len, fixture_externalAtomic,
          sizeof fixture_externalAtomic, &options, spent, sizeof spent, &spent_len) == BENDBSV_OK);
    bendbsv_spv_options sign_options = {.script_flags = 25, .script_work = 4096};
    const uint8_t ref[] = "m4";
    CHECK(bendbsv_session_wallet_sign_action(session, spent, spent_len, ref, sizeof ref - 1,
          fixture_signPayload, sizeof fixture_signPayload, &sign_options, out, sizeof out, &out_len) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, spent, spent_len, headers[4].height, headers + 4, 1,
          out, sizeof out, &out_len) == BENDBSV_OK);
    CHECK(out_len == reserved_len && !memcmp(out, reserved, out_len));
    CHECK(bendbsv_session_wallet_observe_mined(session, signed_state, signed_len, fixture_externalAtomic,
          sizeof fixture_externalAtomic, &options, spent, sizeof spent, &spent_len) == BENDBSV_OK);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, spent, spent_len, headers[4].height, headers + 4, 1,
          out, sizeof out, &out_len) == BENDBSV_OK);
    CHECK(out_len == signed_len && !memcmp(out, signed_state, out_len));
    CHECK(has_balance(session, out, out_len, balance_localSigned));
    puts("local-locks retained");
    return 0;
}

static int check_distribution(bendbsv_session *session, const char *worker) {
    const struct {
        uint8_t mode;
        const char *name;
        const bendbsv_recipient *outputs;
        size_t count;
        const uint8_t *raw;
        size_t raw_len;
        bendbsv_build_tx_result expected;
        uint32_t rate;
    } cases[] = {
        {BENDBSV_DISTRIBUTE_SWEEP, "sweep", sweep_outputs, 1, sweep_raw, sizeof sweep_raw, sweep_expected, sweep_rate},
        {BENDBSV_DISTRIBUTE_SPLIT, "split", split_outputs, 3, split_raw, sizeof split_raw, split_expected, split_rate},
        {BENDBSV_DISTRIBUTE_CONSOLIDATE, "consolidate", consolidate_outputs, 1,
         consolidate_raw, sizeof consolidate_raw, consolidate_expected, consolidate_rate},
    };
    bendbsv_funding_input wide = funding[0];
    wide.satoshis = wide_amount;
    bendbsv_build_tx_request req = {.version = 2, .dust_floor = 1};
    bendbsv_build_tx_result built;
    uint8_t out[BENDBSV_MAX_RAW_BYTES];
    size_t n = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const bool split = cases[i].mode == BENDBSV_DISTRIBUTE_SPLIT;
        req.sources = split ? &wide : funding;
        req.source_count = split ? 1 : 2;
        req.recipients = cases[i].outputs;
        req.recipient_count = cases[i].count;
        req.sat_per_kb = cases[i].rate;
        CHECK(bendbsv_session_build_distribution(session, cases[i].mode, &req, &built,
              out, sizeof out, &n) == BENDBSV_OK);
        CHECK(n == cases[i].raw_len && !memcmp(out, cases[i].raw, n));
        CHECK(built.fee == cases[i].expected.fee && built.change == 0 &&
              built.input_total == cases[i].expected.input_total && built.output_total == cases[i].expected.output_total &&
              built.signed_size == cases[i].expected.signed_size);
        report(cases[i].name, out, n);
    }

    CHECK(bendbsv_build_distribution(worker, BENDBSV_DISTRIBUTE_CONSOLIDATE, &req, &built, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n == sizeof consolidate_raw && !memcmp(out, consolidate_raw, n));
    bendbsv_funding_input duplicate[] = {funding[0], funding[0]};
    req.sources = duplicate;
    CHECK(bendbsv_session_build_distribution(session, BENDBSV_DISTRIBUTE_SWEEP, &req, &built,
          out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    req.sources = funding;
    req.source_count = 1;
    CHECK(bendbsv_session_build_distribution(session, BENDBSV_DISTRIBUTE_CONSOLIDATE, &req, &built,
          out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    req.recipients = split_outputs;
    req.recipient_count = 3;
    req.dust_floor = 2000;
    CHECK(bendbsv_session_build_distribution(session, BENDBSV_DISTRIBUTE_SPLIT, &req, &built,
          out, sizeof out, &n) == BENDBSV_INSUFFICIENT_FUNDS);
    puts("distribution-invalid-cases rejected");
    return 0;
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    const char *worker = argv[1], *wallet_worker = argv[2];
    bendbsv_session *session = NULL;
    CHECK(bendbsv_session_open(worker, wallet_worker, 0, &session) == BENDBSV_OK);
    uint8_t out[BENDBSV_MAX_REPLY_BYTES], other[BENDBSV_MAX_REPLY_BYTES];
    uint8_t merged[BENDBSV_MAX_RECEIPT_BYTES];
    size_t n = 0, n_other = 0, beef_len = 0;
    CHECK(bendbsv_tx_input_outpoints(worker, fixture_draft, sizeof fixture_draft, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n == sizeof fixture_orderedOutpoints && memcmp(out, fixture_orderedOutpoints, n) == 0);
    CHECK(bendbsv_session_tx_input_outpoints(session, fixture_draft, sizeof fixture_draft - 1, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);

    const uint8_t secret[32] = {1};
    bendbsv_recipient recipient = {10800, fixture_recipient, sizeof fixture_recipient};
    bendbsv_build_tx_request build = {.version = 2, .sat_per_kb = 100, .dust_floor = 1,
        .max_attempts = 8, .secret = secret, .secret_len = sizeof secret,
        .sources = funding, .source_count = 2, .recipients = &recipient, .recipient_count = 1};
    bendbsv_build_tx_result built;
    CHECK(bendbsv_session_build_tx(session, &build, &built, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(built.input_total == 10900 && built.output_total == 10800 && built.fee == 100);
    CHECK(bendbsv_session_tx_input_outpoints(session, out, n, other, sizeof other, &n_other) == BENDBSV_OK);
    CHECK(n_other == sizeof fixture_orderedOutpoints);
    report("selection", out, n);
    build.source_count = 1;
    CHECK(bendbsv_session_build_tx(session, &build, &built, out, sizeof out, &n) == BENDBSV_INSUFFICIENT_FUNDS);

    CHECK(bendbsv_session_beef_merge(session, fixture_oldBeef, sizeof fixture_oldBeef, fixture_recentBeef, sizeof fixture_recentBeef,
          merged, sizeof merged, &beef_len) == BENDBSV_OK);
    const uint8_t cp[9] = {0}, ref[] = "m4";
    bendbsv_sparse_spv_options options = {.script_flags = 25, .script_work = 4096,
                                         .headers = headers, .header_count = 2};
    CHECK(bendbsv_wallet_create_action_at_heights(wallet_worker, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          fixture_draft, sizeof fixture_draft, cp, sizeof cp, merged, beef_len, &options, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          fixture_draft, sizeof fixture_draft, cp, sizeof cp, merged, beef_len, &options, other, sizeof other, &n_other) == BENDBSV_OK);
    CHECK(n == n_other && !memcmp(out, other, n));
    const size_t len = blob_len(out);
    CHECK(len + 2 <= n);
    report("create", out + 2, len);

    bendbsv_spv_options sign_opts = {.script_flags = 25, .script_work = 4096};
    CHECK(bendbsv_session_wallet_sign_action(session, out + 2, len, ref, sizeof ref - 1,
          fixture_signPayload, sizeof fixture_signPayload, &sign_opts, other, sizeof other, &n_other) == BENDBSV_OK);
    CHECK(n_other >= 42 + sizeof fixture_signed && !memcmp(other, fixture_signedId, 32));
    CHECK(blob_len(other + 40) == sizeof fixture_signed && !memcmp(other + 42, fixture_signed, sizeof fixture_signed));
    report("signed", other + 42, sizeof fixture_signed);
    const uint8_t *signed_blob = other + 42 + sizeof fixture_signed;
    CHECK((size_t)(signed_blob - other) + 2 <= n_other &&
          blob_len(signed_blob) <= n_other - (size_t)(signed_blob - other) - 2);
    CHECK(check_reconciliation(session, wallet_worker, out + 2, len, signed_blob + 2, blob_len(signed_blob)) == 0);

    options.headers = headers + 1;
    options.header_count = 1;
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          fixture_draft, sizeof fixture_draft, cp, sizeof cp, merged, beef_len, &options, out, sizeof out, &n) == BENDBSV_INVALID_RECEIPT);
    const bendbsv_canonical_header replaced[] = {headers[0], headers[2]};
    options.headers = replaced;
    options.header_count = 2;
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          fixture_draft, sizeof fixture_draft, cp, sizeof cp, merged, beef_len, &options, out, sizeof out, &n) == BENDBSV_INVALID_RECEIPT);
    options.headers = headers;
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          fixture_draft, sizeof fixture_draft, cp, sizeof cp, fixture_oldBeef, sizeof fixture_oldBeef, &options, out, sizeof out, &n) == BENDBSV_INVALID_RECEIPT);
    uint8_t partial_reservations[45] = {[3] = 1};
    memcpy(partial_reservations + 5, fixture_orderedOutpoints, 36);
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state,
          ref, sizeof ref - 1, fixture_draft, sizeof fixture_draft, partial_reservations, sizeof partial_reservations,
          merged, beef_len, &options, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    puts("missing-replaced-and-overridden-evidence rejected");

    options.mode = BENDBSV_ATOMIC_BEEF;
    options.header_count = 1;
    const uint8_t empty[] = {'W','S','T',1,0,0,0,0,0,0,0,0};
    const uint8_t priv[32] = {[31] = 1};
    CHECK(bendbsv_wallet_internalize_action_at_heights(wallet_worker, empty, sizeof empty, fixture_pendingAtomic,
          sizeof fixture_pendingAtomic, priv, fixture_specs, sizeof fixture_specs, &options, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n > 34 && !memcmp(out, fixture_pendingId, 32) && blob_len(out + 32) <= n - 34);
    report("internalize", out + 34, blob_len(out + 32));
    CHECK(check_distribution(session, worker) == 0);
    bendbsv_session_close(session);
    return 0;
}
