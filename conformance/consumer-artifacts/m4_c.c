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

static size_t append_blob(uint8_t *to, size_t offset, const uint8_t *data, size_t len) {
    to[offset] = (uint8_t)(len & 255);
    to[offset + 1] = (uint8_t)(len >> 8);
    memcpy(to + offset + 2, data, len);
    return offset + 2 + len;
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

static void write_u64(uint8_t out[8], uint64_t value) {
    for (size_t i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static int check_nosend(bendbsv_session *session, const char *wallet_worker) {
    uint8_t now[8], height[8], amount[8], floor[8], zero[8] = {0};
    const uint8_t rate[4] = {0xe8, 3, 0, 0}, opts[] = {0, 0, 25, 0, 16};
    uint8_t accepted[] = {1};
    write_u64(now, 100);
    write_u64(height, headers[1].height);
    write_u64(amount, nosend_amount);
    write_u64(floor, 1);
    uint8_t out[BENDBSV_MAX_REPLY_BYTES], sealed[BENDBSV_MAX_REPLY_BYTES], observed[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0, seal_len = 0, observed_len = 0;
    #define NS_FIELD(bytes) {bytes, sizeof bytes}
    bendbsv_nosend_field quote[] = {NS_FIELD(amount), NS_FIELD(rate), NS_FIELD(floor),
        NS_FIELD(nosend_recipientScript), NS_FIELD(nosend_reclaimScript), {nosend_label, sizeof nosend_label - 1},
        NS_FIELD(now), NS_FIELD(height)};
    CHECK(bendbsv_wallet_nosend(wallet_worker, BENDBSV_NOSEND_QUOTE, quote, 8, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n == 16 && out[0] == 0x70 && out[1] == 0x17 && !memcmp(out + 8, amount, 8));
    const uint8_t never[] = "p nosend expiry never";
    quote[5] = (bendbsv_nosend_field){never, sizeof never - 1};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_QUOTE, quote, 8, out, sizeof out, &n) == BENDBSV_UNSUPPORTED);
    bendbsv_nosend_field seal[] = {
        NS_FIELD(fixture_state), {nosend_label, sizeof nosend_label - 1}, NS_FIELD(now), NS_FIELD(height), NS_FIELD(accepted),
        NS_FIELD(nosend_anchor), NS_FIELD(nosend_anchorScript), NS_FIELD(nosend_root), NS_FIELD(nosend_reclaim),
        NS_FIELD(amount), NS_FIELD(rate), NS_FIELD(floor), NS_FIELD(nosend_recipientScript), NS_FIELD(nosend_reclaimScript),
        NS_FIELD(fixture_recentBeef), NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
        NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
    };
    accepted[0] = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SEAL, seal, 22, out, sizeof out, &n) == BENDBSV_MISSING_DEPENDENCY);
    accepted[0] = 1;
    seal[8] = (bendbsv_nosend_field)NS_FIELD(nosend_root);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SEAL, seal, 22, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
    seal[8] = (bendbsv_nosend_field)NS_FIELD(nosend_reclaim);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SEAL, seal, 22, sealed, sizeof sealed, &seal_len) == BENDBSV_OK);
    CHECK(seal_len > 5 && sealed[0] == 0);
    const size_t state_len = blob_len(sealed + 1);
    const uint8_t *state = sealed + 3, *record = state + state_len + 2;
    CHECK(state_len + 5 <= seal_len);
    const size_t record_len = blob_len(state + state_len);
    CHECK(record_len > 13 && state_len + record_len + 5 == seal_len && record[5] == 110);
    report("protected-sealed", record, record_len);
    report("protected-state", state, state_len);
    uint8_t net[] = {0};
    bendbsv_nosend_field lifecycle[] = {{state, state_len}, {record, record_len}, NS_FIELD(net), {NULL, 0}, {NULL, 0}};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_LIFECYCLE_MESSAGE, lifecycle, 5, out, sizeof out, &n) == BENDBSV_OK &&
          n == sizeof lifecycle_message && memcmp(out, lifecycle_message, n) == 0);
    lifecycle[3] = (bendbsv_nosend_field)NS_FIELD(lifecycle_signer);
    lifecycle[4] = (bendbsv_nosend_field)NS_FIELD(lifecycle_signature);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_LIFECYCLE_MESSAGE, lifecycle, 5, out, sizeof out, &n) == BENDBSV_OK &&
          n == sizeof lifecycle_message && memcmp(out, lifecycle_message, n) == 0);
    report("protected-lifecycle", out, n);
    net[0] = 1;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_LIFECYCLE_MESSAGE, lifecycle, 5, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    net[0] = 0;
    lifecycle[0] = (bendbsv_nosend_field)NS_FIELD(fixture_state);
    lifecycle[3] = (bendbsv_nosend_field){NULL, 0};
    lifecycle[4] = (bendbsv_nosend_field){NULL, 0};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_LIFECYCLE_MESSAGE, lifecycle, 5, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    const uint8_t old_ref[] = "legacy-bypass", create_payload[9] = {0};
    const bendbsv_spv_options old_spv = {.script_flags = 25, .script_work = 4096};
    CHECK(bendbsv_session_wallet_create_action(session, state, state_len, old_ref, sizeof old_ref - 1,
          nosend_root, sizeof nosend_root, create_payload, sizeof create_payload, NULL, 0, &old_spv, out, sizeof out, &n)
          == BENDBSV_OUTPOINT_NOT_SPENDABLE);

    uint8_t observation[] = {0, 1};
    bendbsv_nosend_field tick[] = {{state, state_len}, {record, record_len}, NS_FIELD(now), NS_FIELD(height), NS_FIELD(observation)};
    write_u64(now, 109);
    {
        uint8_t consent[] = {0}, wrong_id[32] = {0};
        bendbsv_nosend_field begin[] = {{state, state_len}, {record, record_len}, NS_FIELD(now), NS_FIELD(height),
            NS_FIELD(nosend_root_id), NS_FIELD(consent)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, begin, 6, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
        consent[0] = 1;
        begin[4].bytes = wrong_id;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, begin, 6, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
        begin[4].bytes = nosend_root_id;
        write_u64(now, 110);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, begin, 6, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
        write_u64(now, 109);
        uint8_t publishing[BENDBSV_MAX_REPLY_BYTES];
        size_t publishing_len = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, begin, 6,
              publishing, sizeof publishing, &publishing_len) == BENDBSV_OK && publishing_len == seal_len);
        const uint8_t *publication = publishing + state_len + 5;
        CHECK(publication[3] == 6);
        begin[0].bytes = publishing + 3;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, begin, 6, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
        tick[0].bytes = publishing + 3;
        tick[1].bytes = publication;
        write_u64(now, 110);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK &&
              n == publishing_len && out[0] == 0 && memcmp(out, publishing, n) == 0);
        report("protected-publishing", publication, record_len);
        report("protected-publication-fence", publishing + 3, state_len);
        observation[1] = 3;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, observed, sizeof observed, &observed_len) == BENDBSV_OK &&
              observed_len == publishing_len && observed[state_len + 8] == 1);
        observation[1] = 2;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK &&
              n == publishing_len && out[state_len + 8] == 2);
        report("protected-publication-rejected", observed + state_len + 5, record_len);
        report("protected-publication-accepted", out + state_len + 5, record_len);
        observation[1] = 1;
        tick[0].bytes = observed + 3;
        tick[1].bytes = observed + state_len + 5;
        uint8_t after[BENDBSV_MAX_REPLY_BYTES];
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, after, sizeof after, &n) == BENDBSV_OK && after[0] == 1);
        tick[0].bytes = out + 3;
        tick[1].bytes = out + state_len + 5;
        write_u64(now, 111);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, after, sizeof after, &n) == BENDBSV_OK && after[0] == 0);
        tick[0].bytes = state;
        tick[1].bytes = record;
        write_u64(now, 109);
    }
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
    observation[1] = 0;
    write_u64(now, 110);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, observed, sizeof observed, &observed_len) == BENDBSV_OK && observed[0] == 0);
    CHECK(observed_len == seal_len);
    tick[1].bytes = observed + state_len + 5;
    observation[1] = 1;
    write_u64(now, 109);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK && out[0] == 1);
    report("protected-revoking", out + state_len + 5, record_len);
    observation[1] = 2;
    tick[1].bytes = record;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
    uint8_t accepted_record[BENDBSV_MAX_DATA_BYTES];
    CHECK(record_len <= sizeof accepted_record);
    memcpy(accepted_record, out + state_len + 5, record_len);
    tick[1].bytes = accepted_record;
    observation[1] = 1;
    write_u64(now, 110);
    uint8_t check[BENDBSV_MAX_REPLY_BYTES];
    size_t check_len = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, check, sizeof check, &check_len) == BENDBSV_OK && check[0] == 0);
    tick[1].bytes = observed + state_len + 5;

    bendbsv_sparse_spv_options mined = {.mode = BENDBSV_ATOMIC_BEEF, .script_flags = 25, .script_work = 4096,
        .headers = &nosend_reclaimHeader, .header_count = 1};
    CHECK(bendbsv_session_wallet_observe_mined(session, state, state_len, nosend_reclaimAtomic, sizeof nosend_reclaimAtomic,
          &mined, check, sizeof check, &check_len) == BENDBSV_OK);
    tick[0] = (bendbsv_nosend_field){check, check_len};
    observation[1] = 0;
    write_u64(now, 111);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK && out[0] == 3);
    CHECK(n > 5 && blob_len(out + 1) + 5 <= n);
    const size_t reclaimed_len = blob_len(out + 1);
    const uint64_t won_balance[] = {nosend_amount, 4900};
    CHECK(has_balance(session, out + 3, reclaimed_len, won_balance));
    report("protected-reclaimed", out + 3, reclaimed_len);
    tick[1].bytes = accepted_record;
    uint8_t competing[BENDBSV_MAX_REPLY_BYTES];
    size_t competing_len = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, competing, sizeof competing,
          &competing_len) == BENDBSV_OK && competing[0] == 3);
    CHECK(competing_len == n);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, out + 3, reclaimed_len, nosend_reclaimHeader.height,
          &nosend_reclaimReplacement, 1, check, sizeof check, &check_len) == BENDBSV_OK);
    const uint64_t detached_balance[] = {0, 4900};
    CHECK(has_balance(session, check, check_len, detached_balance));
    report("protected-reclaim-detached", check, check_len);
    tick[0] = (bendbsv_nosend_field){check, check_len};
    tick[1].bytes = out + reclaimed_len + 5;
    observation[1] = 1;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, observed, sizeof observed, &observed_len) == BENDBSV_OK && observed[0] == 1);
    tick[1].bytes = competing + reclaimed_len + 5;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, observed, sizeof observed, &observed_len) == BENDBSV_OK && observed[0] == 0);
    puts("protected-acceptance-sticky");

    {
        uint8_t roots[BENDBSV_MAX_DATA_BYTES] = {1}, children[1024] = {2}, requested[35] = {1, 32};
        CHECK(record_len + 3 <= sizeof roots);
        roots[1] = (uint8_t)(record_len & 255);
        roots[2] = (uint8_t)(record_len >> 8);
        memcpy(roots + 3, record, record_len);
        children[1] = (uint8_t)sizeof batch_child;
        memcpy(children + 3, batch_child, sizeof batch_child);
        const size_t next = 3 + sizeof batch_child;
        children[next] = (uint8_t)sizeof batch_grandchild;
        memcpy(children + next + 2, batch_grandchild, sizeof batch_grandchild);
        memcpy(requested + 3, batch_grandchildId, 32);
        bendbsv_nosend_field plan[] = {{state, state_len}, {roots, record_len + 3},
            {children, next + 2 + sizeof batch_grandchild}, NS_FIELD(requested), NS_FIELD(batch_beef),
            NS_FIELD(now), NS_FIELD(height), NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
            NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header)};
        write_u64(now, 109);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_OK &&
              n == 206 && blob_len(out) == 3);
        // Preparation and completion use the same unsigned draft and chain evidence.
        {
            uint8_t result[1024], no_children[] = {0}, bad_commitment[32] = {0};
            size_t len = 0;
            bendbsv_nosend_field signing[] = {
                {state, state_len}, {roots, record_len + 3}, NS_FIELD(no_children), NS_FIELD(batch_childDraft),
                NS_FIELD(nosend_recipientScript), {NULL, 0}, {NULL, 0}, NS_FIELD(batch_childBeef),
                NS_FIELD(now), NS_FIELD(height), NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
            };
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_OK);
            CHECK(len == 105 && !memcmp(result, batch_childCommitment, 32) &&
                  blob_len(result + 32) == 0 && blob_len(result + 34) == 1 &&
                  blob_len(result + 44) == sizeof nosend_recipientScript &&
                  !memcmp(result + 46, nosend_recipientScript, sizeof nosend_recipientScript) &&
                  blob_len(result + 71) == 1 && !memcmp(result + 73, nosend_root_id, 32));
            report("protected-signable-child", result, 32);
            signing[5] = (bendbsv_nosend_field)NS_FIELD(bad_commitment);
            signing[6] = (bendbsv_nosend_field)NS_FIELD(batch_childSpends);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_INVALID_FORMAT);
            signing[5] = (bendbsv_nosend_field)NS_FIELD(batch_childCommitment);
            write_u64(now, 110);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_INVALID_TRANSITION);
            write_u64(now, 109);
            signing[4] = (bendbsv_nosend_field)NS_FIELD(nosend_reclaimScript);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
            signing[4] = (bendbsv_nosend_field)NS_FIELD(nosend_recipientScript);
            uint8_t bad_payload[sizeof batch_childSpends];
            memcpy(bad_payload, batch_childSpends, sizeof bad_payload);
            bad_payload[0] = 0;
            signing[6] = (bendbsv_nosend_field)NS_FIELD(bad_payload);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_BAD_ARGUMENT);
            signing[6] = (bendbsv_nosend_field)NS_FIELD(batch_childSpends);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 17, result, sizeof result, &len) == BENDBSV_OK);
            CHECK(len == 105 + sizeof batch_child && blob_len(result + 32) == sizeof batch_child &&
                  !memcmp(result + 34, batch_child, sizeof batch_child));
            report("protected-signed-child", result + 34, sizeof batch_child);
        }
        {
            uint8_t point[39] = {1}, evidence[149] = {1}, pair[72], clean[1] = {0};
            uint8_t tip[8], color_block[8], txs[768] = {1}, ids[35] = {1, 32};
            write_u64(tip, color_header.height);
            write_u64(color_block, color_header.height);
            const size_t point_len = append_blob(point, 1, color_point, sizeof color_point);
            bendbsv_nosend_field describe[] = {{point, point_len}, NS_FIELD(color_beef)};
            uint8_t result[1024], expected_desc[80];
            size_t len;
            memcpy(pair, color_point, 36);
            memcpy(pair + 36, color_point, 36);
            memcpy(expected_desc, pair, sizeof pair);
            write_u64(expected_desc + 72, 9);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_DESCRIBE_TOKENS, describe, 2,
                  result, sizeof result, &len) == BENDBSV_OK && len == sizeof expected_desc &&
                  !memcmp(result, expected_desc, sizeof expected_desc));
            report("protected-token-source", result, len);
            const size_t one = append_blob(evidence, 1, pair, sizeof pair);
            bendbsv_nosend_field signing[] = {
                {state, state_len}, {roots, record_len + 3}, NS_FIELD(clean), NS_FIELD(color_draft),
                NS_FIELD(nosend_recipientScript), {NULL, 0}, {NULL, 0}, NS_FIELD(color_beef),
                NS_FIELD(now), NS_FIELD(tip), NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                {evidence, one}, NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                NS_FIELD(color_block), NS_FIELD(color_header.id), NS_FIELD(color_header.header),
            };
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_OK && !memcmp(result, color_commitment, 32) && !blob_len(result + 32));
            report("protected-token-signable", result, 32);
            signing[14] = (bendbsv_nosend_field)NS_FIELD(clean);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_INVALID_FORMAT);
            signing[14] = (bendbsv_nosend_field){evidence, one};
            evidence[39] ^= 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_INVALID_FORMAT);
            evidence[39] ^= 1;
            const bendbsv_nosend_field invalid[] = {NS_FIELD(color_overDraft), NS_FIELD(color_burnDraft), NS_FIELD(color_carrierDraft)};
            for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
                signing[3] = invalid[i];
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                      == BENDBSV_INVALID_FORMAT);
            }
            signing[3] = (bendbsv_nosend_field)NS_FIELD(color_draft);
            signing[1] = (bendbsv_nosend_field)NS_FIELD(clean);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_INVALID_FORMAT);
            signing[1] = (bendbsv_nosend_field){roots, record_len + 3};
            signing[5] = (bendbsv_nosend_field)NS_FIELD(color_commitment);
            signing[6] = (bendbsv_nosend_field)NS_FIELD(color_spends);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_OK && blob_len(result + 32) == sizeof color_signed && !memcmp(result + 34, color_signed, sizeof color_signed));
            report("protected-token-signed", result + 34, sizeof color_signed);
            const size_t txs_len = append_blob(txs, 1, color_signed, sizeof color_signed);
            memcpy(ids + 3, color_signedId, 32);
            bendbsv_nosend_field publication[] = {
                {state, state_len}, {roots, record_len + 3}, {txs, txs_len}, NS_FIELD(ids), NS_FIELD(color_beef),
                NS_FIELD(now), NS_FIELD(tip), NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                {evidence, one}, NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                NS_FIELD(color_block), NS_FIELD(color_header.id), NS_FIELD(color_header.header),
            };
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, publication, 18, result, sizeof result, &len)
                  == BENDBSV_OK && blob_len(result) == 2 && !memcmp(result + 72, color_signedId, 32));
            report("protected-token-publication", result + 72, 32);
            signing[2] = (bendbsv_nosend_field){txs, txs_len};
            signing[3] = (bendbsv_nosend_field)NS_FIELD(color_nextDraft);
            signing[5] = (bendbsv_nosend_field){NULL, 0};
            signing[6] = (bendbsv_nosend_field){NULL, 0};
            signing[7] = (bendbsv_nosend_field)NS_FIELD(color_nextBeef);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_INVALID_FORMAT);
            memcpy(pair, color_signedId, 32);
            evidence[0] = 2;
            const size_t two = append_blob(evidence, one, pair, sizeof pair);
            signing[14].len = two;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_CHILD, signing, 21, result, sizeof result, &len)
                  == BENDBSV_OK && !blob_len(result + 32));
            report("protected-token-successor", result, 32);
        }
        const uint8_t *ids[] = {nosend_root_id, batch_childId, batch_grandchildId};
        for (size_t i = 0; i < 3; ++i) {
            const uint8_t *row = out + 2 + i * 68;
            CHECK(blob_len(row) == 66 && memcmp(row + 2, ids[i], 32) == 0 &&
                  blob_len(row + 34) == 1 && memcmp(row + 36, nosend_root_id, 32) == 0);
            report("protected-batch-member", row + 2, 32);
        }
        {
            const size_t domain_len = sizeof "BRC177-LIFECYCLE-V1\n" - 1;
            uint8_t carrier[2048] = {1}, net[] = {0}, mode[] = {0, 0, 0}, deadline[8];
            uint8_t parents[256] = {1}, extension[256] = {1}, missing[] = {0};
            write_u64(deadline, 110);
            size_t cursor = 3;
            cursor = append_blob(carrier, cursor, nosend_root, sizeof nosend_root);
            cursor = append_blob(carrier, cursor, nosend_root_id, sizeof nosend_root_id);
            cursor = append_blob(carrier, cursor, nosend_anchor, sizeof nosend_anchor);
            const size_t accepted_offset = cursor + 4;
            cursor = append_blob(carrier, cursor, mode, sizeof mode);
            cursor = append_blob(carrier, cursor, deadline, sizeof deadline);
            const size_t statement_len = sizeof lifecycle_message - domain_len;
            const size_t statement_end = cursor + 2 + statement_len;
            cursor = append_blob(carrier, cursor, lifecycle_message + domain_len, statement_len);
            cursor = append_blob(carrier, cursor, lifecycle_signer, sizeof lifecycle_signer);
            cursor = append_blob(carrier, cursor, lifecycle_signature, sizeof lifecycle_signature);
            const size_t trust_offset = cursor + 2;
            cursor = append_blob(carrier, cursor, lifecycle_signer, sizeof lifecycle_signer);
            const size_t carrier_len = cursor - 3;
            carrier[1] = (uint8_t)(carrier_len & 255);
            carrier[2] = (uint8_t)(carrier_len >> 8);
            const size_t parent_len = append_blob(parents, 1, batch_child, sizeof batch_child);
            const size_t extension_len = append_blob(extension, 1, batch_grandchild, sizeof batch_grandchild);
            bendbsv_nosend_field delivery[] = {NS_FIELD(net), {carrier, cursor}, {parents, parent_len},
                {extension, extension_len}, NS_FIELD(requested), NS_FIELD(batch_beef), NS_FIELD(now), NS_FIELD(height),
                NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header)};
            uint8_t verified[256];
            size_t verified_len;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, verified, sizeof verified, &verified_len) == BENDBSV_OK &&
                  verified_len == n && memcmp(verified, out, n) == 0);
            for (size_t i = 0; i < 3; ++i) report("protected-delivery-member", ids[i], 32);
            {
                bendbsv_nosend_field signing[] = {
                    NS_FIELD(fixture_state), NS_FIELD(missing), NS_FIELD(missing), NS_FIELD(batch_childDraft),
                    NS_FIELD(nosend_recipientScript), {NULL, 0}, {NULL, 0}, NS_FIELD(batch_childBeef),
                    NS_FIELD(now), NS_FIELD(height), NS_FIELD(net), {carrier, cursor}, NS_FIELD(missing),
                    NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                    NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                };
                uint8_t signed_result[512];
                size_t signed_len;
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 20,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK && signed_len == 105 &&
                      !memcmp(signed_result, batch_childCommitment, 32) && !blob_len(signed_result + 32) &&
                      !memcmp(signed_result + 73, nosend_root_id, 32));
                report("protected-foreign-signable-child", signed_result, 32);
                signing[5] = (bendbsv_nosend_field)NS_FIELD(batch_childCommitment);
                signing[6] = (bendbsv_nosend_field)NS_FIELD(batch_childSpends);
                write_u64(now, 110);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 20,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_INVALID_TRANSITION);
                carrier[accepted_offset] = 1;
                carrier[statement_end - 2] ^= 1;
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 20,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_INVALID_FORMAT);
                carrier[statement_end - 2] ^= 1;
                memset(carrier + trust_offset, 0, 33);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 20,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_INVALID_FORMAT);
                memcpy(carrier + trust_offset, lifecycle_signer, 33);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 20,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK &&
                      blob_len(signed_result + 32) == sizeof batch_child &&
                      !memcmp(signed_result + 34, batch_child, sizeof batch_child));
                report("protected-foreign-signed-child", signed_result + 34, sizeof batch_child);
                carrier[accepted_offset] = 0;
                write_u64(now, 109);
            }
            {
                uint8_t tokens[75] = {1, 72}, tip[8], encoded[768] = {1}, token_id[35] = {1, 32};
                uint8_t signed_result[1024];
                size_t signed_len;
                write_u64(tip, color_header.height);
                memcpy(tokens + 3, color_point, 36);
                memcpy(tokens + 39, color_point, 36);
                memcpy(token_id + 3, color_signedId, 32);
                bendbsv_nosend_field signing[] = {
                    NS_FIELD(fixture_state), NS_FIELD(missing), NS_FIELD(missing), NS_FIELD(color_draft),
                    NS_FIELD(nosend_recipientScript), NS_FIELD(color_commitment), NS_FIELD(color_spends), NS_FIELD(color_beef),
                    NS_FIELD(now), NS_FIELD(tip), NS_FIELD(net), {carrier, cursor}, NS_FIELD(missing),
                    NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(tokens),
                    NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                    NS_FIELD(tip), NS_FIELD(color_header.id), NS_FIELD(color_header.header),
                };
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 24,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK &&
                      blob_len(signed_result + 32) == sizeof color_signed && !memcmp(signed_result + 34, color_signed, sizeof color_signed));
                const size_t encoded_len = append_blob(encoded, 1, color_signed, sizeof color_signed);
                bendbsv_nosend_field send[] = {
                    NS_FIELD(net), {carrier, cursor}, NS_FIELD(missing), {encoded, encoded_len}, NS_FIELD(token_id),
                    NS_FIELD(color_beef), NS_FIELD(now), NS_FIELD(tip),
                    NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(tokens),
                    NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                    NS_FIELD(tip), NS_FIELD(color_header.id), NS_FIELD(color_header.header),
                };
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, send, 19,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK &&
                      blob_len(signed_result) == 2 && !memcmp(signed_result + 72, color_signedId, 32));
                report("protected-token-delivery", signed_result + 72, 32);
            }
            write_u64(now, 110);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
            carrier[accepted_offset] = 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_OK &&
                  n == verified_len && memcmp(out, verified, n) == 0);
            carrier[accepted_offset] = 0;
            write_u64(now, 109);
            delivery[2] = (bendbsv_nosend_field)NS_FIELD(missing);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            delivery[2] = (bendbsv_nosend_field){parents, parent_len};
            memcpy(requested + 3, batch_childId, 32);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            memcpy(requested + 3, nosend_root_id, 32);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            memcpy(requested + 3, batch_grandchildId, 32);
            net[0] = 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            net[0] = 0;
            memcpy(carrier + cursor, carrier + 1, cursor - 1);
            carrier[0] = 2;
            delivery[1].len = cursor * 2 - 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            delivery[1].len = cursor;
            carrier[0] = 1;
            memset(carrier + trust_offset, 0, 33);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            memcpy(carrier + trust_offset, lifecycle_signer, 33);
            carrier[statement_end - 2] ^= 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
            carrier[statement_end - 2] ^= 1;
            delivery[5] = (bendbsv_nosend_field)NS_FIELD(fixture_recentBeef);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_DELIVERY, delivery, 15, out, sizeof out, &n) != BENDBSV_OK);

            uint8_t local_now[8], local_height[8], parent_height[8], local_amount[8], tip_height[8], local_accepted[] = {1};
            write_u64(local_now, 109);
            write_u64(local_height, headers[1].height);
            write_u64(parent_height, headers[0].height);
            write_u64(tip_height, headers[1].height);
            write_u64(local_amount, join_amount);
            bendbsv_nosend_field seal_local[] = {
                NS_FIELD(join_state), {join_label, sizeof join_label - 1}, NS_FIELD(local_now), NS_FIELD(local_height), NS_FIELD(local_accepted),
                NS_FIELD(join_anchor), NS_FIELD(join_anchorScript), NS_FIELD(join_root), NS_FIELD(join_reclaim), NS_FIELD(local_amount),
                NS_FIELD(rate), NS_FIELD(floor), NS_FIELD(join_recipientScript), NS_FIELD(join_reclaimScript), NS_FIELD(mixed_callerBeef),
                NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(parent_height), NS_FIELD(headers[0].id), NS_FIELD(headers[0].header),
            };
            uint8_t local[BENDBSV_MAX_REPLY_BYTES], local_roots[1024] = {1}, signed_child[512] = {1}, joined_ids[35] = {1, 32};
            size_t local_len;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SEAL, seal_local, 22, local, sizeof local, &local_len) == BENDBSV_OK);
            const size_t local_state_len = blob_len(local + 1);
            const size_t local_record_len = blob_len(local + 3 + local_state_len);
            const size_t local_roots_len = append_blob(local_roots, 1, local + local_state_len + 5, local_record_len);
            const size_t child_len = append_blob(signed_child, 1, join_child, sizeof join_child);
            memcpy(joined_ids + 3, join_childId, 32);
            bendbsv_nosend_field join[] = {NS_FIELD(net), {carrier, cursor}, NS_FIELD(missing), {signed_child, child_len},
                NS_FIELD(joined_ids), NS_FIELD(join_beef), NS_FIELD(local_now), NS_FIELD(local_height),
                {local + 3, local_state_len}, {local_roots, local_roots_len}, NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                NS_FIELD(parent_height), NS_FIELD(headers[0].id), NS_FIELD(headers[0].header),
                NS_FIELD(tip_height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header)};
            uint8_t joined_expected[256];
            size_t joined_len;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, joined_expected, sizeof joined_expected, &joined_len) == BENDBSV_OK &&
                  joined_len == 238 && blob_len(joined_expected) == 3);
            const uint8_t *foreign_row = joined_expected + 2, *local_row = foreign_row + 68, *child_row = local_row + 68;
            CHECK(memcmp(foreign_row + 2, nosend_root_id, 32) == 0 && memcmp(local_row + 2, join_rootId, 32) == 0 &&
                  memcmp(child_row + 2, join_childId, 32) == 0 && blob_len(child_row + 34) == 2 &&
                  memcmp(child_row + 36, join_rootId, 32) == 0 && memcmp(child_row + 68, nosend_root_id, 32) == 0);
            const uint8_t *joined_rows[] = {foreign_row, local_row, child_row};
            for (size_t i = 0; i < 3; ++i) {
                const uint8_t *row = joined_rows[i];
                report("protected-delivery-joined", row + 2, 32);
                for (size_t j = 0; j < blob_len(row + 34); ++j) report("protected-delivery-inherited", row + 36 + j * 32, 32);
            }
            {
                bendbsv_nosend_field signing[] = {
                    {local + 3, local_state_len}, {local_roots, local_roots_len}, NS_FIELD(missing), NS_FIELD(join_childDraft),
                    NS_FIELD(nosend_recipientScript), {NULL, 0}, {NULL, 0}, NS_FIELD(join_beef),
                    NS_FIELD(local_now), NS_FIELD(local_height), NS_FIELD(net), {carrier, cursor}, NS_FIELD(missing),
                    NS_FIELD(opts), NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
                    NS_FIELD(parent_height), NS_FIELD(headers[0].id), NS_FIELD(headers[0].header),
                    NS_FIELD(tip_height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
                };
                uint8_t signed_result[512], duplicate[sizeof join_childSpends];
                size_t signed_len;
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 23,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK && signed_len == 172 &&
                      !memcmp(signed_result, join_childCommitment, 32) && !blob_len(signed_result + 32) &&
                      blob_len(signed_result + 34) == 2 && blob_len(signed_result + 106) == 2 &&
                      !memcmp(signed_result + 108, join_rootId, 32) && !memcmp(signed_result + 140, nosend_root_id, 32));
                report("protected-joined-signable-child", signed_result, 32);
                signing[5] = (bendbsv_nosend_field)NS_FIELD(join_childCommitment);
                signing[6] = (bendbsv_nosend_field)NS_FIELD(join_childSpends);
                write_u64(local_height, join_height_deadline);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 23,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_INVALID_TRANSITION);
                write_u64(local_height, headers[1].height);
                memcpy(duplicate, join_childSpends, sizeof duplicate);
                duplicate[10 + blob_len(duplicate + 7)] = 0;
                signing[6] = (bendbsv_nosend_field)NS_FIELD(duplicate);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 23,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_INVALID_FORMAT);
                signing[6] = (bendbsv_nosend_field)NS_FIELD(join_childSpends);
                CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SIGN_DELIVERY_CHILD, signing, 23,
                      signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK &&
                      blob_len(signed_result + 32) == sizeof join_child &&
                      !memcmp(signed_result + 34, join_child, sizeof join_child));
                report("protected-joined-signed-child", signed_result + 34, sizeof join_child);
            }
            write_u64(local_now, 110);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
            carrier[accepted_offset] = 1;
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_OK &&
                  n == joined_len && memcmp(out, joined_expected, n) == 0);
            carrier[accepted_offset] = 0;
            write_u64(local_now, 109);
            write_u64(local_height, join_height_deadline);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
            uint8_t accept_local[] = {0, 2}, local_next[BENDBSV_MAX_REPLY_BYTES];
            size_t local_next_len;
            bendbsv_nosend_field local_tick[] = {{local + 3, local_state_len}, {local_roots + 3, local_record_len},
                NS_FIELD(local_now), NS_FIELD(local_height), NS_FIELD(accept_local)};
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, local_tick, 5, local_next, sizeof local_next, &local_next_len) == BENDBSV_OK);
            const size_t advanced_state_len = blob_len(local_next + 1);
            join[8] = (bendbsv_nosend_field){local_next + 3, advanced_state_len};
            append_blob(local_roots, 1, local_next + advanced_state_len + 5, local_record_len);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_OK &&
                  n == joined_len && memcmp(out, joined_expected, n) == 0);
            join[8] = (bendbsv_nosend_field)NS_FIELD(join_state);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
            write_u64(local_height, headers[1].height);
            join[8] = (bendbsv_nosend_field){state, state_len};
            join[9].len = append_blob(local_roots, 1, record, record_len);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
            join[8] = (bendbsv_nosend_field){local + 3, local_state_len};
            join[9].len = append_blob(local_roots, 1, local + local_state_len + 5, local_record_len);
            memcpy(joined_ids + 3, nosend_root_id, 32);
            CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_JOIN_DELIVERY, join, 20, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        }
        write_u64(now, 110);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
        memcpy(roots + 3, accepted_record, record_len);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_OK);
        memcpy(roots + 3, record, record_len);
        write_u64(now, 109);
        children[1] = (uint8_t)sizeof batch_grandchild;
        memcpy(children + 3, batch_grandchild, sizeof batch_grandchild);
        size_t second = 3 + sizeof batch_grandchild;
        children[second] = (uint8_t)sizeof batch_child;
        children[second + 1] = 0;
        memcpy(children + second + 2, batch_child, sizeof batch_child);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        children[1] = (uint8_t)sizeof batch_child;
        memcpy(children + 3, batch_child, sizeof batch_child);
        children[next] = (uint8_t)sizeof batch_sibling;
        children[next + 1] = 0;
        memcpy(children + next + 2, batch_sibling, sizeof batch_sibling);
        plan[2].len = next + 2 + sizeof batch_sibling;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        children[next] = (uint8_t)sizeof batch_grandchild;
        memcpy(children + next + 2, batch_grandchild, sizeof batch_grandchild);
        plan[2].len = next + 2 + sizeof batch_grandchild;
        memset(requested + 3, 0, 32);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        memcpy(requested + 3, batch_grandchildId, 32);
        plan[4] = (bendbsv_nosend_field)NS_FIELD(fixture_recentBeef);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PLAN_BATCH, plan, 14, out, sizeof out, &n) != BENDBSV_OK);
    }

    seal[7] = (bendbsv_nosend_field)NS_FIELD(nosend_draft);
    write_u64(now, 100);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PREPARE, seal, 22,
          sealed, sizeof sealed, &seal_len) == BENDBSV_OK);
    const size_t prepared_len = blob_len(sealed + 1);
    const size_t prepared_record_len = blob_len(sealed + 3 + prepared_len);
    const uint8_t *prepared = sealed + 3, *prepared_record = prepared + prepared_len + 2;
    CHECK(prepared_record_len + prepared_len + 5 == seal_len && prepared_record[3] == 3);
    lifecycle[0] = (bendbsv_nosend_field){prepared, prepared_len};
    lifecycle[1] = (bendbsv_nosend_field){prepared_record, prepared_record_len};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_LIFECYCLE_MESSAGE, lifecycle, 5, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
    report("protected-prepared", prepared_record, prepared_record_len);
    report("protected-prepared-state", prepared, prepared_len);
    seal[7] = (bendbsv_nosend_field)NS_FIELD(nosend_root);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PREPARE, seal, 22,
          out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);

    bendbsv_nosend_field complete[] = {
        {prepared, prepared_len}, {prepared_record, prepared_record_len}, NS_FIELD(now), NS_FIELD(height),
        NS_FIELD(nosend_unlock), NS_FIELD(fixture_recentBeef), NS_FIELD(opts),
        NS_FIELD(zero), NS_FIELD(zero), NS_FIELD(zero),
        NS_FIELD(height), NS_FIELD(headers[1].id), NS_FIELD(headers[1].header),
    };
    write_u64(now, 109);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_CAN_SIGN, complete, 4, out, sizeof out, &n) == BENDBSV_OK && n == 0);
    write_u64(now, 110);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE, complete, 13, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
    write_u64(now, 109);
    complete[4] = (bendbsv_nosend_field)NS_FIELD(nosend_weakUnlock);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE, complete, 13, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
    complete[4] = (bendbsv_nosend_field)NS_FIELD(nosend_unlock);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE, complete, 10, out, sizeof out, &n) == BENDBSV_INVALID_RECEIPT);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE, complete, 13, check, sizeof check, &check_len) == BENDBSV_OK);
    const size_t completed_len = blob_len(check + 1);
    CHECK(completed_len + 5 <= check_len && check[completed_len + 8] == 0);
    complete[0] = (bendbsv_nosend_field){check + 3, completed_len};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_CAN_SIGN, complete, 4, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
    tick[0] = complete[0];
    tick[1] = complete[1];
    write_u64(now, 110);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
    report("protected-completed", check + 3, completed_len);

    tick[0] = (bendbsv_nosend_field){prepared, prepared_len};
    observation[1] = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5,
          observed, sizeof observed, &observed_len) == BENDBSV_OK && observed[0] == 0);
    const size_t cancelling_len = blob_len(observed + 1);
    complete[0] = (bendbsv_nosend_field){observed + 3, cancelling_len};
    write_u64(now, 109);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_CAN_SIGN, complete, 4, out, sizeof out, &n) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
    tick[0] = complete[0];
    tick[1] = (bendbsv_nosend_field){observed + cancelling_len + 5, blob_len(observed + cancelling_len + 3)};
    observation[1] = 1;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, out, sizeof out, &n) == BENDBSV_OK && out[0] == 5);
    const size_t released_len = blob_len(out + 1);
    CHECK(released_len == sizeof fixture_state && !memcmp(out + 3, fixture_state, released_len));
    report("protected-unreleased-expired", out + released_len + 5, blob_len(out + released_len + 3));
    tick[0] = (bendbsv_nosend_field){out + 3, released_len};
    tick[1] = (bendbsv_nosend_field){out + released_len + 5, blob_len(out + released_len + 3)};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, check, sizeof check, &check_len) == BENDBSV_OK && check[0] == 0);

    {
        uint8_t merged[BENDBSV_MAX_REPLY_BYTES], active[BENDBSV_MAX_REPLY_BYTES], pending[BENDBSV_MAX_REPLY_BYTES];
        size_t merged_len, active_len, pending_len;
        uint8_t flag[] = {0}, permission[] = {1};
        const bendbsv_nosend_field released_record = tick[1];
        const bendbsv_nosend_field released_state = tick[0];
        bendbsv_nosend_field sync[] = {{prepared, prepared_len}, {prepared_record, prepared_record_len},
            released_state, released_record, NS_FIELD(flag)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, merged, sizeof merged, &merged_len) == BENDBSV_OK);
        CHECK(merged[0] == 0 && blob_len(merged + 1) == cancelling_len && memcmp(merged + 3, observed + 3, cancelling_len) == 0);
        const size_t synced_cancel_len = blob_len(merged + cancelling_len + 3);
        CHECK(merged[cancelling_len + 8] == 4 && synced_cancel_len + cancelling_len + 5 == merged_len);
        report("protected-sync-cancellation", merged + cancelling_len + 5, synced_cancel_len);

        complete[0] = (bendbsv_nosend_field){prepared, prepared_len};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE, complete, 13, active, sizeof active, &active_len) == BENDBSV_OK);
        const size_t active_state_len = blob_len(active + 1);
        const bendbsv_nosend_field active_state = {active + 3, active_state_len};
        const bendbsv_nosend_field active_record = {active + active_state_len + 5, blob_len(active + active_state_len + 3)};
        sync[0] = released_state;
        sync[1] = released_record;
        sync[2] = active_state;
        sync[3] = active_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, merged, sizeof merged, &merged_len) == BENDBSV_OK);
        CHECK(merged[0] == 0 && blob_len(merged + 1) == active_state_len && merged[active_state_len + 8] == 1);
        report("protected-sync-exposure", merged + active_state_len + 5, blob_len(merged + active_state_len + 3));
        report("protected-sync-reserved", merged + 3, active_state_len);
        sync[0] = (bendbsv_nosend_field){merged + 3, active_state_len};
        sync[1] = (bendbsv_nosend_field){merged + active_state_len + 5, blob_len(merged + active_state_len + 3)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK &&
              check_len == merged_len && memcmp(check, merged, merged_len) == 0);
        const bendbsv_nosend_field revoking_state = sync[0], revoking_record = sync[1];

        bendbsv_nosend_field start[] = {active_state, active_record, NS_FIELD(now), NS_FIELD(height),
            NS_FIELD(nosend_root_id), NS_FIELD(permission)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_BEGIN_PUBLICATION, start, 6, pending, sizeof pending, &pending_len) == BENDBSV_OK);
        const size_t pending_state_len = blob_len(pending + 1);
        const bendbsv_nosend_field pending_state = {pending + 3, pending_state_len};
        const bendbsv_nosend_field pending_record = {pending + pending_state_len + 5, blob_len(pending + pending_state_len + 3)};
        sync[2] = pending_state;
        sync[3] = pending_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK &&
              check_len == pending_len && check[0] == 1 && memcmp(check + 1, pending + 1, pending_len - 1) == 0);
        report("protected-sync-inflight", check + pending_state_len + 5, pending_record.len);
        sync[0] = pending_state;
        sync[1] = pending_record;
        sync[2] = revoking_state;
        sync[3] = revoking_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK && check[0] == 1);
        sync[2] = active_state;
        sync[3] = (bendbsv_nosend_field){accepted_record, record_len};
        flag[0] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK &&
              check[0] == 0 && check[active_state_len + 8] == 2);
        flag[0] = 0;

        sync[0] = released_state;
        sync[1] = (bendbsv_nosend_field){NULL, 0};
        sync[2] = active_state;
        sync[3] = active_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK &&
              check_len == active_len && check[0] == 0 && memcmp(check + active_state_len + 5, active_record.bytes, active_record.len) == 0);
        sync[2] = released_state;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OUTPOINT_NOT_SPENDABLE);

        const uint8_t empty_state[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
        sync[0] = (bendbsv_nosend_field)NS_FIELD(empty_state);
        sync[2] = (bendbsv_nosend_field){prepared, prepared_len};
        sync[3] = (bendbsv_nosend_field){prepared_record, prepared_record_len};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OUTPOINT_NOT_SPENDABLE);
        sync[2] = active_state;
        sync[3] = active_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK);
        const uint64_t no_credit[] = {0, 0};
        CHECK(has_balance(session, check + 3, blob_len(check + 1), no_credit));
        report("protected-sync-shadow", check + 3, blob_len(check + 1));

        // A different activation time seals the same signed bytes with another deadline.
        seal[7] = (bendbsv_nosend_field)NS_FIELD(nosend_root);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_SEAL, seal, 22, observed, sizeof observed, &observed_len) == BENDBSV_OK);
        const size_t conflict_state_len = blob_len(observed + 1);
        sync[0] = active_state;
        sync[1] = active_record;
        sync[2] = (bendbsv_nosend_field){observed + 3, conflict_state_len};
        sync[3] = (bendbsv_nosend_field){observed + conflict_state_len + 5, blob_len(observed + conflict_state_len + 3)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_INVALID_FORMAT);

        CHECK(bendbsv_session_wallet_observe_mined(session, revoking_state.bytes, revoking_state.len, nosend_reclaimAtomic,
              sizeof nosend_reclaimAtomic, &mined, check, sizeof check, &check_len) == BENDBSV_OK);
        tick[0] = (bendbsv_nosend_field){check, check_len};
        tick[1] = revoking_record;
        observation[1] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, tick, 5, observed, sizeof observed, &observed_len) == BENDBSV_OK && observed[0] == 3);
        const size_t mine_state_len = blob_len(observed + 1);
        const bendbsv_nosend_field mined_state = {observed + 3, mine_state_len};
        const bendbsv_nosend_field mined_record = {observed + mine_state_len + 5, blob_len(observed + mine_state_len + 3)};
        sync[2] = mined_state;
        sync[3] = mined_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK);
        const uint64_t anchor_held[] = {0, 4900};
        CHECK(has_balance(session, check + 3, blob_len(check + 1), anchor_held));
        sync[0] = mined_state;
        sync[1] = mined_record;
        sync[2] = active_state;
        sync[3] = active_record;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE, sync, 5, check, sizeof check, &check_len) == BENDBSV_OK &&
              blob_len(check + 1) == mine_state_len && memcmp(check + 3, mined_state.bytes, mine_state_len) == 0);
        report("protected-sync-local-proof", check + 3, mine_state_len);

        uint8_t left[25], right[25], joined[25];
        const char expected[] = "0123411211222223123441244";
        for (size_t i = 0; i < sizeof left; ++i) {
            left[i] = (uint8_t)(i / 5);
            right[i] = (uint8_t)(i % 5);
        }
        bendbsv_nosend_field intent[] = {NS_FIELD(batch_grandchildId), NS_FIELD(left), NS_FIELD(batch_grandchildId), NS_FIELD(right)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, joined, sizeof joined, &n) == BENDBSV_OK && n == sizeof joined);
        char codes[26] = {0};
        for (size_t i = 0; i < sizeof joined; ++i) codes[i] = (char)('0' + joined[i]);
        CHECK(strcmp(codes, expected) == 0);
        intent[1].bytes = right;
        intent[3].bytes = left;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_OK &&
              n == sizeof joined && memcmp(out, joined, n) == 0);
        intent[1].bytes = joined;
        intent[3].bytes = joined;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_OK &&
              n == sizeof joined && memcmp(out, joined, n) == 0);
        intent[1] = (bendbsv_nosend_field){NULL, 0};
        intent[3].bytes = right;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_OK &&
              n == sizeof right && memcmp(out, right, n) == 0);
        intent[1] = (bendbsv_nosend_field)NS_FIELD(left);
        intent[2].bytes = batch_childId;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        intent[2].bytes = batch_grandchildId;
        intent[3].len = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_INVALID_FORMAT);
        right[0] = 5;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_MERGE_INTENT, intent, 4, out, sizeof out, &n) == BENDBSV_BAD_ARGUMENT);
        printf("protected-sync-intent %s\n", codes);
    }

    {
        uint8_t ticket[32], retry[32], command[2] = {0, 0};
        uint8_t root[68], held[68], winner[68], only[68], reclaim[68], rejected[68];
        size_t root_len, held_len, winner_len, only_len, reclaim_len, rejected_len;
        memset(ticket, 17, sizeof ticket);
        memset(retry, 42, sizeof retry);
        bendbsv_nosend_field claim[] = {{NULL, 0}, NS_FIELD(nosend_root_id), NS_FIELD(ticket), NS_FIELD(command)};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, root, sizeof root, &root_len) == BENDBSV_OK && root[0] == 1);
        claim[0] = (bendbsv_nosend_field){root + 1, root_len - 1};
        claim[2].bytes = retry;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = batch_childId;
        command[1] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, held, sizeof held, &held_len) == BENDBSV_OK &&
              held_len == 68 && held[0] == 0 && held[3] == 1 && memcmp(held + 36, ticket, 32) == 0);
        claim[0] = (bendbsv_nosend_field){held + 1, held_len - 1};
        claim[1].bytes = nosend_root_id;
        command[0] = 2;
        command[1] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_INVALID_TRANSITION);
        claim[2].bytes = ticket;
        command[0] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, winner, sizeof winner, &winner_len) == BENDBSV_OK);
        claim[0] = (bendbsv_nosend_field){winner + 1, winner_len - 1};
        claim[1].bytes = batch_childId;
        command[0] = 0;
        command[1] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[0] = (bendbsv_nosend_field){held + 1, held_len - 1};
        claim[1].bytes = nosend_root_id;
        command[0] = 2;
        command[1] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, only, sizeof only, &only_len) == BENDBSV_OK && only_len == 2 && only[1] == 2);
        claim[0] = (bendbsv_nosend_field){only + 1, only_len - 1};
        claim[2].bytes = retry;
        command[0] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = batch_childId;
        command[1] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, reclaim, sizeof reclaim, &reclaim_len) == BENDBSV_OK && reclaim[0] == 1);
        claim[0] = (bendbsv_nosend_field){reclaim + 1, reclaim_len - 1};
        command[0] = 2;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, rejected, sizeof rejected, &rejected_len) == BENDBSV_OK);
        claim[0] = (bendbsv_nosend_field){rejected + 1, rejected_len - 1};
        claim[1].bytes = nosend_root_id;
        claim[2].bytes = ticket;
        command[0] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = batch_childId;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 1);
        claim[0] = (bendbsv_nosend_field){NULL, 0};
        command[1] = 2;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, reclaim, sizeof reclaim, &reclaim_len) == BENDBSV_OK && reclaim[0] == 1);
        claim[0] = (bendbsv_nosend_field){reclaim + 1, reclaim_len - 1};
        claim[2].bytes = retry;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = nosend_root_id;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        report("protected-publisher-fence", held + 1, held_len - 1);
        report("protected-publisher-reclaim", rejected + 1, rejected_len - 1);

        uint8_t accepted_reclaim[68], mined_reclaim[74], detach_retry[68], detach[74] = {3, 1};
        size_t accepted_reclaim_len, mined_reclaim_len, detach_retry_len;
        CHECK(reclaim_len == 68);
        claim[0] = (bendbsv_nosend_field){only + 1, only_len - 1};
        claim[1].bytes = batch_childId;
        claim[2].bytes = retry;
        command[0] = 0;
        command[1] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, reclaim, sizeof reclaim, &reclaim_len) == BENDBSV_OK && reclaim[0] == 1);
        claim[0] = (bendbsv_nosend_field){reclaim + 1, reclaim_len - 1};
        command[0] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, accepted_reclaim, sizeof accepted_reclaim, &accepted_reclaim_len) == BENDBSV_OK);
        claim[0] = (bendbsv_nosend_field){accepted_reclaim + 1, accepted_reclaim_len - 1};
        claim[2].bytes = ticket;
        claim[3] = (bendbsv_nosend_field){detach, 42};
        write_u64(detach + 2, nosend_reclaimHeader.height);
        memcpy(detach + 10, nosend_reclaimHeader.id, 32);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, mined_reclaim, sizeof mined_reclaim, &mined_reclaim_len) == BENDBSV_OK && mined_reclaim_len == 74);
        claim[0] = (bendbsv_nosend_field){mined_reclaim + 1, mined_reclaim_len - 1};
        claim[3].len = sizeof detach;
        detach[0] = 4;
        memcpy(detach + 42, nosend_reclaimHeader.id, 32);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        memcpy(detach + 10, nosend_reclaimReplacement.id, 32);
        write_u64(detach + 2, nosend_reclaimHeader.height + 1);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        write_u64(detach + 2, nosend_reclaimHeader.height);
        memcpy(detach + 42, nosend_reclaimReplacement.id, 32);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        memcpy(detach + 42, nosend_reclaimHeader.id, 32);
        claim[1].bytes = nosend_root_id;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = batch_childId;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, detach_retry, sizeof detach_retry, &detach_retry_len) == BENDBSV_OK && detach_retry[0] == 1);
        claim[0] = (bendbsv_nosend_field){detach_retry + 1, detach_retry_len - 1};
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[3] = (bendbsv_nosend_field)NS_FIELD(command);
        claim[1].bytes = nosend_root_id;
        claim[2].bytes = retry;
        command[0] = 0;
        command[1] = 0;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        claim[1].bytes = batch_childId;
        claim[2].bytes = ticket;
        command[0] = 1;
        command[1] = 1;
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, accepted_reclaim, sizeof accepted_reclaim, &accepted_reclaim_len) == BENDBSV_OK);
        claim[0] = (bendbsv_nosend_field){accepted_reclaim + 1, accepted_reclaim_len - 1};
        claim[3] = (bendbsv_nosend_field)NS_FIELD(detach);
        CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_FENCE, claim, 4, out, sizeof out, &n) == BENDBSV_OK && out[0] == 0);
        report("protected-publisher-mined-reclaim", mined_reclaim + 1, mined_reclaim_len - 1);
        report("protected-publisher-detached-retry", detach_retry + 1, detach_retry_len - 1);
    }
    #undef NS_FIELD
    return 0;
}

static int check_caller_inputs(bendbsv_session *session) {
    uint8_t now[8], height[8], amount[8], floor[8], zero[8] = {0}, old_height[8];
    const uint8_t rate[4] = {0xe8, 3, 0, 0}, opts[] = {0, 0, 25, 0, 16}, accepted[] = {1};
    write_u64(now, 100);
    write_u64(height, headers[1].height);
    write_u64(old_height, headers[0].height);
    write_u64(amount, mixed_amount);
    write_u64(floor, 1);
    uint8_t reply[BENDBSV_MAX_REPLY_BYTES], prepared[BENDBSV_MAX_REPLY_BYTES];
    size_t n = 0, prepared_len = 0;
    #define MIXED_FIELD(bytes) {bytes, sizeof bytes}
    bendbsv_nosend_field quote[] = {
        MIXED_FIELD(amount), MIXED_FIELD(rate), MIXED_FIELD(floor), MIXED_FIELD(nosend_recipientScript),
        MIXED_FIELD(nosend_reclaimScript), {nosend_label, sizeof nosend_label - 1}, MIXED_FIELD(now), MIXED_FIELD(height),
        MIXED_FIELD(mixed_callerInputs), MIXED_FIELD(fixture_state), MIXED_FIELD(mixed_callerBeef), MIXED_FIELD(opts),
        MIXED_FIELD(zero), MIXED_FIELD(zero), MIXED_FIELD(zero),
        MIXED_FIELD(old_height), MIXED_FIELD(headers[0].id), MIXED_FIELD(headers[0].header),
    };
    uint8_t expected[24];
    write_u64(expected, 6000);
    write_u64(expected + 8, nosend_amount);
    write_u64(expected + 16, mixed_callerSatoshis);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_QUOTE_CALLERS, quote, 18,
          reply, sizeof reply, &n) == BENDBSV_OK && n == sizeof expected && !memcmp(reply, expected, n));
    uint8_t duplicate[80];
    memcpy(duplicate, mixed_callerInputs, 40);
    memcpy(duplicate + 40, mixed_callerInputs, 40);
    quote[8] = (bendbsv_nosend_field)MIXED_FIELD(duplicate);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_QUOTE_CALLERS, quote, 18,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);
    memcpy(duplicate, fixture_pendingId, 32);
    quote[8] = (bendbsv_nosend_field){duplicate, 40};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_QUOTE_CALLERS, quote, 18,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);

    bendbsv_nosend_field prepare[] = {
        MIXED_FIELD(fixture_state), {nosend_label, sizeof nosend_label - 1}, MIXED_FIELD(now), MIXED_FIELD(height),
        MIXED_FIELD(accepted), MIXED_FIELD(nosend_anchor), MIXED_FIELD(nosend_anchorScript), MIXED_FIELD(mixed_callerInputs),
        MIXED_FIELD(nosend_reclaim), MIXED_FIELD(amount), MIXED_FIELD(rate), MIXED_FIELD(floor),
        MIXED_FIELD(nosend_recipientScript), MIXED_FIELD(nosend_reclaimScript), MIXED_FIELD(mixed_mergedBeef), MIXED_FIELD(opts),
        MIXED_FIELD(zero), MIXED_FIELD(zero), MIXED_FIELD(zero),
        MIXED_FIELD(old_height), MIXED_FIELD(headers[0].id), MIXED_FIELD(headers[0].header),
        MIXED_FIELD(height), MIXED_FIELD(headers[1].id), MIXED_FIELD(headers[1].header),
    };
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_PREPARE_CALLERS, prepare, 25,
          prepared, sizeof prepared, &prepared_len) == BENDBSV_OK);
    const size_t state_len = blob_len(prepared + 1);
    CHECK(state_len + 5 < prepared_len);
    const uint8_t *record = prepared + state_len + 5;
    const size_t record_len = blob_len(prepared + state_len + 3);
    CHECK(state_len + record_len + 5 == prepared_len && record_len > 51 + sizeof mixed_draft);
    CHECK(blob_len(record + 49) == sizeof mixed_draft && !memcmp(record + 51, mixed_draft, sizeof mixed_draft));
    report("protected-callers-prepared", record, record_len);
    report("protected-callers-state", prepared + 3, state_len);

    bendbsv_nosend_field complete[] = {
        {prepared + 3, state_len}, {record, record_len}, MIXED_FIELD(now), MIXED_FIELD(height),
        MIXED_FIELD(mixed_spendPayload), MIXED_FIELD(mixed_mergedBeef), MIXED_FIELD(opts),
        MIXED_FIELD(zero), MIXED_FIELD(zero), MIXED_FIELD(zero),
        MIXED_FIELD(old_height), MIXED_FIELD(headers[0].id), MIXED_FIELD(headers[0].header),
        MIXED_FIELD(height), MIXED_FIELD(headers[1].id), MIXED_FIELD(headers[1].header),
    };
    write_u64(now, 109);
    uint8_t bad[sizeof mixed_spendPayload + 256];
    memcpy(bad, mixed_spendPayload, sizeof mixed_spendPayload);
    complete[4] = (bendbsv_nosend_field){bad, sizeof mixed_spendPayload};
    bad[0] = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_BAD_ARGUMENT);
    bad[0] = 1;
    size_t second = 3 + 4 + 2 + blob_len(bad + 7) + 1;
    CHECK(second + 9 < sizeof mixed_spendPayload);
    bad[second] = 0;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);
    bad[second] = 1;
    const size_t script_len = blob_len(bad + second + 4);
    const size_t sequence = second + 6 + script_len;
    CHECK(sequence + 3 == sizeof mixed_spendPayload);
    const uint8_t send_with_count[] = {1, 0};
    memcpy(bad + sequence + 1, send_with_count, sizeof send_with_count);
    memcpy(bad + sequence + 3, mixed_callerInputs, 32);
    complete[4].len = sizeof mixed_spendPayload + 32;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_BAD_ARGUMENT);
    bad[sequence] = 1;
    memset(bad + sequence + 1, 0xff, 4);
    memset(bad + sequence + 5, 0, 2);
    complete[4].len = sizeof mixed_spendPayload + 4;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);
    const size_t oversized = script_len + 128;
    bad[second + 4] = (uint8_t)oversized;
    bad[second + 5] = (uint8_t)(oversized >> 8);
    memset(bad + sequence, 0, 131);
    complete[4].len = sizeof mixed_spendPayload + 128;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);
    memcpy(bad, mixed_spendPayload, sizeof mixed_spendPayload);
    bad[second + 6 + 8] ^= 1;
    complete[4].len = sizeof mixed_spendPayload;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_SCRIPT_INVALID);
    const size_t end_first = second;
    bad[1] = 1;
    memset(bad + end_first, 0, 2);
    complete[4].len = end_first + 2;
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_INVALID_FORMAT);
    complete[4] = (bendbsv_nosend_field)MIXED_FIELD(mixed_spendPayload);
    complete[5] = (bendbsv_nosend_field)MIXED_FIELD(fixture_recentBeef);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_MISSING_DEPENDENCY);
    complete[5] = (bendbsv_nosend_field)MIXED_FIELD(mixed_mergedBeef);
    write_u64(now, 110);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_INVALID_TRANSITION);
    write_u64(now, 109);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_COMPLETE_CALLERS, complete, 16,
          reply, sizeof reply, &n) == BENDBSV_OK);
    const size_t signed_state_len = blob_len(reply + 1);
    const uint8_t *signed_record = reply + signed_state_len + 5;
    CHECK(signed_state_len + 56 + sizeof mixed_signed < n);
    CHECK(blob_len(signed_record + 49) == sizeof mixed_signed && !memcmp(signed_record + 51, mixed_signed, sizeof mixed_signed));
    report("protected-callers-signed", signed_record, blob_len(reply + signed_state_len + 3));
    report("protected-callers-signed-state", reply + 3, signed_state_len);

    write_u64(now, 110);
    const uint8_t expiry[] = {0, 1};
    bendbsv_nosend_field advance[] = {{prepared + 3, state_len}, {record, record_len}, MIXED_FIELD(now), MIXED_FIELD(height), MIXED_FIELD(expiry)};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_ADVANCE, advance, 5,
          reply, sizeof reply, &n) == BENDBSV_OK && reply[0] == 5);
    const size_t release_len = blob_len(reply + 1);
    CHECK(release_len == sizeof fixture_state && !memcmp(reply + 3, fixture_state, release_len));
    report("protected-callers-expired", reply + release_len + 5, blob_len(reply + release_len + 3));
    #undef MIXED_FIELD
    return 0;
}

static int check_required_funding(bendbsv_session *session, const char *worker) {
    uint8_t points[72] = {0}, sources[BENDBSV_MAX_REPLY_BYTES], raw[BENDBSV_MAX_RAW_BYTES];
    size_t n;
    const bendbsv_funding_input ordered[] = {funding[1], funding[0]};
    memcpy(points, ordered[0].txid, 32);
    memcpy(points + 36, ordered[1].txid, 32);
    CHECK(bendbsv_session_beef_source_outputs(session, fixture_recentBeef, sizeof fixture_recentBeef,
          points, 1, sources, sizeof sources, &n) == BENDBSV_OK);
    CHECK(n == 12 + ordered[0].locking_script_len && sources[0] == 0x70 && sources[1] == 0x17);
    CHECK(!memcmp(sources + 12, ordered[0].locking_script, ordered[0].locking_script_len));
    report("required-source", sources, n);
    CHECK(bendbsv_beef_source_outputs(worker, fixture_recentBeef, sizeof fixture_recentBeef,
          points + 36, 1, sources, sizeof sources, &n) == BENDBSV_MISSING_DEPENDENCY);

    const uint8_t secret[32] = {1};
    bendbsv_recipient output = {1000, fixture_recipient, sizeof fixture_recipient};
    bendbsv_build_tx_request req = {.version = 2, .sat_per_kb = 100, .dust_floor = 1,
        .max_attempts = 8, .has_change = 1, .secret = secret, .secret_len = sizeof secret,
        .change_script = fixture_recipient, .change_script_len = sizeof fixture_recipient,
        .sources = ordered, .source_count = 2, .recipients = &output, .recipient_count = 1};
    bendbsv_build_tx_result built;
    CHECK(bendbsv_session_build_tx_with_required(session, &req, 1, &built, raw, sizeof raw, &n) == BENDBSV_OK);
    CHECK(built.input_total == 6000 && built.change > 0);
    report("required-only", raw, n);
    output.satoshis = 10800;
    CHECK(bendbsv_build_tx_with_required(worker, &req, 1, &built, raw, sizeof raw, &n) == BENDBSV_OK);
    CHECK(built.input_total == 10900 && built.fee == 38 && built.change == 62);
    report("required-plus-wallet", raw, n);
    CHECK(bendbsv_session_build_tx_with_required(session, &req, 2, &built, raw, sizeof raw, &n) == BENDBSV_OK);
    CHECK(built.input_total == 10900 && built.fee == 38 && built.change == 62);
    report("both-required", raw, n);
    CHECK(bendbsv_session_tx_input_outpoints(session, raw, n, sources, sizeof sources, &n) == BENDBSV_OK);
    CHECK(n == sizeof points && !memcmp(points, sources, n));
    CHECK(bendbsv_session_build_tx_with_required(session, &req, 3, &built, raw, sizeof raw, &n) == BENDBSV_BAD_ARGUMENT);
    req.source_count = 1;
    CHECK(bendbsv_session_build_tx_with_required(session, &req, 1, &built, raw, sizeof raw, &n) == BENDBSV_INSUFFICIENT_FUNDS);
    req.source_count = 2;
    const bendbsv_funding_input duplicate[] = {ordered[0], ordered[0]};
    req.sources = duplicate;
    CHECK(bendbsv_session_build_tx_with_required(session, &req, 1, &built, raw, sizeof raw, &n) == BENDBSV_BAD_ARGUMENT);
    return 0;
}

static int check_generalized_action(bendbsv_session *session, const uint8_t *beef, size_t beef_len,
                                    const bendbsv_sparse_spv_options *spv) {
    const uint8_t secret[32] = {1};
    const bendbsv_funding_input ordered[] = {funding[1], funding[0]};
    const bendbsv_build_tx_request request = {.version = 2, .sat_per_kb = 100, .dust_floor = 1,
        .max_attempts = 8, .secret = secret, .secret_len = sizeof secret, .sources = ordered, .source_count = 2,
        .recipients = action_recipients, .recipient_count = sizeof action_recipients / sizeof action_recipients[0]};
    bendbsv_build_tx_result built;
    uint8_t raw[sizeof action_draft], state[BENDBSV_MAX_REPLY_BYTES], other[BENDBSV_MAX_REPLY_BYTES];
    size_t raw_len, state_len, other_len;
    CHECK(bendbsv_session_build_tx_with_required(session, &request, 2, &built, raw, sizeof raw, &raw_len) == BENDBSV_OK);
    CHECK(raw_len == sizeof action_draft && !memcmp(raw, action_draft, raw_len));
    report("generalized-output-plan", raw, raw_len);

    const uint8_t ref[] = "m4";
    const bendbsv_spv_options sign = {.script_flags = 25, .script_work = 4096};
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          raw, raw_len, action_createPayload, sizeof action_createPayload, beef, beef_len, spv,
          state, sizeof state, &state_len) == BENDBSV_OK);
    CHECK(state_len >= 2 && blob_len(state) <= state_len - 2);
    CHECK(bendbsv_session_wallet_sign_action(session, state + 2, blob_len(state), ref, sizeof ref - 1,
          action_finishPayload, sizeof action_finishPayload, &sign, other, sizeof other, &other_len) == BENDBSV_OK);
    CHECK(other_len >= 42 + sizeof action_signed && blob_len(other + 40) == sizeof action_signed &&
          !memcmp(other + 42, action_signed, sizeof action_signed));
    report("presigned-signed", other + 42, sizeof action_signed);

    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          action_changedDraft, sizeof action_changedDraft, action_createPayload, sizeof action_createPayload, beef, beef_len, spv,
          state, sizeof state, &state_len) == BENDBSV_OK);
    CHECK(state_len >= 2 && blob_len(state) <= state_len - 2);
    CHECK(bendbsv_session_wallet_sign_action(session, state + 2, blob_len(state), ref, sizeof ref - 1,
          action_finishPayload, sizeof action_finishPayload, &sign, other, sizeof other, &other_len) == BENDBSV_SCRIPT_INVALID);
    enum { item_offset = 11, item_size = sizeof action_createPayload - item_offset };
    uint8_t duplicate[sizeof action_createPayload + item_size];
    memcpy(duplicate, action_createPayload, sizeof action_createPayload);
    duplicate[9] = 2;
    memcpy(duplicate + sizeof action_createPayload, action_createPayload + item_offset, item_size);
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, fixture_state, sizeof fixture_state, ref, sizeof ref - 1,
          raw, raw_len, duplicate, sizeof duplicate, beef, beef_len, spv, state, sizeof state, &state_len) == BENDBSV_INVALID_FORMAT);
    puts("presigned-tamper-and-duplicate rejected");
    return 0;
}

static int check_desktop_spend(bendbsv_session *session, const uint8_t *state, size_t state_len) {
    const uint8_t secret[32] = {1}, reference[] = "desktop";
    const bendbsv_funding_input source = {.vout = 0, .satoshis = 2500, .unlocking_size = 107, .sequence = UINT32_MAX,
        .locking_script = desktop_sourceScript, .locking_script_len = sizeof desktop_sourceScript};
    bendbsv_funding_input funded = source;
    memcpy(funded.txid, import_txid, sizeof funded.txid);
    const bendbsv_build_tx_request req = {.version = 2, .sat_per_kb = 100, .dust_floor = 1,
        .max_attempts = 8, .secret = secret, .secret_len = sizeof secret, .sources = &funded, .source_count = 1,
        .has_change = 1, .change_script = desktop_changeScript, .change_script_len = sizeof desktop_changeScript,
        .recipients = desktop_recipients, .recipient_count = sizeof desktop_recipients / sizeof desktop_recipients[0]};
    bendbsv_build_tx_result quote;
    uint8_t raw[sizeof desktop_draft], subject[32], beef[sizeof import_atomic], next[BENDBSV_MAX_REPLY_BYTES], signed_result[BENDBSV_MAX_REPLY_BYTES];
    size_t raw_len, beef_len, next_len, signed_len;
    CHECK(bendbsv_session_build_tx(session, &req, &quote, raw, sizeof raw, &raw_len) == BENDBSV_OK);
    CHECK(raw_len == sizeof desktop_draft && !memcmp(raw, desktop_draft, raw_len));
    CHECK(quote.fee == desktop_fee && quote.change == desktop_change);
    CHECK(bendbsv_session_atomic_beef_decode(session, import_atomic, sizeof import_atomic, subject,
          beef, sizeof beef, &beef_len) == BENDBSV_OK);
    const bendbsv_sparse_spv_options spv = {.mode = BENDBSV_BEEF, .script_flags = 25, .script_work = 4096,
        .headers = &import_header, .header_count = 1};
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, state, state_len, reference, sizeof reference - 1,
          raw, raw_len, desktop_createPayload, sizeof desktop_createPayload, beef, beef_len, &spv, next, sizeof next, &next_len) == BENDBSV_OK);
    CHECK(next_len >= 2 && blob_len(next) <= next_len - 2);
    const bendbsv_spv_options sign = {.script_flags = 25, .script_work = 4096};
    CHECK(bendbsv_session_wallet_sign_action(session, next + 2, blob_len(next), reference, sizeof reference - 1,
          desktop_signPayload, sizeof desktop_signPayload, &sign, signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK);
    CHECK(signed_len >= 42 + sizeof desktop_signed && blob_len(signed_result + 40) == sizeof desktop_signed &&
          !memcmp(signed_result + 42, desktop_signed, sizeof desktop_signed) && !memcmp(signed_result, desktop_txid, 32));
    report("desktop-receive-and-spend", signed_result, 32);
    bendbsv_sparse_spv_options mined_opts = {.mode = BENDBSV_ATOMIC_BEEF, .script_flags = 25, .script_work = 4096,
        .headers = &desktop_spend_replacement, .header_count = 1};
    uint8_t conflicted[BENDBSV_MAX_REPLY_BYTES];
    size_t conflict_len;
    CHECK(bendbsv_session_wallet_observe_mined(session, next + 2, blob_len(next), desktop_spending, sizeof desktop_spending,
          &mined_opts, conflicted, sizeof conflicted, &conflict_len) == BENDBSV_INVALID_RECEIPT);
    mined_opts.headers = &desktop_spend_header;
    CHECK(bendbsv_session_wallet_observe_mined(session, next + 2, blob_len(next), desktop_spending, sizeof desktop_spending,
          &mined_opts, conflicted, sizeof conflicted, &conflict_len) == BENDBSV_OK);
    CHECK(bendbsv_session_wallet_sign_action(session, conflicted, conflict_len, reference, sizeof reference - 1,
          desktop_signPayload, sizeof desktop_signPayload, &sign, signed_result, sizeof signed_result, &signed_len)
          == BENDBSV_OUTPOINT_NOT_SPENDABLE);
    CHECK(bendbsv_session_wallet_reconcile_chain(session, conflicted, conflict_len, desktop_spend_replacement.height,
          &desktop_spend_replacement, 1, signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK);
    CHECK(signed_len == blob_len(next) && !memcmp(signed_result, next + 2, signed_len));
    puts("desktop-competing-spend-detached");
    uint8_t hold[sizeof desktop_signPayload];
    memcpy(hold, desktop_signPayload, sizeof hold);
    hold[0] = 1;
    CHECK(bendbsv_session_wallet_sign_action(session, next + 2, blob_len(next), reference, sizeof reference - 1,
          hold, sizeof hold, &sign, signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK);
    CHECK(signed_len >= 42 + sizeof desktop_signed + 2);
    const uint8_t *parent_state = signed_result + 42 + sizeof desktop_signed;
    const uint8_t child_ref[] = "held-child", create_empty[9] = {0};
    CHECK(blob_len(parent_state) <= signed_len - (size_t)(parent_state - signed_result) - 2);
    CHECK(bendbsv_session_wallet_create_action_at_heights(session, parent_state + 2, blob_len(parent_state),
          child_ref, sizeof child_ref - 1, held_child_draft, sizeof held_child_draft, create_empty, sizeof create_empty,
          held_child_beef, sizeof held_child_beef, &spv, next, sizeof next, &next_len) == BENDBSV_OK);
    CHECK(next_len >= 2 && blob_len(next) <= next_len - 2);
    /* Publishing the child requires the held parent in sendWith. */
    uint8_t publish[sizeof held_child_signPayload + 32];
    memcpy(publish, held_child_signPayload, sizeof held_child_signPayload);
    publish[0] = 0;
    CHECK(bendbsv_session_wallet_sign_action(session, next + 2, blob_len(next), child_ref, sizeof child_ref - 1,
          publish, sizeof held_child_signPayload, &sign, signed_result, sizeof signed_result, &signed_len) == BENDBSV_BAD_ARGUMENT);
    publish[sizeof held_child_signPayload - 2] = 1;
    memcpy(publish + sizeof held_child_signPayload, desktop_txid, 32);
    CHECK(bendbsv_session_wallet_sign_action(session, next + 2, blob_len(next), child_ref, sizeof child_ref - 1,
          publish, sizeof publish, &sign, signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK);
    CHECK(bendbsv_session_wallet_sign_action(session, next + 2, blob_len(next), child_ref, sizeof child_ref - 1,
          held_child_signPayload, sizeof held_child_signPayload, &sign, signed_result, sizeof signed_result, &signed_len) == BENDBSV_OK);
    size_t raw_len_child = blob_len(signed_result + 40);
    CHECK(signed_len >= 42 + raw_len_child + 2);
    const uint8_t *both_held = signed_result + 42 + raw_len_child;
    CHECK(blob_len(both_held) <= signed_len - (size_t)(both_held - signed_result) - 2);
    uint8_t batch[66] = {1};
    memcpy(batch + 2, held_child_txid, 32);
    bendbsv_nosend_field fields[] = {{both_held + 2, blob_len(both_held)}, {batch, 34}};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_RELEASE_HELD, fields, 2, next, sizeof next, &next_len)
          == BENDBSV_BAD_ARGUMENT);
    memset(batch + 2, 0xab, 32);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_RELEASE_HELD, fields, 2, next, sizeof next, &next_len)
          == BENDBSV_BAD_ARGUMENT);
    fields[1].len = sizeof batch;
    batch[0] = 2;
    memcpy(batch + 2, desktop_txid, 32);
    memcpy(batch + 34, desktop_txid, 32);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_RELEASE_HELD, fields, 2, next, sizeof next, &next_len)
          == BENDBSV_BAD_ARGUMENT);
    memcpy(batch + 2, held_child_txid, 32);
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_RELEASE_HELD, fields, 2, next, sizeof next, &next_len)
          == BENDBSV_OK);
    fields[0] = (bendbsv_nosend_field){next, next_len};
    CHECK(bendbsv_session_wallet_nosend(session, BENDBSV_NOSEND_RELEASE_HELD, fields, 2, conflicted, sizeof conflicted, &conflict_len)
          == BENDBSV_BAD_ARGUMENT);
    uint8_t digest[32];
    size_t digest_len;
    CHECK(bendbsv_session_hash(session, BENDBSV_HASH_HASH256, next, next_len, digest, sizeof digest, &digest_len) ==
          BENDBSV_OK && digest_len == 32);
    report("desktop-held-batch-released", digest, digest_len);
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
    CHECK(check_required_funding(session, argv[1]) == 0);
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
    CHECK(check_generalized_action(session, merged, beef_len, &options) == 0);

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
    options.headers = &import_header;
    CHECK(bendbsv_session_wallet_internalize_action_at_heights(session, empty, sizeof empty, import_atomic, sizeof import_atomic,
          priv, import_specs, sizeof import_specs, &options, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n >= 34 && memcmp(out, import_txid, 32) == 0 && blob_len(out + 32) <= n - 34);
    report("mixed-import", out + 34, blob_len(out + 32));
    CHECK(bendbsv_session_wallet_internalize_action_at_heights(session, out + 34, blob_len(out + 32), import_atomic, sizeof import_atomic,
          priv, import_specs, sizeof import_specs, &options, other, sizeof other, &n_other) == BENDBSV_BAD_ARGUMENT);
    CHECK(bendbsv_session_wallet_internalize_action_at_heights(session, empty, sizeof empty, import_atomic, sizeof import_atomic,
          priv, import_wrongSpecs, sizeof import_wrongSpecs, &options, out, sizeof out, &n) == BENDBSV_BRC29_MISMATCH);
    options.headers = headers;
    options.header_count = 2;
    CHECK(bendbsv_session_wallet_internalize_action_at_heights(session, empty, sizeof empty, import_atomic, sizeof import_atomic,
          priv, import_specs, sizeof import_specs, &options, out, sizeof out, &n) == BENDBSV_INVALID_RECEIPT);
    puts("mixed-import-remittance-replay-and-header rejected");
    options.headers = &import_header;
    options.header_count = 1;
    CHECK(bendbsv_session_wallet_internalize_action_at_heights(session, empty, sizeof empty, import_atomic, sizeof import_atomic,
          priv, import_specs, sizeof import_specs, &options, out, sizeof out, &n) == BENDBSV_OK);
    CHECK(n >= 34 && blob_len(out + 32) <= n - 34);
    CHECK(check_desktop_spend(session, out + 34, blob_len(out + 32)) == 0);


    CHECK(check_distribution(session, worker) == 0);
    CHECK(check_nosend(session, wallet_worker) == 0);
    CHECK(check_caller_inputs(session) == 0);
    bendbsv_session_close(session);
    return 0;
}
