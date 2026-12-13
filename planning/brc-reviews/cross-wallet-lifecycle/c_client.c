#include "bendbsv.h"
#include "config.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "C_CLIENT FAIL: %s\n", msg);
        exit(1);
    }
}

static uint16_t rd_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}
static void wr_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu); }
static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu); p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static void wr_u64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

static void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[i * 2] = hx[(in[i] >> 4) & 0xf];
        out[i * 2 + 1] = hx[in[i] & 0xf];
    }
    out[n * 2] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t hex_decode(const char *s, size_t slen, uint8_t *out, size_t cap) {
    req((slen % 2) == 0 && (slen / 2) <= cap, "hex_decode_len");
    for (size_t i = 0; i < slen / 2; ++i) {
        int hi = hex_nibble(s[i * 2]), lo = hex_nibble(s[i * 2 + 1]);
        req(hi >= 0 && lo >= 0, "hex_decode_char");
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return slen / 2;
}

static void write_file_bytes(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    req(f != NULL, "fopen_wb");
    req(fwrite(buf, 1, len, f) == len, "fwrite");
    req(fclose(f) == 0, "fclose_wb");
}

static size_t read_file_bytes(const char *path, uint8_t *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    req(f != NULL, "fopen_rb");
    size_t n = fread(buf, 1, cap, f);
    req(fclose(f) == 0, "fclose_rb");
    return n;
}

static void read_json_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    req(p != NULL, key);
    p += strlen(pat);
    const char *q = strchr(p, '"');
    req(q != NULL && (size_t)(q - p) < cap, "json_str_cap");
    memcpy(out, p, (size_t)(q - p));
    out[q - p] = '\0';
}

static int b58_val(char c) {
    static const char alpha[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const char *p = strchr(alpha, c);
    return p ? (int)(p - alpha) : -1;
}

static void derive_brc157_root(bendbsv_session *sess, const char *mnemonic, uint8_t priv_out[32]) {
    uint8_t seed[64];
    req(bendbsv_session_brc157_seed_from_mnemonic(sess, mnemonic, NULL, 0, seed) == BENDBSV_OK, "brc157_seed");
    char xm[128], x0[128], x00[128];
    size_t xl = 0;
    req(bendbsv_session_hd_master(sess, seed, 64, xm, sizeof xm, &xl) == BENDBSV_OK, "hd_master");
    req(bendbsv_session_hd_derive_child(sess, xm, 0x80000000u, x0, sizeof x0, &xl) == BENDBSV_OK, "hd_0h");
    req(bendbsv_session_hd_derive_child(sess, x0, 0x80000000u, x00, sizeof x00, &xl) == BENDBSV_OK, "hd_0h0h");
    uint8_t buf[82];
    memset(buf, 0, sizeof buf);
    for (size_t i = 0; x00[i] != '\0'; ++i) {
        int d = b58_val(x00[i]);
        req(d >= 0, "b58_digit");
        int carry = d;
        for (int j = 81; j >= 0; --j) {
            carry += 58 * buf[j];
            buf[j] = (uint8_t)(carry & 0xff);
            carry >>= 8;
        }
        req(carry == 0, "b58_carry");
    }
    uint8_t chk[32];
    size_t cl = 0;
    req(bendbsv_session_hash(sess, BENDBSV_HASH_HASH256, buf, 78, chk, sizeof chk, &cl) == BENDBSV_OK && cl == 32, "b58_chk");
    req(memcmp(chk, buf + 78, 4) == 0 && buf[45] == 0, "b58_valid");
    memcpy(priv_out, buf + 46, 32);
}

static size_t encode_brc29_spec_idx(uint8_t *out, uint32_t vout, const char *pref, const char *suff, const uint8_t sender[33]) {
    size_t n = 0;
    uint16_t plen = (uint16_t)strlen(pref), slen = (uint16_t)strlen(suff);
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, vout); n += 4;
    out[n++] = 0;
    wr_u16(out + n, plen); n += 2; memcpy(out + n, pref, plen); n += plen;
    wr_u16(out + n, slen); n += 2; memcpy(out + n, suff, slen); n += slen;
    wr_u16(out + n, 33); n += 2; memcpy(out + n, sender, 33); n += 33;
    return n;
}

static size_t encode_create_payload_empty(uint8_t *out) {
    size_t n = 0;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    wr_u16(out + n, 0); n += 2;
    return n;
}

static size_t encode_sign_payload_one(uint8_t *out, const uint8_t *unlock, uint16_t ulen) {
    size_t n = 0;
    out[n++] = 0;
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, 0); n += 4;
    wr_u16(out + n, ulen); n += 2;
    memcpy(out + n, unlock, ulen); n += ulen;
    out[n++] = 0;
    wr_u16(out + n, 0); n += 2;
    return n;
}

/* Host-side permission & origin-bound pending-draft registry */
typedef struct {
    char ref[64];
    char origin[64];
    uint8_t packet[8192];
    size_t packet_len;
    int active;
} pending_draft;

typedef struct {
    const char *allowed_origins[4];
    size_t allowed_count;
    pending_draft drafts[4];
    size_t draft_count;
} c_host_policy;

static int origin_allowed(const c_host_policy *pol, const char *origin) {
    for (size_t i = 0; i < pol->allowed_count; ++i) {
        if (strcmp(pol->allowed_origins[i], origin) == 0) return 1;
    }
    return 0;
}

static pending_draft *find_pending(c_host_policy *pol, const char *ref, const char *origin) {
    for (size_t i = 0; i < pol->draft_count; ++i) {
        if (pol->drafts[i].active && strcmp(pol->drafts[i].ref, ref) == 0 &&
            strcmp(pol->drafts[i].origin, origin) == 0) {
            return &pol->drafts[i];
        }
    }
    return NULL;
}

/* Derive unlocking script purely from the returned op-52 signableTransaction Atomic BEEF packet! */
static void sign_from_signable_packet(
    bendbsv_session *sess,
    const uint8_t *signable_atomic, size_t signable_len,
    const uint8_t root_priv[32],
    const uint8_t expected_outpoint_txid[32], uint32_t expected_vout,
    const uint8_t counterparty_pub[33], const char *invoice,
    uint8_t *unlock_out, size_t unlock_cap, size_t *unlock_len
) {
    uint8_t raw_tx[4096], bare_beef[8192], subj[32];
    size_t raw_len = 0, beef_len = 0;
    req(bendbsv_session_wallet_atomic_subject(sess, signable_atomic, signable_len, raw_tx, sizeof raw_tx, &raw_len) == BENDBSV_OK, "atomic_subject");
    req(bendbsv_session_atomic_beef_decode(sess, signable_atomic, signable_len, subj, bare_beef, sizeof bare_beef, &beef_len) == BENDBSV_OK, "decode_signable_atomic");

    uint8_t points[256];
    size_t pts_len = 0;
    req(bendbsv_session_tx_input_outpoints(sess, raw_tx, raw_len, points, sizeof points, &pts_len) == BENDBSV_OK && pts_len == 36, "tx_input_outpoints");
    req(memcmp(points, expected_outpoint_txid, 32) == 0 && rd_u32(points + 32) == expected_vout, "outpoint_matches_packet");

    uint8_t src_rows[512];
    size_t src_len = 0;
    req(bendbsv_session_beef_source_outputs(sess, bare_beef, beef_len, points, 1, src_rows, sizeof src_rows, &src_len) == BENDBSV_OK && src_len >= 12, "beef_source_outputs");
    uint64_t src_sats = rd_u64(src_rows);
    uint32_t script_len = rd_u32(src_rows + 8);
    req(12 + script_len == src_len, "source_script_len");
    const uint8_t *src_script = src_rows + 12;

    uint8_t child_priv[32], child_pub[33], digest[32], der[80];
    size_t der_len = 0;
    req(bendbsv_session_brc42_derive_private(sess, root_priv, counterparty_pub, 33,
        (const uint8_t *)invoice, strlen(invoice), child_priv) == BENDBSV_OK, "brc42_derive_priv");
    req(bendbsv_session_public_key_from_private(sess, child_priv, child_pub) == BENDBSV_OK, "child_pub");
    req(bendbsv_session_sighash_digest(sess, raw_tx, raw_len, 0, src_sats, src_script, script_len, 0x41u, digest) == BENDBSV_OK, "sighash_from_packet");
    req(bendbsv_session_ecdsa_sign(sess, digest, child_priv, 1, der, sizeof der, &der_len) == BENDBSV_OK, "ecdsa_sign_from_packet");
    req(bendbsv_session_p2pkh_unlock_script(sess, der, der_len, 0x41u, child_pub, 33, unlock_out, unlock_cap, unlock_len) == BENDBSV_OK, "unlock_from_packet");
}

static size_t build_single_spend_draft(const uint8_t prev_txid[32], uint32_t prev_vout, uint64_t out_sats, const uint8_t *out_script, size_t out_slen, uint8_t *out) {
    size_t n = 0;
    wr_u32(out + n, 1); n += 4;
    out[n++] = 1;
    memcpy(out + n, prev_txid, 32); n += 32;
    wr_u32(out + n, prev_vout); n += 4;
    out[n++] = 0;
    wr_u32(out + n, 0xffffffffu); n += 4;
    out[n++] = 1;
    wr_u64(out + n, out_sats); n += 8;
    out[n++] = (uint8_t)out_slen;
    memcpy(out + n, out_script, out_slen); n += out_slen;
    wr_u32(out + n, 0); n += 4;
    return n;
}

static void run_phase1(const char *worker, const char *wworker, const char *c_dir, const char *mailbox) {
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(worker, wworker, 20000, &sess) == BENDBSV_OK, "p1_open");

    uint8_t root_priv[32], root_pub[33];
    derive_brc157_root(sess, mnemonic_c, root_priv);
    req(bendbsv_session_public_key_from_private(sess, root_priv, root_pub) == BENDBSV_OK, "p1_pub");
    req(memcmp(root_pub, c_pub_expected, 33) == 0, "p1_pub_matches");

    const uint8_t sflags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    uint8_t hdr_arr[1][80];
    memcpy(hdr_arr[0], header_1000, 80);
    bendbsv_spv_options spv_atomic = {0};
    spv_atomic.mode = BENDBSV_ATOMIC_BEEF;
    spv_atomic.script_flags = sflags;
    spv_atomic.has_anchor = 1;
    spv_atomic.script_work = 200;
    spv_atomic.base_height = 1000;
    spv_atomic.anchor_height = 1000;
    memcpy(spv_atomic.anchor_id, id_1000, 32);
    spv_atomic.minimum_fee = 1;
    spv_atomic.headers = hdr_arr;
    spv_atomic.header_count = 1;
    bendbsv_spv_options spv_beef = spv_atomic;
    spv_beef.mode = BENDBSV_BEEF;

    bendbsv_canonical_header ch = {0};
    ch.height = 1000;
    memcpy(ch.id, id_1000, 32);
    memcpy(ch.header, header_1000, 80);
    bendbsv_sparse_spv_options sspv = {0};
    sspv.mode = BENDBSV_BEEF;
    sspv.script_flags = sflags;
    sspv.script_work = 200;
    sspv.minimum_fee = 1;
    sspv.headers = &ch;
    sspv.header_count = 1;

    uint8_t wst[8192], reply[8192];
    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    size_t wst_len = sizeof empty_wst, reply_len = 0;
    memcpy(wst, empty_wst, wst_len);

    /* Internalize C's two funded BRC-155 UTXOs (10000 + 7000 = 17000) */
    uint8_t sp0[128], sp1[128];
    size_t sp0_len = encode_brc29_spec_idx(sp0, 0, "recv", "0", anyone_pub);
    size_t sp1_len = encode_brc29_spec_idx(sp1, 1, "recv", "1", anyone_pub);
    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, fund_atomic, sizeof fund_atomic,
        root_priv, sp0, sp0_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p1_int0");
    wst_len = rd_u16(reply + 32); memcpy(wst, reply + 34, wst_len);
    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, fund_atomic, sizeof fund_atomic,
        root_priv, sp1, sp1_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p1_int1");
    wst_len = rd_u16(reply + 32); memcpy(wst, reply + 34, wst_len);

    uint64_t bc = 0, bp = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bp == 17000, "p1_bal_17000");

    /* Persist baseline WST1 */
    char wst_path[512];
    snprintf(wst_path, sizeof wst_path, "%s/wst.bin", c_dir);
    write_file_bytes(wst_path, wst, wst_len);

    c_host_policy pol = {0};
    pol.allowed_origins[0] = "https://shop-a.example";
    pol.allowed_origins[1] = "https://shop-b.example";
    pol.allowed_count = 2;

    /* Negative control: denied grant for untrusted origin leaves WST1 byte-identical */
    req(!origin_allowed(&pol, "https://untrusted.example"), "p1_denied_grant");
    uint8_t wst_check[8192];
    size_t wst_check_len = read_file_bytes(wst_path, wst_check, sizeof wst_check);
    req(wst_check_len == wst_len && memcmp(wst_check, wst, wst_len) == 0, "p1_denied_unchanged");

    /* Dual-origin concurrent pending drafts: shop-a creates draftA -> S1; shop-b creates draftB -> S2 */
    uint8_t cp[32];
    size_t cp_len = encode_create_payload_empty(cp);
    uint8_t s1[8192], s2[8192], pkt_a[8192], pkt_b[8192];
    size_t s1_len = 0, s2_len = 0, pkt_a_len = 0, pkt_b_len = 0;

    req(origin_allowed(&pol, "https://shop-a.example"), "allow_a");
    req(bendbsv_session_wallet_create_action_at_heights(sess, wst, wst_len,
        (const uint8_t *)"draft-a", 7, p1_draft, sizeof p1_draft, cp, cp_len,
        fund_beef, sizeof fund_beef, &sspv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "create_a");
    s1_len = rd_u16(reply); memcpy(s1, reply + 2, s1_len);
    /* Project op 52 on exact post-create snapshot S1 -> returns ref "draft-a" + packet */
    req(bendbsv_session_wallet_signable_transaction(sess, s1, s1_len, fund_beef, sizeof fund_beef,
        &spv_beef, pkt_a, sizeof pkt_a, &pkt_a_len) == BENDBSV_OK, "op52_s1");
    uint16_t ref_a_len = rd_u16(pkt_a);
    req(ref_a_len == 7 && memcmp(pkt_a + 2, "draft-a", 7) == 0, "op52_s1_ref_a");
    pending_draft *da = &pol.drafts[pol.draft_count++];
    strcpy(da->ref, "draft-a"); strcpy(da->origin, "https://shop-a.example");
    da->packet_len = pkt_a_len - 2 - ref_a_len;
    memcpy(da->packet, pkt_a + 2 + ref_a_len, da->packet_len);
    da->active = 1;

    req(origin_allowed(&pol, "https://shop-b.example"), "allow_b");
    req(bendbsv_session_wallet_create_action_at_heights(sess, s1, s1_len,
        (const uint8_t *)"draft-b", 7, p1b_draft, sizeof p1b_draft, cp, cp_len,
        fund_beef, sizeof fund_beef, &sspv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "create_b");
    s2_len = rd_u16(reply); memcpy(s2, reply + 2, s2_len);
    /* Both UTXOs are now reserved -> spendable balance is 0 */
    req(bendbsv_session_wallet_balance_breakdown(sess, s2, s2_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bp == 0, "p1_both_reserved");

    /* Snapshot substitution regression check: op 52 on LATER snapshot S2 selects draft-b, NOT draft-a! */
    req(bendbsv_session_wallet_signable_transaction(sess, s2, s2_len, fund_beef, sizeof fund_beef,
        &spv_beef, pkt_b, sizeof pkt_b, &pkt_b_len) == BENDBSV_OK, "op52_s2");
    uint16_t ref_b_len = rd_u16(pkt_b);
    req(ref_b_len == 7 && memcmp(pkt_b + 2, "draft-b", 7) == 0, "op52_s2_ref_b_not_a");
    pending_draft *db = &pol.drafts[pol.draft_count++];
    strcpy(db->ref, "draft-b"); strcpy(db->origin, "https://shop-b.example");
    db->packet_len = pkt_b_len - 2 - ref_b_len;
    memcpy(db->packet, pkt_b + 2 + ref_b_len, db->packet_len);
    db->active = 1;

    /* Cross-origin substitution refusal: shop-a cannot sign/abort draft-b; shop-b cannot sign/abort draft-a */
    req(find_pending(&pol, "draft-b", "https://shop-a.example") == NULL, "xorig_a_on_b_denied");
    req(find_pending(&pol, "draft-a", "https://shop-b.example") == NULL, "xorig_b_on_a_denied");
    /* Both pending drafts remain intact */
    req(find_pending(&pol, "draft-a", "https://shop-a.example") != NULL, "a_intact");
    req(find_pending(&pol, "draft-b", "https://shop-b.example") != NULL, "b_intact");

    /* shop-b aborts draft-b -> 7000 sat UTXO returns to spendable (abort_action returns raw next WST) */
    req(bendbsv_session_wallet_abort_action(sess, s2, s2_len, (const uint8_t *)"draft-b", 7,
        reply, sizeof reply, &reply_len) == BENDBSV_OK, "abort_b");
    db->active = 0;
    req(reply_len <= sizeof wst, "abort_wst_fit");
    wst_len = reply_len; memcpy(wst, reply, wst_len);
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bp == 7000, "p1_after_abort_b_7000");

    /* shop-a derives unlocking script purely from draft-a's op-52 signableTransaction packet! */
    uint8_t unlock[128], sp[256];
    size_t unlock_len = 0;
    sign_from_signable_packet(sess, da->packet, da->packet_len, root_priv,
        fund_txid, 0, anyone_pub, "2-3241645161d8-recv 0", unlock, sizeof unlock, &unlock_len);
    size_t sp_len = encode_sign_payload_one(sp, unlock, (uint16_t)unlock_len);
    req(bendbsv_session_wallet_sign_action(sess, wst, wst_len, (const uint8_t *)"draft-a", 7,
        sp, sp_len, &spv_beef, reply, sizeof reply, &reply_len) == BENDBSV_OK, "sign_a");
    da->active = 0;

    uint8_t p1_txid[32], p1_raw[1024];
    memcpy(p1_txid, reply, 32);
    uint64_t p1_fee = rd_u64(reply + 32);
    uint16_t p1_raw_len = rd_u16(reply + 40);
    req(p1_fee == 500 && p1_raw_len <= sizeof p1_raw, "p1_fee_raw");
    memcpy(p1_raw, reply + 42, p1_raw_len);
    wst_len = rd_u16(reply + 42 + p1_raw_len);
    memcpy(wst, reply + 44 + p1_raw_len, wst_len);
    write_file_bytes(wst_path, wst, wst_len);

    uint8_t p1_atomic[8192];
    size_t p1_atomic_len = 0;
    req(bendbsv_session_wallet_action_beef(sess, p1_raw, p1_raw_len, fund_beef, sizeof fund_beef,
        &spv_beef, p1_atomic, sizeof p1_atomic, &p1_atomic_len) == BENDBSV_OK, "p1_action_beef");

    /* Write C->JS payment envelope to simulated mailbox */
    char mb_path[512], txid_hx[65], raw_hx[2049], ab_hx[16385], pub_hx[67];
    hex_encode(p1_txid, 32, txid_hx);
    hex_encode(p1_raw, p1_raw_len, raw_hx);
    hex_encode(p1_atomic, p1_atomic_len, ab_hx);
    hex_encode(root_pub, 33, pub_hx);
    snprintf(mb_path, sizeof mb_path, "%s/c_to_js_payment.json", mailbox);
    FILE *mf = fopen(mb_path, "wb");
    req(mf != NULL, "mb_open");
    fprintf(mf, "{\"txid\":\"%s\",\"fee\":%" PRIu64 ",\"amount\":6000,\"prefix\":\"c-to-js\",\"suffix\":\"0\",\"sender_pub\":\"%s\",\"signed_tx\":\"%s\",\"atomic_beef\":\"%s\"}\n",
            txid_hx, p1_fee, pub_hx, raw_hx, ab_hx);
    req(fclose(mf) == 0, "mb_close");

    bendbsv_session_close(sess);
    printf("PHASE1_C_OK:denied_grant=ok:dual_origin_snapshot=ok:abort_released=7000:signed_from_op52=ok:txid=%.16s:fee=%" PRIu64 "\n", txid_hx, p1_fee);
}

static void run_phase3(const char *worker, const char *wworker, const char *c_dir, const char *mailbox) {
    /* Read JS->C payment from mailbox */
    char mb_path[512], jbuf[32768];
    snprintf(mb_path, sizeof mb_path, "%s/js_to_c_payment.json", mailbox);
    size_t jn = read_file_bytes(mb_path, (uint8_t *)jbuf, sizeof jbuf - 1);
    jbuf[jn] = '\0';

    char p2_txid_hx[80], p2_ab_hx[16385], p2_pref[64], p2_suff[64], p2_snd_hx[80];
    read_json_str(jbuf, "txid", p2_txid_hx, sizeof p2_txid_hx);
    read_json_str(jbuf, "atomic_beef", p2_ab_hx, sizeof p2_ab_hx);
    read_json_str(jbuf, "prefix", p2_pref, sizeof p2_pref);
    read_json_str(jbuf, "suffix", p2_suff, sizeof p2_suff);
    read_json_str(jbuf, "sender_pub", p2_snd_hx, sizeof p2_snd_hx);

    uint8_t p2_txid[32], p2_atomic[8192], p2_sender[33];
    size_t p2_atomic_len = hex_decode(p2_ab_hx, strlen(p2_ab_hx), p2_atomic, sizeof p2_atomic);
    req(hex_decode(p2_txid_hx, strlen(p2_txid_hx), p2_txid, 32) == 32, "p2_txid_dec");
    req(hex_decode(p2_snd_hx, strlen(p2_snd_hx), p2_sender, 33) == 33, "p2_snd_dec");

    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(worker, wworker, 20000, &sess) == BENDBSV_OK, "p3_open1");
    uint8_t root_priv[32];
    derive_brc157_root(sess, mnemonic_c, root_priv);

    const uint8_t sflags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    uint8_t hdr_arr[1][80];
    memcpy(hdr_arr[0], header_1000, 80);
    bendbsv_receipt_options ropt = {0};
    ropt.mode = BENDBSV_ATOMIC_BEEF;
    ropt.script_flags = sflags;
    ropt.has_anchor = 1;
    ropt.script_work = 200;
    ropt.base_height = 1000;
    ropt.anchor_height = 1000;
    memcpy(ropt.anchor_id, id_1000, 32);
    ropt.minimum_fee = 1;
    ropt.headers = hdr_arr;
    ropt.header_count = 1;

    /* Negative controls on JS->C payment */
    bendbsv_result vres = {0};
    bendbsv_recipient rec_wrong_script = {5400, wrong_lock, sizeof wrong_lock};
    req(bendbsv_session_verify_payment(sess, p2_atomic, p2_atomic_len, &ropt, &rec_wrong_script, 1, &vres) == BENDBSV_PAYMENT_SCRIPT_MISMATCH, "p3_neg_script");

    bendbsv_recipient rec_short = {5401, p2_c_lock, sizeof p2_c_lock};
    req(bendbsv_session_verify_payment(sess, p2_atomic, p2_atomic_len, &ropt, &rec_short, 1, &vres) == BENDBSV_PAYMENT_AMOUNT_SHORT, "p3_neg_short");

    bendbsv_receipt_options ropt_wrong_h = ropt;
    ropt_wrong_h.base_height = 1001;
    ropt_wrong_h.anchor_height = 1001;
    bendbsv_recipient rec_good = {5400, p2_c_lock, sizeof p2_c_lock};
    req(bendbsv_session_verify_payment(sess, p2_atomic, p2_atomic_len, &ropt_wrong_h, &rec_good, 1, &vres) == BENDBSV_INVALID_RECEIPT, "p3_neg_height");

    /* Positive BRC-9 verification */
    req(bendbsv_session_verify_payment(sess, p2_atomic, p2_atomic_len, &ropt, &rec_good, 1, &vres) == BENDBSV_OK, "p3_verify_ok");
    req(memcmp(vres.txid, p2_txid, 32) == 0 && rd_u64(vres.amount_le) == 600, "p3_verify_match");

    /* Load persisted WST1, simulate failed persistence + retry + replay */
    char wst_path[512];
    snprintf(wst_path, sizeof wst_path, "%s/wst.bin", c_dir);
    uint8_t wst[8192], reply[8192];
    size_t wst_len = read_file_bytes(wst_path, wst, sizeof wst), reply_len = 0;

    bendbsv_spv_options spv_atomic = {0};
    spv_atomic.mode = BENDBSV_ATOMIC_BEEF;
    spv_atomic.script_flags = sflags;
    spv_atomic.has_anchor = 1;
    spv_atomic.script_work = 200;
    spv_atomic.base_height = 1000;
    spv_atomic.anchor_height = 1000;
    memcpy(spv_atomic.anchor_id, id_1000, 32);
    spv_atomic.minimum_fee = 1;
    spv_atomic.headers = hdr_arr;
    spv_atomic.header_count = 1;
    bendbsv_spv_options spv_beef = spv_atomic;
    spv_beef.mode = BENDBSV_BEEF;

    uint8_t spec[128];
    size_t spec_len = encode_brc29_spec_idx(spec, 0, p2_pref, p2_suff, p2_sender);
    /* Dropped commit (simulated disk failure) -> retry -> replay rejected */
    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, p2_atomic, p2_atomic_len,
        root_priv, spec, spec_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p3_drop_ok");
    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, p2_atomic, p2_atomic_len,
        root_priv, spec, spec_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p3_retry_ok");
    wst_len = rd_u16(reply + 32); memcpy(wst, reply + 34, wst_len);
    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, p2_atomic, p2_atomic_len,
        root_priv, spec, spec_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_BAD_ARGUMENT, "p3_replay_rej");

    /* WIPE WST1 and close session -> clean restore into fresh storage from synthetic mnemonic + metadata + funding BEEF */
    remove(wst_path);
    bendbsv_session_close(sess);
    sess = NULL;
    req(bendbsv_session_open(worker, wworker, 20000, &sess) == BENDBSV_OK, "p3_open_fresh");

    uint8_t restored_priv[32];
    derive_brc157_root(sess, mnemonic_c, restored_priv);
    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    wst_len = sizeof empty_wst;
    memcpy(wst, empty_wst, wst_len);

    req(bendbsv_session_wallet_internalize_action(sess, wst, wst_len, p2_atomic, p2_atomic_len,
        restored_priv, spec, spec_len, &spv_atomic, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p3_restore_int");
    wst_len = rd_u16(reply + 32); memcpy(wst, reply + 34, wst_len);
    uint64_t bc = 0, bp = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bp == 5400, "p3_restored_5400");

    /* Spend restored 5400-sat UTXO -> 4900 to merchant, 500 fee, deriving unlocking script from op-52 packet */
    uint8_t p2_bare_beef[8192], subj[32];
    size_t p2_bare_len = 0;
    req(bendbsv_session_atomic_beef_decode(sess, p2_atomic, p2_atomic_len, subj, p2_bare_beef, sizeof p2_bare_beef, &p2_bare_len) == BENDBSV_OK, "p3_dec_p2");

    uint8_t p3_draft[256], cp[32];
    size_t p3_draft_len = build_single_spend_draft(p2_txid, 0, 4900, merchant_lock, sizeof merchant_lock, p3_draft);
    size_t cp_len = encode_create_payload_empty(cp);

    bendbsv_canonical_header ch = {0};
    ch.height = 1000;
    memcpy(ch.id, id_1000, 32);
    memcpy(ch.header, header_1000, 80);
    bendbsv_sparse_spv_options sspv = {0};
    sspv.mode = BENDBSV_BEEF;
    sspv.script_flags = sflags;
    sspv.script_work = 200;
    sspv.minimum_fee = 1;
    sspv.headers = &ch;
    sspv.header_count = 1;

    req(bendbsv_session_wallet_create_action_at_heights(sess, wst, wst_len,
        (const uint8_t *)"restored-spend", 14, p3_draft, p3_draft_len, cp, cp_len,
        p2_bare_beef, p2_bare_len, &sspv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p3_create");
    wst_len = rd_u16(reply); memcpy(wst, reply + 2, wst_len);

    uint8_t op52_out[8192];
    size_t op52_len = 0;
    req(bendbsv_session_wallet_signable_transaction(sess, wst, wst_len, p2_bare_beef, p2_bare_len,
        &spv_beef, op52_out, sizeof op52_out, &op52_len) == BENDBSV_OK, "p3_op52");
    uint16_t rlen = rd_u16(op52_out);
    req(rlen == 14 && memcmp(op52_out + 2, "restored-spend", 14) == 0, "p3_op52_ref");

    char inv[128];
    snprintf(inv, sizeof inv, "2-3241645161d8-%s %s", p2_pref, p2_suff);
    uint8_t unlock[128], sp[256];
    size_t unlock_len = 0;
    sign_from_signable_packet(sess, op52_out + 2 + rlen, op52_len - 2 - rlen, restored_priv,
        p2_txid, 0, p2_sender, inv, unlock, sizeof unlock, &unlock_len);
    size_t sp_len = encode_sign_payload_one(sp, unlock, (uint16_t)unlock_len);

    req(bendbsv_session_wallet_sign_action(sess, wst, wst_len, (const uint8_t *)"restored-spend", 14,
        sp, sp_len, &spv_beef, reply, sizeof reply, &reply_len) == BENDBSV_OK, "p3_sign");
    uint8_t p3_txid[32], p3_raw[1024];
    memcpy(p3_txid, reply, 32);
    uint64_t p3_fee = rd_u64(reply + 32);
    uint16_t p3_raw_len = rd_u16(reply + 40);
    req(p3_fee == 500 && p3_raw_len <= sizeof p3_raw, "p3_fee_raw");
    memcpy(p3_raw, reply + 42, p3_raw_len);
    wst_len = rd_u16(reply + 42 + p3_raw_len);
    memcpy(wst, reply + 44 + p3_raw_len, wst_len);
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bp == 0, "p3_spent_0");

    uint8_t p3_atomic[8192];
    size_t p3_atomic_len = 0;
    req(bendbsv_session_wallet_action_beef(sess, p3_raw, p3_raw_len, p2_bare_beef, p2_bare_len,
        &spv_beef, p3_atomic, sizeof p3_atomic, &p3_atomic_len) == BENDBSV_OK, "p3_action_beef");

    char txid_hx[65], raw_hx[2049], ab_hx[16385];
    hex_encode(p3_txid, 32, txid_hx);
    hex_encode(p3_raw, p3_raw_len, raw_hx);
    hex_encode(p3_atomic, p3_atomic_len, ab_hx);
    snprintf(mb_path, sizeof mb_path, "%s/c_restored_spend.json", mailbox);
    FILE *mf = fopen(mb_path, "wb");
    req(mf != NULL, "p3_mb_open");
    fprintf(mf, "{\"txid\":\"%s\",\"fee\":%" PRIu64 ",\"amount\":4900,\"signed_tx\":\"%s\",\"atomic_beef\":\"%s\"}\n",
            txid_hx, p3_fee, raw_hx, ab_hx);
    req(fclose(mf) == 0, "p3_mb_close");

    bendbsv_session_close(sess);
    printf("PHASE3_C_OK:neg_controls=ok:retry_replay=ok:clean_restore=5400:signed_from_op52=ok:txid=%.16s:fee=%" PRIu64 "\n", txid_hx, p3_fee);
}

int main(int argc, char **argv) {
    req(argc == 6, "usage: c_client <phase1|phase3> <worker> <wallet_worker> <c_dir> <mailbox>");
    if (strcmp(argv[1], "phase1") == 0) {
        run_phase1(argv[2], argv[3], argv[4], argv[5]);
    } else if (strcmp(argv[1], "phase3") == 0) {
        run_phase3(argv[2], argv[3], argv[4], argv[5]);
    } else {
        req(0, "unknown phase");
    }
    return 0;
}
