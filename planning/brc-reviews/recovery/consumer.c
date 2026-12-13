#include "bendbsv.h"
#include "vectors.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void req(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

static const char *status_name(bendbsv_status st) {
    switch (st) {
        case BENDBSV_OK: return "ok";
        case BENDBSV_BAD_ARGUMENT: return "bad-argument";
        case BENDBSV_INVALID_RECEIPT: return "invalid-receipt";
        case BENDBSV_UNTRUSTED_ANCHOR: return "untrusted-anchor";
        case BENDBSV_INVALID_FORMAT: return "invalid-format";
        case BENDBSV_BRC29_MISMATCH: return "brc29-mismatch";
        default: return "other";
    }
}

static void hex_prefix8(const uint8_t *b, char out[17]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        out[i * 2] = hx[(b[i] >> 4) & 0xf];
        out[i * 2 + 1] = hx[b[i] & 0xf];
    }
    out[16] = '\0';
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static void wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int b58_val(char c) {
    static const char alpha[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const char *p = strchr(alpha, c);
    return p ? (int)(p - alpha) : -1;
}

static void xprv_private_key(bendbsv_session *sess, const char *xprv, uint8_t priv_out[32]) {
    uint8_t buf[82];
    memset(buf, 0, sizeof buf);
    for (size_t i = 0; xprv[i] != '\0'; ++i) {
        int d = b58_val(xprv[i]);
        req(d >= 0, "b58_digit");
        int carry = d;
        for (int j = 81; j >= 0; --j) {
            carry += 58 * buf[j];
            buf[j] = (uint8_t)(carry & 0xff);
            carry >>= 8;
        }
        req(carry == 0, "b58_fit");
    }
    uint8_t chk[32];
    size_t chk_len = 0;
    req(bendbsv_session_hash(sess, BENDBSV_HASH_HASH256, buf, 78, chk, sizeof chk, &chk_len) == BENDBSV_OK && chk_len == 32, "xprv_chk_hash");
    req(memcmp(chk, buf + 78, 4) == 0, "xprv_chk_eq");
    req(buf[45] == 0, "xprv_zero_prefix");
    memcpy(priv_out, buf + 46, 32);
}

static size_t encode_brc29_spec(uint8_t *out, const char *pref, const char *suff, const uint8_t sender[33]) {
    size_t n = 0;
    uint16_t plen = (uint16_t)strlen(pref);
    uint16_t slen = (uint16_t)strlen(suff);
    wr_u16(out + n, 1); n += 2;
    wr_u32(out + n, 0); n += 4;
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

int main(int argc, char **argv) {
    req(argc == 3, "usage: consumer <worker> <wallet_worker>");
    bendbsv_session *sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open");

    /* 1. BRC-75 pinned vector + negative controls */
    uint8_t k75[32], p75[33], k75_pass[32], tmp32[32];
    req(bendbsv_session_brc75_key_from_mnemonic(sess, brc75_words, NULL, 0, k75) == BENDBSV_OK, "brc75_ok");
    req(memcmp(k75, brc75_priv, 32) == 0, "brc75_priv_match");
    req(bendbsv_session_public_key_from_private(sess, k75, p75) == BENDBSV_OK, "brc75_pub_ok");
    req(memcmp(p75, brc75_pub, 33) == 0, "brc75_pub_match");

    const char *bad_cs = "dial tunnel valid cry exhaust stand match purse hope since demand abandon";
    const char *bad_word = "notaword tunnel valid cry exhaust stand match purse hope since demand palace";
    const char *short_words = "dial tunnel valid cry exhaust stand match purse hope since demand";
    bendbsv_status st_b75_cs = bendbsv_session_brc75_key_from_mnemonic(sess, bad_cs, NULL, 0, tmp32);
    bendbsv_status st_b75_unk = bendbsv_session_brc75_key_from_mnemonic(sess, bad_word, NULL, 0, tmp32);
    bendbsv_status st_b75_short = bendbsv_session_brc75_key_from_mnemonic(sess, short_words, NULL, 0, tmp32);
    req(bendbsv_session_brc75_key_from_mnemonic(sess, brc75_words, (const uint8_t *)"extra-secret", 12, k75_pass) == BENDBSV_OK, "brc75_pass_ok");
    req(memcmp(k75_pass, k75, 32) != 0, "brc75_pass_distinct");

    char h1[17], h2[17];
    hex_prefix8(k75, h1);
    hex_prefix8(p75, h2);
    printf("1_brc75_vector=ok:%s:%s\n", h1, h2);
    printf("2_brc75_rejects=%s:%s:%s:pass_distinct=1\n",
           status_name(st_b75_cs), status_name(st_b75_unk), status_name(st_b75_short));

    /* 2. BRC-157 worked example + profile isolation + strict zero / >=n rejection */
    char words_buf[256];
    size_t words_len = 0;
    req(bendbsv_session_mnemonic_from_entropy(sess, brc157_entropy, sizeof brc157_entropy,
        words_buf, sizeof words_buf, &words_len) == BENDBSV_OK, "mnemonic_from_entropy");
    req(strcmp(words_buf, brc157_words) == 0, "mnemonic_words_match");

    uint8_t seed157[64];
    req(bendbsv_session_brc157_seed_from_mnemonic(sess, brc157_words, NULL, 0, seed157) == BENDBSV_OK, "brc157_seed");
    char xprv_m[128], xprv_0h[128], xprv_0h0h[128], xprv_0h1h[128];
    size_t xl = 0;
    req(bendbsv_session_hd_master(sess, seed157, 64, xprv_m, sizeof xprv_m, &xl) == BENDBSV_OK, "hd_master");
    req(bendbsv_session_hd_derive_child(sess, xprv_m, 0x80000000u, xprv_0h, sizeof xprv_0h, &xl) == BENDBSV_OK, "hd_0h");
    req(bendbsv_session_hd_derive_child(sess, xprv_0h, 0x80000000u, xprv_0h0h, sizeof xprv_0h0h, &xl) == BENDBSV_OK, "hd_0h0h");
    req(bendbsv_session_hd_derive_child(sess, xprv_0h, 0x80000001u, xprv_0h1h, sizeof xprv_0h1h, &xl) == BENDBSV_OK, "hd_0h1h");

    uint8_t root_key[32], profile1_key[32];
    xprv_private_key(sess, xprv_0h0h, root_key);
    xprv_private_key(sess, xprv_0h1h, profile1_key);
    req(memcmp(root_key, brc157_root_key, 32) == 0, "brc157_root_match");
    req(memcmp(root_key, profile1_key, 32) != 0, "profile1_distinct");
    hex_prefix8(root_key, h1);
    printf("3_brc157_root=ok:%s:profile1_distinct=1\n", h1);

    uint8_t tmp64[64];
    bendbsv_status st_z_bip39 = bendbsv_session_seed_from_mnemonic(sess, zero_mnemonic, NULL, 0, tmp64);
    bendbsv_status st_z_157 = bendbsv_session_brc157_seed_from_mnemonic(sess, zero_mnemonic, NULL, 0, tmp64);
    bendbsv_status st_gen_157 = bendbsv_session_brc157_seed_from_mnemonic(sess, ge_n_mnemonic, NULL, 0, tmp64);
    req(st_z_bip39 == BENDBSV_OK && st_z_157 == BENDBSV_INVALID_FORMAT && st_gen_157 == BENDBSV_INVALID_FORMAT, "brc157_gates");
    printf("4_brc157_entropy_gates=bip39_zero:%s:brc157_zero:%s:brc157_ge_n:%s\n",
           status_name(st_z_bip39), status_name(st_z_157), status_name(st_gen_157));

    /* 3. BRC-32 HD neuter, CKDpub parity, hardened-from-xpub refusal, bad checksum, short seed */
    char xpub_0h[128], ckd_pub1[128], ckd_priv1[128], ckd_priv1_pub[128], xtmp[128];
    req(bendbsv_session_hd_neuter(sess, xprv_0h, xpub_0h, sizeof xpub_0h, &xl) == BENDBSV_OK, "hd_neuter");
    req(bendbsv_session_hd_derive_child(sess, xpub_0h, 1u, ckd_pub1, sizeof ckd_pub1, &xl) == BENDBSV_OK, "ckd_pub1");
    req(bendbsv_session_hd_derive_child(sess, xprv_0h, 1u, ckd_priv1, sizeof ckd_priv1, &xl) == BENDBSV_OK, "ckd_priv1");
    req(bendbsv_session_hd_neuter(sess, ckd_priv1, ckd_priv1_pub, sizeof ckd_priv1_pub, &xl) == BENDBSV_OK, "ckd_priv1_neuter");
    req(strcmp(ckd_pub1, ckd_priv1_pub) == 0, "ckdpub_parity");

    bendbsv_status st_hard_pub = bendbsv_session_hd_derive_child(sess, xpub_0h, 0x80000000u, xtmp, sizeof xtmp, &xl);
    char tampered_xpub[128];
    strcpy(tampered_xpub, xpub_0h);
    size_t tlen = strlen(tampered_xpub);
    tampered_xpub[tlen - 1] = (tampered_xpub[tlen - 1] == '1') ? '2' : '1';
    bendbsv_status st_bad_chk = bendbsv_session_hd_derive_child(sess, tampered_xpub, 0u, xtmp, sizeof xtmp, &xl);
    uint8_t short15[15] = {0};
    bendbsv_status st_short_seed = bendbsv_session_hd_master(sess, short15, 15, xtmp, sizeof xtmp, &xl);
    req(st_hard_pub == BENDBSV_INVALID_FORMAT && st_bad_chk == BENDBSV_INVALID_FORMAT && st_short_seed == BENDBSV_INVALID_FORMAT, "brc32_rejects");
    printf("5_brc32_ckd=ckdpub_parity=1:hardened_xpub=%s:bad_chk=%s:short_seed=%s\n",
           status_name(st_hard_pub), status_name(st_bad_chk), status_name(st_short_seed));

    /* 4. Clean wallet restore from synthetic artifacts + negative controls (fresh session) */
    bendbsv_session_close(sess);
    sess = NULL;
    req(bendbsv_session_open(argv[1], argv[2], 20000, &sess) == BENDBSV_OK, "session_open_2");

    const uint8_t sflags = BENDBSV_FORK_ID | BENDBSV_NULLFAIL | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    uint8_t hdr_1000_arr[1][80];
    memcpy(hdr_1000_arr[0], header_1000, 80);
    bendbsv_spv_options spv = {0};
    spv.mode = BENDBSV_ATOMIC_BEEF;
    spv.script_flags = sflags;
    spv.has_anchor = 1;
    spv.script_work = 200;
    spv.base_height = 1000;
    spv.anchor_height = 1000;
    memcpy(spv.anchor_id, id_1000, 32);
    spv.minimum_fee = 1;
    spv.headers = hdr_1000_arr;
    spv.header_count = 1;

    uint8_t wst[8192];
    const uint8_t empty_wst[] = {'W', 'S', 'T', 1, 0, 0, 0, 0, 0, 0, 0, 0};
    size_t wst_len = sizeof empty_wst;
    memcpy(wst, empty_wst, wst_len);

    uint8_t spec29[128], spec29_bad[128], spec155[128];
    size_t spec29_len = encode_brc29_spec(spec29, "inv-rec", "0", sender_pub);
    size_t spec29_bad_len = encode_brc29_spec(spec29_bad, "inv-rec", "999", sender_pub);
    size_t spec155_len = encode_brc29_spec(spec155, "recv", "0", anyone_pub);

    uint8_t wrong_seed[64], wrong_root[32];
    char wxm[128], wx0[128], wx00[128];
    req(bendbsv_session_brc157_seed_from_mnemonic(sess, brc157_words, (const uint8_t *)"wrong-passphrase", 16, wrong_seed) == BENDBSV_OK, "wrong_seed");
    req(bendbsv_session_hd_master(sess, wrong_seed, 64, wxm, sizeof wxm, &xl) == BENDBSV_OK, "wxm");
    req(bendbsv_session_hd_derive_child(sess, wxm, 0x80000000u, wx0, sizeof wx0, &xl) == BENDBSV_OK, "wx0");
    req(bendbsv_session_hd_derive_child(sess, wx0, 0x80000000u, wx00, sizeof wx00, &xl) == BENDBSV_OK, "wx00");
    xprv_private_key(sess, wx00, wrong_root);

    uint8_t reply[8192];
    size_t reply_len = 0;
    bendbsv_status st_wpass = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, p29_atomic, sizeof p29_atomic, wrong_root, spec29, spec29_len, &spv, reply, sizeof reply, &reply_len);
    bendbsv_status st_wmeta = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, p29_atomic, sizeof p29_atomic, root_key, spec29_bad, spec29_bad_len, &spv, reply, sizeof reply, &reply_len);
    bendbsv_status st_wbeef = bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, tampered_atomic, sizeof tampered_atomic, root_key, spec29, spec29_len, &spv, reply, sizeof reply, &reply_len);
    req(st_wpass == BENDBSV_BRC29_MISMATCH && st_wmeta == BENDBSV_BRC29_MISMATCH && st_wbeef == BENDBSV_INVALID_RECEIPT, "restore_rejects");

    uint64_t bc = 0, bp = 0;
    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bc == 0 && bp == 0, "empty_bal");
    printf("6_restore_rejects=%s:%s:%s:empty_bal=%" PRIu64 "/%" PRIu64 "\n",
           status_name(st_wpass), status_name(st_wmeta), status_name(st_wbeef), bc, bp);

    /* 5. Valid recovery of BRC-29 (5000) + BRC-155 (3000) = 8000 sats */
    req(bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, p29_atomic, sizeof p29_atomic, root_key, spec29, spec29_len, &spv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "rec29_ok");
    req(reply_len >= 34 && memcmp(reply, p29_txid, 32) == 0, "rec29_txid");
    wst_len = rd_u16(reply + 32);
    memcpy(wst, reply + 34, wst_len);

    req(bendbsv_session_wallet_internalize_action(
        sess, wst, wst_len, p155_atomic, sizeof p155_atomic, root_key, spec155, spec155_len, &spv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "rec155_ok");
    req(reply_len >= 34 && memcmp(reply, p155_txid, 32) == 0, "rec155_txid");
    wst_len = rd_u16(reply + 32);
    memcpy(wst, reply + 34, wst_len);

    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bc == 0 && bp == 8000, "restored_bal");
    printf("7_restored_balance=%" PRIu64 "/%" PRIu64 "\n", bc, bp);

    /* 6. Spend recovered BRC-29 output (5000 -> 4400 merchant, 600 fee) and verify via BRC-9 */
    const char *inv = "2-3241645161d8-inv-rec 0";
    uint8_t child_priv[32], child_pub[33];
    req(bendbsv_session_brc42_derive_private(sess, root_key, sender_pub, 33, (const uint8_t *)inv, strlen(inv), child_priv) == BENDBSV_OK, "child_priv");
    req(bendbsv_session_public_key_from_private(sess, child_priv, child_pub) == BENDBSV_OK, "child_pub");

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

    uint8_t create_payload[32];
    size_t create_len = encode_create_payload_empty(create_payload);
    req(bendbsv_session_wallet_create_action_at_heights(
        sess, wst, wst_len, (const uint8_t *)"rec-spend-1", 11,
        spend_draft, sizeof spend_draft, create_payload, create_len,
        p29_beef, sizeof p29_beef, &sspv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "create_action");
    wst_len = rd_u16(reply);
    memcpy(wst, reply + 2, wst_len);

    uint8_t digest[32], der[80], unlock[128];
    size_t der_len = 0, unlock_len = 0;
    req(bendbsv_session_sighash_digest(sess, spend_draft, sizeof spend_draft, 0, 5000, brc29_lock, sizeof brc29_lock, 0x41u, digest) == BENDBSV_OK, "sighash");
    req(bendbsv_session_ecdsa_sign(sess, digest, child_priv, 1, der, sizeof der, &der_len) == BENDBSV_OK, "ecdsa_sign");
    req(bendbsv_session_p2pkh_unlock_script(sess, der, der_len, 0x41u, child_pub, 33, unlock, sizeof unlock, &unlock_len) == BENDBSV_OK, "p2pkh_unlock");

    bendbsv_spv_options beef_spv = spv;
    beef_spv.mode = BENDBSV_BEEF;
    uint8_t sign_payload[256];
    size_t sign_len = encode_sign_payload_one(sign_payload, unlock, (uint16_t)unlock_len);
    req(bendbsv_session_wallet_sign_action(
        sess, wst, wst_len, (const uint8_t *)"rec-spend-1", 11,
        sign_payload, sign_len, &beef_spv, reply, sizeof reply, &reply_len) == BENDBSV_OK, "sign_action");
    req(reply_len >= 42, "sign_reply_min");
    uint8_t spend_txid[32];
    memcpy(spend_txid, reply, 32);
    uint64_t fee = rd_u64(reply + 32);
    req(fee == 600, "spend_fee");
    uint16_t raw_len = rd_u16(reply + 40);
    uint8_t signed_tx[1024];
    req(raw_len <= sizeof signed_tx, "signed_tx_cap");
    memcpy(signed_tx, reply + 42, raw_len);
    size_t wst_off = 42 + raw_len;
    wst_len = rd_u16(reply + wst_off);
    memcpy(wst, reply + wst_off + 2, wst_len);

    uint8_t atomic_out[8192];
    size_t atomic_len = 0;
    req(bendbsv_session_wallet_action_beef(sess, signed_tx, raw_len, p29_beef, sizeof p29_beef,
        &beef_spv, atomic_out, sizeof atomic_out, &atomic_len) == BENDBSV_OK, "action_beef");

    bendbsv_receipt_options ropt = {0};
    ropt.mode = BENDBSV_ATOMIC_BEEF;
    ropt.script_flags = sflags;
    ropt.has_anchor = 1;
    ropt.script_work = 200;
    ropt.base_height = 1000;
    ropt.anchor_height = 1000;
    memcpy(ropt.anchor_id, id_1000, 32);
    ropt.minimum_fee = 1;
    ropt.headers = hdr_1000_arr;
    ropt.header_count = 1;
    bendbsv_recipient exp_out = { 4400, merchant_lock, sizeof merchant_lock };
    bendbsv_result vres = {0};
    req(bendbsv_session_verify_payment(sess, atomic_out, atomic_len, &ropt, &exp_out, 1, &vres) == BENDBSV_OK, "verify_payment");
    req(memcmp(vres.txid, spend_txid, 32) == 0, "verify_payment_txid");

    req(bendbsv_session_wallet_balance_breakdown(sess, wst, wst_len, (const uint8_t *)"default", 7, &bc, &bp) == BENDBSV_OK && bc == 0 && bp == 3000, "rem_bal");
    hex_prefix8(spend_txid, h1);
    printf("8_spend_verified=ok:fee=%" PRIu64 ":txid=%s:rem=%" PRIu64 "/%" PRIu64 "\n", fee, h1, bc, bp);

    bendbsv_session_close(sess);
    return 0;
}
