#define _POSIX_C_SOURCE 200809L
#include <bendbsv.h>

#include <stdio.h>
#include <string.h>

#define REQ(cond) do { \
    if (!(cond)) { fprintf(stderr, "wave2_c failed at line %d\n", __LINE__); return 1; } \
} while (0)

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%s ", label);
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)buf[i]);
    putchar('\n');
}

static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex);
    if ((n & 1u) != 0 || n / 2 > cap) return 0;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned hi = (unsigned)hex[2 * i];
        unsigned lo = (unsigned)hex[2 * i + 1];
        hi = (hi >= 'a') ? (hi - 'a' + 10u) : (hi >= 'A' ? (hi - 'A' + 10u) : (hi - '0'));
        lo = (lo >= 'a') ? (lo - 'a' + 10u) : (lo >= 'A' ? (lo - 'A' + 10u) : (lo - '0'));
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

typedef struct {
    uint8_t buf[16384];
    size_t pos;
} writer;

static void w_u8(writer *w, uint8_t v) { w->buf[w->pos++] = v; }
static void w_u16(writer *w, uint16_t v) {
    w->buf[w->pos++] = (uint8_t)(v & 0xffu);
    w->buf[w->pos++] = (uint8_t)((v >> 8) & 0xffu);
}
static void w_u32(writer *w, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu);
}
static void w_u64(writer *w, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu);
}
static void w_raw(writer *w, const uint8_t *p, size_t n) {
    if (n > 0) memcpy(w->buf + w->pos, p, n);
    w->pos += n;
}
static void w_blob(writer *w, const uint8_t *p, size_t n) { w_u16(w, (uint16_t)n); w_raw(w, p, n); }
static void w_str(writer *w, const char *s) { w_blob(w, (const uint8_t *)s, strlen(s)); }
static void w_opt_str(writer *w, const char *s) {
    if (!s) { w_u8(w, 0); } else { w_u8(w, 1); w_str(w, s); }
}

static uint16_t r_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint64_t r_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *w1 = argv[1];
    const char *w2 = argv[2];
    bendbsv_status st;

    uint8_t priv1[32] = {0}; priv1[31] = 1;
    uint8_t priv2[32] = {0}; priv2[31] = 2;
    uint8_t priv42[32] = {0}; priv42[31] = 42;
    uint8_t pub1[33], pub2[33], pub42[33];
    REQ(bendbsv_public_key_from_private(w1, priv1, pub1) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w1, priv2, pub2) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w1, priv42, pub42) == BENDBSV_OK);

    /* BRC-42/43 independent oracle: both scalars 1, compressed G as HMAC
       key, affine multiplication of (1 + HMAC-SHA256(invoice)) by G. */
    char boundary[801];
    memset(boundary, 'a', sizeof boundary);
    const char *ids[] = {"\xc3\xa9", "e\xcc\x81", "a\0b", boundary, boundary};
    const size_t sizes[] = {2, 3, 3, 799, 800};
    const char *expected[] = {
        "0355b39606a283754e600b0dfbd315e38ec788dc1131f524ece61b21c6a17c2fcc",
        "03a37033cd741a31f0ded23b031c5e31dd77c2f695fa2b8495464c94ed08eeb91b",
        "03517ba0fb9c240624d4663ad29c5e65280f1bee95e290b509c75bb116e076ff02",
        "027e39c351a268a0f83950b6a6731f8e5fc91d7b5bd95ee531283dc5af08d0736f",
        "03aa8b2b5693ed8ba1fae1fa027317fb35f6e7cc65369789d4f0fd7f28a70d4bd5"
    };
    uint8_t target[33], observed[33];
    size_t written;
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        REQ(from_hex(expected[i], target, sizeof target) == 33);
        REQ(bendbsv_brc43_derive_bytes(w2, 2, "  Payments ", ids[i], sizes[i], BENDBSV_CP_SELF,
            NULL, 0, 0, 0, priv1, observed, 33, &written) == BENDBSV_OK);
        REQ(written == 33 && memcmp(target, observed, 33) == 0);
        print_hex("invoice_utf8", observed, 33);
    }
    /* U+00A0 U+212A EYRING U+3000 normalizes to keyring.
       Python brc42_child_pub(1, 1, b'2-keyring-A-a', False). */
    REQ(bendbsv_brc43_derive(w2, 2, "\xc2\xa0\xe2\x84\xaa" "EYRING\xe3\x80\x80", "A-a",
        BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) == BENDBSV_OK);
    REQ(from_hex("03f17f1e5e978482b831b881b8a4a933bde216fa5c9e570d3640df978a70416423", target, 33) == 33 && written == 33 && !memcmp(target, observed, 33));
    const char *bad_names[] = {"pay\xc2\xa0ments", "\xe2\x80\x8bpayments", ("\xc2\xa0" "AdMiN data"), "\xe3\x80\x80P scheme"};
    for (size_t i = 0; i < sizeof bad_names / sizeof bad_names[0]; ++i) {
        REQ(bendbsv_brc43_derive(w2, 2, bad_names[i], "A-a", BENDBSV_CP_SELF,
            NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    }
    /* Normalized protocol lengths and the exact BRC-72 prefix. */
    char protocol[432];
    strcpy(protocol, "abcde");
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) == BENDBSV_OK);
    REQ(from_hex("03ec4c477454b7c3733fe7f235aee577bc23874641e116d70001350f995da3a71f", target, 33) == 33 && written == 33 && !memcmp(target, observed, 33));
    strcpy(protocol, "abcd");
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    memset(protocol, 'a', 400);
    protocol[400] = 0;
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) == BENDBSV_OK);
    REQ(from_hex("0360cbc305a2b6379f62788432ffe809a661c2105281555f7178b23495f0f186c9", target, 33) == 33 && written == 33 && !memcmp(target, observed, 33));
    memset(protocol, 'a', 401);
    protocol[401] = 0;
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    memset(protocol, 'b', 430);
    memcpy(protocol, "specific linkage revelation ", 28);
    protocol[430] = 0;
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) == BENDBSV_OK);
    REQ(from_hex("0392c15ef674a6100d7c680281607c20d329c6ba868464054c0da470e24d537154", target, 33) == 33 && written == 33 && !memcmp(target, observed, 33));
    memset(protocol, 'b', 431);
    memcpy(protocol, "specific linkage revelation ", 28);
    protocol[431] = 0;
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    memset(protocol, 'a', 401);
    memcpy(protocol, "xpecific linkage revelation ", 28);
    protocol[401] = 0;
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    strcpy(protocol, "abcde protocol");
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    strcpy(protocol, "ab  cd");
    REQ(bendbsv_brc43_derive(w2, 2, protocol, "A-a", BENDBSV_CP_SELF, NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    REQ(bendbsv_brc43_derive_bytes(w2, 2, "payments", boundary, 801, BENDBSV_CP_SELF,
        NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);
    REQ(bendbsv_brc43_derive_bytes(w2, 2, "payments", "\xc0\x80", 2, BENDBSV_CP_SELF,
        NULL, 0, 0, 0, priv1, observed, 33, &written) != BENDBSV_OK);

    /* 1. BRC-43 Key Derivation */
    uint8_t brc43_self[33], brc43_any[33], brc43_priv[32], brc43_pub[33], brc43_pub_check[33];
    size_t out_len = 0;
    REQ(bendbsv_brc43_derive(w2, 2, "payments", "inv-1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                             priv1, brc43_self, sizeof brc43_self, &out_len) == BENDBSV_OK && out_len == 33);
    print_hex("brc43_self_pub", brc43_self, 33);

    REQ(bendbsv_brc43_derive(w2, 0, "public", "1", BENDBSV_CP_ANYONE, NULL, 0, 0, 0,
                             priv1, brc43_any, sizeof brc43_any, &out_len) == BENDBSV_OK && out_len == 33);
    print_hex("brc43_anyone_pub", brc43_any, 33);

    REQ(bendbsv_brc43_derive(w2, 2, "payments", "inv-42", BENDBSV_CP_EXPLICIT, pub1, 33, 1, 1,
                             priv42, brc43_priv, sizeof brc43_priv, &out_len) == BENDBSV_OK && out_len == 32);
    REQ(bendbsv_brc43_derive(w2, 2, "payments", "inv-42", BENDBSV_CP_EXPLICIT, pub42, 33, 0, 0,
                             priv1, brc43_pub, sizeof brc43_pub, &out_len) == BENDBSV_OK && out_len == 33);
    REQ(bendbsv_public_key_from_private(w1, brc43_priv, brc43_pub_check) == BENDBSV_OK);
    REQ(memcmp(brc43_pub, brc43_pub_check, 33) == 0);
    print_hex("brc43_pair_local_pub", brc43_pub_check, 33);
    print_hex("brc43_pair_pub", brc43_pub, 33);

    /* BRC-44: BRC-29 payment namespace blocks private export, allows symmetric public derivation */
    REQ(bendbsv_brc43_derive(w2, 2, "3241645161d8", "pref01 suff02", BENDBSV_CP_EXPLICIT, pub1, 33, 1, 1,
                             priv42, brc43_priv, sizeof brc43_priv, &out_len) == BENDBSV_PERMISSION_DENIED);
    REQ(bendbsv_brc43_derive(w2, 2, "3241645161d8", "pref01 suff02", BENDBSV_CP_EXPLICIT, pub1, 33, 1, 0,
                             priv42, brc43_pub_check, sizeof brc43_pub_check, &out_len) == BENDBSV_OK && out_len == 33);
    REQ(bendbsv_brc43_derive(w2, 2, "3241645161d8", "pref01 suff02", BENDBSV_CP_EXPLICIT, pub42, 33, 0, 0,
                             priv1, brc43_pub, sizeof brc43_pub, &out_len) == BENDBSV_OK && out_len == 33);
    REQ(memcmp(brc43_pub, brc43_pub_check, 33) == 0);
    print_hex("brc43_brc29_pub", brc43_pub, 33);

    /* Negative: invalid / reserved BRC-43 protocol names */
    st = bendbsv_brc43_derive(w2, 2, "bad!name", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                              priv1, brc43_self, sizeof brc43_self, &out_len);
    REQ(st == BENDBSV_INVALID_FORMAT);
    st = bendbsv_brc43_derive(w2, 2, "admin secret", "1", BENDBSV_CP_SELF, NULL, 0, 0, 0,
                              priv1, brc43_self, sizeof brc43_self, &out_len);
    REQ(st == BENDBSV_INVALID_FORMAT);

    /* 2. BRC-77 Signed Messages */
    uint8_t kid77a[32], kid77d[32];
    memset(kid77a, 0x11, 32);
    memset(kid77d, 0x22, 32);
    const uint8_t msg77a[] = "hello brc77 anyone";
    const uint8_t msg77d[] = "hello brc77 designated";
    uint8_t env[512], signer_out[33];
    size_t env_len = 0;

    REQ(bendbsv_brc77_sign(w2, 0, priv1, NULL, 0, kid77a, msg77a, sizeof(msg77a) - 1,
                           env, sizeof env, &env_len) == BENDBSV_OK);
    print_hex("brc77_anyone_env", env, env_len);
    REQ(bendbsv_brc77_verify(w2, env, env_len, msg77a, sizeof(msg77a) - 1, NULL, 0, signer_out) == BENDBSV_OK);
    REQ(memcmp(signer_out, pub1, 33) == 0);
    uint8_t bad_msg[sizeof(msg77a)];
    memcpy(bad_msg, msg77a, sizeof(msg77a) - 1);
    bad_msg[0] ^= 0x01;
    REQ(bendbsv_brc77_verify(w2, env, env_len, bad_msg, sizeof(msg77a) - 1, NULL, 0, signer_out) == BENDBSV_CRYPTO_INVALID);

    REQ(bendbsv_brc77_sign(w2, 1, priv1, pub2, 33, kid77d, msg77d, sizeof(msg77d) - 1,
                           env, sizeof env, &env_len) == BENDBSV_OK);
    print_hex("brc77_desig_env", env, env_len);
    REQ(bendbsv_brc77_verify(w2, env, env_len, msg77d, sizeof(msg77d) - 1, priv2, 32, signer_out) == BENDBSV_OK);
    REQ(memcmp(signer_out, pub1, 33) == 0);
    REQ(bendbsv_brc77_verify(w2, env, env_len, msg77d, sizeof(msg77d) - 1, priv42, 32, signer_out) == BENDBSV_WRONG_RECIPIENT);

    /* 3. BRC-78 Encrypted Messages (BRC-78 forbids well-known anyone key 1) */
    uint8_t priv7[32] = {0}; priv7[31] = 7;
    uint8_t kid78[32], iv78[32];
    memset(kid78, 0x33, 32);
    memset(iv78, 0x44, 32);
    const uint8_t pt78[] = "secret brc78 payload";
    uint8_t pt_out[256], sender_out[33];
    size_t pt_len = 0;

    REQ(bendbsv_brc78_encrypt(w2, priv1, pub2, kid78, iv78, pt78, sizeof(pt78) - 1,
                              env, sizeof env, &env_len) == BENDBSV_CRYPTO_INVALID);
    REQ(bendbsv_brc78_encrypt(w2, priv2, pub42, kid78, iv78, pt78, sizeof(pt78) - 1,
                              env, sizeof env, &env_len) == BENDBSV_OK);
    print_hex("brc78_env", env, env_len);
    REQ(bendbsv_brc78_decrypt(w2, env, env_len, priv42, sender_out, pt_out, sizeof pt_out, &pt_len) == BENDBSV_OK);
    REQ(memcmp(sender_out, pub2, 33) == 0);
    REQ(pt_len == sizeof(pt78) - 1 && memcmp(pt_out, pt78, pt_len) == 0);
    print_hex("brc78_pt", pt_out, pt_len);

    /* Negative: wrong recipient + tampered ciphertext */
    REQ(bendbsv_brc78_decrypt(w2, env, env_len, priv7, sender_out, pt_out, sizeof pt_out, &pt_len) == BENDBSV_WRONG_RECIPIENT);
    env[env_len - 1] ^= 0x01;
    REQ(bendbsv_brc78_decrypt(w2, env, env_len, priv42, sender_out, pt_out, sizeof pt_out, &pt_len) == BENDBSV_AUTH_FAILED);

    /* 4. BRC-100 Scoped Working-Set Lifecycle (Real actions100 Vectors) */
    uint8_t parent_txid[32], draft_tx[256], input_beef[512], header[80], anchor_id[32];
    uint8_t parent_script[32], unlock_sig[128], atomic_beef[1024], sender_pub[33];
    size_t draft_len, input_beef_len, parent_script_len, unlock_len, atomic_len;

    REQ(from_hex("e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa", parent_txid, 32) == 32);
    draft_len = from_hex(
        "0200000001e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0000000000ffffffff"
        "0194110000000000001976a914362995a6e6922a04e0b832a80bc56c33709a42d288ac00000000",
        draft_tx, sizeof draft_tx);
    input_beef_len = from_hex(
        "0200beef01fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100"
        "249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b120101000200000001000000000000"
        "0000000000000000000000000000000000000000000000000000ffffffff020101ffffffff018813000000000000"
        "1976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000",
        input_beef, sizeof input_beef);
    REQ(from_hex("3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938", anchor_id, 32) == 32);
    REQ(from_hex(
        "010000000000000000000000000000000000000000000000000000000000000000000000"
        "26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000",
        header, 80) == 80);
    parent_script_len = from_hex("76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac", parent_script, sizeof parent_script);
    unlock_len = from_hex(
        "47304402205bfc87225def04ac4813b81b6f9daf9b8baf8aa37f054709204108d1d0b00310022073fe8f971caaaa42"
        "7782e471ae1e351769bb945afa9f77485163181fce0618204121025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e"
        "0330e39ce92bddedcac4f9bc",
        unlock_sig, sizeof unlock_sig);
    atomic_len = from_hex(
        "01010101c1c1007680b64313159b61c7bc8947ffb5ff504e1c576d9dd1b1624e6a7052c80200beef01fde8030102"
        "0002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100249a6c5c967b9301d88b"
        "b7f67ef6749668571e71eb103c45ee069f46842b4b12020100020000000100000000000000000000000000000000"
        "00000000000000000000000000000000ffffffff020101ffffffff0188130000000000001976a9145dedfbf9ea59"
        "9dd4e3ca6a80b333c472fd0b3f6988ac00000000000200000001e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8fa"
        "f11efc597f01a1494e0c6ffa000000006a47304402207fb89d235560d61c5c15d2d317468c837c6e370f7665cd01"
        "36eeeaece1db7bd402207d0aa1f5fa1ff11a3f0fbcb9c1aa5351e2dfd590e22621dd272cbbf7d72024a64121025c"
        "bdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bcffffffff02b80b0000000000001976"
        "a91400d906c5dda8e97ca9368f5042d286dcd4fb9e2588acdc05000000000000015100000000",
        atomic_beef, sizeof atomic_beef);
    REQ(from_hex("02e22fbe15c0af8ccc5780c0735f84dbe9a790badee8245c06c7ca37331cb36980", sender_pub, 33) == 33);

    uint8_t headers_arr[1][80];
    memcpy(headers_arr[0], header, 80);
    bendbsv_spv_options spv_beef = {
        .mode = 0, .script_flags = 25, .has_anchor = 1, .has_finality = 0,
        .script_work = 4096, .base_height = 1000, .anchor_height = 1000,
        .minimum_fee = 0, .finality_height = 0, .finality_mtp = 0,
        .headers = headers_arr, .header_count = 1,
    };
    memcpy(spv_beef.anchor_id, anchor_id, 32);

    bendbsv_spv_options spv_atomic = spv_beef;
    spv_atomic.mode = 1;

    /* BRC-100 page containing the funding outpoint. The same package
       with a different amount must not be returned. */
    writer selected = { .pos = 0 };
    w_u16(&selected, 1);
    w_raw(&selected, parent_txid, 32);
    w_u32(&selected, 0);
    w_str(&selected, "default");
    w_u16(&selected, 0);
    size_t amount_pos = selected.pos;
    w_u64(&selected, 5000);
    w_u8(&selected, 1);
    w_u64(&selected, 1);
    uint8_t page_beef[512];
    size_t page_len = 0;
    REQ(bendbsv_wallet_page_beef(w2, selected.buf, selected.pos, input_beef, input_beef_len,
        &spv_beef, page_beef, sizeof page_beef, &page_len) == BENDBSV_OK);
    REQ(page_len == input_beef_len && !memcmp(page_beef, input_beef, page_len));
    print_hex("page_beef", page_beef, page_len);
    selected.buf[amount_pos] ^= 1;
    REQ(bendbsv_wallet_page_beef(w2, selected.buf, selected.pos, input_beef, input_beef_len,
        &spv_beef, page_beef, sizeof page_beef, &page_len) == BENDBSV_INVALID_RECEIPT);

    /* Build initial WST1 state tracking parent_tx:0 (5000 sats, Unspent) */
    writer w_init = { .pos = 0 };
    w_raw(&w_init, (const uint8_t *)"WST\x01", 4);
    w_u16(&w_init, 0); /* 0 drafts */
    w_u16(&w_init, 0); /* 0 released */
    w_u16(&w_init, 1); /* 1 tracked output */
    w_raw(&w_init, parent_txid, 32);
    w_u32(&w_init, 0);
    w_u64(&w_init, 5000);
    w_blob(&w_init, parent_script, parent_script_len);
    w_opt_str(&w_init, "default");
    w_u16(&w_init, 0); /* 0 tags */
    w_opt_str(&w_init, NULL);
    w_u8(&w_init, 0); /* Unspent */
    w_u16(&w_init, 0); /* 0 noSendTxids */

    /* Build create payload reserving parent_tx:0 + tracking output 0 in change-basket */
    writer w_cp = { .pos = 0 };
    w_u8(&w_cp, 0); /* noSend = false */
    w_u16(&w_cp, 1); /* 1 source */
    w_raw(&w_cp, parent_txid, 32);
    w_u16(&w_cp, 1);
    w_u64(&w_cp, 5000);
    w_blob(&w_cp, parent_script, parent_script_len);
    w_u16(&w_cp, 1); /* 1 reserved outpoint */
    w_raw(&w_cp, parent_txid, 32);
    w_u32(&w_cp, 0);
    w_u16(&w_cp, 1); /* 1 new output spec */
    w_u32(&w_cp, 0);
    w_opt_str(&w_cp, "change-basket");
    w_u16(&w_cp, 1);
    w_str(&w_cp, "chg");
    w_opt_str(&w_cp, NULL);
    w_u16(&w_cp, 0); /* 0 sendWith */

    static uint8_t resp[16384];
    size_t resp_len = 0;

    /* 4a. createAction(ref-abort-01) -> dup/conflict negatives -> abortAction -> sign rejected */
    const uint8_t ref_abort[] = "ref-abort-01";
    const uint8_t ref_conf[] = "ref-conflict-02";
    REQ(bendbsv_wallet_create_action(w2, w_init.buf, w_init.pos, ref_abort, sizeof(ref_abort) - 1,
                                     draft_tx, draft_len, w_cp.buf, w_cp.pos,
                                     input_beef, input_beef_len, &spv_beef,
                                     resp, sizeof resp, &resp_len) == BENDBSV_OK);
    uint16_t st_abort_len = r_u16(resp);
    REQ(2u + st_abort_len <= resp_len);
    static uint8_t st_after_create_abort[16384];
    memcpy(st_after_create_abort, resp + 2, st_abort_len);
    uint8_t abort_result[2048], abort_raw[1024];
    size_t abort_len, abort_raw_len;
    REQ(bendbsv_wallet_signable_transaction(w2, st_after_create_abort, st_abort_len, input_beef, input_beef_len, &spv_beef,
        abort_result, sizeof abort_result, &abort_len) == BENDBSV_OK);
    REQ(abort_len > 2);
    size_t abort_ref_len = r_u16(abort_result);
    REQ(abort_ref_len && abort_ref_len + 2 < abort_len);
    const uint8_t *abort_ref = abort_result + 2;
    const uint8_t *abort_packet = abort_ref + abort_ref_len;
    size_t abort_packet_len = abort_len - 2 - abort_ref_len;
    REQ(bendbsv_wallet_atomic_subject(w2, abort_packet, abort_packet_len, abort_raw, sizeof abort_raw, &abort_raw_len) == BENDBSV_OK);
    REQ(abort_raw_len == draft_len && !memcmp(abort_raw, draft_tx, draft_len));
    print_hex("abort_partial", abort_packet, abort_packet_len);
    print_hex("create_abort_state", st_after_create_abort, st_abort_len);
    print_hex("create_abort_events", resp + 2 + st_abort_len, resp_len - 2 - st_abort_len);

    REQ(bendbsv_wallet_create_action(w2, st_after_create_abort, st_abort_len, abort_ref, abort_ref_len,
                                     draft_tx, draft_len, w_cp.buf, w_cp.pos,
                                     input_beef, input_beef_len, &spv_beef,
                                     resp, sizeof resp, &resp_len) == BENDBSV_DUPLICATE_REFERENCE);
    REQ(bendbsv_wallet_create_action(w2, st_after_create_abort, st_abort_len, ref_conf, sizeof(ref_conf) - 1,
                                     draft_tx, draft_len, w_cp.buf, w_cp.pos,
                                     input_beef, input_beef_len, &spv_beef,
                                     resp, sizeof resp, &resp_len) == BENDBSV_OUTPOINT_RESERVED);

    static uint8_t st_after_abort[16384];
    size_t st_after_abort_len = 0;
    REQ(bendbsv_wallet_abort_action(w2, st_after_create_abort, st_abort_len, abort_ref, abort_ref_len,
                                    st_after_abort, sizeof st_after_abort, &st_after_abort_len) == BENDBSV_OK);
    print_hex("abort_state", st_after_abort, st_after_abort_len);

    /* Sign payload with real unlock_sig */
    writer w_sp = { .pos = 0 };
    w_u8(&w_sp, 0); /* noSend = false */
    w_u16(&w_sp, 1); /* 1 spend */
    w_u32(&w_sp, 0);
    w_blob(&w_sp, unlock_sig, unlock_len);
    w_u8(&w_sp, 0); /* no seq override */
    w_u16(&w_sp, 0); /* 0 sendWith */

    REQ(bendbsv_wallet_sign_action(w2, st_after_abort, st_after_abort_len, abort_ref, abort_ref_len,
                                   w_sp.buf, w_sp.pos, &spv_beef,
                                   resp, sizeof resp, &resp_len) == BENDBSV_RELEASED_REFERENCE);

    /* 4b. createAction(ref-alpha-01) -> tampered sig rejected -> signAction ok -> re-sign rejected */
    const uint8_t ref_alpha[] = "ref-alpha-01";
    REQ(bendbsv_wallet_create_action(w2, st_after_abort, st_after_abort_len, ref_alpha, sizeof(ref_alpha) - 1,
                                     draft_tx, draft_len, w_cp.buf, w_cp.pos,
                                     input_beef, input_beef_len, &spv_beef,
                                     resp, sizeof resp, &resp_len) == BENDBSV_OK);
    uint16_t st_alpha_len = r_u16(resp);
    static uint8_t st_after_alpha[16384];
    memcpy(st_after_alpha, resp + 2, st_alpha_len);
    uint8_t alpha_result[2048], alpha_raw[1024];
    size_t alpha_len, alpha_raw_len;
    REQ(bendbsv_wallet_signable_transaction(w2, st_after_alpha, st_alpha_len, input_beef, input_beef_len, &spv_beef,
        alpha_result, sizeof alpha_result, &alpha_len) == BENDBSV_OK);
    REQ(alpha_len > 2);
    size_t alpha_ref_len = r_u16(alpha_result);
    REQ(alpha_ref_len && alpha_ref_len + 2 < alpha_len);
    const uint8_t *alpha_ref = alpha_result + 2;
    const uint8_t *alpha_packet = alpha_ref + alpha_ref_len;
    size_t alpha_packet_len = alpha_len - 2 - alpha_ref_len;
    REQ(bendbsv_wallet_atomic_subject(w2, alpha_packet, alpha_packet_len, alpha_raw, sizeof alpha_raw, &alpha_raw_len) == BENDBSV_OK);
    REQ(alpha_raw_len == draft_len && !memcmp(alpha_raw, draft_tx, draft_len));
    print_hex("alpha_partial", alpha_packet, alpha_packet_len);
    print_hex("create_alpha_state", st_after_alpha, st_alpha_len);

    /* Negative: 1-bit tampered unlocking script */
    writer w_sp_bad = w_sp;
    w_sp_bad.buf[16] ^= 0x01;
    REQ(bendbsv_wallet_sign_action(w2, st_after_alpha, st_alpha_len, alpha_ref, alpha_ref_len,
                                   w_sp_bad.buf, w_sp_bad.pos, &spv_beef,
                                   resp, sizeof resp, &resp_len) == BENDBSV_SCRIPT_INVALID);

    REQ(bendbsv_wallet_sign_action(w2, st_after_alpha, st_alpha_len, alpha_ref, alpha_ref_len,
                                   w_sp.buf, w_sp.pos, &spv_beef,
                                   resp, sizeof resp, &resp_len) == BENDBSV_OK);
    REQ(resp_len > 42);
    uint64_t fee = r_u64(resp + 32);
    REQ(fee == 500);
    uint16_t signed_tx_len = r_u16(resp + 40);
    const uint8_t *signed_tx_ptr = resp + 42;
    uint16_t st_signed_len = r_u16(signed_tx_ptr + signed_tx_len);
    const uint8_t *st_signed_ptr = signed_tx_ptr + signed_tx_len + 2;
    const uint8_t *sign_evs_ptr = st_signed_ptr + st_signed_len;
    size_t sign_evs_len = (size_t)(resp + resp_len - sign_evs_ptr);
    print_hex("sign_txid", resp, 32);
    printf("sign_fee %llu\n", (unsigned long long)fee);
    print_hex("sign_tx", signed_tx_ptr, signed_tx_len);
    print_hex("sign_state", st_signed_ptr, st_signed_len);
    print_hex("sign_events", sign_evs_ptr, sign_evs_len);
    uint8_t delivered[2048];
    size_t delivered_len;
    REQ(bendbsv_wallet_action_beef(w2, signed_tx_ptr, signed_tx_len, input_beef, input_beef_len, &spv_beef,
        delivered, sizeof delivered, &delivered_len) == BENDBSV_OK);
    REQ(delivered_len > 36 && !memcmp(delivered + 4, resp, 32));
    REQ(bendbsv_wallet_atomic_subject(w2, delivered, delivered_len, alpha_raw, sizeof alpha_raw, &alpha_raw_len) == BENDBSV_OK);
    REQ(alpha_raw_len == signed_tx_len && !memcmp(alpha_raw, signed_tx_ptr, signed_tx_len));
    print_hex("sign_atomic", delivered, delivered_len);
    REQ(bendbsv_wallet_signable_transaction(w2, st_signed_ptr, st_signed_len, input_beef, input_beef_len, &spv_beef,
        delivered, sizeof delivered, &delivered_len) == BENDBSV_BAD_ARGUMENT);

    static uint8_t st_signed_copy[16384];
    memcpy(st_signed_copy, st_signed_ptr, st_signed_len);
    REQ(bendbsv_wallet_sign_action(w2, st_signed_copy, st_signed_len, alpha_ref, alpha_ref_len,
                                   w_sp.buf, w_sp.pos, &spv_beef,
                                   resp, sizeof resp, &resp_len) == BENDBSV_INVALID_TRANSITION);

    /* 4c. internalizeAction (BRC-29 wallet-payment + BRC-46 basket insertion) */
    const uint8_t empty_wst1[12] = {'W','S','T',1, 0,0, 0,0, 0,0, 0,0};
    writer w_specs = { .pos = 0 };
    w_u16(&w_specs, 2);
    /* Output 0: BRC-29 wallet payment */
    w_u32(&w_specs, 0);
    w_u8(&w_specs, 0);
    w_str(&w_specs, "pref01");
    w_str(&w_specs, "suff02");
    w_blob(&w_specs, sender_pub, 33);
    /* Output 1: BRC-46 basket insertion */
    w_u32(&w_specs, 1);
    w_u8(&w_specs, 1);
    w_str(&w_specs, "tokens-basket");
    w_opt_str(&w_specs, "{\"memo\":\"verified\"}");
    w_u16(&w_specs, 1);
    w_str(&w_specs, "asset-tag");

    REQ(bendbsv_wallet_internalize_action(w2, empty_wst1, sizeof empty_wst1,
                                          atomic_beef, atomic_len, priv42,
                                          w_specs.buf, w_specs.pos, &spv_atomic,
                                          resp, sizeof resp, &resp_len) == BENDBSV_OK);
    uint16_t st_int_len = r_u16(resp + 32);
    uint8_t intern_txid[32];
    memcpy(intern_txid, resp, 32);
    print_hex("intern_txid", intern_txid, 32);
    print_hex("intern_state", resp + 34, st_int_len);
    print_hex("intern_events", resp + 34 + st_int_len, resp_len - 34 - st_int_len);

    /* Reimport the fixture into a separate state with an application basket name. */
    writer release_specs = w_specs;
    static const uint8_t original_basket[] = "tokens-basket";
    static const uint8_t release_basket[] = "tokens assets";
    size_t basket_offset = 0;
    while (basket_offset + sizeof original_basket - 1 <= release_specs.pos &&
           memcmp(release_specs.buf + basket_offset, original_basket, sizeof original_basket - 1)) ++basket_offset;
    REQ(basket_offset + sizeof original_basket - 1 <= release_specs.pos);
    memcpy(release_specs.buf + basket_offset, release_basket, sizeof release_basket - 1);
    REQ(bendbsv_wallet_internalize_action(w2, empty_wst1, sizeof empty_wst1,
        atomic_beef, atomic_len, priv42, release_specs.buf, release_specs.pos, &spv_atomic,
        resp, sizeof resp, &resp_len) == BENDBSV_OK);
    size_t releasable_len = r_u16(resp + 32);
    const uint8_t *releasable = resp + 34;

    /* BRC-46 release changes only the exact basket field of the tracked output. */
    const uint8_t basket_marker[] = "\1\15\0tokens assets";
    size_t marker = 0;
    while (marker + sizeof basket_marker - 1 <= releasable_len &&
           memcmp(releasable + marker, basket_marker, sizeof basket_marker - 1)) ++marker;
    REQ(marker + sizeof basket_marker - 1 <= releasable_len);
    uint8_t basket_point[36] = {0}, released[BENDBSV_MAX_REPLY_BYTES];
    memcpy(basket_point, intern_txid, 32);
    basket_point[32] = 1;
    size_t released_len = 0;
    REQ(bendbsv_wallet_relinquish_output(w2, releasable, releasable_len, (const uint8_t *)"other tokens", 12,
        basket_point, released, sizeof released, &released_len) == BENDBSV_INVALID_TRANSITION);
    REQ(released_len == 0);
    basket_point[32] = 2;
    REQ(bendbsv_wallet_relinquish_output(w2, releasable, releasable_len, release_basket, sizeof release_basket - 1,
        basket_point, released, sizeof released, &released_len) == BENDBSV_INVALID_TRANSITION);
    REQ(released_len == 0);
    basket_point[32] = 1;
    bendbsv_session *release_session = NULL;
    REQ(bendbsv_session_open(w1, w2, 5000, &release_session) == BENDBSV_OK);
    REQ(bendbsv_session_wallet_relinquish_output(release_session, releasable, releasable_len,
        release_basket, sizeof release_basket - 1, basket_point, released, sizeof released, &released_len) == BENDBSV_OK);
    REQ(released_len == releasable_len - sizeof basket_marker + 2);
    REQ(!memcmp(released, releasable, marker) && released[marker] == 0);
    REQ(!memcmp(released + marker + 1, releasable + marker + sizeof basket_marker - 1, released_len - marker - 1));
    print_hex("relinquished_state", released, released_len);
    REQ(bendbsv_session_wallet_relinquish_output(release_session, released, released_len,
        release_basket, sizeof release_basket - 1, basket_point, NULL, 0, NULL) == BENDBSV_INVALID_TRANSITION);
    bendbsv_session_close(release_session);

    /* Negative: untrusted anchor */
    bendbsv_spv_options spv_no_anchor = spv_atomic;
    spv_no_anchor.has_anchor = 0;
    REQ(bendbsv_wallet_internalize_action(w2, empty_wst1, sizeof empty_wst1,
                                          atomic_beef, atomic_len, priv42,
                                          w_specs.buf, w_specs.pos, &spv_no_anchor,
                                          resp, sizeof resp, &resp_len) == BENDBSV_UNTRUSTED_ANCHOR);

    /* Negative: wrong BRC-29 suffix */
    writer w_specs_bad = { .pos = 0 };
    w_u16(&w_specs_bad, 1);
    w_u32(&w_specs_bad, 0);
    w_u8(&w_specs_bad, 0);
    w_str(&w_specs_bad, "pref01");
    w_str(&w_specs_bad, "wrong-suffix");
    w_blob(&w_specs_bad, sender_pub, 33);
    REQ(bendbsv_wallet_internalize_action(w2, empty_wst1, sizeof empty_wst1,
                                          atomic_beef, atomic_len, priv42,
                                          w_specs_bad.buf, w_specs_bad.pos, &spv_atomic,
                                          resp, sizeof resp, &resp_len) == BENDBSV_BRC29_MISMATCH);

    /* The published worker fixture's Atomic BEEF ends with its 201-byte subject. */
    REQ(bendbsv_wallet_atomic_subject(w2, atomic_beef, atomic_len, resp, sizeof resp, &resp_len) == BENDBSV_OK);
    REQ(resp_len == 201 && !memcmp(resp, atomic_beef + 205, resp_len));
    REQ(bendbsv_wallet_atomic_subject(w2, atomic_beef, atomic_len - 1, resp, sizeof resp, &resp_len) == BENDBSV_BAD_ARGUMENT);
    for (unsigned pass = 0; pass < 3; ++pass) {
        writer hist = { .pos = 0 };
        w_u8(&hist, 0); w_u8(&hist, pass == 2);
        w_u32(&hist, 10); w_u32(&hist, pass == 1 ? 10 : 0);
        w_u16(&hist, 2); w_str(&hist, "pay"); w_str(&hist, "odd");
        w_u16(&hist, 11);
        for (unsigned i = 0; i < 11; ++i) {
            uint8_t id[32] = { (uint8_t)i };
            w_raw(&hist, id, 32); w_u64(&hist, i + 1);
            w_u16(&hist, 1 + i % 2); w_str(&hist, "pay");
            if (i % 2) w_str(&hist, "odd");
        }
        REQ(bendbsv_wallet_list_actions(w2, hist.buf, hist.pos, resp, sizeof resp, &resp_len) == BENDBSV_OK);
        unsigned n = pass == 2 ? 5 : pass == 1 ? 1 : 10;
        REQ(resp_len == 6 + 32*n && resp[0] == (pass == 2 ? 5 : 11) && r_u16(resp+4) == n);
        for (unsigned i = 0; i < n; ++i)
            REQ(resp[6+32*i] == (pass == 2 ? 2*i+1 : pass == 1 ? 10 : i));
        hist.buf[0] = 2;
        REQ(bendbsv_wallet_list_actions(w2, hist.buf, hist.pos, resp, sizeof resp, &resp_len) == BENDBSV_PERMISSION_DENIED);
        REQ(bendbsv_wallet_list_actions(w2, hist.buf, hist.pos-1, resp, sizeof resp, &resp_len) == BENDBSV_BAD_ARGUMENT);
    }

    /* 4d. listOutputs (authorized + permission-denied) */
    writer w_q = { .pos = 0 };
    w_u8(&w_q, 0); /* authorized */
    w_u8(&w_q, 0); /* tagMode = any */
    w_u32(&w_q, 100); /* limit */
    w_u32(&w_q, 0); /* offset */
    w_opt_str(&w_q, "default");
    w_u16(&w_q, 0); /* 0 tag filters */
    w_u16(&w_q, 2); /* 2 rows */
    /* row 0 */
    w_raw(&w_q, intern_txid, 32);
    w_u32(&w_q, 0);
    w_str(&w_q, "default");
    w_u16(&w_q, 0);
    w_u64(&w_q, 3000);
    w_u8(&w_q, 1);
    w_u64(&w_q, 100);
    /* row 1 */
    w_raw(&w_q, intern_txid, 32);
    w_u32(&w_q, 1);
    w_str(&w_q, "tokens-basket");
    w_u16(&w_q, 1);
    w_str(&w_q, "asset-tag");
    w_u64(&w_q, 1500);
    w_u8(&w_q, 1);
    w_u64(&w_q, 101);

    REQ(bendbsv_wallet_list_outputs(w2, w_q.buf, w_q.pos, resp, sizeof resp, &resp_len) == BENDBSV_OK);
    print_hex("list_out", resp, resp_len);

    /* The C wire requires an explicit limit. Compare with the JS default. */
    for (unsigned offset = 0; offset <= 10; offset += 10) {
        writer page = { .pos = 0 };
        w_u8(&page, 0);
        w_u8(&page, 0);
        w_u32(&page, 10);
        w_u32(&page, offset);
        w_opt_str(&page, "default");
        w_u16(&page, 0);
        w_u16(&page, 11);
        for (unsigned i = 0; i < 11; ++i) {
            w_raw(&page, intern_txid, 32);
            w_u32(&page, i);
            w_str(&page, "default");
            w_u16(&page, 0);
            w_u64(&page, 3000);
            w_u8(&page, 1);
            w_u64(&page, 100);
        }
        REQ(bendbsv_wallet_list_outputs(w2, page.buf, page.pos, resp, sizeof resp, &resp_len) == BENDBSV_OK);
        print_hex(offset ? "list_page_10" : "list_page_0", resp, resp_len);
    }

    /* -1 starts at the newest, -2 skips one. The later duplicate must
       never displace the original row when changing page direction. */
    for (unsigned skip = 0; skip <= 1; ++skip) {
        writer page = { .pos = 0 };
        w_u8(&page, 0);
        w_u8(&page, 3);
        w_u32(&page, 2);
        w_u32(&page, skip);
        w_opt_str(&page, "default");
        w_u16(&page, 1);
        w_str(&page, "pay");
        w_u16(&page, 6);
        for (unsigned i = 0; i < 6; ++i) {
            w_raw(&page, intern_txid, 32);
            w_u32(&page, i == 5 ? 0 : i);
            w_str(&page, "default");
            w_u16(&page, 1);
            w_str(&page, i == 3 ? "other" : "pay");
            w_u64(&page, 3000 + i);
            w_u8(&page, i != 4);
            w_u64(&page, 100 + i);
        }
        REQ(bendbsv_wallet_list_outputs(w2, page.buf, page.pos, resp, sizeof resp, &resp_len) == BENDBSV_OK);
        print_hex(skip ? "list_minus_two" : "list_minus_one", resp, resp_len);
    }

    writer w_q_denied = w_q;
    w_q_denied.buf[0] = 2; /* denied */
    REQ(bendbsv_wallet_list_outputs(w2, w_q_denied.buf, w_q_denied.pos, resp, sizeof resp, &resp_len) == BENDBSV_PERMISSION_DENIED);

    return 0;
}
