#include <bendbsv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *msg, bendbsv_status st) {
    fprintf(stderr, "FAIL %s (status=%d)\n", msg, (int)st);
    exit(1);
}

static void unhex(const char *h, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) exit(1);
        out[i] = (uint8_t)v;
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: consumer_brc75 <worker> <wallet_worker>\n");
        return 2;
    }
    const char *worker = argv[1];
    int cases = 0;

    /* 1. Published BRC-75 vector: mnemonic -> SHA-256(seed) privkey + compressed pubkey */
    const char *pub_phrase = "dial tunnel valid cry exhaust stand match purse hope since demand palace";
    uint8_t priv[32], want_priv[32], pub[33], want_pub[33];
    unhex("1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250", want_priv, 32);
    unhex("021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db", want_pub, 33);
    bendbsv_status st = bendbsv_brc75_key_from_mnemonic(worker, pub_phrase, NULL, 0, priv);
    if (st != BENDBSV_OK || memcmp(priv, want_priv, 32) != 0) die("brc75-published-priv", st);
    st = bendbsv_public_key_from_private(worker, priv, pub);
    if (st != BENDBSV_OK || memcmp(pub, want_pub, 33) != 0) die("brc75-published-pub", st);
    cases++;

    /* 2. BIP39 entropy -> 12-word zero vector & 24-word all-ones vector */
    uint8_t ent16[16], ent32[32];
    memset(ent16, 0x00, 16);
    memset(ent32, 0xff, 32);
    char mn[512];
    size_t mn_len = 0;
    st = bendbsv_mnemonic_from_entropy(worker, ent16, 16, mn, sizeof(mn), &mn_len);
    if (st != BENDBSV_OK || strcmp(mn, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about") != 0)
        die("brc75-zero-12w", st);
    st = bendbsv_mnemonic_from_entropy(worker, ent32, 32, mn, sizeof(mn), &mn_len);
    if (st != BENDBSV_OK || strcmp(mn, "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote") != 0)
        die("brc75-ones-24w", st);
    cases++;

    /* 3. BIP39 TREZOR passphrase vector */
    const char *zero_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    uint8_t seed[64], want_seed[64];
    unhex("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", want_seed, 64);
    st = bendbsv_seed_from_mnemonic(worker, zero_phrase, (const uint8_t *)"TREZOR", 6, seed);
    if (st != BENDBSV_OK || memcmp(seed, want_seed, 64) != 0) die("brc75-trezor-seed", st);
    cases++;

    /* 4. NFKD UTF-8 passphrase parity (C caller supplies NFKD-decomposed 'e' + U+0301 = 0x65 0xcc 0x81) */
    const uint8_t nfkd_pass[3] = {0x65, 0xcc, 0x81};
    unhex("f37f8652bf7004d4bd4ba7702e70e647f54965758656423dde58d64fa725c1e8be1b0416864e10f714c0730e46f9676079b4fd4f72fcf0c09a120ae65589c091", want_seed, 64);
    st = bendbsv_seed_from_mnemonic(worker, zero_phrase, nfkd_pass, 3, seed);
    if (st != BENDBSV_OK || memcmp(seed, want_seed, 64) != 0) die("brc75-nfkd-seed", st);
    cases++;

    /* 5. Invalid checksum mnemonic rejected */
    const char *bad_chk = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    st = bendbsv_brc75_key_from_mnemonic(worker, bad_chk, NULL, 0, priv);
    if (st == BENDBSV_OK) die("brc75-bad-checksum-accepted", st);
    cases++;

    /* 6. Unknown word rejected */
    const char *bad_word = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword";
    st = bendbsv_brc75_key_from_mnemonic(worker, bad_word, NULL, 0, priv);
    if (st == BENDBSV_OK) die("brc75-unknown-word-accepted", st);
    cases++;

    /* 7. Invalid UTF-8 passphrase byte 0x80 rejected */
    const uint8_t bad_utf8[1] = {0x80};
    st = bendbsv_seed_from_mnemonic(worker, zero_phrase, bad_utf8, 1, seed);
    if (st == BENDBSV_OK) die("brc75-bad-utf8-accepted", st);
    cases++;

    /* 8. Non-stepped entropy widths (15B, 33B) rejected */
    uint8_t ent33[33];
    memset(ent33, 0x11, 33);
    if (bendbsv_mnemonic_from_entropy(worker, ent33, 15, mn, sizeof(mn), &mn_len) == BENDBSV_OK)
        die("brc75-15b-accepted", BENDBSV_OK);
    if (bendbsv_mnemonic_from_entropy(worker, ent33, 33, mn, sizeof(mn), &mn_len) == BENDBSV_OK)
        die("brc75-33b-accepted", BENDBSV_OK);
    cases++;

    printf("C_BRC75_OK cases=%d\n", cases);
    return 0;
}
