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
        fprintf(stderr, "Usage: consumer_brc32 <worker> <wallet_worker>\n");
        return 2;
    }
    const char *worker = argv[1];
    int cases = 0;
    char buf[256], buf2[256], xpub[256];
    size_t len = 0;

    /* 1. BIP32 Test Vector 1: seed 0001..0f -> m, m/0', m/0'/1, m/0'/1/2'/2/1000000000 */
    uint8_t seed1[16];
    unhex("000102030405060708090a0b0c0d0e0f", seed1, 16);
    bendbsv_status st = bendbsv_hd_master(worker, seed1, 16, buf, sizeof(buf), &len);
    if (st != BENDBSV_OK || strcmp(buf, "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi") != 0)
        die("bip32-v1-m-xprv", st);
    cases++;

    st = bendbsv_hd_neuter(worker, buf, xpub, sizeof(xpub), &len);
    if (st != BENDBSV_OK || strcmp(xpub, "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8") != 0)
        die("bip32-v1-m-xpub", st);
    cases++;

    /* m/0' */
    st = bendbsv_hd_derive_child(worker, buf, 0x80000000u, buf2, sizeof(buf2), &len);
    if (st != BENDBSV_OK || strcmp(buf2, "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7") != 0)
        die("bip32-v1-m0h-xprv", st);
    st = bendbsv_hd_neuter(worker, buf2, xpub, sizeof(xpub), &len);
    if (st != BENDBSV_OK || strcmp(xpub, "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw") != 0)
        die("bip32-v1-m0h-xpub", st);
    cases++;

    /* CKDpub(xpub(m/0'), 1) == neuter(CKDpriv(xprv(m/0'), 1)) */
    char pub1[256], priv1[256], pub1_from_priv[256];
    st = bendbsv_hd_derive_child(worker, xpub, 1u, pub1, sizeof(pub1), &len);
    if (st != BENDBSV_OK || strcmp(pub1, "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ") != 0)
        die("bip32-v1-ckdpub", st);
    st = bendbsv_hd_derive_child(worker, buf2, 1u, priv1, sizeof(priv1), &len);
    if (st != BENDBSV_OK) die("bip32-v1-ckdpriv-1", st);
    st = bendbsv_hd_neuter(worker, priv1, pub1_from_priv, sizeof(pub1_from_priv), &len);
    if (st != BENDBSV_OK || strcmp(pub1, pub1_from_priv) != 0) die("bip32-v1-ckdpub-neuter-eq", st);
    cases++;

    /* Hardened child from xpub MUST fail closed */
    st = bendbsv_hd_derive_child(worker, xpub, 0x80000000u, buf, sizeof(buf), &len);
    if (st == BENDBSV_OK) die("bip32-hardened-from-xpub-accepted", st);
    cases++;

    /* Finish Vector 1 deep path m/0'/1/2'/2/1000000000 */
    char cur[256], nxt[256];
    strcpy(cur, priv1);
    uint32_t rest[3] = {0x80000002u, 2u, 1000000000u};
    for (int i = 0; i < 3; ++i) {
        st = bendbsv_hd_derive_child(worker, cur, rest[i], nxt, sizeof(nxt), &len);
        if (st != BENDBSV_OK) die("bip32-v1-deep", st);
        strcpy(cur, nxt);
    }
    if (strcmp(cur, "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76") != 0)
        die("bip32-v1-deep-xprv", st);
    cases++;

    /* 2. BIP32 Test Vector 2: 64-byte seed -> m -> m/0 -> m/0/2147483647' */
    uint8_t seed2[64];
    unhex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", seed2, 64);
    st = bendbsv_hd_master(worker, seed2, 64, cur, sizeof(cur), &len);
    if (st != BENDBSV_OK || strcmp(cur, "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U") != 0)
        die("bip32-v2-m", st);
    st = bendbsv_hd_derive_child(worker, cur, 0u, nxt, sizeof(nxt), &len);
    if (st != BENDBSV_OK) die("bip32-v2-m0", st);
    st = bendbsv_hd_derive_child(worker, nxt, 0xffffffffu, cur, sizeof(cur), &len);
    if (st != BENDBSV_OK || strcmp(cur, "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9") != 0)
        die("bip32-v2-m0-maxhard", st);
    cases++;

    /* 3. Short 15-byte seed rejected */
    st = bendbsv_hd_master(worker, seed1, 15, buf, sizeof(buf), &len);
    if (st == BENDBSV_OK) die("bip32-short-seed-accepted", st);
    cases++;

    /* 4. Bad Base58Check checksum xpub rejected */
    char bad_xpub[256];
    strcpy(bad_xpub, xpub);
    bad_xpub[strlen(bad_xpub) - 1] = bad_xpub[strlen(bad_xpub) - 1] == 'w' ? 'x' : 'w';
    st = bendbsv_hd_derive_child(worker, bad_xpub, 0u, buf, sizeof(buf), &len);
    if (st == BENDBSV_OK) die("bip32-bad-checksum-accepted", st);
    cases++;

    printf("C_BRC32_OK cases=%d\n", cases);
    return 0;
}
