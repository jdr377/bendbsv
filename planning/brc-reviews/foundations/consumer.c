#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "bendbsv.h"
#include "vectors.h"

int main(int argc, char **argv) {
    assert(argc == 3);
    const char *worker = argv[1];
    bendbsv_result result;
    uint8_t buf[256], hash[32];
    size_t n;
    assert(bendbsv_inspect_raw_tx(worker, raw, sizeof raw, &result) == BENDBSV_OK);
    assert(!memcmp(result.txid, txid, 32) && !memcmp(result.amount_le, first, 8));
    assert(bendbsv_inspect_raw_tx(worker, wide, sizeof wide, &result) == BENDBSV_OK);
    assert(bendbsv_inspect_raw_tx(worker, nonminimal, sizeof nonminimal, &result) == BENDBSV_NON_MINIMAL);
    assert(bendbsv_inspect_raw_tx(worker, raw, sizeof raw - 1, &result) == BENDBSV_TRUNCATED);
    memcpy(buf, raw, sizeof raw);
    buf[sizeof raw] = 0;
    assert(bendbsv_inspect_raw_tx(worker, buf, sizeof raw + 1, &result) == BENDBSV_TRAILING);
    assert(bendbsv_inspect_raw_tx(worker, frame, sizeof frame, &result) == BENDBSV_TOO_LONG);
    assert(bendbsv_tx_input_outpoints(worker, raw, sizeof raw, buf, sizeof buf, &n) == BENDBSV_OK);
    assert(n == sizeof point && !memcmp(buf, point, n));
    const char *assembly = "OP_DUP OP_HASH160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba OP_EQUALVERIFY OP_CHECKSIG";
    const char *sasm = "dup hash160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba equalverify checksig";
    assert(bendbsv_asm_decode(worker, assembly, buf, sizeof buf, &n) == BENDBSV_OK);
    assert(n == sizeof script && !memcmp(buf, script, n));
    assert(bendbsv_asm_encode(worker, script, sizeof script, (char *)buf, sizeof buf, &n) == BENDBSV_OK);
    assert(strlen(assembly) == n && !memcmp(buf, assembly, n));
    const uint8_t broken[] = {76, 2, 1};
    assert(bendbsv_asm_encode(worker, broken, sizeof broken, (char *)buf, sizeof buf, &n) == BENDBSV_INVALID_FORMAT);
    printf("C short ASM: %d\n", bendbsv_asm_decode(worker, sasm, buf, sizeof buf, &n));
    assert(bendbsv_p2pkh_lock_script(worker, pkh, buf) == BENDBSV_OK && !memcmp(buf, lock, 25));
    assert(bendbsv_p2pkh_unlock_script(worker, sig, sizeof sig, 65, pub, sizeof pub, buf, sizeof buf, &n) == BENDBSV_OK);
    assert(n == sizeof unlock && !memcmp(buf, unlock, n));
    assert(bendbsv_sighash_digest(worker, draft, sizeof draft, 0, 100000, lock, sizeof lock, 65, hash) == BENDBSV_OK);
    assert(!memcmp(hash, sighash, 32));
    assert(bendbsv_ecdsa_verify(worker, hash, sig, sizeof sig, pub, 33, 1) == BENDBSV_OK);
    assert(bendbsv_ecdsa_verify(worker, hash, sig, sizeof sig, wrong_pub, 33, 1) == BENDBSV_CRYPTO_INVALID);
    memcpy(buf, sig, sizeof sig);
    buf[sizeof sig - 1] ^= 1;
    assert(bendbsv_ecdsa_verify(worker, hash, buf, sizeof sig, pub, 33, 1) == BENDBSV_CRYPTO_INVALID);
    assert(bendbsv_sighash_digest(worker, draft, sizeof draft, 0, 100001, lock, sizeof lock, 65, hash) == BENDBSV_OK);
    assert(bendbsv_ecdsa_verify(worker, hash, sig, sizeof sig, pub, 33, 1) == BENDBSV_CRYPTO_INVALID);
    uint8_t secret[32];
    memset(secret, 7, sizeof secret);
    for (unsigned level = 0; level <= 2; ++level) {
#define DERIVE(name, private_mode) bendbsv_brc43_derive(argv[2], level, name, "1", BENDBSV_CP_SELF, NULL, 0, 1, private_mode, secret, buf, sizeof buf, &n)
        assert(DERIVE("  AdMiNtest ", 0) == BENDBSV_INVALID_FORMAT);
        assert(DERIVE("  AdMiNtest ", 1) == BENDBSV_INVALID_FORMAT);
        assert(DERIVE("  3241645161D8 ", 1) == BENDBSV_PERMISSION_DENIED);
        assert(DERIVE("  3241645161D8 ", 0) == BENDBSV_OK);
        assert(DERIVE("3241645161d8x", 1) == BENDBSV_OK);
#undef DERIVE
    }
    puts("C foundations OK");
    return 0;
}
