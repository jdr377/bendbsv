# N24/N25 proposed consumer test text (not applied)

Proposals only: this worker must not edit `adapters/consumer/` or the retained
Wave 8 callers. Each block is written so the coordinator can paste it into the
named file after the heavy queue is free. Expected values come from
`recovery_oracle.py` (self-tested against the pinned BRC-140 example, the Node
dealer oracle and the pinned BRC-157 root key) and are stored in
`n24_vectors.jsonl` / `n25_vectors.jsonl`.

Layer vocabulary used below:

- `OP_HD` = the compiled `adapters/consumer/bridge.bend` dispatch.
- JS = `adapters/consumer/consumer.mjs`, C = `adapters/consumer/host.c` /
  `bendbsv.h`.
- A host shape gate (`bad-argument`) is a *different layer* from a Bend domain
  error (`invalid-format`); the parity table in `FINDINGS.md` records each.

---

## 1. JS: extend `conformance/core-wave-8/S12/recovery_callers.mjs`

Add after `s12-09c` (constants are literal, deterministic public test data):

```js
// s12-10: 15/18/21-word import -> split 2-of-3 -> quorum -> exact sentence.
// Expected sentences/tags/identities are from recovery_oracle.py, not Bend.
const shorter = [
  { id: '15word',
    words: 'legal winner thank year wave sausage worth useful legal winner thank year wave sausage wise',
    key: '0000000000000000000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
    width: 20, tag: '70633861',
    xprv: 'xprv9wUfBJDvjgwitfPLtD5CqWkPjAMMT5riBsEymNc8Y9aNuq38WHft1FfWNcmKKxEonjjsWVePRhxLEeNn2FHCSJ1CZNaiCNZBYkyrJD7mbTm' },
  { id: '18word',
    words: 'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will',
    key: '00000000000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
    width: 24, tag: '034dc5ba',
    xprv: 'xprv9wv2sBBubvtqPTdi45YtUhWwKBBNSd3fpnLPV79ei3MiyyTY6QAXxWXsvNzb41hLBLCJHdQCacmtmUkryibiJgGrhyvJQeFAakn4H2kzLtE' },
  { id: '21word',
    words: 'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year viable',
    key: '000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
    width: 28, tag: '41183724',
    xprv: 'xprv9w3fpEarRfvGXKLfuihLEfQGwrCtcEnqd6mCfxHDuSviApeS1KEfsMQNBtehzjn7kaeku9ELKDyUJo82LzwEVsdZtHnFyt5xZ8s9gU4mVgK' },
];
for (const [i, c] of shorter.entries()) {
  const gate = consumer.brc157SeedFromMnemonic(c.words); // subop 6: wordlist+checksum+scalar
  check(`s12-10-${i}-import-valid`, gate.status === 'ok', gate.status);
  const key = hex(c.key);
  const blockTape = Uint8Array.from(Buffer.concat(Array.from({ length: 5 },
    (_, j) => createHash('sha256').update(`n25-${c.id}:${j}`).digest())));
  const sp = consumer.splitRecoveryShares({ key, n: 2, m: 3, seed: seed64, tape: blockTape });
  check(`s12-11-${i}-split`, sp.status === 'ok' && sp.shares.length === 3, sp.status);
  if (sp.status !== 'ok') continue;
  const rec = consumer.reconstructRecoveryShares([sp.shares[2], sp.shares[0]]);
  check(`s12-12-${i}-reconstruct`, rec.status === 'ok' && eq(rec.key, key), rec.status);
  const mn = consumer.recoverMnemonic(c.tag, rec.key, c.width);
  check(`s12-13-${i}-exact-words`, mn.status === 'ok' && mn.mnemonic === c.words, mn.status);
  const mnFb = consumer.recoverMnemonic(c.tag, rec.key, null);
  check(`s12-14-${i}-fallback-agrees`, mnFb.status === 'ok' && mnFb.mnemonic === c.words, mnFb.status);
  const sd = consumer.seedFromRecoveryShares({ shares: sp.shares, width: c.width });
  check(`s12-15-${i}-seed`, sd.status === 'ok', sd.status);
  if (sd.status !== 'ok') continue;
  const m = consumer.hdMaster(sd.seed);
  const c0 = m.status === 'ok' ? consumer.hdDeriveChild(m.xprv, 0x80000000) : m;
  const c1 = c0.status === 'ok' ? consumer.hdDeriveChild(c0.key, 0x80000000) : c0;
  // Independently expected identity (PBKDF2 + BIP32 from the sentence).
  check(`s12-16-${i}-identity`, c1.status === 'ok' && c1.key === c.xprv, c1.status);
}
```

Recorded width versus fallback with genuine leading zeros (oracle rows
`n25-b25-b26-*`): `width` wins, `null` mis-trims by design.

```js
// s12-17: genuine leading zeros - recorded width is the contract.
// Values from n25_vectors.jsonl n25-b25-b26-32B-4-leading-zeros-*.
const lz = {
  tag: '68f6c4f2',
  key: '000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c',
  width: 32,
  recorded: 'abandon abandon abandon acoustic cage link beef science amount embark lizard blossom special always doctor car basic pass easily comfort light minimum hockey match',
  fallback: 'absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain shop',
};
const rw = consumer.recoverMnemonic(lz.tag, hex(lz.key), lz.width);
const fw = consumer.recoverMnemonic(lz.tag, hex(lz.key), null);
check('s12-17-recorded-width-wins', rw.status === 'ok' && rw.mnemonic === lz.recorded, rw.status);
check('s12-17b-fallback-mistrims', fw.status === 'ok' && fw.mnemonic !== lz.recorded && fw.mnemonic === lz.fallback, fw.status);
```

No-partial-secret assertion (JS): every failure result must be a bare status.

```js
// s12-18: failures carry no secret fields.
for (const r of [
  consumer.reconstructRecoveryShares([pub[0], pub[1]]),
  consumer.reconstructRecoveryShares([pub[0], pub[1], tampered]),
  consumer.recoverEntropy('00000000', entKey, 16),
  consumer.recoverMnemonic('00000000', entKey, 16),
  consumer.seedFromRecoveryShares({ shares: pub, width: 16 }),
]) {
  check('s12-18-no-partial-secret',
    Object.keys(r).length === 1 && typeof r.status === 'string'
      && r.key === undefined && r.entropy === undefined && r.mnemonic === undefined && r.seed === undefined,
    JSON.stringify(r));
}
```

---

## 2. C: extend `conformance/core-wave-8/S12/recovery_caller.c`

The pattern mirrors the existing `s12-03` dummy-buffer check. Only the
expected identity strings are new.

```c
/* s12-10: 15-word case: key = 12 zero bytes + 0x7f*20, tag 70633861.
 * Expected xprv is from recovery_oracle.py (PBKDF2+BIP32), not from Bend. */
static const char *N15_KEY_HEX = "0000000000000000000000007f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
static const char *N15_TAG = "70633861";
static const char *N15_WORDS = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage wise";
static const char *N15_XPRV = "xprv9wUfBJDvjgwitfPLtD5CqWkPjAMMT5riBsEymNc8Y9aNuq38WHft1FfWNcmKKxEonjjsWVePRhxLEeNn2FHCSJ1CZNaiCNZBYkyrJD7mbTm";

uint8_t n15_key[32];
unhex(N15_KEY_HEX, n15_key);
st = bendbsv_split_recovery_shares(worker, n15_key, 32, 2, 3, seed, 64, tape, 5*32, out, sizeof out, &olen);
check("s12-10-split-15word", st == BENDBSV_OK);
if (st == BENDBSV_OK) {
    /* factor the s12-01 newline loop into split_share_lines(out, olen, ptrs) */
    char *ptrs[3];
    int np = split_share_lines(out, olen, ptrs);
    check("s12-10b-split-count", np == 3);
    bendbsv_recovery_share q[2] = {{(const uint8_t *)ptrs[2], strlen(ptrs[2])},
                                  {(const uint8_t *)ptrs[0], strlen(ptrs[0])}};
    uint8_t rec[32];
    st = bendbsv_reconstruct_recovery_shares(worker, q, 2, rec);
    check("s12-11-reconstruct-15word", st == BENDBSV_OK && eq(rec, 32, n15_key, 32));
    char mn[512]; size_t mn_len = 0;
    st = bendbsv_recover_mnemonic(worker, N15_TAG, rec, 32, 20, mn, sizeof mn, &mn_len);
    check("s12-12-exact-15-words", st == BENDBSV_OK && strcmp(mn, N15_WORDS) == 0);
    uint8_t sd[64];
    st = bendbsv_seed_from_recovery_shares(worker, q, 2, 20, (const uint8_t *)"", 0, sd);
    check("s12-13-seed-15word", st == BENDBSV_OK);
    if (st == BENDBSV_OK) {
        char xprv[128]; size_t xl = 0;
        st = bendbsv_hd_master(worker, sd, 64, xprv, sizeof xprv, &xl);
        check("s12-14-master-15word", st == BENDBSV_OK);
        char c0[128]; size_t cl = 0;
        st = st == BENDBSV_OK ? bendbsv_hd_derive_child(worker, xprv, 0x80000000u, c0, sizeof c0, &cl) : st;
        check("s12-15-child0-15word", st == BENDBSV_OK);
        char c1[128]; size_t c1l = 0;
        st = st == BENDBSV_OK ? bendbsv_hd_derive_child(worker, c0, 0x80000000u, c1, sizeof c1, &c1l) : st;
        check("s12-16-identity-15word", st == BENDBSV_OK && strcmp(c1, N15_XPRV) == 0);
    }
}
```

No-partial-secret on every failure path (sentinel buffers, `olen` untouched):

```c
uint8_t sentinel[64];
memset(sentinel, 0xA5, sizeof sentinel);
size_t s_len = 12345;
st = bendbsv_recover_entropy(worker, "00000000", mn_key, 32, 16, sentinel, sizeof sentinel, &s_len);
check("s12-17-no-entropy-on-failure", st == BENDBSV_INVALID_FORMAT && s_len == 12345
      && sentinel[0] == 0xA5);
uint8_t key_sentinel[32];
memset(key_sentinel, 0x5A, sizeof key_sentinel);
st = bendbsv_reconstruct_recovery_shares(worker, fields, 2, key_sentinel);
check("s12-18-no-key-on-failure", st == BENDBSV_INVALID_FORMAT && key_sentinel[0] == 0x5A);
```

NUL inside a share must reach Bend (explicit `(ptr,len)`), never truncate:

```c
/* s12-19: a share field containing NUL is InvalidShare, not a prefix parse. */
static const char NUL_SHARE[] = "45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M\0.A7nZ.3.2f804d43";
bendbsv_recovery_share nul_field = {(const uint8_t *)NUL_SHARE, sizeof NUL_SHARE - 1};
uint8_t nul_key[32]; memset(nul_key, 0x33, sizeof nul_key);
st = bendbsv_reconstruct_recovery_shares(worker, &nul_field, 1, nul_key);
check("s12-19-nul-share-no-truncation", st == BENDBSV_INVALID_FORMAT && nul_key[0] == 0x33);
```

Resource limits through the host surface:

```c
/* s12-20: 257 share fields -> BENDBSV_RESOURCE_LIMIT before any worker call. */
bendbsv_recovery_share many[257];
for (int i = 0; i < 257; i++) many[i] = (bendbsv_recovery_share){(const uint8_t *)NUL_SHARE, 4};
st = bendbsv_reconstruct_recovery_shares(worker, many, 257, nul_key);
check("s12-20-host-257-limit", st == BENDBSV_RESOURCE_LIMIT && nul_key[0] == 0x33);
```

---

## 3. N24 through OP_HD (opt-in, heavy)

`splitRecoveryShares` / `reconstructRecoveryShares` already expose subops 7/8.
The m=256 row is the only heavy one; keep it out of the default suite:

```js
// s12-21 (opt-in): m=256 local cap through OP_HD. The tape is
// sha256('b5:<i>') for i in 0..257 (recovery_oracle.py n24-b5 row).
const tape258 = Uint8Array.from(Buffer.concat(Array.from({length: 258},
  (_, i) => createHash('sha256').update(`b5:${i}`).digest())));
const big = consumer.splitRecoveryShares({ key: pubKey, n: 2, m: 256, seed: seed64, tape: tape258 });
check('s12-21-256-split', big.status === 'ok' && big.shares.length === 256, big.status);
if (big.status === 'ok') {
  const rr = consumer.reconstructRecoveryShares([big.shares[255], big.shares[0]]);
  check('s12-21b-256-reconstruct', rr.status === 'ok' && eq(rr.key, pubKey), rr.status);
}
const over = consumer.splitRecoveryShares({ key: pubKey, n: 2, m: 257, seed: seed64, tape: tape258 });
check('s12-22-257-resource-limit', over.status === 'resource-limit', over.status);
```

---

## 4. Contract runner (helper-level, B13)

`conformance/recovery_contract_runner.bend` has no `fresh_x`/`choose_x` case
yet. Proposed additions (compile-check by the coordinator; this worker ran no
Bend):

```bend
def fresh_x_zero_verdict() -> String:
  match Rr.decode_field("1"):
    case Some{x}:
      verdict_th_pair(Rr.fresh_x(x, Nil{}))
    case None{}:
      "decode-failed"

def choose_x_fuel0_verdict() -> String:
  match Rr.choose_x(0n, Nil{}, 0, 0, Nil{}, Rr.Retry{Nil{}}):
    case Fail{Rr.AttemptsExhausted{}}:
      "AttemptsExhausted"
    case _:
      "unexpected"
```

and in `pick_verdict`:

```bend
    case "rec-fresh-x-zero":
      fresh_x_zero_verdict()
    case "rec-choose-x-fuel0":
      choose_x_fuel0_verdict()
```

with fixture lines:

```text
rec-fresh-x-zero|rec-fresh-x-zero|value|invalid
rec-choose-x-fuel0|rec-choose-x-fuel0|value|AttemptsExhausted
```

Do **not** add a tape-level exhaustion case: forcing five duplicate/zero HMAC
draws is a preimage search, not a test.
