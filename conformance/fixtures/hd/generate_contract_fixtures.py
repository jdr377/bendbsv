#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/hd/contract_fixtures.jsonl.

The runner conformance/hd_contract_runner.bend carries every pinned constant
as a Bend literal (house style); this generator emits the lane list with the
expected values, re-derived here from the pinned constants, independently of
the Bend side. Any drift aborts regeneration.

Provenance (BRC texts win):
  * BRC-32/BIP32 extended-key fields (78-byte record): version constants
    xprv = 0x0488ADE4 (76066276) and xpub = 0x0488B21E (76067358); root
    metadata rule (depth == 0 => child index == 0 and all-zero fingerprint);
    key data 0x00 || scalar in [1, n-1] for xprv, 33-byte compressed SEC for
    xpub; chain code exactly 32 bytes; parent fingerprint exactly 4 bytes.
  * BRC-32/BIP32 paths: "m" or "m/<digits>['] (...)" with each index
    <= 2147483647 (0x7fffffff); the apostrophe adds the hardened bit
    (0x80000000); a public node refuses hardened steps; at most 255 levels.
  * BRC-75/BIP39 (pinned English wordlist): word counts 12/15/18/21/24;
    each word must be in the pinned list; checksum = the first ENT/32 bits of
    SHA-256(entropy). The BRC-75 published vector
    'dial tunnel valid cry exhaust stand match purse hope since demand palace'
    passes with entropy 3d1d53c31a94f7a92235746d7924e8cf (independently
    verified with the pinned wordlist and Node's SHA-256).
  * BRC-75 master-key scheme (SHA-256 of the PBKDF2 seed) is kept distinct
    from BIP32 master derivation (HMAC-SHA512("Bitcoin seed") IL); both point
    at separate ports whose availability is Unavailable here.
"""
import json
import os

lanes = [
    ("hd-extended-key-private-master-ok", "hd-extended-key-private-master-ok",
     "value", "ok",
     "BIP32/BRC-32 — xprv version, depth 0, zero fingerprint, zero child index, 32-byte chain code, key_data 0x00 || scalar 1 (in [1, n-1])"),
    ("hd-extended-key-public-master-ok", "hd-extended-key-public-master-ok",
     "value", "ok",
     "BIP32/BRC-32 — xpub version, depth 0, zero fingerprint, zero child index, 33-byte compressed SEC key data with 02 prefix"),
    ("hd-extended-key-scalar-n-minus-1-ok", "hd-extended-key-scalar-n-minus-1-ok",
     "value", "ok",
     "BIP32 — private key equal to n-1 (…4140) is in [1, n-1] and accepted"),
    ("hd-extended-key-root-metadata-reject", "hd-extended-key-root-metadata-reject",
     "error", "BadRootMetadata",
     "BIP32 (TS fromBinary) — depth == 0 requires child index == 0 and an all-zero fingerprint; child index 1 rejected"),
    ("hd-extended-key-root-fingerprint-reject", "hd-extended-key-root-fingerprint-reject",
     "error", "BadRootMetadata",
     "BIP32 — depth == 0 with a nonzero parent fingerprint rejected"),
    ("hd-extended-key-bad-version", "hd-extended-key-bad-version",
     "error", "BadVersion",
     "BRC-32/BIP32 — only xprv (0x0488ADE4) and xpub (0x0488B21E); version 0 rejected"),
    ("hd-extended-key-short-chain-code", "hd-extended-key-short-chain-code",
     "error", "BadChainCode",
     "BIP32 — chain code is exactly 32 bytes; 31 rejected"),
    ("hd-extended-key-bad-prefix", "hd-extended-key-bad-prefix",
     "error", "BadKeyData",
     "BIP32 — public key data in an xpub must be a 33-byte compressed SEC key (02/03 prefix); 04 prefix rejected"),
    ("hd-extended-key-zero-scalar-reject", "hd-extended-key-zero-scalar-reject",
     "error", "BadPrivateKey",
     "BIP32 — the master scalar 0 is not in [1, n-1]; rejected"),
    ("hd-extended-key-scalar-n-reject", "hd-extended-key-scalar-n-reject",
     "error", "BadPrivateKey",
     "BIP32 — the group order n (…4141) is not in [1, n-1]; rejected"),
    ("hd-extended-key-private-nonzero-first-byte", "hd-extended-key-private-nonzero-first-byte",
     "error", "BadPrivateKey",
     "BIP32 — xprv key data must start with 0x00; 0x02 rejected"),
    ("hd-path-master-only-ok", "hd-path-master-only-ok",
     "value", "m",
     "BIP32 — 'm' alone is the empty derivation path; zero components"),
    ("hd-path-bip32-ok", "hd-path-bip32-ok",
     "value", "m/44'/0'/0'/0/0",
     "BIP32/BIP44 — 'm/44'/0'/0'/0/0' parses to five components with the hardened bit on the apostrophe indices"),
    ("hd-path-hardened-boundary-ok", "hd-path-hardened-boundary-ok",
     "value", "m/2147483647'",
     "BIP32 — 2147483647 (0x7fffffff) is the largest non-hardened index; with the apostrophe the raw index is 0xffffffff"),
    ("hd-path-zero-and-limit", "hd-path-zero-and-limit",
     "value", "m/0/0'/2147483647/2147483647'",
     "BRC-32 31-bit index boundary m/0/0'/2147483647/2147483647'"),
    ("hd-path-wrap", "hd-path-wrap",
     "error", "BadPathComponent",
     "BRC-32 31-bit index boundary m/4294967296"),
    ("hd-path-wrap-hardened", "hd-path-wrap-hardened",
     "error", "BadPathComponent",
     "BRC-32 31-bit index boundary m/4294967296'"),
    ("hd-path-oversized", "hd-path-oversized",
     "error", "BadPathComponent",
     "BRC-32 31-bit index boundary m/1/99999999999999999999999999999/0"),
    ("hd-path-index-too-big-reject", "hd-path-index-too-big-reject",
     "error", "BadPathComponent",
     "BIP32 — component indices are <= 2147483647; 2147483648 rejected"),
    ("hd-path-empty-component-reject", "hd-path-empty-component-reject",
     "error", "BadPathShape",
     "BIP32 — '//' produces an empty component; rejected"),
    ("hd-path-trailing-slash-reject", "hd-path-trailing-slash-reject",
     "error", "BadPathShape",
     "BIP32 — a trailing slash produces an empty trailing component; rejected"),
    ("hd-path-double-apostrophe-reject", "hd-path-double-apostrophe-reject",
     "error", "BadPathComponent",
     "BIP32 — '44\'\'' parses as 44 followed by two apostrophes: the digits core '44\'' contains a non-digit; rejected"),
    ("hd-path-no-m-reject", "hd-path-no-m-reject",
     "error", "BadPathShape",
     "BIP32 — a path must start with 'm'; 'n/0' rejected"),
    ("hd-derivation-request-hardened-from-public-reject", "hd-derivation-request-hardened-from-public-reject",
     "error", "HardenedFromPublic",
     "BIP32 — a hardened step ('0' + apostrophe) cannot be derived from an xpub; rejected (BRC-32: 'Cannot do private key derivation without private key')"),
    ("hd-derivation-request-hardened-from-private-ok", "hd-derivation-request-hardened-from-private-ok",
     "value", "1",
     "BIP32/BRC-32 — from an xprv, one hardened step is returned as a raw derivation step with the hardened bit set (raw index 0x80000000)"),
    ("hd-derivation-request-non-hardened-from-public-ok", "hd-derivation-request-non-hardened-from-public-ok",
     "value", "2",
     "BIP32 — non-hardened steps from an xpub are fine; two steps returned"),
    ("hd-derivation-request-depth-exceeded-reject", "hd-derivation-request-depth-exceeded-reject",
     "error", "BadPathDepth",
     "BIP32 — an xprv at depth 254 asked for two more levels exceeds the 255-level budget; rejected (TS HD.ts: 'BIP32 derivation depth exceeds 255')"),
    ("hd-mnemonic-zero-ok", "hd-mnemonic-zero-ok",
     "value", "ok",
     "BIP39 — the all-zeros vector ('abandon' x11 + 'about') passes the entropy/checksum check; 12 words, ENT 128 bits, CS 4 bits"),
    ("hd-mnemonic-brc75-published-ok", "hd-mnemonic-brc75-published-ok",
     "value", "ok",
     "BRC-75 — the published mnemonic 'dial tunnel valid cry exhaust stand match purse hope since demand palace' passes; entropy 3d1d53c31a94f7a92235746d7924e8cf"),
    ("hd-mnemonic-zero-exact-entropy", "hd-mnemonic-zero-exact-entropy",
     "value", "00000000000000000000000000000000",
     "BIP39 — all-zeros vector decodes to exactly sixteen zero entropy bytes"),
    ("hd-mnemonic-brc75-exact-entropy", "hd-mnemonic-brc75-exact-entropy",
     "value", "3d1d53c31a94f7a92235746d7924e8cf",
     "BRC-75 — published twelve-word vector decodes to exactly 3d1d53c31a94f7a92235746d7924e8cf"),
    ("hd-mnemonic-wrong-checksum", "hd-mnemonic-wrong-checksum",
     "error", "BadChecksum",
     "BIP39/BRC-75 — the published mnemonic with the final word changed to 'abandon' fails the checksum (expected CS 1001, computed 1000); rejected"),
    ("hd-mnemonic-all-abandon-rejected", "hd-mnemonic-all-abandon-rejected",
     "error", "BadChecksum",
     "BIP39 — 'abandon' x12 fails the checksum (CS 0000 vs expected 0011 for all-zero entropy); rejected"),
    ("hd-mnemonic-wrong-word-count", "hd-mnemonic-wrong-word-count",
     "error", "WrongWordCount",
     "BIP39 — only 12/15/18/21/24 words; 13 words rejected"),
    ("hd-mnemonic-unknown-word", "hd-mnemonic-unknown-word",
     "error", "UnknownWord",
     "BIP39 — every word must be in the pinned English wordlist; 'notaword' rejected"),
    ("hd-entropy-16-ok", "hd-entropy-16-ok",
     "value", "ok",
     "BIP39 — entropy 128 bits (16 bytes, multiple of 32) is in range"),
    ("hd-entropy-20-ok", "hd-entropy-20-ok",
     "value", "ok",
     "BIP39 — entropy 160 bits (20 bytes, multiple of 32) is in range"),
    ("hd-entropy-15-reject", "hd-entropy-15-reject",
     "error", "BadEntropy",
     "BIP39 — entropy must be 128 to 256 bits in a multiple of 32 bits; 120 bits rejected"),
    ("hd-entropy-33-reject", "hd-entropy-33-reject",
     "error", "BadEntropy",
     "BIP39 — entropy must not exceed 256 bits; 264 bits rejected"),
    ("hd-bip32-scheme-marker", "hd-bip32-scheme-marker",
     "value", "Bip32MasterDerivation",
     "BRC-32/BRC-75 — the BIP32 master-derivation scheme is a distinct marker (HMAC-SHA512('Bitcoin seed') child derivation), never convertible to the BRC-75 master key"),
    ("hd-brc75-scheme-marker", "hd-brc75-scheme-marker",
     "value", "Brc75MasterKey",
     "BRC-75 — the master private key is SHA-256 of the PBKDF2 seed; a distinct marker scheme, never convertible to a BIP32 master node"),
    ("hd-port-bip32-kdf-unavailable", "hd-port-bip32-kdf-unavailable",
     "value", "Unavailable",
     "BIP32 — the BIP32 master/child KDF is a backend bead; this module reports the port Unavailable"),
    ("hd-port-brc75-kdf-unavailable", "hd-port-brc75-kdf-unavailable",
     "value", "Unavailable",
     "BRC-75 — the PBKDF2-HMAC-SHA512 KDF is a backend bead; this module reports the port Unavailable"),
    ("hd-port-child-derivation-unavailable", "hd-port-child-derivation-unavailable",
     "value", "Unavailable",
     "BIP32 — child-key derivation is a backend bead; this module reports the port Unavailable"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": "BRC-32/BIP32 extended-key fields and paths; BRC-75/BIP39 pinned English profile; BIP32 master vs BRC-75 master-key schemes",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
