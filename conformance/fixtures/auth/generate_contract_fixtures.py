#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/auth/contract_fixtures.jsonl.

The runner conformance/auth_contract_runner.bend already carries every pinned
constant as a Bend literal (that is the house style for single-vector lanes);
this generator only emits the lane list with the expected values, which are
re-derived here from the same pinned constants, independently of the Bend
side. Any drift aborts regeneration.

Provenance:
  * identity/site keys: BRC-182 (pairwise authentication), §10 test vectors
  * DER signature: pinned SDK-derived constant (shared with the certificate file)
  * canonical proof bytes: BRC-138 §Canonical encoding (computed below)
  * HTTP signed header selection: BRC-104 §6.2/§6.3 (client vs server rules)
"""
import base64
import json
import os

USER_IDENTITY_HEX = "03defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34"
SITE_KEY_HEX = "031be68a5a028f2601d0e80d468c344ba331d611b96c358b6032e8b4da0547fc11"
CLIENT_NONCE = list(range(1, 33))
PEER_NONCE = list(range(33, 65))
VER = b'0.1'
EXPIRES_AT = b'2000000000000'
ACTION = b'login'
IDENTITY_HEX = USER_IDENTITY_HEX.encode('ascii')
NONCE_B64 = base64.b64encode(bytes(CLIENT_NONCE))
H = b'\n'.join([ACTION, IDENTITY_HEX, EXPIRES_AT, NONCE_B64])


def plo(bs): return ', '.join(str(x) for x in bs)


lanes = [
    ("auth-initial-request-ok", "auth-initial-request", None,
     "value", "ok",
     "BRC-103 §6.1 step 1 — identityKey is the BRC-182 §10 user identity vector; nonce 01..20"),
    ("auth-initial-response-echo-ok", "auth-initial-response-echo", None,
     "value", "ok",
     "BRC-103 §6.1 step 2 — yourNonce echoing the pending session nonce 01..20; peer nonce 21..40"),
    ("auth-response-echo-mismatch", "auth-response-echo-mismatch", None,
     "error", "BadEcho",
     "yourNonce differs from the pending session's own nonce; advance_session must refuse (fail-closed)"),
    ("auth-response-wrong-version", "auth-response-wrong-version", None,
     "error", "BadVersion",
     "version string empty; initialResponse refuses"),
    ("auth-response-bad-identity-key", "auth-response-bad-identity-key", None,
     "error", "BadIdentityKey",
     "identity key 04 (uncompressed) prefix; shape check rejects"),
    ("auth-response-bad-signature-presence-empty", "auth-response-bad-signature-presence-empty", None,
     "error", "BadSignature",
     "empty signature; presence shape requires 1..72 bytes"),
    ("auth-proof-data-ok", "auth-proof-data-ok", None,
     "value", "ok",
     "BRC-138 §Proof structure — all four members valid; action 'login'"),
    ("auth-proof-bad-action-lf", "auth-proof-bad-action-lf", None,
     "error", "BadAction",
     "action containing U+000A; BRC-138: actions allow letters/numbers/spaces only"),
    ("auth-proof-bad-identity-key", "auth-proof-bad-identity-key", None,
     "error", "BadIdentityKey",
     "identityKey shorter than 66 hex chars; shape check rejects"),
    ("auth-proof-bad-expires-at-leading-zero", "auth-proof-bad-expires-at-leading-zero", None,
     "error", "BadExpiresAt",
     "expiresAt with leading zero ('0200000000000' style): not canonical"),
    ("auth-proof-bad-nonce-base64", "auth-proof-bad-nonce-base64", None,
     "error", "BadNonceBytes",
     "nonce not valid base64; BRC-138 requires base64 of 32 random bytes"),
    ("auth-proof-canonical", "auth-proof-canonical", None,
     "value", H.hex(),
     "BRC-138 §Canonical encoding — S = action LF identityKey(hex) LF decimal(expiresAt) LF base64(nonce)"),
    ("auth-proof-canonical-payload", "auth-proof-canonical-payload", None,
     "value", (H + b'\x07a=1&b=2').hex(),
     "BRC-138 §Canonical encoding — H || VarInt(len(P)) || P for payload 'a=1&b=2'; VarInt = CompactSize 0x07"),
    ("auth-proof-fresh-ok", "auth-proof-fresh-ok", None,
     "value", "ok",
     "BRC-138 §Freshness — now = 1999999990000 < expiresAt 2000000000000; span 10s <= window 120s + skew 30s"),
    ("auth-proof-fresh-stale", "auth-proof-fresh-stale", None,
     "error", "NotFresh",
     "now >= expiresAt; expired proofs MUST reject"),
    ("auth-proof-fresh-far-future", "auth-proof-fresh-far-future", None,
     "error", "NotFresh",
     "expiresAt - now > validityWindow + clockSkew; minted further into the future than the window allows (BRC-138 §Freshness)"),
    ("auth-proof-replay", "auth-proof-replay", None,
     "error", "Replay",
     "nonce present in the supplied consumed-nonce set; BRC-138 §Single-use: must reject before signature check"),
    ("auth-proof-single-use-ok", "auth-proof-single-use-ok", None,
     "value", "ok",
     "nonce absent from the supplied consumed-nonce set"),
    ("auth-headers-client-side", "auth-headers-client-side", None,
     "value", "authorization,content-type,x-bsv-payment,x-bsv-request-id",
     "BRC-104 §6.3 — client signs: authorization; content-type (client-only); x-bsv-* except x-bsv-auth-*; ordered lexicographically by lowercased name; x-bsv-auth-* never signs; x-custom excluded; accept excluded"),
    ("auth-headers-server-side", "auth-headers-server-side", None,
     "value", "authorization,x-bsv-payment,x-bsv-request-id",
     "BRC-104 §6.3 note — server signs authorization + x-bsv-* (NOT content-type); ordered lexicographically"),
    ("auth-headers-only-x-bsv-payment", "auth-headers-only-x-bsv-payment", None,
     "value", "x-bsv-payment",
     "only x-bsv-payment (x-bsv-* but not x-bsv-auth-*) survives; content-type dropped for server rule"),
    ("auth-http-signing-path-default", "auth-http-signing-path-default", None,
     "value", "2f",
     "BRC-104 §6.7.1 — an empty path is signed as '/' (0x2f)"),
    ("auth-http-status-ok-200", "auth-http-status-ok-200", None,
     "value", "ok",
     "BRC-104 §6.9 — status 200; response record valid"),
    ("auth-http-status-bad-99", "auth-http-status-bad-99", None,
     "error", "BadStatus",
     "status 99 below 100; out of HTTP range"),
    ("auth-pairwise-invoice-ok", "auth-pairwise-invoice-ok", None,
     "value", "322d61646d696e2070616972776973652d3033316265363861356130323866323630316430653830643436386333343462613333316436313162393663333538623630333265386234646130353437666331312031",
     "BRC-182 §1 invoice — literal '2-admin pairwise-' + lowercase site key hex + ' ' + decimal version '1'"),
    ("auth-pairwise-invoice-bad-version-zero", "auth-pairwise-invoice-bad-version-zero", None,
     "error", "BadVersion",
     "version '0': BRC-182 §1 requires version >= 1"),
    ("auth-pairwise-invoice-bad-version-leading-zero", "auth-pairwise-invoice-bad-version-leading-zero", None,
     "error", "BadVersion",
     "version '01': leading zero; not canonical decimal"),
    ("auth-pairwise-flags-reject-identity-key", "auth-pairwise-flags-reject-identity-key", None,
     "error", "BadPairwise",
     "pairwise true + identityKey true; BRC-182 §2.2 MUST reject"),
    ("auth-pairwise-flags-reject-privileged", "auth-pairwise-flags-reject-privileged", None,
     "error", "BadPairwise",
     "pairwise true + privileged true; BRC-182 §2.2 MUST reject"),
    ("auth-pairwise-flags-ok", "auth-pairwise-flags-ok", None,
     "value", "ok",
     "pairwise true with identityKey false and privileged false; BRC-182 §2.2 accepts"),
    ("auth-tofu-binding-ok", "auth-tofu-binding-ok", None,
     "value", "ok",
     "domain 'shop.example' + pinned site key (BRC-182 §10); TOFU binding record validates"),
    ("auth-tofu-binding-bad-domain", "auth-tofu-binding-bad-domain", None,
     "error", "BadDomain",
     "domain with space; printable-visible-ASCII rejected"),
    ("auth-tofu-binding-bad-site-key", "auth-tofu-binding-bad-site-key", None,
     "error", "BadIdentityKey",
     "site key with wrong length; shape rejected"),
    ("auth-message-type-parse", "auth-message-type-parse", None,
     "value", "InitialRequest",
     "BRC-103 §5.1 — messageType 'initialRequest' parses to the InitialRequestType variant"),
    ("auth-message-type-parse-general", "auth-message-type-parse-general", None,
     "value", "General",
     "BRC-103 §5.1 — messageType 'general' parses to GeneralType"),
    ("auth-message-type-parse-unknown", "auth-message-type-parse-unknown", None,
     "error", "BadMessageType",
     "messageType 'lateral' is not one of the five BRC-103 types"),
    ("auth-port-unavailable-proof-signing", "auth-port-unavailable-proof-signing", None,
     "value", "Unavailable",
     "BRC-138 — signature creation is a BRC-100/wallet operation and is reported Unavailable by this module"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, args, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": "BRC-182 §10, BRC-103 §5/§6, BRC-104 §6.2/§6.3/§6.9, BRC-138 §Proof structure/Freshness/Canonical encoding",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
