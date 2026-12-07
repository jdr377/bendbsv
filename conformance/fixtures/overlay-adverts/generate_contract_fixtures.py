#!/usr/bin/env python3
"""
Regenerate the overlay-adverts contract corpus (bsv-plan-cat-overlay-adverts).

  conformance/fixtures/overlay-adverts/contract_fixtures.jsonl

Sources:
  BRC-87 (Standardized Naming Conventions for BRC-22 Topic Managers and
    BRC-24 Lookup Services), master rules 1-4 and the tm_/ls_ prefixes.
  BRC-23 (CHIP, historical): token fields {discriminant, identity_key,
    domain, topic}; field 1 pinned to the string CHIP; topic in the tm_
    namespace (BRC-23 Status Note: topics normally begin with tm_).
  BRC-25 (CLAP, historical): same boundary with discriminant CLAP and a
    ls_-namespace service name (BRC-24 provider ID; BRC-25 Status Note).
  BRC-101 (Diverse URL Protocols for SHIP and SLAP, ASPIRATIONAL): plain
    https base URLs (production), http only under the local preset, composite
    schemes rejected as aspirational.
  BRC-180 (Overlay Service Discovery at an Internet Domain): the
    metanet.overlays map (BRC-87 name -> base URL); duplicate keys rejected;
    consumer lookup ignores every key but the one sought.
Expected bytes never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    # error tags start with an uppercase letter; ok/unavailable/urls/miss do not
    kind = "error" if expected_value[:1].isupper() else "value"
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": kind, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

TM256 = "tm_" + "a" * 253   # exactly 256 bytes
TM257 = "tm_" + "a" * 254   # 257 bytes

# --- BRC-87 (name master rules) ---
add("brc87-ok", "brc87-ok", "ok",
    "BRC-87 §Master Rules 1-4",
    "tm_uhrp_files satisfies all four master rules (ASCII, no edge underscore, no double underscore, <=256 bytes)")
add("brc87-ok-256", "brc87-ok-256", "ok",
    "BRC-87 §Master Rules rule 4 (No longer than 256 bytes)",
    "name of exactly 256 bytes is accepted (boundary)")
add("brc87-rej-too-long", "brc87-rej-too-long", "NameTooLong",
    "BRC-87 §Master Rules rule 4 (No longer than 256 bytes)",
    "257-byte name is rejected by rule 4 (one past the boundary)")
add("brc87-rej-upper", "brc87-rej-upper", "BadNameChar",
    "BRC-87 §Master Rules rule 1 (Only lower-case letters, digits and underscores)",
    "uppercase letter violates rule 1")
add("brc87-rej-dollar", "brc87-rej-dollar", "BadNameChar",
    "BRC-87 §Master Rules rule 1",
    "'$' is outside the rule-1 byte domain")
add("brc87-rej-double-underscore", "brc87-rej-double-underscore", "BadNameDoubleUnderscore",
    "BRC-87 §Master Rules rule 3 (No consecutive underscores)",
    "tm_uhrp__files contains consecutive underscores")
add("brc87-rej-leading-underscore", "brc87-rej-leading-underscore", "BadNameEdge",
    "BRC-87 §Master Rules rule 2 (Must not start with an underscore)",
    "leading underscore violates rule 2")
add("brc87-rej-trailing-underscore", "brc87-rej-trailing-underscore", "BadNameEdge",
    "BRC-87 §Master Rules rule 2 (Must not end with an underscore)",
    "trailing underscore violates rule 2 (also rejects a bare 'tm_')")

# --- BRC-87 (tm_/ls_ namespaces) ---
add("tm-ok", "tm-ok", "ok",
    "BRC-87 §Naming Conventions for BRC-22 Topic Managers (prefix tm_)",
    "tm_uhrp_files is a valid topic-manager name")
add("tm-ok-perasset", "tm-ok-perasset", "ok",
    "BRC-87 §General Guidelines (Names that embed an on-chain identifier)",
    "tm_color_<txid>_<vout>-style per-asset name remains under 256 bytes and passes")
add("tm-rej-wrong-prefix", "tm-rej-wrong-prefix", "WrongPrefix",
    "BRC-87 §Naming Conventions for BRC-22 Topic Managers (prefix tm_)",
    "name does not carry the tm_ prefix")
add("tm-rej-ls-namespace", "tm-rej-ls-namespace", "WrongPrefix",
    "BRC-87 §Naming Conventions (tm_ vs ls_ are the only two namespaces)",
    "a lookup-service namespace name is not a topic-manager name")
add("ls-ok", "ls-ok", "ok",
    "BRC-87 §Naming Conventions for BRC-24 Lookup Services (prefix ls_)",
    "ls_slap is a valid lookup-service name")
add("ls-rej-wrong-prefix", "ls-rej-wrong-prefix", "WrongPrefix",
    "BRC-87 §Naming Conventions for BRC-24 Lookup Services (prefix ls_)",
    "a topic-manager namespace name is not a lookup-service name")

# --- BRC-23 CHIP advertisements ---
add("chip-ok", "chip-ok", "ok",
    "BRC-23 §CHIP Token Format (Field 1 `CHIP`, Field 2 identity key, Field 3 domain, Field 4 topic)",
    "well-formed CHIP advert: discriminant CHIP, 33-byte compressed key, nonempty domain, tm_ topic")
add("chip-rej-discriminant", "chip-rej-discriminant", "BadDiscriminant",
    "BRC-23 §Token Validation and Admission Step 2 (Check that the first field is the string CHIP)",
    "discriminant CLAP in a CHIP profile advert")
add("chip-rej-key-length", "chip-rej-key-length", "BadIdentityKeyLength",
    "BRC-23 §CHIP Token Format Field 2 (BRC-31 identity key)",
    "identity key field is 32 bytes, not the 33-byte compressed encoding")
add("chip-rej-key-prefix", "chip-rej-key-prefix", "BadIdentityKeyPrefix",
    "BRC-23 §CHIP Token Format Field 2 (BRC-31 identity key is a compressed secp256k1 encoding)",
    "33-byte key whose prefix byte is not 0x02/0x03")
add("chip-rej-domain-empty", "chip-rej-domain-empty", "BadDomain",
    "BRC-23 §CHIP Token Format Field 3 (internet domain name of the HTTPS server)",
    "domain field is empty")
add("chip-rej-topic-char", "chip-rej-topic-char", "BadNameChar",
    "BRC-23 Status Note (topic names following BRC-87) + BRC-87 §Master Rules rule 1",
    "topic name carries a byte outside the BRC-87 rule-1 domain")

# --- BRC-25 CLAP advertisements ---
add("clap-ok", "clap-ok", "ok",
    "BRC-25 §CLAP Token Format (Field 1 `CLAP`, Field 2 identity key, Field 3 domain, Field 4 service)",
    "well-formed CLAP advert: discriminant CLAP, 33-byte compressed key, nonempty domain, ls_ service")
add("clap-rej-discriminant", "clap-rej-discriminant", "BadDiscriminant",
    "BRC-25 §Token Validation and Admission Step 2 (Check that the first field is the string CLAP)",
    "discriminant CLAP2 in a CLAP profile advert")
add("clap-rej-service-namespace", "clap-rej-service-namespace", "WrongPrefix",
    "BRC-25 Status Note (lookup service names following BRC-87, normally beginning with ls_)",
    "service name is in the tm_ namespace")
add("clap-rej-service-char", "clap-rej-service-char", "BadNameChar",
    "BRC-25 Status Note (lookup service names following BRC-87) + BRC-87 §Master Rules rule 1",
    "service name carries a byte outside the BRC-87 rule-1 domain")

# --- BRC-101 base URLs (SHIP/SLAP; aspirational) ---
add("url-ok-https", "url-ok-https", "ok",
    "BRC-101 Status (Current resolver and broadcaster implementations expect concrete host base URLs, https: in production)",
    "plain https base URL accepted")
add("url-ok-http-local", "url-ok-http-local", "ok",
    "BRC-101 Status (allow plain http: only for the SDK's local preset)",
    "http base URL accepted when the caller asserts the local preset")
add("url-rej-http", "url-rej-http", "HttpNotAllowed",
    "BRC-101 Status (use https: in production)",
    "http base URL rejected without an explicit local-preset assertion")
add("url-rej-composite", "url-rej-composite", "SchemeComposite",
    "BRC-101 (composite schemes such as https+bsvauth+smf: are future extension ideas, not present-day interoperability requirements)",
    "composite scheme rejected as aspirational; never interpreted")
add("url-rej-scheme-other", "url-rej-scheme-other", "SchemeNotAllowed",
    "BRC-101 Status (only HTTPS URLs within SHIP and SLAP advertisements; http for local development)",
    "wss: is neither https nor local-http; rejected without interpretation")
add("url-rej-missing-scheme", "url-rej-missing-scheme", "BadBaseUrl",
    "BRC-101 Status (concrete host base URLs expected)",
    "bare domain with no scheme is not a base URL")
add("url-rej-no-host", "url-rej-no-host", "BadBaseUrl",
    "BRC-101 Status (concrete host base URLs expected)",
    "scheme present but no host follows the //")
add("url-rej-space", "url-rej-space", "BadBaseUrl",
    "BRC-101 Status (concrete host base URLs expected)",
    "space inside the remainder is not a printable-ASCII base URL byte")

# --- BRC-180 metanet.overlays manifests ---
add("manifest-ok", "manifest-ok", "ok",
    "BRC-180 §Specification (metanet.overlays object; key = BRC-87 name, value = base URL)",
    "manifest with tm_ and ls_ entries, both base URLs valid")
add("manifest-rej-dup", "manifest-rej-dup", "DuplicateName",
    "BRC-180 §Specification (mapping service names to base URLs; a map carries no duplicate keys)",
    "duplicate tm_example key rejected")
add("manifest-rej-bad-name", "manifest-rej-bad-name", "BadNameChar",
    "BRC-180 §Specification clause 1 + BRC-87 §Master Rules rule 1",
    "key tm_upper_ABC violates BRC-87 rule 1; rejected rather than silently ignored (producer side)")
add("manifest-rej-bad-url", "manifest-rej-bad-url", "SchemeComposite",
    "BRC-180 §Specification clause 2 (value is the base URL) + BRC-101 Status",
    "value with composite scheme rejected by the base-URL rule")
add("manifest-lookup-hit", "manifest-lookup-hit", "https://other.example.net/overlay",
    "BRC-180 §Specification (client fetches manifest.json and reads metanet.overlays)",
    "lookup for ls_example returns the declared base URL verbatim")
add("manifest-lookup-miss", "manifest-lookup-miss", "miss",
    "BRC-180 §Specification (If the entry for the service sought is absent, that domain does not offer that service)",
    "lookup for an absent key returns None; the client MUST NOT probe hostnames")

# --- BRC-23/25 discovery queries ---
add("chip-query-ok", "chip-query-ok", "ok",
    "BRC-23 §CHIP Lookup Service (query fields: topic, advertiser)",
    "topic-only query with a tm_ topic name")
add("chip-query-rej-topic", "chip-query-rej-topic", "BadNameChar",
    "BRC-23 §CHIP Lookup Service + BRC-87 §Master Rules rule 1",
    "query topic carries a byte outside the BRC-87 rule-1 domain")
add("chip-query-rej-advertiser", "chip-query-rej-advertiser", "BadIdentityKeyLength",
    "BRC-23 §CHIP Lookup Service (advertiser = BRC-31 identity key)",
    "advertiser field is 32 bytes, not a 33-byte compressed key")
add("clap-query-ok", "clap-query-ok", "ok",
    "BRC-25 §CLAP Lookup Service (query fields: service, advertiser)",
    "service+advertiser query; both fields valid")
add("clap-query-rej-service", "clap-query-rej-service", "WrongPrefix",
    "BRC-25 §CLAP Lookup Service + BRC-87 §Prefix (ls_)",
    "query service does not carry the ls_ prefix")
add("query-rej-empty", "query-rej-empty", "BadQuery",
    "BRC-23/BRC-25 §Query Fields and AND Stipulation (at least one field; the BRCs leave the all-absent case unspecified)",
    "zero-field query rejected as malformed (AMBIGUITY, recorded in the ledger)")

# --- Ports (host duties; never performed here) ---
add("port-reachability", "port-reachability", "unavailable",
    "BRC-23/25 (contacting servers over the network is a host duty)",
    "the reachability port is typed Unavailable")
add("port-trust", "port-trust", "unavailable",
    "BRC-180 §Specification (A client MUST NOT infer that a declared host is trustworthy, only that the domain claims it)",
    "the discovery-trust port is typed Unavailable")
add("port-manifest-fetch", "port-manifest-fetch", "unavailable",
    "BRC-180 §Specification (A client fetches https://<domain>/manifest.json)",
    "fetching the manifest is a host duty; the port is typed Unavailable")
add("port-identity-link", "port-identity-link", "unavailable",
    "BRC-23/25 §Token Validation Step 3 (BRC-42/BRC-43 derivation linking the locking key to the identity key)",
    "the identity-link port is typed Unavailable; not checked from bytes")
add("port-signature-verify", "port-signature-verify", "unavailable",
    "BRC-23/25 §Token Validation Step 4 (BRC-48 signature over the token fields)",
    "the signature-verify port is typed Unavailable; parsing signed bytes proves nothing")
add("port-chip-query-execute", "port-chip-query-execute", "unavailable",
    "BRC-23 §CHIP Lookup Service (query processing; AND stipulation is the service's duty)",
    "the CHIP query-execution port is typed Unavailable; no AND filtering is performed here")
add("port-clap-query-execute", "port-clap-query-execute", "unavailable",
    "BRC-25 §CLAP Lookup Service (query processing; AND stipulation is the service's duty)",
    "the CLAP query-execution port is typed Unavailable; no AND filtering is performed here")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
