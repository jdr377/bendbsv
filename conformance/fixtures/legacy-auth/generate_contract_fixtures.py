#!/usr/bin/env python3
"""
Regenerate the legacy-auth contract corpus (bsv-plan-cat-legacy-auth).

  conformance/fixtures/legacy-auth/contract_fixtures.jsonl
  conformance/fixtures/legacy-auth/contract_fixtures.txt

Sources: ReferenceRepos/BRCs/peer-to-peer/0031.md (BRC-31 Authrite Mutual
Authentication). Field values (identity keys, nonces, the example signature,
requested-certificate type ids, the rescoping trigger message) are cited
verbatim from the BRC-31 examples. The fixture input is the `;`-joined
validator argument list (raw string arguments; none of them contains `;`,
`|` or a newline). Expected values are pinned from the BRC rules by hand;
they are NOT taken from any implementation under test.
Args are listed as lowercase hex strings of the validator's raw string
arguments (the harness contract); the runner hex-decodes them. For
"legacy-requested-set" the two arguments are hex of comma-separated lists
(empty hex string decodes to the empty list). Expected values are pinned
from the BRC rules by hand; they are NOT taken from any implementation
under test.
Self-contained; pure stdlib.
"""

import json
import os
from binascii import hexlify

HERE = os.path.dirname(os.path.abspath(__file__))

ALICE_KEY = "02a08a4bbba07eadf350f2821a7ab6deaecda3a1c91d487576c80333e9f7a2a635"
BOB_KEY = "0375454679f3b020c2a255d1cedde607339102704b8cebf11c63e1d7fe6a329327"
ALICE_NONCE = "0LzpPd0hSjqzVWeW6yOwrms/GD/obTz7Skc/mMxsgg8="   # BRC-31 Alice's Initial Request example
BOB_NONCE = "Ej0uwfGivItPlY0TWbm554qLIidwmliSRe6xPXK0FH0="      # BRC-31 Bob's Initial Response example
L9T_NONCE = "L9t1aQLkWkmMw1Poi1ofIjHV6GO+BNN63v8Na8/gW4Y="      # BRC-31 §Nonce example
ALICE_SIG = "3045022100fc0946c97393ffd48b34a333a82a69343bed3d43b52932da62cb0e75cc07ca1602200822693d7fd2cb3cd54ebeb610bd1646eaea34cfb99109f393a3bf59ccc50231"  # BRC-31 §Bob's Initial Response example
TYPE_1 = "eHFASF5sUWTHV40NNKigyFFC57pSEnobe/7lzk4XTKI="
TYPE_2 = "4nst50RUw4WD1VberI0pJzGMAwX81ozrzvL9fMe7ZhE="
RESCOPE_MSG = "Send a new initialRequest message to re-scope required certificates, fields and/or trusted certifiers."  # BRC-31 §Certificate Inclusion Re-scoping Procedures

def hexs(s: str) -> str:
    return hexlify(s.encode("utf-8")).decode("ascii")


def line(id_, cap, args, expected):
    hargs = [hexs(a) for a in args]
    return f"{id_}|{cap}|{'|'.join(hargs)}|value|{expected}"

LANES = [
    # ---- initialRequest -------------------------------------------------
    ("legacy-initreq-ok", "legacy-initial-request",
     ["0.1", "initialRequest", ALICE_KEY, ALICE_NONCE], "accepted"),
    ("legacy-initreq-unsupported-version", "legacy-initial-request",
     ["1.0", "initialRequest", ALICE_KEY, ALICE_NONCE], "rejected:unsupported-version"),
    ("legacy-initreq-empty-version", "legacy-initial-request",
     ["", "initialRequest", ALICE_KEY, ALICE_NONCE], "rejected:unsupported-version"),
    ("legacy-initreq-message-type-general", "legacy-initial-request",
     ["0.1", "general", ALICE_KEY, ALICE_NONCE], "rejected:unknown-message-type"),
    ("legacy-initreq-brc103-type", "legacy-initial-request",
     ["0.1", "certificateRequest", ALICE_KEY, ALICE_NONCE], "rejected:unknown-message-type"),
    ("legacy-initreq-bad-identity", "legacy-initial-request",
     ["0.1", "initialRequest", "04a08a4bbba07eadf350f2821a7ab6deaecda3a1c91d487576c80333e9f7a2a635", ALICE_NONCE], "rejected:identity-key"),
    ("legacy-initreq-uppercase-identity", "legacy-initial-request",
     ["0.1", "initialRequest", ALICE_KEY.upper(), ALICE_NONCE], "rejected:identity-key"),
    ("legacy-initreq-short-identity", "legacy-initial-request",
     ["0.1", "initialRequest", "02a08a4b", ALICE_NONCE], "rejected:identity-key"),
    ("legacy-initreq-missing-nonce", "legacy-initial-request",
     ["0.1", "initialRequest", ALICE_KEY, ""], "rejected:missing-nonce"),
    ("legacy-initreq-short-nonce", "legacy-initial-request",
     ["0.1", "initialRequest", ALICE_KEY, "AAAA"], "rejected:nonce"),
    ("legacy-initreq-bad-b64-nonce", "legacy-initial-request",
     ["0.1", "initialRequest", ALICE_KEY, "0Lzp Pd0hSjqzVWeW6yOwrms/GD/obTz7Skc/mMxsgg8="], "rejected:nonce"),

    # ---- initialResponse ------------------------------------------------
    ("legacy-initresp-ok", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, BOB_NONCE, ALICE_SIG], "accepted"),
    ("legacy-initresp-unsupported-version", "legacy-initial-response",
     ["0.2", "initialResponse", BOB_KEY, BOB_NONCE, ALICE_SIG], "rejected:unsupported-version"),
    ("legacy-initresp-message-type-response-bad", "legacy-initial-response",
     ["0.1", "initialRequest", BOB_KEY, BOB_NONCE, ALICE_SIG], "rejected:unknown-message-type"),
    ("legacy-initresp-brc103-type", "legacy-initial-response",
     ["0.1", "certificateResponse", BOB_KEY, BOB_NONCE, ALICE_SIG], "rejected:unknown-message-type"),
    ("legacy-initresp-bad-identity", "legacy-initial-response",
     ["0.1", "initialResponse", "0375454679f3b020c2a255d1cedde607339102704b8cebf11c63e1d7fe6a32932g", BOB_NONCE, ALICE_SIG], "rejected:identity-key"),
    ("legacy-initresp-missing-nonce", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, "", ALICE_SIG], "rejected:missing-nonce"),
    ("legacy-initresp-bad-nonce", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, "Ej0uwfGivItPlY0TWbm554qLIidwmliSRe6xPXK0FH0 ", ALICE_SIG], "rejected:nonce"),
    ("legacy-initresp-missing-signature", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, BOB_NONCE, ""], "rejected:signature"),
    ("legacy-initresp-uppercase-signature", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, BOB_NONCE, "3045022100FC0946C97393FFD48B34A333A82A69343BED3D43B52932DA62CB0E75CC07CA16"], "rejected:signature"),
    ("legacy-initresp-bad-signature-hex", "legacy-initial-response",
     ["0.1", "initialResponse", BOB_KEY, BOB_NONCE, "zz4502"], "rejected:signature"),

    # ---- general ---------------------------------------------------------
    ("legacy-general-ok", "legacy-general",
     ["0.1", BOB_KEY, BOB_NONCE, L9T_NONCE, "48656c6c6f4175746872697465"], "accepted"),
    ("legacy-general-unsupported-version", "legacy-general",
     ["2.0", BOB_KEY, BOB_NONCE, L9T_NONCE, "deadbeef"], "rejected:unsupported-version"),
    ("legacy-general-bad-identity", "legacy-general",
     ["0.1", "0375454679f3b020c2a255d1cedde607339102704b8cebf11c63e1d7fe6a32932", BOB_NONCE, L9T_NONCE, "deadbeef"], "rejected:identity-key"),
    ("legacy-general-missing-nonce", "legacy-general",
     ["0.1", BOB_KEY, "", L9T_NONCE, "deadbeef"], "rejected:missing-nonce"),
    ("legacy-general-bad-your-nonce", "legacy-general",
     ["0.1", BOB_KEY, BOB_NONCE, "L9t1aQLkWkmMw1Poi1ofIjHV6GO+BNN63v8Na8/gW4!=", "deadbeef"], "rejected:your-nonce"),
    ("legacy-general-missing-your-nonce", "legacy-general",
     ["0.1", BOB_KEY, BOB_NONCE, "", "deadbeef"], "rejected:your-nonce"),
    ("legacy-general-bad-payload", "legacy-general",
     ["0.1", BOB_KEY, BOB_NONCE, L9T_NONCE, "zzzz"], "rejected:payload"),

    # ---- rescopingTrigger -------------------------------------------------
    ("legacy-rescope-ok", "legacy-rescoping-trigger",
     ["0.1", "rescopingTrigger", RESCOPE_MSG], "accepted"),
    ("legacy-rescope-unsupported-version", "legacy-rescoping-trigger",
     ["0.9", "rescopingTrigger", RESCOPE_MSG], "rejected:unsupported-version"),
    ("legacy-rescope-message-type-general", "legacy-rescoping-trigger",
     ["0.1", "general", RESCOPE_MSG], "rejected:unknown-message-type"),
    ("legacy-rescope-empty-message", "legacy-rescoping-trigger",
     ["0.1", "rescopingTrigger", ""], "rejected:message"),

    # ---- requestedCertificates (RequestedCertificateSet) ------------------
    ("legacy-reqset-ok", "legacy-requested-set",
     [f"{ALICE_KEY},{BOB_KEY}", f"{TYPE_1},{TYPE_2}"], "accepted"),
    ("legacy-reqset-ok-empty", "legacy-requested-set",
     ["", ""], "accepted"),
    ("legacy-reqset-dup-certifier", "legacy-requested-set",
     [f"{ALICE_KEY},{ALICE_KEY}", TYPE_1], "rejected:certificate-list"),
    ("legacy-reqset-bad-certifier", "legacy-requested-set",
     ["04a08a4bbba07eadf350f2821a7ab6deaecda3a1c91d487576c80333e9f7a2a635", TYPE_1], "rejected:identity-key"),
    ("legacy-reqset-bad-typeid", "legacy-requested-set",
     [ALICE_KEY, "not_b64!"], "rejected:certificate-type"),
    ("legacy-reqset-typeid-wrong-length", "legacy-requested-set",
     [ALICE_KEY, "AAAA"], "rejected:certificate-type"),
    ("legacy-reqset-dup-typeid", "legacy-requested-set",
     [ALICE_KEY, f"{TYPE_1},{TYPE_1}"], "rejected:certificate-type"),
]


def main():
    txt_lines = []
    jsonl_lines = []
    for id_, cap, args, expected in LANES:
        txt_lines.append(line(id_, cap, args, expected))
        jsonl_lines.append(json.dumps({
            "id": id_,
            "capability": cap,
            "args": [hexs(a) for a in args],
            "expected": {"kind": "value", "value": expected},
        }, separators=(",", ":")))
    with open(os.path.join(HERE, "contract_fixtures.txt"), "w", newline="\n") as f:
        f.write("\n".join(txt_lines) + "\n")
    with open(os.path.join(HERE, "contract_fixtures.jsonl"), "w", newline="\n") as f:
        f.write("\n".join(jsonl_lines) + "\n")
    print(f"wrote {len(txt_lines)} fixtures")


if __name__ == "__main__":
    main()
