#!/usr/bin/env python3
"""
Regenerate the relay contract corpus (bsv-plan-cat-relay).

  conformance/fixtures/relay/contract_fixtures.jsonl
  conformance/fixtures/relay/contract_fixtures.txt

Arguments are listed as lowercase hex strings of the raw validator strings
(the harness contract); the runner hex-decodes them. For BRC-231/BRC-232
binary fields, the argument hex IS the raw field bytes (which decode to the
payload string/bytes directly). For "*-ack" capabilities the single argument
is hex of a comma-separated id list (empty decodes to the empty list).
Expected values are pinned from the BRCs by hand; nothing here is taken from
an implementation under test. Identity keys and the example signature cite the
spec examples (BRC-31/33/34).
Self-contained; pure stdlib.
"""

import json
import os
from binascii import hexlify

HERE = os.path.dirname(os.path.abspath(__file__))

# BRC-33 example recipient/sender key
KEY1 = "028d37b941208cd6b8a4c28288eda5f2f16c2b3ab0fcb6d13c18b47fe37b971fc1"
KEY2 = "035ce8cc44dbcf4c991d666d381d67263aed9123f9b15cca215b54f1314152d23c"
ALICE_SIG = "3045022100fc0946c97393ffd48b34a333a82a69343bed3d43b52932da62cb0e75cc07ca1602200822693d7fd2cb3cd54ebeb610bd1646eaea34cfb99109f393a3bf59ccc50231"
PAYLOAD = bytes([0xDE, 0xAD, 0xBE, 0xEF])
MIME_PAYLOAD = b"\xa1\x65txid\x50\x00\x00\x00"

MIME_OK = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "Content-Transfer-Encoding: binary\r\n"
    "X-Advisory-Note: hosts MAY ignore this header\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_MISSING_CTE = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_WRONG_CT = (
    "Content-Type: application/json\r\n"
    "Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_DUPLICATE_CT = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_FOLDED = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    " Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_LF_ONLY = (
    "Content-Type: application/vnd.metanet.transaction+cbor\n"
    "Content-Transfer-Encoding: binary\n"
    "\n"
).encode() + MIME_PAYLOAD
MIME_CTE_TEXT = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "Content-Transfer-Encoding: text\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_CT_PARAMS = (
    "Content-Type: application/vnd.metanet.transaction+cbor; charset=utf-8\r\n"
    "Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_CT_UPPER = (
    "Content-Type: APPLICATION/VND.METANET.TRANSACTION+CBOR\r\n"
    "Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD
MIME_NO_BLANK_LINE = (
    "Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    "Content-Transfer-Encoding: binary\r\n"
).encode() + MIME_PAYLOAD
MIME_MISSING_CT = (
    "Content-Transfer-Encoding: binary\r\n"
    "\r\n"
).encode() + MIME_PAYLOAD

KEY_BYTES_1 = bytes.fromhex(KEY1)
KEY_BYTES_2 = bytes.fromhex(KEY2)
KEY_BYTES_04 = bytes([0x04]) + bytes(range(1, 33))

SM_HEX = hexlify(b"hello signed message").decode()

def h(s: str) -> str:
    return hexlify(s.encode("utf-8")).decode("ascii")

def hb(b: bytes) -> str:
    return b.hex()

LANES = [
    # ---- relay status ---------------------------------------------------
    ("relay-status-ok", "relay-status", [h("success")], "accepted"),
    ("relay-status-error", "relay-status", [h("error")], "rejected:status"),
    ("relay-status-empty", "relay-status", [h("")], "rejected:status"),

    # ---- BRC-33 sendMessage ---------------------------------------------
    ("brc33-send-ok", "brc33-send", [h(KEY1), h("payment_inbox"), h("hello"), h("")], "accepted"),
    ("brc33-send-with-messageid", "brc33-send", [h(KEY1), h("payment_inbox"), h("hello"), h("3301")], "accepted"),
    ("brc33-send-bad-recipient", "brc33-send", [h("04" + KEY1[2:]), h("payment_inbox"), h("hello"), h("")], "rejected:recipient"),
    ("brc33-send-uppercase-recipient", "brc33-send", [h(KEY1.upper()), h("payment_inbox"), h("hello"), h("")], "rejected:recipient"),
    ("brc33-send-empty-box", "brc33-send", [h(KEY1), h(""), h("hello"), h("")], "rejected:message-box"),
    ("brc33-send-over-long-box", "brc33-send", [h(KEY1), h("a" * 129), h("hello"), h("")], "rejected:message-box"),
    ("brc33-send-box-control", "brc33-send", [h(KEY1), h("pay\x01inbox"), h("hello"), h("")], "rejected:message-box"),
    ("brc33-send-box-tab", "brc33-send", [h(KEY1), h("pay\tinbox"), h("hello"), h("")], "rejected:message-box"),
    ("brc33-send-empty-body", "brc33-send", [h(KEY1), h("payment_inbox"), h(""), h("")], "rejected:body"),
    ("brc33-send-id-too-long", "brc33-send", [h(KEY1), h("payment_inbox"), h("hello"), h("1" * 257)], "rejected:message-id"),

    # ---- BRC-33 listMessages ---------------------------------------------
    ("brc33-listreq-ok", "brc33-list-request", [h("payment_inbox")], "accepted"),
    ("brc33-listreq-empty-box", "brc33-list-request", [h("")], "rejected:message-box"),

    # ---- BRC-33 message entry (one listMessages messages[] item) ---------
    ("brc33-entry-ok", "brc33-message-entry", [h("3301"), h(KEY1), h("hello")], "accepted"),
    ("brc33-entry-bad-id", "brc33-message-entry", [h("33a1"), h(KEY1), h("hello")], "rejected:message-id"),
    ("brc33-entry-leading-zero-id", "brc33-message-entry", [h("03301"), h(KEY1), h("hello")], "rejected:message-id"),
    ("brc33-entry-bad-sender", "brc33-message-entry", [h("3301"), h("04" + KEY1[2:]), h("hello")], "rejected:recipient"),
    ("brc33-entry-empty-body", "brc33-message-entry", [h("3301"), h(KEY1), h("")], "rejected:body"),

    # ---- BRC-33 acknowledgeMessage ----------------------------------------
    ("brc33-ack-ok", "brc33-ack", [h("3301,3302")], "accepted"),
    ("brc33-ack-empty", "brc33-ack", [h("")], "rejected:message-count"),
    ("brc33-ack-bad-id", "brc33-ack", [h("3301,33a2")], "rejected:message-id"),
    ("brc33-ack-leading-zero", "brc33-ack", [h("03301")], "rejected:message-id"),

    # ---- BRC-231 binary (DAG-CBOR) profile --------------------------------
    ("brc231-send-ok", "brc231-send", [hb(KEY_BYTES_1), h("payment_inbox"), hb(PAYLOAD)], "accepted"),
    ("brc231-send-bad-recipient", "brc231-send", [hb(KEY_BYTES_04), h("payment_inbox"), hb(PAYLOAD)], "rejected:recipient"),
    ("brc231-send-empty-box", "brc231-send", [hb(KEY_BYTES_1), h(""), hb(PAYLOAD)], "rejected:message-box"),
    ("brc231-send-empty-body", "brc231-send", [hb(KEY_BYTES_1), h("payment_inbox"), h("")], "rejected:body"),
    ("brc231-entry-ok", "brc231-list-entry", [h("3301"), hb(KEY_BYTES_1), hb(PAYLOAD)], "accepted"),
    ("brc231-entry-empty-id", "brc231-list-entry", [h(""), hb(KEY_BYTES_1), hb(PAYLOAD)], "rejected:message-id"),
    ("brc231-entry-bad-sender", "brc231-list-entry", [h("3301"), hb(KEY_BYTES_04), hb(PAYLOAD)], "rejected:recipient"),
    ("brc231-entry-empty-body", "brc231-list-entry", [h("3301"), hb(KEY_BYTES_1), h("")], "rejected:body"),
    ("brc231-ack-ok", "brc231-ack", [h("id-1,id-2")], "accepted"),
    ("brc231-ack-empty", "brc231-ack", [h("")], "rejected:message-count"),
    ("brc231-ack-empty-entry", "brc231-ack", [h("id-1,")], "rejected:message-id"),

    # ---- BRC-34 PHIP advertisement token ----------------------------------
    ("phip-token-ok", "phip-token", [h("PHIP"), h(KEY1), h("peerserv.babbage.systems"), h(KEY2), h("")], "accepted"),
    ("phip-token-ok-with-regex", "phip-token", [h("PHIP"), h(KEY1), h("lkup.net"), h(KEY2), h("^payment_inbox$")], "accepted"),
    ("phip-token-bad-discriminant", "phip-token", [h("CHIP"), h(KEY1), h("lkup.net"), h(KEY2), h("")], "rejected:phip"),
    ("phip-token-bad-operator-key", "phip-token", [h("PHIP"), h("04" + KEY1[2:]), h("lkup.net"), h(KEY2), h("")], "rejected:phip-key"),
    ("phip-token-bad-domain-no-dot", "phip-token", [h("PHIP"), h(KEY1), h("localhost"), h(KEY2), h("")], "rejected:domain"),
    ("phip-token-bad-domain-hyphen-lead", "phip-token", [h("PHIP"), h(KEY1), h("-bad.com"), h(KEY2), h("")], "rejected:domain"),
    ("phip-token-bad-domain-uppercase", "phip-token", [h("PHIP"), h(KEY1), h("LKUP.net"), h(KEY2), h("")], "rejected:domain"),
    ("phip-token-bad-recipient-key", "phip-token", [h("PHIP"), h(KEY1), h("lkup.net"), h("04" + KEY2[2:]), h("")], "rejected:phip-key"),

    # ---- BRC-34 routing endpoints ------------------------------------------
    ("phip-authorize-ok", "phip-authorize", [h(KEY1 + " lkup.net ALL"), h(ALICE_SIG)], "accepted"),
    ("phip-authorize-bad-key", "phip-authorize", [h("zz lkup.net ALL"), h(ALICE_SIG)], "rejected:routing"),
    ("phip-authorize-bad-domain", "phip-authorize", [h(KEY1 + " bad_domain.com ALL"), h(ALICE_SIG)], "rejected:routing"),
    ("phip-authorize-empty-regex", "phip-authorize", [h(KEY1 + " lkup.net "), h(ALICE_SIG)], "rejected:routing"),
    ("phip-authorize-bad-signature", "phip-authorize", [h(KEY1 + " lkup.net ALL"), h("zz")], "rejected:signature"),
    ("phip-authorize-empty-signature", "phip-authorize", [h(KEY1 + " lkup.net ALL"), h("")], "rejected:signature"),
    ("phip-propagate-ok", "phip-propagate", [h(KEY1), h(KEY1), h(SM_HEX), h(ALICE_SIG)], "accepted"),
    ("phip-propagate-bad-sender", "phip-propagate", [h("zz" + KEY1[2:]), h(KEY1), h(SM_HEX), h(ALICE_SIG)], "rejected:routing"),
    ("phip-propagate-missing-linkage", "phip-propagate", [h(KEY1), h(""), h(SM_HEX), h(ALICE_SIG)], "rejected:routing"),
    ("phip-propagate-missing-signature", "phip-propagate", [h(KEY1), h(KEY1), h(SM_HEX), h("")], "rejected:signature"),

    # ---- BRC-232 MIME envelope framing ------------------------------------
    ("brc232-mime-ok", "brc232-mime", [hb(MIME_OK)], "accepted"),
    ("brc232-mime-no-colon-line", "brc232-mime", [hb(b"This is not a header\r\n\r\n" + MIME_PAYLOAD)], "rejected:mime"),
    ("brc232-mime-missing-cte", "brc232-mime", [hb(MIME_MISSING_CTE)], "rejected:mime"),
    ("brc232-mime-wrong-ct", "brc232-mime", [hb(MIME_WRONG_CT)], "rejected:mime"),
    ("brc232-mime-duplicate-ct", "brc232-mime", [hb(MIME_DUPLICATE_CT)], "rejected:mime"),
    ("brc232-mime-folded-line", "brc232-mime", [hb(MIME_FOLDED)], "rejected:mime"),
    ("brc232-mime-lf-only", "brc232-mime", [hb(MIME_LF_ONLY)], "rejected:mime"),
    ("brc232-mime-cte-text", "brc232-mime", [hb(MIME_CTE_TEXT)], "rejected:mime"),
    ("brc232-mime-ct-params", "brc232-mime", [hb(MIME_CT_PARAMS)], "rejected:mime"),
    ("brc232-mime-ct-case-insensitive", "brc232-mime", [hb(MIME_CT_UPPER)], "accepted"),
    ("brc232-mime-missing-blank-line", "brc232-mime", [hb(MIME_NO_BLANK_LINE)], "rejected:mime"),
    ("brc232-mime-missing-ct", "brc232-mime", [hb(MIME_MISSING_CT)], "rejected:mime"),

    # ---- BRC-246 signalling plane + session frames ------------------------
    ("brc246-purpose-ok", "brc246-purpose", [h("messages")], "accepted"),
    ("brc246-purpose-payment", "brc246-purpose", [h("payment")], "rejected:signalling"),
    ("brc246-device-ok", "brc246-device", [h("device-1_A.b")], "accepted"),
    ("brc246-device-too-long", "brc246-device", [h("a" * 129)], "rejected:device"),
    ("brc246-device-bad-char", "brc246-device", [h("dev ice")], "rejected:device"),
    ("brc246-session-ok-msg", "brc246-session", [h("msg"), h("msg-1"), h("68656c6c6f")], "accepted"),
    ("brc246-session-ok-ack", "brc246-session", [h("ack"), h("msg-1"), h("")], "accepted"),
    ("brc246-session-bad-t", "brc246-session", [h("bye"), h("msg-1"), h("")], "rejected:session-message"),
    ("brc246-session-id-too-long", "brc246-session", [h("msg"), h("i" * 65), h("")], "rejected:session-message"),
    ("brc246-session-ack-with-body", "brc246-session", [h("ack"), h("msg-1"), h("hello")], "rejected:session-message"),
    ("brc246-session-msg-empty-id", "brc246-session", [h("msg"), h(""), h("hello")], "rejected:session-message"),

    # ---- BRC-246 simultaneous-dial tiebreak -------------------------------
    ("brc246-dial-lower-id", "brc246-dial-before", [h("02aa"), h("dev-b"), h("02bb"), h("dev-a")], "true"),
    ("brc246-dial-same-id-lower-device", "brc246-dial-before", [h("02aa"), h("dev-a"), h("02aa"), h("dev-b")], "true"),
    ("brc246-dial-not-before", "brc246-dial-before", [h("02bb"), h("dev-a"), h("02aa"), h("dev-b")], "false"),
    ("brc246-dial-equal-not-before", "brc246-dial-before", [h("02aa"), h("dev-a"), h("02aa"), h("dev-a")], "false"),
    ("brc246-dial-id-longer", "brc246-dial-before", [h("02aa"), h("dev"), h("02aa1"), h("dev")], "true"),
]


def main():
    txt_lines = []
    jsonl_lines = []
    for id_, cap, args, expected in LANES:
        txt_lines.append(f"{id_}|{cap}|{'|'.join(args)}|value|{expected}")
        jsonl_lines.append(json.dumps({
            "id": id_,
            "capability": cap,
            "args": args,
            "expected": {"kind": "value", "value": expected},
        }, separators=(",", ":")))
    with open(os.path.join(HERE, "contract_fixtures.txt"), "w", newline="\n") as f:
        f.write("\n".join(txt_lines) + "\n")
    with open(os.path.join(HERE, "contract_fixtures.jsonl"), "w", newline="\n") as f:
        f.write("\n".join(jsonl_lines) + "\n")
    print(f"wrote {len(txt_lines)} fixtures")


if __name__ == "__main__":
    main()
