#!/usr/bin/env python3
"""Coordinator-only: create grouped implementation follow-up beads from confirmed audit VIOLATED findings."""
import json, subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
AUD = ROOT/"planning"/"brc-formalization"
out_path = AUD/"followup_beads.json"
existing = {}
if out_path.exists():
    try: existing = json.loads(out_path.read_text(encoding="utf-8"))
    except Exception: existing = {}
ITEMS = [
 ("audit-followup-secrets", 0, "Harden wallet approval/derivation boundaries (fail-open default, fee field, coin namespaces)",
  "Confirmed static contradictions from planning/brc-formalization: BRC-0116-R038 JS WalletRuntime defaults approval to authorized (wallet_runtime.mjs:360,464-470); BRC-0181-R019 PolicyRecord/SpendRequest have no fee field so max_fee is unenforceable (spend_policy.bend:725,994); BRC-0213-R018/R055 + BRC-0214-R014/R018 coin-protocol namespaces [2,'<chain> coin']/wltc reserve/'<chain> coin payment' are not refused by the Bend engine (only admin + BRC-29 namespace gates). Cross-ref existing bsv-av1e.43 for BRC-69/72 disclosure (BRC-0100-R029/BRC-0069-R007 same hard-denial). Acceptance: each named requirement re-verified SATISFIED/PARTIAL with distinguishing negative controls through public paths; no fail-open defaults."),
 ("audit-followup-recovery-format", 0, "Complete BRC-38/39 user wallet data format (JCS codec, Argon2id, NFC, export)",
  "Confirmed: BRC-0039-R005 (no NFC password surface), R006 (argon2id_port_availability()=Unavailable, outpoint_metadata.bend:1553), R018 (no export serializer/RNG/emission); BRC-0038 document-level JCS/completeness/export absent (25 reqs, 1 satisfied). See planning/brc-formalization/reviews/0038.{json,md} and 0039.{json,md}. Acceptance: pinned BRC-39 vectors open end-to-end through a production surface incl. NFC/NFD password forms; negative controls for synthetic DAG/tamper."),
 ("audit-followup-payment-correctness", 1, "Fix payment-path correctness defects (coin-selection secret, 402 suffix/signature, deploy gates, offsets)",
  "Confirmed static contradictions: BRC-0221-R007 wallet secret unstable in both production wallets (JS randomBytes per spend wallet_runtime.mjs:939; native SHA256(review nonce) dual-use wallet_spend.c:~396-414); BRC-0121-R011 raw decimal time used as BRC-29 suffix instead of base64(time) (http402.bend:804-806); BRC-0166-R013 verifier demands external DER signature absent from pinned payload; BRC-0162-R004 binary deploy accepted at vout!=0 (bsv21_validate.bend:1409-1418); BRC-0255-R016 members_issued pattern-discarded (native_assets_validate.bend:1161,1364); BRC-0065-R006 negative listActions offsets unrepresentable (interface100 offset U32). Evidence: planning/brc-formalization/reviews/{0221,0121,0166,0162,0255,0065}.md."),
 ("audit-followup-key-validation", 1, "Wire compressed-key/on-curve and identifier validation into reachable parsers",
  "Confirmed static contradictions: BRC-0125-R007 PeerPay parser prefix-only (pay_identifiers.bend identity_prefix_ok), BRC-0202-R007 DID screen alphabet-only (identity_discovery.bend:1269-1274), BRC-0370-R014 grant keys prefix-only (inscriptions.bend sec_prefix_ok/is_compressed_sec_gate), BRC-0167-R003 CHIRP identifier alphabet/length only (resolution.bend base58_walk), BRC-0117-R004 dest nonempty-only vs 20-byte field, BRC-0232-R007 MIME hlen never incremented (relay.bend:941-942,1129), BRC-0056-R009 HMAC reuses fixed 32-byte BRC-2 encoding instead of minimal-length (interface100 brc2_shared_norm). Common.sec_compressed_ok exists in-repo; wire it (or curve checks) into each named path with negative fixtures (02||ff.., x>=p, undecodable ids)."),
 ("audit-followup-evidence-gates", 1, "Fix evidence-statement and swap/proving gates (U32 cap, distances, univocal reporting, offer sig, lowest-index)",
  "Confirmed static contradictions: BRC-0237-R016 canonical JSON emission capped at U32 vs spec 2^53-1 (subject_evidence.bend int_ok_all:1304-1305), R018 distance_rules lacks payment-is-anchor exemption (statement_c3); BRC-0220-R019 NotaryHash verifier silently skips absent anchor members (documents.bend notary_height_matches None->True, result cannot report unchecked); BRC-0256-R005 offer decision has no signature input (offline_swaps.bend:2035), R021 makerPub shape-only (take_pubs:1489); BRC-0257-R008 step_lookup_entry discards output_index/script (live_services.bend:1931) vs lowest-index rule. See reviews/0237,0220,0256,0257."),
 ("audit-followup-protocol-completion", 2, "Complete BRC-141 fountain coding and BRC-159/150 ancestry composition; fix multicast gates",
  "Confirmed: BRC-0141 coded parts return MissingDependency for seq>=K and no decoder exists (airgap.bend part_at_source:1182-1185, 11 violated reqs); BRC-0159-R011 + BRC-0150-R012 backward ancestry/provenance composition absent (ancestry_check unavailable ordinal_validate.bend:84-85, graph_validator_port_availability ordinal_provenance.bend:553); BRC-0126-R007 nack_subtree ignores SubtreeID (multicast_control.bend:654); BRC-0127-R007 ProtoVer unchecked + no 64-byte length gate (multicast_control.bend:505-518,805-808); BRC-0050-R005 legacy decide_internalize ignores envelope (actions.bend:475-478 — fix or retire legacy guard with successor credited)."),
 ("audit-followup-version-prompts", 2, "Fix version-string validators, brc212 digit decode/consumer, prompt timers, delivery-evidence verifier",
  "Confirmed static contradictions: BRC-0205-R017 reachable getVersion validators reject spec-valid extended strings (extension validVersionString <=30 base-only; Bend version_string_bool) while features.bend decide_version_string is unwired; BRC-0212-R004 digit decode c-4 wrong (features.bend:600 char_index_digit_pick) and R011 Color207.discover searches only literal brc207-color=4 (color207.bend:296-298); BRC-0219-R003 extension page.js aborts permission requests on 10s/120s wall-clock timers vs spec MUST NOT; BRC-0232-R004 verify_brc232_delivery_evidence has no envelope/signature/decrypt inputs (relay.bend:1893)."),
]
def create(title, prio, desc):
    r = subprocess.run(["bd","create",title,"-t","task","-p",str(prio),"--parent","bsv-j64p","--silent","-l","brc-formalization-followup","-d",desc], capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    out = (r.stdout or "").strip()
    if r.returncode != 0 or not out.startswith("bsv-"):
        print("FAIL", title, out[:160], (r.stderr or "")[:240]); return None
    return out.splitlines()[-1].strip()
for key, prio, title, desc in ITEMS:
    if key in existing: print("have", key, existing[key]); continue
    bid = create(title, prio, desc)
    if bid:
        existing[key] = bid; out_path.write_text(json.dumps(existing, indent=2)+"\n", encoding="utf-8"); print("created", key, bid)
print("done", existing)
