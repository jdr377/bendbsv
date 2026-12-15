#!/usr/bin/env python3
"""Wave-3 track G generator (W3-G01..G12).

Frozen BEFORE any Bend run, from pinned BRC-181 text only:
  ReferenceRepos/BRCs/wallet/0181.md sha256 2ce8fe99... (secs 3,5-7; R019 lines 397-422)
Expected strings below are hand-derived from the normative check order and
verbatim reason strings in 0181.md S5.2/S5.3 and Vector C/D. No Bend output
was consulted when fixing them. This script emits:
  - conformance/core-sweep-3/G/runner_W3-Gxx.bend (per-card thin adapters:
    pinned typed literals -> SP.decide_spend for pre-build-only rows
    (fee_knowledge="n/a-prebuild"), SP.decide_spend_post_build for rows
    carrying frozen fee_knowledge metadata, SP.decide_allowance /
    SP.parse_policy_outputs for the other lanes; returns actual verdict
    string only, no expected values and no policy logic in the adapter,
    following the retained conformance/spend_policy_contract_runner.bend
    pattern). The generator parses each row's frozen fee_knowledge
    string into a max_fee U64 literal and a FeeKnowledge constructor
    literal (fixture encoding of frozen metadata, not policy logic);
    the Bend adapter performs no fee comparison itself.
  - conformance/core-sweep-3/G/W3-Gxx.jsonl (id/card/scenario/source +
    runner fields capability/args/expected)
Deterministic, stdlib only. Regenerate: python -B generate_g.py (in this dir)
"""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
MAXU = 2**64 - 1
ALLOW = "allow-auto:policy satisfied"

def u64(v):
    return "U64.U64{%d, %d}" % (v & 0xFFFFFFFF, (v >> 32) & 0xFFFFFFFF)

def b(v):
    return "True{}" if v else "False{}"

# baseline GOOD snapshot (all other axes pass)
def POL(**kw):
    d = dict(expiry=0, per_tx=1000, period_cap=100000, period_window=3600,
             total_budget=100000, rate=10, dest_min=0, has_dest=False,
             esc_tx=False, esc_off=False, cb_burst=0, cb_dests=0)
    d.update(kw); return d

def LED(**kw):
    d = dict(frozen=False, period_spent=0, spent_total=0, actions=0,
             period_new=0, burst=0)
    d.update(kw); return d

def REQ(**kw):
    d = dict(total=100, now=2000, origin="agent", expected="agent", off=0, new=0)
    d.update(kw); return d

ORIGIN_FN = {"agent": "agent_a1()", "other": "agent_other()",
             "local": "local_unspec()", "localexp": "local_unspec()"}

scen = []  # dicts
def add(card, slug, expected, source, note="", kind="spend", pol=None, led=None, req=None, fee="n/a-prebuild", external="", **kw):
    scen.append(dict(card=card, slug=slug, expected=expected, source=source,
                     note=note, kind=kind, pol=pol or POL(), led=led or LED(),
                     req=req or REQ(), fee=fee, external=external, **kw))

def rej(s): return "reject:" + s

# ---------------- G01 origin / payee ----------------
S1 = "BRC-0181-R014/R015/R006; ReferenceRepos/BRCs/wallet/0181.md lines 357-362,376 (checks 1-6 order, verbatim reasons)"
add("W3-G01","g01-origin-match-allow",ALLOW,S1,"origin==expected agent1, off=0")
add("W3-G01","g01-origin-differ-reject",rej("origin not bound to this agent policy"),S1,"origin=other-agent != expected agent1",req=REQ(origin="other"))
add("W3-G01","g01-origin-local-reject",rej("origin not bound to this agent policy"),S1,"origin=local-unspecified MUST always reject (S4/Auth)",req=REQ(origin="local"))
add("W3-G01","g01-origin-local-expected-local-reject",rej("origin not bound to this agent policy"),S1,"origin==expected==local-unspecified still rejects: literal local-unspecified clause is independent",req=REQ(origin="local",expected="localexp"))
add("W3-G01","g01-payee-off-allowlist-reject",rej("off-allowlist destination(s)"),S1,"off_allowlist=1 host-computed count, escalate false",req=REQ(off=1))
add("W3-G01","g01-payee-off-allowlist-escalate","escalate:off-allowlist destination(s)",S1,"off=1 escalate_off_allowlist=true",pol=POL(esc_off=True),req=REQ(off=1))
add("W3-G01","g01-payee-on-allowlist-allow",ALLOW,S1,"off=0 total777 distinct anchor",req=REQ(total=777))
add("W3-G01","g01-destcap-equal-allow",ALLOW,S1,"has_dest dest_min=100 total=100 equality passes check6",pol=POL(dest_min=100,has_dest=True),req=REQ(total=100))
add("W3-G01","g01-destcap-over-by-one-reject",rej("over per-destination cap"),S1,"has_dest dest_min=100 total101 per_tx100000 so check4 passes first",pol=POL(per_tx=100000,dest_min=100,has_dest=True),req=REQ(total=101))
add("W3-G01","g01-destcap-under-allow",ALLOW,S1,"has_dest dest_min=100 total50 passes check6",pol=POL(dest_min=100,has_dest=True),req=REQ(total=50))
add("W3-G01","g01-facts-p2pkh-allowed","p2pkh:1111111111111111111111111111111111111111",
    "BRC-0181-R007/R033; ReferenceRepos/BRCs/wallet/0181.md lines 218-233,712-719 Vector C",
    "parse_policy_outputs canonical dest of P2PKH 76a914+11*20+88ac amt1",kind="facts_dest",
    outputs=[([118,169,20]+[17]*20+[136,172],1)])
add("W3-G01","g01-facts-payee-substituted-multisig","script:76649d1560a19192282962c83a535b543b544dcf4da3d7ef89d428083435479f",
    "BRC-0181-R007/R033; ReferenceRepos/BRCs/wallet/0181.md lines 218-233,712-719 Vector C",
    "substituted non-P2PKH script 52210300ff210300ee52ae canonicalizes to script:SHA256",kind="facts_dest",
    outputs=[([82,33,3,0,255,33,3,0,238,82,174],1)])
add("W3-G01","g01-allowance204-payee-permitted","allowance funds available",
    "BRC-0204 allowance lane (separate from BRC-181 agent policy); pkgs/protocols/spend_policy.bend decide_allowance payee check",
    "payee in permitted list, amount1 funding12500 spent0",kind="allowance",
    amt=1,now=2000,payee="allowed",funding=12500,spent=0,expires=0,swept=False,payees="allowed_only")
add("W3-G01","g01-allowance204-payee-substituted","payee not permitted",
    "BRC-0204 allowance lane (separate from BRC-181 agent policy); pkgs/protocols/spend_policy.bend decide_allowance payee check",
    "payee substituted (food) not in permitted list",kind="allowance",
    amt=1,now=2000,payee="denied",funding=12500,spent=0,expires=0,swept=False,payees="allowed_only")

# ---------------- G02 per-payment equality ----------------
S2 = "BRC-0181-R015; ReferenceRepos/BRCs/wallet/0181.md lines 360,193 (check4 total>per_tx_cap; 0 denies payouts)"
add("W3-G02","g02-below-cap-allow",ALLOW,S2,"total999 < per_tx1000",req=REQ(total=999))
add("W3-G02","g02-equal-cap-allow",ALLOW,S2,"total1000 == per_tx1000 passes (only > rejects)",req=REQ(total=1000))
add("W3-G02","g02-above-cap-by-one-reject",rej("over per-tx cap"),S2,"total1001 >1000 escalate false",req=REQ(total=1001))
add("W3-G02","g02-above-cap-escalate","escalate:over per-tx cap",S2,"total1001 escalate_over_per_tx=true",pol=POL(esc_tx=True),req=REQ(total=1001))
add("W3-G02","g02-zero-payout-allow-prebuild",ALLOW,S2,"total0 <=1000 pre-build payout check passes; fee is G05-G07 post-build",req=REQ(total=0))
add("W3-G02","g02-capzero-totalzero-allow-prebuild",ALLOW,S2,"per_tx0 total0: 0>0 false pre-build; S3.1 fee still bounded post-build via max_fee (G07)",pol=POL(per_tx=0),req=REQ(total=0))
add("W3-G02","g02-capzero-totalone-reject",rej("over per-tx cap"),S2,"per_tx0 total1 denies payout",pol=POL(per_tx=0),req=REQ(total=1))
add("W3-G02","g02-capzero-totalone-escalate","escalate:over per-tx cap",S2,"per_tx0 total1 escalate true",pol=POL(per_tx=0,esc_tx=True),req=REQ(total=1))
add("W3-G02","g02-smallcap-equal-allow",ALLOW,S2,"per_tx100 total100 equality distinct small params",pol=POL(per_tx=100),req=REQ(total=100))
add("W3-G02","g02-smallcap-over-reject",rej("over per-tx cap"),S2,"per_tx100 total101",pol=POL(per_tx=100),req=REQ(total=101))
add("W3-G02","g02-equal-cap-offallowlist-still-checked",rej("off-allowlist destination(s)"),S2+" check5 S1","total==per_tx passes check4 then off=1 fails check5 (equality does not skip later checks)",req=REQ(total=1000,off=1))

# ---------------- G03 cumulative ----------------
S3 = "BRC-0181-R016; ReferenceRepos/BRCs/wallet/0181.md lines 363-365 (checks7/9), 544-552 (S6 per-(account,origin) ledger debit); snapshots below are successive host-threaded ledger states"
P3 = POL(per_tx=100000,period_cap=5000,total_budget=10000,rate=100)
add("W3-G03","g03-first-action-allow",ALLOW,S3,"step1 period0 spent0 total2000",pol=P3,req=REQ(total=2000))
add("W3-G03","g03-second-action-allow",ALLOW,S3,"step2 period2000 spent2000 total2000 sums4000<=caps",pol=P3,led=LED(period_spent=2000,spent_total=2000),req=REQ(total=2000))
add("W3-G03","g03-third-period-exact-allow",ALLOW,S3,"step3 period4000 total1000 sum5000==period_cap; spent5000<=10000",pol=P3,led=LED(period_spent=4000,spent_total=4000),req=REQ(total=1000))
add("W3-G03","g03-period-over-by-one-reject",rej("over period cap"),S3,"period4000 total1001 sum5001>5000 (budget sum5001 would pass, period fires first)",pol=P3,led=LED(period_spent=4000,spent_total=4000),req=REQ(total=1001))
P3b = POL(per_tx=100000,period_cap=100000,total_budget=10000,rate=100)
add("W3-G03","g03-lifetime-exact-allow",ALLOW,S3,"spent9000 total1000 sum10000==total_budget",pol=P3b,led=LED(period_spent=9000,spent_total=9000),req=REQ(total=1000))
add("W3-G03","g03-lifetime-over-by-one-reject",rej("total budget exhausted"),S3,"spent9000 total1001 sum10001>10000",pol=P3b,led=LED(period_spent=9000,spent_total=9000),req=REQ(total=1001))
add("W3-G03","g03-independent-origin-not-bound",rej("origin not bound to this agent policy"),S3+" check3","snapshot spent9000 belongs to agent1-origin ledger; other origin is not authorized under this policy at all (per-(account,origin) S6)",pol=P3b,led=LED(period_spent=9000,spent_total=9000),req=REQ(origin="other",total=1000))
add("W3-G03","g03-independent-origin-fresh-ledger-allow",ALLOW,S3,"distinct snapshot: agent1 ledger spent0 total1000 (cumulative state is per-origin snapshot, not shared)",pol=P3b,led=LED(),req=REQ(total=1000))
S3a = "BRC-0204 allowance lane cumulative (separate from BRC-181); decide_allowance budget spent+amount<=funding_total"
add("W3-G03","g03-allowance204-first-ok","allowance funds available",S3a,"spent0 amt3500 funding12500",kind="allowance",amt=3500,now=2000,payee="allowed",funding=12500,spent=0,expires=0,swept=False,payees="allowed_only")
add("W3-G03","g03-allowance204-cumulative-exact-ok","allowance funds available",S3a,"spent9000 amt3500 sum12500==funding",kind="allowance",amt=3500,now=2000,payee="allowed",funding=12500,spent=9000,expires=0,swept=False,payees="allowed_only")
add("W3-G03","g03-allowance204-cumulative-over-reject","insufficient allowance",S3a,"spent9001 amt3500 sum12501>12500",kind="allowance",amt=3500,now=2000,payee="allowed",funding=12500,spent=9001,expires=0,swept=False,payees="allowed_only")
add("W3-G03","g03-allowance204-exhausted-reject","insufficient allowance",S3a,"spent12500 amt1",kind="allowance",amt=1,now=2000,payee="allowed",funding=12500,spent=12500,expires=0,swept=False,payees="allowed_only")

# ---------------- G04 expiry/frozen/superseded ----------------
S4 = "BRC-0181-R014/R030/R031; ReferenceRepos/BRCs/wallet/0181.md lines 357-358 (checks1-2), 201 (expiry_epoch 0=no expiry), 644-650 (freeze/supersession)"
add("W3-G04","g04-frozen-reject",rej("frozen: manual freeze"),S4,"frozen=true reason manual freeze now2000<expiry",pol=POL(expiry=3000),led=LED(frozen=True))
add("W3-G04","g04-not-frozen-allow",ALLOW,S4,"same policy frozen=false",pol=POL(expiry=3000))
add("W3-G04","g04-expiry-one-before-allow",ALLOW,S4,"now2999 < expiry3000",pol=POL(expiry=3000),req=REQ(now=2999))
add("W3-G04","g04-expiry-at-reject",rej("policy expired"),S4,"now3000>=expiry3000 equality expires",pol=POL(expiry=3000),req=REQ(now=3000))
add("W3-G04","g04-expiry-after-reject",rej("policy expired"),S4,"now3001>expiry",pol=POL(expiry=3000),req=REQ(now=3001))
add("W3-G04","g04-expiry-zero-never-allow",ALLOW,S4,"expiry0 = no expiry, now999999999",pol=POL(expiry=0),req=REQ(now=999999999))
add("W3-G04","g04-expiry-at-zero-payout-reject",rej("policy expired"),S4,"now==expiry total0: expiry check2 precedes caps",pol=POL(expiry=3000),req=REQ(now=3000,total=0))
add("W3-G04","g04-frozen-before-expiry-reject",rej("frozen: manual freeze"),S4,"frozen + now>=expiry: check1 frozen wins",pol=POL(expiry=3000),led=LED(frozen=True),req=REQ(now=3000))
add("W3-G04","g04-superseded-older-candidate-witness","reject:superseded-policy-not-loaded",
    "BRC-0181-R031; ReferenceRepos/BRCs/wallet/0181.md lines 621-650 (S9 MUST NOT load <= current; ordered by (issued_at,nonce); no verbatim reason string given, sentinel marks refuse-load outcome)",
    "ELISION WITNESS: candidate issued_at100 nonce a1 vs current issued_at200; representable Bend input identical to next row (PolicyRecord has no issued_at/nonce/current pointer)",
    external="current_issued_at=200,current_nonce=bb,candidate_issued_at=100,candidate_nonce=a1")
add("W3-G04","g04-superseded-newer-candidate-allow",ALLOW,
    "BRC-0181-R031; ReferenceRepos/BRCs/wallet/0181.md lines 650 (strictly greater replaces prior)",
    "ELISION PAIR: candidate issued_at300 vs current200 MUST load and may spend; Bend-representable input IDENTICAL to previous row",
    external="current_issued_at=200,current_nonce=bb,candidate_issued_at=300,candidate_nonce=a1")
add("W3-G04","g04-expiry-before-at-cap-allow",ALLOW,S4,"now2999 total1000==per_tx expiry later: passes expiry+per-tx",pol=POL(expiry=3000),req=REQ(now=2999,total=1000))
add("W3-G04","g04-allowance204-expired-at","allowance expired",
    "BRC-0204 allowance lane expiry (separate); decide_allowance expiry now>=expires_at",
    "now1000==expires1000",kind="allowance",amt=1,now=1000,payee="allowed",funding=12500,spent=0,expires=1000,swept=False,payees="allowed_only")

# ---- G04 wave-4 supersession witnesses (appended; ids w3g04-13+) ----
# revspec: (current, candidate, signature_valid) where a revision is
# (issued_at, nonce_bytes, account_bytes, origin_bytes, fingerprint_bytes)
# and current=None means no record supplied. Runner maps the actual
# SupersessionDecision through SP.supersession_outcome_str.
S4W = "BRC-0181-R031; ReferenceRepos/BRCs/wallet/0181.md lines 621-650 (S9 total order (issued_at,nonce); strictly greater replaces; <= refuses; replay incl. equal pair refused)"
ACCT = "[97, 103, 101, 110, 116, 45, 97, 49]"
def revspec(cur, cand, sig=True):
    return {"cur": cur, "cand": cand, "sig": sig}
def sup_add(slug, expected, note, spec):
    add("W3-G04", slug, expected, S4W, note, kind="supersession", revspec=spec)
sup_add("g04-wave4-equal-issued-smaller-nonce-stale", "refuse-stale",
    "wave4: same account/origin, issued_at equal 200, candidate nonce aa < current bb (bytewise) -> strictly less, refuse load", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [200, "[97, 97]", ACCT, ACCT, "[9]"]))
sup_add("g04-wave4-equal-issued-greater-nonce-supersede", "supersede",
    "wave4: issued_at equal 200, candidate nonce bb > current aa -> strictly greater, supersede", revspec([200, "[97, 97]", ACCT, ACCT, "[9]"], [200, "[98, 98]", ACCT, ACCT, "[9]"]))
sup_add("g04-wave4-newer-issued-smaller-nonce-supersede", "supersede",
    "wave4: candidate issued_at201 > current200 decides first even with smaller nonce a1<bb", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [201, "[97]", ACCT, ACCT, "[9]"]))
sup_add("g04-wave4-equal-pair-same-fingerprint-replay", "refuse-replay",
    "wave4: equal issued_at+nonce and equal payload fingerprint -> replay refused", revspec([200, "[97, 49]", ACCT, ACCT, "[9]"], [200, "[97, 49]", ACCT, ACCT, "[9]"]))
sup_add("g04-wave4-equal-pair-diff-fingerprint-replay-conflict", "refuse-replay-conflict",
    "wave4: equal issued_at+nonce but differing payload fingerprint -> replay conflict refused (issuer must not reuse nonce)", revspec([200, "[97, 49]", ACCT, ACCT, "[9]"], [200, "[97, 49]", ACCT, ACCT, "[8]"]))
sup_add("g04-wave4-different-account-refused", "refuse-different-key",
    "wave4: candidate account differs from current key (account,origin); newer issued does not cross keys", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [300, "[97, 49]", "[111]", ACCT, "[9]"]))
sup_add("g04-wave4-different-origin-refused", "refuse-different-key",
    "wave4: candidate origin differs from current key; newer issued does not cross keys", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [300, "[97, 49]", ACCT, "[111]", "[9]"]))
sup_add("g04-wave4-invalid-signature-refused", "refuse-invalid-signature",
    "wave4: candidate strictly greater but signature_valid=false -> refuse, effective stays current", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [300, "[97, 49]", ACCT, ACCT, "[9]"], sig=False))
sup_add("g04-wave4-no-current-install-first", "install-first",
    "wave4: no current record supplied (None = no record, never storage failure) + valid signature -> install first", revspec(None, [100, "[97, 49]", ACCT, ACCT, "[9]"]))
sup_add("g04-wave4-supersede-then-replay-same-candidate", "supersede;refuse-replay",
    "wave4: supplied-snapshot restart: supersede with candidate300, persist effective, resubmit same candidate against it -> replay refused (only supplied-snapshot behaviour claimed)", revspec([200, "[98, 98]", ACCT, ACCT, "[9]"], [300, "[97, 49]", ACCT, ACCT, "[9]"]) | {"chain": True})

# ---------------- G05 builder fee knowledge ----------------
# signed max_fee=100 in spec scenarios; PolicyRecord cannot carry it (see register)
S5 = "BRC-0181-R019; ReferenceRepos/BRCs/wallet/0181.md lines 388-405,424-435 (builder fee knowledge classes; UNKNOWN must not be 0; no-fee builder fee structurally 0)"
add("W3-G05","g05-no-fee-builder-allow",ALLOW,S5,"builder does NOT track fees: fee structurally absent treated 0, payout100 within caps, max_fee100",fee="builder_no_fee,max_fee_signed=100")
add("W3-G05","g05-tracking-known-zero-allow",ALLOW,S5,"builder tracks, known fee0 <=max_fee100 payout100",fee="tracking_known:0,max_fee_signed=100")
add("W3-G05","g05-tracking-unknown-reject",rej("fee could not be determined"),S5,"ELISION WITNESS PAIR with no-fee row: identical Bend pre-build input, builder tracks but reports UNKNOWN -> MUST reject check1, must not substitute 0",fee="tracking_unknown,max_fee_signed=100")
add("W3-G05","g05-tracking-unknown-zero-payout-reject",rej("fee could not be determined"),S5,"total0 payout trivially passes pre-build; UNKNOWN fee must still reject (S5.3 motive)",req=REQ(total=0),fee="tracking_unknown,max_fee_signed=100")
add("W3-G05","g05-tracking-known-below-max-allow",ALLOW,S5,"known fee50<max100 payout150 distinct",req=REQ(total=150),fee="tracking_known:50,max_fee_signed=100")
add("W3-G05","g05-no-fee-zero-payout-allow",ALLOW,S5,"no-fee builder total0: fee structurally 0 not unknown",req=REQ(total=0),fee="builder_no_fee,max_fee_signed=100")
add("W3-G05","g05-unknown-but-prebuild-per-tx-reject-first",rej("over per-tx cap"),S5+" S5.2 check4 lines360","pre-build reject means build_tx never runs, post-build fee check unreachable; expected is pre-build reason (not fee reason)",req=REQ(total=1001),fee="tracking_unknown,max_fee_signed=100")
add("W3-G05","g05-unknown-but-frozen-reject-first",rej("frozen: manual freeze"),S5+" S5.2 check1 line357","frozen pre-build reject precedes build; fee UNKNOWN irrelevant",led=LED(frozen=True),fee="tracking_unknown,max_fee_signed=100")
add("W3-G05","g05-no-fee-period-exact-allow",ALLOW,S5,"no-fee builder period_spent0 total==period_cap5000 payout-only bounds",pol=POL(per_tx=100000,period_cap=5000,total_budget=100000),req=REQ(total=5000),fee="builder_no_fee,max_fee_signed=100")
add("W3-G05","g05-unknown-period-exact-payout-reject",rej("fee could not be determined"),S5,"ELISION PAIR with previous: identical Bend input, UNKNOWN must reject check1 before any cap re-run",pol=POL(per_tx=100000,period_cap=5000,total_budget=100000),req=REQ(total=5000),fee="tracking_unknown,max_fee_signed=100")

# ---------------- G06 non-integer / negative fee ----------------
S6 = "BRC-0181-R019/R021; ReferenceRepos/BRCs/wallet/0181.md lines 393-418 (checks1-2 before3; non-integer must not be coerced; negative must not credit ledger), 495-499 (boolean/missing not amounts)"
add("W3-G06","g06-negative-fee-reject",rej("negative fee rejected"),S6,"known fee=-1 max_fee100 payout100 baseline",fee="tracking_negative:-1,max_fee_signed=100")
add("W3-G06","g06-negative-fee-precedence-over-caps",rej("negative fee rejected"),S6,"fee=-5000: check2 precedes fee-cap/period/budget re-runs; negative debit would credit ledger",pol=POL(per_tx=100000,period_cap=5000,total_budget=100000),led=LED(period_spent=4000,spent_total=4000),req=REQ(total=1000),fee="tracking_negative:-5000,max_fee_signed=100")
add("W3-G06","g06-noninteger-fee-reject",rej("fee could not be determined"),S6,"fee=1.5 must not truncate/coerce",fee="tracking_noninteger:1.5,max_fee_signed=100")
add("W3-G06","g06-noninteger-fraction-below-cap-reject",rej("fee could not be determined"),S6,"fee=0.5 <max100 still rejects: not an integer satoshi count",fee="tracking_noninteger:0.5,max_fee_signed=100")
add("W3-G06","g06-known-zero-fee-allow-neighbour",ALLOW,S6,"known fee0 integer neighbour control",fee="tracking_known:0,max_fee_signed=100")
add("W3-G06","g06-known-positive-fee-allow-neighbour",ALLOW,S6,"known fee10<=max100 payout100",fee="tracking_known:10,max_fee_signed=100")
add("W3-G06","g06-negative-fee-zero-payout-reject",rej("negative fee rejected"),S6,"total0 fee=-1: debit total+fee=-1 credits ledger, must reject",req=REQ(total=0),fee="tracking_negative:-1,max_fee_signed=100")
add("W3-G06","g06-boolean-fee-reject",rej("fee could not be determined"),S6+" S5.5 lines495-496","fee=true (JSON boolean) is not an amount; host parse must reject, pure type elides it",fee="tracking_noninteger:boolean-true,max_fee_signed=100")
add("W3-G06","g06-known-fee-at-max-allow-neighbour",ALLOW,S6,"known fee100==max100 passes checks1-3",fee="tracking_known:100,max_fee_signed=100")
add("W3-G06","g06-known-fee-over-max-cap-reason",rej("fee cap exceeded"),S6+" check3 line410","known fee101>max100: first failing check is 3 (checks1-2 pass for a known non-negative integer)",fee="tracking_known:101,max_fee_signed=100")

# ---------------- G07 fee vs max_fee ----------------
S7 = "BRC-0181-R019; ReferenceRepos/BRCs/wallet/0181.md lines 195 (max_fee row: 0 forbids fee-bearing), 410 (check3 fee>max_fee), 282-289/725-730 Vector D fee regimes"
def fee7(slug,exp,note,fee,req=None,pol=None):
    add("W3-G07",slug,exp,S7,note,req=req,pol=pol,fee=fee)
fee7("g07-fee-zero-allow",ALLOW,"fee0<=max100 payout100","tracking_known:0,max_fee_signed=100")
fee7("g07-fee-below-max-allow",ALLOW,"fee99<100","tracking_known:99,max_fee_signed=100")
fee7("g07-fee-equal-max-allow",ALLOW,"fee100==max100 passes (only > rejects)","tracking_known:100,max_fee_signed=100")
fee7("g07-fee-over-max-by-one-reject",rej("fee cap exceeded"),"fee101>100 minimal witness vs equal row: identical Bend pre-build, fee external","tracking_known:101,max_fee_signed=100")
fee7("g07-fee-huge-zero-payout-reject",rej("fee cap exceeded"),"total0 fee1000000: S5.3 escape case, payout checks trivially pass pre-build","tracking_known:1000000,max_fee_signed=100",req=REQ(total=0))
fee7("g07-fee-over-max-zero-payout-reject",rej("fee cap exceeded"),"total0 fee101","tracking_known:101,max_fee_signed=100",req=REQ(total=0))
fee7("g07-maxfee-zero-fee-one-reject",rej("fee cap exceeded"),"signed max_fee=0 forbids any fee-bearing action, fee1","tracking_known:1,max_fee_signed=0")
fee7("g07-maxfee-zero-fee-zero-allow",ALLOW,"max_fee0 fee0 allow","tracking_known:0,max_fee_signed=0")
fee7("g07-fee-equal-max-at-per-tx-allow",ALLOW,"total1000==per_tx fee100==max, period/budget huge: post-build passes","tracking_known:100,max_fee_signed=100",req=REQ(total=1000))
fee7("g07-fee-over-max-at-per-tx-reject",rej("fee cap exceeded"),"total1000 fee101","tracking_known:101,max_fee_signed=100",req=REQ(total=1000))

# ---------------- G08 period + fee ----------------
S8 = "BRC-0181-R019; ReferenceRepos/BRCs/wallet/0181.md lines 411-412 (check4 re-run period_spent+total+fee), 363 (check7)"
P8 = POL(per_tx=100000,period_cap=5000,total_budget=100000)
add("W3-G08","g08-fee0-period-exact-allow",ALLOW,S8,"period3000 total2000 fee0 sum5000==cap",pol=P8,led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:0,max_fee_signed=100")
add("W3-G08","g08-fee1-period-over-reject",rej("period cap exceeded"),S8,"ELISION PAIR with fee0 row: identical Bend pre-build, fee1 -> 3000+2000+1>5000 must reject",pol=P8,led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G08","g08-fee100-period-over-reject",rej("period cap exceeded"),S8,"fee100==max passes check3 then period check4 fails",pol=P8,led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:100,max_fee_signed=100")
add("W3-G08","g08-fee-included-period-exact-allow",ALLOW,S8,"period2999 total2000 fee1 sum5000==cap allow",pol=P8,led=LED(period_spent=2999),req=REQ(total=2000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G08","g08-fee-over-max-before-period-reject",rej("fee cap exceeded"),S8,"fee101>max100 and period also over: check3 precedes check4",pol=P8,led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:101,max_fee_signed=100")
add("W3-G08","g08-period-full-payout-fee1-reject",rej("period cap exceeded"),S8,"period0 total5000==cap pre-build, fee1 pushes over",pol=P8,led=LED(period_spent=0),req=REQ(total=5000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G08","g08-period-payout4999-fee1-exact-allow",ALLOW,S8,"total4999 fee1 sum incl fee5000==cap",pol=P8,req=REQ(total=4999),fee="tracking_known:1,max_fee_signed=100")
add("W3-G08","g08-period-full-zero-payout-fee1-reject",rej("period cap exceeded"),S8,"period5000 total0 fee1",pol=P8,led=LED(period_spent=5000),req=REQ(total=0),fee="tracking_known:1,max_fee_signed=100")
add("W3-G08","g08-period-full-zero-payout-fee0-allow",ALLOW,S8,"period5000 total0 fee0 sum==cap neighbour",pol=P8,led=LED(period_spent=5000),req=REQ(total=0),fee="tracking_known:0,max_fee_signed=100")
add("W3-G08","g08-period4999-zero-payout-fee1-allow",ALLOW,S8,"period4999 total0 fee1 sum5000==cap",pol=P8,led=LED(period_spent=4999),req=REQ(total=0),fee="tracking_known:1,max_fee_signed=100")

# ---------------- G09 lifetime + fee ----------------
S9 = "BRC-0181-R019; ReferenceRepos/BRCs/wallet/0181.md lines 413-414 (check5 re-run spent_total+total+fee), 365 (check9 hard stop)"
P9 = POL(per_tx=100000,period_cap=100000,total_budget=5000)
add("W3-G09","g09-fee0-budget-exact-allow",ALLOW,S9,"spent3000 total2000 fee0 sum5000==budget",pol=P9,led=LED(spent_total=3000),req=REQ(total=2000),fee="tracking_known:0,max_fee_signed=100")
add("W3-G09","g09-fee1-budget-over-reject",rej("total budget exhausted"),S9,"ELISION PAIR with fee0 row: identical Bend pre-build, fee1 -> 3000+2000+1>5000 must reject",pol=P9,led=LED(spent_total=3000),req=REQ(total=2000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G09","g09-fee100-budget-over-reject",rej("total budget exhausted"),S9,"fee100==max passes check3, budget check5 fails (period cap huge passes check4)",pol=P9,led=LED(spent_total=3000),req=REQ(total=2000),fee="tracking_known:100,max_fee_signed=100")
add("W3-G09","g09-fee-included-budget-exact-allow",ALLOW,S9,"spent2999 total2000 fee1 sum5000==budget",pol=P9,led=LED(spent_total=2999),req=REQ(total=2000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G09","g09-full-payout-fee1-budget-reject",rej("total budget exhausted"),S9,"spent0 total5000==budget pre-build fee1 over",pol=P9,req=REQ(total=5000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G09","g09-payout4999-fee1-exact-allow",ALLOW,S9,"total4999 fee1 incl5000==budget",pol=P9,req=REQ(total=4999),fee="tracking_known:1,max_fee_signed=100")
add("W3-G09","g09-budget-full-zero-payout-fee1-reject",rej("total budget exhausted"),S9,"spent5000 total0 fee1",pol=P9,led=LED(spent_total=5000),req=REQ(total=0),fee="tracking_known:1,max_fee_signed=100")
add("W3-G09","g09-budget-full-zero-payout-fee0-allow",ALLOW,S9,"spent5000 total0 fee0 neighbour",pol=P9,led=LED(spent_total=5000),req=REQ(total=0),fee="tracking_known:0,max_fee_signed=100")
add("W3-G09","g09-fee-over-max-before-budget-reject",rej("fee cap exceeded"),S9,"fee101>max and budget+fee over: check3 precedes check5",pol=P9,led=LED(spent_total=3000),req=REQ(total=2000),fee="tracking_known:101,max_fee_signed=100")
add("W3-G09","g09-budget4999-zero-payout-fee1-allow",ALLOW,S9,"spent4999 total0 fee1 sum5000==budget",pol=P9,led=LED(spent_total=4999),req=REQ(total=0),fee="tracking_known:1,max_fee_signed=100")

# ---------------- G10 first error ----------------
S10 = "BRC-0181-R014/R015/R016/R017/R018/R019; ReferenceRepos/BRCs/wallet/0181.md lines 357-376 (S5.2 order+verbatim reasons+ESCALATE ends pipeline), 397-418 (S5.3 five-check order)"
add("W3-G10","g10-frozen-before-expiry",rej("frozen: manual freeze"),S10,"check1 frozen vs check2 expiry both violated -> frozen",pol=POL(expiry=3000),led=LED(frozen=True),req=REQ(now=3000))
add("W3-G10","g10-expiry-before-origin",rej("policy expired"),S10,"check2 expiry vs check3 origin -> expired",pol=POL(expiry=3000),req=REQ(now=3000,origin="other"))
add("W3-G10","g10-origin-before-per-tx",rej("origin not bound to this agent policy"),S10,"check3 origin vs check4 per-tx -> origin",req=REQ(origin="other",total=99999))
add("W3-G10","g10-per-tx-before-allowlist",rej("over per-tx cap"),S10,"check4 vs check5 (esc_off=true irrelevant, esc_tx=false) -> reject per-tx",pol=POL(esc_off=True),req=REQ(total=1001,off=1))
add("W3-G10","g10-per-tx-escalate-ends-pipeline","escalate:over per-tx cap",S10,"check4 escalate ends pipeline: off+period violations not reached (S5.2 ESCALATE note)",pol=POL(esc_tx=True,period_cap=10),req=REQ(total=1001,off=1))
add("W3-G10","g10-allowlist-before-destcap",rej("off-allowlist destination(s)"),S10,"check5 vs check6 both violated -> allowlist",pol=POL(has_dest=True,dest_min=10),req=REQ(total=100,off=1))
add("W3-G10","g10-destcap-before-period",rej("over per-destination cap"),S10,"check6 vs check7 -> destcap",pol=POL(has_dest=True,dest_min=10,period_cap=50),req=REQ(total=100))
add("W3-G10","g10-period-before-rate",rej("over period cap"),S10,"check7 vs check8(actions>=rate) -> period",pol=POL(period_cap=50,rate=1),led=LED(actions=5),req=REQ(total=100))
add("W3-G10","g10-rate-before-budget",rej("rate limit exceeded"),S10,"check8 vs check9 -> rate",pol=POL(rate=1,total_budget=50),led=LED(actions=5),req=REQ(total=100))
add("W3-G10","g10-budget-before-breaker",rej("total budget exhausted"),S10,"check9 vs check10 burst -> budget",pol=POL(total_budget=50,cb_burst=1),led=LED(burst=5),req=REQ(total=100))
add("W3-G10","g10-frozen-before-zero-window-guard",rej("frozen: manual freeze"),S10,"SPEC check1 frozen vs local zero-period-window guard: frozen must win (RED candidate: guard runs first in Bend decide_spend.guard)",pol=POL(period_window=0),led=LED(frozen=True))
add("W3-G10","g10-expiry-before-zero-window-guard",rej("policy expired"),S10,"SPEC check2 expiry vs zero-window guard -> expired (RED candidate, same guard root cause)",pol=POL(period_window=0,expiry=3000),req=REQ(now=3000))
add("W3-G10","g10-postbuild-fee-cap-before-period",rej("fee cap exceeded"),S10,"S5.3 check3 fee>max vs check4 period+fee over -> fee cap (elided post-build)",pol=POL(per_tx=100000,period_cap=5000),led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:101,max_fee_signed=100,period_also_over")
add("W3-G10","g10-postbuild-unknown-before-fee-cap",rej("fee could not be determined"),S10,"S5.3 check1 UNKNOWN vs check3 comparison -> unknown first (elided post-build)",fee="tracking_unknown,max_fee_signed=100")
add("W3-G10","g10-breaker-burst-before-new-dests",rej("circuit breaker: burst"),S10,"check10 burst listed/implemented before new-dests both violated",pol=POL(cb_burst=1,cb_dests=1),led=LED(burst=5,period_new=5),req=REQ(total=1,new=5))

# ---------------- G11 overflow ----------------
S11 = "BRC-0181-R016/R019; ReferenceRepos/BRCs/wallet/0181.md lines 363-365 (checked sums, > rejects), 411-414 (post-build re-runs), 552 (debit=total+fee); U64 arithmetic is wrap-free math"
add("W3-G11","g11-u32carry-period-exact-allow",ALLOW,S11,"period_spent=4294967295 total1 sum4294967296==period_cap (U32 carry into hi)",pol=POL(per_tx=MAXU,period_cap=4294967296,total_budget=MAXU,rate=100),led=LED(period_spent=4294967295),req=REQ(total=1))
add("W3-G11","g11-u32carry-period-over-by-one-reject",rej("over period cap"),S11,"period4294967295? spent=4294967295 total1 period_cap4294967295 sum4294967296>cap (wrap to 0 would wrongly allow)",pol=POL(per_tx=MAXU,period_cap=4294967295,total_budget=MAXU,rate=100),led=LED(period_spent=4294967295),req=REQ(total=1))
add("W3-G11","g11-u32carry-budget-exact-allow",ALLOW,S11,"spent4294967295 total1 budget4294967296",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=4294967296,rate=100),led=LED(spent_total=4294967295),req=REQ(total=1))
add("W3-G11","g11-u32carry-budget-over-reject",rej("total budget exhausted"),S11,"spent4294967295 total1 budget4294967295",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=4294967295,rate=100),led=LED(spent_total=4294967295),req=REQ(total=1))
add("W3-G11","g11-u64max-period-plus-one-overflow-reject",rej("over period cap"),S11,"period_spent=2^64-1 total1 add overflow -> reject over period, no wrap",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),led=LED(period_spent=MAXU),req=REQ(total=1))
add("W3-G11","g11-u64max-budget-plus-one-overflow-reject",rej("total budget exhausted"),S11,"spent=2^64-1 total1 overflow -> reject budget",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),led=LED(spent_total=MAXU),req=REQ(total=1))
add("W3-G11","g11-max-total-exact-allow",ALLOW,S11,"total=2^64-1 per_tx=period=budget=max sums equal caps",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),req=REQ(total=MAXU))
add("W3-G11","g11-max-total-plus-spent-overflow-reject",rej("total budget exhausted"),S11,"spent1 total=max overflow on budget add",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),led=LED(spent_total=1,period_spent=0),req=REQ(total=MAXU))
P2PKH=[118,169,20]+[17]*20+[136,172]
add("W3-G11","g11-facts-payout-u32carry","0,1",S11+" parse_policy_outputs sum",kind="facts_payout",outputs=[(P2PKH,4294967295),(P2PKH,1)],note="payout 4294967295+1 = U64 lo0 hi1")
add("W3-G11","g11-facts-payout-overflow","PolicyPayoutOverflow",S11+" parse_policy_outputs sum",kind="facts_payout",outputs=[(P2PKH,MAXU),(P2PKH,1)],note="max+1 overflow rejected, no wrap")
add("W3-G11","g11-fee-overflow-period-reject",rej("period cap exceeded"),S11,"ELISION: total=max per_tx=period=max pre-build passes; fee1<=max100 check4 period+total+fee overflow must reject no-wrap (period check precedes budget); coordinator correction 2026: BRC-181 S5.3 check4 reason verbatim 'period cap exceeded' (0181.md line 411), not S5.2 check7 wording",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),req=REQ(total=MAXU),fee="tracking_known:1,max_fee_signed=100")
add("W3-G11","g11-fee-overflow-budget-reject",rej("total budget exhausted"),S11,"ELISION: spent=max-100 total100 pre+fee period passes (0+100+1<=max); spent+total+fee=max+1 overflow must reject budget, no partial debit",pol=POL(per_tx=MAXU,period_cap=MAXU,total_budget=MAXU,rate=100),led=LED(spent_total=MAXU-100),req=REQ(total=100),fee="tracking_known:1,max_fee_signed=100")
add("W3-G11","g11-fee-u32carry-period-exact-allow",ALLOW,S11,"period4294967295 total1 fee1 period_cap4294967297 incl fee ==cap allow (neighbour control for fee rows)",pol=POL(per_tx=MAXU,period_cap=4294967297,total_budget=MAXU,rate=100),led=LED(period_spent=4294967295),req=REQ(total=1),fee="tracking_known:1,max_fee_signed=100")
add("W3-G11","g11-fee-u32carry-period-over-reject",rej("period cap exceeded"),S11,"period4294967295 total1 fee2 period_cap4294967297 incl fee4294967298>cap must reject; coordinator correction: S5.3 check4 verbatim reason (0181.md line 411)",pol=POL(per_tx=MAXU,period_cap=4294967297,total_budget=MAXU,rate=100),led=LED(period_spent=4294967295),req=REQ(total=1),fee="tracking_known:2,max_fee_signed=100")

# ---------------- G12 reservation / retry / charge-once ----------------
S12 = "BRC-0181-R019/R025/R027; ReferenceRepos/BRCs/wallet/0181.md lines 397-422 (post-build reject releases reservation, debits nothing, only then debit+sign), 544-573 (S6 reservation commit/rollback by seq, charge once), 583-586 (S7 full undo/freeze recheck)"
add("W3-G12","g12-postbuild-period-reject-no-debit",rej("period cap exceeded"),S12,"fee1 pushes period over (G08 witness): MUST release reservation, debit nothing, not sign",pol=POL(per_tx=100000,period_cap=5000),led=LED(period_spent=3000),req=REQ(total=2000),fee="tracking_known:1,max_fee_signed=100")
add("W3-G12","g12-no-fee-success-allow",ALLOW,S12,"no-fee builder baseline allow neighbour; debit=total+0 at S6 (charge itself unobservable in verdict-only Bend output)",fee="builder_no_fee,max_fee_signed=100")
add("W3-G12","g12-unknown-fee-no-debit-sign",rej("fee could not be determined"),S12,"UNKNOWN fee must reject, release, debit nothing, never sign",fee="tracking_unknown,max_fee_signed=100")
add("W3-G12","g12-retry-corrected-fee-allow",ALLOW,S12,"retry same payout100 after corrected fee0 (reservation released by prior reject is host state; pure verdict allow)",fee="tracking_known:0,max_fee_signed=100")
add("W3-G12","g12-retry-same-overmax-fee-reject",rej("fee cap exceeded"),S12,"retry with same fee101 still rejects",fee="tracking_known:101,max_fee_signed=100")
add("W3-G12","g12-second-request-after-charge-once-reject",rej("total budget exhausted"),S12,"host-threaded snapshot after one charge: spent100 total100 budget150 -> second request rejects (one charge per completed action, snapshot semantics)",pol=POL(total_budget=150),led=LED(spent_total=100,period_spent=100),req=REQ(total=100),fee="builder_no_fee,max_fee_signed=100")
add("W3-G12","g12-charge-once-ledger-witness","ledger:spent_total=100,reservations=0",S12+" sentinel: required post-state is a ledger transition; Bend decide_spend returns verdict only (no ledger/reservation fields), two required post-states collapse to allow-auto","charge-once post-state witness (baseline Bend params)",fee="builder_no_fee,max_fee_signed=100",external="one-action:debit=total+0=100,charge-count=1")
add("W3-G12","g12-postbuild-feecap-reject-releases",rej("fee cap exceeded"),S12,"fee101>max100 reject must release+no debit (distinct params)",req=REQ(total=777),fee="tracking_known:101,max_fee_signed=100")
add("W3-G12","g12-prebuild-per-tx-reject-no-sign",rej("over per-tx cap"),S12+" S5.2 check4","pre-build reject verdict (signing is host; pure refusal representable) neighbour",req=REQ(total=1001))
add("W3-G12","g12-rollback-by-seq-witness","ledger:period_spent=30,spent_total=30",S12+" Vector D rollback lines743: A seq0 amt100 B seq1 amt30 rollback A leaves 30; LedgerState has no seq/windows/reservation, sentinel marks required post-state","rollback-by-seq post-state witness (baseline Bend params)",external="A=100seq0,B=30seq1,rollback=A")
add("W3-G12","g12-frozen-recheck-reject",rej("frozen: manual freeze"),S12+" S7 line584 freeze re-check before broadcast (pure snapshot part)",led=LED(frozen=True))
add("W3-G12","g12-second-commit-idempotent-witness","ledger:spent_total=100,settled-once",S12+" S6 line573 settled reservation MUST ignore second commit/rollback; no Reservation type in Bend, sentinel marks required transition","second-commit idempotence witness (baseline Bend params)",external="commit twice on same seq")

# ---- G12 wave-4 lifecycle witnesses (appended; ids w3g12-13+) ----
# kind="lifecycle", lifespec={"pattern": ...} selects the runner helper;
# expected strings encode the actual verdict/effect + lifecycle counters
# (spent_total / seq / pending) returned by SP.reserve_autonomous_spend and
# the commit/rollback/signing transitions, never a bare verdict string.
S12W = "BRC-0181-R019/R025/R027; ReferenceRepos/BRCs/wallet/0181.md lines 397-422 (S5.3 five checks in order; reject releases, no debit), 544-573 (S6 seq reservation, debit once, identity rollback, settled-once), 583-586 (S7 full undo)"
def life_add(slug, expected, note, pattern, pol=None, led=None, req=None, fee="n/a-prebuild", **kw):
    spec = {"pattern": pattern}
    spec.update(kw)
    add("W3-G12", slug, expected, S12W, note, kind="lifecycle", pol=pol, led=led, req=req, fee=fee, lifespec=spec)
life_add("g12-wave4-fee-at-cap-lifecycle", "allow-auto:policy satisfied;spent_total=200",
    "wave4: fee100==max_fee100 at cap passes S5.3 check3; lifecycle debit total100+fee100=200 observable in spent_total", "res_spent", fee="tracking_known:100,max_fee_signed=100")
life_add("g12-wave4-fee-above-cap-lifecycle", "reject:fee cap exceeded;spent_total=0",
    "wave4: fee101>max100 in lifecycle -> refused, ledger unchanged spent_total=0 (release, no debit)", "res_spent", fee="tracking_known:101,max_fee_signed=100")
life_add("g12-wave4-unknown-fee-lifecycle", "reject:fee could not be determined;spent_total=0",
    "wave4: tracking builder UNKNOWN fee -> refused check1, spent_total stays 0 (never charged as 0)", "res_spent", fee="tracking_unknown,max_fee_signed=100")
life_add("g12-wave4-no-fee-tracking-lifecycle", "allow-auto:policy satisfied;spent_total=100",
    "wave4: declared no-fee builder (unsupported-class distinct from UNKNOWN) -> allowed, debit100+0 in lifecycle", "res_spent", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-period-fee-overflow-lifecycle", "reject:period cap exceeded;spent_total=0",
    "wave4: checked period overflow in lifecycle: total=2^64-1 passes pre-build, +fee1 overflows S5.3 check4 -> refused, unchanged", "res_spent", pol=POL(per_tx=MAXU, period_cap=MAXU, total_budget=MAXU, rate=100), req=REQ(total=MAXU), fee="tracking_known:1,max_fee_signed=100")
life_add("g12-wave4-total-fee-overflow-lifecycle", "reject:total budget exhausted;spent_total=%d" % (MAXU-100),
    "wave4: checked total overflow in lifecycle: spent=2^64-101 total100 pre passes, +fee1 overflows S5.3 check5 -> refused, spent unchanged", "res_spent", pol=POL(per_tx=MAXU, period_cap=MAXU, total_budget=MAXU, rate=100), led=LED(spent_total=MAXU-100), req=REQ(total=100), fee="tracking_known:1,max_fee_signed=100")
life_add("g12-wave4-retry-after-rejection-lifecycle", "allow-auto:policy satisfied;spent_total=100;seq=0",
    "wave4: first reserve fee101>max refused with ledger unchanged; retry corrected fee0 on the returned ledger reserves seq0 debit100", "retry", fee="tracking_known:101,max_fee_signed=100")
life_add("g12-wave4-two-reservations-same-timestamp", "allow-auto:policy satisfied;spent_total=130;pending=2;last_seq=1",
    "wave4: two reserves at same supplied now2000 (100 then 30) get distinct seq 0,1; spent130, two pending", "two_ts", req2_total=30, fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-reverse-commit-then-rollback", "spent_total=30;commit=commit:settled;rollback=rollback:re-credited",
    "wave4: A seq0 amt100, B seq1 amt30; commit B first, then rollback A by seq -> only B debit remains", "rev_commit_first", req2_total=30, fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-reverse-rollback-then-commit", "spent_total=100;rollback=rollback:re-credited;commit=commit:settled",
    "wave4: A seq0 amt100, B seq1 amt30; rollback B first by seq, then commit A -> only A debit remains", "rev_rollback_first", req2_total=30, fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-commit-then-rollback-inert", "spent_total=100;commit=commit:settled;rollback=rollback:already-settled",
    "wave4: double settlement order 1: commit seq0 then rollback seq0 inert (already-settled), debit stays", "dbl_commit_rb", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-rollback-then-commit-inert", "spent_total=0;rollback=rollback:re-credited;commit=commit:not-pending",
    "wave4: double settlement order 2: rollback seq0 re-credits, then commit seq0 inert (not-pending), spent0", "dbl_rb_commit", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-restart-from-committed-snapshot", "spent_total=100;commit=commit:already-settled",
    "wave4: supplied-snapshot restart only: reserve+commit, then supply the committed lifecycle value as a fresh input and commit again -> already-settled, spent100 (no durability claim)", "restart_snapshot", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-changed-txid-signing-refused", "sign:changed-transaction-refused",
    "wave4: reserve binds txid [1,2,3,4]; presenting a different txid before signing -> ChangedTransactionRefused, state unchanged", "sign_changed", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-correct-txid-signing-permitted", "sign:permitted",
    "wave4: presenting the exact reserved txid for a Pending seq -> SignPermitted (the observable signing effect)", "sign_permitted", fee="builder_no_fee,max_fee_signed=100")
life_add("g12-wave4-signing-after-commit-refused", "sign:already-settled",
    "wave4: after commit, signing_authorization on the settled seq -> already-settled refusal even with correct txid", "sign_settled", fee="builder_no_fee,max_fee_signed=100")

# ---------------- emit Bend adapter ----------------
def pol_expr(p):
    return "pol(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)" % (
        u64(p["expiry"]), u64(p["per_tx"]), u64(p["period_cap"]), u64(p["period_window"]),
        u64(p["total_budget"]), u64(p["rate"]), u64(p["dest_min"]), b(p["has_dest"]),
        b(p["esc_tx"]), b(p["esc_off"]), u64(p["cb_burst"]), u64(p["cb_dests"]))
def led_expr(l):
    return "ledg(%s, %s, %s, %s, %s, %s)" % (b(l["frozen"]), u64(l["period_spent"]),
        u64(l["spent_total"]), u64(l["actions"]), u64(l["period_new"]), u64(l["burst"]))
def req_expr(r):
    return "req(%s, %s, %s, %s, %s, %s)" % (u64(r["total"]), u64(r["now"]),
        ORIGIN_FN[r["origin"]], ORIGIN_FN[r["expected"]], u64(r["off"]), u64(r["new"]))
def outputs_expr(outs):
    parts = []
    for script, amt in outs:
        parts.append("fout([%s], %s)" % (",".join(str(x) for x in script), u64(amt)))
    return "[" + ", ".join(parts) + "]"
def allowance_expr(s):
    payees = "Con{payee_allowed_b(), Nil{}}" if s["payees"]=="allowed_only" else "Nil{}"
    payee_fn = "payee_allowed_b()" if s["payee"]=="allowed" else "payee_denied_b()"
    return "allow_str(%s, %s, %s, %s, %s, %s, %s, %s)" % (u64(s["amt"]), u64(s["now"]), payee_fn,
        u64(s["funding"]), u64(s["spent"]), u64(s["expires"]), b(s["swept"]), payees)
def parse_fee(fee):
    # Frozen fee_knowledge metadata -> (max_fee U64 literal, FeeKnowledge
    # constructor literal), or None for pre-build-only rows. Match the
    # exact constructor names/shapes in pkgs/protocols/spend_policy.bend:
    #   FeeKnowledge = NoFeeTracking{} | KnownFee{fee: U64.U64} |
    #                  UnknownFee{} | NonIntegerFee{} | NegativeFee{}
    # Non-integer / boolean / negative report values are deliberately
    # NOT coerced into a U64: they map to the unit constructors that
    # model the builder-report boundary in production.
    if fee == "n/a-prebuild":
        return None
    parts = fee.split(",")
    first = parts[0]
    max_fee = None
    for p in parts[1:]:
        if p.startswith("max_fee_signed="):
            max_fee = int(p.split("=", 1)[1])
    assert max_fee is not None and max_fee >= 0, fee
    if first == "builder_no_fee":
        knowledge = "SP.NoFeeTracking{}"
    elif first == "tracking_unknown":
        knowledge = "SP.UnknownFee{}"
    elif first.startswith("tracking_known:"):
        v = int(first.split(":", 1)[1])
        assert v >= 0, fee
        knowledge = "SP.KnownFee{%s}" % u64(v)
    elif first.startswith("tracking_negative:"):
        v = int(first.split(":", 1)[1])
        assert v < 0, fee
        knowledge = "SP.NegativeFee{}"
    elif first.startswith("tracking_noninteger:"):
        # e.g. 1.5, 0.5, boolean-true: never truncated/coerced to a U64.
        knowledge = "SP.NonIntegerFee{}"
    else:
        raise ValueError("unrecognised fee_knowledge: %r" % fee)
    return (u64(max_fee), knowledge)

def rev_expr(r):
    # r = [issued_at, nonce_bytes_literal, account_bytes_literal, origin_bytes_literal, fingerprint_bytes_literal]
    return "SP.PolicyRevision{%s, %s, %s, %s, %s}" % (r[2], r[3], u64(r[0]), r[1], r[4])
def supersession_expr(s):
    spec = s["revspec"]
    cand = rev_expr(spec["cand"])
    sig = b(spec.get("sig", True))
    if spec.get("chain"):
        return "sup_chain_str(%s, %s)" % (rev_expr(spec["cur"]), cand)
    cur = "None{}" if spec["cur"] is None else "Some{%s}" % rev_expr(spec["cur"])
    return "sup_str(%s, %s, %s)" % (cur, cand, sig)
def lifecycle_expr(s):
    spec = s["lifespec"]; pat = spec["pattern"]
    parsed = parse_fee(s["fee"])
    max_fee_expr, knowledge_expr = parsed if parsed else (u64(100), "SP.NoFeeTracking{}")
    if pat == "res_spent":
        return "res_spent_str(%s, %s, %s, %s, %s)" % (pol_expr(s["pol"]), req_expr(s["req"]), knowledge_expr, max_fee_expr, led_expr(s["led"]))
    if pat == "retry":
        return "retry_str(%s, %s, %s, %s)" % (max_fee_expr, pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]))
    if pat in ("two_ts", "rev_commit_first", "rev_rollback_first"):
        req2 = dict(s["req"]); req2["total"] = spec["req2_total"]
        return "%s(%s, %s, %s, %s, %s)" % (pat + "_str", max_fee_expr, pol_expr(s["pol"]), req_expr(s["req"]), req_expr(req2), led_expr(s["led"]))
    if pat in ("dbl_commit_rb", "dbl_rb_commit", "restart_snapshot"):
        return "%s(%s, %s, %s, %s)" % (pat + "_str", max_fee_expr, pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]))
    if pat in ("sign_changed", "sign_permitted"):
        presented = "tx_c()" if pat == "sign_changed" else "tx_a()"
        return "sign_presented_str(%s, %s, %s, %s, %s)" % (max_fee_expr, pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]), presented)
    if pat == "sign_settled":
        return "sign_after_commit_str(%s, %s, %s, %s)" % (max_fee_expr, pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]))
    raise ValueError("lifecycle pattern %r" % pat)
def bend_expr(s):
    # Wave-4 special routes for the historical elision witnesses. The frozen
    # JSONL rows (expected/source/kind/fee_knowledge) are unchanged; only the
    # adapter expression now calls the new pure functions. G04 c09/c10 call
    # SP.policy_revision_supersession (adapter maps RefuseStale/Replay to the
    # historical sentinel string, documented in SUP_HELPER); G12 c07/c10/c12
    # emit their historical ledger strings from actual lifecycle state, and
    # the remaining G12 rows route through SP.reserve_autonomous_spend.
    slugtail = s["slug"]
    if s["card"] == "W3-G04" and slugtail == "g04-superseded-older-candidate-witness":
        return "g04_c09_str()"
    if s["card"] == "W3-G04" and slugtail == "g04-superseded-newer-candidate-allow":
        return "g04_c10_str()"
    if s["card"] == "W3-G12" and slugtail == "g12-charge-once-ledger-witness":
        return "g12_c07_str(%s, %s, %s)" % (pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]))
    if s["card"] == "W3-G12" and slugtail == "g12-rollback-by-seq-witness":
        req2 = dict(s["req"]); req2["total"] = 30
        return "g12_c10_str(%s, %s, %s, %s)" % (pol_expr(s["pol"]), req_expr(s["req"]), req_expr(req2), led_expr(s["led"]))
    if s["card"] == "W3-G12" and slugtail == "g12-second-commit-idempotent-witness":
        return "g12_c12_str(%s, %s, %s)" % (pol_expr(s["pol"]), req_expr(s["req"]), led_expr(s["led"]))
    if s["kind"]=="supersession":
        return supersession_expr(s)
    if s["kind"]=="lifecycle":
        return lifecycle_expr(s)
    if s["kind"]=="spend":
        parsed = parse_fee(s["fee"])
        if s["card"] == "W3-G12":
            if parsed is None:
                max_fee_expr, knowledge_expr = u64(100), "SP.NoFeeTracking{}"
            else:
                max_fee_expr, knowledge_expr = parsed
            return "res_verdict_str(%s, %s, %s, %s, %s)" % (pol_expr(s["pol"]), req_expr(s["req"]), knowledge_expr, max_fee_expr, led_expr(s["led"]))
        if parsed is None:
            return "decision_str(%s, %s, %s)" % (req_expr(s["req"]), led_expr(s["led"]), pol_expr(s["pol"]))
        max_fee_expr, knowledge_expr = parsed
        return "postbuild_str(%s, %s, %s, %s, %s)" % (req_expr(s["req"]), led_expr(s["led"]), pol_expr(s["pol"]), max_fee_expr, knowledge_expr)
    if s["kind"]=="allowance": return allowance_expr(s)
    if s["kind"]=="facts_dest": return "facts_dest(%s)" % outputs_expr(s["outputs"])
    if s["kind"]=="facts_payout": return "facts_payout(%s)" % outputs_expr(s["outputs"])
    raise ValueError(s["kind"])

HEADER = '''import Base
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/protocols/spend_policy.bend as SP

# Wave-3 track G thin adapter (generated by generate_g.py in this directory).
# Pattern follows conformance/spend_policy_contract_runner.bend: each
# capability pins typed literals and calls the real pure Bend decision
# (SP.decide_spend for pre-build-only rows, SP.decide_spend_post_build for
# rows with frozen fee_knowledge metadata, SP.decide_allowance /
# SP.parse_policy_outputs for the other lanes), returning only the actual
# verdict/destination string. No expected values and no policy logic are
# encoded here: per-case max_fee / FeeKnowledge literals are emitted by
# generate_g.py from the frozen fee_knowledge metadata in the JSONL rows,
# and postbuild_str serializes the production verdict with exactly the
# same verdict_str mapping as decision_str.
# Line format (conformance.py, args=[]): <id>|<capability>|value|<expected>

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def agent_a1() -> +List<U32>:
  [97, 103, 101, 110, 116, 45, 97, 49]

def agent_other() -> +List<U32>:
  [111, 116, 104, 101, 114, 45, 97, 103, 101, 110, 116]

def local_unspec() -> +List<U32>:
  [108, 111, 99, 97, 108, 45, 117, 110, 115, 112, 101, 99, 105, 102, 105, 101, 100]

def payee_allowed_b() -> +List<U32>:
  [100, 101, 97, 100, 98, 101, 101, 102]

def payee_denied_b() -> +List<U32>:
  [102, 111, 111, 100]

def pol(+expiry: U64.U64, +per_tx: U64.U64, +period_cap: U64.U64, +period_window: U64.U64, +total_budget: U64.U64, +rate: U64.U64, +dest_min: U64.U64, +has_dest: Bool, +esc_tx: Bool, +esc_off: Bool, +cb_burst: U64.U64, +cb_dests: U64.U64) -> SP.PolicyRecord:
  SP.PolicyRecord{expiry, per_tx, period_cap, period_window, total_budget, rate, dest_min, has_dest, esc_tx, esc_off, cb_burst, cb_dests}

def ledg(+frozen: Bool, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +period_new: U64.U64, +burst: U64.U64) -> SP.LedgerState:
  SP.LedgerState{frozen, "manual freeze", period_spent, spent_total, actions, U64.U64{0, 0}, period_new, burst}

def req(+total: U64.U64, +now: U64.U64, +origin: +List<U32>, +expected: +List<U32>, +off: U64.U64, +newd: U64.U64) -> SP.SpendRequest:
  SP.SpendRequest{total, now, origin, expected, off, newd}

def verdict_str(+d: SP.SpendVerdict) -> String:
  match d:
    case SP.AllowAuto{reason}:
      "allow-auto:" ++ reason
    case SP.Escalate{reason}:
      "escalate:" ++ reason
    case SP.Reject{reason}:
      "reject:" ++ reason

def decision_str(+request: SP.SpendRequest, +ledger: SP.LedgerState, +policy: SP.PolicyRecord) -> String:
  verdict_str(SP.decide_spend(request, ledger, policy))

def allow_str(+amount: U64.U64, +now: U64.U64, +payee: +List<U32>, +funding: U64.U64, +spent: U64.U64, +expires: U64.U64, +swept: Bool, +payees: +List<+List<U32>>) -> String:
  SP.allowance_verdict_str(SP.decide_allowance(SP.AllowanceRequest{amount, now, payee}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], funding, spent, expires, swept, payees}))

def fout(+bytes: +List<U32>, +amount: U64.U64) -> SP.PolicyOutput:
  SP.PolicyOutput{SP.PolicyRawScript{bytes}, amount}

def facts_error_str(e: SP.PolicyOutputError) -> String:
  match e:
    case SP.MalformedPolicyScript{}:
      "MalformedPolicyScript"
    case SP.ValueOnDataOutput{}:
      "ValueOnDataOutput"
    case SP.TooManyPolicyOutputs{}:
      "TooManyPolicyOutputs"
    case SP.PolicyPayoutOverflow{}:
      "PolicyPayoutOverflow"

def facts_dest_r(r: Result<&2, &2, SP.PolicyOutputError, SP.PolicyOutputFacts>) -> String:
  match r:
    case Done{SP.PolicyOutputFacts{_, destinations}}:
      match destinations:
        case Con{d, _}:
          d
        case Nil{}:
          "none"
    case Fail{e}:
      facts_error_str(e)

def facts_dest(+outputs: +List<SP.PolicyOutput>) -> String:
  facts_dest_r(SP.parse_policy_outputs(outputs))

def facts_payout_r(r: Result<&2, &2, SP.PolicyOutputError, SP.PolicyOutputFacts>) -> String:
  match r:
    case Done{SP.PolicyOutputFacts{payout, _}}:
      match payout:
        case U64.U64{lo, hi}:
          U32.show(lo) ++ "," ++ U32.show(hi)
    case Fail{e}:
      facts_error_str(e)

def facts_payout(+outputs: +List<SP.PolicyOutput>) -> String:
  facts_payout_r(SP.parse_policy_outputs(outputs))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")
'''

# Emitted only into runners for cards with at least one post-build row, so
# pre-build-only cards (G01-G04) keep their decision surface unchanged.
POSTBUILD_HELPER = '''
def postbuild_str_r(+d: SP.PostBuildDecision) -> String:
  match d:
    case SP.PostBuildAllow{verdict, _}:
      verdict_str(verdict)
    case SP.PostBuildReject{verdict, _}:
      verdict_str(verdict)

def postbuild_str(+request: SP.SpendRequest, +ledger: SP.LedgerState, +policy: SP.PolicyRecord, +max_fee: U64.U64, +knowledge: SP.FeeKnowledge) -> String:
  postbuild_str_r(SP.decide_spend_post_build(request, ledger, policy, max_fee, knowledge))

'''

SUP_HELPER = '''
# Wave-4 supersession adapter (W3-G04 only). Historical c09 sentinel
# mapping: BRC-181 S9 gives no verbatim reason string for a refused load,
# so the frozen row's sentinel "reject:superseded-policy-not-loaded" is
# produced here from the actual RefuseStale/RefuseReplay(-Conflict)
# effects; c10 proceeds to the baseline decide_spend only on an actual
# Supersede. Wave-4 rows use SP.supersession_outcome_str directly.
def sup_rev(+issued: U64.U64, +nonce: +List<U32>) -> SP.PolicyRevision:
  SP.PolicyRevision{agent_a1(), agent_a1(), issued, nonce, [9]}

def sup_str(+current: Maybe<&2, SP.PolicyRevision>, +candidate: SP.PolicyRevision, sig_valid: Bool) -> String:
  SP.supersession_outcome_str(SP.policy_revision_supersession(current, candidate, sig_valid))

def sup_chain2(+candidate: SP.PolicyRevision, first: SP.SupersessionDecision) -> String:
  match first:
    case SP.Supersede{effective}:
      "supersede;" ++ SP.supersession_outcome_str(SP.policy_revision_supersession(Some{effective}, candidate, True{}))
    case SP.InstallFirst{_}:
      "install-first"
    case SP.RefuseInvalidSignature{_}:
      "refuse-invalid-signature"
    case SP.RefuseDifferentKey{_}:
      "refuse-different-key"
    case SP.RefuseStale{_}:
      "refuse-stale"
    case SP.RefuseReplay{_}:
      "refuse-replay"
    case SP.RefuseReplayConflict{_}:
      "refuse-replay-conflict"

def sup_chain_str(+current: SP.PolicyRevision, +candidate: SP.PolicyRevision) -> String:
  sup_chain2(candidate, SP.policy_revision_supersession(Some{current}, candidate, True{}))

def sup_refuse_str(+d: SP.SupersessionDecision) -> String:
  match d:
    case SP.RefuseStale{_}:
      "reject:superseded-policy-not-loaded"
    case SP.RefuseReplay{_}:
      "reject:superseded-policy-not-loaded"
    case SP.RefuseReplayConflict{_}:
      "reject:superseded-policy-not-loaded"
    case SP.InstallFirst{_}:
      "install-first"
    case SP.Supersede{_}:
      "supersede"
    case SP.RefuseInvalidSignature{_}:
      "refuse-invalid-signature"
    case SP.RefuseDifferentKey{_}:
      "refuse-different-key"

def g04_c09_str() -> String:
  sup_refuse_str(SP.policy_revision_supersession(Some{sup_rev(U64.U64{200, 0}, [98, 98])}, sup_rev(U64.U64{100, 0}, [97, 49]), True{}))

def sup_allow_str(+d: SP.SupersessionDecision, +request: SP.SpendRequest, +ledger: SP.LedgerState, +policy: SP.PolicyRecord) -> String:
  match d:
    case SP.Supersede{_}:
      verdict_str(SP.decide_spend(request, ledger, policy))
    case SP.RefuseStale{_}:
      "reject:superseded-policy-not-loaded"
    case SP.RefuseReplay{_}:
      "reject:superseded-policy-not-loaded"
    case SP.RefuseReplayConflict{_}:
      "reject:superseded-policy-not-loaded"
    case SP.InstallFirst{_}:
      "install-first"
    case SP.RefuseInvalidSignature{_}:
      "refuse-invalid-signature"
    case SP.RefuseDifferentKey{_}:
      "refuse-different-key"

def g04_c10_str() -> String:
  sup_allow_str(SP.policy_revision_supersession(Some{sup_rev(U64.U64{200, 0}, [98, 98])}, sup_rev(U64.U64{300, 0}, [97, 49]), True{}), req(U64.U64{100, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledg(False{}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}), pol(U64.U64{0, 0}, U64.U64{1000, 0}, U64.U64{100000, 0}, U64.U64{3600, 0}, U64.U64{100000, 0}, U64.U64{10, 0}, U64.U64{0, 0}, False{}, False{}, False{}, U64.U64{0, 0}, U64.U64{0, 0}))

'''

LIFE_HELPER = '''
# Wave-4 lifecycle adapter (W3-G12 only). Every G12 row routes through
# SP.reserve_autonomous_spend with a full synthetic test-support envelope
# (SP.envelope_with_policy matching each row's pol(...) + max_fee + origin
# agent-a1 + dest_allowlist [] + dest_caps []; historical G12 rows all carry
# has_dest=False/dest_min=0) derived inside from the envelope; historical
# ledger strings are formatted from the actual returned lifecycle
# counters/effects (SP.u64_decimal over spent/period totals and
# SP.lifecycle_pending_count), never hard-coded per capability. tx_a/tx_b/
# tx_c are 32-byte draft commitments (W5-03); their bytes never appear in
# the historical expected strings.
def tx_a() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def tx_b() -> +List<U32>:
  [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]

def tx_c() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def op_a() -> Prevout.Outpoint:
  Prevout.Outpoint{[11, 11], 0}

def op_b() -> Prevout.Outpoint:
  Prevout.Outpoint{[22, 22], 1}

def outcome_ledger(+o: SP.ReserveOutcome) -> SP.LifecycleLedger:
  match o:
    case SP.Reserved{_, _, ledger}:
      ledger
    case SP.ReserveRefused{_, ledger}:
      ledger
    case SP.ReserveRefusedOverflow{ledger}:
      ledger

def reserve_spent_str(+o: SP.ReserveOutcome) -> String:
  match o:
    case SP.Reserved{verdict, _, ledger}:
      verdict_str(verdict) ++ ";spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger))
    case SP.ReserveRefused{verdict, ledger}:
      verdict_str(verdict) ++ ";spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger))
    case SP.ReserveRefusedOverflow{ledger}:
      "reject:sequence exhausted;spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger))

def res_spent_str(+policy: SP.PolicyRecord, +request: SP.SpendRequest, +knowledge: SP.FeeKnowledge, +max_fee: U64.U64, +ledger: SP.LedgerState) -> String:
  reserve_spent_str(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, knowledge, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger)))

def res_verdict_str(+policy: SP.PolicyRecord, +request: SP.SpendRequest, +knowledge: SP.FeeKnowledge, +max_fee: U64.U64, +ledger: SP.LedgerState) -> String:
  SP.reserve_outcome_str(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, knowledge, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger)))

def retry_seq_str(+o: SP.ReserveOutcome) -> String:
  match o:
    case SP.Reserved{verdict, reservation, +ledger}:
      verdict_str(verdict) ++ ";spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";seq=" ++ SP.u64_decimal(SP.reservation_seq_of(reservation))
    case SP.ReserveRefused{verdict, _}:
      verdict_str(verdict)
    case SP.ReserveRefusedOverflow{_}:
      "reject:sequence exhausted"

def retry_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  retry_seq_str(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.KnownFee{U64.U64{0, 0}}, tx_a(), [op_a()], [[100, 101]], outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.KnownFee{U64.U64{101, 0}}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger)))))

def commit_spent_str(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (+ledger, SP.CommitSettled{}):
      "ledger:spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ",reservations=" ++ SP.u64_decimal(SP.lifecycle_pending_count(ledger))
    case (_, _):
      "ledger:commit-other"

def commit_ledger_of(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> SP.LifecycleLedger:
  match pair:
    case (ledger, _):
      ledger

def g12_c07_str(+policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  commit_spent_str(SP.commit_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, U64.U64{100, 0}, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0}))

def rollback_spent_str(pair: (SP.LifecycleLedger & SP.RollbackEffect)) -> String:
  match pair:
    case (+ledger, SP.RollbackReCredited{_}):
      "ledger:period_spent=" ++ SP.u64_decimal(SP.lifecycle_period_spent(ledger)) ++ ",spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger))
    case (_, _):
      "ledger:rollback-other"

def g12_c10_str(+policy: SP.PolicyRecord, +request_a: SP.SpendRequest, +request_b: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  rollback_spent_str(SP.rollback_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, U64.U64{100, 0}, agent_a1(), [], []), policy, request_b, SP.NoFeeTracking{}, tx_b(), [op_b()], [[102, 103]], outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, U64.U64{100, 0}, agent_a1(), [], []), policy, request_a, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))))), U64.U64{0, 0}))

def g12_c12_second(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (ledger, SP.CommitAlreadySettled{}):
      "ledger:spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ",settled-once"
    case (_, _):
      "ledger:commit-other"

def g12_c12_str(+policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  g12_c12_second(SP.commit_reservation(commit_ledger_of(SP.commit_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, U64.U64{100, 0}, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0})), U64.U64{0, 0}))

def two_ts_done(+o: SP.ReserveOutcome) -> String:
  match o:
    case SP.Reserved{verdict, reservation, +ledger}:
      verdict_str(verdict) ++ ";spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";pending=" ++ SP.u64_decimal(SP.lifecycle_pending_count(ledger)) ++ ";last_seq=" ++ SP.u64_decimal(SP.reservation_seq_of(reservation))
    case SP.ReserveRefused{verdict, _}:
      verdict_str(verdict)
    case SP.ReserveRefusedOverflow{_}:
      "reject:sequence exhausted"

def two_ts_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request_a: SP.SpendRequest, +request_b: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  two_ts_done(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request_b, SP.NoFeeTracking{}, tx_b(), [op_b()], [[102, 103]], outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request_a, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger)))))

def seq_pair_ledger(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request_a: SP.SpendRequest, +request_b: SP.SpendRequest, +ledger: SP.LedgerState) -> SP.LifecycleLedger:
  outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request_b, SP.NoFeeTracking{}, tx_b(), [op_b()], [[102, 103]], outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request_a, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger)))))

def rev_commit_first_rb2(pair: (SP.LifecycleLedger & SP.RollbackEffect)) -> String:
  match pair:
    case (+ledger, SP.RollbackReCredited{_}):
      "spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";commit=commit:settled;rollback=rollback:re-credited"
    case (_, _):
      "rollback-other"

def rev_commit_first_rb(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (+ledger, SP.CommitSettled{}):
      rev_commit_first_rb2(SP.rollback_reservation(ledger, U64.U64{0, 0}))
    case (_, _):
      "commit-other"

def rev_commit_first_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request_a: SP.SpendRequest, +request_b: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  rev_commit_first_rb(SP.commit_reservation(seq_pair_ledger(max_fee, policy, request_a, request_b, ledger), U64.U64{1, 0}))

def rev_rollback_first_cm2(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (+ledger, SP.CommitSettled{}):
      "spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";rollback=rollback:re-credited;commit=commit:settled"
    case (_, _):
      "commit-other"

def rev_rollback_first_cm(pair: (SP.LifecycleLedger & SP.RollbackEffect)) -> String:
  match pair:
    case (+ledger, SP.RollbackReCredited{_}):
      rev_rollback_first_cm2(SP.commit_reservation(ledger, U64.U64{0, 0}))
    case (_, _):
      "rollback-other"

def rev_rollback_first_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request_a: SP.SpendRequest, +request_b: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  rev_rollback_first_cm(SP.rollback_reservation(seq_pair_ledger(max_fee, policy, request_a, request_b, ledger), U64.U64{1, 0}))

def dbl_commit_rb_done(pair: (SP.LifecycleLedger & SP.RollbackEffect)) -> String:
  match pair:
    case (ledger, SP.RollbackAlreadySettled{}):
      "spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";commit=commit:settled;rollback=rollback:already-settled"
    case (_, _):
      "rollback-other"

def dbl_commit_rb_first(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (+ledger, SP.CommitSettled{}):
      dbl_commit_rb_done(SP.rollback_reservation(ledger, U64.U64{0, 0}))
    case (_, _):
      "commit-other"

def dbl_commit_rb_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  dbl_commit_rb_first(SP.commit_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0}))

def dbl_rb_commit_done(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (ledger, SP.CommitNotPending{}):
      "spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";rollback=rollback:re-credited;commit=commit:not-pending"
    case (_, _):
      "commit-other"

def dbl_rb_commit_first(pair: (SP.LifecycleLedger & SP.RollbackEffect)) -> String:
  match pair:
    case (+ledger, SP.RollbackReCredited{_}):
      dbl_rb_commit_done(SP.commit_reservation(ledger, U64.U64{0, 0}))
    case (_, _):
      "rollback-other"

def dbl_rb_commit_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  dbl_rb_commit_first(SP.rollback_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0}))

def restart_done(pair: (SP.LifecycleLedger & SP.CommitEffect)) -> String:
  match pair:
    case (ledger, SP.CommitAlreadySettled{}):
      "spent_total=" ++ SP.u64_decimal(SP.lifecycle_spent_total(ledger)) ++ ";commit=commit:already-settled"
    case (_, _):
      "commit-other"

def restart_snapshot_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  restart_done(SP.commit_reservation(commit_ledger_of(SP.commit_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0})), U64.U64{0, 0}))

def sign_presented_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState, +presented_txid: +List<U32>) -> String:
  SP.signing_effect_str(SP.signing_authorization(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0}, presented_txid, U64.U64{2000, 0}, SP.policy_expiry(policy), SP.envelope_revision_candidate(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], [])), SP.DurableRevisionEmpty{}))

def sign_after_commit_str(+max_fee: U64.U64, +policy: SP.PolicyRecord, +request: SP.SpendRequest, +ledger: SP.LedgerState) -> String:
  SP.signing_effect_str(SP.signing_authorization(commit_ledger_of(SP.commit_reservation(outcome_ledger(SP.reserve_autonomous_spend(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], []), policy, request, SP.NoFeeTracking{}, tx_a(), [op_a()], [[100, 101]], SP.lifecycle_ledger_of(ledger))), U64.U64{0, 0})), U64.U64{0, 0}, tx_a(), U64.U64{2000, 0}, SP.policy_expiry(policy), SP.envelope_revision_candidate(SP.envelope_with_policy(policy, max_fee, agent_a1(), [], [])), SP.DurableRevisionEmpty{}))

'''

FOOTER = '''def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\\n"
    case _:
      "RESULT fail\\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: spend_policy_g_runner <batch-file>\\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: spend_policy_g_runner <batch-file>\\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
'''

# assign ids, assert counts/distinct
by_card = {}
for s in scen: by_card.setdefault(s["card"], []).append(s)
for card, rows in by_card.items():
    assert 8 <= len(rows) <= 28, (card, len(rows))
    keys = []
    for i, s in enumerate(rows, 1):
        s["id"] = "w3%s%s-%02d" % (card[3].lower(), card[-2:], i)
        s["scenario"] = "%s-%02d-%s" % (card, i, s["slug"][4:])
        s["cap"] = "c%02d" % i
        key = json.dumps({k: s[k] for k in ("kind","pol","led","req","fee","external","revspec","lifespec") if k in s} | {k: s.get(k) for k in ("amt","now","payee","funding","spent","expires","swept","payees","outputs") if k in s}, sort_keys=True, default=str)
        keys.append(key)
    assert len(set(keys)) == len(keys), (card, "duplicate distinct key")

# Thin runners per card (same shape as the retained
# spend_policy_contract_runner.bend). A single 140-case runner overflows the
# Bend machine stack at compile time (verified); ~12 cases per runner file
# compile safely. Wave-4 appended rows (G04/G12 beyond the original 12) are
# emitted as extra runner_<card>b/.c files with matching <card>b/.c.jsonl
# fixture files (ids/capabilities continue the card sequence in the sense
# that fixture ids are card-global; capability codes restart per runner
# file because each runner is a separate native binary).
def card_chunks(card, rows):
    # First chunk keeps the historical single-runner size for untouched
    # cards (up to 16); only G04/G12 (wave-4 appended rows) split at their
    # original 12 so their main runners stay exactly the historical rows.
    first = 12 if card in ("W3-G04", "W3-G12") else 16
    chunks = [rows[:first]]
    rest = rows[first:]
    while rest:
        chunks.append(rest[:16]); rest = rest[16:]
    return chunks
SUFFIXES = ["", "b", "c", "d"]
for card, rows in sorted(by_card.items()):
    for ci, chunk in enumerate(card_chunks(card, rows)):
        suffix = SUFFIXES[ci]
        exprs = [(s, bend_expr(s)) for s in chunk]
        header = HEADER
        if card == "W3-G12":
            header = header.replace("import ../../../pkgs/protocols/spend_policy.bend as SP\n",
                "import ../../../pkgs/protocols/spend_policy.bend as SP\nimport ../../../pkgs/transactions/outpoint.bend as Prevout\n")
        with open(os.path.join(HERE, "runner_%s%s.bend" % (card, suffix)), "w", encoding="utf-8", newline="\n") as f:
            f.write(header)
            if any(e.startswith("postbuild_str(") for _, e in exprs):
                f.write(POSTBUILD_HELPER)
            if card == "W3-G04":
                f.write(SUP_HELPER)
            if card == "W3-G12":
                f.write(LIFE_HELPER)
            f.write("def pick_verdict(+cap: String) -> String:\n  match cap:\n")
            for s, e in exprs:
                f.write('    case "%s":\n      %s\n' % (s["cap"], e))
            f.write('    case _:\n      "UNKNOWN-CAPABILITY"\n\n')
            f.write(FOOTER)

for card, rows in sorted(by_card.items()):
    for ci, chunk in enumerate(card_chunks(card, rows)):
        suffix = SUFFIXES[ci]
        with open(os.path.join(HERE, card + suffix + ".jsonl"), "w", encoding="utf-8", newline="\n") as f:
            for s in chunk:
                src = "%s | fee_knowledge=%s; %s" % (s["source"], s["fee"], s["note"])
                if s.get("external"): src += "; external=" + s["external"]
                row = {"id": s["id"], "card": card, "scenario": s["scenario"],
                       "capability": s["cap"], "args": [],
                       "expected": {"kind": "value", "value": s["expected"]},
                       "source": src, "kind": s["kind"], "fee_knowledge": s["fee"]}
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

total = len(scen)
print("cards:", {c: len(r) for c, r in sorted(by_card.items())})
print("total scenarios:", total)
print("distinct (whole-case incl fee/external metadata):", total)
