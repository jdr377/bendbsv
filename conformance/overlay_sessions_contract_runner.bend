import Base
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/overlay_sessions.bend as Os

# Contract-boundary runner for the overlay-sessions suite (bsv-plan-cat-overlay-sessions).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# Args field is carried through but ignored by the pipeline (see scripts/conformance.py).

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

def escape_nl(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, rest}:
      SCon{Chr{92}, SCon{Chr{110}, escape_nl(rest)}}
    case SCon{c, rest}:
      SCon{c, escape_nl(rest)}

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def hex32() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def hex32_short() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def hex32_alt() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def genesis() -> +List<U32>:
  [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]

def txid_a() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def key_a() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def key_b() -> +List<U32>:
  [2, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51]

def key_c() -> +List<U32>:
  [3, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61]

def key_bad_prefix() -> +List<U32>:
  [4, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def sig_bytes() -> +List<U32>:
  [10, 11, 12]

def tx_bytes() -> +List<U32>:
  [100, 101, 102]

def sha256_abc() -> +List<U32>:
  [186, 120, 22, 191, 143, 1, 207, 234, 65, 65, 64, 222, 93, 174, 34, 35, 176, 3, 97, 163, 150, 23, 122, 156, 180, 16, 255, 97, 242, 0, 21, 173]

def u64_a() -> U64.U64:
  U64.U64{1000000000, 0}

def u64_b() -> U64.U64:
  U64.U64{1000086400, 0}

def u64_b_short() -> U64.U64:
  U64.U64{1000086399, 0}

def chain_fixture() -> Os.Chain:
  Os.Chain{"mainnet", genesis()}

def outpoint_fixture() -> Os.Outpoint:
  Os.Outpoint{"mainnet", genesis(), txid_a(), 0}

# --- BRC-178 queries ---------------------------------------------------------

def query_fixture() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [key_b()], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_single() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 1, 1, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_class() -> Os.MarketQuery:
  Os.MarketQuery{"messages-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_client() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_bad_prefix(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_hint() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [hex32_short()], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_recipient() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_bad_prefix(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_message_box() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_floor_zero() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{0, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_max_lt_floor() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{999, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_threshold_zero() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 0, 5, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_threshold_65() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 65, 65, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_topk_lt_threshold() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 2, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_topk_65() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 65, 400, "2026-09-18T19:05:00.000Z", hex32()}

def query_rej_nonce() -> Os.MarketQuery:
  Os.MarketQuery{"message-list", key_a(), [], key_b(), "payment_inbox", U64.U64{2000, 0}, U64.U64{1000, 0}, 3, 5, 400, "2026-09-18T19:05:00.000Z", hex32_short()}

# --- BRC-178 attestations / deliveries ----------------------------------------

def attestation_fixture() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_type() -> Os.Attestation:
  Os.Attestation{"ack", hex32(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_query_id() -> Os.Attestation:
  Os.Attestation{"attest", hex32_short(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_host() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_bad_prefix(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_content_hash() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32_short(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_attested_at() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "", sig_bytes()}

def attestation_rej_quoted_fee() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{0, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_rej_signature() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", []}

def attestation_winning_a() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:01.233Z", sig_bytes()}

def attestation_winning_b() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_b(), hex32(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:02.233Z", sig_bytes()}

def attestation_winning_a_again() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_a(), hex32(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:03.233Z", sig_bytes()}

def attestation_other_c() -> Os.Attestation:
  Os.Attestation{"attest", hex32(), key_c(), hex32_alt(), U64.U64{184, 0}, U64.U64{1000, 0}, "2026-09-18T18:59:04.233Z", sig_bytes()}

def ranking_fixture() -> +List<Os.Attestation>:
  [attestation_winning_a(), attestation_winning_b(), attestation_winning_a_again(), attestation_other_c()]

def delivery_fixture() -> Os.Delivery:
  Os.Delivery{"payload", hex32(), key_a(), hex32_alt(), U64.U64{5, 0}, [1, 2, 3, 4, 5], sig_bytes()}

def delivery_rej_length() -> Os.Delivery:
  Os.Delivery{"payload", hex32(), key_a(), hex32_alt(), U64.U64{5, 0}, [1, 2, 3, 4], sig_bytes()}

def delivery_rej_type() -> Os.Delivery:
  Os.Delivery{"attest", hex32(), key_a(), hex32_alt(), U64.U64{5, 0}, [1, 2, 3, 4, 5], sig_bytes()}

def list_len_attest(+xs: +List<Os.Attestation>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_attest(t) + 1n : Nat)

# --- BRC-178 grants / params / collect ----------------------------------------

def grant_fixture() -> Os.CollectionGrant:
  Os.CollectionGrant{U64.U64{20, 0}, "2026-10-18T00:00:00.000Z", 3, tx_bytes()}

def grant_rej_zero() -> Os.CollectionGrant:
  Os.CollectionGrant{U64.U64{0, 0}, "2026-10-18T00:00:00.000Z", 3, tx_bytes()}

def economics_fixture() -> Os.EconomicParams:
  Os.EconomicParams{1, key_a(), 3, 5, U64.U64{1000, 0}, U64.U64{1000, 0}, U64.U64{20000, 0}, ["message-list"]}

def economics_rej_version() -> Os.EconomicParams:
  Os.EconomicParams{2, key_a(), 3, 5, U64.U64{1000, 0}, U64.U64{1000, 0}, U64.U64{20000, 0}, ["message-list"]}

def economics_rej_classes() -> Os.EconomicParams:
  Os.EconomicParams{1, key_a(), 3, 5, U64.U64{1000, 0}, U64.U64{1000, 0}, U64.U64{20000, 0}, []}

def economics_rej_floor() -> Os.EconomicParams:
  Os.EconomicParams{1, key_a(), 3, 5, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{20000, 0}, ["message-list"]}

def payment_fixture() -> Os.PaymentObject:
  Os.PaymentObject{"derivPrefix", "AAE=", tx_bytes()}

def payment_rej_tx() -> Os.PaymentObject:
  Os.PaymentObject{"derivPrefix", "AAE=", []}

def repeat_key(+n: Nat, +acc: +List<+List<U32>>, +k: +List<U32>) -> +List<+List<U32>>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_key(p, Con{k, acc}, k)

def sixty_five_keys() -> +List<+List<U32>>:
  repeat_key(65n, Nil{}, key_a())

def collect_fixture() -> Os.CollectRequest:
  Os.CollectRequest{"collect", hex32(), hex32_alt(), [key_a(), key_b()], payment_fixture(), None{}}

def collect_rej_ranking() -> Os.CollectRequest:
  Os.CollectRequest{"collect", hex32(), hex32_alt(), [], payment_fixture(), None{}}

def collect_rej_ranking_65() -> Os.CollectRequest:
  Os.CollectRequest{"collect", hex32(), hex32_alt(), sixty_five_keys(), payment_fixture(), None{}}

def collect_rej_payment_tx() -> Os.CollectRequest:
  Os.CollectRequest{"collect", hex32(), hex32_alt(), [key_a(), key_b()], payment_rej_tx(), None{}}

# --- BRC-194 capabilities ------------------------------------------------------

def prof_lookup_live() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/0193#lookup-live-v1", Os.AuthNone{}, Os.PayNone{}, 1024, 65536, [1]}

def prof_paid_lookup() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/0195#paid-lookup-v1", Os.AuthBrc103{}, Os.PayBrc105{}, 1024, 65536, [1]}

def prof_steak_pay() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/0196#steak-potatoes-v1", Os.AuthBrc103{}, Os.PayBrc105{}, 1024, 65536, [1]}

def prof_steak_auth_none() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/0196#steak-potatoes-v1", Os.AuthNone{}, Os.PayCovenant{}, 1024, 65536, [1]}

def prof_root_eviction() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/0199#root-eviction-v1", Os.AuthBrc103{}, Os.PayNone{}, 1024, 65536, [1]}

def prof_unknown() -> Os.ProfileEntry:
  Os.ProfileEntry{"https://bsv.brc.dev/overlays/9999#made-up-v1", Os.AuthBrc103{}, Os.PayNone{}, 1024, 65536, [1]}

def repeat_profile(+n: Nat, +acc: +List<Os.ProfileEntry>, +entry: Os.ProfileEntry) -> +List<Os.ProfileEntry>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_profile(p, Con{entry, acc}, entry)

def thirty_three_profiles() -> +List<Os.ProfileEntry>:
  repeat_profile(33n, Nil{}, prof_lookup_live())

def rules_lookup() -> Os.ServiceRules:
  Os.ServiceRules{"https://rules.example/lookup-live", [1, 2, 3]}

def rules_paid_lookup() -> Os.ServiceRules:
  Os.ServiceRules{"https://rules.example/paid-lookup", [1, 2, 3]}

def rules_root() -> Os.ServiceRules:
  Os.ServiceRules{"https://rules.example/root-eviction", [1, 2, 3]}

def svc_lookup() -> Os.ServiceEntry:
  Os.ServiceEntry{"lookup_music", Os.KindLookup{}, rules_lookup(), hex32(), [prof_lookup_live()]}

def svc_dup_profiles() -> Os.ServiceEntry:
  Os.ServiceEntry{"dup_profiles", Os.KindLookup{}, rules_lookup(), hex32(), [prof_lookup_live(), prof_lookup_live()]}

def svc_zero_profiles() -> Os.ServiceEntry:
  Os.ServiceEntry{"no_profiles", Os.KindLookup{}, rules_lookup(), hex32(), []}

def svc_33_profiles() -> Os.ServiceEntry:
  Os.ServiceEntry{"many_profiles", Os.KindLookup{}, rules_lookup(), hex32(), thirty_three_profiles()}

def svc_unknown_profile() -> Os.ServiceEntry:
  Os.ServiceEntry{"unknown_svc", Os.KindLookup{}, Os.ServiceRules{"https://rules.example/made-up", [1, 2, 3]}, hex32(), [prof_unknown()]}

def svc_paid_on_topic() -> Os.ServiceEntry:
  Os.ServiceEntry{"notify_topic", Os.KindTopic{}, rules_paid_lookup(), hex32(), [prof_paid_lookup()]}

def svc_root_eviction_wrong_name() -> Os.ServiceEntry:
  Os.ServiceEntry{"other", Os.KindCoordination{}, rules_root(), hex32(), [prof_root_eviction()]}

def svc_steak_pay_mismatch() -> Os.ServiceEntry:
  Os.ServiceEntry{"steak_svc", Os.KindTopic{}, Os.ServiceRules{"https://rules.example/steak", [1, 2, 3]}, hex32(), [prof_steak_pay()]}

def svc_steak_auth_mismatch() -> Os.ServiceEntry:
  Os.ServiceEntry{"steak_svc", Os.KindTopic{}, Os.ServiceRules{"https://rules.example/steak", [1, 2, 3]}, hex32(), [prof_steak_auth_none()]}

def caps_fixture() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_local_http() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "http://localhost/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_rej_version() -> Os.Capabilities:
  Os.Capabilities{2, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_rej_issued() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_b(), u64_a(), [svc_lookup()], []}

def caps_rej_http() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "http://127.0.0.1/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_rej_default_port() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test:443/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_ok_ipv6() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://[2001:db8::1]:8443/api", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

def caps_rej_dup_service() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup(), svc_lookup()], []}

def caps_rej_dup_profile() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_dup_profiles()], []}

def caps_rej_zero_profiles() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_zero_profiles()], []}

def caps_rej_33_profiles() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_33_profiles()], []}

def caps_rej_unknown_profile() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_unknown_profile()], []}

def caps_rej_kind_mismatch() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_paid_on_topic()], []}

def caps_rej_root_name() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_root_eviction_wrong_name()], []}

def caps_rej_auth() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_steak_auth_mismatch()], []}

def caps_rej_payment() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_steak_pay_mismatch()], []}

def caps_rej_critical() -> Os.Capabilities:
  Os.Capabilities{1, key_a(), "https://example.test/overlay", chain_fixture(), u64_a(), u64_b(), [svc_lookup()], ["x-bsv-test"]}

def caps_base(+base_url: String) -> Os.Capabilities:
  Os.Capabilities{1, key_a(), base_url, chain_fixture(), u64_a(), u64_b(), [svc_lookup()], []}

# --- BRC-194 proposal envelope / lifecycle ------------------------------------

def policy_doc() -> Os.ProposalPolicyRef:
  Os.ProposalPolicyRef{"https://bsv.brc.dev/overlays/0194#author-document-v1", hex32()}

def proposal_fixture() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rev1() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{1, 0}, Some{hex32()}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_rev0_prev() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, Some{hex32()}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_rev1_no_prev() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{1, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_unsorted() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_b(), key_a()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_dup() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_a()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def anchor_a() -> Os.Outpoint:
  Os.Outpoint{"mainnet", genesis(), txid_a(), 0}

def proposal_rej_anchor_dup() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [anchor_a(), anchor_a()], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def rec_two_diff_lo() -> +List<U32>:
  [2, 55, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 200]

def rec_two_diff_hi() -> +List<U32>:
  [2, 60, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 150]

def rec_equal_suffix_lo() -> +List<U32>:
  [2, 10, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def rec_equal_suffix_hi() -> +List<U32>:
  [2, 20, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def gh_two_diff_lo() -> +List<U32>:
  [55, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 200]

def gh_two_diff_hi() -> +List<U32>:
  [60, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 150]

def tx_two_diff_lo() -> +List<U32>:
  [55, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 200]

def tx_two_diff_hi() -> +List<U32>:
  [60, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 150]

def anchor_genesis_two_diff_lo() -> Os.Outpoint:
  Os.Outpoint{"mainnet", gh_two_diff_lo(), txid_a(), 0}

def anchor_genesis_two_diff_hi() -> Os.Outpoint:
  Os.Outpoint{"mainnet", gh_two_diff_hi(), txid_a(), 0}

def anchor_txid_two_diff_lo() -> Os.Outpoint:
  Os.Outpoint{"mainnet", genesis(), tx_two_diff_lo(), 0}

def anchor_txid_two_diff_hi() -> Os.Outpoint:
  Os.Outpoint{"mainnet", genesis(), tx_two_diff_hi(), 0}

def proposal_rec_two_diff_sorted() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [rec_two_diff_lo(), rec_two_diff_hi()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_rec_two_diff_reversed() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [rec_two_diff_hi(), rec_two_diff_lo()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rec_equal_suffix_sorted() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [rec_equal_suffix_lo(), rec_equal_suffix_hi()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_rec_equal_suffix_reversed() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [rec_equal_suffix_hi(), rec_equal_suffix_lo()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_anchor_genesis_two_diff_sorted() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [], [anchor_genesis_two_diff_lo(), anchor_genesis_two_diff_hi()], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_anchor_genesis_two_diff_reversed() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [], [anchor_genesis_two_diff_hi(), anchor_genesis_two_diff_lo()], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_anchor_txid_two_diff_sorted() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [], [anchor_txid_two_diff_lo(), anchor_txid_two_diff_hi()], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_anchor_txid_two_diff_reversed() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [], [anchor_txid_two_diff_hi(), anchor_txid_two_diff_lo()], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_issued_eq() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_a(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_lifetime() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_channel() -> Os.ProposalBody:
  Os.ProposalBody{1, "svc_doc", chain_fixture(), policy_doc(), hex32_short(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_rej_service() -> Os.ProposalBody:
  Os.ProposalBody{1, "", chain_fixture(), policy_doc(), hex32(), U64.U64{0, 0}, None{}, key_a(), [key_a(), key_b()], [], u64_a(), u64_b(), Os.OpUpdate{}, [1, 2, 3], None{}}

def proposal_max_lifetime() -> U64.U64:
  U64.U64{90000, 0}

def proposal_max_lifetime_short() -> U64.U64:
  U64.U64{100, 0}

def state_active() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalActive{}, u64_a(), None{}, None{}, None{}, None{}, None{}, None{}}

def state_finalizing() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalizing{}, u64_a(), Some{"op-0001"}, Some{txid_a()}, None{}, None{}, None{}, None{}}

def state_finalized() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalized{}, u64_a(), Some{"op-0001"}, Some{txid_a()}, None{}, None{}, Some{[99, 98, 97]}, Some{"ctx-abc"}}

def state_failed() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalizationFailed{}, u64_a(), Some{"op-0001"}, Some{txid_a()}, Some{"admission declined locally"}, Some{"unknown"}, None{}, None{}}

def state_absent() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalAbsent{}, u64_a(), None{}, None{}, None{}, None{}, None{}, None{}}

def state_finalizing_no_txid() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalizing{}, u64_a(), Some{"op-0001"}, None{}, None{}, None{}, None{}, None{}}

def state_failed_no_reason() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalizationFailed{}, u64_a(), Some{"op-0001"}, Some{txid_a()}, None{}, Some{"unknown"}, None{}, None{}}

def state_outcome_not_unknown() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalFinalizationFailed{}, u64_a(), Some{"op-0001"}, Some{txid_a()}, Some{"admission declined locally"}, Some{"final"}, None{}, None{}}

def state_withdrawn_with_txid() -> Os.ProposalState:
  Os.ProposalState{Os.ProposalWithdrawn{}, u64_a(), None{}, Some{txid_a()}, None{}, None{}, None{}, None{}}

# --- BRC-196 policies / evidence ----------------------------------------------


def policy_processor() -> Os.ReleasePolicy:
  Os.PolicyProcessorAccepted{key_a(), "https://bsv.brc.dev/overlays/0196#processor-attestation-v1"}

def block_evidence_ok_() -> Os.BlockEvidence:
  Os.BlockEvidence{hex32(), U64.U64{100, 0}, hex32(), U64.U64{105, 0}, [100, 101, 102], "ctx-abc", hex32()}

def block_evidence_short() -> Os.BlockEvidence:
  Os.BlockEvidence{hex32(), U64.U64{100, 0}, hex32(), U64.U64{103, 0}, [100, 101, 102], "ctx-abc", hex32()}

def block_evidence_tip_lt() -> Os.BlockEvidence:
  Os.BlockEvidence{hex32(), U64.U64{100, 0}, hex32(), U64.U64{99, 0}, [100, 101, 102], "ctx-abc", hex32()}

def evidence_local() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), Os.PolicyLocalAdmission{}, u64_a(), None{}, None{}}

def evidence_mined_ok_() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), Os.PolicyMined{6}, u64_a(), None{}, Some{block_evidence_ok_()}}

def evidence_mined_short() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), Os.PolicyMined{5}, u64_a(), None{}, Some{block_evidence_short()}}

def evidence_mined_tip_lt() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), Os.PolicyMined{6}, u64_a(), None{}, Some{block_evidence_tip_lt()}}

def evidence_mined_with_processor() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), Os.PolicyMined{6}, u64_a(), Some{[100, 101]}, Some{block_evidence_ok_()}}

def evidence_processor_missing() -> Os.ReleaseEvidence:
  Os.ReleaseEvidence{chain_fixture(), txid_a(), policy_processor(), u64_a(), None{}, None{}}

def domain_evidence_ok_() -> Os.DomainEvidence:
  Os.DomainEvidence{"https://bsv.brc.dev/tokens/0197#lineage-package-v1", [123]}

def terms_ok_() -> Os.PurchaseTerms:
  Os.PurchaseTerms{1, hex32(), hex32(), key_a(), key_b(), "tm_music", outpoint_fixture(), hex32(), hex32(), "https://bsv.brc.dev/tokens/0197#listing-purchase-v1", domain_evidence_ok_(), Os.PolicyLocalAdmission{}, u64_a(), u64_b()}

def terms_rej_recovery() -> Os.PurchaseTerms:
  Os.PurchaseTerms{1, hex32(), hex32(), key_a(), key_b(), "tm_music", outpoint_fixture(), hex32(), hex32(), "https://bsv.brc.dev/tokens/0197#listing-purchase-v1", domain_evidence_ok_(), Os.PolicyLocalAdmission{}, u64_a(), u64_b_short()}

def terms_rej_seller() -> Os.PurchaseTerms:
  Os.PurchaseTerms{1, hex32(), hex32(), key_bad_prefix(), key_b(), "tm_music", outpoint_fixture(), hex32(), hex32(), "https://bsv.brc.dev/tokens/0197#listing-purchase-v1", domain_evidence_ok_(), Os.PolicyLocalAdmission{}, u64_a(), u64_b()}

def terms_rej_evidence() -> Os.PurchaseTerms:
  Os.PurchaseTerms{1, hex32(), hex32(), key_a(), key_b(), "tm_music", outpoint_fixture(), hex32(), hex32(), "https://bsv.brc.dev/tokens/0197#listing-purchase-v1", Os.DomainEvidence{"https://bsv.brc.dev/tokens/0197#lineage-package-v1", []}, Os.PolicyLocalAdmission{}, u64_a(), u64_b()}

def submit_ok_() -> Os.PurchaseSubmit:
  Os.PurchaseSubmit{1, hex32(), txid_a(), [1, 2, 3]}

def submit_rej_version() -> Os.PurchaseSubmit:
  Os.PurchaseSubmit{2, hex32(), txid_a(), [1, 2, 3]}

def submit_rej_beef() -> Os.PurchaseSubmit:
  Os.PurchaseSubmit{1, hex32(), txid_a(), []}

def decision_ok_() -> Os.PurchaseDecision:
  Os.PurchaseDecision{"admission declined locally", Os.PolicyLocalAdmission{}, [100, 101], u64_a(), "unknown"}

def decision_bad_outcome() -> Os.PurchaseDecision:
  Os.PurchaseDecision{"admission declined locally", Os.PolicyLocalAdmission{}, [100, 101], u64_a(), "final"}

def result_prepared_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), None{}, None{}, Os.PurchasePrepared{}, None{}, None{}, u64_b(), None{}}

def result_expired_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), None{}, None{}, Os.PurchaseExpired{}, None{}, None{}, u64_b(), None{}}

def result_prepared_with_txid() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, None{}, Os.PurchasePrepared{}, None{}, None{}, u64_b(), None{}}

def result_pending_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionPending{}, None{}, None{}, u64_b(), None{}}

def result_pending_missing_commitment() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, None{}, Os.PurchaseAdmissionPending{}, None{}, None{}, u64_b(), None{}}

def result_pending_with_steak() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionPending{}, Some{[99, 98]}, None{}, u64_b(), None{}}

def result_pending_with_decision() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionPending{}, None{}, None{}, u64_b(), Some{decision_ok_()}}

def result_rejected_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionRejected{}, None{}, None{}, u64_b(), Some{decision_ok_()}}

def result_rejected_missing_decision() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionRejected{}, None{}, None{}, u64_b(), None{}}

def result_rejected_with_potatoes() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionRejected{}, None{}, Some{[7, 8, 9]}, u64_b(), Some{decision_ok_()}}

def result_rejected_outcome_mismatch() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmissionRejected{}, None{}, None{}, u64_b(), Some{decision_bad_outcome()}}

def result_admitted_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmittedDeliveryPending{}, Some{[99, 98, 97]}, None{}, u64_b(), None{}}

def result_admitted_missing_steak() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseAdmittedDeliveryPending{}, None{}, None{}, u64_b(), None{}}

def result_failed_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseDeliveryFailed{}, Some{[99, 98, 97]}, None{}, u64_b(), Some{decision_ok_()}}

def result_failed_missing_steak() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseDeliveryFailed{}, None{}, None{}, u64_b(), Some{decision_ok_()}}

def result_delivered_() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseDelivered{}, Some{[99, 98, 97]}, Some{[7, 8, 9, 10]}, u64_b(), None{}}

def result_delivered_missing_potatoes() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseDelivered{}, Some{[99, 98, 97]}, None{}, u64_b(), None{}}

def result_delivered_with_decision() -> Os.PurchaseResult:
  Os.PurchaseResult{1, hex32(), Some{txid_a()}, Some{hex32()}, Os.PurchaseDelivered{}, Some{[99, 98, 97]}, Some{[7, 8, 9, 10]}, u64_b(), Some{decision_ok_()}}

def envelope_delivered_() -> Os.PurchaseEnvelope:
  Os.PurchaseEnvelope{result_delivered_(), Some{evidence_local()}, None{}}

def envelope_delivered_missing() -> Os.PurchaseEnvelope:
  Os.PurchaseEnvelope{result_delivered_(), None{}, None{}}

def envelope_pending_with_evidence() -> Os.PurchaseEnvelope:
  Os.PurchaseEnvelope{result_pending_(), Some{evidence_local()}, None{}}

def potatoes_ok_() -> Os.PotatoesBody:
  Os.PotatoesBody{1, hex32(), hex32(), key_a(), key_b(), "tm_music", txid_a(), hex32(), hex32(), hex32(), Os.PolicyLocalAdmission{}, hex32(), "https://schema.example/song-v1", [7, 8, 9, 10], u64_a(), u64_b()}

def potatoes_secret_empty() -> Os.PotatoesBody:
  Os.PotatoesBody{1, hex32(), hex32(), key_a(), key_b(), "tm_music", txid_a(), hex32(), hex32(), hex32(), Os.PolicyLocalAdmission{}, hex32(), "https://schema.example/song-v1", [], u64_a(), u64_b()}

def potatoes_commitment_short() -> Os.PotatoesBody:
  Os.PotatoesBody{1, hex32(), hex32(), key_a(), key_b(), "tm_music", txid_a(), hex32_short(), hex32(), hex32(), Os.PolicyLocalAdmission{}, hex32(), "https://schema.example/song-v1", [7, 8, 9, 10], u64_a(), u64_b()}
def error_str(e: Os.SessionError) -> String:
  match e:
    case Os.BadClass{}:
      "BadClass"
    case Os.BadClientKey{}:
      "BadClientKey"
    case Os.BadNonce{}:
      "BadNonce"
    case Os.BadExpires{}:
      "BadExpires"
    case Os.BadMaxFee{}:
      "BadMaxFee"
    case Os.BadFloorFee{}:
      "BadFloorFee"
    case Os.BadThreshold{}:
      "BadThreshold"
    case Os.BadTopK{}:
      "BadTopK"
    case Os.BadHintKey{}:
      "BadHintKey"
    case Os.BadAttestedKey{}:
      "BadAttestedKey"
    case Os.BadContentHash{}:
      "BadContentHash"
    case Os.BadPayloadSize{}:
      "BadPayloadSize"
    case Os.BadQuotedFee{}:
      "BadQuotedFee"
    case Os.BadSignature{}:
      "BadSignature"
    case Os.BadIdentity{}:
      "BadIdentity"
    case Os.BadBaseUrl{}:
      "BadBaseUrl"
    case Os.BadPathEscape{}:
      "BadPathEscape"
    case Os.BadScheme{}:
      "BadScheme"
    case Os.BadPort{}:
      "BadPort"
    case Os.BadHost{}:
      "BadHost"
    case Os.BadIPv6{}:
      "BadIPv6"
    case Os.BadUserInfo{}:
      "BadUserInfo"
    case Os.BadChain{}:
      "BadChain"
    case Os.BadOutpoint{}:
      "BadOutpoint"
    case Os.BadService{}:
      "BadService"
    case Os.BadKind{}:
      "BadKind"
    case Os.BadRuleId{}:
      "BadRuleId"
    case Os.BadRulesDigest{}:
      "BadRulesDigest"
    case Os.BadProfileId{}:
      "BadProfileId"
    case Os.BadAuthentication{}:
      "BadAuthentication"
    case Os.BadPayment{}:
      "BadPayment"
    case Os.BadProfileBounds{}:
      "BadProfileBounds"
    case Os.BadDuplicateService{}:
      "BadDuplicateService"
    case Os.BadDuplicateProfile{}:
      "BadDuplicateProfile"
    case Os.BadIssuedExpires{}:
      "BadIssuedExpires"
    case Os.BadPolicyId{}:
      "BadPolicyId"
    case Os.BadPolicyDigest{}:
      "BadPolicyDigest"
    case Os.BadChannel{}:
      "BadChannel"
    case Os.BadRevision{}:
      "BadRevision"
    case Os.BadRecipients{}:
      "BadRecipients"
    case Os.BadAnchors{}:
      "BadAnchors"
    case Os.BadLifetime{}:
      "BadLifetime"
    case Os.BadStatus{}:
      "BadStatus"
    case Os.BadTransition{}:
      "BadTransition"
    case Os.BadReleasePolicy{}:
      "BadReleasePolicy"
    case Os.BadEvidence{}:
      "BadEvidence"
    case Os.BadHeights{}:
      "BadHeights"
    case Os.BadTerms{}:
      "BadTerms"
    case Os.BadRequestBytes{}:
      "BadRequestBytes"
    case Os.BadPotatoes{}:
      "BadPotatoes"
    case Os.BadRecipient{}:
      "BadRecipient"
    case Os.BadMessageBox{}:
      "BadMessageBox"
    case Os.BadRanking{}:
      "BadRanking"
    case Os.BadGrant{}:
      "BadGrant"
    case Os.BadParams{}:
      "BadParams"
    case Os.BadVersion{}:
      "BadVersion"
    case Os.BadRequestId{}:
      "BadRequestId"
    case Os.BadServiceBounds{}:
      "BadServiceBounds"
    case Os.BadCriticalExtension{}:
      "BadCriticalExtension"
    case Os.BadAcquisitionId{}:
      "BadAcquisitionId"
    case Os.BadRequestDigest{}:
      "BadRequestDigest"
    case Os.BadAssetId{}:
      "BadAssetId"
    case Os.BadTermsDigest{}:
      "BadTermsDigest"
    case Os.BadEvidenceDigest{}:
      "BadEvidenceDigest"
    case Os.BadTimestamp{}:
      "BadTimestamp"

def ad_result_str(r: Result<&2, &2, Os.SessionError, Os.SessionOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Os.SessionPortAvailability) -> String:
  match p:
    case Os.SessionAvailable{}:
      "available"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")
def pick_verdict(+cap: String) -> String:
  match cap:
    case "query-ok":
      ad_result_str(Os.market_query_ok(query_fixture()))
    case "query-ok-single":
      ad_result_str(Os.market_query_ok(query_single()))
    case "query-rej-class":
      ad_result_str(Os.market_query_ok(query_rej_class()))
    case "query-rej-client-key":
      ad_result_str(Os.market_query_ok(query_rej_client()))
    case "query-rej-hint-key":
      ad_result_str(Os.market_query_ok(query_rej_hint()))
    case "query-rej-recipient":
      ad_result_str(Os.market_query_ok(query_rej_recipient()))
    case "query-rej-message-box-empty":
      ad_result_str(Os.market_query_ok(query_rej_message_box()))
    case "query-rej-floor-zero":
      ad_result_str(Os.market_query_ok(query_rej_floor_zero()))
    case "query-rej-max-lt-floor":
      ad_result_str(Os.market_query_ok(query_rej_max_lt_floor()))
    case "query-rej-threshold-zero":
      ad_result_str(Os.market_query_ok(query_rej_threshold_zero()))
    case "query-rej-threshold-65":
      ad_result_str(Os.market_query_ok(query_rej_threshold_65()))
    case "query-rej-topk-lt-threshold":
      ad_result_str(Os.market_query_ok(query_rej_topk_lt_threshold()))
    case "query-rej-topk-65":
      ad_result_str(Os.market_query_ok(query_rej_topk_65()))
    case "query-rej-nonce-short":
      ad_result_str(Os.market_query_ok(query_rej_nonce()))
    case "attestation-ok":
      ad_result_str(Os.attestation_ok(attestation_fixture()))
    case "attestation-rej-type":
      ad_result_str(Os.attestation_ok(attestation_rej_type()))
    case "attestation-rej-query-id":
      ad_result_str(Os.attestation_ok(attestation_rej_query_id()))
    case "attestation-rej-host-key":
      ad_result_str(Os.attestation_ok(attestation_rej_host()))
    case "attestation-rej-content-hash":
      ad_result_str(Os.attestation_ok(attestation_rej_content_hash()))
    case "attestation-rej-attested-at-empty":
      ad_result_str(Os.attestation_ok(attestation_rej_attested_at()))
    case "attestation-rej-quoted-fee-zero":
      ad_result_str(Os.attestation_ok(attestation_rej_quoted_fee()))
    case "attestation-rej-signature-empty":
      ad_result_str(Os.attestation_ok(attestation_rej_signature()))
    case "attest-preimage":
      escape_nl(Os.attestation_preimage(hex32(), key_a(), hex32_alt(), U64.U64{184, 0}))
    case "payload-preimage":
      escape_nl(Os.delivery_preimage(hex32(), key_a(), hex32_alt(), U64.U64{184, 0}))
    case "attest-preimage-zero":
      escape_nl(Os.attestation_preimage(hex32(), key_a(), hex32_alt(), U64.U64{0, 0}))
    case "attest-preimage-wide":
      escape_nl(Os.attestation_preimage(hex32(), key_a(), hex32_alt(), U64.U64{0, 1}))
    case "attest-preimage-max":
      escape_nl(Os.attestation_preimage(hex32(), key_a(), hex32_alt(), U64.U64{4294967295, 4294967295}))
    case "payload-preimage-zero":
      escape_nl(Os.delivery_preimage(hex32(), key_a(), hex32_alt(), U64.U64{0, 0}))
    case "payload-preimage-wide":
      escape_nl(Os.delivery_preimage(hex32(), key_a(), hex32_alt(), U64.U64{0, 1}))
    case "payload-preimage-max":
      escape_nl(Os.delivery_preimage(hex32(), key_a(), hex32_alt(), U64.U64{4294967295, 4294967295}))
    case "delivery-ok":
      ad_result_str(Os.delivery_ok(delivery_fixture()))
    case "delivery-rej-length":
      ad_result_str(Os.delivery_ok(delivery_rej_length()))
    case "delivery-rej-type":
      ad_result_str(Os.delivery_ok(delivery_rej_type()))
    case "delivery-hash-ok":
      Bool.show(Os.delivery_hash_ok(sha256_abc(), [97, 98, 99]))
    case "delivery-hash-mismatch":
      Bool.show(Os.delivery_hash_ok(sha256_abc(), [97, 98, 100]))
    case "race-ranking-count":
      Nat.show(list_len_attest(Os.race_ranking(ranking_fixture(), hex32())))
    case "distinct-hosts":
      Nat.show(Os.distinct_hosts(ranking_fixture(), hex32(), Nil{}))
    case "threshold-met-2-of-2":
      Bool.show(Os.threshold_met(2, 2n))
    case "threshold-met-3-of-2":
      Bool.show(Os.threshold_met(3, 2n))
    case "collect-ok":
      ad_result_str(Os.collect_request_ok(collect_fixture()))
    case "collect-rej-ranking-empty":
      ad_result_str(Os.collect_request_ok(collect_rej_ranking()))
    case "collect-rej-ranking-65":
      ad_result_str(Os.collect_request_ok(collect_rej_ranking_65()))
    case "collect-rej-payment-tx-empty":
      ad_result_str(Os.collect_request_ok(collect_rej_payment_tx()))
    case "grant-ok":
      ad_result_str(Os.collection_grant_ok(grant_fixture()))
    case "grant-rej-zero":
      ad_result_str(Os.collection_grant_ok(grant_rej_zero()))
    case "economics-ok":
      ad_result_str(Os.economic_params_ok(economics_fixture()))
    case "economics-rej-version":
      ad_result_str(Os.economic_params_ok(economics_rej_version()))
    case "economics-rej-classes-empty":
      ad_result_str(Os.economic_params_ok(economics_rej_classes()))
    case "economics-rej-floor-zero":
      ad_result_str(Os.economic_params_ok(economics_rej_floor()))
    case "chain-ok":
      ad_result_str(Os.chain_ok(chain_fixture()))
    case "chain-rej-genesis-short":
      ad_result_str(Os.chain_ok(Os.Chain{"mainnet", hex32_short()}))
    case "outpoint-ok":
      ad_result_str(Os.outpoint_ok(outpoint_fixture()))
    case "outpoint-rej-txid-short":
      ad_result_str(Os.outpoint_ok(Os.Outpoint{"mainnet", genesis(), hex32_short(), 0}))
    case "capabilities-ok":
      ad_result_str(Os.capabilities_ok(caps_fixture(), False{}))
    case "capabilities-ok-local-http":
      ad_result_str(Os.capabilities_ok(caps_local_http(), True{}))
    case "capabilities-rej-version":
      ad_result_str(Os.capabilities_ok(caps_rej_version(), False{}))
    case "capabilities-rej-issued-gt-expires":
      ad_result_str(Os.capabilities_ok(caps_rej_issued(), False{}))
    case "capabilities-rej-base-http":
      ad_result_str(Os.capabilities_ok(caps_rej_http(), False{}))
    case "capabilities-rej-base-default-port":
      ad_result_str(Os.capabilities_ok(caps_rej_default_port(), False{}))
    case "capabilities-ok-base-ipv6":
      ad_result_str(Os.capabilities_ok(caps_ok_ipv6(), False{}))
    case "capabilities-rej-dup-service":
      ad_result_str(Os.capabilities_ok(caps_rej_dup_service(), False{}))
    case "capabilities-rej-profile-id-dup":
      ad_result_str(Os.capabilities_ok(caps_rej_dup_profile(), False{}))
    case "capabilities-rej-profile-count-zero":
      ad_result_str(Os.capabilities_ok(caps_rej_zero_profiles(), False{}))
    case "capabilities-rej-profile-count-33":
      ad_result_str(Os.capabilities_ok(caps_rej_33_profiles(), False{}))
    case "capabilities-rej-unknown-profile":
      ad_result_str(Os.capabilities_ok(caps_rej_unknown_profile(), False{}))
    case "capabilities-rej-kind-mismatch":
      ad_result_str(Os.capabilities_ok(caps_rej_kind_mismatch(), False{}))
    case "capabilities-rej-root-eviction-name":
      ad_result_str(Os.capabilities_ok(caps_rej_root_name(), False{}))
    case "capabilities-rej-auth":
      ad_result_str(Os.capabilities_ok(caps_rej_auth(), False{}))
    case "capabilities-rej-payment":
      ad_result_str(Os.capabilities_ok(caps_rej_payment(), False{}))
    case "capabilities-rej-critical":
      ad_result_str(Os.capabilities_ok(caps_rej_critical(), False{}))
    case "base-url-ok-root":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test"), False{}))
    case "base-url-ok-port":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:8080/api"), False{}))
    case "base-url-ok-unicode-a-label":
      ad_result_str(Os.capabilities_ok(caps_base("https://xn--bcher-kva.example/api"), False{}))
    case "base-url-ok-65535":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:65535/x"), False{}))
    case "base-rej-default-port":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:443/api"), False{}))
    case "base-rej-leading-zero-port":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:0443/api"), False{}))
    case "base-rej-port-99999":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:99999/x"), False{}))
    case "base-rej-port-65536":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test:65536/x"), False{}))
    case "base-rej-dotted-host":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test./x"), False{}))
    case "base-rej-escaped-slash":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a%2fb"), False{}))
    case "base-rej-dot-segment":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a/../b"), False{}))
    case "base-rej-encoded-dot":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a/%2e/"), False{}))
    case "base-rej-empty-segment":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a//b"), False{}))
    case "base-rej-trailing-slash":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/api/"), False{}))
    case "base-rej-userinfo":
      ad_result_str(Os.capabilities_ok(caps_base("https://user:pass@example.test/"), False{}))
    case "base-rej-query":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a?x=1"), False{}))
    case "base-rej-fragment":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a#frag"), False{}))
    case "base-rej-host-upper":
      ad_result_str(Os.capabilities_ok(caps_base("https://EXAMPLE.test/api"), False{}))
    case "base-rej-raw-space":
      ad_result_str(Os.capabilities_ok(caps_base("https://example.test/a b"), False{}))
    case "proposal-ok":
      ad_result_str(Os.proposal_body_ok(proposal_fixture(), proposal_max_lifetime()))
    case "proposal-ok-revision-1":
      ad_result_str(Os.proposal_body_ok(proposal_rev1(), proposal_max_lifetime()))
    case "proposal-rej-rev0-previous":
      ad_result_str(Os.proposal_body_ok(proposal_rej_rev0_prev(), proposal_max_lifetime()))
    case "proposal-rej-rev1-no-previous":
      ad_result_str(Os.proposal_body_ok(proposal_rej_rev1_no_prev(), proposal_max_lifetime()))
    case "proposal-rej-recipients-unsorted":
      ad_result_str(Os.proposal_body_ok(proposal_rej_unsorted(), proposal_max_lifetime()))
    case "proposal-rej-recipient-dup":
      ad_result_str(Os.proposal_body_ok(proposal_rej_dup(), proposal_max_lifetime()))
    case "proposal-recipient-two-diffs-sorted":
      ad_result_str(Os.proposal_body_ok(proposal_rec_two_diff_sorted(), proposal_max_lifetime()))
    case "proposal-rej-recipient-two-diffs-reversed":
      ad_result_str(Os.proposal_body_ok(proposal_rej_rec_two_diff_reversed(), proposal_max_lifetime()))
    case "proposal-recipient-equal-suffix-sorted":
      ad_result_str(Os.proposal_body_ok(proposal_rec_equal_suffix_sorted(), proposal_max_lifetime()))
    case "proposal-rej-recipient-equal-suffix-reversed":
      ad_result_str(Os.proposal_body_ok(proposal_rej_rec_equal_suffix_reversed(), proposal_max_lifetime()))
    case "proposal-anchor-genesis-two-diffs-sorted":
      ad_result_str(Os.proposal_body_ok(proposal_anchor_genesis_two_diff_sorted(), proposal_max_lifetime()))
    case "proposal-rej-anchor-genesis-two-diffs-reversed":
      ad_result_str(Os.proposal_body_ok(proposal_rej_anchor_genesis_two_diff_reversed(), proposal_max_lifetime()))
    case "proposal-anchor-txid-two-diffs-sorted":
      ad_result_str(Os.proposal_body_ok(proposal_anchor_txid_two_diff_sorted(), proposal_max_lifetime()))
    case "proposal-rej-anchor-txid-two-diffs-reversed":
      ad_result_str(Os.proposal_body_ok(proposal_rej_anchor_txid_two_diff_reversed(), proposal_max_lifetime()))
    case "proposal-rej-anchor-dup":
      ad_result_str(Os.proposal_body_ok(proposal_rej_anchor_dup(), proposal_max_lifetime()))
    case "proposal-rej-issued-eq-expires":
      ad_result_str(Os.proposal_body_ok(proposal_rej_issued_eq(), proposal_max_lifetime()))
    case "proposal-rej-lifetime":
      ad_result_str(Os.proposal_body_ok(proposal_rej_lifetime(), proposal_max_lifetime_short()))
    case "proposal-rej-channel-short":
      ad_result_str(Os.proposal_body_ok(proposal_rej_channel(), proposal_max_lifetime()))
    case "proposal-rej-service-empty":
      ad_result_str(Os.proposal_body_ok(proposal_rej_service(), proposal_max_lifetime()))
    case "state-active-ok":
      ad_result_str(Os.proposal_state_ok(state_active()))
    case "state-finalizing-ok":
      ad_result_str(Os.proposal_state_ok(state_finalizing()))
    case "state-finalized-ok":
      ad_result_str(Os.proposal_state_ok(state_finalized()))
    case "state-failed-ok":
      ad_result_str(Os.proposal_state_ok(state_failed()))
    case "state-rej-absent":
      ad_result_str(Os.proposal_state_ok(state_absent()))
    case "state-rej-finalizing-no-txid":
      ad_result_str(Os.proposal_state_ok(state_finalizing_no_txid()))
    case "state-rej-failed-no-reason":
      ad_result_str(Os.proposal_state_ok(state_failed_no_reason()))
    case "state-rej-outcome-not-unknown":
      ad_result_str(Os.proposal_state_ok(state_outcome_not_unknown()))
    case "state-rej-withdrawn-with-txid":
      ad_result_str(Os.proposal_state_ok(state_withdrawn_with_txid()))
    case "transition-absent-active":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalAbsent{}, Os.ProposalActive{}))
    case "transition-active-withdrawn":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalActive{}, Os.ProposalWithdrawn{}))
    case "transition-active-expired":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalActive{}, Os.ProposalExpired{}))
    case "transition-active-finalizing":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalActive{}, Os.ProposalFinalizing{}))
    case "transition-finalizing-finalized":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalFinalizing{}, Os.ProposalFinalized{}))
    case "transition-finalizing-failed":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalFinalizing{}, Os.ProposalFinalizationFailed{}))
    case "transition-finalized-finalized":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalFinalized{}, Os.ProposalFinalized{}))
    case "transition-active-active":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalActive{}, Os.ProposalActive{}))
    case "transition-absent-finalized":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalAbsent{}, Os.ProposalFinalized{}))
    case "transition-withdrawn-active":
      ad_result_str(Os.proposal_transition_ok(Os.ProposalWithdrawn{}, Os.ProposalActive{}))
    case "release-policy-local-ok":
      ad_result_str(Os.release_policy_ok(Os.PolicyLocalAdmission{}))
    case "release-policy-processor-ok":
      ad_result_str(Os.release_policy_ok(policy_processor()))
    case "release-policy-mined-zero":
      ad_result_str(Os.release_policy_ok(Os.PolicyMined{0}))
    case "evidence-local-ok":
      ad_result_str(Os.release_evidence_ok(evidence_local()))
    case "evidence-mined-ok":
      ad_result_str(Os.release_evidence_ok(evidence_mined_ok_()))
    case "evidence-mined-span-short":
      ad_result_str(Os.release_evidence_ok(evidence_mined_short()))
    case "evidence-mined-tip-lt-height":
      ad_result_str(Os.release_evidence_ok(evidence_mined_tip_lt()))
    case "evidence-mined-with-processor-evidence":
      ad_result_str(Os.release_evidence_ok(evidence_mined_with_processor()))
    case "evidence-processor-missing-processor-evidence":
      ad_result_str(Os.release_evidence_ok(evidence_processor_missing()))
    case "terms-ok":
      ad_result_str(Os.purchase_terms_ok(terms_ok_()))
    case "terms-rej-recovery-short":
      ad_result_str(Os.purchase_terms_ok(terms_rej_recovery()))
    case "terms-rej-seller-key":
      ad_result_str(Os.purchase_terms_ok(terms_rej_seller()))
    case "terms-rej-evidence-bytes-empty":
      ad_result_str(Os.purchase_terms_ok(terms_rej_evidence()))
    case "submit-ok":
      ad_result_str(Os.purchase_submit_ok(submit_ok_()))
    case "submit-rej-version":
      ad_result_str(Os.purchase_submit_ok(submit_rej_version()))
    case "submit-rej-beef-empty":
      ad_result_str(Os.purchase_submit_ok(submit_rej_beef()))
    case "result-prepared-ok":
      ad_result_str(Os.purchase_result_ok(result_prepared_()))
    case "result-expired-ok":
      ad_result_str(Os.purchase_result_ok(result_expired_()))
    case "result-prepared-with-txid":
      ad_result_str(Os.purchase_result_ok(result_prepared_with_txid()))
    case "result-admission-pending-ok":
      ad_result_str(Os.purchase_result_ok(result_pending_()))
    case "result-admission-pending-missing-commitment":
      ad_result_str(Os.purchase_result_ok(result_pending_missing_commitment()))
    case "result-admission-pending-with-steak":
      ad_result_str(Os.purchase_result_ok(result_pending_with_steak()))
    case "result-admission-pending-with-decision":
      ad_result_str(Os.purchase_result_ok(result_pending_with_decision()))
    case "result-admission-rejected-ok":
      ad_result_str(Os.purchase_result_ok(result_rejected_()))
    case "result-admission-rejected-missing-decision":
      ad_result_str(Os.purchase_result_ok(result_rejected_missing_decision()))
    case "result-admission-rejected-with-potatoes":
      ad_result_str(Os.purchase_result_ok(result_rejected_with_potatoes()))
    case "result-admission-rejected-outcome-mismatch":
      ad_result_str(Os.purchase_result_ok(result_rejected_outcome_mismatch()))
    case "result-admitted-ok":
      ad_result_str(Os.purchase_result_ok(result_admitted_()))
    case "result-admitted-missing-steak":
      ad_result_str(Os.purchase_result_ok(result_admitted_missing_steak()))
    case "result-delivery-failed-ok":
      ad_result_str(Os.purchase_result_ok(result_failed_()))
    case "result-delivery-failed-missing-steak":
      ad_result_str(Os.purchase_result_ok(result_failed_missing_steak()))
    case "result-delivered-ok":
      ad_result_str(Os.purchase_result_ok(result_delivered_()))
    case "result-delivered-missing-potatoes":
      ad_result_str(Os.purchase_result_ok(result_delivered_missing_potatoes()))
    case "result-delivered-with-decision":
      ad_result_str(Os.purchase_result_ok(result_delivered_with_decision()))
    case "purchase-transition-absent-prepared":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAbsent{}, Os.PurchasePrepared{}))
    case "purchase-transition-prepared-pending":
      ad_result_str(Os.purchase_transition_ok(Os.PurchasePrepared{}, Os.PurchaseAdmissionPending{}))
    case "purchase-transition-prepared-expired":
      ad_result_str(Os.purchase_transition_ok(Os.PurchasePrepared{}, Os.PurchaseExpired{}))
    case "purchase-transition-pending-rejected":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmissionPending{}, Os.PurchaseAdmissionRejected{}))
    case "purchase-transition-pending-admitted":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmissionPending{}, Os.PurchaseAdmittedDeliveryPending{}))
    case "purchase-transition-rejected-pending":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmissionRejected{}, Os.PurchaseAdmissionPending{}))
    case "purchase-transition-rejected-admitted":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmissionRejected{}, Os.PurchaseAdmittedDeliveryPending{}))
    case "purchase-transition-admitted-delivered":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmittedDeliveryPending{}, Os.PurchaseDelivered{}))
    case "purchase-transition-admitted-failed":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmittedDeliveryPending{}, Os.PurchaseDeliveryFailed{}))
    case "purchase-transition-delivered-delivered":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseDelivered{}, Os.PurchaseDelivered{}))
    case "purchase-transition-prepared-delivered":
      ad_result_str(Os.purchase_transition_ok(Os.PurchasePrepared{}, Os.PurchaseDelivered{}))
    case "purchase-transition-pending-prepared":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAdmissionPending{}, Os.PurchasePrepared{}))
    case "purchase-transition-expired-pending":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseExpired{}, Os.PurchaseAdmissionPending{}))
    case "purchase-transition-delivered-expired":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseDelivered{}, Os.PurchaseExpired{}))
    case "purchase-transition-absent-pending":
      ad_result_str(Os.purchase_transition_ok(Os.PurchaseAbsent{}, Os.PurchaseAdmissionPending{}))
    case "envelope-delivered-ok":
      ad_result_str(Os.envelope_ok(envelope_delivered_()))
    case "envelope-delivered-missing-evidence":
      ad_result_str(Os.envelope_ok(envelope_delivered_missing()))
    case "envelope-pre-delivery-with-evidence":
      ad_result_str(Os.envelope_ok(envelope_pending_with_evidence()))
    case "potatoes-ok":
      ad_result_str(Os.potatoes_ok(potatoes_ok_()))
    case "potatoes-rej-secret-empty":
      ad_result_str(Os.potatoes_ok(potatoes_secret_empty()))
    case "potatoes-rej-commitment-short":
      ad_result_str(Os.potatoes_ok(potatoes_commitment_short()))
    case "signature-verify-available":
      port_str(Os.signature_verify_availability())
    case "collection-beef-verify-available":
      port_str(Os.collection_beef_verify_availability())
    case _:
      "unsupported-capability"
def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> +rest:
      match rest:
        case +cap <> +rest2:
          match rest2:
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
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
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
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: overlay_sessions_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: overlay_sessions_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

