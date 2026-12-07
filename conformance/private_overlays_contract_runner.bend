import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/private_overlays.bend as Po
import ../pkgs/protocols/overlay_sessions.bend as Sessions

# Contract-boundary runner for the private-overlays suite (bsv-plan-cat-private-overlays).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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

def hex32() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def hex32_short() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def txid_a() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def key_a() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def key_b() -> +List<U32>:
  [2, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51]

def key_bad_prefix() -> +List<U32>:
  [4, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def key_short() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40]

def d_secret() -> +List<U32>:
  [1, 2, 3, 4, 5]

def acceptance_policy() -> +List<U32>:
  [1, 2, 3]

def funding_acceptance() -> +List<U32>:
  [8, 9]

def claim_fixture() -> Po.NetworkAccessClaim:
  Po.NetworkAccessClaim{d_secret(), hex32(), key_a(), key_b()}

def claim_bad_secret_hash() -> Po.NetworkAccessClaim:
  Po.NetworkAccessClaim{d_secret(), hex32_short(), key_a(), key_b()}

def claim_bad_key_prefix() -> Po.NetworkAccessClaim:
  Po.NetworkAccessClaim{d_secret(), hex32(), key_bad_prefix(), key_b()}

def claim_short_final_key() -> Po.NetworkAccessClaim:
  Po.NetworkAccessClaim{d_secret(), hex32(), key_a(), key_short()}

def decl_strict() -> Po.OverlayDeclaration:
  Po.OverlayDeclaration{"Strict Overlay", "tm_music", "confirmed registry state at a common checkpoint", "equivalent"}

def decl_federated() -> Po.OverlayDeclaration:
  Po.OverlayDeclaration{"Federated Overlay", "tm_music", "hosts may carry different publisher catalogues", "differs-by-provider"}

def decl_bad_model() -> Po.OverlayDeclaration:
  Po.OverlayDeclaration{"Strictish", "tm_music", "confirmed registry state at a common checkpoint", "equivalent"}

def decl_bad_topic() -> Po.OverlayDeclaration:
  Po.OverlayDeclaration{"Strict Overlay", "", "confirmed registry state at a common checkpoint", "equivalent"}

def decl_bad_expectation() -> Po.OverlayDeclaration:
  Po.OverlayDeclaration{"Strict Overlay", "tm_music", "confirmed registry state at a common checkpoint", "ambiguous"}

def outpoint_listing() -> Po.Outpoint:
  Po.Outpoint{Sessions.Chain{"mainnet", txid_a()}, txid_a(), 0}

def acquire_request_fixture() -> Po.AcquireRequest:
  Po.AcquireRequest{1, "request-0001", "ls_music", hex32(), outpoint_listing(), hex32(), key_a(), [65, 66]}

def acquire_request_bad_version() -> Po.AcquireRequest:
  Po.AcquireRequest{2, "request-0001", "ls_music", hex32(), outpoint_listing(), hex32(), key_a(), [65, 66]}

def acquire_request_bad_id() -> Po.AcquireRequest:
  Po.AcquireRequest{1, "", "ls_music", hex32(), outpoint_listing(), hex32(), key_a(), [65, 66]}

def acquire_request_bad_asset() -> Po.AcquireRequest:
  Po.AcquireRequest{1, "request-0001", "ls_music", hex32_short(), outpoint_listing(), hex32(), key_a(), [65, 66]}

def acquire_request_bad_recipient() -> Po.AcquireRequest:
  Po.AcquireRequest{1, "request-0001", "ls_music", hex32(), outpoint_listing(), hex32(), key_bad_prefix(), [65, 66]}

def challenge_fixture() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{1000, 0}, "deriv", acceptance_policy(), hex32(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def challenge_zero_amount() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{0, 0}, "deriv", acceptance_policy(), hex32(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def challenge_over_max_amount() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{1510424577, 488944}, "deriv", acceptance_policy(), hex32(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def challenge_recovery_before_payable() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{1000, 0}, "deriv", acceptance_policy(), hex32(), U64.U64{1000086400, 0}, U64.U64{1000000000, 0}}

def challenge_short_rules_digest() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{1000, 0}, "deriv", acceptance_policy(), hex32_short(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def challenge_prefix_too_long() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_b(), hex32(), hex32(), U64.U64{1000, 0}, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", acceptance_policy(), hex32(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def challenge_bad_buyer_prefix() -> Po.Challenge:
  Po.Challenge{1, hex32(), hex32(), key_a(), key_bad_prefix(), hex32(), hex32(), U64.U64{1000, 0}, "deriv", acceptance_policy(), hex32(), U64.U64{1000000000, 0}, U64.U64{1000086400, 0}}

def funding_operation_fixture() -> Po.WalletFundingOperation:
  Po.WalletFundingOperation{hex32(), hex32(), outpoint_listing(), key_a(), key_b(), U64.U64{1000, 0}, "deriv", "suffix", [1, 2, 3]}

def funding_operation_empty_beef() -> Po.WalletFundingOperation:
  Po.WalletFundingOperation{hex32(), hex32(), outpoint_listing(), key_a(), key_b(), U64.U64{1000, 0}, "deriv", "suffix", []}

def funding_operation_zero_amount() -> Po.WalletFundingOperation:
  Po.WalletFundingOperation{hex32(), hex32(), outpoint_listing(), key_a(), key_b(), U64.U64{0, 0}, "deriv", "suffix", [1, 2, 3]}

def funding_operation_empty_suffix() -> Po.WalletFundingOperation:
  Po.WalletFundingOperation{hex32(), hex32(), outpoint_listing(), key_a(), key_b(), U64.U64{1000, 0}, "deriv", "", [1, 2, 3]}

def funding_record() -> Po.Outpoint:
  Po.Outpoint{Sessions.Chain{"mainnet", txid_a()}, txid_a(), 0}

def acquired_result() -> Po.AcquiredResult:
  Po.AcquiredResult{[1], [2], "content-access"}

def acquired_quoted_ok() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Quoted{}, U64.U64{1000086400, 0}, challenge_fixture(), None{}, None{}, None{}, None{}}

def acquired_funded_ok() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Funded{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, None{}, Some{funding_acceptance()}, None{}}

def acquired_delivered_ok() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Delivered{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, None{}, Some{funding_acceptance()}, Some{acquired_result()}}

def acquired_failed_ok() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Failed{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, Some{"delivery failed locally"}, Some{funding_acceptance()}, None{}}

def acquired_quoted_with_funding() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Quoted{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, None{}, None{}, None{}}

def acquired_delivered_missing_result() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Delivered{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, None{}, Some{funding_acceptance()}, None{}}

def acquired_expired_with_funding() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Expired{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, Some{"expired"}, None{}, None{}}

def acquired_recovery_mismatch() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.Quoted{}, U64.U64{1000086401, 0}, challenge_fixture(), None{}, None{}, None{}, None{}}

def acquired_funding_pending_ok() -> Po.Acquired:
  Po.Acquired{1, hex32(), Po.FundingPending{}, U64.U64{1000086400, 0}, challenge_fixture(), Some{funding_record()}, None{}, None{}, None{}}

def publish_request_fixture() -> Po.PublishRequest:
  Po.PublishRequest{1, "request-0001", "tm_music", hex32(), "content-access", [5, 6, 7], [65, 66]}

def publish_request_bad_version() -> Po.PublishRequest:
  Po.PublishRequest{2, "request-0001", "tm_music", hex32(), "content-access", [5, 6, 7], [65, 66]}

def publish_request_bad_asset() -> Po.PublishRequest:
  Po.PublishRequest{1, "request-0001", "tm_music", hex32_short(), "content-access", [5, 6, 7], [65, 66]}

def publication_result_ready() -> Po.PublicationResult:
  Po.PublicationResult{1, hex32(), txid_a(), Po.PubStatusReady{}, None{}, U64.U64{1000000000, 0}}

def publication_result_rejected_reason() -> Po.PublicationResult:
  Po.PublicationResult{1, hex32(), txid_a(), Po.PubStatusRejected{}, Some{"validation failed"}, U64.U64{1000000000, 0}}

def publication_result_rejected_no_reason() -> Po.PublicationResult:
  Po.PublicationResult{1, hex32(), txid_a(), Po.PubStatusRejected{}, None{}, U64.U64{1000000000, 0}}

def publication_result_absent_status() -> Po.PublicationResult:
  Po.PublicationResult{1, hex32(), txid_a(), Po.PubStatusAbsent{}, None{}, U64.U64{1000000000, 0}}

def publication_result_bad_version() -> Po.PublicationResult:
  Po.PublicationResult{2, hex32(), txid_a(), Po.PubStatusReady{}, None{}, U64.U64{1000000000, 0}}

def publication_result_bad_txid() -> Po.PublicationResult:
  Po.PublicationResult{1, hex32(), hex32_short(), Po.PubStatusReady{}, None{}, U64.U64{1000000000, 0}}

def error_str(e: Po.PrivateError) -> String:
  match e:
    case Po.BadSecretHash{}:
      "BadSecretHash"
    case Po.BadPubKey{}:
      "BadPubKey"
    case Po.BadModel{}:
      "BadModel"
    case Po.BadExpectation{}:
      "BadExpectation"
    case Po.BadTopic{}:
      "BadTopic"
    case Po.BadScope{}:
      "BadScope"
    case Po.BadVersion{}:
      "BadVersion"
    case Po.BadRequestId{}:
      "BadRequestId"
    case Po.BadService{}:
      "BadService"
    case Po.BadAssetId{}:
      "BadAssetId"
    case Po.BadTxid{}:
      "BadTxid"
    case Po.BadChain{}:
      "BadChain"
    case Po.BadTermsDigest{}:
      "BadTermsDigest"
    case Po.BadRulesDigest{}:
      "BadRulesDigest"
    case Po.BadRequestDigest{}:
      "BadRequestDigest"
    case Po.BadAcquisitionId{}:
      "BadAcquisitionId"
    case Po.BadRecipient{}:
      "BadRecipient"
    case Po.BadSeller{}:
      "BadSeller"
    case Po.BadBuyer{}:
      "BadBuyer"
    case Po.BadAmount{}:
      "BadAmount"
    case Po.BadDerivationPrefix{}:
      "BadDerivationPrefix"
    case Po.BadDerivationSuffix{}:
      "BadDerivationSuffix"
    case Po.BadBeef{}:
      "BadBeef"
    case Po.BadTimestamp{}:
      "BadTimestamp"
    case Po.BadStatusBinding{}:
      "BadStatusBinding"
    case Po.BadTransition{}:
      "BadTransition"
    case Po.BadRequestBytes{}:
      "BadRequestBytes"

def ad_result_str(r: Result<&2, &2, Po.PrivateError, Po.PrivateOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Po.PrivatePortAvailability) -> String:
  match p:
    case Po.PrivateUnavailable{}:
      "unavailable"
    case Po.PrivateAvailable{}:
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
    case "claim-ok":
      ad_result_str(Po.claim_ok(claim_fixture()))
    case "claim-rej-secret-hash":
      ad_result_str(Po.claim_ok(claim_bad_secret_hash()))
    case "claim-rej-key-prefix":
      ad_result_str(Po.claim_ok(claim_bad_key_prefix()))
    case "claim-rej-final-key-short":
      ad_result_str(Po.claim_ok(claim_short_final_key()))
    case "decl-ok-strict":
      ad_result_str(Po.overlay_declaration_ok(decl_strict()))
    case "decl-ok-federated":
      ad_result_str(Po.overlay_declaration_ok(decl_federated()))
    case "decl-rej-model":
      ad_result_str(Po.overlay_declaration_ok(decl_bad_model()))
    case "decl-rej-topic-empty":
      ad_result_str(Po.overlay_declaration_ok(decl_bad_topic()))
    case "decl-rej-expectation":
      ad_result_str(Po.overlay_declaration_ok(decl_bad_expectation()))
    case "acquire-ok":
      ad_result_str(Po.acquire_request_ok(acquire_request_fixture()))
    case "acquire-rej-version":
      ad_result_str(Po.acquire_request_ok(acquire_request_bad_version()))
    case "acquire-rej-request-id-empty":
      ad_result_str(Po.acquire_request_ok(acquire_request_bad_id()))
    case "acquire-rej-asset-id-length":
      ad_result_str(Po.acquire_request_ok(acquire_request_bad_asset()))
    case "acquire-rej-recipient-prefix":
      ad_result_str(Po.acquire_request_ok(acquire_request_bad_recipient()))
    case "challenge-ok":
      ad_result_str(Po.challenge_ok(challenge_fixture()))
    case "challenge-rej-satoshis-zero":
      ad_result_str(Po.challenge_ok(challenge_zero_amount()))
    case "challenge-rej-satoshis-over-max":
      ad_result_str(Po.challenge_ok(challenge_over_max_amount()))
    case "challenge-rej-recovery-before-payable":
      ad_result_str(Po.challenge_ok(challenge_recovery_before_payable()))
    case "challenge-rej-rules-digest-length":
      ad_result_str(Po.challenge_ok(challenge_short_rules_digest()))
    case "challenge-rej-prefix-too-long":
      ad_result_str(Po.challenge_ok(challenge_prefix_too_long()))
    case "challenge-rej-buyer-prefix":
      ad_result_str(Po.challenge_ok(challenge_bad_buyer_prefix()))
    case "funding-op-ok":
      ad_result_str(Po.wallet_funding_operation_ok(funding_operation_fixture()))
    case "funding-op-rej-beef-empty":
      ad_result_str(Po.wallet_funding_operation_ok(funding_operation_empty_beef()))
    case "funding-op-rej-amount-zero":
      ad_result_str(Po.wallet_funding_operation_ok(funding_operation_zero_amount()))
    case "funding-op-rej-suffix-empty":
      ad_result_str(Po.wallet_funding_operation_ok(funding_operation_empty_suffix()))
    case "acquired-ok-quoted":
      ad_result_str(Po.acquired_ok(acquired_quoted_ok()))
    case "acquired-ok-funding-pending":
      ad_result_str(Po.acquired_ok(acquired_funding_pending_ok()))
    case "acquired-ok-funded":
      ad_result_str(Po.acquired_ok(acquired_funded_ok()))
    case "acquired-ok-delivered":
      ad_result_str(Po.acquired_ok(acquired_delivered_ok()))
    case "acquired-ok-failed":
      ad_result_str(Po.acquired_ok(acquired_failed_ok()))
    case "acquired-rej-quoted-with-funding":
      ad_result_str(Po.acquired_ok(acquired_quoted_with_funding()))
    case "acquired-rej-delivered-missing-result":
      ad_result_str(Po.acquired_ok(acquired_delivered_missing_result()))
    case "acquired-rej-expired-with-funding":
      ad_result_str(Po.acquired_ok(acquired_expired_with_funding()))
    case "acquired-rej-recovery-mismatch":
      ad_result_str(Po.acquired_ok(acquired_recovery_mismatch()))
    case "transition-ok-absent-pending":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusAbsent{}, Po.PubStatusPending{}))
    case "transition-ok-pending-ready":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusPending{}, Po.PubStatusReady{}))
    case "transition-ok-pending-rejected":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusPending{}, Po.PubStatusRejected{}))
    case "transition-ok-pending-expired":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusPending{}, Po.PubStatusExpired{}))
    case "transition-ok-ready-unavailable":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusReady{}, Po.PubStatusUnavailable{}))
    case "transition-ok-unavailable-ready":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusUnavailable{}, Po.PubStatusReady{}))
    case "transition-rej-pending-absent":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusPending{}, Po.PubStatusAbsent{}))
    case "transition-rej-expired-pending":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusExpired{}, Po.PubStatusPending{}))
    case "transition-rej-pending-pending":
      ad_result_str(Po.publication_transition_ok(Po.PubStatusPending{}, Po.PubStatusPending{}))
    case "acquire-status-str-quoted":
      Po.acquire_status_str(Po.Quoted{})
    case "publication-status-str-pending":
      Po.publication_status_str(Po.PubStatusPending{})
    case "publish-request-ok":
      ad_result_str(Po.publish_request_ok(publish_request_fixture()))
    case "publish-request-rej-version":
      ad_result_str(Po.publish_request_ok(publish_request_bad_version()))
    case "publish-request-rej-asset-id-length":
      ad_result_str(Po.publish_request_ok(publish_request_bad_asset()))
    case "publication-result-ok-ready":
      ad_result_str(Po.publication_result_ok(publication_result_ready()))
    case "publication-result-ok-rejected-with-reason":
      ad_result_str(Po.publication_result_ok(publication_result_rejected_reason()))
    case "publication-result-rej-rejected-missing-reason":
      ad_result_str(Po.publication_result_ok(publication_result_rejected_no_reason()))
    case "publication-result-rej-absent":
      ad_result_str(Po.publication_result_ok(publication_result_absent_status()))
    case "publication-result-rej-version":
      ad_result_str(Po.publication_result_ok(publication_result_bad_version()))
    case "publication-result-rej-txid-length":
      ad_result_str(Po.publication_result_ok(publication_result_bad_txid()))
    case "funding-transition-ok-quoted-to-funding-pending":
      ad_result_str(Po.funding_transition_ok(Po.Quoted{}, Po.FundingPending{}))
    case "funding-transition-ok-funding-pending-to-funded":
      ad_result_str(Po.funding_transition_ok(Po.FundingPending{}, Po.Funded{}))
    case "funding-transition-rej-funded-to-quoted":
      ad_result_str(Po.funding_transition_ok(Po.Funded{}, Po.Quoted{}))
    case "funding-transition-rej-funded-to-expired":
      ad_result_str(Po.funding_transition_ok(Po.Funded{}, Po.Expired{}))
    case "funding-transition-rej-delivered-to-funded":
      ad_result_str(Po.funding_transition_ok(Po.Delivered{}, Po.Funded{}))
    case "funding-transition-rej-expired-to-quoted":
      ad_result_str(Po.funding_transition_ok(Po.Expired{}, Po.Quoted{}))
    case "funding-transition-ok-funded-to-delivery-pending":
      ad_result_str(Po.funding_transition_ok(Po.Funded{}, Po.DeliveryPending{}))
    case "funding-transition-ok-delivery-pending-to-delivered":
      ad_result_str(Po.funding_transition_ok(Po.DeliveryPending{}, Po.Delivered{}))
    case "funding-transition-rej-funding-pending-to-expired":
      ad_result_str(Po.funding_transition_ok(Po.FundingPending{}, Po.Expired{}))
    case "port-trusted-context":
      port_str(Po.trusted_context_availability())
    case "port-claim-verify":
      port_str(Po.claim_verify_availability())
    case "port-funding-verify-available":
      port_str(Po.funding_verify_availability())
    case "port-publication-store":
      port_str(Po.publication_store_availability())
    case "port-acquisition-store":
      port_str(Po.acquisition_store_availability())
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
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
      IO.bind(Unit, Unit, IO.print("usage: private_overlays_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: private_overlays_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
