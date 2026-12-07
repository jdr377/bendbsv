import json

# Generates conformance/fixtures/wallet-amounts/fixtures.jsonl deterministically.
#
# The corpus pins the bsv-plan-wallet-amounts acceptance vectors:
#   * public monetary totals are checked two-word (U64) arithmetic,
#   * the same outpoint in two baskets is deduplicated or, on conflicting
#     value/script metadata, rejected — never silently counted twice,
#   * BRC-46 name normalization consumes whole edge whitespace runs,
#     keeps internal runs verbatim, lowercases ASCII A-Z,
#   * the compatibility adapter rejects legacy satoshi values >= 2^32.

CAND_A10 = {"txid": [1], "vout": 0, "satoshis": {"lo": 10, "hi": 0}, "script_pubkey": [118, 172]}
CAND_B20 = {"txid": [2], "vout": 0, "satoshis": {"lo": 20, "hi": 0}, "script_pubkey": [118, 172]}
CAND_C30 = {"txid": [3], "vout": 0, "satoshis": {"lo": 30, "hi": 0}, "script_pubkey": [118, 172]}
CAND_A20 = {"txid": [1], "vout": 0, "satoshis": {"lo": 20, "hi": 0}, "script_pubkey": [118, 172]}
CAND_A10_ALTSCRIPT = {"txid": [1], "vout": 0, "satoshis": {"lo": 10, "hi": 0}, "script_pubkey": [200]}
CAND_HI32 = {"txid": [9], "vout": 0, "satoshis": {"lo": 0, "hi": 1}, "script_pubkey": [118, 172]}
CAND_MAX = {"txid": [7], "vout": 0, "satoshis": {"lo": 4294967295, "hi": 4294967295}, "script_pubkey": [118, 172]}
CAND_MAX_B = {"txid": [8], "vout": 0, "satoshis": {"lo": 4294967295, "hi": 4294967295}, "script_pubkey": [118, 172]}
CAND_MAX_M1MID = {"txid": [6], "vout": 0, "satoshis": {"lo": 4294967295, "hi": 4294967294}, "script_pubkey": [118, 172]}
CAND_ONE = {"txid": [4], "vout": 0, "satoshis": {"lo": 1, "hi": 0}, "script_pubkey": [118, 172]}
CAND_HI32M1 = {"txid": [5], "vout": 0, "satoshis": {"lo": 4294967295, "hi": 0}, "script_pubkey": [118, 172]}

WALLET_EMPTY = {"baskets": []}
WALLET_A_ONE = {"baskets": [{"name": "a", "outputs": [CAND_A10]}]}
WALLET_A_B = {"baskets": [{"name": "a", "outputs": [CAND_A10]}, {"name": "b", "outputs": [CAND_B20]}]}
WALLET_A_B_DUP = {"baskets": [{"name": "a", "outputs": [CAND_A10]}, {"name": "b", "outputs": [CAND_A10]}]}
WALLET_A_B_CONFLICT = {"baskets": [{"name": "a", "outputs": [CAND_A10]}, {"name": "b", "outputs": [CAND_A20]}]}
WALLET_A_B_SCRIPTCONFLICT = {"baskets": [{"name": "a", "outputs": [CAND_A10]}, {"name": "b", "outputs": [CAND_A10_ALTSCRIPT]}]}
WALLET_A_HI = {"baskets": [{"name": "a", "outputs": [CAND_HI32]}]}
WALLET_MAX_PLUS_MAX = {"baskets": [{"name": "a", "outputs": [CAND_MAX]}, {"name": "b", "outputs": [CAND_MAX_B]}]}
WALLET_MAXM1_MAX = {"baskets": [{"name": "a", "outputs": [CAND_MAX_M1MID]}, {"name": "b", "outputs": [CAND_MAX]}]}
WALLET_HI32M1_ONE = {"baskets": [{"name": "a", "outputs": [CAND_HI32M1]}, {"name": "b", "outputs": [CAND_ONE]}]}
WALLET_B_EMPTY = {"baskets": [{"name": "b", "outputs": []}]}
WALLET_A_TWO = {"baskets": [{"name": "a", "outputs": [CAND_A10, CAND_B20]}]}

MOVED_A_EMPTY_B_A = {"baskets": [{"name": "a", "outputs": []}, {"name": "b", "outputs": [CAND_A10]}]}
WALLET_A1_B1 = {"baskets": [{"name": "a", "outputs": [CAND_A10]}, {"name": "b", "outputs": [CAND_B20]}]}
MOVED_REMOVED_A = {"baskets": [{"name": "a", "outputs": [CAND_B20]}]}

fixtures = []

def fx(id, capability, input_, expected):
    fixtures.append({"id": id, "capability": capability, "input": input_, "expected": expected})

fx("wide-balance-a1-b2-total-3", "wide_balance", {"baskets": [{"name": "a", "outputs": [{"txid": [1], "vout": 0, "satoshis": {"lo": 1, "hi": 0}, "script_pubkey": [118, 172]}]}, {"name": "b", "outputs": [{"txid": [2], "vout": 0, "satoshis": {"lo": 2, "hi": 0}, "script_pubkey": [118, 172]}]}]}, {"value": "ok", "lo": 3, "hi": 0})
fx("wide-balance-empty", "wide_balance", WALLET_EMPTY, {"value": "ok", "lo": 0, "hi": 0})
fx("wide-balance-hi-limb-2pow32", "wide_balance", WALLET_A_HI, {"value": "ok", "lo": 0, "hi": 1})
fx("wide-balance-multi-basket", "wide_balance", WALLET_A_B, {"value": "ok", "lo": 30, "hi": 0})
fx("wide-balance-cross-limb-boundary", "wide_balance", WALLET_HI32M1_ONE, {"value": "ok", "lo": 0, "hi": 1})
fx("wide-balance-u64-max-overflow", "wide_balance", WALLET_MAX_PLUS_MAX, {"value": "fail:AmountOverflow"})
fx("wide-balance-hi-limb-overflow", "wide_balance", WALLET_MAXM1_MAX, {"value": "fail:AmountOverflow"})
fx("wide-balance-duplicate-record-counted-once", "wide_balance", WALLET_A_B_DUP, {"value": "ok", "lo": 10, "hi": 0})
fx("wide-balance-conflicting-outpoint-rejected", "wide_balance", WALLET_A_B_CONFLICT, {"value": "fail:ConflictingOutpoint"})
fx("wide-balance-conflicting-script-rejected", "wide_balance", WALLET_A_B_SCRIPTCONFLICT, {"value": "fail:ConflictingOutpoint"})
fx("wide-insert-absent-on-nonempty-wallet", "insert_output", {"wallet": WALLET_A_ONE, "name": "B", "candidate": CAND_B20}, {"value": "ok", "wallet": WALLET_A1_B1})
fx("wide-insert-nonempty-wallet-total", "wide_balance", WALLET_A_B, {"value": "ok", "lo": 30, "hi": 0})
fx("wide-insert-invalid-name-noop", "insert_output", {"wallet": WALLET_A_ONE, "name": "p secret", "candidate": CAND_B20}, {"value": "ok", "wallet": WALLET_A_ONE})
fx("wide-insert-absent-lowercases-name", "insert_output", {"wallet": WALLET_EMPTY, "name": "TODO Tokens", "candidate": CAND_A10}, {"value": "ok", "wallet": {"baskets": [{"name": "todo tokens", "outputs": [CAND_A10]}]}})
fx("wide-move-conserves-balance", "move_output", {"wallet": WALLET_A_ONE, "from": "a", "to": "b", "candidate": CAND_A10}, {"value": "ok", "wallet": MOVED_A_EMPTY_B_A})
fx("wide-move-missing-source", "move_output", {"wallet": WALLET_B_EMPTY, "from": "a", "to": "b", "candidate": CAND_A10}, {"value": "fail:MoveSourceMissing"})
fx("wide-remove-output", "remove_output", {"wallet": WALLET_A_TWO, "name": "a", "candidate": CAND_A10}, {"value": "ok", "wallet": MOVED_REMOVED_A})
fx("wide-normalize-edge-runs", "normalize", {"name": "  Todo Tokens  "}, {"value": "ok", "name": "todo tokens"})
fx("wide-normalize-internal-runs-kept", "normalize", {"name": "Todo   Tokens"}, {"value": "ok", "name": "todo   tokens"})
fx("wide-normalize-mixed-case-trailing-run", "normalize", {"name": "A   "}, {"value": "ok", "name": "a"})
fx("wide-normalize-tab-and-newline-consumed", "normalize", {"name": "\t Part  One \n"}, {"value": "ok", "name": "part  one"})
fx("wide-valid-reserved-prefix", "valid_name", {"name": "p secret"}, {"value": "ok", "valid": False})
fx("wide-valid-all-whitespace-invalid", "valid_name", {"name": "   "}, {"value": "ok", "valid": False})
fx("wide-valid-ordinary-name", "valid_name", {"name": "Todo Tokens"}, {"value": "ok", "valid": True})
fx("wide-from-legacy-max-u32", "from_legacy", {"txid": [9], "vout": 0, "satoshis": 4294967295, "script_pubkey": [1]}, {"value": "ok", "some": {"lo": 4294967295, "hi": 0}})
fx("wide-from-legacy-over-u32", "from_legacy", {"txid": [9], "vout": 0, "satoshis": 4294967296, "script_pubkey": [1]}, {"value": "ok", "none": True})

fx("wide-checked-insert-reserved", "insert_output_checked", {"wallet": WALLET_A_ONE, "name": " P reserved ", "candidate": CAND_B20}, {"value": "fail:NameInvalid"})
fx("wide-checked-remove-reserved", "remove_output_checked", {"wallet": WALLET_A_ONE, "name": "p reserved", "candidate": CAND_A10}, {"value": "fail:NameInvalid"})
fx("wide-checked-insert-normalized", "insert_output_checked", {"wallet": WALLET_A_ONE, "name": " B ", "candidate": CAND_B20}, {"value": "ok", "wallet": WALLET_A1_B1})
fx("wide-checked-remove-exact", "remove_output_checked", {"wallet": WALLET_A_TWO, "name": " A ", "candidate": CAND_A10}, {"value": "ok", "wallet": MOVED_REMOVED_A})

with open("conformance/fixtures/wallet-amounts/fixtures.jsonl", "w", encoding="utf-8", newline="\n") as f:
    for item in fixtures:
        f.write(json.dumps(item, separators=(",", ":")) + "\n")
print("written", len(fixtures), "fixtures")
