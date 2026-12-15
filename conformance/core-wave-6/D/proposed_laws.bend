import Base
import ../../../pkgs/script/address.bend as Address
import ../../../pkgs/script/templates.bend as Templates

# PROPOSED LAWS for the integrator (Track D, bsv-av1e.30, BRC-16) — NOT part
# of LAWS.bend/PROOF.bend yet. Paste into LAWS.bend with the single alias
# `Address` for pkgs/script/address.bend, then prove in PROOF.bend.
#
# Evidence tiers today:
#   * Vectors: conformance/core-wave-6/D/fixtures.jsonl (53 rows, independent
#     Python expectations) through the compiled Bend ESM driver, plus the
#     C/JS consumer lanes over bridge_vectors.json.
#   * Structural components proved locally in pkgs/script/address_proofs.bend
#     (payload version/hash slices, lock hash slice, HD digit encoder ignores
#     a leading zero byte, ones/zero-byte successors).
#   * The quantified round-trips below keep their proof obligation; the
#     remaining step is radix-conversion injectivity on the bounded
#     25-byte payload, which the fixtures cover at full width but no local
#     helper proves yet. Do not retire these to turn a gate green.
#
# Law-change summary for the ledger (integrator): ADDED — six BRC-16 address
# laws below (2 quantified round-trips, 1 payload-layout, 3 closed pinned/
# negative examples). Nothing weakened, moved, or retired.

# LAW (quantified): for every network and every valid 20-byte hash, the
# encoded address decodes back under the same requested network to the
# same network and hash. Premise: Templates.hash160_ok(h) (exactly 20
# bytes, all < 256), BRC-16 lines 39-41.
law w6d_brc16_address_roundtrip:
  for net: Address.Network
  for +h: +List<U32>
  for ok: {Templates.hash160_ok(h) == True{} : Bool}
  exs addr: String
  {Address.decode_p2pkh_address_for_network(net, addr) == Done{Address.DecodedAddress{net, Templates.Hash160{h}}} : Result<&2, &2, Address.AddressError, Address.DecodedAddress>}

# LAW (quantified): for every network and every valid 20-byte hash, the
# canonical P2PKH locking script for that hash converts to the same
# address as the hash itself. The network is an explicit premise input,
# never recovered from script bytes (BRC-16 line 18 + serialization).
law w6d_brc16_script_address_agrees:
  for net: Address.Network
  for +h: +List<U32>
  for ok: {Templates.hash160_ok(h) == True{} : Bool}
  exs script: +List<U32>
  {Address.p2pkh_address_of_script(net, script) == Address.p2pkh_address(net, h) : Result<&2, &2, Address.AddressError, String>}

# LAW (quantified payload layout): the checked payload is exactly
# version || hash || first4(double-SHA256(version || hash)) — stated here
# on the all-7s boundary instance; the slice components are proved for
# every 20-byte hash in pkgs/script/address_proofs.bend.
law w6d_brc16_payload_layout_sevens:
  {Address.payload_bytes(Address.Mainnet{}, [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]) == Done{[0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 28, 35, 160, 85]} : Result<&2, &2, Address.AddressError, +List<U32>>}

# LAW (closed, BRC-16 line 47 pinned mainnet example): encoding the
# example hash yields the pinned address, and it decodes under mainnet.
law w6d_brc16_pinned_mainnet_encode:
  {Address.p2pkh_address_of_hash160(Address.Mainnet{}, Templates.Hash160{[252, 3, 25, 172, 53, 189, 102, 81, 27, 174, 0, 21, 233, 55, 209, 89, 198, 191, 124, 205]}) == Done{"1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU"} : Result<&2, &2, Address.AddressError, String>}

law w6d_brc16_pinned_mainnet_decode:
  {Address.decode_p2pkh_address_for_network(Address.Mainnet{}, "1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU") == Done{Address.DecodedAddress{Address.Mainnet{}, Templates.Hash160{[252, 3, 25, 172, 53, 189, 102, 81, 27, 174, 0, 21, 233, 55, 209, 89, 198, 191, 124, 205]}}} : Result<&2, &2, Address.AddressError, Address.DecodedAddress>}

# LAW (closed, BRC-16 line 49 pinned testnet example).
law w6d_brc16_pinned_testnet_encode:
  {Address.p2pkh_address_of_hash160(Address.Testnet{}, Templates.Hash160{[35, 224, 32, 227, 123, 142, 137, 88, 51, 41, 179, 50, 157, 212, 54, 4, 19, 27, 38, 48]}) == Done{"mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis"} : Result<&2, &2, Address.AddressError, String>}

# LAW (closed negative): a one-bit checksum mutation of a valid address
# is BadChecksum, never a network or length error.
law w6d_brc16_checksum_mutation_rejected:
  {Address.decode_p2pkh_address("1eA9ctCNq41iLLnQErtTUVdxpRyZ9hZmV") == Fail{Address.BadChecksum{}} : Result<&2, &2, Address.AddressError, Address.DecodedAddress>}

# LAW (closed negative): a mainnet address requested as testnet is the
# precise NetworkMismatch (distinct from WrongVersion for 0x05/0x80).
law w6d_brc16_network_mismatch_rejected:
  {Address.decode_p2pkh_address_for_network(Address.Testnet{}, "1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU") == Fail{Address.NetworkMismatch{}} : Result<&2, &2, Address.AddressError, Address.DecodedAddress>}
