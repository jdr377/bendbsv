import Base
import ./fe256.bend as Fe256

# ==============================================================================
# Fe256 proof ledger (bsv-plan-proof-field-bounds)
#
# Stage: proof; kind: implementation. Parent bead tree: bsv-plan-assurance.
# Scope: the generated `mul256` of pkgs/primitives/fe256.bend (the p backend).
# The n backend is the scalar work (pkgs/crypto/scalar256.bend,
# bsv-plan-scalar-field) and is deliberately NOT covered here.
#
# Semantic model (planning/BINARY-PROOF-DESIGN.md, bsv-plan-proof-
# representation): quantified statements range only over shape-carrying
# types (Word(n), List<U32>, Bool). Base 2.0.40 ships no Word.cmp *lemmas*,
# but the BSV repo proves the reflexivity family since 2026-11-16
# (bsv_plan_proof_word_cmp_refl, bsv_plan_proof_u32_cmp_refl,
# bsv_plan_proof_u32_is_eq_refl, bsv_plan_proof_byte_list_eq_refl). The U32
# comparison/equality reflexivity lemmas therefore reduce on variables;
# ordering/bound claims still need their own proved lemmas.
# No unary Nat magnitudes, no Word.to_nat.
#
# Entry kinds:
#   PROVED : checked by the global gate; named law cited
#   CERT  : asserted by scripts/gen_fe256.py --check on every oracle vector
#           (Python bigint); NOT a machine-checked universal
#   OPEN  : an explicit remaining obligation, with its statement and the
#           exact gap recorded
#
# ------------------------------------------------------------------------------
# Ledger: what discards bits in the emitted `mul256`, and what covers it
# ------------------------------------------------------------------------------
#
#  q{i}_{j}  = a*b : U32             CERT  q <= (2^16-1)^2 = 4294836225 < 2^32
#  c{m}      = column halves + carries
#                              CERT  c <= 2097120; t = c + k{i-1} <= 2097152 (< 2^25)
#  d{i}      = t mod 2^16            CERT  d <= 65535
#  k{i}      = t >> 16               CERT  k <= 32
#  e{i}      = d{i} + 977*d{16+i} + d{16+i-2}
#                              CERT  e <= 64158765 = 65535 + 977*65535 + 65535
#                                    (TRUE ceiling; see note T1)
#  u{i}      = carry pass over e    CERT  u <= 64159744 (e + kk <= e+979)
#  kk{i}     = u >> 16               CERT  kk <= 979 (true: <= 978)
#  g{i}      = f{i} + 977*f{16+i} + f{i-2}
#                              CERT  g <= 64158765 (same form; note T1)
#  h{i}      = w mod 2^16; jj = w >> 16
#                              CERT  h <= 65535, jj <= 979 (true: <= 978)
#  qtop      = jj{15}                CERT  qtop <= 979 (asserted < 979+1 by gen)
#  r/z       = 3 rounds of top-fold
#                              CERT  with qtop <= 979, i==0 worst = 65535 +
#                                    977*979 + carry(<= 15) = 1022033 < 1100000
#                                    (the docstring's "977*999" derivation is
#                                    invalid as written; see note T2)
#  L{i}      = assemble 8x32         CERT  L <= 4294967295
#  raw       = pre-normalisation     CERT  raw < 2p  (asserted in gen_fe256 --check)
#  cond sub  = add256.normstep       PROVED (closed-vector gate laws):
#                              bsv_limb_fe256_add_p_one / add_p_p /
#                              add_pm1_pm1 / sub_zero_one / mul_gx_gx /
#                              mul_gx_gy / mul_pm1_squared /
#                              mul_distributive / inverse_two / inverse_three.
#
#  carry/add decomposition ladder
#                              PROVED bsv_plan_proof_u64_full_add_majority
#                                    (bool full adder; the atomic carry rule)
#                                    bsv_proof_field_bounds_add_adc
#                                    (L2: Word.add == Word.adc; the add chain)
#  Word.cmp EQ-reflexivity     PROVED bsv_plan_proof_word_cmp_refl
#                                    (2026-11-16, bsv-plan-proof-word-bridge;
#                                    U32 lifts bsv_plan_proof_u32_cmp_refl /
#                                    bsv_plan_proof_u32_is_eq_refl; byte-list
#                                    refl bsv_plan_proof_byte_list_eq_refl;
#                                    BINARY-PROOF-DESIGN.md banner 2026-11-16).
#                                    Ordering/bound claims (LT/GT) remain
#                                    implementation obligations; do not claim
#                                    them from the reflexivity family.
#
# ------------------------------------------------------------------------------
# Note T1 (docstring arithmetic is wrong; generator asserts less than the true
# ceiling, more than observed)
# ------------------------------------------------------------------------------
# scripts/gen_fe256.py documents
#   e{i} <= 64147065 and g{i} <= 64147065, u/ww <= 64148044,
# but the true arithmetic ceiling is
#   e{i}, g{i} <= 65535 + 977*65535 + 65535 = 64158765,
#   u{i}, ww{i} <= 64158765 + 979 = 64159744.
# The generator's `assert env[...] <= 64147065` is not the true bound and a
# crafted input could in principle trip it spuriously. Measured maxima over
# the oracle's 500+ edge/random vectors: e = 64093230, u = 64094207, so the
# assert has never fired. Nothing here can overflow U32 (all folds < 2^26),
# so the emitted code is memory-safe either way; the constants in the
# generator docstring are documentation bugs. fastfield's write set owns
# that fix; this ledger records the true ceilings.
#
# ------------------------------------------------------------------------------
# Interval bound check (bsv-plan-field-bound-checks)
# ------------------------------------------------------------------------------
# Note T3. The fix owed by this ledger's Note T1 landed (gen_fe256.py now asserts
# the true ceilings: e{i}/g{i} <= 64158765, u{i}/w{i} <= 64159744). Emission is
# UNCHANGED; regeneration is byte-identical to the committed region (verified).
# scripts/check_arithmetic_bounds.py recomputes every emitted temporary with
# exact integer interval arithmetic directly from the committed text:
#   instructions checked: 708; 0 storage-width violations (hi < 2^32)
#   p-fold named ceilings hold with worst intervals:
#     e* <= 64158765 (worst 64158765)   g* <= 64158765 (worst 64093230)
#     u* <= 64159744 (worst 64159743)  w* <= 64159744 (worst 64094207)
#     c* <= 2097120 / t* <= 2097152 / kk*,jj* <= 979 (worst 978/977)
#     k* <= 32 / qtop <= 979 / q* <= 4294836225 / halves <= 65535
# A deliberate carry-bound or emitted-instruction mutation is detected
# (--self-test). Interval checks are SEPARATE from Bend general proofs: this
# module's PROVED entries are unchanged. The raw < 2p pre-normalisation is NOT
# interval-provable and remains generator-oracle CERT; as a law it stays
# behind O2/O3 (below).
# ------------------------------------------------------------------------------
# Note T2 (qtop bound derivation)
# ------------------------------------------------------------------------------
# The rXd bound derivation in gen_fe256.py uses qtop <= 999; the generator
# actually asserts qtop <= 979, and with qtop <= 979 the worst r{r}d{i} is
# 65535 + 977*979 + carry(<= 15) = 1022033 < 1100000 (i == 0), comfortably
# inside the asserted bound. The docstring line and the assert bound are
# both looser/wrong in different directions; neither affects codegen.
#
# ------------------------------------------------------------------------------
# Remaining obligations (OPEN), exact statements
# ------------------------------------------------------------------------------
#
# O1. Universal digit bound (canonical halves):
#       for x: U32 {U32.is_le(x, 4294967295) == True{} : Bool}
#     Trivially true; the reflexivity lemmas are now proved (2026-11-16),
#     but this is an ordering-bound claim, and no ordering-bound lemma for
#     cmp-on-variables exists yet in this corpus. It is an implementation
#     obligation, not an impossibility: it closes by a cmp-vs-constant
#     induction sibling of bsv_plan_proof_word_cmp_refl. Every closed
#     instance reduces; the generator checks it on every oracle vector (CERT).
#
# O2. Universal product bound for 16-bit halves:
#     for a b: U32 with a,b <= 65535 {a * b <= 4294836225}
#     Statable only with an ordering premise (O1-class lemma, open) and a
#     Word-level product fact. Base 2.0.40 DOES define Word.mul (line 1528)
#     and U32.mul; the gap is a proved Word/U32 multiplication bound and
#     congruence family — an implementation obligation, not an absent
#     capability. Every closed instance reduces on literals (generator CERT
#     via the Python oracle). OPEN until the bound family closes.
#
# O3. Fold congruence 2^256 ≡ 2^32 + 977 (mod p) as a rewrite rule over the
#     emitted fold:
#     needs either a Word-level identity for the p pseudo-Mersenne constant
#     or a p == 2^256 - 2^32 - 977 as a closed identity. The latter evaluates
#     2^256 as a unary Nat in a live proof and is out of scope by policy
#     (BINARY-PROOF-DESIGN.md §1.1/§7). Closed instances are exercised by the
#     field-vector laws (mul_gx_gx, mul_gx_gy, mul_pm1_squared, ...).
#     The quantified congruence is OPEN until this repo proves a Word-level
#     p-constant lemma family (implementation obligation; Base provides
#     Word.mul but no p-pseudo-Mersenne identity is proved anywhere yet).
#
# O4. raw < 2p pre-normalisation as a law:
#     the generator asserts it on every oracle vector (CERT). As a
#     quantified statement it sits behind O2/O3; OPEN until those close.
#
# No public function is added by this module: it is the ledger for the
# Fe256 proof program. `bend --check-only` verifies the file and its
# imports; the laws referenced above live in LAWS.bend/PROOF.bend.
# ==============================================================================
