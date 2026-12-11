# libbkcurves: implementation plan

Status: milestone 1 done (2026-12-09, libbkcurves `main`); milestone 2 not started. Goal: libsecp256k1-grade C implementations of bk383 and bk511 Schnorr signatures (`bip-bk-curves.md`, `bip-bk-schnorr.md`).
- **Milestone 1** gives verification and same-machine benchmarks. That unblocks the validation weights (OUTLINE Q4/Q10).
- **Milestone 2** gives constant-time signing.

## Decision: fork libsecp256k1 v0.8.0, one tree, two curves

- **Base:** `bitcoin-core/secp256k1` tag `v0.8.0` (2026-08-03, the version Bitcoin Core vendors). We keep its history, so every change can be reviewed as a diff against upstream, and we keep its machinery:
  - test harness, `ctime_tests` (valgrind/msan), `checkmem`;
  - `precompute_*` table generators;
  - Strauss/wNAF `ecmult`, `ecmult_const`, and the comb `ecmult_gen`;
  - safegcd `modinv64`, CI, and the build.
- **Not a rewrite.** The group law, ecmult, and API layers are structurally curve-agnostic for *a* = 0 curves; the width-specific parts are enumerable (below). A rewrite would discard years of review for no gain.
- **Not callebtc/secp384k1 as the base.** That repo (MIT, 2 commits, created 2026-12-05) is a libsecp256k1 port for a different 384-bit curve. We use it only as a map of what a width change touches.
- **Repository:** `rbitcoin-org/libbkcurves`, created as a normal (non-fork) repository, with upstream history pushed into it.
  - A GitHub fork would default pull requests to `bitcoin-core/secp256k1`.
  - The bot token cannot create forks or repositories, so a human creates the empty repo.
  - Commit authorship follows our usual setup.

### Two curves in one tree (as built)

- **Layout:** upstream v0.8.0 stays unmodified at the repository root. Everything bk lives in `bk/`: copies of the upstream files it adapts, beside upstream, so each adapted file diffs against its upstream original. Unchanged upstream files (`hash_impl.h`, `util.h`) are used in place from `../src`.
- **Build:** `bk/src/bk383.c` and `bk/src/bk511.c` each set `BK_CURVE` and include `bk_impl.h`, which pulls in `curves/bk<NNN>.h` and the shared implementation. Internal functions are `static` and keep upstream's `secp256k1_*` names, so the two objects never collide and export only the API. A plain `Makefile` builds everything; there is no autotools or CMake for `bk/`.
- **Public API (milestone 1):** `bk383_init`, `bk383_pubkey_parse`, `bk383_schnorr_verify`, and the same for bk511, in `bk/include/bk383.h` and `bk511.h`. Contexts, keypairs and signing come with milestone 2.
- **Field:** one generic radix-2<sup>R</sup> implementation with N limbs: 7×55 for bk383 and 9×57 for bk511 (also 5×52 for secp256k1, as a calibration point). The magnitude rules are upstream's. `tools/gen_curve.py` generates mul/sqr as straight-line C following upstream's 5×52 schedule, and a Python bound model checks every accumulator against 2<sup>128</sup>. At 5×52 the generic code matches upstream mul to 0.5%.
- **Scalar:** one generic implementation with N 64-bit words (6 and 8). It reduces through three folds by 2<sup>BITS</sup> − *n*.
- **Written once**, sized by the generated curve header: `modinv64` (var-time only, 7 / 9 limbs), group, ecmult, Schnorr verify.
- **Generator tables:** built at `init` (about 50 ms) rather than precomputed. Window 15 by default, `ECMULT_WINDOW_SIZE` to change it.
- **Kept:** SHA-256 only. The `hash_impl` changes in callebtc (SHA-512) do not apply, because our Schnorr is SHA-256 / `expand_message_xmd`.
- **Non-goals:** ECDSA, recovery, ellswift, MuSig2, ECDH, silent payments. Their modules are deleted. `extrakeys` is replaced, since our keys are full points with parity. MuSig2/FROST can follow later.

## What changes: measured, not guessed

We diffed callebtc/secp384k1 against v0.8.0 after normalizing the `secp384k1`→`secp256k1` rename. The diffs below are in lines changed.

| Area | callebtc diff | Our work |
|---|---|---|
| `precomputed_ecmult*.c` | 33k / 4k lines (tables) | Regenerate per curve with `precompute_ecmult{,_gen}` |
| `group_impl.h` (549) | *G*, *b*, exhaustive-test curves | Curve constants from header; audit every place that relies on secp256k1-specific facts (*b* = 7, `ge_set_xo`, odd order) |
| `modinv64_impl.h` (500), `modinv32_impl.h` (447) | 5 → 7 signed62 limbs, divstep counts | Limb count as a parameter: 7 for bk383, 9 for bk511. Recompute divstep bounds. Drop `modinv32`: we target 64-bit only at first |
| `field.h` / `field_impl.h` (242 / 119) | field type width, sqrt addition chain | `fe_sqrt` chain for (*p*+1)/4 per curve; inverse via modinv; `is_square_var` |
| `field_8x52*` (new) | 384-bit 8×52 | bk383 8×52 (416 bits, 33 headroom bits). bk511 10×52 (520 bits, 9 headroom bits), the tight one |
| `scalar_impl.h` (242), `scalar_6x64` (new) | width, GLV split, `set_b48` | bk383 6×64 and bk511 8×64. Reduction mod *n* via 2<sup>k</sup> − *n* (≈ 2<sup>192.5</sup> / 2<sup>255.2</sup>). GLV split with the spec's *g1*, *g2*, shift 576 / 768 |
| `ecmult_impl.h` (63) | `WNAF_BITS` 128→192, 256→384 loops | 192 / 256 (half-scalars ≤ 191 / 255 bits after GLV); loop bounds 383 / 511 |
| `ecmult_gen.h` / `_impl.h` (28 / 98) | `COMB_RANGE` 256→384, exhaustive orders 37 / 751 | `COMB_RANGE` 383 / 511; re-tune blocks and teeth (table size against speed) |
| `ecmult_const_impl.h` (64) | widths | widths; check its assumptions about *x* = 0 and odd order |
| `scalar_low*`, `tests_exhaustive.c` | small-order test curves | Find *j* = 0 curves over our *p* with small prime-order subgroups and a cube root of unity mod the order |
| `assumptions.h`, `util.h`, `eckey*` | widths, 48-byte I/O | 48 / 64-byte encodings with the parity bit |
| `modules/schnorrsig` | width | Replaced by `modules/bkschnorr` per bip-bk-schnorr (`expand_message_xmd`, `hash_to_scalar`, full-point *R*) |

## Derived constants (each one generated by a script and independently checked)

| Constant | Generator | Independent check |
|---|---|---|
| *p*, *n*, *b*, *G*, *beta*, *lambda*, GLV basis *a<sub>i</sub>*, *b<sub>i</sub>*, *g1*, *g2* | `curves-spec.md` (already derived) | `rbtc/bk/reference.py` `check_curve`, plus a C unit test against `reference.py` output |
| Field reduction constants (2<sup>416</sup> mod *p*, 2<sup>520</sup> mod *p*, limb masks) | short Python script | unit tests at boundary values |
| `fe_sqrt` addition chain for (*p*+1)/4 | `addchain` or a hand search; script emits C | random-element test against `pow()` in Python |
| safegcd divstep bound for 383- and 511-bit moduli | upstream's bound method (`doc/safegcd_implementation.md`). Fall back to the Bernstein–Yang formula if we can't reproduce it | random and worst-case inputs; inverse × input = 1 |
| Exhaustive-test small-order curves and *lambda* | PARI/GP: sextic twists of *p* with small prime-order subgroups | the exhaustive tests themselves |
| ecmult / ecmult_gen tables | upstream generators | `ecmult` against `ecmult_const` against `ecmult_gen` consistency tests |

**Tools.** `gp`, `cmake`, and `valgrind` are not on the operator VM's PATH. Use a `nix-shell` with `pari`, `cmake`, `valgrind`, `gmp`, like the existing `local/shell.nix`. Watch the nearly full `/nix/store`: use one shell, not a `nix develop` on a dirty tree.

## Steps

Each step names the test that fails first. `reference.py` is the oracle. Extend `gen_vectors.py` to emit field, scalar, point, and *k*·*P* vectors per curve as `.h` test tables.

### Milestone 1: verification and benchmarks (done)

The steps below are the original plan. As built:
- Steps 2–3 use the generic 7×55 / 9×57 field described above, not 8×52 / 10×52.
- The fiat-crypto spike was not done.
- Step 6 builds the tables at runtime.
- Step 8 is `bk/bench.sh`, documented in `bk/BENCHMARKING.md`.

Results, Intel Core Ultra 7 258V, gcc 15.3 -O2, one pinned core (parse+verify per signature):

| | µs | ratio | weight (50×) | n-of-n ceiling |
|---|---|---|---|---|
| secp256k1 BIP 340 | 27.0 | 1.00 | 50 | |
| bk383 | 69.4 | 2.57 | 128 | 147 |
| bk511, 9×57 C | 129.8 | 4.81 | 240 | 195 (over) |
| bk511, 8×64 asm (`eeadc90`) | 84.2 | 3.19 | 160 | 195 |

**Milestone 1.5 (done, libbkcurves `850e513`, `8444c01`):** step 13 was pulled forward.
- **Backend:** `field_8x64*` (`-DBK_FE_8X64`) holds bk511 elements as eight saturated words below 2^512, with 2^512 ≡ 2C.
- **Assembly:** `-DBK_FE8_ASM` adds x86-64 assembly generated by `tools/gen_fe8x64.py`:
  - mulx/adcx/adox mul and sqr, with the reduction fused in registers;
  - adc/sbb add, negate, `mul_int` and `half`.
- **CPU check:** `bk511_init` checks CPUID for BMI2/ADX.
- **Where the time went:** mul and sqr alone gained only 1.3× (26 / 20 ns against 35 / 24). The rest of the gain came from making the ~1,900 adds and ~950 negations per verification cheap, since saturated words have no headroom for lazy additions.
- **Portable 8×64 C** is slower than 9×57 (6.4×). It stays as the readable reference that the assembly is tested against.
- **ARM64** (`5288f54`, run by the `bk bench` workflow on GitHub's ARM64 Linux and macOS runners):
  - The first AArch64 kernel (`1fdea61`, product scanning) was slower than portable 9×57 C: 5.45–7.07× against 4.84–5.26×.
  - Operand scanning ("rows") replaced it: mul 36.9 ns and sqr 28.3 ns on Neoverse-N2, against 47–52 / 33–34 ns for 9×57 C.
  - Rare carries (the final fold, ~2^-9) branch to an out-of-line ripple; inputs are public.
  - The small ops (add, negate, half, `mul_int`) in assembly are worth 8–25 µs per verify on N2.
  - `cc41dd1` adds `fe_sub`, `fe_sub2` (a - 2b) and `fe_mul_3_half`, and rewrites doubling and the variable-time additions to subtract: saturated words make every negate and add a full carry pass. GE/GEJ X magnitude limits rise from 4 to 6.
  - `eeadc90` (2026-12-09):
    - x86-64 folds branch on the rare carry, the small ops take exact memory operands, 3r/2 is one kernel, and mul and sqr are forced inline.
    - On AArch64, mul and sqr keep their low words in r (no stack buffer) and are forced inline, and `sqr_n` runs the sqrt and inversion chains of squares in registers.
    - It also fixes a lost carry in the portable 8×64 square, which could return a wrong square. The 9×57 default and the assembly were not affected.
  - Whole verify at `eeadc90` (ratio to libsecp256k1 in the same CI job, gcc 13 / clang 18):

    | CPU | before (`cc41dd1`) | `eeadc90` |
    |---|---|---|
    | Intel Xeon 6975P-C | 3.92 / 3.88 | 3.44 / 3.40 |
    | AMD EPYC 9V74 | 3.70 / 3.64 | 3.31 / 3.36 |
    | Neoverse-V3 | 3.63 / 3.53 | 3.52 / 3.48 |
    | Neoverse-N2 | 3.97 / 3.83 | 3.89 / 3.80–3.82 |
    | Apple M1 (virtual) | not placeable: an A/A pair differed by 12% | |

  - Absolute µs per verify, same run: Xeon 99.7, V3 109.3, N2 134.5, EPYC 118.1; libsecp256k1 29.0, 31.1, 34.5 and 35.7.
  - On Neoverse-N2 the two runners agree to 0.03% in one job, and so do A/A pairs (the same build twice). On x86 an A/A pair differed by up to 0.6%.
  - Measured and not taken: sqr out of line (−0.6% on N2), no `sqr_n` (−0.7%), a wider `WINDOW_A` of 6 (+0.2% on N2, mixed on x86, and the window is shared with bk383).
  - Neoverse-N2 is flag-bound: about one consumed carry-flag write per cycle, which caps operand scanning.
  - Tried and dropped (lab branch `lab/arm64`): comba with two accumulators, Karatsuba, split halves, batched umulh, a one-chain madd reduction, a 9×57 asm port; NEON ruled out by probes. A wider wNAF window: 7 is slower; 6 is within ±0.2% (below).
- **Open:** the weight is a consensus number. At `eeadc90` the assembly path is within the 195 ceiling (3.90×) on every CPU measured. Neoverse-N2 with gcc sits at the ceiling (194.7):
  - Lunar Lake: 3.19×, 18% margin.
  - AMD EPYC 9V74: 3.31–3.36×, 14–15%.
  - Intel Xeon 6975P-C: 3.40–3.44×, 12–13%.
  - Neoverse-V3: 3.48–3.52×, 10–11%.
  - Neoverse-N2: 3.89× with gcc (at the ceiling); 3.80–3.82× with clang, 2–3%.

  N2's mul and sqr (37.1 / 28.3–29.0 ns) did not move through this work; there the multiply pipes are the bound. The weight may rest on assembly speed (user, 2026-12-09). Portable C clears it nowhere.

1. **Repo and skeleton.** v0.8.0 history plus a commit deleting the non-goal modules. Add `src/bk383.c`, `src/bk511.c`, `curves/*.h`, and the public headers.
   - *Red:* `bk383_context_create` exists and the test binary for both curves builds.
2. **Field, bk383 (8×52).** Write the limb-bounds argument first (magnitude rules, normalization, carry chains). Then mul, sqr, add, normalize, set/get, inverse, sqrt, `is_square_var`.
   - *Red:* oracle vectors at random values and at the edges (0, 1, *p* − 1, values ≥ *p*, maximum magnitudes).
3. **Field, bk511 (10×52).** Same procedure. The headroom (9 bits) is much tighter than 5×52, so the bounds argument decides the reduction schedule: interleaved folds, so that no accumulator exceeds 128 bits.
   - **Spike, time-boxed:** generate the field multiply with fiat-crypto's `unsaturated_solinas` for both primes. If it fits and runs within ~10% of hand-written code, prefer the machine-proved version. Otherwise keep it as a cross-check.
4. **Scalar (6×64, 8×64).** Reduction mod *n*, the GLV split, `set_b48`/`set_b64`, and the overflow rules.
   - *Red:* oracle vectors, plus a property test that 10⁵ random splits recombine and stay within 191 / 255 bits.
5. **Group.** Constants from the header. Audit and annotate every curve-specific assumption.
   - *Red:* `lambda`·*P* = (*beta*·*x*, *y*), on-curve checks, add/double consistency, and decoding of the 48/64-byte encoding with the parity bit (including the all-zero string).
6. **Variable-time ecmult** (Strauss, wNAF, GLV) with regenerated *G* tables.
   - *Red:* *s*·*G* + *e*·*P* against oracle vectors; `ecmult` against a naive double-and-add.
7. **bkschnorr verify** (and batch verify later): `expand_message_xmd`, `hash_to_scalar`, the verify algorithm.
   - *Red:* the RFC 9380 K.1 vectors and all of `rbtc/bk/test-vectors.csv`, valid and invalid, for both curves.
8. **Benchmarks** (this unblocks Q4/Q10).
   - Upstream `libsecp256k1` v0.8.0 `schnorrsig_verify` and our `bk383`/`bk511` verify, built identically: same compiler, flags, `--with-asm=no` for all three at first, one pinned core, a quiet host. Operator VM: Intel Core Ultra 7 258V (adx, bmi2, avx2, sha_ni).
   - Report the ratios and the proposed weights, 50 × ratio. Check them against the n-of-n ceilings (bk383 ≤ 147, bk511 ≤ 195).
   - Report the per-weight worst-case block validation time against today's.

### Milestone 2: signing and hardening

9. **ecmult_gen** (comb, blinding) with regenerated tables and tuned comb parameters. Keypair and sign.
   - *Red:* deterministic signatures match the test vectors byte for byte.
10. **Constant time.** `ctime_tests` under valgrind for keygen, sign, and keypair. `checkmem` annotations.
11. **Exhaustive tests** on the small-order curves (once found), plus `ecmult_const`.
12. **Differential fuzzing** against `reference.py`, or a GMP harness for speed, on parse, verify, and sign.
13. **Optional:** x86_64 assembly for field mul/sqr (mulx/adx) if the benchmarks call for it.
14. **Later:** machine-checked limb bounds (fiat-crypto, or a Lean model in the style of finneycurves), batch verification, MuSig2.

## Follow-ons

These are outside this plan, and each is its own plan:
- A `bkcurves-sys` Rust crate in the style of `secp256k1-sys`, which rbitcoin already uses via `secp256k1` 0.29.
- rbitcoin consensus support behind a test deployment. That is a consensus change, so ask first per `docs/ORIENT.md`.
- Script-level test vectors for `bip-bk-tapscript`.

## Prior art, for cross-checks only

- **callebtc/secp384k1** (C, libsecp port, a different 384-bit curve). Reports `schnorrsig_verify` at 39.2 µs against 15.1 µs for secp256k1 (2.60×) on an Apple M5 Max, portable C. By the 50-per-check yardstick that is about 130 for a 384-bit curve, above our provisional 100 for bk383.
- **Roasbeef/finneycurves** (Go plus Lean). Field and GLV proofs. Finney-512 `DoubleScalarMult` is about 148 µs on an i9-13900K in Go. Not libsecp-grade; its use here is for proof techniques and limb models.
