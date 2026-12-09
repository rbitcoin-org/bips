# Alternative crypto-upgrade BIPs: working outline

Status: draft outline, 2026-12-09 (branch `rbtc/pq-outline`, not pushed).

## 0. Where the other proposal stands (to verify in step 2)

Source: Delving "Design for a Bitcoin cryptography upgrade" (topic 3338, posts 1–113),
the SHRINCS draft (`SHRINCS/shrincs-bip` @ f6ec72b), and BIP 360 (P2MR).

- **Output:** a new segwit version committing to a Merkle root of tapscript-like leaves ("like P2MR"). There is no key path.
- **Two leaf versions:** PQC leaves and ECC leaves.
  - PQC leaf: SHRINCS, SHRINCS+P-521, or SHRINCS+P-521+secp256k1.
  - ECC leaf: P-521 or P-521+secp256k1. Pure secp256k1 is not allowed (post 112 asks for it).
- **Tripwire:** ECC leaves "may be disabled" by a Tripwire (Wuille, a P-521 NUMS-based trigger).
  This is contested: posts 9, 97, 102, 108, 109.
- **SHRINCS sizes:** public key 48 B. Stateful signature 548–4619 B. Stateless signature 5777 B.
  The 1-byte indicator selects the path (`0xff` means stateless).
  - Verify cost: ≤509 SHA256 compressions (stateful), ≤2792 (stateless). That is ≤0.483 compressions per byte.
  - BIP340 is about 127 compressions, or 1.98 per byte.
- **Large witness elements:** the thread and SHRINCS.md do not say. The companion leaf-version draft
  [CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX/blob/main/leaf-version-0xc2.mediawiki) does
  (conduition et al., v0.0.1, not yet a PR):
  - leaf version `0xc2`, usable under P2TR and P2MR;
  - each key is `flag‖pubkey_data`, and CHECKSIG* dispatch on the flag;
  - a reserved flag succeeds and costs nothing, and scheme BIPs assign flags (the table still says XX/YY/ZZ);
  - the hash type is mandatory (no SIGHASH_DEFAULT), and `key_version` = flag;
  - **the element limit rises from 520 to 6000 bytes for witness elements and pushes alike**;
  - DUP and hashing of large elements stay allowed. DoS is handled by implementation-side caching and copy-on-write stacks, and the draft concedes this breaks if CAT-style opcodes arrive;
  - chunking was rejected;
  - the budget stays 50 + witness size, and each scheme defines a cost charged after verification.
- **Hybrid format inside a PQC leaf** (sipa, Delving 3288): a prefix byte selects a "sequential combiner". The ECC signature is made first, then the PQC signature covers `msg‖ECC_sig`.
- **BIP 360 (master, v0.13.0):**
  - witness v2, `OP_2 <32B root>`, `bc1z`, no key path;
  - the control block is `1+32m` with m = 0..128, the leaf version is `c[0]&0xfe`, and the low bit must be 1;
  - it reuses c0 tapscript unchanged, and unknown leaf versions succeed;
  - depth-0: #2198 (2026-12-04) made it anyone-can-spend, and #2388 (merged **today**, 2026-12-09) reversed that. Depth-0 executes normally again; policy may discourage it.
- **Other proposals:** no SHRINCS, P-521, Tripwire, or CHECKSIGMUX PR is in bitcoin/bips yet.
  Third-party #2398 (ML-DSA-65, leaf `0xc4`, no 520 limit, per-block signed-bytes cap) is open. The editors asked for mailing-list discussion first.
- **Staging:** Posner (104) and Black (105) favor "P2MR with SHRINCS only" first. Specter1 (106) objects.

## 1. Decisions (2026-12-09)

- **Design B: pure soft-fork additions to tapscript `0xc0`.** No new leaf version. P2MR is BIP 360 as is, and everything also works in P2TR leaves.
- **No type byte on every key.** We will not adopt CHECKSIGMUX as written.
- **Do not design on the assumption that CAT never comes.** Every element rule must stay DoS-safe if a CAT that caps its output at 520 bytes is added later.
- **Curves are named bk383 and bk511** (see §4 and `curves-spec.md`).
- **`OP_CHECKSIG` / `OP_CHECKSIGVERIFY` / `OP_CHECKSIGADD` key types in `0xc0`:**

  | Key bytes | Meaning |
  |---|---|
  | 0 | fail (unchanged) |
  | 32 | BIP340 secp256k1 (unchanged) |
  | 33 | open (Q2: full-point secp256k1?) |
  | 48 | bk383 Schnorr; signature 96 B (+1 hash type) |
  | **49** | **fail.** This is the SHRINCS key length, so a SHRINCS key misused here always fails closed and is never forgeable |
  | 64 | bk511 Schnorr; signature 128 B (+1 hash type) |
  | other | unknown key type, succeeds (BIP342 upgrade hook, unchanged) |

  An invalid point encoding at 48 or 64 bytes fails the script. Each curve's per-signature budget cost is set by benchmark (Q4); charging more than 50 is a tightening.
- **SHRINCS opcodes** from `OP_SUCCESSx`: `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, `OP_CHECKSHRINCSADD`.
  - The key is **49 bytes**: 1 version byte followed by the 48-byte SHRINCS public key (`pk_seed‖sl_root‖sf_root`).
  - The version byte names the SHRINCS parameter set. It does not carry `sf_structure`, because verification needs none: the signature's indicator byte gives the leaf height.
  - A 49-byte key with an unknown version byte: succeed as an upgrade hook, or fail? (Q8.)
  - Keys of any other length fail, so a bk383 key misused here fails closed.
- **Element rule, active whenever the script contains any `OP_CHECKSHRINCS*`** (the static OP_SUCCESS scan, including unexecuted branches):
  - initial witness stack elements may exceed 520 bytes;
  - **any opcode may consume a large element, but no opcode may produce one** (copy, push, or computed result);
  - moves (`SWAP 2SWAP ROT 2ROT ROLL TOALTSTACK FROMALTSTACK`) and `SIZE` are not production.
  - Scripts without these opcodes keep today's 520-byte rule exactly.
- **Duplicating keys is unaffected:** SHRINCS keys (49 B) are small. Only SHRINCS *signatures* are large, and every one of them is: the smallest stateful signature is 548 bytes.
- **Hybrids are composed in script. No Tripwire.**
- **Design A (new leaf version) is dropped.** For the record: "next above `0xc2`" is `0xc4`, which open PR bitcoin/bips#2398 already claims.

## 2. Why `0xc0` additions (rationale notes)

- **BIP342 built two upgrade hooks for exactly this:**
  - unknown key lengths in `CHECKSIG*` succeed, so new curves fit without new opcodes;
  - `OP_SUCCESSx` succeed, so new opcodes fit. Core runs the OP_SUCCESS scan *before* the 520-byte witness-element check: "OP_SUCCESSx processing overrides everything, including stack element size limits" (interpreter.cpp:1843–1866). Any element rule for scripts that contain `OP_CHECKSHRINCS*` is therefore a tightening.
- **Modular:** curve key types, SHRINCS opcodes, and P2MR can be activated independently. No leaf version is allocated.
- **P2TR:** the new crypto adds no security there today, because the key path stays secp256k1. If a later soft fork disables Taproot key-path spends, P2TR outputs that already hold SHRINCS leaves become rescuable. This rests on the Taproot commitment staying binding as a hash commitment; cite Ruffing after re-reading it.
- **Rebuttal to "it muddies freezing `0xc0`"** (conduition, Delving #42): any future EC disable is per key type inside `0xc0` (for example, 32-byte keys), not per leaf version, so the placement does not muddy it.
- **Rebuttal to "hybrids make EC disabling confiscatory"** (#42): an AND-hybrid needs no disabling. A broken EC check is just an `OP_TRUE` for the attacker (O'Beirne, #6), and the SHRINCS check still guards the coins. Disabling only matters for EC-only leaves, and we propose none.
- **Rebuttal to "overloading `OP_CHECKSIG` needs new opcodes"** (SomberNight, #86): BIP342 made key-length dispatch its designated upgrade path. The trap is ECDSA-vs-Schnorr ambiguity, which does not arise here. SHRINCS does get its own opcodes, for the element rule and the 49/48 separation.

## 3. Element rule: "large inputs, never large outputs" — opcode walk

Basis: `EvalScript` in vendored Core (`third_party/bitcoin`, interpreter.cpp).
"Large" means more than 520 bytes; only initial witness elements can be large.

| Class | Opcodes | With a large operand |
|---|---|---|
| Copy (creates bytes) | `DUP 2DUP 3DUP OVER 2OVER PICK TUCK IFDUP` | **fail**: the copy would be a large output |
| Move (reorder only) | `SWAP 2SWAP ROT 2ROT ROLL TOALTSTACK FROMALTSTACK` | allow (decided). They create nothing, and miniscript `s:`/`thresh` move signatures with `SWAP` |
| Drop | `DROP 2DROP NIP` | allow: O(1), consumes |
| Non-consuming read | `SIZE` | allow: O(1), output is small. Useful: `SIZE <5778> LESSTHAN` can force stateful-only spends; miniscript `j:` uses it |
| Consume, output ≤ 32 B | `SHA256 HASH256 HASH160 RIPEMD160 SHA1 EQUAL EQUALVERIFY VERIFY` | allow (decided: broad rule) |
| Already fail on size | `IF/NOTIF` (MINIMALIF), arithmetic (4-byte nums), `CHECKSIG*` on EC keys (bad sig length) | fail |
| Signature consumer | `CHECKSHRINCS*` sig operand | allow |
| EC signature consumer | `CHECKSIG*` with a 48/64-byte key | consumes; fails on signature length |
| Final stack element | cleanstack truth check | rec: fail if large, so that large data is only ever consumed by opcodes |
| Future CAT (output ≤ 520) | — | any large input gives a large output → fail |

**Invariant:** with no copy operation, each large byte is consumed at most once, so script work on large data is linear in witness size. Future CAT cannot change that, and no stack-byte budget is needed.
**Constraint on future opcodes:** any non-consuming opcode must be O(1) on large operands, as `SIZE` is.

### Pitfalls

1. **No `DUP` of a signature.** To check one signature and also hash-lock or compare it, the witness must carry two copies, which costs the bytes. Real uses are rare: committing to a specific signature, signature-as-preimage tricks. We think this is acceptable.
2. **Thresholds need `CHECKSHRINCSADD`** (or the move exemption). Without either, k-of-n SHRINCS cannot be written without copying.
3. **The move exemption is a consensus-spec subtlety.** `ROLL`/`2ROT` are implemented as erase-and-insert. The spec must say "reordering is not output", and list the opcodes explicitly.
4. **EC-specific CAT+CSFS covenant tricks don't carry over to SHRINCS.** They need large concatenations. That is fine, since they are EC-specific anyway.
5. **Large constants cannot appear in the script.** Pushes are outputs, so they stay ≤ 520. That means no `<large> EQUAL`.
6. **Policy.** Core has `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80` (policy.h:58, policy.cpp:336–340) for `0xc0`. Our 383 and 511 signatures (96/97 and 128/129 bytes) and every SHRINCS signature are non-standard until the policy BIP raises it. This applies to Design B in P2TR *and* P2MR.
7. **Budget.** The sigops budget is 50 + witness size. A 5.7 kB SHRINCS witness therefore funds about 115 cheap 50-WU checks, so the curve-key costs must be set per curve (Q4).

## 4. Curve naming

`secpNNNk1` is SECG's (SEC 2) naming convention, so using it implies SECG standardization.
The neighbouring numeric names are taken: M-383, Curve383187, E-382, M-511 (Aranha–Barreto–Pereira–Ricardini and others; see safecurves.cr.yp.to), plus P-384, P-521 and E-521. So we avoid bare `M-`, `E-`, `P-`, and `Curve` + number.

| Candidate | Exact-phrase web search |
|---|---|
| `rbk383` / `rbk511` ("rbitcoin Koblitz") | no hits |
| `Rearden383` / `Rearden511` | no hits |

That is a collision search only, not trademark clearance. "Rearden" is a mark the project already uses; check before adopting it.

`curves-spec.md` in this directory still says secp383k1/secp511k1 and will be renamed once a name is chosen.

## 5. Open questions

- **Q1. Depth-0.** BIP 360 allows m=0, and #2388 (merged today) made it execute normally again. Should policy discourage it? A single-leaf output tells everyone it has no backup leaf.
- **Q2. secp256k1 33-byte full point** as an extra key type next to the 32-byte x-only one.
  - Costs 1 byte. Gives uniform parity handling with the new curves, whose parity fits in their spare top bit.
  - Under Design B, 32 stays BIP340. 33 would be an added key type, and today it is an unknown type that succeeds.
- **Q8. Unknown SHRINCS version byte:** succeed (upgrade hook) or fail? Leaning succeed, for symmetry with BIP342. Wallets must only use defined versions.
- **Q9. Hash-to-scalar and nonce derivation for bk383/bk511.** BIP340's tagged SHA-256 is too narrow for 383/511-bit n.
  - Reducing a hash mod n needs ≥ n bits + 128 to keep bias negligible. Nonce bias is fatal for Schnorr.
  - Candidates: SHAKE256 truncated (Delving #39), or a tagged SHA-512 expansion.
  - The choice also affects HSM friendliness.
- **Q10. Budget for large SHRINCS spends** (Delving #50, #51):
  - weight is ~290 vB (stateful) to ~1,600 vB (stateless) against 154 vB for P2TR;
  - ZmnSCPxj asks whether the witness discount should track validation cost.
  - SHRINCS is cheap per byte (≤0.483 compressions per byte), so the existing per-byte budget covers it. This needs a benchmark, not a new rule.
- **Q4. Per-curve sigop cost.** Rough scalar-multiplication cost is about 3.3× (383) and 8× (511) BIP340, while the signatures are only 1.5× and 2× as large. Benchmark in rbitcoin.
- **Q5. Curves.** Generation rule and validation are in `curves-spec.md`. bk511 embedding degree now exact (= n−1, maximal; factorization of n−1 independently re-checked). Compare against Finney-512, P-521 and Ed448 for the Rationale section.
- **Q6. Sighash / SHRINCS binding.**
  - Message = BIP 341/342 sighash; `ctx` string; trailing hash-type byte. The indicator byte fixes the length, so the extra byte is unambiguous.
  - New-curve challenge hashes use their own tags.
- **Q7. Staging.** Under Design B: `OP_CHECKSHRINCS` + P2MR first, curve key types separately.

## 6. Steps

1. ~~Fork~~ done: `rbitcoin-org/bips`, branch `rbtc/pq-outline`, `upstream` = bitcoin/bips.
2. **Deep review notes** (`rbtc/review/`):
   - CHECKSIGMUX at a pinned commit (so far known only from an agent summary);
   - Delving 3338 posts 21–93 (unread; they may already cover element size);
   - Tripwire mailing-list post; Delving 3288 and 3454; Finney curves.
3. **Decide A vs B, then Q1–Q10.**
4. **Draft BIPs** (Design B shape):
   - **(i)** curve spec + Schnorr over the two curves;
   - **(ii)** tapscript key types 48/64 (+33?);
   - **(iii)** `OP_CHECKSHRINCS*` + element rule;
   - **(iv)** policy;
   - P2MR = BIP 360 as is.
5. **Reference implementation + benchmarks in rbitcoin.** Consensus area: ask first.
6. **Publish:** Delving → mailing list → bips PRs.

## 7. Delving 3338 posts 21–93: effect on our design

All 73 posts were read (agent digest, 2026-12-09). None of them discusses the 520-byte limit, chunking, or large-element DoS. Neither does CHECKSIGMUX in its normative text; its rationale admits its mitigations fail once CAT is enabled. Our element rule is unopposed ground.

| Post | Point | Effect |
|---|---|---|
| #42 conduition | they rejected new crypto in `0xc0` ("muddy the waters" for freezing `0xc0`); hybrids make EC disabling confiscatory | **challenge** → rebutted in §2 |
| #86 SomberNight | new `CHECKSIG` semantics need new opcodes | challenge → rebutted in §2 |
| #33 | "why not P2MR + OP_CAT" chunking? | Rationale must say why: chunk-and-CAT needs large *outputs*, which our rule forbids; native SHRINCS verify is simpler |
| #37, #45 reardencode | Koblitz 384/512, `0xc0` placement | consistent (our own earlier position) |
| #75/#76 | no larger curve shares secp256k1's endomorphism; roasbeef/calle "expansions" are new, unstandardized curves | supports GLV Koblitz; compare to those repos in Rationale |
| #93 | cubic cost scaling: P-521 ~4× per vB, P-384 ~2.25×; pad signatures? | feeds Q4. bk383 ≈ P-384 class, bk511 ≈ P-521 class, before the GLV speedup |
| #39 | SHAKE256 truncation for hash-to-scalar | **new → Q9** |
| #50 zkchesterton | SHRINCS spend size and migration throughput | feeds Q10 |
| #51 ZmnSCPxj | validation cost vs witness discount | feeds Q4/Q10 |
| #64 | SHRINCS keygen needs `sf_structure`; a mnemonic alone does not fix the address | version byte ≠ structure (§1); wallet backup must record the structure — descriptor issue |
| #81 | no unhardened BIP32 for SHRINCS; "k/n ECC + 1/n PQ" mixing wanted | supports in-script mixing; descriptors need per-key SHRINCS entries |
| #72 | SHRINCS key space "sparse"? (speculative) | none: any 48 bytes is a verifiable key; no validity check needed |
| #90 | TLV key types, unknown pass | contrast: we pass unknown lengths but deliberately fail 49 |
| #21, #25 | Taproot cannot hold >40-byte output keys; P2TR exposes the key path | P2TR support is leaves only; already stated |
| #52 | SHA-256 + SHA3 combined Merkle tree | out of scope (BIP 360 unchanged) |
| #44 | opt-in Tripwire ends the confiscation debate | if a disable is ever wanted, make it opt-in per leaf; not in our BIPs |

Not read: image content in #40, #61 (the revised option diagram), #66; Delving 3288; the roasbeef/calle curve repos.

### CHECKSIGMUX (pinned `b94dcc30`), points to cite

- The 6000-byte limit covers initial witness elements **and script pushes**. Opcode outputs (`DUP` of large elements) are not addressed normatively; the rationale says hashing and duplication may operate on elements up to 6000 bytes.
- Its caching and copy-on-write DoS mitigations are rationale only. Its own caveat: they "suffice so long as mutation opcodes (OP_CAT, OP_XOR, OP_SUBSTR, etc.) remain disabled".
- The hash type is mandatory (no SIGHASH_DEFAULT). `key_version` is set to the flag byte.
- A reserved flag succeeds and is charged nothing. Each scheme's cost is charged after verification, so per input the budget can reach 50 + |witness| + S.
- Chunking was rejected on four grounds: static analysis, off-chain verifiers, edge cases, and precedent. We agree with that; our rule needs no chunking.
