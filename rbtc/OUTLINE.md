# Alternative crypto-upgrade BIPs: working outline

Status: draft outline, 2026-12-10. Proposed as three activations (below), each a stacked branch of rbitcoin-org/bips, of the Core reference implementation, and of rbitcoin (see step 5).

## Activations

The proposal is three soft forks, each with its own deployment. Each can activate without the others in a meaningful way, though bk keys and OP_TRIPWIRE without P2MR add little while P2TR keeps its key path.

| # | Activation | Documents | Deployment (reference implementation) |
|---|---|---|---|
| 1 | P2MR and OP_CHECKSHRINCS | BIP 360 as is; `bip-checkshrincs.md` | one buried deployment, `p2mr` |
| 2 | bk383 and bk511 keys in tapscript `0xc0` | `bip-bk-curves.md`, `bip-bk-schnorr.md`, `bip-bk-tapscript.md` | `bkcurves` (version bit 3) |
| 3 | OP_TRIPWIRE | `bip-tripwire.md` | `tripwire` (version bit 4) |

Branches, each stacked on the one before: `p2mr-checkshrincs`, `bk-tapscript` and `tripwire` in rbitcoin-org/bitcoin and rbitcoin-org/bips (the BIPs at the repository root), and `consensus/pq-1-p2mr-checkshrincs`, `consensus/pq-2-bk-tapscript` and `consensus/pq-3-tripwire` in rbitcoin. Activation 1 also goes to bitcoin-hashcover/bitcoin and bitcoin-hashcover/bips as `p2mr-checkshrincs`. These notes are on `rbtc/pq-notes` in rbitcoin-org/bips, on top of `tripwire`.

## 0. Where the other proposal stands (to verify in step 2)

Source: Delving "Design for a Bitcoin cryptography upgrade" (topic 3338, posts 1–113),
the SHRINCS draft (`SHRINCS/shrincs-bip` @ f6ec72b; since submitted as bitcoin/bips#2407, version 0.2.0, with the same verifier), and BIP 360 (P2MR).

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
  | **49** | **fail.** This is the SHRINCS key length, so a SHRINCS key in its 49-byte form misused here always fails closed. A *raw* 48-byte SHRINCS key would still be read as bk383; wallets must only carry the 49-byte form |
  | 64 | bk511 Schnorr; signature 128 B (+1 hash type) |
  | other | unknown key type, succeeds (BIP342 upgrade hook, unchanged) |

  An invalid point encoding at 48 or 64 bytes fails the script when the signature is non-empty (as for 32-byte keys in BIP342). Each curve's per-signature budget cost is set by benchmark (Q4); charging more than 50 is a tightening.
- **SHRINCS opcodes** from `OP_SUCCESSx`: `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, `OP_CHECKSHRINCSADD`.
  - The key is **49 bytes**: 1 version byte followed by the 48-byte SHRINCS public key (`pk_seed‖sl_root‖sf_root`).
  - The version byte names the SHRINCS parameter set. It does not carry `sf_structure`, because verification needs none: the signature's indicator byte gives the leaf height.
  - A 49-byte key with an unknown version byte succeeds, as an upgrade hook (Q8).
  - Keys of any other length fail, so a bk383 key misused here fails closed.
- **Element rule, active whenever the script contains any `OP_CHECKSHRINCS*`** (the static OP_SUCCESS scan, including unexecuted branches):
  - initial witness stack elements may exceed 520 bytes;
  - **any opcode may consume a large element, but no opcode may produce one** (copy, push, or computed result);
  - moves (`SWAP 2SWAP ROT 2ROT ROLL TOALTSTACK FROMALTSTACK`) and `SIZE` are not production.
  - Scripts without these opcodes keep today's 520-byte rule exactly.
- **Duplicating keys is unaffected:** SHRINCS keys (49 B) are small. Only SHRINCS *signatures* are large, and every one of them is: the smallest stateful signature is 548 bytes.
- **Hybrids are composed in script. No imposed Tripwire:** `OP_TRIPWIRE` (activation 3) is opt-in per key, and can never block a Taproot key path.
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
| Non-consuming read | `SIZE` | allow: O(1), output is small. Useful: `SIZE <4621> LESSTHAN` can force stateful-only spends; miniscript `j:` uses it |
| Consume, output ≤ 32 B | `SHA256 HASH256 HASH160 RIPEMD160 SHA1 EQUAL EQUALVERIFY VERIFY` | allow (decided: broad rule) |
| Already fail on size | `IF/NOTIF` (MINIMALIF), arithmetic (4-byte nums), `CHECKSIG*` on EC keys (bad sig length) | fail |
| Signature consumer | `CHECKSHRINCS*` sig operand | allow |
| EC signature consumer | `CHECKSIG*` with a 48/64-byte key | consumes; fails on signature length |
| Final stack element | cleanstack truth check | fail if large, so that large data is only ever consumed by opcodes |
| Future CAT (output ≤ 520) | — | any large input gives a large output → fail |

**Invariant:** with no copy operation, each large byte is consumed at most once, so script work on large data is linear in witness size. Future CAT cannot change that, and no stack-byte budget is needed.
**Constraint on future opcodes:** any non-consuming opcode must be O(1) on large operands, as `SIZE` is.

### Pitfalls

1. **No `DUP` of a signature.** To check one signature and also hash-lock or compare it, the witness must carry two copies, which costs the bytes. Real uses are rare: committing to a specific signature, signature-as-preimage tricks. We think this is acceptable.
2. **Thresholds need `CHECKSHRINCSADD`** (or the move exemption). Without either, k-of-n SHRINCS cannot be written without copying.
3. **The move exemption is a consensus-spec subtlety.** `ROLL`/`2ROT` are implemented as erase-and-insert. The spec must say "reordering is not output", and list the opcodes explicitly.
4. **EC-specific CAT+CSFS covenant tricks don't carry over to SHRINCS.** They need large concatenations. That is fine, since they are EC-specific anyway.
5. **Large constants cannot appear in the script.** Pushes are outputs, so they stay ≤ 520. That means no `<large> EQUAL`.
6. **Relay (no policy BIP from us).** Core has `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80` (policy.h:58) for `0xc0`. Our 96/97- and 128/129-byte signatures and every SHRINCS signature are non-standard to Core until Core changes it. That is a fact to note for deployment, not something we specify.
7. **Budget.** The sigops budget is 50 + witness size. A 5.7 kB SHRINCS witness therefore funds about 115 cheap 50-WU checks, so the curve-key costs must be set per curve (Q4).

## 4. Curve naming

**Decided: bk383 and bk511.**
- `secpNNNk1` is SECG's convention, so we don't use it.
- The neighbouring numeric names are taken (M-383, Curve383187, E-382, M-511, P-384, P-521, E-521).
- Exact-phrase searches for "bk383"/"bk511" found nothing; the nearest name is the unrelated BLS383.
- This is a collision search, not trademark clearance.

## 5. Questions: decided and open

**Decided:** (also 2026-12-09: final-stack rule, SHRINCS version byte 0x00, ctx `bitcoin/tapscript`)
- **Q1. Depth-0:** no policy position. We don't do policy.
- **Q2. 33-byte secp256k1:** no. Change for change's sake.
- **Q4. Per-curve cost — decided 2026-12-10: bk383 147, bk511 195** (see Q10). The history below is kept as measured at each step; the current numbers are in `bip-bk-tapscript.md` (Validation weight): at libbkcurves `eeadc90`, bk511 is 3.19–3.90× everywhere measured (Xeon 3.40–3.44×, N2 gcc 3.89×), and bk383 is 2.23–2.76× in portable C.
  - Original plan: needs full libsecp-style implementations of bk383 and bk511 before we can benchmark. Estimate from the curves BIP Performance section: bk511 is about 3.5–4.5× a secp256k1 check, thanks to GLV and the pseudo-Mersenne prime. A naive cube law would say about 8×.
  - **First measurement** (2026-12-09, libbkcurves `c1bec68`, portable C, one x86-64 machine): key parse plus verify is 2.57× BIP 340 for bk383 (weight ≈ 128) and 4.81× for bk511 (weight ≈ 240).
    - bk383 fits under its n-of-n ceiling of 147.
    - bk511 (portable C, 9×57) is over its ceiling of 195.
  - **With x86-64 assembly** (2026-12-09, libbkcurves `8444c01`): 8×64 words with mulx/adcx/adox bring bk511 to 3.55–3.68× (weight ≈ 177–184), about 6% under the ceiling.
    - That holds only on x86-64 CPUs with BMI2/ADX. On AMD Zen 4 (GitHub runner, gcc 13) it is 3.83× (≈ 191), a ~2% margin.
    - On Intel Xeon 6975P-C (GitHub shared runner, gcc, libbkcurves `cc41dd1`) it is 3.94× (≈ 197), ~1% over; 9×57 C there is 4.45×. Its mul/sqr are 31/24 ns against 26/20 on Lunar Lake.
    - Portable C stays at ~4.7–5.1× (≈ 235–254).
    - **ARM64** (GitHub runners, libbkcurves `cc41dd1`: operand-scanning AArch64 assembly, and group formulas that subtract instead of negating and adding):
      - Neoverse-V3: 3.64× (≈ 182).
      - Neoverse-N2: 3.82× (≈ 191) with clang, under the ceiling; 3.98× (≈ 199) with gcc, ~2% over.
      - Apple M1 (virtual): 4.1–4.5× in recent runs; the VM is too noisy to place.
      - Portable 9×57 C: 4.90× (≈ 245) on V3, 5.07× (≈ 253) on N2.
      - Tried and dropped: Karatsuba, batched umulh, a one-chain madd reduction, a 9×57 asm port, a wider wNAF window (7 is slower; 6 is within ±0.2%, so 5 stays); NEON was ruled out by throughput probes.
    - **Decided** (user, 2026-12-09): the weight may rest on assembly-only speed, measured against libsecp256k1 as built by default (x86-64 assembly on x86-64; portable C on ARM64, where upstream has no assembly).
    - Results from more machines are being collected with `bk/bench.sh`.
- **Q8. Unknown SHRINCS version byte (49-byte key):** passes, as an upgrade hook.
- **Q9. Hashing for the new curves** (see `bip-bk-schnorr.md` Rationale):
  - challenge and nonce both use `hash_to_scalar`: L bytes of RFC 9380 `expand_message_xmd`/SHA-256, top bit masked, reduced mod n;
  - **reduce, not grind** (user, 2026-12-09): the bias is 2^-190 (bk383) / 2^-255 (bk511), and a grinding retry branch could never be tested;
  - **SHA-256 only** (user, 2026-12-09): this accepts a 2^128 collision bound, the same as the sighash, txid, and Merkle roots.

**Q10. Validation cost.** Applies to all new checks. Starting points, to be revised by benchmarks:

| Check | Cost per check | Free |
|---|---|---|
| bk383 | **147** (decided 2026-12-10; ceiling) | — |
| bk511 | **195** (decided 2026-12-10; ceiling) | — |
| SHRINCS | 500 | — |
| secp256k1 (unchanged) | 50 | — |

- **Decided (user, 2026-12-10): 147 / 195, each at its n-of-n ceiling.** Measured worst cases (libbkcurves CI, 2026-12-10): bk383 2.76× portable C (138), bk511 3.89× assembly (194.7), both on Neoverse-N2 with gcc. Table in `bip-bk-tapscript.md` (Validation weight).
- bk signatures (≤ 129 B) can be copied with `OP_DUP`, so the weight alone must cover verification time. SHRINCS signatures cannot be copied (element rule), so their bytes bound the time and 500 only has to stay under 551.
- The high EC costs bound worst-case block validation time.
- **"1 free" is not literal.** BIP342 makes the first secp256k1 check free by adding 50 to every input's budget (50 + witness size), not by exempting the first check. Before the existing tapscript budget, every new check is charged.
  - **Goal (TODO):** a cost per check that never exhausts n-of-n multisig and is fair according to benchmarks.
  - An n-of-n bk511 script adds exactly 195 budget bytes per key with SIGHASH_DEFAULT (128-byte signature, 1-byte length, 66-byte push and opcode). So 195 is the ceiling, with no margin; the user floated 195.
  - bk383 adds exactly 147 per key (96-byte signature, 1-byte length, 50-byte push and opcode), matching its weight of 147; SHRINCS adds ≥ 602, so 500 never runs out for version-0x00 keys.
  - This covers distinct keys only. Key reuse through `OP_DUP` can exhaust the bk budgets; BIP342's 50 was sized to survive even reuse.

**Still open:**
- **Q5. Curve comparison — done 2026-12-09.** Finney-512 is Roasbeef's secp512k1 (2^512−314258493, b=7; finneycurves `docs/raw/2026-12-05-p512-check.gp`). The 384-bit landscape (Finney-384, yelhousni, callebtc) is in `bip-bk-curves.md`; yelhousni states our rule at k=384 (not recomputed). decaf448 is covered by the Ed448 bullet (cofactor 4 → decaf wrapper).
- **Q6. Sighash and SHRINCS binding — decided 2026-12-09:**
  - Message = BIP342 common signature message, with `key_version` = 0x01 for bk383, 0x02 for bk511, 0x03 for SHRINCS (parameter-set version 0x00); secp256k1 stays 0x00.
  - SHRINCS `ctx` = a short fixed ASCII string (draft: `bitcoin/tapscript`).
  - Hash type follows BIP342: no trailing byte means SIGHASH_DEFAULT; an explicit trailing byte must be non-zero. Lengths: bk383 96/97, bk511 128/129, SHRINCS *S*/*S*+1, where the indicator byte fixes *S*.
  - Empty, invalid, and unknown-version handling, and OP_CODESEPARATOR, all as BIP342. An unknown SHRINCS version is still charged against the budget.
- **Q11. Is the 49-byte SHRINCS key worth its byte? (open; user, 2026-12-10: leave open in the drafts and the Delving post)** It fails closed only for keys in their 49-byte form. A raw 48-byte SHRINCS key misused in `OP_CHECKSIG` is still read as bk383. Options: (a) bare 48 + typed descriptors; (b) keep 49; (c) move an EC length instead. Recorded in both BIPs.
- **Q7. Staging — decided (user, 2026-12-10):** three activations (see the top): P2MR with `OP_CHECKSHRINCS` as one deployment, bk keys, and `OP_TRIPWIRE`. Each BIP's deployment is TBD.
  - The 49-byte `OP_CHECKSIG` failure lives in the SHRINCS-opcode BIP, so it is in force whenever SHRINCS keys exist, whichever BIP deploys first.

## 6. Steps

1. ~~Fork~~ done: `rbitcoin-org/bips`, branch `rbtc/pq-outline`, `upstream` = bitcoin/bips.
2. **Deep review notes** (`rbtc/review/`):
   - ~~CHECKSIGMUX pinned `b94dcc30`~~ and ~~Delving 3338 posts 21–93~~: done (§7);
   - Tripwire mailing-list post; Delving 3288 and 3454; Finney curves.
3. **Decide A vs B, then Q1–Q10.**
4. **Draft BIPs** (Design B shape):
   - **(i)** curves: `bip-bk-curves.md` and Schnorr: `bip-bk-schnorr.md` (drafted; reference implementation and vectors in `bk/`);
   - **(ii)** tapscript key types 48/64: `bip-bk-tapscript.md` (drafted);
   - **(iii)** `OP_CHECKSHRINCS*` + element rule + 49-byte `OP_CHECKSIG` failure: `bip-checkshrincs.md` (drafted; opcodes 0xd2–0xd4, chosen to avoid #2360's 0xd0/0xd1 in c2);
   - **(iv)** `OP_TRIPWIRE` (0xd5): `bip-tripwire.md` (drafted, user 2026-12-10). Opt-in, per key length (32, 48, 49, 64). Wuille's trigger, made a script-path spend of the leaf `<NUMS_L> OP_CHECKSIG` (`OP_CHECKSHRINCS` for 49), from any P2TR output or, while P2MR is active, any P2MR output, so detection needs no script execution and does not depend on P2MR. A trip takes effect from the next block. A tripped key becomes a 2-byte key, which never verifies: `OP_CHECKSHRINCS*` already treat 2-byte keys so (activation 1), and with the tripwire `OP_CHECKSIG*` do too. A key path spend never trips and is never blocked. The two opcode families accept disjoint key lengths, except the 2-byte key.
   - P2MR = BIP 360 as is.
5. **Reference implementations** (user, 2026-12-10: both):
   - a Bitcoin Core branch with libbkcurves vendored, for reviewers;
   - rbitcoin, for our node (consensus code: the user approves the change);
   - script-level vectors shared by both and cross-checked.

   Order (user, 2026-12-10): settle the weights (Q10) first, then the implementations.

   **Status (2026-12-10):** each activation is a stacked branch of
   [`rbitcoin-org/bitcoin`](https://github.com/rbitcoin-org/bitcoin), each built and tested on its own:
   - [`p2mr-checkshrincs`](https://github.com/rbitcoin-org/bitcoin/tree/p2mr-checkshrincs), on bitcoin-hashcover/bitcoin's master:
     PortlandHodl's SHRINCS verifier and base P2MR commit, picked from their `26-12-08-p2mr-shrincs-p521`
     branch, with P2MR brought to BIP 360 0.13 (0xc0 leaves run at every depth); `OP_CHECKSHRINCS*`,
     the 49-byte `OP_CHECKSIG` failure, 2-byte keys, and the element rule, all under the buried
     deployment `p2mr`;
   - [`bk-tapscript`](https://github.com/rbitcoin-org/bitcoin/tree/bk-tapscript):
     libbkcurves vendored as a subtree; bk383 and bk511 keys in tapscript (deployment `bkcurves`, bit 3);
   - [`tripwire`](https://github.com/rbitcoin-org/bitcoin/tree/tripwire):
     `OP_TRIPWIRE` and trips (deployment `tripwire`, bit 4);
   - every deployment is always active on regtest and inactive elsewhere;
   - shared vectors: `src/test/data/pq_script_assets.json` (`script_assets_test` form) on each branch,
     from its `feature_*.py --dumpassets`; each entry names the deployments it requires.
   - P2MR limits (user, 2026-12-10): a P2MR leaf has exactly a Taproot script path's consensus limits,
     because BIP 360 runs 0xc0 as tapscript unchanged. The vectors check a 521-byte initial element, 1001
     initial elements, and Merkle paths of 128 and 129 nodes. In the Core branch only, P2MR spends
     also take P2TR's relay checks (no annex, 80-byte items), so bk and SHRINCS spends are nonstandard
     there as under P2TR; we still take no policy position.
   - rbitcoin: stacked branches [`consensus/pq-1-p2mr-checkshrincs`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-1-p2mr-checkshrincs) (P2MR and `OP_CHECKSHRINCS`),
     [`consensus/pq-2-bk-tapscript`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-2-bk-tapscript) (bk keys) and [`consensus/pq-3-tripwire`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-3-tripwire)
     (`OP_TRIPWIRE`; PRs not opened yet), each regtest only (its mempool enforces the drafts everywhere). Each runs its
     tier's shared vectors, also through its `bcs-harness`. bk verification is libbkcurves at the same
     commit, as C in a `-sys`-style crate, as libsecp256k1 is (user, 2026-12-10).
   - Not done: activation by version bits in rbitcoin (the drafts are fixed per network; following
     `-vbparams` waits on rbitcoin's deployment-state work).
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
