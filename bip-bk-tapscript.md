```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: bk383 and bk511 Public Keys in Tapscript
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 341, 342, bk-curves, bk-schnorr
```

## Abstract

This document gives meaning to two public key lengths that BIP342 tapscript (leaf version 0xc0) currently treats as unknown key types:
- 48-byte keys become bk383 Schnorr keys;
- 64-byte keys become bk511 Schnorr keys.

`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD` verify signatures for these keys, and each check is charged a key-type-specific validation weight.

No new opcodes, leaf versions, or output types are introduced. The rules apply wherever tapscript runs: P2TR (BIP341) script paths and P2MR (BIP360) leaves.

## Motivation

The bk383 and bk511 curves (bip-bk-curves) give a larger security margin against discrete logarithm attacks on secp256k1 than secp256k1 itself, with secp256k1's structure and implementation techniques.

BIP342 anticipated exactly this upgrade. A public key that is neither empty nor 32 bytes is "of an *unknown public key type*", and "Unknown public key types allow adding new signature validation rules through softforks." Using that hook means:
- every existing tapscript tool, descriptor, and wallet code path keeps working;
- the new keys compose with secp256k1 and other signatures in ordinary scripts. For example, `<k1> OP_CHECKSIGVERIFY <bk511> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS` requires all three;
- the new keys are usable in Taproot and in P2MR without a second deployment.

## Specification

The rules below replace BIP342's *Rules for signature opcodes* for public keys of 48 and 64 bytes in leaf version 0xc0. All other BIP342 rules, including those for 0-byte, 32-byte, and other-length keys, are unchanged.

### Key types

| Public key size | Key type | key_version | Signature sizes (without / with hash_type) | Validation weight per check |
|---|---|---|---|---|
| 48 bytes | bk383 | 0x01 | 96 / 97 | 147 |
| 64 bytes | bk511 | 0x02 | 128 / 129 | 195 |

### Signature opcodes

When `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, or `OP_CHECKSIGADD` executes with a public key *pk* of 48 or 64 bytes and a signature *sig*, this section replaces only BIP342's handling of the key: its validation, the signature message, and the weight charged. Each opcode's stack handling is BIP342's, unchanged. A check that BIP342 would treat as failed, as for an empty signature, makes `OP_CHECKSIG` push an empty vector, makes `OP_CHECKSIGADD` push *n* unchanged, and makes `OP_CHECKSIGVERIFY` fail. A check that succeeds makes `OP_CHECKSIG` push 1, makes `OP_CHECKSIGADD` push *n* + 1, and makes `OP_CHECKSIGVERIFY` push nothing.

1. If *sig* is the empty vector, the check fails as BIP342's does for an empty signature. No validation weight is charged.
2. Otherwise:
   1. Decrement the validation weight budget by the key type's weight from the table. If the budget falls below zero, the script MUST fail.
   2. Let *L* be the curve's encoding length (48 or 64). If *len(sig)* = 2*L*, let *hash_type* = 0x00 and *sig'* = *sig*. If *len(sig)* = 2*L* + 1, let *hash_type* = *sig*[2*L*] and *sig'* = *sig*[0:2*L*]; if *hash_type* = 0x00, the script MUST fail. Any other length MUST fail.
   3. Compute the signature message *msg* as in BIP342: *hash<sub>TapSighash</sub>*(0x00 || *SigMsg(hash_type, 1)* || *ext*). In *ext*, set *key_version* to the key type's value from the table. If *hash_type* is invalid under BIP341, the script MUST fail.
   4. Verify *sig'* over *msg* under *pk* with the bk-schnorr verification algorithm for the key's curve. If verification fails, including because *pk* does not decode to a point, the script MUST fail.
   5. The check succeeds.

**Invalid encodings with an empty signature.** A 48- or 64-byte public key that does not decode to a point does not fail the script when the signature is empty. This matches BIP342's 32-byte keys, which are only parsed when a signature is checked.

### Validation weight

The weights meet two goals:
1. The worst-case block validation time must not rise beyond today's. A check's weight must therefore be at least 50 times its verification time relative to a BIP340 check.
2. An *n*-of-*n* script of a single key type must never exhaust its input's budget.

For (2), each additional bk511 check with a SIGHASH_DEFAULT signature adds exactly 195 bytes to the witness: the 128-byte signature, its 1-byte length, and the 66-byte key push and opcode in the script. For bk383 the figure is 147: a 96-byte signature, its length byte, and a 50-byte key push and opcode. Each weight is set at its ceiling, the most that (2) allows.

For (1), single-core key parsing plus verification in libbkcurves (portable C for both curves, no assembly) was benchmarked against libsecp256k1 as Bitcoin Core builds it (x86-64 assembly on x86-64, portable C on ARM64). Ratios span three GitHub Actions runs of the libbkcurves benchmark:

| CPU (compiler) | bk383 | bk511 |
|---|---|---|
| Intel Xeon 6975P-C (gcc 13) | 2.06× | 3.66× |
| AMD EPYC 9V74 (gcc 13) | 2.08× | 3.82–3.83× |
| AMD EPYC 7763 (gcc 13) | 2.08× | 3.79× |
| Arm Neoverse-V3 (gcc 13, clang 18) | 2.16–2.19× | 3.63–3.77× |
| Arm Neoverse-N2 (gcc 13, clang 18) | 2.19–2.21× | 3.81–3.89× |
| Apple M1, virtual (Apple clang 21) | 2.24–2.39× | 3.58–3.83× |
| Weight / 50 | 2.94× | 3.90× |

With gcc and clang on 64-bit machines, which have a native 128-bit integer type, bk383 stays at least 18% under its weight, and bk511 stays under its weight, with the least room on Neoverse-N2 with clang (3.89×).

Builds without a native 128-bit type take the same fallbacks as libsecp256k1, and there bk511 costs more than its weight:
- 64-bit MSVC uses a 128-bit struct emulation: 4.25–4.40× (bk383 2.27–2.28×). A block of n-of-n bk511 checks takes up to about 13% longer to validate than today's worst case.
- 32-bit targets use 64-bit arithmetic: 5.36–5.44× (bk383 2.41–2.56×), measured on x86-64 with that arithmetic forced in both libraries; no 32-bit CPU was measured. Such a block takes about 40% longer.

Bitcoin Core's Windows releases are built with mingw-w64 gcc, which has the native type; its 32-bit ARM releases take the second fallback.

Goal (2) covers scripts with a distinct key per check. A script that reuses one key for many checks (for example, through `OP_DUP`) adds only the signature and a couple of opcodes per check, and can exhaust the budget. BIP342 instead sized 50 below a lone 64-byte signature, so that even key reuse never exhausts the budget. These weights cannot do that without undercharging verification.

## Rationale

**Why reuse `OP_CHECKSIG` rather than new opcodes.**
- Key-length dispatch is the upgrade path BIP342 defined, and existing interpreters already route unknown lengths to a single branch.
- New opcodes would force every script template, miniscript fragment, and descriptor to fork by curve. Reusing the opcodes lets a 2-of-3 mix secp256k1, bk383, and bk511 keys with `OP_CHECKSIGADD` unchanged.
- The confusion that new opcodes avoid elsewhere (ECDSA versus Schnorr under one opcode) does not arise. The signature scheme is Schnorr in every case, and the key length fixes the curve.

**Why a distinct *key_version* per key type.** BIP342 commits to *key_version* "for future extensions that define unknown public key types, making sure signatures can't be moved from one key type to another." A distinct value guarantees that the message a bk383 key signs differs from the message a secp256k1 or bk511 key signs on the same transaction, so a signature for one type can never be replayed as another type's.

**Why weights above 50.**
- With gcc and clang on 64-bit machines, verification on bk383 and bk511 measures 2.06–2.39× and 3.58–3.89× the cost of BIP340 verification (see Validation weight).
- Charging BIP342's flat 50 would let a block filled with these checks take several times longer to validate than the worst case today.
- Today a check with one of these keys is charged BIP342's 50, as an unknown key type. Raising that charge only tightens, so any weight of 50 or more is soft-fork compatible.

**Why 33-byte secp256k1 keys are not added.** It would be a second encoding of an existing key type for no functional gain.

**SHRINCS keys are also 48 bytes.** [bip-checkshrincs](bip-checkshrincs.md) keys are bare 48-byte SHRINCS keys, checked only by `OP_CHECKSHRINCS*`, which this document does not change. A SHRINCS key pushed with `OP_CHECKSIG*` is read as a bk383 key. It decodes as a point about half the time, and is then forgeable by anyone able to compute bk383 discrete logarithms. Without this document the same mistake is worse: the key is an unknown key type, which any non-empty signature satisfies. Consensus cannot tell such bytes apart from a bk383 key, so wallets and descriptors must keep SHRINCS keys with `OP_CHECKSHRINCS*`. Separating the lengths in consensus, for example with 49-byte bk383 keys, would close the gap at one byte per bk383 key and give up the spare-bit encoding's point; this draft does not.

**Taproot.** In a P2TR output these keys add security only if the key path is also secure. Today the key path is secp256k1, and the output key cannot be larger than 32 bytes. Script-path keys still matter in P2TR:
- they can be pre-positioned before a hypothetical future soft fork disables key-path spending;
- policies can require both curves.

P2MR has no key path, so the leaves carry the whole security.

## Backward compatibility

- **Soft fork.** Tapscripts that check signatures against 48- or 64-byte keys are currently valid for any non-empty signature. After activation they require valid bk signatures.
- **Policy.** Spending such outputs is already discouraged by `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE` in Bitcoin Core relay policy.
- **Relay limits.** Bitcoin Core's relay policy also limits tapscript witness stack items to 80 bytes (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`). bk signatures exceed that, so they will not relay through such nodes until it changes. That is a relay concern, not a consensus one.

## Deployment

TBD. This document activates on its own, after or without bip-checkshrincs and BIP360. In the reference implementation, the deployment `bkcurves` is an activation height until it has a deployment: genesis on regtest and unset elsewhere. `-testactivationheight=bkcurves@<height>` sets it.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/rbitcoin-org/bitcoin/blob/32720f5581621063bc8b1f89828cf5450df41742/src/test/data/pq_script_assets.json) in the reference implementation holds script-level vectors in the form of Bitcoin Core's `script_assets_test` (see bip-checkshrincs). Entries whose comment starts with `bk/` cover, for each curve: explicit `SIGHASH_ALL`, hash type 0x00, signatures over `key_version` 0 and over the other curve's, an altered *s*, lengths 2L − 1 and 2L + 2, empty signatures with `OP_CHECKSIG` and `OP_CHECKSIGADD`, `OP_CHECKSIGVERIFY` with a valid signature (it pushes nothing) and with an empty one (it fails), a key that is not a point, n-of-n at the weight ceiling, key reuse that exhausts the budget, budgets of exactly 0 and −1, and the deployment inactive. Entries starting with `p2mr/` include bk383 keys in P2MR leaves.

## Reference implementation

The `bk-tapscript` branch of [rbitcoin-org/bitcoin](https://github.com/rbitcoin-org/bitcoin/tree/bk-tapscript), at commit [`32720f5581`](https://github.com/rbitcoin-org/bitcoin/commit/32720f5581621063bc8b1f89828cf5450df41742), on top of bip-checkshrincs's reference implementation. It vendors libbkcurves.

A second implementation, on the [`consensus/pq-2-bk-tapscript`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-2-bk-tapscript) branch of rbitcoin, uses libbkcurves at the same commit and passes the same vectors.

## Acknowledgements

fractalencrypt independently reviewed the curves, their selection rule, bip-bk-schnorr and bip-bk-tapscript, and their corrections improved all three documents.

## Copyright

This document is licensed under the 2-clause BSD license.
