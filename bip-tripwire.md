```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: OP_TRIPWIRE: Opt-in Disabling of Broken Key Types in Tapscript
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 341, 342
```

## Abstract

This document adds `OP_TRIPWIRE` to BIP342 tapscript (leaf version 0xc0), in P2TR script paths and, where BIP360 is active, P2MR leaves alike. It redefines `OP_SUCCESS213`.

Each tapscript key length has a *tripwire*: the tapscript leaf `<K> OP_CHECKSIG`, where *K* is a nothing-up-my-sleeve (NUMS) key fixed by consensus. Only someone who can sign for *K* can spend that leaf, so a spend of it, in any script tree, is a public proof that the key type is broken. It *trips* that length from the next block on. The lengths are 32 (BIP340 secp256k1), 48 (bk383), 64 (bk511) and 49 (SHRINCS).

`OP_TRIPWIRE` looks at the length of the element on top of the stack, normally a public key. If that length has tripped, it replaces the key with the 2-byte *dead key* `0xdead`. In tapscript, a 2-byte key never verifies: with an empty signature the check fails as usual, and with any other the script fails. `<key> OP_TRIPWIRE OP_CHECKSIG` is therefore a key that stops working once its key type is shown to be broken.

Using it is opt-in, key by key. Scripts without `OP_TRIPWIRE` are unaffected.

## Motivation

The cryptography-upgrade design discussed on Delving Bitcoin ([topic 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)) adds a Tripwire: a NUMS point whose spend disables the elliptic-curve leaf version of the new output type. It was proposed by Pieter Wuille ([bitcoindev, 2026-06-25](https://groups.google.com/g/bitcoindev/c/aWYtPLVPZ3U)) after an idea of Tadge Dryja:

> Whenever a transaction is mined whose input contains a successful "\<NUMS\> OP_CHECKSIG", EC opcodes/paths are disabled within the new output type, as of the next block.

Its purpose is not security: only a benign breaker would reveal a break. It makes the expectation that a broken scheme will be turned off explicit in the consensus rules. Then disabling the scheme later is not a surprise confiscation.

The discussion's main objection is that the Tripwire is mandatory. Holders who prefer to keep secp256k1-only paths, accepting the risk, cannot use the new output type without it ([posts 117, 384, 644](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)).

This document keeps the trigger and makes the effect a script-level choice:
- each key in each script opts in or not;
- each key type trips separately, so a break of one curve leaves the others working;
- SHRINCS, a different kind of scheme, has a tripwire of its own;
- a tripped key takes an empty signature, like a missing one, so thresholds degrade instead of locking funds. For example, `<k1> OP_TRIPWIRE OP_CHECKSIG <s> OP_CHECKSHRINCSADD 1 OP_NUMEQUAL` keeps working through the SHRINCS key after secp256k1 trips.

## Specification

### Opcode

| Name | Value | Redefines |
|---|---|---|
| `OP_TRIPWIRE` | 0xd5 (213) | `OP_SUCCESS213` |

The value is provisional. Like the bip-checkshrincs opcodes, it avoids every `OP_SUCCESSx` value used by BIPs merged in bitcoin/bips and by open bitcoin/bips pull requests as of 2026-12-10, in any leaf version. It is the next value after them.

### Tripwire keys and scripts

For each tripwire length *L* the network has a tripwire key *K<sub>L</sub>* and a tripwire script *S<sub>L</sub>*:

| L | Key type | *S<sub>L</sub>* | Requires |
|---|---|---|---|
| 32 | BIP340 x-only secp256k1 | `<K32> OP_CHECKSIG` | — |
| 48 | bk383 (bip-bk-tapscript) | `<K48> OP_CHECKSIG` | bip-bk-tapscript |
| 64 | bk511 (bip-bk-tapscript) | `<K64> OP_CHECKSIG` | bip-bk-tapscript |
| 49 | SHRINCS (bip-checkshrincs) | `<K49> OP_CHECKSHRINCS` | bip-checkshrincs |

*S<sub>L</sub>* is a tapscript leaf (leaf version 0xc0). Anyone can put it in a script tree: a P2TR output with any internal key, or a P2MR output, and beside any other leaves.

On every network except regtest, the keys are NUMS keys. *D* is `"BIP-Tripwire/"` followed by the key type's name. For *i* = 0, 1, 2, …, take *c* = `expand_message_xmd(bytes([i]), D, L)` (RFC 9380 with SHA-256, as in bip-bk-schnorr). For bk383 and bk511, clear the top bit of *c*, which selects the even *y*. The key is the first *c* that is a valid key encoding.

| L | *D* | *i* | *K<sub>L</sub>* |
|---|---|---|---|
| 32 | `BIP-Tripwire/secp256k1` | 1 | `9a061feaca9b4b871d057ab0faa9498036410edcc9716436aaf126748476c1e0` |
| 48 | `BIP-Tripwire/bk383` | 0 | `5d5827a4f42bd7fd0c751fcadad2eb7450064f4085e25e0f24ab9b60ab05b6199c751ccaaa95c3002c2f49b276cfe6de` |
| 64 | `BIP-Tripwire/bk511` | 4 | `7d7e6780a3683204a4ae1c857c93c4723426e7ec5d0433eff498c56e2fc78f0d325f4c2acb0578d2c55624f1ab1562b6616114fb16e3ca745e566ea061b641cd` |
| 49 | `BIP-Tripwire/SHRINCS` | — | `00302bb808785e6f2338075ebb3f793a626017e5dfe11e3c22c8320d65b7de3ae48858e0954222bf9decaf16767feb37d0` |

The SHRINCS key is version byte 0x00 followed by `expand_message_xmd(0x00, D, 48)`. A SHRINCS public key commits to hash trees that nobody computed, so nobody can sign for it without breaking SHA-256.

On regtest, the keys have known secrets so that software can test a trip. Each secret comes from `expand_message_xmd(0x00, "BIP-Tripwire/regtest/" ‖ name, ·)`. For a curve that is size + 16 bytes reduced to [1, n − 1]. For SHRINCS it is the 48-byte key generation seed, with FXMSS structure `0x0004`.

| L | secret / seed | *K<sub>L</sub>* |
|---|---|---|
| 32 | `36d7f79a007372fc10c1bf4eaa4d1fd4bc1c236c51639a42791245f1477a5f46` | `5fd158775c70d081ac7712dce6941e860ca29724bf8cc24a44ecd7fe820f72de` |
| 48 | `4abec25a42b8bc7f0bb65083da661e2a3a2c918d0aaae94ddc9ce576a279d63d734b38e791995dc849dcb8bfaf744c55` | `ef44268191054c8dcf1cd2ac00d9e4bae7be2938f890d96b8ed95c939cd9b683aabbd546d457221df4de0956dff328f5` |
| 64 | `5495c6d38698c4cf30ad17b292a6a7fa33b809da677b5a6f7d3d4ab5108f387437d625e1d7308f2a0f62badb095348eb52dc7ca94264b8a52b0f52bb848f4675` | `1add6d5a73bad5bbaaf8eeebb81aa495e8e4820ee994fa877a395b4133545e50df2d771c654f30932061d01abbef739b9ce8a4374b5a889279d69e825c9e1d72` |
| 49 | `c2d6f43aee7bf561c0f04f96c636e1d10afb4800d3a0883519b6568ccbb3168df1aef3238f16f51b649e61222864501f` | `00f1aef3238f16f51b649e61222864501f094c636e1ed3f7b8e072a063ca562eff63732f3aa4689c27affc655c93900cae` |

### Tripping

A block *trips* length *L* if this deployment and the deployment in the "Requires" column for *L* are active for that block, and one of its transactions has an input that spends the leaf *S<sub>L</sub>*. An input spends a leaf *S* when:
- the output it spends is a P2TR output (witness version 1, 32-byte program), or a P2MR output (witness version 2, 32-byte program) while BIP360 is active; and
- its witness, after removing an annex as BIP341 does, has at least two elements, the last of which (the control block) has leaf version 0xc0 (its first byte, with the lowest bit cleared, is 0xc0), and the one before it is *S*.

The block is valid, so *S<sub>L</sub>* ran and a signature under *K<sub>L</sub>* verified. Before the "Requires" deployment is active, the key is an unknown public key type that accepts any signature, so a spend proves nothing and does not trip. A key-path spend reveals no leaf and trips nothing, even if the output's tree contains *S<sub>L</sub>*. Neither does any other leaf that checks *K<sub>L</sub>*.

Length *L* is *tripped* for a block *B* if an ancestor of *B* (not *B* itself) tripped *L*. A trip therefore takes effect from the next block. It lasts for every descendant of that block. A reorganization that removes the block removes the trip.

The trip is decided from the spent outputs' types and the witnesses. It does not depend on executing scripts, so it is the same for nodes that skip script validation for old blocks.

### Opcode semantics

These rules apply in leaf version 0xc0 wherever it runs: P2TR script paths (BIP341, BIP342) and P2MR leaves (BIP360). Once this deployment is active:

- **`OP_TRIPWIRE`** fails if the stack is empty. Let *L* be the size of the top element. If *L* is 32, 48, 49 or 64 and *L* is tripped for the block being validated, the top element is replaced by the two bytes `0xde 0xad`. Otherwise the stack is unchanged. Nothing else is read; in particular the element need not be a valid key. It is no longer an `OP_SUCCESSx` in BIP342's scan.
- **2-byte keys.** When `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD` executes with a 2-byte public key, the key never verifies. This replaces BIP342's unknown-key-type rule for that length:
  - if the signature is empty, the opcode does what BIP342 specifies for an empty signature: `OP_CHECKSIG` pushes an empty vector, `OP_CHECKSIGADD` pushes *n* unchanged, and `OP_CHECKSIGVERIFY` fails;
  - otherwise the script MUST fail.

  The rule applies to any 2-byte key, not only `0xdead`, whether or not the script contains `OP_TRIPWIRE`. An empty signature spends no validation weight, as in BIP342. bip-checkshrincs gives `OP_CHECKSHRINCS*` the same rule for 2-byte keys.

## Rationale

- **Opt-in.** A tripwire is part of the script the owner commits to. Nothing that does not use `OP_TRIPWIRE` changes when a length trips, so the Tripwire cannot confiscate anyone who did not ask for it. Whether a future soft fork disables a key type outright is a separate question. Holders who opted in have already said they expect it.
- **By key length.** Each key type has its own length in tapscript, and bip-checkshrincs keeps the two opcode families' accepted lengths disjoint. So a length names a scheme exactly, and the opcode needs nothing but the key in front of it. `OP_TRIPWIRE` reads only the length, so it costs no curve arithmetic.
- **A dead key, not a failing opcode.** If `OP_TRIPWIRE` or the check failed the script, every leaf holding a tripped key would become unspendable, even one with a working alternative in the same leaf. A key that never verifies behaves like a key whose holder did not sign: the spender gives an empty signature, and `OP_CHECKSIGADD` thresholds and `OP_IF` branches stay usable. A non-empty signature fails the script, as BIP342 does for any signature that does not verify.
- **2-byte keys in every script.** Today a 2-byte key is an unknown key type: an empty signature fails the check and any other succeeds. The rule keeps the first and makes the second fail the script, so it only tightens and is a soft fork. Applying it to every tapscript keeps the meaning of a signature check independent of what else the script contains, so implementations need no per-script state. It gives up 2-byte keys as a future key type; no proposal uses that length, and a key type that short could not be secure.
- **P2TR as well as P2MR.** Both run leaf version 0xc0, and a tapscript means the same in either. In P2TR the key path stays secp256k1 whatever a script path does, but a script path can still hold bk383, bk511 or SHRINCS keys behind `OP_TRIPWIRE`. One rule for both keeps a single tapscript.
- **Why the trigger is a leaf.** Wuille's wording is "a successful `<NUMS> OP_CHECKSIG`" in a mined input. Detecting that in arbitrary scripts would require executing them. Nodes that skip script validation below an assumed-valid block would then miss a trip, and their chain state would diverge. A script-path spend whose leaf is exactly `<NUMS> OP_CHECKSIG` *is* such a successful check, and it can be recognised from the spent output's type and the witness alone. The leaf may sit anywhere in any P2TR or P2MR tree, and anyone can create outputs that hold it, as many as they like.
- **Not the key path.** A P2TR output key is a secp256k1 point. If a key-path spend of an output holding *S<sub>48</sub>* tripped 48, a secp256k1 break would also trip bk383, bk511 and SHRINCS, the key types meant to outlast it. Only a signature under *K<sub>L</sub>* trips *L*.
- **Independent of P2MR.** Trips and `OP_TRIPWIRE` work in P2TR, so this deployment does not need BIP360. Each length becomes trippable once its key type is verified: 32 with this deployment, 49 with bip-checkshrincs, 48 and 64 with bip-bk-tapscript.
- **Next block.** As in the original proposal. A block's own transactions are validated against the state before it, so a block cannot both trip a length and depend on it.
- **Tripping is not monotone.** After a trip, `OP_TRIPWIRE 0xdead OP_EQUAL` with a 32-byte element on the stack becomes satisfiable. That is allowed: these scripts were `OP_SUCCESS` scripts, and the rule is fixed by this document. Software must re-check unconfirmed transactions that contain `OP_TRIPWIRE` whenever the set of tripped lengths changes, in either direction (a trip, or a reorganization that undoes one).
- **SHRINCS too.** SHRINCS rests on SHA-256 alone. A SHRINCS forgery under the NUMS key would show the scheme, or its parameters, are broken. That case deserves the same signal as a curve break.
- **Regtest keys.** No one can test a NUMS trip. Regtest is a test network, so its keys have published secrets.

## Backward compatibility

- **Soft fork.** Scripts containing `OP_SUCCESS213` are currently valid unconditionally. After activation they follow these rules. A signature check with a 2-byte key that succeeds today, with a non-empty signature, fails after activation; one with an empty signature behaves as before.
- **Policy.** Bitcoin Core discourages `OP_SUCCESSx` and unknown public key types today, so unconfirmed spends that use `OP_TRIPWIRE` or 2-byte keys are not relayed until it changes.

## Deployment

TBD. In the reference implementation, the deployment `tripwire` (version bit 4) is always active on regtest and never active elsewhere.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/rbitcoin-org/bitcoin/blob/cbbff07e0d5570ba1fae2c357bcd53613237d887/src/test/data/pq_script_assets.json) holds entries whose comment starts with `tripwire/`. They cover:
- `OP_TRIPWIRE` on each length, tripped and not, with a valid signature and with an empty one;
- an empty stack;
- 2-byte keys in `OP_CHECKSIG*`, with and without `OP_TRIPWIRE`, and in `OP_CHECKSHRINCS*` after `OP_TRIPWIRE` (bip-checkshrincs's entries cover them without), with an empty signature, an arbitrary one and a valid one by another key;
- a 1-of-2 threshold that still spends through its SHRINCS key after its secp256k1 key trips;
- each of these in P2TR script paths (`tripwire/p2tr:`) as well as P2MR leaves (`tripwire/p2mr:`).

Tripped lengths appear among an entry's flags as `TRIPPED32`, `TRIPPED48`, `TRIPPED49` and `TRIPPED64`. They are chain state rather than rules, so the subset and superset checks of `script_assets_test` keep them fixed.

The functional test `feature_tripwire.py` trips each length on regtest by spending its leaf beside another leaf, 32 and 48 in P2TR outputs and 49 and 64 in P2MR outputs. It checks that a key-path spend of an output holding *S<sub>32</sub>*, and another leaf that checks *K<sub>32</sub>*, trip nothing; that a trip starts at the next block, survives a restart and is undone by a reorganization.

## Reference implementation

The `tripwire` branch of [rbitcoin-org/bitcoin](https://github.com/rbitcoin-org/bitcoin/tree/tripwire), at commit [`cbbff07e0d`](https://github.com/rbitcoin-org/bitcoin/commit/cbbff07e0d5570ba1fae2c357bcd53613237d887), on top of the reference implementations of bip-checkshrincs and bip-bk-tapscript.

A second implementation, on the [`consensus/pq-3-tripwire`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-3-tripwire) branch of rbitcoin, passes the same vectors. It keeps trips as one record per tripping block, holding the block's hash, and derives each block's tripped lengths from its ancestors' records.

## Copyright

This document is licensed under the 2-clause BSD license.
