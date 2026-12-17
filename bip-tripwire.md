```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: OP_TRIPSIG and OP_TRIPSHRINCS: Opt-in Disabling of Broken Key Types in Tapscript
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 341, 342
```

## Abstract

This document adds `OP_TRIPSIG` and `OP_TRIPSHRINCS` to BIP342 tapscript (leaf version 0xc0), in P2TR script paths and, where BIP360 is active, P2MR leaves alike. They redefine `OP_SUCCESS213` and `OP_SUCCESS214`.

Each key type this document covers has a *tripwire*: a tapscript leaf `<K> OP_CHECKSIG` (`<K> OP_CHECKSHRINCS` for SHRINCS), where *K* is a nothing-up-my-sleeve (NUMS) key fixed by consensus (regtest uses keys with known secrets instead). Once the key type is in force, only someone who can sign for *K* can spend that leaf, so a spend of it, in any script tree, is a public proof that the key type is broken. It *trips* that tripwire from the next block on. There are four tripwires: SIG32 (BIP340 secp256k1), SIG48 (bk383) and SIG64 (bk511) for the keys of `OP_CHECKSIG*`, and SHRINCS for the keys of `OP_CHECKSHRINCS*`.

Each signature opcode family has its own trip opcode. `OP_TRIPSIG` looks at the length of the element on top of the stack, normally a public key for `OP_CHECKSIG*`. If the SIG tripwire of that length has tripped, it replaces the key with the 2-byte *dead key* `0xdead`. `OP_TRIPSHRINCS` does the same for a SHRINCS key when SHRINCS has tripped. Each must be followed at once by a signature opcode of its family, so the key it leaves reaches nothing but a signature check. Once this deployment is active, a 2-byte key never verifies in tapscript: with an empty signature the check fails as usual, and with any non-empty signature the script fails. In `<key> OP_TRIPSIG OP_CHECKSIG` or `<key> OP_TRIPSHRINCS OP_CHECKSHRINCS`, the key therefore stops working once its key type is shown to be broken. This document calls such a key a key *behind a trip opcode*.

Using them is opt-in, key by key. A trip changes nothing in a script without either opcode. The one rule that reaches every tapscript is that a 2-byte key never verifies, and no key type uses that size.

## Motivation

Today a holder's only defence against a broken key type is to move their coins in time. That fails holders who cannot act when a break becomes public: an owner who has died and left the coins to young heirs, one who is incapacitated, a rarely touched cold-storage setup. It also sends every holder to the chain at once.

This document lets a script say, key by key, that a key must stop working once its key type is publicly shown to be broken. Until then the key works as usual, with its small signature. The proof this document acts on is a spend of the key type's tripwire. It disables the key from the next block on, with no further soft fork and nothing for the holder to do, and the script's other paths, such as a SHRINCS key, still spend. A wallet can sign with elliptic-curve keys every day and still leave its heirs a script that, if the curve is broken decades from now and its tripwire is spent, stops accepting the elliptic-curve keys and leaves them the SHRINCS path. A published attack trips nothing by itself: someone who can forge must spend a tripwire leaf, and a breaker who keeps the break secret never will.

The tripwire spend is not the only way to switch these keys off. A break can be evident, from a published attack or forgeries under other keys, long before anyone signs for the NUMS key. For every key behind a trip opcode, the script carries one byte, the trip opcode, that its holder added to ask that the key stop working once its key type is broken. Under this document alone, only a tripwire spend acts on that request. But the request does not depend on the NUMS spend ever reaching the chain, so a later soft fork can trip that key type's tripwire without waiting for the NUMS spend, and it is not controversial in the way disabling a key type for everyone would be. It reaches only holders who asked for it, in their own scripts, and leaves every other script alone.

The trigger is Pieter Wuille's Tripwire ([bitcoindev, 2026-06-25](https://groups.google.com/g/bitcoindev/c/aWYtPLVPZ3U)), suggested by Tadge Dryja:

> Whenever a transaction is mined whose input contains a successful "\<NUMS\> OP_CHECKSIG", EC opcodes/paths are disabled within the new output type, as of the next block.

The cryptography-upgrade design on Delving Bitcoin ([topic 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)) adopts it as a P-521 NUMS point whose spend disables the elliptic-curve leaf version of the new output type, for every holder. Its purpose differs from this document's. The design says the Tripwire "is not a security mechanism as it can only be triggered by a benign ECDLP breaker". Instead, "it is a game-theoretical mechanism to incentivize usage that makes future upgrades easy": it writes the expectation that a broken curve will be disabled into the consensus rules, so that disabling it later is not confiscation.

The main objection to that design is that its Tripwire is mandatory ([#36](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/36), [#37](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/37), [#117](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/117)). This document rejects a mandatory Tripwire for two reasons:
- Whether a weakened key type is still good enough depends on the coins' value, how long they are held and the holder's tolerance for risk. A key too weak for a large output may be fine for a small one. A mandatory Tripwire takes that choice away, and holders must accept it to use the new output type at all.
- It does not settle the question it was meant to settle. No rule can make holders add a SHRINCS path. Wallets that want the new output type but not the Tripwire will leave out the SHRINCS path, and their users will resist any trip, or any later disabling, that would strand their coins.

An opt-in tripwire avoids both problems. The only keys it disables, by a trip or by an early soft fork, are those whose holders asked for it, so neither confiscates anything. Holders who prefer plain secp256k1 keep it.

This document keeps the trigger and makes the effect a script-level choice:
- each key in each script opts in or not;
- each key type trips separately, so a break of one curve leaves the others working;
- SHRINCS, a different kind of scheme, has a tripwire and a trip opcode of its own;
- a tripped key is given an empty signature, as if its holder had not signed, so a threshold can still be met by the remaining keys instead of the whole leaf failing. For example, `<k1> OP_TRIPSIG OP_CHECKSIG <s> OP_TRIPSHRINCS OP_CHECKSHRINCSADD 1 OP_NUMEQUAL` keeps working through the SHRINCS key after secp256k1 trips.

Wallets can then serve different holders. A wallet for small amounts that guards its public keys well might offer a plain secp256k1 leaf and a plain SHRINCS leaf, and judge for itself when secp256k1 is no longer safe for it. A wallet for long-term storage might hold a single-key leaf for each of secp256k1, bk511 and SHRINCS, each key behind its trip opcode, plus one leaf with no trip opcodes that needs all three.

## Specification

### Opcodes

| Name | Value | Redefines |
|---|---|---|
| `OP_TRIPSIG` | 0xd5 (213) | `OP_SUCCESS213` |
| `OP_TRIPSHRINCS` | 0xd6 (214) | `OP_SUCCESS214` |

The values are provisional. Like the bip-checkshrincs opcodes, they avoid every `OP_SUCCESSx` value used by BIPs merged in bitcoin/bips and by open bitcoin/bips pull requests as of 2026-12-10, in any leaf version. They are the next values after them.

### Tripwire keys and scripts

For each tripwire *T* the network has a tripwire key *K<sub>T</sub>* and a tripwire script *S<sub>T</sub>*:

| T | Key type | Key size | *S<sub>T</sub>* | Trip opcode | Requires |
|---|---|---|---|---|---|
| SIG32 | BIP340 x-only secp256k1 | 32 | `<K_SIG32> OP_CHECKSIG` | `OP_TRIPSIG` | — |
| SIG48 | bk383 (bip-bk-tapscript) | 48 | `<K_SIG48> OP_CHECKSIG` | `OP_TRIPSIG` | bip-bk-tapscript |
| SIG64 | bk511 (bip-bk-tapscript) | 64 | `<K_SIG64> OP_CHECKSIG` | `OP_TRIPSIG` | bip-bk-tapscript |
| SHRINCS | SHRINCS (bip-checkshrincs) | 48 | `<K_SHRINCS> OP_CHECKSHRINCS` | `OP_TRIPSHRINCS` | bip-checkshrincs (deployed with BIP360) |

*S<sub>T</sub>* is a tapscript leaf (leaf version 0xc0). Anyone can put it in a script tree: a P2TR output with any internal key, or a P2MR output, and beside any other leaves.

On every network except regtest, the keys are NUMS keys. *D* is `"BIP-Tripwire/"` followed by the key type's name. For *i* = 0, 1, 2, …, take *c* = `expand_message_xmd(bytes([i]), D, size)` (RFC 9380 with SHA-256). For bk383 and bk511, clear the top bit of *c*, which selects the even *y*. The key is the first *c* that is a valid key encoding.

| T | *D* | *i* | *K<sub>T</sub>* |
|---|---|---|---|
| SIG32 | `BIP-Tripwire/secp256k1` | 1 | `9a061feaca9b4b871d057ab0faa9498036410edcc9716436aaf126748476c1e0` |
| SIG48 | `BIP-Tripwire/bk383` | 0 | `5d5827a4f42bd7fd0c751fcadad2eb7450064f4085e25e0f24ab9b60ab05b6199c751ccaaa95c3002c2f49b276cfe6de` |
| SIG64 | `BIP-Tripwire/bk511` | 4 | `7d7e6780a3683204a4ae1c857c93c4723426e7ec5d0433eff498c56e2fc78f0d325f4c2acb0578d2c55624f1ab1562b6616114fb16e3ca745e566ea061b641cd` |
| SHRINCS | `BIP-Tripwire/SHRINCS` | — | `302bb808785e6f2338075ebb3f793a626017e5dfe11e3c22c8320d65b7de3ae48858e0954222bf9decaf16767feb37d0` |

The SHRINCS key is `expand_message_xmd(0x00, D, 48)`. No one knows a seed for this public key, so signing for it requires breaking SHA-256 or finding a flaw in SHRINCS itself.

On regtest, the keys have known secrets so that software can test a trip. Each secret comes from `expand_message_xmd(0x00, "BIP-Tripwire/regtest/" ‖ name, ·)`, where *name* is the same name as in *D*: `secp256k1`, `bk383`, `bk511` or `SHRINCS`. For a curve the output is size + 16 bytes, read as a big-endian integer *c*, and the secret is *c* mod (*n* − 1) + 1. For SHRINCS the output is the 48-byte key generation seed, used with the FXMSS structure `0x0004` of bip-checkshrincs.

| T | secret / seed | *K<sub>T</sub>* |
|---|---|---|
| SIG32 | `36d7f79a007372fc10c1bf4eaa4d1fd4bc1c236c51639a42791245f1477a5f46` | `5fd158775c70d081ac7712dce6941e860ca29724bf8cc24a44ecd7fe820f72de` |
| SIG48 | `4abec25a42b8bc7f0bb65083da661e2a3a2c918d0aaae94ddc9ce576a279d63d734b38e791995dc849dcb8bfaf744c55` | `ef44268191054c8dcf1cd2ac00d9e4bae7be2938f890d96b8ed95c939cd9b683aabbd546d457221df4de0956dff328f5` |
| SIG64 | `5495c6d38698c4cf30ad17b292a6a7fa33b809da677b5a6f7d3d4ab5108f387437d625e1d7308f2a0f62badb095348eb52dc7ca94264b8a52b0f52bb848f4675` | `1add6d5a73bad5bbaaf8eeebb81aa495e8e4820ee994fa877a395b4133545e50df2d771c654f30932061d01abbef739b9ce8a4374b5a889279d69e825c9e1d72` |
| SHRINCS | `c2d6f43aee7bf561c0f04f96c636e1d10afb4800d3a0883519b6568ccbb3168df1aef3238f16f51b649e61222864501f` | `f1aef3238f16f51b649e61222864501f094c636e1ed3f7b8e072a063ca562eff63732f3aa4689c27affc655c93900cae` |

### Tripping

A block *trips* tripwire *T* if this deployment and the deployment in the "Requires" column for *T* are active for that block, and one of its transactions has an input that spends the leaf *S<sub>T</sub>*, whether the output it spends was created in an earlier block or by an earlier transaction of the same block. An input spends a leaf *S* when:
- the output it spends is a P2TR output (witness version 1, 32-byte program), or a P2MR output (witness version 2, 32-byte program) while BIP360 is active; and
- its witness, after removing an annex as BIP341 does, has at least two elements; the last (the control block) is non-empty and has leaf version 0xc0 (its first byte, with the lowest bit cleared, is 0xc0); and the one before it is byte for byte *S*, serialized as the minimal push of the key (`0x20`, `0x30` or `0x40` followed by the key) and then the opcode.

Once this deployment and any deployment in the "Requires" column for *T* are active, the block being valid means *S<sub>T</sub>* ran and a signature under *K<sub>T</sub>* verified. Before this deployment is active nothing trips. Before the "Requires" deployment is active a spend also proves nothing: *K<sub>SIG48</sub>* and *K<sub>SIG64</sub>* are unknown key types that accept any non-empty signature, and `OP_CHECKSHRINCS` is still an `OP_SUCCESSx`. A key-path spend reveals no leaf and trips nothing, even if the output's tree contains *S<sub>T</sub>*. Neither does any other leaf holding the same key bytes, such as `<K_SIG48> OP_CHECKSHRINCS`.

Tripwire *T* is *tripped* for a block *B* if an ancestor of *B* (not *B* itself) tripped *T*. A trip therefore takes effect from the next block: the tripping block's scripts, including those of transactions after the one that trips, run under its ancestors' trips alone. It lasts for every descendant of that block. A reorganization that removes the block removes the trip, unless a block still in the chain also tripped *T*.

The trip is decided from the spent outputs' types and the witnesses. It does not depend on executing scripts, so it is the same for nodes that skip script validation for old blocks.

### Opcode semantics

These rules apply in leaf version 0xc0 wherever it runs: P2TR script paths (BIP341, BIP342) and P2MR leaves (BIP360). Once this deployment is active:

- **`OP_TRIPSIG`** fails if the stack is empty. It then fails if it is the script's last opcode, or if the next opcode is not `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD`. Let *L* be the size of the top element. If *L* is 32, 48 or 64 and SIG*L* is tripped for the block being validated, the top element is replaced by the two bytes `0xde 0xad`. Otherwise the stack is unchanged.
- **`OP_TRIPSHRINCS`** fails if the stack is empty. It then fails if it is the script's last opcode, or if the next opcode is not `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY` or `OP_CHECKSHRINCSADD`. If the top element is 48 bytes and SHRINCS is tripped for the block being validated, it is replaced by the two bytes `0xde 0xad`. Otherwise the stack is unchanged.
- These checks apply when the opcode runs: a trip opcode in a branch that does not run is not checked, and a script that still contains another `OP_SUCCESSx` succeeds before any opcode runs, as in BIP342. Neither opcode reads anything else; in particular the element need not be a valid key. Neither is an `OP_SUCCESSx` in BIP342's scan any longer.
- **2-byte keys.** When `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`, `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY` or `OP_CHECKSHRINCSADD` executes with a 2-byte public key, the key never verifies. This replaces the unknown-key-type rule of BIP342 and bip-checkshrincs for that size:
  - if the signature is empty, the opcode does what its specification gives for an empty signature: `OP_CHECKSIG` and `OP_CHECKSHRINCS` push an empty vector, the `ADD` opcodes push *n* unchanged, and the `VERIFY` opcodes fail;
  - otherwise the script MUST fail.

  The rule applies to any 2-byte key, not only `0xdead`, whether or not the script contains a trip opcode. It is checked before validation weight is charged; as in BIP342, an empty signature is charged none.

## Rationale

- **Opt-in.** A tripwire is part of the script the owner commits to. Nothing that does not use a trip opcode changes when a tripwire trips, so the Tripwire cannot confiscate anyone who did not ask for it. Disabling a key type outright, for holders who did not opt in, is a separate question this document does not take up.
- **One trip opcode per signature opcode family.** Within a family, each key type has its own length, so a length names a scheme exactly and a trip opcode needs nothing but the key in front of it: it costs no curve arithmetic. Across families lengths collide: bk383 and SHRINCS keys are both 48 bytes. Rather than make one family's key sizes avoid the other's, each family gets the trip opcode that reads its own tripwires. `OP_TRIPSIG` stands before `OP_CHECKSIG*`, `OP_TRIPSHRINCS` before `OP_CHECKSHRINCS*`. A future signature opcode family can add its own tripwires and trip opcode the same way. Putting the wrong trip opcode before a key is the script author's choice, like any other script; it can only make the key stop working on the wrong trip, or not stop on the right one.
- **A dead key, not a failing opcode.** If a trip opcode or the check failed the script, every leaf holding a tripped key would become unspendable, even one with a working alternative in the same leaf. A key that never verifies behaves like a key whose holder did not sign: the spender gives an empty signature, and `OP_CHECKSIGADD` thresholds and `OP_IF` branches stay usable. A non-empty signature fails the script, as BIP342 does for any signature that does not verify.
- **2-byte keys in every script.** Without this rule, a 2-byte key is an unknown key type, in `OP_CHECKSIG*` and `OP_CHECKSHRINCS*` alike: an empty signature fails the check and any other succeeds (subject to the validation weight budget in `OP_CHECKSIG*`; `OP_CHECKSHRINCS*` charges unknown key sizes nothing). The rule keeps the first and makes the second fail the script, so it only tightens and is a soft fork. Applying it to every tapscript keeps the meaning of a signature check independent of what else the script contains, so implementations need no per-script state. It gives up 2-byte keys as a future key type; no proposal uses that size, and a key type that short could not be secure.
- **P2TR as well as P2MR.** Both run leaf version 0xc0, and a tapscript means the same in either. In P2TR the key path stays secp256k1 whatever a script path does, but a script path can still hold bk383, bk511 or SHRINCS keys behind a trip opcode. One rule for both keeps a single tapscript.
- **Why the trigger is a leaf.** Wuille's wording is "a successful `<NUMS> OP_CHECKSIG`" in a mined input. Detecting that in arbitrary scripts would require executing them. Nodes that skip script validation below an assumed-valid block would then miss a trip, and their chain state would diverge. A script-path spend whose leaf is exactly `<NUMS> OP_CHECKSIG` performs such a check, and it can be recognised from the spent output's type and the witness alone. The block being valid shows that the check succeeded. The leaf may sit anywhere in any P2TR or P2MR tree, and anyone can create outputs that hold it, as many as they like.
- **Not the key path.** A P2TR output key is a secp256k1 point. If a key-path spend of an output holding *S<sub>SIG48</sub>* tripped SIG48, a secp256k1 break would also trip bk383, bk511 and SHRINCS, the key types meant to outlast it. Only a signature under *K<sub>T</sub>* trips *T*.
- **Independent of P2MR.** Trips and both trip opcodes work in P2TR, so this deployment does not need BIP360. Each tripwire becomes trippable once its key type is verified: SIG32 with this deployment, SHRINCS with bip-checkshrincs (which deploys together with BIP360), SIG48 and SIG64 with bip-bk-tapscript.
- **Next block.** As in the original proposal. A block's own transactions are validated against the state before it, so a block cannot both trip a tripwire and depend on it.
- **A trip opcode must be followed by a signature opcode of its family.** Without that rule, the element a trip opcode leaves could reach any other opcode. A script such as `OP_TRIPSIG 0xdead OP_EQUAL` would then become spendable once SIG32 trips. With it, the key reaches nothing but a signature check of its family. The dead key fails an empty signature the way a real key does, and fails the script for any other signature, so a trip can only make a spend fail. Software must re-check unconfirmed transactions that contain a trip opcode whenever a tripwire becomes tripped. A reorganization that undoes a trip leaves every such transaction valid.
- **An early trip.** Because a trip can only make spends fail, a later soft fork can trip a tripwire itself, from a height it chooses, when a break of that key type is evident and no one has spent the tripwire. It changes nothing for scripts without a trip opcode.
- **SHRINCS too.** SHRINCS rests on SHA-256 alone. A SHRINCS forgery under the NUMS key would show that SHRINCS, its parameters, or SHA-256 is broken. A newly designed scheme is, if anything, more likely to have a flaw than a long-studied curve, so that case deserves the same signal as a curve break.
- **An opcode, not a leaf version or a connector output.** A trip opcode sits between a key and its check, so it composes with the rest of the script, and with Miniscript, at one byte per key. Tripping by leaf version can express the same policies, but a wallet must then split every policy into leaves by trip, which is harder to build and does not compose. A general rule like "this path fails once that output is spent" would cost every script a reference to an output.
- **Regtest keys.** No one can test a NUMS trip. Regtest is a test network, so its keys have published secrets.

## Backward compatibility

- **Soft fork.** Scripts containing `OP_SUCCESS213` or `OP_SUCCESS214` are currently valid unconditionally. After activation they follow these rules. A signature check with a 2-byte key that succeeds today, with a non-empty signature, fails after activation; one with an empty signature behaves as before.
- **Policy.** Bitcoin Core discourages `OP_SUCCESSx` and unknown public key types today, so unconfirmed spends that use a trip opcode or 2-byte keys are not relayed until it changes.

## Deployment

TBD. In the reference implementation, the deployment `tripwire` is an activation height until it has a deployment: genesis on regtest and unset elsewhere. `-testactivationheight=tripwire@<height>` sets it, and a block below it trips nothing.

## Open questions

- **assumeutxo.** Which tripwires are tripped is chain state that a UTXO set does not carry: it comes from the blocks that spent tripwire leaves, not from the outputs left. A node that loads a snapshot validates the blocks after its base without knowing the trips below it, so it would accept spends that tripped keys can no longer make. The reference implementation does not handle this. One way is for each snapshot's parameters to commit to the tripwires tripped at its base, set when the snapshot loads and checked when background validation reaches the base; another is to refuse snapshots once this deployment is active. This concerns implementations with assumeutxo, such as Bitcoin Core, rather than the consensus rules.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/rbitcoin-org/bitcoin/blob/23e5acfc49265b19844e94b849d47a707504c2c9/src/test/data/pq_script_assets.json) holds entries whose comment starts with `tripwire/`. They cover:
- each tripwire's key behind its trip opcode, tripped and not, with a valid signature and with an empty one;
- an empty stack, and keys of other sizes, for both opcodes;
- what may follow a trip opcode, tripped and not: each of its family's signature opcodes is accepted, while any other opcode, a push (even of `0xac`) or the end of the script fails it, and one in a branch that does not run is not checked;
- with SIG48 tripped and SHRINCS not: a SHRINCS key behind `OP_TRIPSHRINCS` still works;
- 2-byte keys in `OP_CHECKSIG*` and `OP_CHECKSHRINCS*`, with and without a trip opcode, with an empty signature, an arbitrary one and a valid one by another key;
- a 2-byte key with a non-empty signature failing as a 2-byte key when less than 50 of the validation weight budget is left, since the rule is checked first;
- a 1-of-2 threshold that still spends through its SHRINCS key after its secp256k1 key trips;
- outside tapscript, in P2SH and P2WSH scripts (`tripwire/p2sh:`, `tripwire/p2wsh:`): either opcode, executed, fails as an undefined opcode, and one that is not executed counts toward the 201-opcode limit;
- each of these in P2TR script paths (`tripwire/p2tr:`) as well as P2MR leaves (`tripwire/p2mr:`).

Tripped tripwires appear among an entry's flags as `TRIPPED_SIG32`, `TRIPPED_SIG48`, `TRIPPED_SIG64` and `TRIPPED_SHRINCS`. They are chain state rather than rules, so the subset and superset checks of `script_assets_test` keep them fixed.

The functional test `feature_tripwire.py` trips each tripwire on regtest by spending its leaf beside another leaf, SIG32 and SIG48 in P2TR outputs and SIG64 and SHRINCS in P2MR outputs. It checks that a key-path spend of an output holding *S<sub>SIG32</sub>*, and another leaf that checks *K<sub>SIG32</sub>*, trip nothing; that spends of the leaves below this deployment's height, or below the height of the deployment in the "Requires" column, trip nothing; that a spend with an annex trips, and so does a spend of an output created earlier in the same block; that a trip starts at the next block, survives a restart and is undone by a reorganization; that a reorganization onto a branch that trips evicts the mempool's tripwire spends; and that undoing a trip keeps them.

## Reference implementation

The `tripwire` branch of [rbitcoin-org/bitcoin](https://github.com/rbitcoin-org/bitcoin/tree/tripwire), at commit [`32b107fada`](https://github.com/rbitcoin-org/bitcoin/commit/32b107fada18b1a5af588b7a17acc308c9c8851f), on top of the reference implementations of bip-checkshrincs and bip-bk-tapscript.

A second implementation, on the [`consensus/pq-3-tripwire`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-3-tripwire) branch of rbitcoin, passes the same vectors. It keeps trips as one record per tripping block, written once the block's scripts pass and holding the block's hash, and derives each block's tripped tripwires from its ancestors' records.

## Copyright

This document is licensed under the 2-clause BSD license.
