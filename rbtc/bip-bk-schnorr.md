```
  BIP: ?
  Title: Schnorr Signatures over bk383 and bk511
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 340, bk-curves
```

## Abstract

This document specifies Schnorr signatures over the bk383 and bk511 curves (see [bip-bk-curves](bip-bk-curves.md)). The design follows BIP340 closely, with four differences:

- **Full points with parity.** Public keys and nonce points are encoded as full points, with the *y* parity in each curve's spare top bit. There is no implicit-even-*y* convention.
- **Wide nonce derivation.** Nonces are reduced from at least bitlen(*n*) + 128 bits of hash output, using RFC 9380's `expand_message_xmd` with SHA-256.
- **Unreduced 256-bit challenge.** The challenge is a 256-bit tagged SHA-256 hash, used as an integer without reduction. 2<sup>256</sup> is below both group orders.
- **Arbitrary-length messages.**

| | bk383 | bk511 |
|---|---|---|
| Secret key | 48 bytes | 64 bytes |
| Public key | 48 bytes | 64 bytes |
| Signature | 96 bytes | 128 bytes |

How these signatures are used in transactions (opcodes, key lengths, sighash, validation cost) is specified separately.

## Motivation

See bip-bk-curves for why the curves exist.

This scheme reuses as much of BIP340 as possible:
- tagged hashes;
- auxiliary randomness mixed into nonce derivation;
- batch verifiability;
- strong unforgeability;
- key-prefixed challenges.

As a result, MuSig2-style and FROST-style protocols, adaptor signatures, and existing review experience carry over.

## Specification

### Notation

All notation of bip-bk-curves applies. In addition:

- `C` is one of bk383 or bk511, and *name* is its tag prefix: `BK383` or `BK511`.
- `||` is byte-string concatenation, and ⊕ is bytewise XOR.
- *hash<sub>tag</sub>(x)* is BIP340's tagged hash: SHA256(SHA256(*tag*) || SHA256(*tag*) || *x*).
- *expand(msg, DST, len)* is `expand_message_xmd` from RFC 9380 section 5.3.1, instantiated with SHA-256.
- *N<sub>nonce</sub>* = ⌈(bitlen(*n*) + 128) / 8⌉, which is 64 for bk383 and 80 for bk511.

### Public key generation

Input: a secret key *sk*, an *L*-byte string.

1. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Return *encode_point(d·G)*.

No negation is applied. The public key encodes the point *d·G* itself, including its *y* parity.

### Default signing

Inputs:
- the secret key *sk*: *L* bytes;
- the message *m*: a byte string of any length;
- auxiliary random data *a*: 32 bytes.

1. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Let *P* = *d·G* and *pk* = *encode_point(P)*.
3. Let *t* = *sk* ⊕ *expand(a, name || "/aux", L)*.
4. Let *rand* = *expand(t || pk || m, name || "/nonce", N<sub>nonce</sub>)*.
5. Let *k* = *int(rand)* mod *n*. Fail if *k* = 0.
6. Let *R* = *k·G* and *r* = *encode_point(R)*.
7. Let *e* = *int(hash<sub>name || "/challenge"</sub>(r || pk || m))*.
8. Let *sig* = *r* || *bytes((k + e·d) mod n)*.
9. If *Verify(pk, m, sig)* fails, abort.
10. Return *sig*.

As in BIP340:
- the auxiliary data should be fresh randomness where available, and all-zero is acceptable otherwise;
- other nonce derivations are permitted when they produce *k* uniformly at random from the signer's perspective and never reuse *k* across different messages.

### Verification

Inputs:
- the public key *pk*: *L* bytes;
- the message *m*: any length;
- the signature *sig*: 2*L* bytes.

1. Fail if *len(pk)* ≠ *L* or *len(sig)* ≠ 2*L*.
2. Let *P* = *decode_point(pk)*. Fail if decoding fails.
3. Let *r* = *sig*[0:*L*]. Fail if *decode_point(r)* fails.
4. Let *s* = *int(sig*[*L*:2*L*]). Fail if *s* ≥ *n*.
5. Let *e* = *int(hash<sub>name || "/challenge"</sub>(r || pk || m))*.
6. Let *R'* = *s·G* − *e·P*. Fail if *R'* is the point at infinity.
7. Fail if *encode_point(R')* ≠ *r*.
8. Succeed.

Step 3 is implied by step 7. It is kept so that malformed signatures are rejected before any scalar multiplication.

### Batch verification

Given *u* triples (*pk<sub>i</sub>*, *m<sub>i</sub>*, *sig<sub>i</sub>*):

1. Run steps 1–5 of Verification for each triple, with *R<sub>i</sub>* = *decode_point(r<sub>i</sub>)*.
2. Choose *a*<sub>1</sub> = 1, and draw *a*<sub>2</sub>…*a<sub>u</sub>* uniformly from [1, *n* − 1]. They may be derived from a CSPRNG seeded with all the inputs, as in BIP340.
3. Succeed if and only if (Σ *a<sub>i</sub>·s<sub>i</sub>*)·*G* = Σ *a<sub>i</sub>·R<sub>i</sub>* + Σ (*a<sub>i</sub>·e<sub>i</sub>*)·*P<sub>i</sub>*.

Because *R<sub>i</sub>* is a full point, decoding it needs no parity convention. Batch verification and individual verification accept exactly the same signatures, except with negligible probability.

## Rationale

**Encoding parity rather than using *x*-only points.** Each curve has one spare top bit, so the parity costs no bytes. Encoding it removes:

- the implicit-even-*y* rule;
- the signer-side negation of *d* and *k*;
- the parity tracking that BIP341 tweaks and BIP327 key aggregation needed.

Verification still needs the affine *y* of *R'*, as BIP340 does, to compare parity.

**Why the challenge is 256 bits and not reduced mod *n*.**
- 2<sup>256</sup> < *n* for both curves, so the 256-bit hash is already a uniformly distributed scalar in [0, 2<sup>256</sup>) and needs no reduction.
- With key-prefixed challenges, generic forgery against a *t*-bit-challenge Schnorr scheme needs about 2<sup>*t*</sup> hash evaluations, not 2<sup>*t*/2</sup>. Collisions do not help an attacker who must also satisfy the group equation.
- 2<sup>256</sup> is above both curves' Pollard rho cost (2<sup>190.5</sup> and 2<sup>254.5</sup>), so the challenge length does not cap the security level.
- Keeping one SHA-256 compression for the challenge, rather than a wide hash, keeps verification fast with SHA-NI.
- **Open for review:** a full-width challenge, *expand* to *N<sub>nonce</sub>* bytes reduced mod *n*, is the conservative alternative. It costs a few more compressions per verification.

**Why the nonce derivation must be wide.**
- BIP340 reduces a 256-bit hash mod a 256-bit *n*, which is nearly unbiased.
- Here, a 256-bit nonce would leave the top 127 or 255 bits of *k* at zero. A 384-bit or 512-bit hash reduced mod *n* ≈ 2<sup>383</sup> or 2<sup>511</sup> would give some residues twice the probability of others.
- Either bias is fatal: lattice attacks recover *d* from a handful of signatures with biased nonces.
- Taking bitlen(*n*) + 128 bits before reduction bounds the statistical distance from uniform by 2<sup>−128</sup>.
- `expand_message_xmd` is a standardized, SHA-256-only construction for exactly this purpose.

**Why masking with *expand* rather than a single tagged hash.** BIP340 XORs a 32-byte hash of the auxiliary data into a 32-byte key. Here the key is 48 or 64 bytes, and *expand* produces a full-length mask without repeating bytes.

**Why the tags include the curve name.** Domain separation between curves. The same secret key bytes used on both curves, or a signature moved between them, cannot produce related challenges or nonces.

**Why arbitrary-length messages.** This follows the BIP340 amendment for variable-length messages. Transaction signatures will sign a 32-byte sighash, and other uses need no pre-hashing.

## Test vectors and reference implementation

- [bk/reference.py](bk/reference.py): reference implementation; pure Python, variable-time, not for production.
- [bk/gen_vectors.py](bk/gen_vectors.py) generates [bk/test-vectors.csv](bk/test-vectors.csv): 15 vectors per curve.
  - Valid signatures cover secret keys 3 and *n* − 1, both public-key parities, and empty, 1-byte, 32-byte and 100-byte messages.
  - Invalid cases:
    - a flipped public-key parity bit;
    - public-key *x* = *p*;
    - public-key *x* not on the curve;
    - an altered message;
    - a flipped *R* parity bit;
    - *R* not on the curve;
    - *R* *x* = *p*;
    - *s* + *n*;
    - *s* = *n*;
    - a truncated signature.

## Acknowledgements

This document follows the structure and much of the rationale of BIP340 by Pieter Wuille, Jonas Nick and Tim Ruffing.

## Copyright

This document is licensed under the 2-clause BSD license.
