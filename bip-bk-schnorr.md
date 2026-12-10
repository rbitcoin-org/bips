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
- **Full-width hashing to scalars.** The challenge and the nonce are full-width scalars: *L* bytes of RFC 9380's `expand_message_xmd` with SHA-256, masked to bitlen(*n*) bits and reduced mod *n*. SHA-256 remains the only hash function.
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
- domain-separated hashing (RFC 9380 DSTs in place of BIP340's tagged hashes);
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
- *expand(msg, DST, len)* is `expand_message_xmd` from RFC 9380 section 5.3.1, instantiated with SHA-256. DSTs are ASCII strings.
- *hash_to_scalar(tag, x)* = (*int(expand(x, name || "/" || tag, L))* mod 2<sup>bitlen(*n*)</sup>) mod *n*. That is, the top bit of the *L*-byte output is cleared before reduction.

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
4. Let *k* = *hash_to_scalar("nonce", t || pk || m)*. Fail if *k* = 0.
5. Let *R* = *k·G* and *r* = *encode_point(R)*.
6. Let *e* = *hash_to_scalar("challenge", r || pk || m)*.
7. Let *sig* = *r* || *bytes((k + e·d) mod n)*.
8. If *Verify(pk, m, sig)* fails, abort.
9. Return *sig*.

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
5. Let *e* = *hash_to_scalar("challenge", r || pk || m)*.
6. Let *R'* = *s·G* − *e·P*. Fail if *R'* is the point at infinity.
7. Fail if *encode_point(R')* ≠ *r*.
8. Succeed.

Step 3 is implied by steps 6 and 7: *encode_point* of a point is always a valid encoding. An implementation may skip step 3 and save a square root, provided it keeps the infinity check in step 6. Without step 3, that check is the only thing that rejects *r* = 0<sup>*L*</sup> with *s* = *e*·*d*, because the point at infinity has no encoding and must not be compared as all zeros. A test vector covers this case. Batch verification needs *decode_point(r)*, so it keeps step 3.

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

**Why hash to full-width scalars.**
- A 256-bit challenge would cover only a 2<sup>−127</sup> or 2<sup>−255</sup> fraction of the scalar space. No attack is known that exploits that, but it leaves an unanalyzed structure: challenges that are tiny relative to *n*. Full-width challenges remove the question at the cost of a few SHA-256 compressions per verification.
- **Nonces must be full-width.** A 256-bit nonce would leave the top 127 or 255 bits of *k* at zero, and lattice attacks recover *d* from a handful of signatures with nonces that biased.

**Why masking and reducing is enough.**
- Both group orders lie just below a power of two: 2<sup>383</sup> − *n* ≈ 2<sup>192.5</sup> and 2<sup>511</sup> − *n* ≈ 2<sup>255.2</sup>.
- A uniform bitlen(*n*)-bit value reduced mod *n* is therefore within statistical distance 2<sup>−190.5</sup> (bk383) or 2<sup>−255.8</sup> (bk511) of uniform. That is far smaller than the 2<sup>−128</sup>-scale bias BIP340 accepts on secp256k1, and far below anything a lattice attack can use.
- **Why mask.** The masked value is below 2<sup>8L−1</sup> < 2*n*, so reducing it takes at most one subtraction of *n*, the same step that decoding a scalar already has. Masking is not what makes the result close to uniform: reducing the unmasked 8*L*-bit value instead would be very slightly closer still. In both cases only a fraction of about 2<sup>−190.5</sup> (bk383) or 2<sup>−255.8</sup> (bk511) of the residues is more likely than the rest.
- **Why not rejection sampling.** Re-hashing until the value is below *n* would be exactly uniform. But the retry branch is reached with probability 2<sup>−190</sup>, so no test vector can ever exercise it. That would put an untestable branch into consensus verification for no measurable gain.

**Why SHA-256 only.**
- Bitcoin consensus hashes with SHA-256 throughout. Adding SHA-384 or SHA-512 would add a primitive to consensus, to implementations, and to hardware signers.
- **The cost is the collision bound.** Any SHA-256-based challenge has a 2<sup>128</sup> collision bound, however wide its output.
  - That matters where *R* is fixed before the message, as in MuSig2- or FROST-style preprocessing. There an attacker who controls the message can look for two messages with equal challenges.
  - In Bitcoin transactions the message is itself a SHA-256 sighash, and txids and Merkle roots are SHA-256. Transaction-level collisions are therefore already bounded at 2<sup>128</sup>, and a wider hash in the challenge alone would not raise that.
- **The resulting claim is limited:** these curves raise the cost of discrete logarithms and key recovery to 2<sup>190</sup>–2<sup>254</sup>, while hash-collision security stays at Bitcoin's existing 2<sup>128</sup>.
- `expand_message_xmd` is the standardized SHA-256 construction for wide uniform output. It hashes the message once, and its fixed 64-byte zero prefix can be precomputed as a midstate.

**Why masking with *expand* rather than a single tagged hash.** BIP340 XORs a 32-byte hash of the auxiliary data into a 32-byte key. Here the key is 48 or 64 bytes, and *expand* produces a full-length mask without repeating bytes.

**Why the tags include the curve name.** Domain separation between curves. The same secret key bytes used on both curves, or a signature moved between them, cannot produce related challenges or nonces.

**Why arbitrary-length messages.** This follows the BIP340 amendment for variable-length messages. Transaction signatures will sign a 32-byte sighash, and other uses need no pre-hashing.

## Test vectors and reference implementation

- [reference.py](bip-bk-schnorr/reference.py): reference implementation; pure Python, variable-time, not for production.
- [gen_vectors.py](bip-bk-schnorr/gen_vectors.py) generates [test-vectors.csv](bip-bk-schnorr/test-vectors.csv): 16 vectors per curve.
  - Valid signatures cover secret keys 3 and *n* − 1, both public-key parities, both *R* parities, and empty, 1-byte, 32-byte and 100-byte messages.
  - The generator also checks that batch verification accepts the valid set and rejects it when one message is altered.
  - `reference.py` checks `expand_message_xmd` against the RFC 9380 Appendix K.1 known-answer vectors.
  - No vector exercises a masked hash value ≥ *n*. One occurs with probability about 2<sup>−190</sup>, so none can be constructed.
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
    - a truncated signature;
    - *r* = 0<sup>*L*</sup> with *s* = *e*·*d*, which makes *R'* the point at infinity.

## Acknowledgements

This document follows the structure and much of the rationale of BIP340 by Pieter Wuille, Jonas Nick and Tim Ruffing.

fractalencrypt independently reviewed the curves, their selection rule, bip-bk-schnorr and bip-bk-tapscript, and their corrections improved all three documents.

## Copyright

This document is licensed under the 2-clause BSD license.
