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
- **Full-width hashing to scalars.** The challenge and the nonce are full-width scalars: the first *L* bytes of two concatenated BIP340 tagged hashes, masked to bitlen(*n*) bits and reduced mod *n*. SHA-256 remains the only hash function.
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
- domain-separated hashing (BIP340 tagged hashes, with the curve name and a half index in the tag);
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
- *tagged_hash(tag, x)* = SHA256(SHA256(*tag*) || SHA256(*tag*) || *x*), where *tag* is an ASCII string and both hashes run on bytes. This is BIP340's tagged hash. SHA256(*tag*) can be precomputed per tag.
- A half tag is the ASCII string *name* || `"/"` || *tag* || `"/"` || *i*, where the purpose *tag* is `nonce`, `challenge`, or `aux`, and *i* is the character `0` or `1`. The twelve tags are `BK383/nonce/0`, `BK383/nonce/1`, `BK383/challenge/0`, `BK383/challenge/1`, `BK383/aux/0`, `BK383/aux/1`, and the six `BK511/…` strings of the same form.
- *hash_to_scalar(tag, x)* = (*int*((*H*<sub>0</sub> || *H*<sub>1</sub>)[0:*L*]) mod 2<sup>bitlen(*n*)</sup>) mod *n*, where *H*<sub>0</sub> = *tagged_hash*(*name* || `"/"` || *tag* || `"/0"`, *x*) and *H*<sub>1</sub> = *tagged_hash*(*name* || `"/"` || *tag* || `"/1"`, *x*). The concatenation is 64 bytes. bk383 keeps the first *L* = 48 bytes; bk511 keeps all *L* = 64. The reduction mod 2<sup>bitlen(*n*)</sup> clears the top bit of that *L*-byte string before the reduction mod *n*.

### Public key generation

Input: a secret key *sk*, an *L*-byte string.

1. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Return *encode_point(d·G)*.

No negation is applied. The public key encodes the point *d·G* itself, including its *y* parity.

Generating a secret key: drawing a uniform (8*L* − 1)-bit value (equivalently, *L* random bytes with the top bit cleared) and rejecting *d* = 0 or *d* ≥ *n* is acceptable; the rejection probability is about 2<sup>−190.5</sup> (bk383) or 2<sup>−255.8</sup> (bk511). Reducing a uniform value of at least bitlen(*n*) bits mod *n* is also acceptable. In either case the secret key must carry full-width entropy; see bip-bk-curves, Security (Known limitations), "Key derivation must be full-width".

### Default signing

Inputs:
- the secret key *sk*: *L* bytes;
- the message *m*: a byte string of any length;
- auxiliary random data *a*: 32 bytes.

1. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Let *P* = *d·G* and *pk* = *encode_point(P)*.
3. Let *t* = *sk* ⊕ (*tagged_hash*(*name* || `"/aux/0"`, *a*) || *tagged_hash*(*name* || `"/aux/1"`, *a*))[0:*L*].
4. Let *k* = *hash_to_scalar("nonce", t || pk || m)*. Fail if *k* = 0.
5. Let *R* = *k·G* and *r* = *encode_point(R)*.
6. Let *e* = *hash_to_scalar("challenge", r || pk || m)*.
7. Let *sig* = *r* || *bytes((k + e·d) mod n)*.
8. If *Verify(pk, m, sig)* fails, abort.
9. Return *sig*.

As in BIP340:
- the auxiliary data should be fresh randomness where available, and all-zero is acceptable otherwise;
- other nonce derivations are permitted when they produce *k* uniformly at random from the signer's perspective and never reuse *k* across different messages. A derivation whose secret nonce seed is narrower than bitlen(*n*) bits reintroduces a multi-target cap of about 2<sup>seedbits</sup>/*T* across *T* collected signatures, the attack in "Why two tagged hashes" below.
- Signers MUST NOT derive nonces solely from a secret narrower than the curve's security target. For example, a 32-byte random value with no secret key mixed in caps bk511 multi-target key recovery at about 2<sup>265</sup>/*T* group operations, whatever hash is used.
- Signers SHOULD use secret-key-hedged derivation, as Default signing does by mixing *sk* into *t*. Multi-party nonce protocols such as MuSig2 SHOULD use *L*-byte session randomness.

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
  - Implementations MUST derive *k* from at least bitlen(*n*) bits of hash output. Deriving *k* from a single 32-byte tagged hash, or writing a 32-byte nonce into an *L*-byte buffer, leaves known bits in *k*: 127 or 255 zero bits at the top if the 32 bytes sit at the bottom, or 128 or 256 known bits at the bottom if they sit at the top. Either way, lattice attacks recover the secret key from about 3 signatures.
  - This is the failure behind CVE-2024-31497 in PuTTY's P-521 ECDSA, where nonces with 9 leading zero bits let the key be recovered from about 60 signatures ([write-up](https://www.chiark.greenend.org.uk/~sgtatham/putty/wishlist/vuln-p521-bias.html)).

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
- **The resulting claim is limited:** these curves raise the cost of discrete logarithms and key recovery to 2<sup>190</sup>–2<sup>254</sup> (rho 2<sup>190.5</sup> and 2<sup>254.5</sup> in bip-bk-curves), while hash-collision security stays at Bitcoin's existing 2<sup>128</sup>. The key-recovery half of that claim needs the nonce, the challenge, and the auxiliary mask to each carry about bitlen(*n*) bits of entropy.
- **Two SHA-256 outputs do not meaningfully raise the collision bound.** A collision in the concatenation of two SHA-256 hashes costs about 2<sup>135</sup> by Joux's multicollision attack, not 2<sup>256</sup>. The 2<sup>128</sup> statement above stands. The second hash buys output entropy and preimage width, not collision resistance.

**Why the SHA-256 pair is enough for the design goal.**
- **The goal.** The bk curves aim to keep at least 128-bit security even if improvements to Pollard's rho, or a practical form of the non-uniform precomputation attack of Bernstein and Lange ("Non-uniform cracks in the concrete", 2013), would reduce secp256k1 to about 85-bit security, the cube root of its group order. The target is 128 bits, not 192 or 256 bits.
- **Collisions.** Under that goal, two concatenated SHA-256 outputs are enough. Their collision resistance is only about 2<sup>128</sup>: by Joux's multicollision attack (2004), concatenating the outputs of iterated hashes adds little collision resistance (see "Why SHA-256 only" above). Their preimage resistance and PRF margins are at least 2<sup>256</sup>.
  - Schnorr challenge security rests on random-oracle and second-preimage-type properties, not on collision resistance as such. A collision on the challenge *e* = *hash_to_scalar*("challenge", *r* || *pk* || *m*) can only be exploited if *R* and *P* are fixed first, so only the signer can exploit it, and it yields one signature valid for two messages. That is the same 2<sup>128</sup> exposure that the SHA-256 sighash already has, and it is the signer-side case of the collision bound above. Where *R* is fixed before the message, as in MuSig2- or FROST-style preprocessing, a party who controls the message can also look for colliding challenges, again at about 2<sup>128</sup>.
  - Bitcoin's sighashes, txids, Merkle roots and Taproot commitments are SHA-256. A wider signature hash would therefore not raise the system's collision security.
- **RFC 9380.** RFC 9380 requires the hash output length to be at least 2*k* bits for *k*-bit security in `expand_message_xmd`, so SHA-256 is rated at exactly *k* = 128, which matches the goal. Its P-384 and P-521 suites use SHA-384 and SHA-512 because those suites target higher *k*. The bk curves deliberately do not claim more than 128-bit security for the scheme as a whole.
- **Why stay on SHA-256.**
  - Bitcoin keeps a single hash primitive and a single cryptanalytic assumption, and consensus gains no new primitive.
  - Implementations reuse BIP340's tagged-hash code and tag midstates, and SHA-256 hardware acceleration is widely available.
  - SHA-512 would not add real diversity: it is the same SHA-2 design as SHA-256, with 64-bit words.
  - The reduction bias does not depend on this choice. SHA-384 and SHA-512 would produce the same *L* = 48 and *L* = 64 bytes, and the statistical distance from uniform stays about 2<sup>−190.53</sup> (bk383) and 2<sup>−255.78</sup> (bk511).
- **The curves themselves under the stated threat.** All figures below are approximate and count group operations. Let *n* be the group order. In the non-uniform attack, about 2<sup>(2/3)·log2 *n*</sup> precomputation lets each later discrete logarithm be solved in about 2<sup>log2(*n*)/3</sup>.
  - bk511 keeps a wide margin above 128 bits under this attack, at about 2<sup>170</sup> per key.
  - bk383 is borderline under this specific attack: about 2<sup>127.7</sup> per key is just under 128 bits. It stays well above the target against plain rho (about 2<sup>190.5</sup>) and against multi-target rho.
  - The precomputation itself, about 2<sup>255</sup> for bk383 and about 2<sup>341</sup> for bk511, is far above 2<sup>128</sup> for both curves.

| Curve | Plain rho | Precomputation | Per key after precomputation | Multi-target rho, *T* = 2<sup>30</sup> |
|---|---|---|---|---|
| secp256k1 | 2<sup>127.0</sup> | 2<sup>170.7</sup> | 2<sup>85.3</sup> | 2<sup>112.0</sup> |
| bk383 | 2<sup>190.5</sup> | 2<sup>255.3</sup> | 2<sup>127.7</sup> | 2<sup>175.5</sup> |
| bk511 | 2<sup>254.5</sup> | 2<sup>340.7</sup> | 2<sup>170.3</sup> | 2<sup>239.5</sup> |

Plain rho is √(π*n*/12), as in bip-bk-curves. Multi-target rho is the per-key cost of finding one of *T* keys, about √(π*n*/(12*T*)), shown for *T* = 2<sup>30</sup> keys.

**Why two tagged hashes.** A single 32-byte tagged hash returns 256 bits. So does `expand_message_xmd` (RFC 9380, SHA-256), despite the wider string it returns: it compresses the whole input into one 256-bit block *b*<sub>0</sub>, and every later output block depends only on *b*<sub>0</sub> and the public domain-separation tag. The nonce *k*, the challenge *e*, and the auxiliary mask are then each a public function of a single 256-bit value.

On bk511 that is a multi-target key recovery. An attacker who collects *T* signatures enumerates candidates for *b*<sub>0</sub>, recomputes the nonce *k* from that block alone, computes *k*·*G*, and looks the resulting *r* up in a table of those signatures. A hit gives *k*, and then *d* = (*s* − *k*)·*e*<sup>−1</sup> mod *n*. The work is about 2<sup>256</sup>/*T* scalar multiplications, about 2<sup>265</sup>/*T* group operations. That group-operation cost drops below bk511's rho bound of 2<sup>254.5</sup> once *T* is past about 2<sup>11</sup> signatures, which undercuts a 2<sup>254</sup> key-recovery claim. The same cost stays above bk383's rho of 2<sup>190.5</sup> until *T* passes about 2<sup>74.5</sup>, so bk383 is unaffected in practice.

Each half here is an independent tagged hash of the full input, under its own tag (`…/0` and `…/1`). The *L*-byte string is not a public function of one 256-bit intermediate, and neither is the auxiliary mask, which is the same pair of hashes XORed into *sk*. The input is hashed twice. The two tag midstates differ, so a single midstate cannot cover both halves, but each midstate is precomputable. For a 32-byte sighash the extra compression is negligible.

**Why the tags include the curve name.** Domain separation between curves. The same secret key bytes used on both curves, or a signature moved between them, cannot produce related challenges or nonces.

**Why arbitrary-length messages.** This follows the BIP340 amendment for variable-length messages. Transaction signatures will sign a 32-byte sighash, and other uses need no pre-hashing.

## Test vectors and reference implementation

- [reference.py](bip-bk-schnorr/reference.py): reference implementation; pure Python, variable-time, not for production.
- [gen_vectors.py](bip-bk-schnorr/gen_vectors.py) generates [test-vectors.csv](bip-bk-schnorr/test-vectors.csv): 16 vectors per curve.
  - Valid signatures cover secret keys 3 and *n* − 1, both public-key parities, both *R* parities, and empty, 1-byte, 32-byte and 100-byte messages.
  - The generator also checks that batch verification accepts the valid set and rejects it when one message is altered.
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
