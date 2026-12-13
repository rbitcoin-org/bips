```
  BIP: ?
  Title: bk383 and bk511 Elliptic Curves
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
```

## Abstract

This document specifies two elliptic curves, **bk383** and **bk511**, for use with Schnorr signatures in Bitcoin. Both have the same shape as secp256k1: short Weierstrass curves with *a* = 0 over a prime field, prime order, cofactor 1, and an efficiently computable endomorphism (GLV).

The parameters come from a rigid, published selection rule. Each curve's field elements and scalars leave exactly one spare top bit in their 48-byte and 64-byte encodings. That bit carries the parity of a point's *y* coordinate, so a point is encoded in the same number of bytes as its *x* coordinate.

## Motivation

Bitcoin's signatures depend on the hardness of the elliptic curve discrete logarithm problem (ECDLP) on secp256k1. Generic attacks on that problem cost about 2<sup>128</sup> group operations.

Any improvement in ECDLP algorithms, special-purpose hardware, or attacks specific to secp256k1's structure shrinks that margin. So would a quantum computer too small to attack larger curves. Curves with larger group orders restore a wide margin against all of these, without moving to a new family of cryptographic assumptions.

Their signatures are much smaller than any post-quantum signature: 96 and 128 bytes. They combine with hash-based signatures in script, so that spending requires both, for users who want a hedge in both directions.

The curves keep secp256k1's shape on purpose:
- The arithmetic is the same: *a* = 0, *p* ≡ 3 (mod 4) square roots, and the GLV endomorphism.
- So the implementation techniques, side-channel defenses, and review experience built around libsecp256k1 carry over directly.
- Multi-party protocols such as MuSig2-style and FROST-style schemes carry over with few changes to their algebra. Their interfaces, and key derivation, descriptors, PSBT and hardware signers, need new full-width versions; see Security (Known limitations).

## Specification

### Notation

- *p* is the field prime, *n* the group order, *G* the generator, and *b* the curve constant.
- *L* is the encoding length in bytes: 48 for bk383 and 64 for bk511.
- *bytes(x)* is the *L*-byte big-endian encoding of an integer 0 ≤ *x* < 2<sup>8L</sup>. *int(b)* is its inverse. Each encoding below restricts the range further.
- *x(P)* and *y(P)* are the affine coordinates of a point *P*, which is never the point at infinity.

### Curve parameters

Both curves are *E*: *y*<sup>2</sup> = *x*<sup>3</sup> + *b* over **F**<sub>*p*</sub>.

#### bk383

```
p      = 2^383 - 1694677
       = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe6242b
b      = 14
n      = 0x7ffffffffffffffffffffffffffffffffffffffffffffffe9d3c5f38208f2de0d5b2dc052a6530781d50115218da2b2b
Gx     = 0x3
Gy     = 0x5d03d637b109e79873cc7854abd9d351fbcb19b042897d1f8837103e47e5db40163cea4797fde52cfe623d25f0a29458
beta   = 0x2fc3bfac54427934df2d3fc5284614a5649f8bf7e95ab7ef046e45eae2dbdefdaefb72c3d76297df33551abd4cc70fff
lambda = 0x5ff2a46a591f6f99f566dd53fc649ffe6fb1a9b63923aa0b9b5bf40a2788e7335fed8ac4d8809461f81f22e3d7172eb1
```

#### bk511

```
p      = 2^511 - 66464101
       = 0x7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc09d69b
b      = 3
n      = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69
Gx     = 0x1
Gy     = 0x2
beta   = 0x392f67a18414fa9c6b3f7e3b2567932ec1e3f5b4d86058db182dcd2c4a984e46d4a261a0b077a6c5806bee54d32c57204cfdf61a9716a2947cc42b41e670c85d
lambda = 0x5ecf812e229f6d12699ba6127ff94bb7678ee749dd2132807812632105c7957dfba964ccf900e480e25195e574a5f08aeaab1b67e6a1218335d92307ead1b890
```

For both curves, *beta* is a primitive cube root of unity mod *p* and *lambda* is a primitive cube root of unity mod *n*. They satisfy *lambda*·(*x*, *y*) = (*beta*·*x*, *y*) for every point on the curve.

The GLV lattice bases and the rounding constants are given in the reference material ([curves-spec.md](bip-bk-curves/curves-spec.md)). They are not normative: they are an implementation optimization and do not affect any result.

### Selection rule

The parameters of each curve are the output of the following rule. The rule has no seeds, no hashes, and no hand-chosen constants.

For a bit length *k*:
1. For *c* = 1, 2, 3, … in increasing order, let *p* = 2<sup>*k*</sup> − *c*. Require *p* prime and *p* ≡ 7 (mod 12).
2. For *b* = 1, 2, 3, … in increasing order, let *E<sub>b</sub>*: *y*<sup>2</sup> = *x*<sup>3</sup> + *b* over **F**<sub>*p*</sub>. Accept the first *b* for which all of the following hold:
   1. *n* = #*E<sub>b</sub>*(**F**<sub>*p*</sub>) is prime (cofactor 1);
   2. *n* < *p*;
   3. the quadratic twist has order *p* + 1 + *t* = 3·*q* with *q* prime.
3. Output the first (*c*, *b*) found, scanning *c* first and then *b*.
4. *G* = (*x*<sub>0</sub>, *y*), where *x*<sub>0</sub> is the smallest positive integer for which *x*<sub>0</sub><sup>3</sup> + *b* is a square mod *p*, and *y* is the even square root.

The parameters: *k* = 383 gives (*c*, *b*) = (1694677, 14) and *G* = lift(3). *k* = 511 gives (*c*, *b*) = (66464101, 3) and *G* = (1, 2).

What each condition does:
- ***p* ≡ 7 (mod 12)** is equivalent to *p* ≡ 3 (mod 4) together with *p* ≡ 1 (mod 3).
  - *p* ≡ 3 (mod 4) makes square roots a single exponentiation, as in BIP340's lift_x.
  - *p* ≡ 1 (mod 3) provides the cube root of unity *beta* needed for the GLV endomorphism.
- ***n* < *p*** gives scalars the same spare top bit as field elements. secp256k1 also has *n* < *p*.
- **Scanning *b* upward is well defined.** Curves *E<sub>b</sub>* and *E<sub>b'</sub>* are isomorphic exactly when *b*/*b'* is a sixth power mod *p*, so each *p* has six isomorphism classes (the sextic twists). Scanning *b* = 1, 2, … reaches each class at its smallest representative, so "smallest *b*" leaves nothing to tune.
- **3·*q* is the best possible quadratic twist** for these curves. *p* ≡ 1 (mod 3) gives 4*p* = *t*<sup>2</sup> + 3*v*<sup>2</sup>, so *t* ≡ ±1 (mod 3). A prime *n* = *p* + 1 − *t* forces *t* ≡ 1 (mod 3). The twist order *p* + 1 + *t* is then divisible by 3: *y*<sup>2</sup> = *x*<sup>3</sup> − *b* has the 3-torsion points (0, ±√−*b*).
- **The generator rule fixes a published, explainable *G*.** Because *n* is prime, any non-identity point generates the group, so *G* only needs a public derivation. secp256k1's *G* has none.

**Regenerating secp256k1.**
- On secp256k1's prime template *p* = 2<sup>256</sup> − 2<sup>32</sup> − *c*, the same scan without condition 2.3 returns *c* = 977, *b* = 7: secp256k1's *p* and *b*. (Its generator differs: SEC 2 chose *G* separately, while this rule would pick *x* = 1.) secp256k1 predates twist-security criteria.
- With condition 2.3 applied, secp256k1 is skipped. Its twist order is 3<sup>2</sup> · 13<sup>2</sup> · 3319 · 22639 · *P*<sub>220</sub>, with twist rho ≈ 2<sup>108.7</sup>.
- The templates differ: these curves use 2<sup>*k*</sup> − *c*; secp256k1 uses 2<sup>256</sup> − 2<sup>32</sup> − *c*. Scan order and tie-breaking are identical.

**Reduction.** 2<sup>8L</sup> mod *p* = 2*c*. That is a 22-bit fold constant for bk383 over 6×64-bit limbs, and a 27-bit one for bk511 over 8×64-bit limbs. secp256k1's is `0x1000003d1` (33 bits).

### Encodings

- **Scalars** (secret keys, signature *s* values): *bytes(x)* with 0 ≤ *x* < *n*. Since *n* < 2<sup>8L−1</sup>, the top bit of a valid scalar encoding is always 0.
- **Field elements:** *bytes(x)* with 0 ≤ *x* < *p*.
- **Points** (`encode_point(P)`): *bytes*(*x(P)* + (*y(P)* mod 2)·2<sup>8L−1</sup>). The top bit of the first byte is the parity of *y*. The remaining 8*L*−1 bits are *x*. The point at infinity has no encoding.
- **Decoding** (`decode_point(b)`) fails unless all of the following hold:
  - *len(b)* = *L*.
  - Let *v* = *int(b)*, *t* = ⌊*v* / 2<sup>8L−1</sup>⌋, and *x* = *v* mod 2<sup>8L−1</sup>. Then *x* < *p*.
  - Let *c* = *x*<sup>3</sup> + *b* mod *p* and *y* = *c*<sup>(*p*+1)/4</sup> mod *p*. Then *y*<sup>2</sup> ≡ *c* (mod *p*).

  If *y* mod 2 ≠ *t*, set *y* = *p* − *y*. Return (*x*, *y*).

Every point except infinity has exactly one encoding, and every *L*-byte string decodes to at most one point.

The all-zero string never decodes. *x* = 0 is not on either curve: if *b* were a square, (0, ±√*b*) would be a point of order 3, contradicting prime *n*. *b* is a non-residue mod *p* for both curves. The all-zero encoding is therefore free to mean "point at infinity" in a future protocol that needs one. Nothing in this document uses it.

Implementations MUST validate every input point as `decode_point` does. *E*'s other four sextic twists have orders with small factors (see Security). An implementation that skips the curve-equation check, or that operates on points not obtained from `decode_point`, can leak secret keys through invalid-curve attacks.

With *p* ≡ 3 (mod 4), `decode_point` computes *y* = *c*<sup>(*p*+1)/4</sup> mod *p* for every *x*. If the *y*<sup>2</sup> ≡ *c* (mod *p*) check is skipped, an *x* for which *x*<sup>3</sup> + *b* is not a square yields a point on the quadratic twist, whose order is 3·*P*<sub>382</sub> (bk383) or 3·*P*<sub>510</sub> (bk511). The twist's cofactor 3 limits the leak to at most about 1.58 bits per query, and twist rho is 2<sup>189.7</sup> and 2<sup>253.7</sup> (see Security), so this case is far less damaging than the sextic twists. The MUST above still applies. The "public-key *x* not on the curve" and "*R* not on the curve" vectors in [bip-bk-schnorr](bip-bk-schnorr.md) test this check.

## Rationale

### Design goals

The curves keep secp256k1's structure, so that its optimized implementations, formulas, and intuitions carry over:
- short Weierstrass form *y*<sup>2</sup> = *x*<sup>3</sup> + *b* with *a* = 0 (*j*-invariant 0);
- a pseudo-Mersenne prime 2<sup>*k*</sup> − *c* with small *c*, so reduction is a single fold by a small constant;
- the GLV endomorphism (*x*, *y*) ↦ (*beta*·*x*, *y*) = *lambda*·(*x*, *y*);
- cheap square roots;
- prime order and cofactor 1.

On top of that they are at least as strong as secp256k1 on every SafeCurves-style criterion secp256k1 meets, and they have a strong quadratic twist, which secp256k1 lacks.

### Why 383 and 511 bits

- 383 and 511 are the largest sizes that leave one spare top bit in 48-byte and 64-byte field elements *and* scalars (thanks to *n* < *p*).
- That bit carries the *y* parity, so a full point costs no more bytes than an *x*-only point. Protocols need neither BIP340's implicit-even-*y* convention nor the parity bookkeeping that follows from it in tweaking (BIP341), key aggregation (BIP327), and adaptor signatures. *x*-only keys saved a byte on secp256k1; here they would save nothing.
- **Alternatives with more spare bits:** 381/509 (3 spare bits) or 376/504 (a whole flags byte, giving 47- or 63-byte coordinates plus a flags byte). The same rule produces curves at those sizes too. Each extra spare bit costs half a bit of rho security. We chose a single parity bit because no key-level flags are needed in our use; they are kept as documented alternatives.

### Performance

Validation cost is dominated by variable-base scalar multiplication. The relative costs below are **estimates** for libsecp256k1-grade implementations, made before any implementation existed. Measurements of libbkcurves are in bip-bk-tapscript (Validation weight): bk383 2.2–2.8× with portable C, and bk511 3.2–3.9× with assembly, at or below the estimate below, and 4.4–5.1× with portable C.

| Curve | Reduction | GLV | Estimated cost vs secp256k1 (absolute) | Per signature byte |
|---|---|---|---|---|
| secp256k1 | pseudo-Mersenne | yes | 1× | 1× |
| bk511 | pseudo-Mersenne | yes | ~3.5–4.5× | ~1.8–2.2× |
| P-521 | Mersenne 2<sup>521</sup>−1 | no | ~5–7× | ~2.5–3.5× |
| brainpoolP512t1 | random prime | no | ~12–18× | ~6–9× |

The ranking is structural:
- A Koblitz-style curve keeps both fast reduction and the GLV endomorphism. GLV halves the scalar length and saves roughly 1.3–1.5× in doublings.
- P-521's Mersenne prime gives excellent reduction, but it has no GLV endomorphism and a slightly larger field.
- Brainpool's random prime forces general modular reduction. Optimization does not close that gap.

### Why not other curves

- **P-521** (the proposal in Delving topic 3338):
  - its 521-bit order needs 66 bytes per scalar or point, 2 more than bk511 and 4 more per signature, and allows no 64-byte encoding;
  - its 521-bit order invites the nonce-bias pitfalls behind the PuTTY CVE class;
  - no GLV endomorphism;
  - NIST parameter-provenance concerns;
  - its quadratic twist has rho ≈ 2<sup>230</sup>, below its own rho of 2<sup>260.3</sup>.
- **Roasbeef's secp512k1** (*p* = 2<sup>512</sup> − 314258493, *b* = 7):
  - a valid curve: *p* and *n* are proven prime, cofactor 1, twist 3·*P*<sub>511</sub>, embedding degree *n* − 1;
  - it is the first hit of the rule at *k* = 512 with *b* fixed at 7;
  - rejected only because it uses all 512 bits, leaving no parity bit in a 64-byte element;
  - it has 0.5 bit more rho than bk511, and a 29-bit fold constant against bk511's 27.
- **Fixing *b* = 7 at 383 and 511:** gives *c* = 10386889 and *c* = 172034737, with a larger fold constant at 511. The smallest-*b* rule is just as rigid and yields smaller *c*.
- **Other 384-bit *j* = 0 proposals** (each called "secp384k1", each with different parameters):

  | Proposal | *p* | *b* | Selection | Twist |
  |---|---|---|---|---|
  | Finney-384 (Roasbeef/finneycurves) | 2<sup>384</sup> − 225114369 | 7 | *b* = 7 fixed, twist 3·prime | 3·*P*<sub>383</sub> |
  | yelhousni/secp384k1 | 2<sup>384</sup> − 3474933 | 11 | smallest *c*, then smallest *b*, twist 3·prime | 3·*P*<sub>383</sub> |
  | callebtc/secp384k1 | 2<sup>384</sup> − 25454517 | 10 | "NUMS" (rule not restated here) | 3·*q* |

  - The yelhousni curve states the same criteria as this document's rule, applied at *k* = 384. That is an independent arrival at the same rule; we have not recomputed its search.
  - All three use the full 384 bits, so a 48-byte encoding has no spare bit for parity.
  - The 512-bit member of the Finney family, Finney-512, is the secp512k1 discussed above.
  - Three different curves sharing one SECG-style name is a further reason this document uses its own names.
- **brainpoolP512t1** (RFC 5639):
  - pseudo-random parameters from π and *e* seeds via SHA-1;
  - the BADA55 analysis found procedure mismatches and coefficient overlaps at smaller sizes. These are transparency problems, not ECDLP breaks;
  - its random prime makes it structurally slow.
- **Ed448:**
  - cofactor 4, which needs a decaf-style wrapper;
  - RFC 8032 key derivation conflicts with BIP32-style derivation and tweaking.

### Constructing such curves

- Finding Koblitz-style curves of these sizes takes hours to days with PARI/GP or Sage. The point count for *j* = 0 needs no SEA algorithm: Cornacchia's algorithm on 4*p* = *t*<sup>2</sup> + 3*v*<sup>2</sup> gives the six candidate traces {±*t*, ±(*t*+3*v*)/2, ±(*t*−3*v*)/2}.
- The construction is reproducible from the rule alone, and other public candidates exist (Roasbeef's secp512k1 and its 384-bit analogue).
- The next hits of the rule, in scan order, are:
  - *k* = 383: (9070885, 12), then (10386889, 7);
  - *k* = 511: (97162357, 23), then (114231337, 39).

### Why these names

- `secpNNNk1` follows SECG's SEC 2 naming, and SEC 2 never defined these sizes. Using that form would still suggest SECG standardization, which these curves do not have.
- The names avoid the existing numeric curve names in this range: M-383, Curve383187, E-382, M-511, P-384, P-521, and E-521.

## Security

| Property | bk383 | bk511 | Method |
|---|---|---|---|
| *p* prime | proven | proven | ECPP certificate in [bip-bk-curves/certs](bip-bk-curves/certs) |
| *n* prime, cofactor 1 | proven | proven | ECPP certificate; *n*·*G* = ∞; order cross-checked with PARI `ellcard` |
| Not anomalous (*n* ≠ *p*) | yes | yes | direct |
| Quadratic twist | 3·*P*<sub>382</sub>, proven | 3·*P*<sub>510</sub>, proven | ECPP certificate on the prime *q* |
| Rho (with the order-6 automorphism speedup) | 2<sup>190.5</sup> | 2<sup>254.5</sup> | √(π*n*/12) |
| Twist rho | 2<sup>189.7</sup> | 2<sup>253.7</sup> | √(π*q*/12), on the twist's largest prime-order subgroup |
| Embedding degree ord<sub>*n*</sub>(*p*) | exactly (*n* − 1)/10 | exactly *n* − 1 | full factorization of *n* − 1, all factors proven prime |
| CM discriminant | −3 | −3 | same as secp256k1; no known attack |
| Rigidity | full | full | Selection rule |

Factorization of *n* − 1 for bk511: 2<sup>3</sup> · 3<sup>2</sup> · 1451 · 2011010467 · 2306037724141815431563 · 5884780700394733652945328195658870697 · 2351347696777653821414374726748581307831974357408568509450034256312608763577896599.

| Curve | Rho | Twist rho | Twist structure |
|---|---|---|---|
| secp256k1 | 2<sup>127.0</sup> | 2<sup>108.7</sup> | 3<sup>2</sup>·13<sup>2</sup>·3319·22639·*P*<sub>220</sub> |
| bk383 | 2<sup>190.5</sup> | 2<sup>189.7</sup> | 3·*P*<sub>382</sub> |
| P-384 | 2<sup>191.8</sup> | 2<sup>191.8</sup> | |
| bk511 | 2<sup>254.5</sup> | 2<sup>253.7</sup> | 3·*P*<sub>510</sub> |
| secp512k1 (Roasbeef) | 2<sup>255.0</sup> | ≈ 2<sup>254.2</sup> | 3·*P*<sub>511</sub> |
| P-521 | 2<sup>260.3</sup> | 2<sup>230</sup> | |

Known limitations:
- **The other four sextic twists are not fully factored, and several have orders with small factors.** This is unavoidable for *j* = 0: a twist whose *b'* is a square has order divisible by 3, and one whose *b'* is a cube has even order. secp256k1 has the same property. Hence the point-validation requirement in Encodings.
- **SafeCurves criteria that secp256k1 also fails remain failed.**
  - There is no Montgomery or Edwards form, so no Montgomery ladder and no complete Edwards formulas. Complete Renes–Costello–Batina formulas for *a* = 0 exist (constant 3*b*).
  - There is no Elligator-style indistinguishability.
  - Both curves also fail the SafeCurves CM-discriminant criterion, which requires |*D*| > 2<sup>100</sup> ([SafeCurves: CM field discriminants](https://safecurves.cr.yp.to/disc.html)). Their CM discriminant is *D* = −3, so |*D*| = 3, as for secp256k1.
- **The hedge is correlated with secp256k1 on *j* = 0.** Both curves share *j* = 0 and CM discriminant −3 with secp256k1, including the order-6 automorphism behind GLV. Any attack specific to *j* = 0 curves would apply to secp256k1 and to these curves alike, so they do not hedge against that class of attack. Some regulators treat *j* = 0 curves with suspicion for this kind of reason; see Koshelev and Sansò, [Endomorphisms for Faster Cryptography on Elliptic Curves of Moderate CM Discriminants](https://eprint.iacr.org/2024/1985).
- **Limb headroom.** A single spare bit leaves saturated 64-bit-limb implementations almost no room for lazy additions. Unsaturated limbs (8×52 = 416 bits for bk383, 10×52 = 520 bits for bk511) give more headroom than secp256k1's 5×52 layout.
- **Key derivation must be full-width.** A secret key derived from a 256-bit seed or BIP32 scalar and padded into the group lies in a known interval of size 2<sup>256</sup>, where generic discrete logarithms cost about 2<sup>128</sup>. That would forfeit what the larger curves add. Hierarchical derivation for these curves needs its own full-width, curve-separated rules for chain codes, public derivation and fingerprints. Descriptors, PSBT and hardware signers, which assume 32-byte scalars, need the same. That work is outside this BIP.
- **Quantum attacks.** Neither curve resists a quantum computer large enough to run Shor's algorithm at these sizes.

### Rigidity disclosure

This section records how bk383 and bk511 were selected, so that the choices can be checked and reproduced.

#### Search space

The search covered 16 bit lengths, *k* = 376–383 and *k* = 504–511, under two rules for *b*: the smallest-*b* rule stated in Selection rule, and the same rule with *b* fixed at 7 (the rule behind Roasbeef's Finney-384 and secp512k1). That is 32 candidates in all. At *k* = 377, 504 and 506 the *b* = 7 candidate is the same curve as the smallest-*b* candidate (isomorphic, with the same *p* and *n*), so there are 29 distinct curves.

#### Rules and their precedence

The rules below are applied in this order. Items 1–3 fix the shape, the prime form and the size; items 4–10 are the search; item 11 lists checks reported for the output; item 12 fixes the generator.

1. **Curve shape.** *y*<sup>2</sup> = *x*<sup>3</sup> + *b* (*a* = 0, *j* = 0), the shape of secp256k1, so that its implementation techniques and the GLV endomorphism carry over.
2. **Prime form.** *p* = 2<sup>*k*</sup> − *c*, a pseudo-Mersenne prime, so reduction is one fold by the small constant *c*.
3. **Bit length *k*.** Field elements and scalars are serialized in 48 bytes (*k* = 376–383) or 64 bytes (*k* = 504–511). One spare top bit is needed, for the *y* parity. 383 and 511 are the largest sizes that leave one spare bit in both field elements and scalars, so they keep the most rho security available with that bit. Sizes with more spare bits (for example 381/509 with 3, or 376/504 with 8) were kept as documented alternatives; each extra spare bit costs half a bit of rho. The archive notes that 381/509 was the previous recommendation.
4. **Search direction for *c*.** *c* = 1, 2, 3, … in increasing order, so *p* descends from 2<sup>*k*</sup> and the first hit has the smallest *c*.
5. **Prime and congruence conditions.** *p* must be prime and *p* ≡ 7 (mod 12), that is *p* ≡ 3 (mod 4) and *p* ≡ 1 (mod 3): single-exponentiation square roots, and the cube root of unity for GLV.
6. **Search order for *b*.** *b* = 1, 2, 3, … in increasing order; the smallest *b* whose curve meets items 7–9 is taken. Because *E<sub>b</sub>* ≅ *E<sub>b'</sub>* exactly when *b*/*b'* is a sixth power mod *p*, this reaches each of the six isomorphism classes at its smallest representative. The *b* = 7 variants replace this step with *b* = 7.
7. **Group order.** *n* = #*E<sub>b</sub>*(**F**<sub>*p*</sub>) must be prime (cofactor 1).
8. **Scalar range.** *n* < *p*, so scalars keep the same spare top bit as field elements.
9. **Twist criterion.** The quadratic twist must have order 3·*q* with *q* prime, the best possible for these curves. This is the only condition added beyond those that generate secp256k1.
10. **First hit.** The scan takes the first (*c*, *b*) found, scanning *c* first and then *b*.
11. **Post-selection checks (not filters).** The CM discriminant is −3 for every *j* = 0 curve, so it cannot separate candidates. The embedding degree and the other CM and embedding checks did not influence selection or rejection. They are reported checks only.
12. **Generator.** *G* = (*x*<sub>0</sub>, *y*), where *x*<sub>0</sub> is the smallest positive integer for which *x*<sub>0</sub><sup>3</sup> + *b* is a square mod *p*, and *y* is the even square root (BIP340's lift_x). The two curves get different *x*<sub>0</sub> because this depends on *p* and *b*:
    - bk383 (*b* = 14): *x* = 1 gives 1 + 14 = 15, and *x* = 2 gives 8 + 14 = 22; neither is a square mod *p*. *x* = 3 gives 27 + 14 = 41, which is a square. So *G* = lift_x(3).
    - bk511 (*b* = 3): *x* = 1 gives 1 + 3 = 4 = 2<sup>2</sup>, a square. So *G* = lift_x(1) = (1, 2).

#### The same procedure reproduces secp256k1

On secp256k1's prime template *p* = 2<sup>256</sup> − 2<sup>32</sup> − *c*, the same scan without the twist criterion (item 9) returns *c* = 977, *b* = 7: secp256k1's *p* and *b*. With the twist criterion, secp256k1 is skipped, because its twist order is 3<sup>2</sup> · 13<sup>2</sup> · 3319 · 22639 · *P*<sub>220</sub>. The scan direction and tie-breaking are the same; only the prime template differs (see Selection rule).

#### Candidates and why each was not selected

| *k* | Rule | *c* | *b* | Spare top bits | *G<sub>x</sub>* | Rho | Fold constant bits | Embedding degree | Outcome |
|---|---|---|---|---|---|---|---|---|---|
| 376 | smallest *b* | 10380273 | 5 | 8 | 2 | 2<sup>187.0</sup> | 32 | ≥ 2<sup>34.81</sup> (lower bound) | not selected: 8 spare bits, where one flag bit is enough |
| 376 | *b* = 7 fixed | 30329313 | 7 | 8 | 1 | 2<sup>187.0</sup> | 33 | ≥ 2<sup>94.08</sup> (lower bound) | not selected: 8 spare bits, where one flag bit is enough |
| 377 | smallest *b* | 26332369 | 5 | 7 | 3 | 2<sup>187.5</sup> | 32 | exact: *n* − 1 | not selected: 7 spare bits, where one flag bit is enough; same curve as the *b* = 7 candidate at this *k* |
| 377 | *b* = 7 fixed | 26332369 | 7 | 7 | 1 | 2<sup>187.5</sup> | 32 | lower bound only (*k* > 10000) | not selected: 7 spare bits, where one flag bit is enough |
| 378 | smallest *b* | 1693533 | 3 | 6 | 1 | 2<sup>188.0</sup> | 27 | exact: *n* − 1 | not selected: 6 spare bits, where one flag bit is enough |
| 378 | *b* = 7 fixed | 42623865 | 7 | 6 | 1 | 2<sup>188.0</sup> | 32 | ≥ 2<sup>47.4</sup> (lower bound) | not selected: 6 spare bits, where one flag bit is enough |
| 379 | smallest *b* | 24751789 | 10 | 5 | 1 | 2<sup>188.5</sup> | 30 | exact: (*n* − 1)/2 | not selected: 5 spare bits, where one flag bit is enough |
| 379 | *b* = 7 fixed | 28141645 | 7 | 5 | 2 | 2<sup>188.5</sup> | 30 | exact: (*n* − 1)/2 | not selected: 5 spare bits, where one flag bit is enough |
| 380 | smallest *b* | 5445729 | 13 | 4 | 2 | 2<sup>189.0</sup> | 27 | exact: *n* − 1 | not selected: 4 spare bits, where one flag bit is enough |
| 380 | *b* = 7 fixed | 167957589 | 7 | 4 | 2 | 2<sup>189.0</sup> | 32 | ≥ 2<sup>139.12</sup> (lower bound) | not selected: 4 spare bits, where one flag bit is enough |
| 381 | smallest *b* | 25456573 | 11 | 3 | 2 | 2<sup>189.5</sup> | 28 | exact: (*n* − 1)/2 | not selected: 3 spare bits, where one flag bit is enough |
| 381 | *b* = 7 fixed | 111515485 | 7 | 3 | 2 | 2<sup>189.5</sup> | 30 | exact: (*n* − 1)/2 | not selected: 3 spare bits, where one flag bit is enough |
| 382 | smallest *b* | 1017885 | 12 | 2 | 1 | 2<sup>190.0</sup> | 22 | ≥ 2<sup>130.63</sup> (lower bound) | not selected: 2 spare bits, where one flag bit is enough |
| 382 | *b* = 7 fixed | 5621253 | 7 | 2 | 3 | 2<sup>190.0</sup> | 25 | exact: (*n* − 1)/216 | not selected: 2 spare bits, where one flag bit is enough |
| 383 | smallest *b* | 1694677 | 14 | 1 | 3 | 2<sup>190.5</sup> | 22 | exact: (*n* − 1)/10 | **selected** |
| 383 | *b* = 7 fixed | 10386889 | 7 | 1 | 1 | 2<sup>190.5</sup> | 25 | exact: (*n* − 1)/6 | not selected: *b* = 7 fixed gives a larger *c* than the smallest-*b* rule |
| 504 | smallest *b* | 11807397 | 7 | 8 | 3 | 2<sup>251.0</sup> | 32 | exact: (*n* − 1)/3 | not selected: 8 spare bits, where one flag bit is enough; same curve as the *b* = 7 candidate at this *k* |
| 504 | *b* = 7 fixed | 11807397 | 7 | 8 | 3 | 2<sup>251.0</sup> | 32 | lower bound only (*k* > 10000) | not selected: 8 spare bits, where one flag bit is enough |
| 505 | smallest *b* | 11086561 | 12 | 7 | 1 | 2<sup>251.5</sup> | 31 | exact: (*n* − 1)/2 | not selected: 7 spare bits, where one flag bit is enough |
| 505 | *b* = 7 fixed | 378300265 | 7 | 7 | 1 | 2<sup>251.5</sup> | 36 | exact: (*n* − 1)/64 | not selected: 7 spare bits, where one flag bit is enough |
| 506 | smallest *b* | 52882965 | 3 | 6 | 1 | 2<sup>252.0</sup> | 32 | exact: *n* − 1 | not selected: 6 spare bits, where one flag bit is enough; same curve as the *b* = 7 candidate at this *k* |
| 506 | *b* = 7 fixed | 52882965 | 7 | 6 | 3 | 2<sup>252.0</sup> | 32 | lower bound only (*k* > 10000) | not selected: 6 spare bits, where one flag bit is enough |
| 507 | smallest *b* | 249601 | 5 | 5 | 3 | 2<sup>252.5</sup> | 23 | ≥ 2<sup>64.73</sup> (lower bound) | not selected: 5 spare bits, where one flag bit is enough |
| 507 | *b* = 7 fixed | 27569569 | 7 | 5 | 1 | 2<sup>252.5</sup> | 30 | ≥ 2<sup>171.11</sup> (lower bound) | not selected: 5 spare bits, where one flag bit is enough |
| 508 | smallest *b* | 47263677 | 23 | 4 | 1 | 2<sup>253.0</sup> | 30 | exact: (*n* − 1)/3 | not selected: 4 spare bits, where one flag bit is enough |
| 508 | *b* = 7 fixed | 195286113 | 7 | 4 | 1 | 2<sup>253.0</sup> | 32 | ≥ 2<sup>129.58</sup> (lower bound) | not selected: 4 spare bits, where one flag bit is enough |
| 509 | smallest *b* | 9545545 | 19 | 3 | 3 | 2<sup>253.5</sup> | 27 | ≥ 2<sup>48.56</sup> (lower bound) | not selected: 3 spare bits, where one flag bit is enough |
| 509 | *b* = 7 fixed | 684172513 | 7 | 3 | 1 | 2<sup>253.5</sup> | 33 | ≥ 2<sup>45.55</sup> (lower bound) | not selected: 3 spare bits, where one flag bit is enough |
| 510 | smallest *b* | 105462021 | 12 | 2 | 1 | 2<sup>254.0</sup> | 29 | exact: *n* − 1 | not selected: 2 spare bits, where one flag bit is enough |
| 510 | *b* = 7 fixed | 126694413 | 7 | 2 | 4 | 2<sup>254.0</sup> | 29 | exact: *n* − 1 | not selected: 2 spare bits, where one flag bit is enough |
| 511 | smallest *b* | 66464101 | 3 | 1 | 1 | 2<sup>254.5</sup> | 27 | exact: *n* − 1 (see Security) | **selected** |
| 511 | *b* = 7 fixed | 172034737 | 7 | 1 | 1 | 2<sup>254.5</sup> | 29 | ≥ 2<sup>64.72</sup> (lower bound) | not selected: *b* = 7 fixed gives a larger *c* than the smallest-*b* rule |

The next hits of the rule, in scan order:

| *k* | Rule | First hits (*c*, *b*), in scan order |
|---|---|---|
| 383 | b = 7 fixed | (10386889, 7) |
| 383 | smallest b | (1694677, 14), (9070885, 12), (10386889, 7) |
| 384 | b = 7 fixed | (225114369, 7), (280709265, 7) |
| 384 | smallest b | (3474933, 11), (25454517, 10), (51313845, 3) |
| 511 | b = 7 fixed | (172034737, 7) |
| 511 | smallest b | (66464101, 3), (97162357, 23), (114231337, 39) |
| 512 | b = 7 fixed | (314258493, 7), (322521573, 7) |
| 512 | smallest b | (115401765, 3), (119884509, 12), (130969305, 17) |

Reasons, as recorded:
- **Other sizes (376–382, 504–510).** These leave more than one spare bit. One flag bit is enough for the *y* parity, and each extra spare bit costs half a bit of rho, so the largest sizes with one spare bit, 383 and 511, were chosen. The smaller sizes are documented alternatives.
- ***b* = 7 at 383 and 511.** These give *c* = 10386889 and *c* = 172034737, with fold constants of 25 and 29 bits, against 22 and 27 bits for the smallest-*b* curves. The smallest-*b* rule is just as rigid and yields the smaller *c*.
- **Later hits at the same size.** They come after the first hit in scan order, so the rule does not reach them.
- **Full 384- and 512-bit sizes.** Other proposals at these sizes (Finney-384, yelhousni and callebtc secp384k1, Roasbeef's secp512k1) use every bit, leaving no spare bit for parity (see Why not other curves).
- **Embedding degree.** The embedding degree and the other CM and embedding checks did not influence selection or rejection. They are reported checks only.

#### How the choices were settled

The target size was always about 384 bits and about 512 bits, with at least one spare flag bit. Early on we expected to want 3–8 flag bits, and we went back and forth on the bit count over several iterations. Once both the 383-bit and 511-bit candidates looked good, and it was clear that a single flag bit (the *y* parity) is enough, we chose maximum curve bits with the minimum number of flag bits. We could not justify giving up curve bits for extra flag bits. The one-flag-bit rule was settled after the candidate tables for multiple sizes had been seen.

The twist criterion was adopted as soon as we learned of it, and it was never relaxed.

The *b* rule was settled gradually. We first leaned toward reusing secp256k1's *b* = 7, then concluded that a small *c*, for implementation usability, mattered more than matching secp256k1's *b*, so we chose smallest *b* over *b* = 7. That choice was made after the *b* = 7 and smallest-*b* candidates had been compared.

The prime form 2<sup>*k*</sup> − *c* and the generator rule were not chosen after seeing outputs.

The variants counted in the estimate of about 2<sup>9</sup>–2<sup>10</sup> are:

- 8 sizes per security level;
- the prime template (2<sup>*k*</sup> − *c* versus 2<sup>*k*</sup> − 2<sup>32</sup> − *c*);
- the *b* rule (smallest *b* versus *b* = 7);
- the twist clause on or off;
- *p* ≡ 3 (mod 4) required or not;
- scan order.

That is about 2<sup>8</sup> per level, or about 2<sup>9</sup>–2<sup>10</sup> overall. For comparison, the BADA55 analysis counts 294912 ≈ 2<sup>18</sup> choices that an author of a "minimal" curve standard can plausibly argue for ([How to manipulate curve standards](https://bada55.cr.yp.to/bada55-20150927.pdf), §6.9).

#### Reproducing the selection

The search scripts are not yet in this repository ("The search scripts are to be published with this BIP", Reproduction). The commands below are from the computation archive. They need PARI/GP 2.15 or later and Python 3.

PARI/GP, using `koblitz.gp` (search) and `derive.gp` (parameters):

```
gp -q
read("koblitz.gp"); read("derive.gp");
search(256, 2^32, 0, 0, 1)   \\ secp256k1 check: [[977, 7]]
search(383, 0, 1, 0, 3)      \\ smallest b, first 3 hits
search(511, 0, 1, 0, 3)
search(383, 0, 1, 7, 1)      \\ b = 7 fixed
search(511, 0, 1, 7, 1)
```

The arguments are `search(k, off, tw, fixb, want)`: `off` is the 2<sup>32</sup> term of the prime template, `tw` turns on the twist criterion, and `fixb` is 0 for smallest *b* or the fixed *b*.

Pure Python, independent of PARI (`koblitz.py`):

```
python3 koblitz.py search 256 --off32 --no-twist   # secp256k1 check: c=977, b=7
python3 koblitz.py search 383 --want 3
python3 koblitz.py search 511 --want 3
python3 koblitz.py search 383 --b 7
python3 koblitz.py search 511 --b 7
```

For every size, `python3 build_curves.py` collects the first hits, `JOBS=4 SECS=25 ./run_derive.sh` derives the parameters, and `python3 assemble.py && python3 koblitz.py verify results.json` merges and re-checks every constant. The generator is recomputed by `derive.gp` as the smallest *x* ≥ 1 with *x*<sup>3</sup> + *b* a square, taking the even *y*.

## Reproduction

All numbers were verified twice: with PARI/GP and with an independent pure-Python implementation.

Tools used: PARI/GP 2.17.2 (`ellcard`, `primecert`/`primecertisvalid`, `znorder`), GMP-ECM 7.0.6, and Python 3.13 (standard library only). The 37-digit factor of bk511's *n* − 1 was found by GMP-ECM at B1 = 3·10<sup>6</sup>, and the remaining cofactor was proven prime with PARI.

The independent search reproduces the rule's first hit at every size from 376 to 383 and from 504 to 511. The GLV checks cover:
- *lambda*·*G* = (*beta*·*G<sub>x</sub>*, *G<sub>y</sub>*);
- *a<sub>i</sub>* + *b<sub>i</sub>*·*lambda* ≡ 0 (mod *n*);
- |det| = *n*;
- 20,000 random scalar splits, all within 191 or 255 bits.

[bip-bk-curves/certs](bip-bk-curves/certs) holds ECPP primality certificates for *p*, *n* and the twist's *q* of both curves, and for the two large factors of bk511's *n* − 1. Each comes in Primo format and in PARI's. `verify_primo.py` checks them with the Python standard library alone, and `check_certs.gp` with PARI. The search scripts are to be published with this BIP.

## Reference implementation

[bip-bk-schnorr/reference.py](bip-bk-schnorr/reference.py) (pure Python, variable-time, not for production) implements the group law and encodings. Its `check_curve` re-derives:
- *p* ≡ 7 (mod 12);
- *G* is on the curve and is the smallest valid *x*, with even *y*;
- *n*·*G* = ∞;
- the cube-root and GLV relations;
- the single spare bit.

libbkcurves, a port of libsecp256k1 to both curves, is the C implementation that Bitcoin Core and rbitcoin use for bip-bk-tapscript; its benchmarks are in bip-bk-tapscript (Validation weight).

## Acknowledgements

fractalencrypt independently reviewed the curves, their selection rule, bip-bk-schnorr and bip-bk-tapscript, and their corrections improved all three documents.

## Copyright

This document is licensed under the 2-clause BSD license.
