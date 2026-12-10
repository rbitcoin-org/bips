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
- **Limb headroom.** A single spare bit leaves saturated 64-bit-limb implementations almost no room for lazy additions. Unsaturated limbs (8×52 = 416 bits for bk383, 10×52 = 520 bits for bk511) give more headroom than secp256k1's 5×52 layout.
- **Key derivation must be full-width.** A secret key derived from a 256-bit seed or BIP32 scalar and padded into the group lies in a known interval of size 2<sup>256</sup>, where generic discrete logarithms cost about 2<sup>128</sup>. That would forfeit what the larger curves add. Hierarchical derivation for these curves needs its own full-width, curve-separated rules for chain codes, public derivation and fingerprints. Descriptors, PSBT and hardware signers, which assume 32-byte scalars, need the same. That work is outside this BIP.
- **Quantum attacks.** Neither curve resists a quantum computer large enough to run Shor's algorithm at these sizes.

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
