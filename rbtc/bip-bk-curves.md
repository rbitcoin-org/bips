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
- Existing tooling such as MuSig2-style and FROST-style protocols can follow with few changes.

## Specification

### Notation

- *p* is the field prime, *n* the group order, *G* the generator, and *b* the curve constant.
- *L* is the encoding length in bytes: 48 for bk383 and 64 for bk511.
- *bytes(x)* is the *L*-byte big-endian encoding of an integer 0 ≤ *x* < 2<sup>8L-1</sup>. *int(b)* is its inverse.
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

The GLV lattice bases and the rounding constants are given in the reference material ([curves-spec.md](curves-spec.md)). They are not normative: they are an implementation optimization and do not affect any result.

### Selection rule

For *k* ∈ {383, 511}:
1. Scan *c* = 1, 2, 3, … with *p* = 2<sup>*k*</sup> − *c*.
2. Take the first *c* for which some *b* ≥ 1 satisfies all of the conditions below.
3. Then take the smallest such *b*.

The conditions:
1. *p* is prime and *p* ≡ 7 (mod 12). Equivalently, *p* ≡ 3 (mod 4), which gives square roots by a single exponentiation, and *p* ≡ 1 (mod 3), which gives the GLV endomorphism.
2. #*E* = *n* is prime (cofactor 1), and *n* < *p*.
3. The order of the quadratic twist is 3 times a prime. That is the best possible for *j* = 0 curves with *p* ≡ 3 (mod 4).

*G* is the point with the smallest *x* ≥ 1 on the curve, with even *y*.

Applied to secp256k1's template *p* = 2<sup>256</sup> − 2<sup>32</sup> − *c* without condition 3, the same procedure returns *c* = 977, *b* = 7, which is secp256k1 itself.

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

## Rationale

**Why *a* = 0 Koblitz curves.**
- The GLV endomorphism roughly halves the number of doublings in variable-base scalar multiplication, as it does in libsecp256k1. The NIST prime curves (*a* = −3) have no such endomorphism.
- The CM discriminant −3 is the same as secp256k1's. Its order-6 automorphism group speeds Pollard rho by √6. The security figures below already account for that.

**Why 383 and 511 bits rather than 384 and 512.**
- One spare bit in the encoding holds the *y* parity for free.
- A full point therefore costs no more bytes than an *x*-only point. Protocols need neither BIP340's implicit-even-*y* convention nor the parity bookkeeping that follows from it in tweaking and aggregation.
- The cost is a fraction of a bit of security.

**Why encode *y* parity rather than adopt *x*-only keys.**
- *x*-only keys saved a byte on secp256k1. Here they would save nothing.
- They cost real complexity in BIP341 tweaks, BIP327 key aggregation, and adaptor signatures.

**Why a rigid selection rule.**
- The rule leaves no room to choose a weak curve.
- Anyone can reproduce the parameters from the rule alone.
- It is the same rule that, applied to secp256k1's template, yields secp256k1.

**Why not P-384, P-521, Ed448, or other published curves.**
- P-384 and P-521 (*a* = −3) have no GLV endomorphism.
- Ed448 has cofactor 4. It would need a decaf-style wrapper, and RFC 8032 key derivation conflicts with BIP32-style derivation and tweaking.
- Their implementations share little with libsecp256k1.

**Why these names.**
- `secpNNNk1` is the SECG naming convention for curves standardized in SEC 2. These curves are not SECG curves, so they get names of their own.
- The names also avoid the existing numeric names in this size range: M-383, Curve383187, E-382, M-511, P-384, P-521, and E-521.

## Security

| Property | bk383 | bk511 |
|---|---|---|
| *p*, *n* prime | proven (ECPP certificates; to be published with this BIP) | proven (ECPP certificates; to be published with this BIP) |
| Cofactor | 1 | 1 |
| Pollard rho (with order-6 automorphisms) | 2<sup>190.53</sup> | 2<sup>254.53</sup> |
| Quadratic twist | 3 · (382-bit prime), rho 2<sup>190.53</sup> | 3 · (510-bit prime), rho 2<sup>254.53</sup> |
| Trace of Frobenius | 193 bits (not anomalous, *n* ≠ *p*) | 256 bits (not anomalous, *n* ≠ *p*) |
| Embedding degree | (*n* − 1)/10 | *n* − 1 (maximal) |

- **MOV / Frey–Rück pairing transfers** are infeasible for both curves, given these embedding degrees.
- **The factorization of *n* − 1 for bk511** is 2<sup>3</sup> · 3<sup>2</sup> · 1451 · 2011010467 · 2306037724141815431563 · 5884780700394733652945328195658870697 · 2351347696777653821414374726748581307831974357408568509450034256312608763577896599, with all factors proven prime.
- **Twists not analyzed:** the other four sextic twists are not fully factored, as is also true of secp256k1. They matter only to implementations that skip point validation, which this specification forbids: `decode_point` always validates.

Neither curve offers security against a quantum computer large enough to run Shor's algorithm at these sizes.

## Reference implementation

[bk/reference.py](bk/reference.py) (pure Python, variable-time, not for production) implements the group law and encodings. Its `check_curve` re-derives:
- *p* ≡ 7 (mod 12);
- *G* is on the curve and is the smallest valid *x*, with even *y*;
- *n*·*G* = ∞;
- the cube-root and GLV relations;
- the single spare bit.

A constant-time implementation in the style of libsecp256k1 is future work. It is a prerequisite for benchmarks and for any consensus use.

## Copyright

This document is licensed under the 2-clause BSD license.
