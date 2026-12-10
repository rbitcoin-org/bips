# bk383 and bk511: Koblitz-style curves with one flag bit

Both curves are y^2 = x^3 + b over a prime field (j = 0, like secp256k1), with prime order, cofactor 1, and a GLV endomorphism lambda*(x, y) = (beta*x, y). Each leaves one spare top bit in 48-byte (383) and 64-byte (511) field elements and scalars, e.g. for a y-parity flag.

### Selection rule (rigid)

For k in {383, 511}: scan c = 1, 2, 3, ... with p = 2^k - c and take the first c for which some b exists satisfying everything below. Then take the smallest such b >= 1:

1. p prime, p ≡ 7 (mod 12) (so p ≡ 1 mod 3 for GLV and p ≡ 3 mod 4 for simple square roots).
2. #E = n prime (cofactor 1), n < p, n ≠ p.
3. Quadratic twist order = 3 * prime (the best possible for j = 0 with p ≡ 3 mod 4).

G is the point with the smallest x >= 1 on the curve, with even y (BIP340 lift_x).
Without clause 3, on secp256k1's template p = 2^256 - 2^32 - c, the same procedure returns c = 977, b = 7: secp256k1.

GLV decomposition: k = k1 + k2*lambda (mod n) with c1 = round(k*g1 / 2^shift), c2 = round(k*g2 / 2^shift), k1 = k - c1*a1 - c2*a2, k2 = -c1*b1 - c2*b2 (libsecp256k1 convention); |k1|, |k2| are about half of n's bits.

## bk383

Curve: E: y^2 = x^3 + 14 over F_p, a = 0.

| property | value |
|---|---|
| p | 2^383 - 1694677 (c = 0x19dbd5, 21 bits) |
| p bits / p mod 12 | 383 / 7 (p ≡ 3 mod 4: sqrt = a^((p+1)/4); p ≡ 1 mod 3: GLV) |
| n bits | 383, n < p: True |
| cofactor | 1 |
| serialization | 48 bytes; spare top bits: field 1, scalar 1 |
| reduction | 2^383 ≡ c mod p; fold constant for 64-bit limbs = 0x33b7aa (22 bits) |
| CM discriminant | -3 (same as secp256k1) |
| trace t | 0x162c3a0c7df70d21f2a4d23fad59acf87e2afeeade70bf901 (193 bits) |
| rho security (with order-6 automorphisms) | 2^190.53 |
| quadratic twist | 3 * P382, rho 2^189.74 (prime subgroup) |
| p, n primality | proven (ECPP certificates in verify-kit/work/certs) |
| embedding degree | exact = 0xccccccccccccccccccccccccccccccccccccccccccccccca952d65269a7eafce22b7c66eaa3b80c02ee6821cf490451 |
| generator rule | smallest x>=1 with x^3+b square mod p; even y (BIP340 lift_x) |

```
p         = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe6242b
a         = 0
b         = 14
n         = 0x7ffffffffffffffffffffffffffffffffffffffffffffffe9d3c5f38208f2de0d5b2dc052a6530781d50115218da2b2b
Gx        = 0x3
Gy        = 0x5d03d637b109e79873cc7854abd9d351fbcb19b042897d1f8837103e47e5db40163cea4797fde52cfe623d25f0a29458
beta      = 0x2fc3bfac54427934df2d3fc5284614a5649f8bf7e95ab7ef046e45eae2dbdefdaefb72c3d76297df33551abd4cc70fff
lambda    = 0x5ff2a46a591f6f99f566dd53fc649ffe6fb1a9b63923aa0b9b5bf40a2788e7335fed8ac4d8809461f81f22e3d7172eb1
glv_a1    = 0x9c896272af60ce6c299dcef0ee1ee5c83406c84724e98ed5
glv_b1    = -0x29b0dbe280af3546d7118618f95d03f77aa25e1f9d38db55
glv_a2    = 0x29b0dbe280af3546d7118618f95d03f77aa25e1f9d38db55
glv_b2    = 0xc63a3e55301003b300af5509e77be9bfaea92666c2226a2a
glv_g1    = 0x18c747caa60200766015eaa13cef7d37f5d524ccd8444d4584ad01439ca6630386889ad30051ce33227931f1ab1b164ef
glv_g2    = 0x5361b7c5015e6a8dae230c31f2ba07eef544bc3f3a71b6aae719afd72718e70ef2e6b1c9dd5b65ccc5b39635b44daaa8
glv_shift = 576
twist_n   = 0x80000000000000000000000000000000000000000000000162c3a0c7df70d21f2a4d23fad59acf87e2afeeade6f21d2d
twist_fac = 3 * 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab20ebe0429fd0460a636f0bfe47339a82a0e54f8f4cfb5f0f
```

## bk511

Curve: E: y^2 = x^3 + 3 over F_p, a = 0.

| property | value |
|---|---|
| p | 2^511 - 66464101 (c = 0x3f62965, 26 bits) |
| p bits / p mod 12 | 511 / 7 (p ≡ 3 mod 4: sqrt = a^((p+1)/4); p ≡ 1 mod 3: GLV) |
| n bits | 511, n < p: True |
| cofactor | 1 |
| serialization | 64 bytes; spare top bits: field 1, scalar 1 |
| reduction | 2^511 ≡ c mod p; fold constant for 64-bit limbs = 0x7ec52ca (27 bits) |
| CM discriminant | -3 (same as secp256k1) |
| trace t | 0x956e6fbf440428bacd4547270492ffb2abf83f6a5729f24bcf054445a04c6a33 (256 bits) |
| rho security (with order-6 automorphisms) | 2^254.53 |
| quadratic twist | 3 * P510, rho 2^253.74 (prime subgroup) |
| p, n primality | proven (ECPP certificates in verify-kit/work/certs) |
| embedding degree | exact = n - 1 = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c68 (n-1 = 2^3 · 3^2 · 1451 · 2011010467 · 2306037724141815431563 · 5884780700394733652945328195658870697 · 2351347696777653821414374726748581307831974357408568509450034256312608763577896599, all proven prime) |
| generator rule | smallest x>=1 with x^3+b square mod p; even y (BIP340 lift_x) |

```
p         = 0x7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc09d69b
a         = 0
b         = 3
n         = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69
Gx        = 0x1
Gy        = 0x2
beta      = 0x392f67a18414fa9c6b3f7e3b2567932ec1e3f5b4d86058db182dcd2c4a984e46d4a261a0b077a6c5806bee54d32c57204cfdf61a9716a2947cc42b41e670c85d
lambda    = 0x5ecf812e229f6d12699ba6127ff94bb7678ee749dd2132807812632105c7957dfba964ccf900e480e25195e574a5f08aeaab1b67e6a1218335d92307ead1b890
glv_a1    = 0xa9e8d3264de46b39052328925199183c173480fd9079c923b5f34d1102897dc9
glv_b1    = -0x147a636709e0427e37dde16b4d0618896b3c4193394fd6d7e6ee08cb623d1398
glv_a2    = 0x147a636709e0427e37dde16b4d0618896b3c4193394fd6d7e6ee08cb623d1398
glv_b2    = 0xbe63368d57c4adb73d0109fd9e9f30c58270c290c9c99ffb9ce155dc64c69161
glv_g1    = 0x17cc66d1aaf895b6e7a0213fb3d3e618b04e1852193933ff739c2abb8c98d22c3bc8781f3e04e79d78460b990ba2b62df2acaa219be6cb9b8a0bd6a51fc4a9a49
glv_g2    = 0x28f4c6ce13c084fc6fbbc2d69a0c3112d6788326729fadafcddc1196c47a27302fd045883381cf2e84084f25667b544479771cb9b17ac802c172d10dafe1af4c
glv_shift = 768
twist_n   = 0x8000000000000000000000000000000000000000000000000000000000000000956e6fbf440428bacd4547270492ffb2abf83f6a5729f24bcf0544459c5640cf
twist_fac = 3 * 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaadc7a253fc156b83e446c6d0d0186553b8ea81523726350c3efac6c17341cc045
```

## Verification status

| check | bk383 | bk511 |
|---|---|---|
| p, n prime (ECPP proof) | yes | yes |
| cofactor 1, n < p | yes | yes |
| quadratic twist 3·prime (proven) | yes | yes |
| not anomalous, CM disc -3 | yes | yes |
| exact embedding degree > (n-1)/100 | yes, (n-1)/10 | yes, n − 1 (maximal) |
| beta, lambda, GLV basis checked on G | yes | yes |
| other four j = 0 twists fully factored | no (not standard; secp256k1 has the same gap; only relevant without point validation) | no |

Not done: constant-time implementation, benchmarks, outside review.
