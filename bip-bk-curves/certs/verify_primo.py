#!/usr/bin/env python3
"""Check Primo format 4 ECPP certificates without PARI.

gen_certs.gp writes one certificate per prime in the bk383 and bk511 parameters. This
verifier shares no code with PARI, so a bug in PARI's ECPP would not hide here.

Each test i proves N_i prime given that R_i = (N_i + 1 - W) / S is prime (Goldwasser-Kilian,
Atkin-Morain): it names a curve E over Z/N_i and a point P, and checks that Q = S*P is not
the identity, that R_i*Q is, and that R_i > (N_i^(1/4) + 1)^2. The last R is proven by
deterministic Miller-Rabin. Arithmetic is affine mod N; any denominator that is not
invertible mod N rejects the certificate, which keeps the computation valid mod every
prime factor of N.

Usage: python3 verify_primo.py [cert.primo ...]   (default: all eight, each checked against
the parameter it must prove)
"""

import sys
from math import gcd, isqrt


class Reject(Exception):
    pass


def inv(a, n):
    if gcd(a % n, n) != 1:
        raise Reject("non-invertible denominator")
    return pow(a, -1, n)


def add(P, Q, a, n):
    """Affine addition on y^2 = x^3 + a*x + b mod n; None is the identity."""
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if (x1 - x2) % n == 0:
        if (y1 + y2) % n == 0:
            return None
        lam = (3 * x1 * x1 + a) * inv(2 * y1, n) % n
    else:
        lam = (y2 - y1) * inv(x2 - x1, n) % n
    x3 = (lam * lam - x1 - x2) % n
    return x3, (lam * (x1 - x3) - y1) % n


def mul(k, P, a, n):
    R = None
    for bit in bin(k)[2:]:
        R = add(R, R, a, n)
        if bit == "1":
            R = add(R, P, a, n)
    return R


def is_prime_small(n):
    """Deterministic Miller-Rabin, valid for n < 3.3 * 10^24."""
    if n >= 3317044064679887385961981:
        raise Reject("last R too large for deterministic Miller-Rabin")
    if n < 2:
        return False
    bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41]
    for p in bases:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def parse(path):
    sections, cur = {}, None
    for line in open(path):
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            cur = sections.setdefault(line[1:-1], {})
        elif "=" in line and cur is not None:
            k, v = line.split("=", 1)
            cur[k] = v
    return sections


def check_test(N, t):
    S, W, T = int(t["S"], 0), int(t["W"], 0), int(t["T"], 0)
    if "J" in t:
        J = int(t["J"], 0)
        A, B = 3 * J * (1728 - J) % N, 2 * J * (1728 - J) ** 2 % N
    else:
        A, B = int(t["A"], 0) % N, int(t["B"], 0) % N
    m = N + 1 - W
    if S <= 0 or m % S:
        raise Reject("S does not divide N + 1 - W")
    R = m // S
    # R > (N^(1/4) + 1)^2, with r >= N^(1/4) so the check is conservative.
    r = isqrt(isqrt(N)) + 1
    if R <= (r + 1) ** 2:
        raise Reject("R too small")
    # P = (T*L, L^2) lies on y^2 = x^3 + (A*L^2) x + B*L^3, with L = T^3 + A*T + B.
    L = (T ** 3 + A * T + B) % N
    inv(L, N)
    a, b = A * L * L % N, B * L ** 3 % N
    inv(4 * a ** 3 + 27 * b * b, N)  # the curve is non-singular mod every prime of N
    P = (T * L % N, L * L % N)
    if (P[1] ** 2 - (P[0] ** 3 + a * P[0] + b)) % N:
        raise Reject("P is not on the curve")
    Q = mul(S, P, a, N)
    if Q is None:
        raise Reject("S*P is the identity")
    # R*Q = O, as (R - 1)*Q = -Q with every step's denominator invertible.
    U = mul(R - 1, Q, a, N)
    if U is None or (U[0] - Q[0]) % N or (U[1] + Q[1]) % N:
        raise Reject("R*Q is not the identity")
    return R


def verify(path):
    sec = parse(path)
    N = int(sec["Candidate"]["N"], 0)
    first = N
    count = int(sec["PRIMO - Primality Certificate"]["TestCount"])
    for i in range(1, count + 1):
        N = check_test(N, sec[str(i)])
    if not is_prime_small(N):
        raise Reject("last R is not prime")
    return first


P383 = 2**383 - 1694677
N383 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9D3C5F38208F2DE0D5B2DC052A6530781D50115218DA2B2B
P511 = 2**511 - 66464101
N511 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6A919040BBFBD74532BAB8D8FB6D004D5407C095A8D60DB430FABBBA5BBD6C69
F37 = 5884780700394733652945328195658870697
F82 = 2351347696777653821414374726748581307831974357408568509450034256312608763577896599

# The prime each certificate must prove, from the parameters in bip-bk-curves.
EXPECTED = {
    "bk383_p": P383,
    "bk383_n": N383,
    "bk383_twist_q": (2 * P383 + 2 - N383) // 3,
    "bk511_p": P511,
    "bk511_n": N511,
    "bk511_twist_q": (2 * P511 + 2 - N511) // 3,
    "bk511_nm1_f37": F37,
    "bk511_nm1_f82": F82,
}
assert (2 * P383 + 2 - N383) % 3 == 0 and (2 * P511 + 2 - N511) % 3 == 0
assert 2**3 * 3**2 * 1451 * 2011010467 * 2306037724141815431563 * F37 * F82 == N511 - 1


def main(paths):
    ok = True
    if not paths:
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        paths = [os.path.join(here, name + ".primo") for name in EXPECTED]
    for path in paths:
        try:
            N = verify(path)
            name = path.rsplit("/", 1)[-1].removesuffix(".primo")
            if name in EXPECTED and EXPECTED[name] != N:
                raise Reject("certificate is for a different number")
            print(f"ok   {path}: {N.bit_length()}-bit prime 0x{N:x}")
        except (Reject, KeyError, ValueError) as e:
            ok = False
            print(f"FAIL {path}: {e}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
