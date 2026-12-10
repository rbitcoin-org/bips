#!/usr/bin/env python3
"""Generate test-vectors.csv for bk383 / bk511 Schnorr signatures."""
import csv, hashlib, sys
from reference import CURVES, challenge, pubkey_gen, sign, verify, encode_point, decode_point, bytes_from_int, int_from_bytes, G, point_mul

def det(label: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{i}".encode()).digest()
        i += 1
    return out[:n]

def not_on_curve_x(C):
    x = 1
    while True:
        b = bytes_from_int(C, x)
        if decode_point(C, b) is None:
            return b
        x += 1

rows = []
for C in CURVES:
    L = C.size
    idx = 0
    def add(sk, pk, aux, msg, sig, result, comment):
        global idx
        assert verify(C, msg, pk, sig) == result, (C.name, comment)
        rows.append([C.name, idx, sk.hex().upper(), pk.hex().upper(), aux.hex().upper(),
                     msg.hex().upper(), sig.hex().upper(), str(result).upper(), comment])
        idx += 1
    good = []
    cases = [
        (bytes_from_int(C, 3), bytes(32), bytes(32), "secret key 3, zero aux, 32-byte zero message"),
        (det(C.name + "/sk1", L), det("aux1", 32), det("msg1", 32), "random key, 32-byte message"),
        (bytes_from_int(C, C.n - 1), b"\xff" * 32, b"", "secret key n-1, empty message"),
        (det(C.name + "/sk2", L), det("aux2", 32), b"\x00", "1-byte message"),
        (det(C.name + "/sk3", L), det("aux3", 32), det("msg3", 100), "100-byte message"),
    ]
    for sk, aux, msg, comment in cases:
        if not 1 <= int_from_bytes(sk) < C.n:
            sk = bytes_from_int(C, int_from_bytes(sk) % (C.n - 1) + 1)
        pk = pubkey_gen(C, sk)
        sig = sign(C, msg, sk, aux)
        add(sk, pk, aux, msg, sig, True, comment)
        good.append((pk, msg, sig))
    # Make sure both pubkey parities appear among the valid vectors.
    parities = {pk[0] >> 7 for pk, _, _ in good}
    assert parities == {0, 1}, (C.name, parities)
    r_parities = {sig[0] >> 7 for _, _, sig in good}
    assert r_parities == {0, 1}, (C.name, "R parities", r_parities)
    # Batch verification agrees with individual verification.
    from reference import batch_verify
    assert batch_verify(C, good)
    pk_b, msg_b, sig_b = good[1]
    assert not batch_verify(C, good[:1] + [(pk_b, msg_b + b"x", sig_b)] + good[2:])
    pk, msg, sig = good[1]
    e = b""
    top = 1 << 7
    add(e, bytes([pk[0] ^ top]) + pk[1:], e, msg, sig, False, "public key parity bit flipped")
    add(e, bytes_from_int(C, C.p), e, msg, sig, False, "public key x = p (not a field element)")
    add(e, not_on_curve_x(C), e, msg, sig, False, "public key x not on curve")
    add(e, pk, e, msg[:-1] + bytes([msg[-1] ^ 1]), sig, False, "message altered")
    add(e, pk, e, msg, bytes([sig[0] ^ top]) + sig[1:], False, "R parity bit flipped")
    add(e, pk, e, msg, not_on_curve_x(C) + sig[L:], False, "R x not on curve")
    add(e, pk, e, msg, bytes_from_int(C, C.p) + sig[L:], False, "R x = p")
    s = int_from_bytes(sig[L:])
    add(e, pk, e, msg, sig[:L] + bytes_from_int(C, s + C.n), False, "s + n (same s mod n)")
    add(e, pk, e, msg, sig[:L] + bytes_from_int(C, C.n), False, "s = n")
    add(e, pk, e, msg, sig[:-1], False, "signature one byte short")
    # r = 0^L and s = e*d make R' the point at infinity. Step 3 rejects it, and
    # so does step 6 in an implementation that skips step 3.
    pk0, msg0, _ = good[0]
    s0 = challenge(C, bytes(L), pk0, msg0) * 3 % C.n
    add(e, pk0, e, msg0, bytes(L) + bytes_from_int(C, s0), False, "R' at infinity (r = 0, s = e*d)")

w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["curve", "index", "secret key", "public key", "aux_rand", "message", "signature", "verification result", "comment"])
w.writerows(rows)
