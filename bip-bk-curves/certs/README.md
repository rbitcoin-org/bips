# Primality certificates for bk383 and bk511

bip-bk-curves says the curve parameters are *proven* prime. These files are the proofs.

An ECPP (elliptic curve primality proving) certificate is a chain of small facts. Each fact
says: if a smaller number *R* is prime, then *N* is prime, shown with an elliptic curve
over Z/*N* and a point on it whose order must be *R*. The chain ends at a number small
enough to test directly. Finding the chain is slow; checking it is fast and needs only
modular arithmetic. Anyone can check that these numbers are prime without trusting the
program that found the proofs.

| File | Proves prime |
|---|---|
| `bk383_p` / `bk511_p` | the field primes *p* |
| `bk383_n` / `bk511_n` | the group orders *n* (cofactor 1 follows; see bip-bk-curves) |
| `bk383_twist_q` / `bk511_twist_q` | *q*, where the quadratic twist has order 2*p* + 2 − *n* = 3*q* |
| `bk511_nm1_f37` / `bk511_nm1_f82` | the two large factors of bk511's *n* − 1, which fix its embedding degree |

Each prime has two copies of its certificate:

- `<name>.primo` is in Primo format 4, which several tools read. `verify_primo.py` checks
  all eight with nothing but the Python standard library, sharing no code with PARI, and
  checks that each proves the number the BIP gives: `python3 verify_primo.py`.
- `<name>.gp` is PARI's own form, which `check_certs.gp` checks: `gp -q check_certs.gp`.

`gen_certs.gp` regenerates them with PARI/GP 2.17 (`primecert`), in about two seconds.
ECPP certificates are not unique, so a rerun gives different files that prove the same
primes.
