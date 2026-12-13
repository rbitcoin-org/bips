\\ ECPP primality certificates for the bk383 and bk511 parameters (bip-bk-curves, Security).
\\ Run from this directory: gp -q gen_certs.gp
\\ For each prime it writes <name>.primo (Primo format 4, which tools other than PARI can check)
\\ and <name>.gp (PARI's own certificate, which check_certs.gp checks).
default(parisize, "1G");
{
my(L = [
  ["bk383_p", 2^383 - 1694677],
  ["bk383_n", 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9D3C5F38208F2DE0D5B2DC052A6530781D50115218DA2B2B],
  ["bk511_p", 2^511 - 66464101],
  ["bk511_n", 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6A919040BBFBD74532BAB8D8FB6D004D5407C095A8D60DB430FABBBA5BBD6C69]
]);
\\ The quadratic twist of each curve has order p + 1 + t = 2p + 2 - n = 3q: certify q.
for (c = 1, 2,
  my(p = L[2*c-1][2], n = L[2*c][2], tw = 2*p + 2 - n);
  if (tw % 3, error("twist order not divisible by 3"));
  L = concat(L, [[Str(["bk383", "bk511"][c], "_twist_q"), tw / 3]]));
\\ bk511's embedding degree is n - 1, from the full factorization of n - 1: certify its two
\\ large factors, and check that the factorization is complete.
my(f37 = 5884780700394733652945328195658870697,
   f82 = 2351347696777653821414374726748581307831974357408568509450034256312608763577896599);
if (2^3 * 3^2 * 1451 * 2011010467 * 2306037724141815431563 * f37 * f82 != L[4][2] - 1,
  error("bk511 n - 1 factorization"));
L = concat(L, [["bk511_nm1_f37", f37], ["bk511_nm1_f82", f82]]);
for (i = 1, #L,
  my(name = L[i][1], N = L[i][2], t = getabstime(), cert);
  cert = primecert(N);
  if (!primecertisvalid(cert), error(name, ": certificate does not check"));
  write1(Str(name, ".primo"), primecertexport(cert, 1));
  write(Str(name, ".gp"), cert);
  printf("%s: %d bits, certified in %.1f s\n", name, #binary(N), (getabstime() - t) / 1000.));
}
quit;
