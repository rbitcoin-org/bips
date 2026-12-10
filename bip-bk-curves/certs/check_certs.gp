\\ Check PARI's own certificates: gp -q check_certs.gp (from this directory).
{
my(names = ["bk383_p", "bk383_n", "bk383_twist_q", "bk511_p", "bk511_n", "bk511_twist_q",
            "bk511_nm1_f37", "bk511_nm1_f82"]);
for (i = 1, #names,
  my(cert = read(Str(names[i], ".gp")));
  printf("%s %s: %d bits\n", if (primecertisvalid(cert), "ok  ", "FAIL"), names[i], #binary(if (type(cert) == "t_INT", cert, cert[1][1]))));
}
quit;
