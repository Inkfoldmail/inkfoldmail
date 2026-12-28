#!/bin/sh
# Layer (h) with Sequoia's sqop. Run after run.sh (uses tmp/b-*.asc, tmp/c.pgp, tmp/e-*.pgp).
cd "$(dirname "$0")"
export TMPDIR="$PWD/tmp"
Q=sq/bin/sqop; V=../vectors; T=tmp
t() { echo "--- $1"; shift; "$@"; echo "[exit $?]"; }
t "decrypt A.1.3 with A.1.1, verify with A.1.2" $Q decrypt --verify-with=$V/a1-2-public-key.asc --verifications-out=$T/ver.txt $V/a1-1-secret-key.asc < $V/a1-3-message.asc
cat $T/ver.txt; rm -f $T/ver.txt
t "decrypt rPGP message (c) with key (b)" $Q decrypt $T/b-secret.asc < $T/c.pgp
t "decrypt padded 4 KiB (e)" $Q decrypt $T/b-secret.asc < $T/e-4096.pgp
t "decrypt padded 16 KiB (e)" $Q decrypt $T/b-secret.asc < $T/e-16384.pgp
printf 'hello from Sequoia\n' > $T/h.txt
$Q encrypt --no-armor $T/b-public.asc < $T/h.txt > $T/h.pgp; echo "sqop encrypt to key (b): [exit $?]"
t "rPGP decrypts it" rpgp/target/release/rpgp-check decrypt $T/b-secret.asc $T/h.pgp
