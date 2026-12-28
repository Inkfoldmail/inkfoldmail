#!/bin/sh
# Re-runs the rPGP layers (a)-(g). Usage: sh work/run.sh
set -e
cd "$(dirname "$0")"
mkdir -p tmp
export TMPDIR="$PWD/tmp"
cargo +1.100.1 build --release --locked -j 4 --manifest-path rpgp/Cargo.toml
B=rpgp/target/release/rpgp-check
$B
echo "== (f)"
/usr/bin/time -l $B stream tmp/f.pgp
/usr/bin/time -l $B unstream tmp/f.pgp
if [ -x sq/bin/sqop ]; then echo "== (h, with sqop)"; sh run-sqop.sh; fi
