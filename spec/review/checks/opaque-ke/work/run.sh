#!/bin/sh
# Re-runs every layer. Writes only inside this directory (cargo also uses its own registry cache).
cd "$(dirname "$0")" || exit 1
export TMPDIR="$PWD/tmp"; mkdir -p tmp
C="cargo +1.100.1"; rc=0
echo "### (a)-(f)"; (cd check && $C run -j 4 --release --locked -- ../../vectors/rfc9807.txt) || rc=1
for t in wasm32-unknown-unknown aarch64-apple-ios; do
  echo "### (g) $t"; (cd portable && $C build -j 4 --locked --lib --target $t) || rc=1
done
echo "### (g) OS randomness on wasm32, without then with opaque-ke/std (the first is expected to fail)"
(cd portable-rng && $C build -j 4 --locked --lib --target wasm32-unknown-unknown) && rc=1
(cd portable-rng && $C build -j 4 --locked --lib --target wasm32-unknown-unknown --features std) || rc=1
echo "### (h)"
(cd portable && $C metadata --locked --format-version 1) > tmp/meta.json && python3 -I inventory.py tmp/meta.json || rc=1
echo "extra crates once OS randomness and wasm32 support are added (portable-rng, feature std):"
(cd portable-rng && $C metadata --locked --features std --format-version 1) > tmp/meta-rng.json && python3 -I inventory.py tmp/meta-rng.json > tmp/rng.md || rc=1
python3 -I inventory.py tmp/meta.json > tmp/base.md; grep -vxFf tmp/base.md tmp/rng.md
echo "in the base list but not in this one:"; grep -vxFf tmp/rng.md tmp/base.md
for t in aarch64-apple-darwin wasm32-unknown-unknown aarch64-apple-ios; do
  printf '%s: crates compiled for or run at build: ' $t
  (cd portable && $C tree --locked --target $t -e normal,build --prefix none --format '{p}') | sed 's/ (.*//' | grep -v '^portable ' | sort -u | wc -l
done
echo "words 'unsafe' in the opaque-ke source (text search):"
src=$(python3 -I -c 'import json;print([p["manifest_path"] for p in json.load(open("tmp/meta.json"))["packages"] if p["name"]=="opaque-ke"][0][:-len("Cargo.toml")])')
(cd "$src" && grep -rn unsafe --include='*.rs' .)
rm -f tmp/meta.json tmp/meta-rng.json # they hold crate authors' addresses and local paths
echo "### exit $rc"; exit $rc
