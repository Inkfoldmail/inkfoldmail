#!/bin/bash
# Re-runs every layer. Results go to work/out/.
cd "$(dirname "$0")" || exit 1
C="cargo +1.100.1"
mkdir -p out
scrub() { sed -e "s#$PWD#work#g" -e "s#$HOME#~#g"; }
(cd harness && $C run -q --release --locked 2>&1; echo "exit $?") | scrub > out/harness.txt
(cd harness && $C run -q --release --locked --features pq 2>&1; echo "exit $?") | scrub > out/harness-pq.txt
(cd xwing && $C run -q --release --locked 2>&1; echo "exit $?") | scrub > out/xwing.txt
(cd harness && $C run -q --release --locked --features connolly 2>&1; echo "exit $?") | scrub > out/harness-connolly.txt
: > out/port.txt
for t in wasm32-unknown-unknown aarch64-apple-ios; do
  for f in none sysrng providerdefault wasmjs; do
    [ "$t$f" = aarch64-apple-ioswasmjs ] && continue
    a=(); [ $f = none ] || a=(--features $f)
    echo "### cargo build --lib --target $t ${a[*]}" >> out/port.txt
    (cd port && $C build --lib --locked --target $t "${a[@]}" 2>&1; echo "exit $?") | scrub >> out/port.txt
  done
done
(cd supply && $C metadata --locked --format-version 1 2>/dev/null) | python3 -I facts.py > out/supply.txt
for t in wasm32-unknown-unknown aarch64-apple-ios aarch64-apple-darwin x86_64-unknown-linux-musl; do
  echo "$t: $(cd supply && $C tree --locked --target $t -e normal,build --prefix none -f '{p}' | sed 's/ (.*//' | sort -u | grep -vc '^supply ') crates in the dependency tree (normal, build and proc-macro)"
done > out/tree-counts.txt
for t in wasm32-unknown-unknown aarch64-apple-ios aarch64-apple-darwin; do
  (cd supply && $C tree --locked --target $t -e normal,build --prefix none -f '{p}' | sed 's/ (.*//' | sort -u | grep -v '^supply ') > out/tree-$t.txt
done
(cd supply && $C tree --locked --target x86_64-unknown-linux-musl -e normal,build --prefix none -f '{p}' | sed 's/ (.*//' | sort -u | grep -v '^supply ') > out/tree-x86_64-unknown-linux-musl.txt
grep -h "^TOTAL\|^exit\|^###" out/harness.txt out/harness-pq.txt out/harness-connolly.txt out/xwing.txt out/port.txt
