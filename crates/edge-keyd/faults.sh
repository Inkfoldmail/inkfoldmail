#!/usr/bin/env bash
# Temporary (card T28b, the fixes of the review): faults planted by hand. Not for main.
set -uo pipefail
S=crates/edge-keyd/src/sandbox.rs
plant() { python3 -c 'import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, a
open(p, "w").write(s.replace(a, b))' "$@"; }
build() {
  cargo test --release --locked --package edge-keyd "$2" "$1" --target "$MUSL_TARGET" --no-run --message-format=json 2>build.err \
    | jq --raw-output --arg name "$1" 'select(.reason == "compiler-artifact" and .profile.test and .executable != null and .target.name == $name) | .executable'
}
try() {
  echo "--- $1"
  one=$(build one_thread --test); all=$(build edge-keyd --bin)
  if [ -z "$one" ] || [ -z "$all" ]; then echo "DOES NOT BUILD"; grep -m3 -A6 '^error' build.err; else
    if "$one" >one.txt 2>&1; then echo "one_thread ok"; else echo "one_thread FAILED"; grep -A3 'panicked at' one.txt | cut -c1-200 | tail -4; fi
    "$all" sandbox_tests:: 2>&1 | grep -E '^test .*FAILED|^test result'
  fi
  git checkout -q -- crates/edge-keyd/src
}
plant $S "seccompiler::SeccompAction::KillProcess" "seccompiler::SeccompAction::Log"; try "Log in place of KillProcess"
plant $S "seccompiler::SeccompAction::KillProcess" "seccompiler::SeccompAction::Allow"; try "Allow in place of KillProcess"
plant $S "    linux::confine(view, seccompiler::SeccompAction::KillProcess)" "    let _ = (view, linux::confine);
    Ok(Abi(8))"; try "confine does not confine"
plant $S "            ..=8 =>" "            ..=7 =>"; plant $S "            9.. =>" "            8.. =>"; try "the arm of ABI 8 has the other line"
echo "=== end"
