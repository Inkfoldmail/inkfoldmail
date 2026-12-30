#!/usr/bin/env bash
# Temporary (card T28c2): the finished tests, and the faults of the card planted by hand. Not for main.
set -uo pipefail
build() { # crate, --bin or --test, name, further arguments
  cargo test --locked --package "$1" "$2" "$3" "${@:4}" --no-run --message-format=json 2>build.err \
    | jq --raw-output --arg name "$3" 'select(.reason == "compiler-artifact" and .profile.test and .executable != null and .target.name == $name) | .executable'
}
musl=(--release --target "$MUSL_TARGET")
suite() { # crate, further arguments of the build
  local binary one
  binary=$(build "$1" --bin "$1" "${@:2}"); one=$(build "$1" --test one_thread "${@:2}")
  if [ -z "$binary" ] || [ -z "$one" ]; then echo "DOES NOT BUILD"; grep -m5 -A9 '^error' build.err; return; fi
  timeout 200 "$binary" sandbox_tests:: >suite.txt 2>&1
  grep -E '^test .*FAILED|^test result' suite.txt; grep -E '^(missing|too many)' suite.txt | cut -c1-300
  if timeout 60 "$one" >one.txt 2>&1; then echo "one_thread ok"; else echo "one_thread FAILED"; grep -A4 'panicked at' one.txt | cut -c1-200 | tail -5; grep '^Error' one.txt; fi
  grep 'in a second thread' one.txt
}
for crate in edge-keyd edge-smtpd; do
  echo "=== clean, $crate, musl"; suite $crate "${musl[@]}"
  echo "=== clean, $crate, gnu"; suite $crate
done
plant() { python3 -c 'import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, (s.count(a), a)
open(p, "w").write(s.replace(a, b))' "$@"; }
for crate in edge-keyd edge-smtpd; do
  L=crates/$crate/src/sandbox/linux.rs
  S=crates/$crate/src/sandbox.rs
  try() { echo "=== fault, $crate, musl: $1"; suite $crate "${musl[@]}"; git checkout -q -- crates/$crate/src; }
  plant $L "    (libc::SYS_close, ANY)," "    (libc::SYS_close, ANY), (libc::SYS_dup, ANY),"; try "a call added"
  plant $L "    (libc::SYS_restart_syscall, ANY)," ""; try "a call removed"
  plant $L '    #[cfg(target_env = "gnu")]
    (libc::SYS_rseq, ANY),' '    (libc::SYS_rseq, ANY),'; try 'cfg(target_env = "gnu") taken off rseq'
  plant $L "(libc::SYS_mmap, &[&[(2, libc::PROT_EXEC, 0)]])," "(libc::SYS_mmap, ANY),"; try "the ways taken off mmap"
  plant $S "seccompiler::SeccompAction::KillProcess" "seccompiler::SeccompAction::KillThread"; try "KillThread in place of KillProcess"
  plant $L "(libc::SYS_sendto, &[&[(3, WHOLE, libc::MSG_NOSIGNAL)]])," "(libc::SYS_sendto, ANY),"; try "sendto with any flags again"
  plant $L "[(3, WHOLE, libc::MSG_NOSIGNAL)]" "[(3, libc::MSG_NOSIGNAL, libc::MSG_NOSIGNAL)]"; try "another mask on sendto"
  plant $L "[(3, WHOLE, libc::MSG_NOSIGNAL)]" "[(3, WHOLE, 0)]"; try "sendto refuses the flag that the work needs"
done
