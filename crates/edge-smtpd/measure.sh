#!/usr/bin/env bash
# Temporary (card T28c): the trace, what strace sees after the filter, and faults planted by hand. Not for main.
set -uo pipefail
work="a_confined_edge_has_the_sessions_of_the_list a_confined_edge_checks_a_message_with_the_dns
  a_confined_edge_takes_the_largest_message a_confined_edge_outlives_the_failures_of_the_others every_thread_is_confined_and_has_no_capability"
build() { # kind, name, further arguments
  cargo test --locked --package edge-smtpd "$1" "$2" "${@:3}" --no-run --message-format=json 2>build.err \
    | jq --raw-output --arg name "$2" 'select(.reason == "compiler-artifact" and .profile.test and .executable != null and .target.name == $name) | .executable'
}
musl=(--release --target "$MUSL_TARGET")
logged() { sudo dmesg | grep type=1326 | grep -o 'arch=[^ ]* syscall=[0-9]*' | sort | uniq -c; }
trace() { # program
  sudo dmesg --clear
  for test in $work; do T28C_TRACE=1 "$1" --exact "sandbox_tests::work::$test" | grep '^test sandbox'; done
  echo "calls of the work that the filter would end:"; logged
}
sudo sysctl -q kernel.printk_ratelimit=0 kernel.printk_ratelimit_burst=10000
echo "=== trace, musl, release"
trace /tmp/edge-smtpd-tests
T28C_TRACE=1 /tmp/edge-smtpd-tests --exact sandbox_tests::attempts::a_call_that_is_not_on_the_list_ends_the_process >/dev/null 2>&1
echo "and of one attempt, to see that the log works:"; logged

echo "=== first run of all the tests, musl, release"
/tmp/edge-smtpd-tests sandbox_tests:: 2>&1 | tail -80

echo "=== glibc, debug"
gnu=$(build --bin edge-smtpd); [ -z "$gnu" ] && grep -m5 -A9 '^error' build.err
trace "$gnu"
"$gnu" sandbox_tests:: 2>&1 | grep -E '^test |panicked|a call that'

echo "=== strace"
sudo apt-get install --yes --no-install-recommends strace >/dev/null 2>&1
strace -f -qq -o strace.txt /tmp/edge-smtpd-tests sandbox_tests::work:: --test-threads=1 | grep '^test '
awk '
  { pid = $1; call = $2; sub(/\(.*/, "", call) }
  $0 ~ /seccomp\(SECCOMP_SET_MODE_FILTER.*= 0/ { confined[pid] = 1; next }
  $0 ~ /<\.\.\. / { if ($3 == "clone" && confined[pid] && $NF ~ /^[0-9]+$/) confined[$NF] = 1; next }
  confined[pid] && call ~ /^[a-z_0-9]+$/ {
    seen[call]++
    if (call ~ /^(open|openat|fcntl|prctl|socket|setsockopt|getsockopt|listen|shutdown|madvise|bind)$/) { line = $0; sub(/^[0-9]+ +/, "", line); gsub(/0x[0-9a-f]+/, "ADDR", line); gsub(/htons\([0-9]+\)/, "PORT", line); gsub(/\([0-9]+,/, "(FD,", line); sub(/= [0-9]+$/, "= N", line); forms[line]++ }
  }
  call == "clone" && confined[pid] && $NF ~ /^[0-9]+$/ { confined[$NF] = 1 }
  END { for (c in seen) print seen[c], c; for (f in forms) print "   ", forms[f], f }' strace.txt | sort -k2 | head -120

echo "=== faults"
plant() { python3 -c 'import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, (s.count(a), a)
open(p, "w").write(s.replace(a, b))' "$@"; }
try() { # what
  echo "--- $1"
  binary=$(build --bin edge-smtpd "${musl[@]}"); one=$(build --test one_thread "${musl[@]}")
  if [ -z "$binary" ] || [ -z "$one" ]; then echo "DOES NOT BUILD"; grep -m3 -A6 '^error' build.err; else
    timeout 200 "$binary" sandbox_tests:: 2>&1 | grep -E '^test .*FAILED|^test result'
    if "$one" >one.txt 2>&1; then echo "one_thread ok"; else echo "one_thread FAILED"; grep -A3 'panicked at' one.txt | cut -c1-200 | tail -4; fi
  fi
  git checkout -q -- crates/edge-smtpd/src
}
L=crates/edge-smtpd/src/sandbox/linux.rs
S=crates/edge-smtpd/src/sandbox.rs
plant $L "= 0o2000_1103" "= 0"; try "no condition on open and openat"
plant $L "= 0o2000_1103" "= 0o2000_0103"; try "O_TRUNC left out of the mask"
plant $L "= 0o2000_1103" "= 0o1103"; try "the own bit of O_TMPFILE left out of the mask"
plant $L "    (libc::SYS_close, ANY)," "    (libc::SYS_close, ANY), (libc::SYS_memfd_create, ANY),"; try "memfd_create on the list"
sed -i 's/(2, WHOLE, libc::IPPROTO_TCP)/(2, WHOLE, 0)/' $L; try "TCP with the protocol 0"
plant $L "    (libc::SYS_bind, ANY)," ""; try "bind left out"
plant $L "    (libc::SYS_setsockopt, &[&[(1, WHOLE, libc::IPPROTO_TCP), (2, WHOLE, libc::TCP_NODELAY)]])," ""; try "setsockopt left out"
plant $L "    (libc::SYS_shutdown, ANY)," ""; try "shutdown left out"
plant $L "PathBeneath::new(place, AccessFs::ReadFile)" "PathBeneath::new(place, AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::MakeSock)"; try "more rights in the view"
plant $L "AccessNet::{BindTcp | ConnectTcp | ConnectSendUdp}" "AccessNet::{ConnectTcp | ConnectSendUdp}"; try "Landlock does not look at the binding of a TCP port"
plant $L "let rules = rules.add_rule(NetPort::new(view.dns_port, DNS))?;" "let _ = (view.dns_port, DNS, NetPort::new(1, DNS));"; try "no rule for the port of the DNS"
plant $L "open(&keyd)?]" "{ let _ = keyd; open(&spool)? }]"; try "a missing third place is not seen"
plant $S "seccompiler::SeccompAction::KillProcess" "seccompiler::SeccompAction::Log"; try "the entry only logs"
plant $S "    std::panic::set_hook(Box::new(write_panic));" "    let _ = write_panic;"; try "no hook"
plant $S "if !linux::one_thread(" "if false \&\& !linux::one_thread("; sed -i 's/\\&/\&/g' $S; try "the threads are not counted"
plant $S "6..=8 =>" "6..=7 =>"; plant $S "9 => warn" "8..=9 => warn"; try "the line of ABI 8 is that of 9"
echo "=== end"
