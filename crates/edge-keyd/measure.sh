#!/usr/bin/env bash
# Temporary (card T28b): the trace, what strace sees after the filter, and faults planted by hand. Not for main.
set -uo pipefail
root=sandbox_tests::work::inv_1_a_full_load_is_signed_and_new_memory_is_still_locked
as_root() { sudo bash -c 'ulimit -l unlimited && exec "$0" "$@"' "$@"; }
build() { # name of the target, kind
  cargo test --release --locked --package edge-keyd "$2" "$1" --target "$MUSL_TARGET" --no-run --message-format=json 2>build.err \
    | jq --raw-output --arg name "$1" 'select(.reason == "compiler-artifact" and .profile.test and .executable != null and .target.name == $name) | .executable'
}
echo "=== trace"
sudo sysctl -q kernel.printk_ratelimit=0 kernel.printk_ratelimit_burst=10000
sudo dmesg --clear
for test in a_confined_daemon_signs_for_tls_and_seals a_confined_daemon_signs_for_dkim \
  a_start_after_a_kill_replaces_the_dead_socket_of_each_caller a_start_that_fails_ends_by_itself; do
  T28B_TRACE=1 /tmp/edge-keyd-tests --exact "sandbox_tests::work::$test" | grep '^test sandbox'
done
echo "calls of the work that the filter would end:"; sudo dmesg | grep type=1326 | grep -o 'arch=[^ ]* syscall=[0-9]*' | sort | uniq -c
T28B_TRACE=1 /tmp/edge-keyd-tests --exact sandbox_tests::attempts::a_call_that_is_not_on_the_list_ends_the_process >/dev/null 2>&1
echo "and of one attempt, to see that the log works:"; sudo dmesg | grep type=1326 | grep -o 'arch=[^ ]* syscall=[0-9]*' | sort | uniq -c

echo "=== strace"
sudo apt-get install --yes --no-install-recommends strace >/dev/null 2>&1
strace -f -qq -o strace.txt /tmp/edge-keyd-tests sandbox_tests::work:: --test-threads=1 | grep '^test '
sudo bash -c 'ulimit -l unlimited && exec strace -f -qq -o strace-root.txt /tmp/edge-keyd-tests --ignored --exact "$0"' "$root" | grep '^test '
for file in strace.txt strace-root.txt; do
  echo "$file: calls after the filter:"
  sudo awk '
    { pid = $1; call = $2; sub(/\(.*/, "", call) }
    $0 ~ /seccomp\(SECCOMP_SET_MODE_FILTER.*= 0/ { confined[pid] = 1; next }
    $0 ~ /<\.\.\. / { if ($3 == "clone" && confined[pid] && $NF ~ /^[0-9]+$/) confined[$NF] = 1; next }
    confined[pid] && call ~ /^[a-z_0-9]+$/ {
      seen[call]++
      if (call ~ /^(open|openat|stat|newfstatat|lstat|fcntl|ioctl|prctl|socket|chmod|fchmodat|madvise)$/) { line = $0; sub(/^[0-9]+ +/, "", line); gsub(/0x[0-9a-f]+/, "ADDR", line); gsub(/t13b2a-[0-9]+-[0-9]+/, "T", line); gsub(/\([0-9]+,/, "(FD,", line); forms[line]++ }
    }
    call == "clone" && confined[pid] && $NF ~ /^[0-9]+$/ { confined[$NF] = 1 }
    END { for (c in seen) print seen[c], c; for (f in forms) print "   ", forms[f], f }' "$file" | sort -k2 | head -120
done

echo "=== faults"
plant() { # what, file, from, to
  python3 - "$2" "$3" "$4" <<'P'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert a in s, a
open(p, "w").write(s.replace(a, b))
P
}
try() { # what
  binary=$(build edge-keyd --bin); one=$(build one_thread --test)
  echo "--- $1"
  if [ -z "$binary" ] || [ -z "$one" ]; then echo "DOES NOT BUILD"; grep -m3 -A6 '^error' build.err; else
    install --mode 0755 "$binary" /tmp/fault
    timeout 200 /tmp/fault sandbox_tests:: 2>&1 | grep -E '^test .*FAILED|^test result'
    as_root /tmp/fault --ignored --exact "$root" 2>&1 | grep -E '^test .*FAILED|^test result'
    "$one" >one.txt 2>&1 && echo "one_thread ok" || { echo "one_thread FAILED"; grep -m2 -A3 panicked one.txt; }
  fi
  git checkout -q -- crates/edge-keyd/src
}
L=crates/edge-keyd/src/sandbox/linux.rs
S=crates/edge-keyd/src/sandbox.rs
M='MORE_THAN_READS, 0)]]'
plant "" $L "$M" '0, 0)]]'; sed -i 's/^const MORE_THAN_READS/#[allow(dead_code)]\nconst MORE_THAN_READS/' $L; try "no condition on open and openat"
plant "" $L "    | libc::O_TRUNC
" ""; try "O_TRUNC left out of the mask"
plant "" $L "
    | (libc::O_TMPFILE & !libc::O_DIRECTORY)" ""; try "the own bit of O_TMPFILE left out of the mask"
plant "" $L "    (libc::SYS_close, ANY)," "    (libc::SYS_close, ANY), (libc::SYS_connect, ANY),"; try "connect on the list"
plant "" $L "&[&[(0, WHOLE, libc::AF_UNIX), (1" "&[&[(0, WHOLE, libc::AF_INET)], &[(0, WHOLE, libc::AF_UNIX), (1"; try "a socket of IPv4"
plant "" $L "ReadDir | RemoveFile | MakeSock" "ReadDir | RemoveFile | MakeSock | ReadFile | WriteFile | MakeReg"; try "files in the view"
plant "" $L "ReadDir | RemoveFile | MakeSock" "ReadDir | RemoveFile | MakeSock | Refer"; try "the right to move"
plant "" $L "let sockets = [open(smtpd)?, open(out)?, open(spool)?];" "let sockets = [open(smtpd)?, open(out)?]; open(spool)?;"; try "no rule for the third directory"
plant "" $L "open(spool)?]" "open(out)?]; let _ = spool"; try "a missing third directory is not seen"
plant "" $L "SPECIAL, 0)]])" "0, 0)]])"; sed -i 's/^const SPECIAL/#[allow(dead_code)]\nconst SPECIAL/' $L; try "no condition on chmod"
plant "" $L "ABI = ABI::V1" "ABI = ABI::V2"; try "the floor 2"
plant "" $L "        .handle_access(AccessNet::from_all(NEWEST))?
" ""; sed -i 's/AccessFs, AccessNet,/AccessFs,/' $L; try "Landlock does not look at ports"
plant "" $L "    (libc::SYS_nanosleep, ANY)," ""; try "nanosleep left out (no test is expected to see it)"
if [ "$(uname -m)" = x86_64 ]; then plant "" $L "    (libc::SYS_stat, ANY)," ""; try "stat left out"; fi
plant "" $S "    std::panic::set_hook(Box::new(write_panic));" "    let _ = write_panic;"; try "no hook"
plant "" $S 'if !linux::one_thread(std::fs::read_to_string("/proc/self/status")) {' 'if !linux::one_thread(std::fs::read_to_string("/proc/self/status")) \&\& false {'; sed -i 's/\\&/\&/g' $S; try "the threads are not counted"
plant "" crates/edge-keyd/src/memory.rs "MlockAllFlags::CURRENT | MlockAllFlags::FUTURE |" "MlockAllFlags::CURRENT |"; try "new memory is not locked"
echo "=== end"
