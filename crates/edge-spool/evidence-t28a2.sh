#!/usr/bin/env bash
# Evidence for card T28a2, removed by the next commit: the trace, and each new assertion with its fault planted.
set -u
src=crates/edge-spool/src
attempts=$src/sandbox_tests/attempts.rs
starts=these_calls_are_allowed_with_these_arguments_only
special=no_file_is_made_with_a_special_bit
plain=a_plain_file_is_made_and_a_directory_is_opened

# build <profile flag or -> <target>: sets $tests and $one
build() {
  local flag=(); [ "$1" = - ] || flag=("$1")
  cargo test "${flag[@]}" --locked --package edge-spool --target "$2" --no-run --message-format=json > built.txt 2> errors.txt \
    || { echo "NOT BUILT"; tail -30 errors.txt; tests=false; one=false; return; }
  program() {
    jq --raw-output --arg name "$1" 'select(.reason == "compiler-artifact" and .profile.test and .executable != null and .target.name == $name) | .executable' built.txt
  }
  tests=$(program edge-spool); one=$(program one_thread)
}

# Each making of a file with a special bit by itself, in the program that the tests start.
each() {
  for what in "set-user-id" "set-group-id" "sticky"; do
    for where in spool routes; do
      place=$(mktemp -d); mkdir -p "$place"/{spool/tmp,spool/ready,routes,d,keyd,outside}
      T28A_DOES="make a $what file in the $where" T28A_PLACE=$place T28A_PORT=1 \
        "$tests" sandbox_tests::the_program --exact --nocapture > each.txt 2>&1
      echo "  $what, $where: exit $?, $(grep '^result: ' each.txt || echo 'no result'), $(ls -l "$place"/spool/tmp/made "$place"/routes/made 2>/dev/null | cut -c1-10)"
      rm -rf "$place"
    done
  done
}

calls() {
  sudo dmesg > kernel.txt
  echo "  lines: $(grep -c type=1326 kernel.txt), suppressed: $(grep -c suppressed kernel.txt)"
  grep type=1326 kernel.txt | grep -o 'arch=[0-9a-f]* syscall=[0-9]*' | sort | uniq -c
}

trace() {
  echo "=== TRACE $1: the real work"
  sudo dmesg --clear
  T28A_TRACE=1 "$tests" sandbox_tests::work sandbox_tests::attempts::what_the_work_needs_is_done "sandbox_tests::attempts::$plain" 2>&1 | grep '^test '
  calls
  echo "=== TRACE $1: the six files with a special bit"
  sudo dmesg --clear
  T28A_TRACE=1 each
  calls
}

# plant <name> <file> <perl expression>: changes it and shows the change
plant() {
  echo; echo "=== FAULT $1"
  perl -0pi -e "$3" "$2"
  git diff --quiet && echo "NOT PLANTED"
  git diff --unified=0 -- "$src" | grep '^[-+] '
}
heal() { git checkout --quiet -- "$src"; }
run() { "$tests" "$1" 2>&1 | grep -A6 'panicked at\|^test result'; }
alone() { "$one" 2>&1 | tail -12; }

sudo sysctl -w kernel.printk_ratelimit=0
uname -m
tests=/tmp/edge-spool-tests
echo "=== without the sandbox"
T28A_FREE=1 each
trace after

plant "no mask on open and openat" $src/sandbox/linux.rs 's/&\[&\[\(\d, MAKES, 0\)\], &\[\(\d, SPECIAL, 0\)\]\]/ANY/g'
build --release "$MUSL_TARGET"
trace before
run $special; run $starts
heal

plant "O_DIRECTORY left in the mask" $src/sandbox/linux.rs 's/\(libc::O_TMPFILE & !libc::O_DIRECTORY\)/libc::O_TMPFILE/'
build - "$MUSL_TARGET"; run $starts; run $plain
heal

plant "no file may be made at all" $src/sandbox/linux.rs 's/, &\[\(\d, SPECIAL, 0\)\]\]/]/g'
build - "$MUSL_TARGET"; run $plain
heal

plant "no right to list the spool" $src/sandbox/linux.rs 's/(SPOOL: BitFlags<AccessFs> =\s*make_bitflags!\(AccessFs::\{ReadFile \| )ReadDir \| /$1/'
build - "$MUSL_TARGET"; run $plain
heal

plant "the test asks for no bit" $attempts 's/\.mode\(mode\)/.mode(mode & 0o777)/'
build - "$MUSL_TARGET"; run $special
heal

plant "no hook" $src/sandbox.rs 's/    std::panic::set_hook[^\n]*\n//'
build - "$MUSL_TARGET"; alone
heal

plant "a hook without the place" $src/sandbox.rs 's/"\{panic\}"/"{}", panic.payload_as_str().unwrap_or("")/'
build - "$MUSL_TARGET"; alone
heal

plant "one_thread.rs goes past the count" $src/one_thread.rs 's/sandbox::confine\(&view\)/sandbox::linux::confine(&view, sandbox::linux::SPOOL, seccompiler::SeccompAction::KillProcess)/'
build - "$MUSL_TARGET"; alone
heal

plant "main goes past the count" $src/main.rs 's/(fn main\(\) -> ExitCode \{\n)/$1    let _ = sandbox::linux::confine;\n/'
cargo check --locked --package edge-spool --bin edge-spool --target "$MUSL_TARGET" 2>&1 | tail -20
heal

if [ "$(uname -m)" = x86_64 ]; then
  plant "gnu: no mask on openat alone" $src/sandbox/linux.rs 's/&\[&\[\(2, MAKES, 0\)\], &\[\(3, SPECIAL, 0\)\]\]/ANY/'
  build - x86_64-unknown-linux-gnu; run $special; run $starts
  heal
fi
exit 0
