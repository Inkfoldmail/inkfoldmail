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
echo "=== clippy for this target"
rustup component add clippy
cargo clippy --locked --package edge-spool --all-targets --target "$MUSL_TARGET" -- -D warnings 2>&1 | tail -15

tests=/tmp/edge-spool-tests
trace after

plant "the own bit of O_TMPFILE left out of the mask" $src/sandbox/linux.rs 's/libc::O_CREAT \| \(libc::O_TMPFILE & !libc::O_DIRECTORY\)/libc::O_CREAT/'
build - "$MUSL_TARGET"; run $special; run $starts
heal

plant "no file may be made at all" $src/sandbox/linux.rs 's/, &\[\(\d, SPECIAL, 0\)\]\]/]/g'
build - "$MUSL_TARGET"; run $plain
heal

plant "the test asks for no bit of the nameless file" $attempts 's/options\.mode\(mode\)/options.mode(mode & 0o777)/'
build - "$MUSL_TARGET"; run $special
heal

plant "the hook writes the message" $src/sandbox.rs 's/"panicked at \{place\}"/"panicked at {place}: {panic}"/'
build - "$MUSL_TARGET"; alone
heal

plant "the hook does not write the place" $src/sandbox.rs 's/"panicked at \{place\}"/"panicked{}", if place.line() == 0 { "" } else { "." }/'
build - "$MUSL_TARGET"; alone
heal
exit 0
