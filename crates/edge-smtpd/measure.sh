#!/usr/bin/env bash
# Temporary (card T28c2): the numbers of the calls as the headers of this runner have them, and the flags of every
# `sendto` of the confined work. Not for main.
set -uo pipefail
echo "=== headers"
echo '#include <asm/unistd.h>' | gcc -E -H -x c - 2>&1 >/dev/null | grep unistd
echo "NUMBERS $(uname -m): $(echo '#include <asm/unistd.h>' | gcc -E -dM -x c - | awk '$2 ~ /^__NR/ {print $2"="$3}' | tr '\n' ' ')"

build() { # package, further arguments
  cargo test --locked --package "$1" --bin "$1" "${@:2}" --no-run --message-format=json 2>build.err \
    | jq --raw-output 'select(.reason == "compiler-artifact" and .profile.test and .executable != null) | .executable'
}
flags() { # program, whether to run as root, further arguments
  local run=(strace -f -qq -s 0 -e trace=sendto,sendmsg,sendmmsg,seccomp,clone,clone3 -o strace.txt)
  if [ "$2" = root ]; then sudo bash -c 'ulimit -l unlimited && exec "$0" "$@"' "${run[@]}" "$1" "${@:3}" >test.txt 2>&1
  else "${run[@]}" "$1" "${@:3}" >test.txt 2>&1; fi
  grep '^test result' test.txt || tail -20 test.txt
  grep -q '^test result: FAILED' test.txt && grep -A5 panicked test.txt | head -20
  sudo awk '
    $0 ~ /seccomp\(SECCOMP_SET_MODE_FILTER.*= 0/ { confined[$1] = 1; next }
    $0 ~ /clone3?(\(| resumed)/ { if (confined[$1] && $NF ~ /^[0-9]+$/) confined[$NF] = 1; next }
    $2 ~ /^send(to|msg|mmsg)\(/ {
      call = $2; sub(/\(.*/, "", call)
      value = $0
      if (call == "sendto") { sub(/.*sendto\([0-9]+, [^,]*, [0-9]+, /, "", value); sub(/[,) ].*/, "", value) }
      seen[(confined[$1] ? "after the filter" : "without a filter") " " call " flags " value]++
    }
    END { for (s in seen) print "SENT " seen[s], s }' strace.txt
  sudo grep -m3 -E ' sendto\(' strace.txt
}
for package in edge-keyd edge-smtpd; do
  for libc in musl gnu; do
    if [ $libc = musl ]; then binary=$(build $package --release --target "$MUSL_TARGET"); else binary=$(build $package); fi
    [ -z "$binary" ] && { grep -m5 -A9 '^error' build.err; continue; }
    install --mode 0755 "$binary" /tmp/$package-$libc && binary=/tmp/$package-$libc
    for test in $("$binary" sandbox_tests::work:: --list | sed -n 's/: test$//p'); do
      echo "=== $package $libc $test"
      case $test in
        *inv_1_a_full_load*) flags "$binary" root --ignored --exact "$test" ;;
        *) flags "$binary" user --exact "$test" ;;
      esac
    done
  done
done
