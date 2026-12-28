# rPGP and Sequoia against RFC 9980: measurement

Run 2026-12-28, macOS on aarch64, on a loaded machine. Paths are relative to `pgp-check/`.

**Versions.** `pgp` (rPGP) 0.23.1 with feature `pqc` (newest 0.23.x that cargo resolved), toolchain 1.100.1.
Sequoia: `sq` 1.5.1 did not build. Its sibling tool `sqop` 0.38.0 (crate `sequoia-sop`, library `sequoia-openpgp` 2.4.0, pure-Rust backend) did, and was used in its place.

**Re-run:** `sh work/run.sh` runs (a) to (g) and then the `sqop` checks. New keys are made each time, so fingerprints change; the output below is from the first run, and a second full run gave the same results.

| Layer | Result |
|---|---|
| (a) RFC 9980 A.1 keys, decrypt, signature | PASS |
| (b) Generate v6 Ed25519 + ML-KEM-768+X25519 | PASS |
| (c) v6 PKESK + v2 SEIPD, AES-256, OCB | PASS |
| (d) Split, store, join, decrypt | PASS |
| (e) Padding to exactly 4 KiB and 16 KiB | PASS at packet level; `MessageBuilder` has no padding option |
| (f) Streaming | PASS (without padding; see (e)) |
| (g) Two recipients | PASS |
| (h) Check with `sq` | NOT TESTED: `sq` does not build here. All three checks PASS with Sequoia's `sqop` instead |
| (i) iOS / wasm32 compile | PASS / PASS with `pgp` feature `wasm`; wasm32 FAILS without it |
| (j) Supply chain facts | Reported below |

## (a) to (e), (g)
Command: `sh work/run.sh`. Full output (also `work/run.log`):
```
== (a)
  primary c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947
  subkey  dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d
  primary c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947
  subkey  dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d
  plaintext "Testing\n"
  signature verified: version V6 type Some(Binary)
(a) PASS
== (b)
  primary V6 Ed25519 3824648dd1453a11b9fc6ed888a55e2494aba786b962067a31dedecae57f7a0e; subkey V6 MlKem768X25519 f814a471a02841f8fe39a7a05c9fe597d0adb64cae303b5a6366b87ad88bd81d
  primary V6 Ed25519 9dd94ec48f3d5f27cb5ed2eeb62ab3c700af6ff9d8eb8b7a04d2e4fa0b5c4c4e; subkey V6 X25519 5b281a32a4acb811857284b0b3d2f910b125379f96af6e11abbf6bd4655ca30c
(b) PASS
== (c)
  PKESK version=V6 alg=MlKem768X25519 fp=Some("f814a471a02841f8fe39a7a05c9fe597d0adb64cae303b5a6366b87ad88bd81d") len_type=Fixed(1197)
  SEIPD v2 cipher=AES256 aead=Ocb chunk=C4KiB body=74 len_type=Fixed(110)
  total bytes 1312
(c) PASS
== (d)
  split at 1200: 1200 + 112 bytes
(d) PASS
== (e)
  target 4096 pad_first=false: 4096 bytes, decrypt Ok(true)
    last byte flipped: rejected: IO error: decryption failed: Ocb
    byte in 2nd half flipped: rejected: IO error: decryption failed: Ocb
  target 4096 pad_first=true: 4096 bytes, decrypt Ok(true)
    last byte flipped: rejected: IO error: decryption failed: Ocb
    byte in 2nd half flipped: rejected: IO error: decryption failed: Ocb
  target 16384 pad_first=false: 16384 bytes, decrypt Ok(true)
    last byte flipped: rejected: decryption failed: Ocb
    byte in 2nd half flipped: rejected: decryption failed: Ocb
  target 16384 pad_first=true: 16384 bytes, decrypt Ok(true)
    last byte flipped: rejected: IO error: decryption failed: Ocb
    byte in 2nd half flipped: rejected: IO error: decryption failed: Ocb
(e) PASS
== (g)
  PKESK version=V6 alg=MlKem768X25519 fp=Some("f814a471a02841f8fe39a7a05c9fe597d0adb64cae303b5a6366b87ad88bd81d") len_type=Fixed(1197)
  PKESK version=V6 alg=X25519 fp=Some("5b281a32a4acb811857284b0b3d2f910b125379f96af6e11abbf6bd4655ca30c") len_type=Fixed(109)
  SEIPD v2 cipher=AES256 aead=Ocb chunk=C4KiB body=74 len_type=Fixed(110)
  total bytes 1423
(g) PASS
```
The three A.1 vector files were compared with `rfc9980.txt`: every base64 line of 20 or more characters is present in the RFC text.

- (d) How: loop `PacketParser::new(slice).next_ref()`; while the tag is `PublicKeyEncryptedSessionKey`, call `skip()` and `into_inner()` to get the remaining slice. The first other packet starts at `total - remaining`. No packet is re-encoded, and the joined bytes equal the original. There is no ready-made split function.
- (e) How: serialize a `LiteralData` packet and a `Padding` packet, encrypt both with `SymEncryptedProtectedData::encrypt_seipdv2`, and write a `PublicKeyEncryptedSessionKey::from_session_key_v6` packet in front. All are public types. The size is found by re-trying, because length headers vary in width. "Fixed size" here is PKESK plus SEIPD together. Padding was tried after and before the literal packet; both decrypt. A flipped byte in the padding or the last tag was rejected.
- (e) caveat: `encrypt_seipdv2` works on whole buffers in memory. `encrypt_seipdv2_stream` exists as a lower-level reader, but padding combined with streaming was not run. The fresh session key was obtained from an unused `MessageBuilder`.

## (f)
`MessageBuilder::from_reader(name, impl Read)` plus `to_writer(rng, impl Write)`; `Message::from_bytes(impl BufRead)` gives a decrypted message that implements `Read`. 50 MiB generated on the fly, encrypted to a file, then read back and checked (`/usr/bin/time -l`, encryption first, decryption second):
```
encrypted 50 MiB, output 52443082 bytes
             6438912  maximum resident set size
             3736008  peak memory footprint
             5373952  maximum resident set size
             2556336  peak memory footprint
```
Reader input produces partial-length SEIPD packets by construction (read in source, not printed).
In a streaming read the caller receives plaintext before the end of the message is authenticated; truncation was not tested.

## (h)
`sq`: `cargo +1.100.1 install sequoia-sq --version 1.5.1 --locked --root work/sq --target-dir work/sq-target -j 4 --no-default-features --features crypto-rust,allow-experimental-crypto,allow-variable-time-crypto`. A second try used `--features crypto-openssl`. Both stopped at the same place, which is not the crypto backend:
```
error: failed to run custom build command for `sequoia-ipc v0.36.1`

Caused by:
  process didn't exit successfully: `work/sq-target/release/build/sequoia-ipc/01fae9e6557fc635/out/build_script_build` (exit status: 101)
  --- stdout
  processing file `src/sexp/parse/grammar.lalrpop`
  rerun-if-changed=examples/ipc-standalone/hello_protocol.capnp

  --- stderr

  thread 'main' (152817) panicked at <cargo home>/registry/src/index.crates.io-1949cf8c6b5b557f/sequoia-ipc-0.36.1/build.rs:14:54:
  called `Result::unwrap()` on an `Err` value: Error { kind: Failed, extra: "Failed to execute `capnp --version`: No such file or directory (os error 2). Please verify that version 0.5.2 or higher of the capnp executable is installed on your system. See https://capnproto.org/install.html" }
```
`capnp` (the Cap'n Proto compiler) is a system program and is not installed. Two little-known crates claim to replace it; they were not used, because they would run unvetted code at build time. The nettle, Botan and CNG backends were not tried. The toolchain was not the cause, so `stable` was not tried.

`sqop`: `cargo +1.100.1 install sequoia-sop --version 0.38.0 --locked --root work/sq --target-dir work/sq-target -j 4 --no-default-features --features cli,crypto-rust,sequoia-openpgp/allow-experimental-crypto,sequoia-openpgp/allow-variable-time-crypto`. Without the two `allow-` features the build refuses: "The cryptographic backend RustCrypto is not considered production ready."
Output of `sh work/run-sqop.sh`:
```
--- decrypt A.1.3 with A.1.1, verify with A.1.2
Testing
[exit 0]
2025-04-30T09:00:36Z C789E17D9DBDCA7B3C833A3C063FEB0353F80AD911FE27868FB0645DF803E947 C789E17D9DBDCA7B3C833A3C063FEB0353F80AD911FE27868FB0645DF803E947 mode:binary {"signers":["../vectors/a1-2-public-key.asc"]}
--- decrypt rPGP message (c) with key (b)
Subject: test

hello from rPGP
[exit 0]
--- decrypt padded 4 KiB (e)
Subject: test

hello from rPGP
[exit 0]
--- decrypt padded 16 KiB (e)
Subject: test

hello from rPGP
[exit 0]
sqop encrypt to key (b): [exit 0]
--- rPGP decrypts it
  PKESK version=V6 alg=MlKem768X25519 fp=Some("f814a471a02841f8fe39a7a05c9fe597d0adb64cae303b5a6366b87ad88bd81d") len_type=Fixed(1197)
  SEIPD v2 cipher=AES256 aead=Ocb chunk=C4KiB body=62 len_type=Fixed(98)
  total bytes 1300
rPGP plaintext: "hello from Sequoia\n"
[exit 0]
```
Limit of the independence: Sequoia's Rust backend and rPGP both take ML-KEM from the crate `ml-kem` (0.3.2 in sqop's lock file, 0.3.8 here). Packet handling and the key combiner are separate code; the ML-KEM arithmetic is not. The RFC's own sample in (a) is the check on that part, for decryption only.

## (i)
`cargo +1.100.1 build --lib -j 4 --manifest-path work/port/Cargo.toml --target <T>`

| Target | Features of `pgp` | Result |
|---|---|---|
| aarch64-apple-ios | `pqc` | builds |
| wasm32-unknown-unknown | `pqc` | FAILS in `getrandom` 0.4.4: "The wasm32/64-unknown-unknown are not supported by default; you may need to enable the \"wasm_js\" crate feature" |
| wasm32-unknown-unknown | `pqc`, `wasm` | builds (add `--features wasm`); no rustflags needed |

`wasm` turns on `getrandom/wasm_js` and `web-time`. Default features were left on. Compile only: nothing was run or linked into an app.

## (j)
Source: a fresh resolve of `pgp` 0.23.1 with `pqc` and default features (`work/lock-pgp-only.lock`), not the lock file shipped inside the crate. The lock covers all platforms. Command: `python3 -I work/j.py`.
```
total third-party packages in lock: 155
in two or more versions: {'syn': ['2.0.119', '3.0.12']}
licences:
   75 MIT OR Apache-2.0
   46 Apache-2.0 OR MIT
   14 MIT
    4 BSD-3-Clause
    4 MIT/Apache-2.0
    2 Unlicense OR MIT
    2 BSD-3-Clause OR MIT OR Apache-2.0
    2 BSD-2-Clause OR Apache-2.0 OR MIT
    1 MIT OR Apache-2.0 OR BSD-1-Clause
    1 Apache-2.0 / MIT
    1 bzip2-1.0.6
    1 MIT OR Apache-2.0 OR LGPL-2.1-or-later
    1 (MIT OR Apache-2.0) AND Unicode-3.0
    1 Zlib
pre-release versions: ['ed448-goldilocks 0.14.0-pre.15', 'sha1-checked 0.11.0-rc.0', 'x448 0.14.0-pre.12']
yes - all from crates.io
```
- The 155 include `pgp` itself.
- The lock file shipped inside the `pgp` crate (`work/lock-shipped-in-pgp.lock`, read as text) lists 270 packages, `pgp` and its development-only crates included. In two or more versions there: {'convert_case': ['0.10.0', '0.11.0'], 'syn': ['2.0.119', '3.0.10'], 'windows-link': ['0.101.0', '0.2.1'], 'windows-sys': ['0.101.0', '0.61.2']}. Licences were read for the fresh resolve only.
- Crates whose version in the fresh resolve differs from the shipped lock: 20. autocfg 1.5.2 (shipped: 1.5.1); bitfields 3.2.5 (shipped: 3.2.4); bitfields-impl 3.2.5 (shipped: 3.2.4); block-buffer 0.12.3 (shipped: 0.12.2); cipher 0.5.3 (shipped: 0.5.2); convert_case 0.10.0 (shipped: 0.10.0/0.11.0); curve25519-dalek 5.1.1 (shipped: 5.1.0); flate2 1.2.0 (shipped: 1.1.11); getset 0.1.8 (shipped: 0.1.7); keccak 0.2.4 (shipped: 0.2.3); libbz2-rs-sys 0.2.8 (shipped: 0.2.7); libc 0.2.192 (shipped: 0.2.191); num_enum 0.7.7 (shipped: 0.7.6); num_enum_derive 0.7.7 (shipped: 0.7.6); proc-macro2 1.0.113 (shipped: 1.0.107); smallvec 1.16.7 (shipped: 1.16.6); syn 2.0.119/3.0.12 (shipped: 2.0.119/3.0.10); thiserror 2.0.27 (shipped: 2.0.21); thiserror-impl 2.0.27 (shipped: 2.0.21); zlib-rs 0.6.10 (shipped: 0.6.9).
- `cargo tree -e normal` (runtime crates, including the test crate itself and `pgp`): 144 lines for macOS arm64, 145 for x86-64 musl.
- `unsafe`: a text search of the downloaded `pgp` 0.23.1 `.rs` files finds no `unsafe` keyword; the only hit is `#![forbid(unsafe_code)]` in `src/lib.rs`. This says nothing about its dependencies.
- The test program adds `rand` as a direct dependency, which adds `chacha20` 0.10.2; the `wasm` feature adds further crates. Neither is in the table.

## What this does and does not show
It shows that rPGP 0.23.1 reads the RFC's A.1 sample and writes and reads the exact format the design names, and that Sequoia's library reads rPGP's output and the reverse. It does not show that either library is secure, constant-time or audited, or how it handles hostile input.

## Not verified
- `sq` itself, and any Sequoia backend that does not use the `ml-kem` crate.
- The RFC's v4 samples (A.2) and other algorithms.
- Truncated messages, and streaming together with padding.
- Running on iOS, in a browser, or on Linux musl. No musl build was made.
- `unsafe` in the dependencies; licence texts (only the declared fields were read).

## Files outside `pgp-check/`
Cargo downloaded crates and its index into the user's shared cargo cache (`registry/`). The shell (zsh) also writes here-document text to a short-lived temporary file, by default under `/tmp`, and deletes it at once; here-documents were used to create the scripts, so this very likely happened. No file was left there. No Sequoia directory was found in the home directory.

## All crates
| crate | version | licence |
|---|---|---|
| aead | 0.6.1 | MIT OR Apache-2.0 |
| aes | 0.9.4 | MIT OR Apache-2.0 |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT |
| aes-kw | 0.3.1 | MIT OR Apache-2.0 |
| argon2 | 0.6.0 | MIT OR Apache-2.0 |
| autocfg | 1.5.2 | Apache-2.0 OR MIT |
| base16ct | 1.0.0 | Apache-2.0 OR MIT |
| base64 | 0.23.1 | MIT OR Apache-2.0 |
| base64ct | 1.8.3 | Apache-2.0 OR MIT |
| bitfields | 3.2.5 | MIT |
| bitfields-impl | 3.2.5 | MIT |
| blake2 | 0.11.0 | MIT OR Apache-2.0 |
| block-buffer | 0.12.3 | MIT OR Apache-2.0 |
| block-padding | 0.4.2 | MIT OR Apache-2.0 |
| blowfish | 0.10.0 | MIT OR Apache-2.0 |
| bp256 | 0.14.0 | Apache-2.0 OR MIT |
| bp384 | 0.14.0 | Apache-2.0 OR MIT |
| buffer-redux | 2.0.0 | MIT OR Apache-2.0 |
| byteorder | 1.5.1 | Unlicense OR MIT |
| bytes | 1.12.2 | MIT |
| bzip2 | 0.6.1 | MIT OR Apache-2.0 |
| camellia | 0.2.1 | MIT OR Apache-2.0 |
| cast5 | 0.12.0 | MIT OR Apache-2.0 |
| cfb-mode | 0.9.1 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| cipher | 0.5.3 | MIT OR Apache-2.0 |
| cmac | 0.8.0 | MIT OR Apache-2.0 |
| cmov | 0.5.4 | Apache-2.0 OR MIT |
| const-oid | 0.10.3 | Apache-2.0 OR MIT |
| convert_case | 0.10.0 | MIT |
| cpubits | 0.1.1 | MIT OR Apache-2.0 |
| cpufeatures | 0.3.2 | MIT OR Apache-2.0 |
| crc | 3.4.0 | MIT OR Apache-2.0 |
| crc-catalog | 2.5.0 | MIT OR Apache-2.0 |
| crypto-bigint | 0.7.12 | Apache-2.0 OR MIT |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT |
| ctr | 0.10.1 | MIT OR Apache-2.0 |
| ctutils | 0.4.9 | Apache-2.0 OR MIT |
| curve25519-dalek | 5.1.1 | BSD-3-Clause |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 |
| darling | 0.20.11 | MIT |
| darling_core | 0.20.11 | MIT |
| darling_macro | 0.20.11 | MIT |
| dbl | 0.5.0 | MIT OR Apache-2.0 |
| der | 0.8.3 | Apache-2.0 OR MIT |
| derive_builder | 0.20.2 | MIT OR Apache-2.0 |
| derive_builder_core | 0.20.2 | MIT OR Apache-2.0 |
| derive_builder_macro | 0.20.2 | MIT OR Apache-2.0 |
| derive_more | 2.1.1 | MIT |
| derive_more-impl | 2.1.1 | MIT |
| des | 0.9.0 | MIT OR Apache-2.0 |
| digest | 0.11.3 | MIT OR Apache-2.0 |
| dsa | 0.7.0 | Apache-2.0 OR MIT |
| eax | 0.6.1 | Apache-2.0 OR MIT |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT |
| ed25519 | 3.0.0 | Apache-2.0 OR MIT |
| ed25519-dalek | 3.0.0 | BSD-3-Clause |
| ed448 | 0.5.0 | Apache-2.0 OR MIT |
| ed448-goldilocks | 0.14.0-pre.15 | Apache-2.0 OR MIT |
| elliptic-curve | 0.14.3 | Apache-2.0 OR MIT |
| ff | 0.14.0 | MIT/Apache-2.0 |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause |
| flate2 | 1.2.0 | MIT OR Apache-2.0 |
| fnv | 1.0.7 | Apache-2.0 / MIT |
| getrandom | 0.4.4 | MIT OR Apache-2.0 |
| getset | 0.1.8 | MIT |
| ghash | 0.6.0 | Apache-2.0 OR MIT |
| group | 0.14.0 | MIT/Apache-2.0 |
| hash2curve | 0.14.0 | Apache-2.0 OR MIT |
| heck | 0.5.0 | MIT OR Apache-2.0 |
| hex | 0.4.3 | MIT OR Apache-2.0 |
| hkdf | 0.13.0 | MIT OR Apache-2.0 |
| hmac | 0.13.0 | MIT OR Apache-2.0 |
| hybrid-array | 0.4.16 | MIT OR Apache-2.0 |
| idea | 0.6.0 | MIT OR Apache-2.0 |
| ident_case | 1.0.1 | MIT/Apache-2.0 |
| inout | 0.2.6 | MIT OR Apache-2.0 |
| k256 | 0.14.0 | Apache-2.0 OR MIT |
| keccak | 0.2.4 | Apache-2.0 OR MIT |
| kem | 0.3.0 | Apache-2.0 OR MIT |
| libbz2-rs-sys | 0.2.8 | bzip2-1.0.6 |
| libc | 0.2.192 | MIT OR Apache-2.0 |
| log | 0.4.35 | MIT OR Apache-2.0 |
| md-5 | 0.11.0 | MIT OR Apache-2.0 |
| memchr | 2.8.4 | Unlicense OR MIT |
| ml-dsa | 0.1.3 | Apache-2.0 OR MIT |
| ml-kem | 0.3.8 | Apache-2.0 OR MIT |
| module-lattice | 0.2.7 | Apache-2.0 OR MIT |
| nom | 8.0.0 | MIT |
| num-traits | 0.2.19 | MIT OR Apache-2.0 |
| num_enum | 0.7.7 | BSD-3-Clause OR MIT OR Apache-2.0 |
| num_enum_derive | 0.7.7 | BSD-3-Clause OR MIT OR Apache-2.0 |
| ocb3 | 0.2.0 | Apache-2.0 OR MIT |
| p256 | 0.14.0 | Apache-2.0 OR MIT |
| p384 | 0.14.0 | Apache-2.0 OR MIT |
| p521 | 0.14.1 | Apache-2.0 OR MIT |
| password-hash | 0.6.1 | MIT OR Apache-2.0 |
| pgp | 0.23.1 | MIT OR Apache-2.0 |
| phc | 0.6.1 | Apache-2.0 OR MIT |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT |
| polyval | 0.7.3 | Apache-2.0 OR MIT |
| primefield | 0.14.0 | Apache-2.0 OR MIT |
| primeorder | 0.14.0 | Apache-2.0 OR MIT |
| proc-macro2 | 1.0.113 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| rand | 0.10.5 | MIT OR Apache-2.0 |
| rand_core | 0.10.1 | MIT OR Apache-2.0 |
| replace_with | 0.1.8 | MIT OR Apache-2.0 |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT |
| ripemd | 0.2.0 | MIT OR Apache-2.0 |
| rsa | 0.10.0 | MIT OR Apache-2.0 |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 |
| rustversion | 1.0.23 | MIT OR Apache-2.0 |
| sec1 | 0.8.1 | Apache-2.0 OR MIT |
| semver | 1.0.28 | MIT OR Apache-2.0 |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_core | 1.0.230 | MIT OR Apache-2.0 |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 |
| serdect | 0.4.3 | Apache-2.0 OR MIT |
| sha1 | 0.11.0 | MIT OR Apache-2.0 |
| sha1-checked | 0.11.0-rc.0 | MIT OR Apache-2.0 |
| sha2 | 0.11.3 | MIT OR Apache-2.0 |
| sha3 | 0.12.0 | MIT OR Apache-2.0 |
| shake | 0.1.0 | MIT OR Apache-2.0 |
| signature | 3.0.0 | Apache-2.0 OR MIT |
| slh-dsa | 0.2.0 | Apache-2.0 OR MIT |
| smallvec | 1.16.7 | MIT OR Apache-2.0 |
| snafu | 0.9.2 | MIT OR Apache-2.0 |
| snafu-derive | 0.9.2 | MIT OR Apache-2.0 |
| spki | 0.8.1 | Apache-2.0 OR MIT |
| sponge-cursor | 0.1.0 | MIT OR Apache-2.0 |
| strsim | 0.11.1 | MIT |
| strum | 0.28.0 | MIT |
| strum_macros | 0.28.0 | MIT |
| subtle | 2.6.1 | BSD-3-Clause |
| syn | 2.0.119 | MIT OR Apache-2.0 |
| syn | 3.0.12 | MIT OR Apache-2.0 |
| thiserror | 2.0.27 | MIT OR Apache-2.0 |
| thiserror-impl | 2.0.27 | MIT OR Apache-2.0 |
| twofish | 0.8.0 | MIT OR Apache-2.0 |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| unicode-segmentation | 1.14.0 | MIT OR Apache-2.0 |
| unicode-xid | 0.2.6 | MIT OR Apache-2.0 |
| universal-hash | 0.6.1 | MIT OR Apache-2.0 |
| wnaf | 0.14.1 | Apache-2.0 OR MIT |
| x25519-dalek | 3.0.0 | BSD-3-Clause |
| x448 | 0.14.0-pre.12 | Apache-2.0 OR MIT |
| zerocopy | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| zerocopy-derive | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT |
| zlib-rs | 0.6.10 | Zlib |
