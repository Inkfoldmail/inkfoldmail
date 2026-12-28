# opaque-ke 4.0.1 against RFC 9807: what it does when run

Re-run everything: `sh work/run.sh` (from the `opaque-check` directory). Last run: exit 0, 86 checks passed, 0 failed.

**Versions:** opaque-ke 4.0.1 with default features and `argon2` (the test program for (a) to (f) also turns on `curve25519`, for C.1.3, C.1.4 and C.2.2), argon2 0.5.3, voprf 0.5.0, curve25519-dalek 4.1.4, sha2 0.10.9, rand 0.8.8; rustc 1.100.1 (2026-11-25); Apple M5, 10 cores, macOS arm64.

| Layer | Result | In one line |
|---|---|---|
| (a) Real vectors C.1 | PASS | C.1.1 and C.1.2 (3DH on ristretto255) match byte for byte, through the public interface. C.1.3 and C.1.4 (3DH on curve25519) match too |
| (a) Intermediate values | NOT TESTED | They are exposed only under the crate's own `cfg(test)` |
| (b) Fake vectors C.2 | PASS | C.2.1 and C.2.2 KE2 match; fake and real KE2 are both 320 bytes. Timing NOT TESTED |
| (c) Argon2id 64 MiB, 3, 1 | PASS | Configurable, but only by passing it on every client call; about 85 to 117 ms per operation, rough |
| (d) Context string | PASS | Can be set; a different or missing client context fails |
| (e) `ServerSetup` | PASS | 128 bytes; seed and private key can be held separately |
| (f) Password change | PASS | New export key; old password fails against the new record |
| (g) wasm32 and iOS, compile only | PASS | Both build with no extra features. OS randomness on wasm32 needs one more (see g) |
| (h) Supply chain | PASS | 53 crates in the lock file, 68 once OS randomness and wasm32 support are added; only `syn` is in two versions; no unsafe code found in opaque-ke by text search |

**The context string was tested exactly as briefed: `inkfoldmail/opaque/v1`. The project is spelled `infoldmail`. If that is a typo in the design, fix it before any account is registered or client shipped: both sides must use the same bytes.**

Commands for (a) to (f): `cd work/check && cargo +1.100.1 run -j 4 --release --locked -- ../../vectors/rfc9807.txt`

## (a) Real vectors
```
[a] real vector C.1.1
  PASS server public key derived from private (32 bytes)
  PASS registration_request (32 bytes)
  PASS registration_response (64 bytes)
  PASS registration: every scripted draw used, draw lengths [64, 32]
  PASS registration_upload (the record) (192 bytes)
  PASS export_key at registration (64 bytes)
  PASS client login: every scripted draw used, draw lengths [64, 32, 32]
  PASS KE1 (96 bytes)
  PASS server login: every scripted draw used, draw lengths [64, 32, 32, 32]
  PASS KE2 (320 bytes)
  PASS KE3 (64 bytes)
  PASS export_key at login (64 bytes)
  PASS session_key, client (64 bytes)
  PASS session_key, server (64 bytes)
```
C.1.2, C.1.3 and C.1.4 print the same 14 PASS lines each. C.1.3 and C.1.4 need the crate's `curve25519` feature, which the design does not use.

**Fixed randomness** goes in through the public interface: every call that needs randomness takes a caller-supplied RNG. The test RNG hands out the RFC's values in order and aborts on any draw of an unexpected length. Two details:
- The blind is drawn as 64 bytes and reduced, so the vector's 32-byte blind is followed by 32 zero bytes.
- The server's first draw (64 bytes) is the dummy record's masking key. It is made even when the user has a record; the test feeds filler there.

**Bundled tests:** the published crate excludes `src/tests/`, while `src/lib.rs` still declares `mod tests`, so the library's unit tests cannot be run from the download as it is. The download does contain `src/serialization/tests.rs`, `tests/migration.rs` and `tests/remote_key.rs` (off unless `test_hsm` is set). None were run.

## (b) Unknown user
```
[b] fake vector C.2.1
  PASS server login, no record: every scripted draw used, draw lengths [64, 32, 32, 32]
  PASS KE2 (320 bytes)

[b] fake vector C.2.2
  PASS server login, no record: every scripted draw used, draw lengths [64, 32, 32, 32]
  PASS KE2 (320 bytes)

```
```
[b] unknown user, design suite
  PASS KE2 length real 320 == fake 320
  32-byte blocks repeated on replaying one KE1: real [true, false, false, false, false, false, false, false, false, false]
                                                 fake [true, false, false, false, false, false, false, false, false, false]
  PASS replay pattern is the same for real and fake
  PASS unknown user's OPRF element is the one a later registration under that id gets
  PASS wrong password Err("client finish: InvalidLoginError") == unknown user Err("client finish: InvalidLoginError")

```
- Passing `None` as the record to `ServerLogin::start` gives the RFC's fake response.
- The fake record's public key is the third part of the serialised `ServerSetup`. The masking key is drawn fresh on each call; the RFC recommends one stored fake record. The result is not visible in the response, because the masking nonce is fresh too.
- "Indistinguishable" here means: same length, same blocks repeating when one KE1 is replayed, and the same client error as a wrong password. It is not a statistical or cryptographic proof.
- RFC section 10.9: OPAQUE does not hide whether an account exists during **registration**; that needs rate limiting or another restriction.

## (c) Argon2id
```
[c] Argon2id 64 MiB, 3 passes, 1 lane
  run 1: registration 99.4 ms, login 91.6 ms
  PASS login ok, export key equals registration's
  run 2: registration 95.5 ms, login 97.9 ms
  PASS login ok, export key equals registration's
  run 3: registration 117.3 ms, login 116.0 ms
  PASS login ok, export key equals registration's
  PASS login with ksf: None (library default) fails: Some("client finish: InvalidLoginError")
  PASS login with m=32 MiB fails: Some("client finish: InvalidLoginError")
  PASS login with t=2 fails: Some("client finish: InvalidLoginError")
  PASS login with p=2 fails: Some("client finish: InvalidLoginError")
  PASS ksf None at registration AND login: login succeeds, silently on the default
  PASS that record is the 19 MiB, 2 passes one

```
Configured parameters printed by the program: `m_cost: 65536, t_cost: 3, p_cost: 1`. Library default: `m_cost: 19456, t_cost: 2, p_cost: 1`.

- Two earlier sets of three runs gave 85 to 90 ms and 101 to 115 ms. The machine was loaded (load average about 20 on 10 cores), so **the timing is rough**. Each figure covers client and server work in one process, with no network. Argon2id runs once per operation and only on the client (from the source), so the devices that matter are the untimed wasm32 and iOS ones.
- **Trap:** the parameters go in the `ksf` field of the finish parameters, at registration and at login. If that field is left as `None`, the library silently uses its default (19 MiB, 2 passes). The run shows that such a login fails against a 64 MiB record. It also shows that if both calls omit it, **the login succeeds on the weaker setting with no error**.
- The library fixes the Argon2 salt at 16 zero bytes, as the RFC's recommended configuration does (section 7).
- The design's parameters differ from that recommended configuration, which is Argon2id with 2 GiB, 1 pass, 4 lanes.

## (d) Context
```
[d] context
  PASS both sides inkfoldmail/opaque/v1: login ok
  PASS client context Some("inkfoldmail/opaque/v2") fails: Some("client finish: InvalidLoginError")
  PASS client context None fails: Some("client finish: InvalidLoginError")

```
The failure appears on the client, when it checks the server's MAC, with the same error as a wrong password. The context is an optional field: leaving it out on one side fails, but the library does not require it.

## (e) `ServerSetup`
```
[e] ServerSetup
  PASS serialised size 128 = OPRF seed 64 + private key 32 + dummy public key 32
  PASS private key at bytes 64..96
  PASS round trip
  PASS separate seed: registration_response of C.1.1 (64 bytes)
  PASS separate seed and private key: KE2 of C.1.1 (320 bytes)

```
What the interface offers:
- **One blob:** `serialize` and `deserialize`, 128 bytes: OPRF seed (64), server private key (32), dummy public key (32). The server's own public key is recomputed from the private key.
- **Supplied separately:** `new_with_key_pair_and_seed` accepts caller-defined types for both the key and the seed. The library then never needs the bytes. The caller performs two operations itself: HKDF-SHA512 expand with the seed, once per registration start and login start; and one ristretto255 Diffie-Hellman per login. The run did this in software and reproduced the C.1.1 registration response and KE2. No hardware key was tested.
- That constructor makes a **new random dummy public key** on each call, and its documentation says not to use it to restore an existing setup. Restoring goes through `deserialize` (or serde), for which caller-defined types must implement the serialisation traits.
- The default seed type has no public constructor from bytes; `deserialize` is the way in.

## (f) Password change
```
[f] password change
  PASS new password: export key differs from the old one
  PASS new password logs in and yields the new export key
  PASS old password against the new record fails: Some("client finish: InvalidLoginError")
  PASS same password registered again: export key also differs
  PASS old password still works against the OLD record if the server keeps it

failed checks: 0
```
Any re-registration changes the export key, even with the same password, because the envelope nonce is fresh. So data protected by the export key has to be re-protected on every re-registration. The old password stops working only because the server replaces the record: against a kept or restored old record it still logs in.

## (g) Portability, compile only
Commands, in `work/portable`:
`cargo +1.100.1 build -j 4 --locked --lib --target wasm32-unknown-unknown` and the same with `--target aarch64-apple-ios`.
```
Finished `dev` profile [unoptimized + debuginfo] target(s) in 16.27s   (wasm32, first build)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 6.37s    (iOS, first build)
```
- Needed: opaque-ke with `argon2` and its default features. No flags, no environment variables. `sha2` 0.10 is a direct dependency only to name the hash type; it is already in the tree.
- That library contains a concrete client login, but takes its RNG from the caller. **Using the operating system's randomness on wasm32 fails without one more feature** (`work/portable-rng`, with `rand`'s `getrandom` feature):
```
error: the wasm*-unknown-unknown targets are not supported by default, you may need to enable the "js" feature.
error: could not compile `getrandom` (lib) due to 1 previous error
```
  With opaque-ke's `std` feature also on (it enables `getrandom/js`), it builds.

  Commands, in `work/portable-rng`: `cargo +1.100.1 build -j 4 --locked --lib --target wasm32-unknown-unknown` (fails), and the same with `--features std` (builds).

## (h) Supply chain
Command: `cd work/portable && cargo +1.100.1 metadata --locked --format-version 1`, listed by `work/inventory.py`. The source is `work/portable/Cargo.lock`, which has opaque-ke with `argon2`, plus `sha2`.

- **53 crates** in the lock file, opaque-ke included. Compiled or run at build time: 47 on macOS arm64, 47 on iOS, 45 on wasm32. The lock file also lists optional crates that are not built.
- **Two versions:** `syn` 2.0.119 and 3.0.12.
- **Licences that are not simply MIT and/or Apache-2.0:** BSD-3-Clause for curve25519-dalek, ed25519-dalek and subtle; `(MIT OR Apache-2.0) AND Unicode-3.0` for unicode-ident; fiat-crypto offers BSD-1-Clause as a third choice.
- **`unsafe` in opaque-ke (a plain text search, not an analysis):** two hits, both lint attributes, no unsafe block or function. `src/lib.rs:1322` denies unsafe code for the crate; `src/keypair.rs:11` allows it for that file, which contains none. Dependencies were not searched. Command, in the downloaded crate's directory: `grep -rn unsafe --include='*.rs' .`
- **The 53 leave out a random number generator,** which any real client or server needs. With `rand`'s `getrandom` feature and opaque-ke's `std` feature (`work/portable-rng/Cargo.lock`) the lock file has 68; `syn` is still the only duplicate. The 15 extra are:

| crate | version | licence |
|---|---|---|
| bumpalo | 3.20.4 | MIT OR Apache-2.0 |
| futures-core | 0.3.34 | MIT OR Apache-2.0 |
| futures-task | 0.3.34 | MIT OR Apache-2.0 |
| futures-util | 0.3.34 | MIT OR Apache-2.0 |
| getrandom | 0.2.17 | MIT OR Apache-2.0 |
| js-sys | 0.3.108 | MIT OR Apache-2.0 |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT |
| rustversion | 1.0.23 | MIT OR Apache-2.0 |
| slab | 0.4.12 | MIT |
| tokio | 1.55.1 | MIT |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| wasm-bindgen | 0.2.131 | MIT OR Apache-2.0 |
| wasm-bindgen-macro | 0.2.131 | MIT OR Apache-2.0 |
| wasm-bindgen-macro-support | 0.2.131 | MIT OR Apache-2.0 |
| wasm-bindgen-shared | 0.2.131 | MIT OR Apache-2.0 |

The 53:

| crate | version | licence |
|---|---|---|
| argon2 | 0.5.3 | MIT OR Apache-2.0 |
| base16ct | 0.2.0 | Apache-2.0 OR MIT |
| base64ct | 1.8.3 | Apache-2.0 OR MIT |
| blake2 | 0.10.6 | MIT OR Apache-2.0 |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| const-oid | 0.9.6 | Apache-2.0 OR MIT |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| crypto-bigint | 0.5.5 | Apache-2.0 OR MIT |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 |
| curve25519-dalek | 4.1.4 | BSD-3-Clause |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 |
| der | 0.7.10 | Apache-2.0 OR MIT |
| derive-where | 1.7.0 | MIT OR Apache-2.0 |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 |
| ecdsa | 0.16.9 | Apache-2.0 OR MIT |
| ed25519 | 2.2.3 | Apache-2.0 OR MIT |
| ed25519-dalek | 2.2.0 | BSD-3-Clause |
| elliptic-curve | 0.13.8 | Apache-2.0 OR MIT |
| ff | 0.13.1 | MIT/Apache-2.0 |
| fiat-crypto | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause |
| generic-array | 0.14.7 | MIT |
| group | 0.13.0 | MIT/Apache-2.0 |
| hkdf | 0.12.4 | MIT OR Apache-2.0 |
| hmac | 0.12.1 | MIT OR Apache-2.0 |
| libc | 0.2.192 | MIT OR Apache-2.0 |
| opaque-ke | 4.0.1 | Apache-2.0 OR MIT |
| password-hash | 0.5.0 | MIT OR Apache-2.0 |
| pkcs8 | 0.10.2 | Apache-2.0 OR MIT |
| proc-macro2 | 1.0.113 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| rand | 0.8.8 | MIT OR Apache-2.0 |
| rand_core | 0.6.4 | MIT OR Apache-2.0 |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 |
| sec1 | 0.7.3 | Apache-2.0 OR MIT |
| semver | 1.0.28 | MIT OR Apache-2.0 |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_core | 1.0.230 | MIT OR Apache-2.0 |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 |
| serdect | 0.2.0 | Apache-2.0 OR MIT |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| signature | 2.2.0 | Apache-2.0 OR MIT |
| spki | 0.7.3 | Apache-2.0 OR MIT |
| subtle | 2.6.1 | BSD-3-Clause |
| syn | 2.0.119 | MIT OR Apache-2.0 |
| syn | 3.0.12 | MIT OR Apache-2.0 |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| version_check | 0.9.5 | MIT/Apache-2.0 |
| voprf | 0.5.0 | MIT |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |
| zeroize_derive | 1.5.0 | Apache-2.0 OR MIT |

total registry crates: 53; in two or more versions: ['syn']

## What this does and does not show
opaque-ke 4.0.1 computes what RFC 9807 publishes for the ristretto255-SHA512 configurations, for registered and unknown users, on this one machine. The design's own suite (Argon2id and its own context) works end to end and rejects the wrong inputs tried. It does not show that the library is free of side channels or bugs, and it is not a security review. The RFC's vectors all use no key stretching (KSF Identity), so **no RFC vector covers the Argon2id path**: that path was tested only against itself.

## Not verified
- The Argon2id output inside OPAQUE against an independent implementation.
- Whether real and unknown-user logins take the same time on the server, including the record lookup, which is the caller's job.
- The intermediate values in the vectors, and the P-256 vectors (C.1.5, C.1.6, C.2.3; not requested).
- The library's own bundled tests.
- Which of the 68 crates are really compiled for each target (measured only for the 53).
- Running, as opposed to compiling, on wasm32 or iOS; Argon2id speed and memory there.
- Any hardware-backed key, or sealing of the `ServerSetup`.
- Actual peak memory of Argon2id: the 64 MiB is the configured value, not a measurement.
- `unsafe` use, advisories and audits for the dependencies.
