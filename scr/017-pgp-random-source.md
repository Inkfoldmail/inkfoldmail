# SCR-017: `inkfold-pgp` needs a random source that card T06 does not list

- Status: accepted by the CEO on 2026-12-28 ("yes accept SCR-017 and merge them as CI passes"), option 1. Built in pull request 10
- Date: 2026-12-28
- Author: backend engineer (Opus 5.6), card T06
- Spec sections changed: B4 (the dependencies of `inkfold-pgp`)
- Protected parts touched: none
- Human review needed: CEO only (gate G3, a new direct dependency)
- Sources: card T06, "Dependencies"; `pgp` 0.23.1 source; probe builds of 2026-12-28

## Summary
Sealing draws a session key, a salt and key-encapsulation randomness. `pgp` takes them from a generator
that the caller passes in, bound by the trait `CryptoRng` of `rand_core`. `pgp` neither re-exports that
trait nor offers a generator. The card allows only `pgp` and `zeroize`, so `seal` cannot be written.

**Blocked:** `seal`, and with it the round trips, the memory test, the property test, most refusal tests
and the mutation score. The tests' disposable keys need a generator too. Split, join and open do not,
but the card is one pull request, so no product code has been written.

## Evidence (*measured*, toolchain 1.100.1, aarch64 macOS)

| Probe | Result |
|---|---|
| Read `MessageBuilder::seipd_v2` and `PublicKeyEncryptedSessionKey::from_session_key_v6` | both take `rng: &mut R` with `R: CryptoRng` |
| Pass a type of our own to `seipd_v2`, with only `pgp` and `zeroize` | `error[E0277]: the trait bound R: rand_core::CryptoRng is not satisfied`. Implementing the trait needs its crate as a direct dependency |
| Search the source of `pgp` for a generator (`SysRng`, `OsRng`, `ThreadRng`, `getrandom`, implementations of the traits) and for re-exported crates | no generator; the only crate it re-exports is `bytes` |
| Call `seipd_v2` with `rand` 0.10.5, no default features, `sys_rng` | builds for the host, wasm32 and iOS |
| Crates that this `rand` adds to the lock file | **none**: `pgp` already brings `rand`, `rand_core` and `getrandom` |

The library check used `rand` in its own program and says so under (j); the card did not carry it over.

## Options

1. **`rand` 0.10.5, no default features, feature `sys_rng`** (recommended). `seal` draws from the
   operating system through `SysRng`. No new crate in the lock file. `pgp` wants a generator that cannot
   fail, so `SysRng` is wrapped in `rand_core::UnwrapErr`, which **panics inside that crate if the
   operating system has no randomness**. Nothing is sealed in that case.
2. **The same dependency, but the caller passes the generator to `seal`.** The panic policy moves to the
   caller, every caller then needs `rand` as well, and a caller can pass a weak generator.
3. **`rand` with `thread_rng`.** Adds `chacha20` and a generator in process memory, for speed that
   sealing one message does not need.

## Changes

### Change 1: B4, the `inkfold-pgp` row, dependencies
- **Now**: "pgp (rPGP), pinned, `features = ["pqc"]`"
- **Proposed**: "pgp (rPGP), pinned, `features = ["pqc"]`; rand (`sys_rng` only); log (`max_level_off` only)"
- **Why**: for `rand`, above. **`log` 0.4.35**, added after the review of pull request 10 (finding S3,
  accepted by the CTO): `pgp` logs through `log`, user ids included, and the hard rule forbids logs that
  are not redacted. The feature `max_level_off` compiles those calls out. `inkfold-pgp` calls nothing in
  `log`. It is in the lock file already, so no crate is added. Cargo unites features, so `log` is off
  for every crate in a binary that links `inkfold-pgp`; that is wanted, because first-party crates log
  through `inkfold-obs`. One limit: a crate that turns on a `release_max_level_*` feature of `log` would
  override this in a release build. None in the lock file does.
- **Invariants and tests**: none changes. Two seals of one plaintext must differ in both parts.

## What this does not change
The sealing format of B5.2, the algorithms of B6.4, and the choice of `pgp`.

## Effects elsewhere
- Card T06, "Dependencies": the lines for `rand` and `log`. `xtask/layers.txt`: `rand`, `log` and `zeroize` for
  `inkfold-pgp`.
- **`bzip2-1.0.6` is not needed.** `bzip2` is the only default feature of `pgp`. With default features
  off, `bzip2` and `libbz2-rs-sys` leave the lock file, and the probe still builds for all three targets. It was
  compiled only, not run against the RFC 9980 sample.
  `deny.toml` then needs no exception and the CEO's answer on that licence is not needed for this card.
- With the `wasm` feature the lock file holds 166 third-party crates: the 155 of the
  check, less the two of `bzip2`, plus 13. `syn` is still the only duplicate, and every licence is on
  the card's list. The 13, by declared licence:
  - MIT or Apache-2.0: `bumpalo` 3.20.4, `futures-core`, `futures-task` and `futures-util` 0.3.34,
    `js-sys` 0.3.108, `pin-project-lite` 0.2.19, `wasm-bindgen`, `wasm-bindgen-macro`,
    `wasm-bindgen-macro-support` and `wasm-bindgen-shared` 0.2.131, `web-time` 1.1.0;
  - MIT: `slab` 0.4.12, `tokio` 1.55.1.

## Open questions
- **Is `proptest` allowed as a dev-dependency here?** The card asks for a property test and does not list
  it; cards T08 and T09 do. Recommendation: yes, with the same features as T09. It adds 7 crates to the lock
  file, all MIT or Apache-2.0 and none a second version: `proptest` 1.12.0, `bitflags` 2.13.2,
  `chacha20` 0.10.2, `core_detect` 1.0.0, `rand_xorshift` 0.5.0, `regex-syntax` 0.8.12, `unarray`
  0.1.4. If not, the property
  test is a loop over generated inputs without shrinking. This does not block the card.
