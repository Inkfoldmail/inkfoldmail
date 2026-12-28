# SCR-017: `inkfold-pgp` needs a random source that card T06 does not list

- Status: Draft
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
| Call `MessageBuilder::seipd_v2` with only `pgp` and `zeroize` | `error[E0277]: the trait bound R: rand_core::CryptoRng is not satisfied` |
| The same with `rand` 0.10.5, no default features, `sys_rng` | builds for the host, wasm32 and iOS |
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
- **Proposed**: "pgp (rPGP), pinned, `features = ["pqc"]`; rand (`sys_rng` only)"
- **Why**: above.
- **Invariants and tests**: none changes. Two seals of one plaintext must differ in both parts.

## What this does not change
The sealing format of B5.2, the algorithms of B6.4, and the choice of `pgp`.

## Effects elsewhere
- Card T06, "Dependencies": the line for `rand`. `xtask/layers.txt`: `rand` and `zeroize` for
  `inkfold-pgp`.
- **`bzip2-1.0.6` is not needed.** `bzip2` is the only default feature of `pgp`. With default features
  off, `bzip2` and `libbz2-rs-sys` leave the lock file, and the probe still builds for all three targets.
  `deny.toml` then needs no exception and the CEO's answer on that licence is not needed for this card.
- With the `wasm` feature the lock file holds 167 third-party crates, not the 155 of the check. `syn` is
  still the only duplicate, and every licence is on the card's list.

## Open questions
- **Is `proptest` allowed as a dev-dependency here?** The card asks for a property test and does not list
  it; cards T08 and T09 do. Recommendation: yes, with the same features as T09. If not, the property
  test is a loop over generated inputs without shrinking. This does not block the card.
