# SCR-016: OPAQUE dependencies: two security advisories, and a crate feature for vector C.2.2

- Status: change 1 accepted by the CEO on 2026-12-28 ("yes allow the two T21 advisory exceptions and the RustCrypto skips"). Change 2 was decided by the CTO. Built in pull request 8
- Date: 2026-12-28
- Author: backend engineer, Claude Opus 5.6
- Spec sections changed: none. This asks for a change to task card T21 and to `deny.toml`.
- Protected parts touched: none
- Human review needed: the CEO, for change 1. The CTO decided change 2.
- Sources: task card T21 (deliverable 2, "Dependencies"); `vectors/third-party/opaque/rfc9807.txt`,
  C.2.2.1; `spec/review/checks/opaque-ke/report.md`; CI run 52375269587; the review of pull request 8

## Summary

1. **Blocks the merge.** The `advisories` gate fails in CI on two crates that `opaque-ke` 4.0.1 brings in.
   No version that satisfies both the advisories and `opaque-ke` exists, so the choice is an exception
   or another library.
2. **Settled.** Card T21 asks for the fake vector C.2.2, which runs on curve25519 and not on the
   ristretto255 of B5.7. It needs the `curve25519` feature of `opaque-ke`; the card allows only `argon2`.
   The CTO dropped the vector.

## Changes

### Change 1: `deny.toml`, the two advisories

| | RUSTSEC-2026-0620 | RUSTSEC-2026-0387 |
|---|---|---|
| Crate | `curve25519-dalek` 4.1.4 | `crypto-bigint` 0.5.5 |
| Problem | Wrong results from the AVX-512 backend | Operations that should be constant-time may not be |
| Fixed in | 5.1.0 and 4.1.4, by the changelogs of both (issue #934). The advisory names no fixed version | 0.7.9 |
| Why we cannot upgrade | `opaque-ke` and `voprf` need 4.x | `elliptic-curve` 0.13.8 needs 0.5 |
| Does it reach us? | No | No |

The evidence, from the review of pull request 8:

- **RUSTSEC-2026-0620.** 4.1.4 has the fix: its `negate_lazy` subtracts from 32p instead of 16p, like 5.1.0's.
  The AVX-512 backend is also behind `cfg(nightly)`, which the build script sets on a nightly compiler only,
  and we pin stable. The build script, run on 1.100.1 for x86-64, aarch64 and wasm32, does not set it.
- **RUSTSEC-2026-0387.** The crate is compiled and never called. For ristretto255, `voprf` uses only the
  `hash2curve` expander of `elliptic-curve`, which does not use `crypto-bigint`. The test binary on aarch64
  macOS holds no function defined in `crypto_bigint`. The same check on x86-64 Linux was not made. **This
  answer changes when a curve crate on the `elliptic-curve` 0.13 line, such as `p256` 0.13, enters
  `Cargo.lock`.** A curve crate on the 0.14 line uses `crypto-bigint` 0.7 and does not change it.

- **Before**: no exception, and the gate failed.
- **Proposed**, one of:
  - **A. Two `ignore` entries by id in `deny.toml`**, each with its reason. The gate still catches any other advisory. Remove them when `opaque-ke` moves on, or when the
    database marks 4.1.4 as fixed.
  - **B. Wait** for an `opaque-ke` release on newer crates. T21 and everything on it wait too.
  - **C. Another OPAQUE library.** Reopens B5.7 and Appendix B.
- **Why**: this is an exception to a security gate in authentication code.
- **Invariants and tests**: none.

Recommendation: A. **Allowed by the CEO on 2026-12-28, and in `deny.toml`.** Re-check by 2027-01-31.

### Change 2: card T21, deliverable 2 or "Dependencies"

- **Now**: "the real vectors for 3DH on ristretto255 (C.1.1, C.1.2) and the fake vectors (C.2.1, C.2.2)".
- **Proposed**, one of:
  - **A. Drop C.2.2 from the card.** The product's suite never uses curve25519. C.2.1 is the fake vector
    for the product's groups, and it passes.
  - **B. Allow the feature as a dev-dependency**, `opaque-ke = { version = "=4.0.1", features =
    ["curve25519"] }`. Tried on this branch and taken out again: `Cargo.lock` does not change, and
    `cargo tree -e normal,features` shows the feature off in a normal build. It adds a second group to
    the test build, for a suite the product never offers.
- **Why**: the card names a vector that its own dependency list cannot run.
- **Invariants and tests**: none affected. B adds one test, `rfc_9807_c_2_2_fake_vector`.

Ruling (CTO, 2026-12-28): A.

## What this does not change

The suite of B5.7. The vectors C.1.1, C.1.2 and C.2.1 are for that suite's groups and pass.

## Effects elsewhere

None.

## Open questions

None.
