# SCR-016: OPAQUE dependencies: two security advisories, and a crate feature for vector C.2.2

- Status: Submitted
- Date: 2026-12-28
- Author: backend engineer, Claude Opus 5.6
- Spec sections changed: none. This asks for a change to task card T21 and to `deny.toml`.
- Protected parts touched: none
- Human review needed: none. The CTO decides at gate G3.
- Sources: task card T21 (deliverable 2, "Dependencies"); `vectors/third-party/opaque/rfc9807.txt`,
  C.2.2.1; `spec/review/checks/opaque-ke/report.md`; CI run 52375269587

## Summary

1. **Blocks the merge.** The `advisories` gate fails in CI on two crates that `opaque-ke` 4.0.1 brings in.
   No version that satisfies both the advisories and `opaque-ke` exists, so the choice is an exception
   or another library.
2. **Blocks one test.** Card T21 asks for the fake vector C.2.2, which runs on curve25519 and not on the
   ristretto255 of B5.7. It needs the `curve25519` feature of `opaque-ke`; the card allows only `argon2`.

## Changes

### Change 1: `deny.toml`, the two advisories

| | RUSTSEC-2026-0620 | RUSTSEC-2026-0387 |
|---|---|---|
| Crate | `curve25519-dalek` 4.1.4 | `crypto-bigint` 0.5.5 |
| Problem | Wrong results from the AVX-512 backend | Operations that should be constant-time may not be |
| Fixed in | 5.1.0; 4.1.4 also lists the fix | 0.7.9 |
| Why we cannot upgrade | `opaque-ke` and `voprf` need 4.x | `elliptic-curve` 0.13.8 needs 0.5 |
| Does it reach us? | Probably not: 4.1.4 compiles that backend on nightly Rust only, and we pin stable. It also looks fixed: the 4.1.4 changelog names the same issue (#934) and fix (#933). The advisory gives the affected range as 1.1.0 to 5.0.0 and does not mention 4.1.4 | Probably not: for ristretto255, `voprf` uses `elliptic-curve` only to expand hashes (`ExpandMsgXmd`), and that module does not name `crypto-bigint` |

Both answers in the last row come from reading the crates' source and changelog. Nothing was run to prove
them, and no cryptographer has checked them.

- **Now**: no exception. The gate fails, and this branch leaves it failing.
- **Proposed**, one of:
  - **A. Two `ignore` entries by id in `deny.toml`**, each with its reason, after someone confirms the last
    row. The gate still catches any other advisory. Remove them when `opaque-ke` moves on, or when the
    database marks 4.1.4 as fixed.
  - **B. Wait** for an `opaque-ke` release on newer crates. T21 and everything on it wait too.
  - **C. Another OPAQUE library.** Reopens B5.7 and Appendix B.
- **Why**: a security exception is the CTO's decision at G3, not the engineer's.
- **Invariants and tests**: none.

Recommendation: A.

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

Recommendation: A.

## What this does not change

The suite of B5.7. The vectors C.1.1, C.1.2 and C.2.1 are for that suite's groups and pass.

## Effects elsewhere

None.

## Open questions

None.
