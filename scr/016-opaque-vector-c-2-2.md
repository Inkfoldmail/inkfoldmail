# SCR-016: the OPAQUE vector C.2.2 needs a crate feature that task card T21 does not list

- Status: Submitted
- Date: 2026-12-28
- Author: backend engineer, Claude Opus 5.6
- Spec sections changed: none. This asks for a change to task card T21.
- Protected parts touched: none
- Human review needed: none. The CTO decides at gate G3.
- Sources: task card T21 (deliverable 2, "Dependencies"); `vectors/third-party/opaque/rfc9807.txt`,
  C.2.2.1; `spec/review/checks/opaque-ke/report.md`

## Summary

Card T21 asks for the fake vector C.2.2. That vector's key exchange runs on curve25519, not on the
ristretto255 of B5.7. Testing it needs the `curve25519` feature of `opaque-ke`; the card allows only
`argon2`. The test for C.2.2 is not written until the CTO picks an option. Nothing else in T21 is blocked.

## Changes

### Change 1: card T21, deliverable 2 or "Dependencies"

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
