# SCR-152: The fixture of the callers tests founds the install with its directory

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: `crates/vault-core/src/callers/tests/fixture.rs` (`system_db`); `crates/vault-core/src/callers/tests.rs`; `crates/inkfold-tenancy/src/system/joining.rs` (`invite_owner`); cards T22d4c and T32c8

## What is asked

The fixture of the callers tests founds its install with `found(...)` and the domain `example.org`, not with `invite_owner`. The logins `o` and `a` become `o@example.org` and `a@example.org`, and the six statements of the tests that pick Anna by her login name her by the new one. No test is renamed, moved, deleted or skipped, and no assert changes.

## Why

Cards T22d4c and T32c8 were each green alone. Since T32c8 `invite_owner` gives `SystemError::NoDirectory` for an install that has no directory key, so on the joined tree 14 tests of `callers::tests` failed in the fixture, before they tested anything.

## Why the tests are not weaker

- Every test checks what it checked before, on the same two accounts with the same roles and devices.
- The statements that change Anna's row still match exactly her row.

## What this does not decide

Nothing about the product: no product line changes.

## Open questions

None.
