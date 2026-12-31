# SCR-141: The test that card T15k turns round

- Status: accepted by the CTO under the CEO's delegation (2026-12-31)
- Date: 2026-12-31
- Author: the engineer of card T15k
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T15k, "Merged tests that change" (the CTO's leave, 2026-12-30); card T15j, "Owns"

## What is asked

Card T15j left a `Directory` ending the link as an unknown frame, "T15k replaces it". Card T15k replaces it, so the test that held the old behaviour is now false. It gets a new name and asserts more. The gate `test-deletion` (B10.4) knows a test by its name, so it sees the old one as lost. This request names it.

| File | Old name | New name |
|---|---|---|
| `crates/edge-spool/src/link/tests/reading.rs` | `a_directory_ends_the_link_as_an_unknown_type` | `a_directory_reaches_the_port_and_the_link_stays` |

Nothing else is allowed by this request. No other test is renamed, moved, deleted or skipped.

## What the test asserts

| | Before | Now |
|---|---|---|
| A whole `Directory` frame | the link ends with `UnknownType` | the port gets the container byte for byte, 10,000 bytes over more than one read |
| What comes behind it | not read | a `Pong` is read, and the link ends only when the vault closes it |

## Open questions

None.
