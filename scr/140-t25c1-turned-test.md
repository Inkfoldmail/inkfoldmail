# SCR-140: The test that card T25c1 renames

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31; changes no spec text
- Date: 2026-12-31
- Author: the engineer of card T25c1 (Sonnet 5.6), on the CTO's grant
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T25c1; `plan/status/T25c1.md`; the CTO's release of the card, 2026-12-31

## What is asked

Card T25c1 orders that one test gets a new name and a new content. The gate `test-deletion` (B10.4) knows a test by its name, so it sees the old one as lost. This request names it, which is the way that the gate gives.

| File | Old name | New name |
|---|---|---|
| `crates/inkfold-ingest/tests/link/order.rs` | `a_frame_of_outgoing_mail_ends_the_link_as_an_unknown_type` | `a_frame_of_outgoing_mail_is_passed_on` |

Nothing else is allowed by this request. No other test is renamed, moved, deleted or skipped.

## What the test asserts

The old test held the behaviour that stood until card T25c1, which replaces it.

| For an `OutStore` or an `OutStatus` from the edge | Before | Now |
|---|---|---|
| The link | ends, `Refused(UnknownType)` | stays, and a `Ping` gets its `Pong` |
| The frame | dropped | reaches `OwnLink::heard`, once |

## Open questions

None.
