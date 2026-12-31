# SCR-137: The test that card T25b3 renames

- Status: accepted by the CTO under the CEO's delegation on 2026-12-30; changes no spec text
- Date: 2026-12-30
- Author: the engineer of card T25b3 (Sonnet 5.6), on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none by this request. The rule that the test holds was changed by SCR-096, which is accepted
- Human review needed: none for this request
- Sources: SCR-096, "The code of T25b1"; card T25b3; `plan/status/T25b3.md`; the CTO's ruling of 2026-12-30

## What is asked

SCR-096 and card T25b3 order that one test gets a new name and a new content. The gate `test-deletion` (B10.4) knows a test by its name, so it sees the old one as lost. This request names it, which is the way that the gate gives.

| File | Old name | New name |
|---|---|---|
| `crates/vault-core/src/outbox/row/tests.rs` | `a_row_that_is_unknown_by_its_age_only_hears_every_status_and_sends_no_pieces` | `an_unknown_row_by_its_age_hears_only_the_results` |

Nothing else is allowed by this request. No other test is renamed, moved, deleted or skipped.

## What the test asserts

The old test held that a row that is `unknown` by its 21 days only is still asked and hears every answer. SCR-096, change 1, takes the asking away, so the old assertion is now false and is not kept.

| For a `sending` row, 21 days after `created` | Before | Now |
|---|---|---|
| `begin` | a `Submit` goes out | none does |
| `KeyExpired`, `Refused`, `Accepted`, `Later`, `NotYet` | heard | nothing changes |
| `Lost` | `unknown`, asked no more | `OutDone`, nothing changes |
| `Delivered`, `Undelivered` | heard | heard |
| `Send` in time | `SubmitStop` | `SubmitStop` |

## Open questions

None.
