# SCR-100: The test that card T18b2a renames

- Status: accepted by the CTO under the CEO's delegation on 2026-12-30; changes no spec text
- Date: 2026-12-30
- Author: the engineer of card T18b2a (Opus 5.6), on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none by this request. The order that the test holds was changed by SCR-092, which is accepted
- Human review needed: none for this request
- Sources: SCR-092, "Tests of today that this request changes"; card T18b2a; `plan/status/T18b2a.md`; the CTO's ruling of 2026-12-30

## What is asked

SCR-092 and card T18b2a order that one test gets a new name and a new content. The gate `test-deletion` (B10.4) knows a test by its name, so it sees the old one as lost. This request names it, which is the way that the gate gives.

| File | Old name | New name |
|---|---|---|
| `crates/vault-core/src/http/tests/ceiling.rs` | `a_body_that_says_nothing_does_not_wait_for_an_answers_share` | `a_body_that_says_nothing_waits_for_the_share_first` |

Nothing else is allowed by this request. No other test is renamed, moved, deleted or skipped.

## What the test asserts

The old test held that row 15 stands before row 15a. SCR-092, decision 3, turns that order round, so the old assertion is now false and is not kept.

| | Before | Now |
|---|---|---|
| No room for the share | `400`, without the wait | `503` `serverUnavailable`, not before the wait is over, and the body was not read |
| Room for the share | not asked | the same body gets `400` `notJSON`, and was read once |

## Open questions

None.
