# SCR-144: The test of the wire that card T25a changes

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31 (the grant is in the CTO's note on pull request 380)
- Date: 2026-12-31
- Author: written with the text of the merge train, on the CTO's grant
- Spec sections changed: none
- Protected parts touched: none by this request. The state `unknown` of a submission is SCR-005's (C1), which is accepted
- Human review needed: none for this request
- Sources: card T25a ([T19](../plan/tasks/T19.md), "T25a: submissions"); SCR-005, C1; the CTO's note on head 5cf77074 of pull request 380; the diff of `crates/inkfold-wire/tests/json/object_limits.rs` on the branch `514-t25a`

## What is asked

Card T25a gives `SubmissionState` of `inkfold-wire` the state `unknown` (SCR-005, C1). One merged test refused that word, so its assertion changes. No test is renamed, so the gate `test-deletion` (B10.4) loses no name; this request records the changed assertion.

| File | Test | Name |
|---|---|---|
| `crates/inkfold-wire/tests/json/object_limits.rs` | `a_closed_list_has_its_names_and_no_other` | unchanged |
| the same | `a_name_is_that_of_its_variant` | unchanged |
| the same | `a_value_gives_its_own_text` | unchanged |

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## What the tests assert

| Test | Before | Now |
|---|---|---|
| `a_closed_list_has_its_names_and_no_other` | The states are the six names from `held` to `canceled`. `"cancelled"`, `"unknown"` and `"pending"` are refused | The states are those six and `unknown`. `"cancelled"` and `"pending"` are refused. **One refusal is removed: `"unknown"` is no longer refused, it is a name** |
| `a_name_is_that_of_its_variant` | Each name reads as its variant | The same, and `unknown` reads as `SubmissionState::Unknown`. Nothing removed |
| `a_value_gives_its_own_text` | Each variant writes its name | The same, and `SubmissionState::Unknown` writes `unknown`. Nothing removed |

## Open questions

None.
