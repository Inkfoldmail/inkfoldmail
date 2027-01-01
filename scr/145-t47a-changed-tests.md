# SCR-145: The two tests that card T47a changes

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31 (the grants are in the CTO's notes on pull request 376)
- Date: 2026-12-31
- Author: written with the text of the merge train, on the CTO's grant
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T47a ([T47](../plan/tasks/T47.md)); `plan/status/T47a.md`; the Fable 5.2 reviews of pull request 376 and the CTO's notes on its heads dc682043 and 882381c7; the diffs of the two files on the branch `511-t47a`

## What is asked

Card T47a builds `Quota/get`. One merged test of `vault-core` asked `Quota/get` as its example of a method that is not built, and one test of `inkfold-jmap` counts the source files that it reads. Both change. Neither is renamed, so the gate `test-deletion` (B10.4) loses no name; this request records the changes.

| File | Test | Name |
|---|---|---|
| `crates/vault-core/src/http/tests/store.rs` | `inv_7_no_failure_names_the_account_the_device_or_a_path` | unchanged |
| `crates/inkfold-jmap/tests/mail/main.rs` | `inv_11_no_handler_opens_an_account` | unchanged |

The first file is outside the card's own files; the CTO granted the change. The second test came with card T19a1 in merge train 18.

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## What the tests assert

| Test | Before | Now |
|---|---|---|
| `inv_7_no_failure_names_the_account_the_device_or_a_path` | Asks `Quota/get` as the method that is not built, and expects `unknownMethod` with no name of the account, the device or a path | Asks the first method of the table that has no handler, whichever that is, and expects the same. If every method has a handler the test fails with a sentence that says so. **No assert is removed or changed** |
| `inv_11_no_handler_opens_an_account` | Reads `mail.rs` and the files under `mail/`, 4 files | Reads `keys.rs` too, 5 files. The count that it asserts goes from 4 to 5; the words that it searches for are the same. **No assert is removed; it guards one file more** |

The sibling `a_method_that_is_not_built_is_unknown` in the first file asks every method without a handler. That change is card T19a1's, in merge train 18, and not this card's.

## Open questions

None.
