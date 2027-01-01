# SCR-158: The lines of the merged start tests that card T28d changes

- Status: recorded by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: written with the fix round of pull request 368, after its Fable 5.2 review
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T28d ([T28](../plan/tasks/T28.md)); the diff of `crates/vault-auth/src/answers/tests/started.rs` against `main`

## What is recorded

Card T28d changes lines of the merged file `crates/vault-auth/src/answers/tests/started.rs` that print the log of the program. `show` prints the log without the line that its comment names. No assertion is removed, no condition changes, and no test is renamed, moved, deleted or skipped.

| Where | Before | Now |
|---|---|---|
| `Host::ends` | `println!("{log}")` | `show(&log)` |
| `a_login_again_after_a_restart_and_none_with_another_secret` | `println!("{log}")` | `show(&log)` |

The failure messages of these merged tests now go through the same filter (`shown`):

| Test | Change |
|---|---|
| `a_configuration_that_is_refused_leaves_the_database_unopened` | `assert_eq!` of the log and the expected line is `assert!` of the same equality, because `assert_eq!` prints both sides itself |
| `a_release_does_not_read_a_good_secret_and_does_not_open_the_database` | the message of one assertion |
| `a_wrong_key_is_in_no_output` | the message of one assertion |
| `a_folder_that_another_process_holds_is_refused` | the message of one assertion |
| `a_missing_database_is_refused_and_not_made` | the message of one assertion |
| `a_database_that_is_held_for_ever_is_refused` | the messages of two assertions |

## Open questions

None.
