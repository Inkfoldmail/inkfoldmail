# SCR-157: The merged tests that card T28e1 changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: the engineer of card T28e1, on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T28e1 ([T28](../plan/tasks/T28.md)); `plan/status/T28e1.md`; the reviews of pull request 370 and the CTO's notes under them; the diff of `crates/vault-core/src/start/tests.rs`, `crates/vault-core/src/start/tests/with_keys/link.rs` and `crates/vault-core/tests/main.rs` against `main`

## What is asked

Card T28e1 confines `vault-core` at start step 4, and the child of the tests of the start is confined there too. Merged tests and their helpers follow. No test is renamed, moved, deleted or skipped, so the gate `test-deletion` (B10.4) loses no name; this request records the changes. Nothing else is allowed by this request.

## `crates/vault-core/src/start/tests.rs`

| Test or helper | Before | Now | Why it is not weaker |
|---|---|---|---|
| `with_keys::a_mark_that_cannot_be_read_or_removed_ends_the_start` (card T30g) | At the step `system` or `closed` the program itself takes the mark away and makes a folder, with a folder in it, in its place | At the same step the program says that it is there and waits; the test makes the same swap; the program goes on | The same mark at the same step, and the same asserts: it does not serve, code 1, the line "a restore is not closed", the count of revoked devices. The program is now confined, as it is on a host, and its view lets no folder be made at that place |
| The step hook | At step 4 it does nothing | On Linux the child confines itself there, as `main` does, and asserts that it is confined. The count of threads is written only at the step `sandbox`, the one place where it is read | Every test of the start now runs in the sandbox |
| `Home::new` and `Home::start` | No `data/snapshots`. The child has the environment of the run | `data/snapshots` is made. Two variables of the sandbox tests that would leave a child free are taken from its environment before the test's own are set | The deployment makes the folder |
| `with_keys::a_start_in_a_temporary_directory_serves_health` | The log holds "vault-core runs without a sandbox" | On Linux the log holds the line of the sandbox; elsewhere no assert, as the old line is written nowhere now | The old line is no longer true. Where a program can start, the new assert says that it did so in the sandbox |
| `with_keys::each_refusal_of_step_7_ends_with_code_1_and_its_line` | Every case runs unconfined | The case that takes `data` away runs unconfined, by `T20D_UNCONFINED`; every other case runs confined | The one case runs as it does on `main`: the folders of the view are gone, so it cannot be confined |
| The whole-log comparison of a sweep (`lines_of_a_sweep`, used by `with_keys::the_running_vault_sweeps`) | Every line of the log, with "vault-core runs without a sandbox" | Every line but that of the sandbox, and without the old line | The line of the sandbox differs from host to host, and the tests of the sandbox hold it |

## `crates/vault-core/src/start/tests/with_keys/link.rs`

| Test | Before | Now | Why it is not weaker |
|---|---|---|---|
| `an_older_system_db_is_migrated_and_old_copies_go` | One old set of copies | Also a set that is half made, and an assert that it is gone | Only added to: a partial set is removed under the sandbox too |

## `crates/vault-core/tests/main.rs`

| Test or helper | Before | Now | Why it is not weaker |
|---|---|---|---|
| The host that the tests make | No `accounts` and `snapshots` in the data | Both are made | The deployment makes them |
| `serves` (the tests with the feature) | Waits for health, reads the first line of the log | Also reads every thread of the program: filter, no new privilege, no capability | Only added to (SCR-075, test 4) |
| `a_kill_while_it_waits_for_its_key_and_the_next_start_serves` | Waits for "without a sandbox" | Waits for the line of the sandbox | Both are written at the same place in the start; the asserts after it are unchanged |
| `a_program_without_the_feature_refuses_at_step_6` | One start | First a start with something at `/data/auth`, which is refused with its line; then the old start | Only added to (SCR-104, change 6) |

## Open questions

None.
