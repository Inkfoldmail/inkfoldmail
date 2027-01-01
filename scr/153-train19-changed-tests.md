# SCR-153: The merged tests that cards T22d4c and T44d1c change, and one guard of the handlers

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: written with the text of the merge train, after the Fable 5.2 review of its joins (pull request 394)
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T22d4c ([T22](../plan/tasks/T22.md)) and T44d1c ([T44](../plan/tasks/T44.md)); the diff of `crates/vault-core/src/http/tests/api.rs`, `crates/vault-core/src/http/tls/tests.rs`, `crates/inkfoldmail/src/tests/vault_files.rs` and `crates/inkfold-jmap/tests/mail/main.rs` against `main`

## What is asked

Cards T22d4c and T44d1c build things that merged tests held as not built, so those tests change. One guard of `inkfold-jmap` reads one file more after the merge train joins cards T25a and T47a. No test is renamed, so the gate `test-deletion` (B10.4) loses no name; this request records the changes.

| File | Test | Name |
|---|---|---|
| `crates/vault-core/src/http/tests/api.rs` | `routes_of_later_cards_are_a_fault` | unchanged |
| `crates/inkfoldmail/src/tests/vault_files.rs` | `an_empty_or_missing_directory_fails_every_check_that_is_made` | unchanged |
| the same | `a_healthy_vault_passes_what_can_be_checked_and_no_file_changes` | unchanged |
| the same | `the_folder_of_the_vault_is_roots_and_only_root_may_write_in_it` | unchanged |
| `crates/inkfold-jmap/tests/mail/main.rs` | `inv_11_no_handler_opens_an_account` | unchanged |

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## Card T22d4c

| Test | Before | Now |
|---|---|---|
| `routes_of_later_cards_are_a_fault` | `POST /auth/logout`, `POST /auth/password/start`, `POST /auth/password/finish` and `GET /jmap/ws` each answer a fault, and nothing behind is called | `GET /jmap/ws` alone answers a fault, and nothing behind is called. **The two asserts are no longer made for the other three routes: card T22d4c builds them** |

What the three routes do now is held in `crates/vault-core/src/callers/tests.rs`: the logout by `a_logout_ends_the_token_and_a_lost_one_is_our_fault`, the first half of a password change by `a_new_password_is_answered_with_the_bytes_of_vault_auth`, the second by `a_password_change_is_finished_at_vault_auth`.

In `crates/vault-core/src/http/tls/tests.rs` the stand-in `Nothing` follows the changed signatures of the trait `Checks` and gains the three new calls, each answering a fault. No test and no assert of that file changes.

## Card T44d1c

| Test | Before | Now |
|---|---|---|
| `an_empty_or_missing_directory_fails_every_check_that_is_made` | Of 13 lines, the two on backup and space are `NotCheckedYet` and the others `Fail` | All 13 are `Fail`. The test gives no figure for the free space (`None`), so the line on space is that of a space that cannot be read |
| `a_healthy_vault_passes_what_can_be_checked_and_no_file_changes` | The expected report, `PASSING`, has `NOT CHECKED YET` for backup and for space | It has `PASS` for both. The value that `report` gives, 1, is asserted as before; its comment changes |
| `the_folder_of_the_vault_is_roots_and_only_root_may_write_in_it` | In the empty folder the line on the folder alone passes | The same assert. The case gives no figure for the free space (`None`), so that the new line on space does not pass |

Where the new behaviour of the two lines is held:

- **Backup and space on an empty or missing folder:** by the first test itself, with no figure for the free space. A free space that cannot be read also fails in `below_a_tenth_of_free_space_fails` and, for a missing folder, in `doctor_measures_the_disk_of_the_given_folder`; the sentence for a missing directory `backup` is held by `what_is_no_set_does_not_count`.
- **That the free space is measured:** by `the_free_space_is_that_of_the_folders_disk` and `doctor_measures_the_disk_of_the_given_folder`.
- **Backup and space on a healthy vault:** by the second test; the limits of each line by `a_set_is_young_for_less_than_48_hours` and `below_a_tenth_of_free_space_fails`.

The other changes of the file in merged tests and their helpers hand the clock and the free space to `inspect`, give the healthy vault a young backup set, and add asserts on those.

## The guard of the handlers

| Test | Before | Now |
|---|---|---|
| `inv_11_no_handler_opens_an_account` | On `main` reads `mail.rs` and the files under `mail/`, 4 files. SCR-145 adds `keys.rs`, 5 files | Reads `submission.rs` too, 6 files: the two submission handlers are in it. The words that it searches for are the same. **No assert is removed; it guards one file more** |

## Open questions

None.
