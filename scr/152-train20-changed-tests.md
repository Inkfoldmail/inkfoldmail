# SCR-152: The merged tests that train 20 changes

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T19a2, T19b1, T22d4c, T22d4d, T31a2 and T32c8; pull requests 370, 373, 382, 383, 385, 386 and 399; the review of the joins of train 20; `docs/company/decisions.md`

## What is asked

The merged tests below change what they set up or assert. No test is renamed, moved, deleted or skipped by this request.

## The join of T22d4c and T32c8

Both cards were green alone. Since T32c8 `invite_owner` gives `SystemError::NoDirectory` for an install without a directory key, so on the joined tree 14 tests of `vault-core` `callers::tests` failed in their fixture.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| The fixture of `callers::tests` (`callers/tests/fixture.rs`, `system_db`) | `invite_owner`; logins `o` and `a` | `found(...)` with the domain `example.org`; logins `o@example.org` and `a@example.org` | Nothing lost: the same two accounts, roles and devices |
| `a_caller_is_let_in_at_every_route_with_a_token`, `each_refusal_of_the_gate_has_its_answer`, `what_ends_between_the_proof_and_the_last_byte_takes_no_effect`, `inv_4_the_nonce_is_the_one_of_the_deciding_step`, `inv_11_the_key_of_vault_auth_is_the_one_in_the_members_database` | Six statements pick Anna by `login='a'` | `login='a@example.org'` | Nothing lost: the same row. No assert changed |

## Card T31a2 (pull request 385)

The ruling OP-33 gives the operator's group the number 47205.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `each_folder_has_the_owner_the_group_and_the_mode_of_the_texts` (`inkfold-testkit`, `tests/install.rs`) | The group of `/run/inkfoldmail/vault-health` is 47201 | It is 47205. The folders `tmp`, `ready` and `staging` of the spool are three more rows | The old number is wrong by the ruling and is not to be held. Owner 47201 and mode 0710 stay asserted in the same row |

## Card T32c8 (pull request 373): version 5 of `system.db`

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `an_old_install_is_copied_once_and_migrated`, `a_crash_at_any_step_ends_as_an_unbroken_start_with_one_old_set` (`tests/upgrade.rs`) | `system.db` ends at version 4 | At version 5 | Nothing lost: the newest version is 5. The databases of the accounts stay at 4 |
| `a_newer_database_stops_the_start_before_anything` (`tests/upgrade.rs`, set up) | The log goes to version 5 | To version 6 | The same refusal, one version higher |
| `migrating_an_older_file_keeps_every_row_and_running_it_again_changes_nothing` (`system/tests/version.rs`) | The log has 4 rows | 5 rows, and the fifth is asserted | Nothing lost |
| `any_refused_file_keeps_its_bytes_and_those_of_its_log` (`system/tests/version.rs`, set up) | A row of version 5 is a newer file | A row of version 6 | The same refusal |
| `no_edge_is_answered_before_every_account_is_migrated`, `an_older_system_db_is_migrated_and_old_copies_go` (`vault-core`, `start/tests/with_keys/link.rs`) | `system.db` is at version 4 | At version 5 | Nothing lost |
| The same file, `older` and `mail_arrives_after_a_real_revocation` (set up) | Version 3 is version 4 without its table; no row of `directory` or `domain`; the login `planted-marker-member` | Everything of versions 4 and 5 is dropped; one row of each; the login is an address | Nothing lost: no assert changed |
| `a_system_database_that_opens_and_is_wrong` (`inkfoldmail`, `tests/vault_files.rs`, set up) | A row of version 5 is refused as newer | A row of version 6 | The same line, "newer version" |
| The fixture of `vault-core` `devices/tests.rs`, and `the_two_answers_make_one`, `all_five_states_and_three_roles` | `invite_owner`; logins `o` and `a` | `found(...)`; logins as addresses | Nothing lost: the same rows. No assert changed |

## Card T32c8: further changed merged tests, in the diff and not named in the ruling

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `inkfold-admin-api`, `handlers/tests.rs` (fixture and expected answers) | Short logins; `Domain/get` is empty; the log counts 7 entries for the owner; entry 3 is the suspension; `before` 2 shows entry 1 | Addresses; one domain `example.org`, `pending`; 8 entries; entry 4; `before` 3 shows entry 2 | The founding adds one entry and one domain. The empty list of domains: not found in this file |
| `a_login_is_1_to_299_bytes_and_free` (`system/tests/joining.rs`) | A login of 299 bytes is accepted | The longest accepted is 254 bytes | A login is an address since SCR-003, decision 1. 255 bytes refused: `a_login_is_a_full_address_in_a_domain_of_the_install`; 300 refused: this test |
| The rest of `system/tests/joining.rs`, `close.rs` | Logins without a domain; installs without a directory; steps of each call 9, 5, 6 for `invites`, `owner`, `replace` | Addresses; founded installs; 10, 6, 7, and the call `found` with 9 steps | Nothing lost |
| `system/tests/admin.rs`, and `each_action_of_the_log_has_its_name` (`inkfold-admin-api`) | `account` of an entry is an id | `Some(id)`, and `domain: None` | Nothing lost |
| `system/tests.rs`: `the_migration_is_the_contract` | Versions 1 to 4; tables compared with the contract up to version 5 | Versions 1 to 5; tables and indexes compared with the whole contract | Nothing lost |
| `system/tests.rs`: the tests of a version 2 and a version 3 file and of a crash | A file migrated to version 4 opens; a newer file is version 5; the log of four versions | A file at version 4 is `NotMigrated`; a newer file is version 6; the log of five | That a migrated file opens: `a_version_4_file_with_rows_migrates_and_keeps_them` and `a_crash_while_migrating_to_version_5_leaves_version_4_or_5_whole` |
| `inkfold-authsvc`, `gate/tests/offboarded.rs` (fixture) | `invite_owner`; short logins | `found(...)`; addresses | Nothing lost: no assert changed |

## Cards T19b1 and T19a2 (pull requests 382 and 383)

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `inv_11_no_handler_opens_an_account` (`inkfold-jmap`, `tests/mail/main.rs`) | 5 files are read | 8 files are read; the words searched for are the same | Nothing lost: it guards three files more |
| The helper `Vault::deliver` of `tests/mail/vault.rs`, which the merged tests of T19a1 use (set up) | A delivery is made in place, with a budget of 100 bytes | It is made by the new `deliver_fields` with the same bytes, and the budget is 16,777,216 bytes, so that the new tests can store larger parts | Nothing lost: no test asserted the budget, and no assert changed |

## The join with train 21

Found when train 21, which merges to `main` before this train, was merged in (added 2027-01-01). Card T22d4d brought a fixture of the same kind as the one of `callers::tests`, and train 21 changed the count of the INV-11 guard.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| The fixture of `vault-core` `http/open/tests` (`http/open/tests/fixture.rs`, `system_db`) | `invite_owner`; logins `o` and `a` | `found(...)` with the domain `example.org`; logins `o@example.org` and `a@example.org` | Nothing lost: the same two accounts, roles and devices |
| `the_order_of_the_checks`, `inv_4_a_reuse_on_a_suspended_account_still_revokes` (`http/open/tests.rs`, set up) | Five statements pick her by `login='a'` | `login='a@example.org'` | Nothing lost: the same row. No assert changed |
| `inv_11_no_handler_opens_an_account` (`inkfold-jmap`, `tests/mail/main.rs`) | 8 files are read in this train, 6 in train 21 | 9 files: the files of both | Nothing lost: the words searched for are the same |

## The join with pull requests 370 and 399

Pull request 370 added lines to a test that card T32c8 also changes. One expected value follows version 5. Pull request 399 changes no merged test.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `an_older_system_db_is_migrated_and_old_copies_go` (`vault-core`, `start/tests/with_keys/link.rs`) | In pull request 370: the half-made copy is gone, and `system.db` is at version 4 | The half-made copy is gone, and `system.db` is at version 5 | Nothing lost: the newest version is 5, and the assert of pull request 370 is unchanged |

## Open questions

None.
