# SCR-142: The three tests of the start that card T20d2 changes

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: the engineer of card T20d2, on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T20d2 ([T20](../plan/tasks/T20.md)); SCR-072, change 6; `plan/status/T20d2.md`; the review of pull request 343 and the CTO's ruling under it

## What is asked

Card T20d2 makes start step 7g upgrade the databases (SCR-072, change 6) where `vault-core` refused an older `system.db`. Three merged tests in `crates/vault-core/src/start/tests.rs` held the refusal. Their assertions change, and the one whose name became false gets a new name. The gate `test-deletion` (B10.4) knows a test by its name, so this request names it.

| Old name | New name |
|---|---|
| `an_older_system_db_is_refused_and_not_migrated` | `an_unreadable_account_is_refused_and_nothing_is_migrated` |
| `a_refusal_with_room_left_keeps_the_reserve` | unchanged |
| `a_start_on_a_full_disk_gives_up_the_reserve_or_refuses` | unchanged |

Nothing else is allowed by this request. No other test is renamed, moved, deleted or skipped.

## What the tests assert

| Test | Before | Now |
|---|---|---|
| The first | An older `system.db` ends the start with "a database is older than this version". No file of `data` changes | An older `system.db` with an active account that has no database ends the start with "the database of an account cannot be read" and the account's id. No file of `data` changes, so nothing was migrated |
| `a_refusal_with_room_left_keeps_the_reserve` | The same old line, and the reserve stays | The line of the account, and the reserve stays |
| `a_start_on_a_full_disk_gives_up_the_reserve_or_refuses` | A failure that stays (the newest row of `migration` deleted, its table left) ends with "a database is older than this version"; the steps run once more | The same fixture now fails in the upgrade: "the databases cannot be brought to this version"; the steps run once more |

The third test counts openings by a line that the test seam writes. It was written at the step `system` and is now written at the step `upgrade`, which comes first and can end an opening. The counts that the test expects are unchanged.

## The line "a database is older than this version"

`Refusal::Older` comes from `SystemDb::open` saying that `system.db` is not migrated. The start opens it only after `upgrade_all` has returned without an error, which brought `system.db` to the newest version by the same reading of its version, under the lock of `/data`. So a running program cannot reach the line, unless something else writes the file while the lock is held. No test reaches it. The variant and its line are not removed here: that is owed to a card of its own.

## Open questions

None.
