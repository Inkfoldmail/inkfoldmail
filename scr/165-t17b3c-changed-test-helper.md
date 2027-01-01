# SCR-165: The test helper that card T17b3c changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T17b3c and T17b3; `plan/status/T17b3c.md`

## What is asked

The helper `Vault::idle` of `crates/inkfold-ingest/tests/link/main.rs`, which merged tests use, waits longer. No assertion changes, and no test is renamed, moved, deleted or skipped.

| Helper | Before | Now | Where what was lost is held |
|---|---|---|---|
| `Vault::idle` | Returns when no place of `Work` is taken | Returns when no place is taken and no ended call still holds `work`, so its outcome is told | Nothing lost: the new condition includes the old one |

## The tests that call `idle`

| File | Tests |
|---|---|
| `answers.rs` | `a_known_id_is_acknowledged_after_its_last_byte_and_not_after_a_stop`, `a_record_cut_by_a_lost_link_is_stored_once_when_it_comes_again`, `a_record_stopped_after_any_frame_gets_one_nack_and_the_next_one_its_ack` |
| `directory.rs` | `a_directory_that_a_migration_withdraws_after_an_ack_leaves_the_count_alone`, `t5_answers_and_a_pong_that_are_owed_go_before_a_directory` |
| `life.rs` | `a_peer_that_takes_an_answer_byte_by_byte_keeps_the_link`, `a_ping_does_not_put_off_the_end_of_a_record_whose_next_piece_is_owed` |
| `migration.rs` | `a_withdrawn_answer_counts_as_missing`, `an_answer_that_is_half_taken_when_a_migration_begins_is_finished`, `an_answer_that_waits_to_be_written_is_withdrawn`, `answers_that_wait_behind_another_are_withdrawn_too` |
| `migration.rs`, through the helper `closes_once` only | `a_migration_that_begins_between_two_frames_of_one_read_lets_no_call_begin`, `a_migration_that_begins_in_any_state_of_a_record_withholds_its_answer`, `a_pong_that_waits_to_be_written_when_a_migration_begins_goes_out`, `during_a_migration_no_record_is_kept_or_answered` |
| `order.rs` | `what_came_whole_before_a_refused_frame_is_answered_and_nothing_behind_it_is_read` |
| `out.rs` | `a_refused_store_ends_the_link_at_once_with_an_ack_that_is_not_taken` |
| `own.rs` | `a_frame_that_a_migration_withdraws_after_an_ack_leaves_the_count_alone`, `an_outcome_and_a_yes_in_the_same_turn_give_the_ack_first`, `t2_answers_and_a_pong_that_are_owed_go_first`, `t5_an_ack_in_the_same_positions_keeps_the_120_s_of_stuck` |

## Open questions

None.
