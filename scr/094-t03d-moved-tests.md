# SCR-094: The tests that move with card T03d

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29
- Date: 2026-12-29
- Author: the engineer of card T03d (Opus 5.6), on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none. No byte, no label, no rule and no invariant changes
- Human review needed: none for this request. The review of B6.9 stays owed for the code that moves, as before
- Sources: SCR-089, decision 5 and "Tests that change, by name"; card T03d; `plan/status/T03d.md`; the CTO's ruling of 2026-12-29

## What is asked

SCR-089 moves `labels.rs`, `fields.rs` and `ed25519.rs` from `inkfold-crypto` to the new crate `inkfold-signed`. Their unit tests move with
them. The gate `test-deletion` (B10.4) compares file by file, so it sees a moved test as lost. This request names the tests, which is the way
that the gate gives.

- The 44 tests below move **with their bodies unchanged**. None is deleted, skipped or weakened.
- The two crates together do not have fewer tests than `inkfold-crypto` had before.
- Nothing else is allowed by this request. The tests of `hpke` and `wrap` stay in `inkfold-crypto` as they are.

| Old file | New file | Tests |
|---|---|---|
| `crates/inkfold-crypto/src/labels/tests.rs` | `crates/inkfold-signed/src/labels/tests.rs` | 7 |
| `crates/inkfold-crypto/src/fields/tests.rs` | `crates/inkfold-signed/src/fields/tests.rs` | 31 |
| `crates/inkfold-crypto/src/ed25519/tests.rs` | `crates/inkfold-signed/src/ed25519/tests.rs` | 6 |

## `labels`

- `labels::tests::every_byte_is_printable_ascii`
- `labels::tests::every_label_has_exactly_the_listed_string`
- `labels::tests::inv_3_no_withdrawn_label_and_no_device_label_is_in_the_registry`
- `labels::tests::no_label_in_the_source_is_left_out_of_this_test`
- `labels::tests::no_two_labels_are_equal`
- `labels::tests::the_labels_that_start_another_are_exactly_the_listed_pairs`
- `labels::tests::the_one_label_outside_the_registry_is_not_in_it`

## `fields`

- `fields::tests::a_field_of_0_1_and_256_bytes`
- `fields::tests::a_field_that_may_be_absent_has_its_marker_inside_its_prefix`
- `fields::tests::a_file_is_its_bytes`
- `fields::tests::a_label_with_no_fields_is_the_label_alone`
- `fields::tests::a_length_past_the_end_is_refused`
- `fields::tests::a_length_past_the_end_is_refused_inside_a_list_and_a_structure`
- `fields::tests::a_list_has_a_prefix_for_each_item_and_one_around_it`
- `fields::tests::a_list_of_many_empty_items_stops_at_the_budget`
- `fields::tests::a_longer_label_is_not_read_as_a_shorter_one_with_fields`
- `fields::tests::a_marker_that_is_not_0_or_1_is_refused`
- `fields::tests::a_missing_field_is_refused`
- `fields::tests::a_name_out_of_a_fixed_set_is_its_text`
- `fields::tests::a_name_outside_the_set_is_refused`
- `fields::tests::a_nested_structure_has_a_prefix_for_each_field_one_around_it_and_no_label`
- `fields::tests::a_piece_that_is_accepted_is_written_again_as_the_same_bytes`
- `fields::tests::a_wrong_width_is_refused`
- `fields::tests::an_empty_list_is_eight_zero_bytes`
- `fields::tests::an_id_is_its_16_bytes_in_the_order_of_its_text`
- `fields::tests::an_unsigned_integer_is_big_endian_at_its_width`
- `fields::tests::another_label_is_refused_before_anything_else`
- `fields::tests::arbitrary_bytes_never_panic`
- `fields::tests::bytes_left_over_are_refused`
- `fields::tests::every_refusal_has_its_own_words`
- `fields::tests::fields_keep_their_order_and_their_borders`
- `fields::tests::text_is_utf8_without_a_terminator_and_is_not_normalised`
- `fields::tests::text_that_is_not_utf8_is_refused`
- `fields::tests::the_budget_in_bytes_covers_the_whole_input_or_nothing_is_read`
- `fields::tests::the_budget_in_fields_pays_for_each_prefix_at_every_level`
- `fields::tests::the_writer_appends_to_the_buffer_of_the_caller_and_takes_the_room_at_once`
- `fields::tests::what_is_accepted_is_written_again_as_the_same_bytes`
- `fields::tests::what_is_written_is_read_back`

## `ed25519`

- `ed25519::tests::a_key_of_small_order_is_refused_though_the_equation_holds`
- `ed25519::tests::a_labelled_message_is_signed_and_checked_with_the_same_key_only`
- `ed25519::tests::only_bytes_that_start_with_the_label_are_signed_or_checked`
- `ed25519::tests::signing_gives_the_published_signatures`
- `ed25519::tests::the_published_signatures_hold_and_not_with_one_bit_changed`
- `ed25519::tests::the_refusals_have_texts_of_their_own`
