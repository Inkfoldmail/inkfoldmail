# SCR-183: The merged test that card T26c2e changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Spec sections changed: none
- Protected parts touched: none by this request
- Source: [T26c2e](../plan/tasks/T26.md#t26c2e-pushsubscriptionset-uses-the-one-call-jmap), OP-1, and [SCR-159](159-pushsubscription-set-in-up-to-three-transactions.md), decision 2

## What is asked

Keep `create_and_destroy_in_one_call` in `crates/inkfold-jmap/src/push/tests.rs` and change its
expected `Saw::Bind.row` from `Some(HANDLE)` to `None`. The port observes the row during `bind`.
The previous handler committed the create before calling the port and issued a separate destroy.
The new handler commits the create and destroy together before calling the port, so the row is already
absent. The test still checks both reply fields, the original handle bytes, the timestamp, the
bind/forget order and the final absence of the row. The create-only test still observes the new row
during bind. All other existing assertions and test names are preserved.
