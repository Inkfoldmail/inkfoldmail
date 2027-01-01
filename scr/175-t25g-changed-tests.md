# SCR-175: The merged tests that card T25g changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01.
- Date: 2027-01-01.
- Spec sections changed: none.
- Protected parts touched: none.
- Sources: [T25g](../plan/tasks/T25.md), and the diff of `crates/vault-core/src/outbox/sender/tests.rs` against `fab23722`.

## What is asked

T25g makes the sender pass submission key frames through the signed record reader. The existing tests now send disposable signed records when they need a frame to pass that reader. All tests named here retain their names and assertions.

| Test in `crates/vault-core/src/outbox/sender/tests.rs` | Fixture change | Evidence retained |
|---|---|---|
| `a_dead_link_writes_its_out_store_and_sends_nothing` | The key of the dead link is a live, checked record. | The dead link's `OutStore` is written, no key is stored, and the unrelated row and send count are unchanged. |
| `a_new_store_s_key_behind_it_is_kept` | The old and new keys are distinct checked records. Replay the same new record. | The exact new frame bytes are the newest record, and replay adds no third row. |
| `the_process_whose_lines_are_read` | After the test drops the table, the input passes the reader and reaches the database error. | `inv_7_no_line_names_an_account_an_id_a_size_or_a_path` still checks the original line, count and redaction assertions. |

The fake still supplies the same `end` outcomes. It delegates `keep` and `sweep` to `SubmissionKeys` over the same test database, and records the same `add key` event on each completed insert. The fake `System` drops the two methods moved off the sender's system port. The two suites share the disposable signed record fixture.

No test is removed, renamed, moved, skipped or weakened.
