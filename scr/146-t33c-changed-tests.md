# SCR-146: The three sandbox tests of `edge-smtpd` that card T33c widens

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31, after the Fable 5.2 review of pull request 384 and the CTO's own read of the three tests
- Date: 2026-12-31
- Author: written with the text of the merge train
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T33c ([T33](../plan/tasks/T33.md)); SCR-004, part b, K5; `plan/status/T33c.md`; the diff of `crates/edge-smtpd/src/sandbox_tests.rs`, `sandbox_tests/attempts.rs` and `tests/start.rs` on the branch `516-t33c`

## What is asked

Card T33c lets `edge-smtpd` read the folder of the key bundles, so the view of its sandbox gains that folder, read-only. Three merged tests of the sandbox gain cases for it. All three are in the card's own crate. None is renamed, so the gate `test-deletion` (B10.4) loses no name; this request records the changes.

| File | Test | Name |
|---|---|---|
| `crates/edge-smtpd/src/sandbox_tests/attempts.rs` | `what_the_work_needs_is_done` | unchanged |
| the same | `what_lies_outside_the_view_is_not_opened` | unchanged |
| the same | `inv_1_no_file_and_no_name_is_made` | unchanged |

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## What the tests assert

| Test | Before | Now |
|---|---|---|
| `what_the_work_needs_is_done` | A file is read in `routes`; the two sockets and the DNS port are reached | The same, and a file is read in `keys` |
| `what_lies_outside_the_view_is_not_opened` | The directories outside the view and `routes` itself are not opened | The same, and `keys` itself is not opened |
| `inv_1_no_file_and_no_name_is_made` | Nothing is made outside the view, in `routes` or in the working directory; no socket is made in those or beside the two sockets | The same, and nothing is made in `keys` |

**No assert is removed or changed in any of the three: each gains cases.**

The helpers that these tests share change with them, and no assert changes by that: the view that every confined test of `sandbox_tests.rs` builds has `keys` as a second read-only folder, and the fixture makes that folder. In `tests/start.rs` the host of the start tests makes the folder of the key bundles, with its owner, group and mode.

## Open questions

None.
