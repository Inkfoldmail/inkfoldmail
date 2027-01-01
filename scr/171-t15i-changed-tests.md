# SCR-171: The merged tests that card T15i changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T15i in `plan/tasks/T15.md`, with the CTO's rulings; SCR-005, section 2

## What is asked

The merged tests below follow card T15i. One test is replaced by one that asserts more, under a new name, as the card says. No other test is renamed, moved, deleted or skipped, and no assert becomes weaker.

## The changes

| File | Before | Now | Where what was lost is held |
|---|---|---|---|
| `crates/edge-spool/src/link/tests/reading.rs` | `a_frame_of_outgoing_mail_ends_the_link_as_an_unknown_type` | `a_frame_of_outgoing_mail_reaches_the_port_and_the_link_stays`: each of the four frames reaches the port with its bytes, and the link stays | The link no longer refuses these frames; that is the card |
| `crates/edge-spool/src/link/tests/fakes.rs` | `FakePort` | It has the four new calls of `Port`, over a real pipe, and records the frames | No assert changes |
| `crates/edge-spool/src/main.rs` | `every_limit_of_the_start_is_as_written` | Two asserts more: the directory of the socket of `edge-out` and its UID | Nothing lost |
| `crates/edge-spool/src/{one_thread,sandbox,sandbox_tests}.rs`, `sandbox_tests/starts.rs` | each `View` | It has `out: None`; `sandbox_tests.rs` also has one more program, `the pipe` | Nothing lost |
| `crates/edge-spool/src/{service,socket,vault}/tests.rs`, `sandbox_tests/work.rs` | each call of `run` (and the helper of `run_with`) | It passes `None` for the second listener | Nothing lost |
| `crates/edge-spool/src/sandbox_tests/work.rs` | the confined programs and tests | Also the program `pipe` and the test `the_pipe_of_edge_out_works_in_the_sandbox`: one test more | Nothing lost |
| `crates/edge-spool/tests/start.rs` | `Host::new` makes the folders of a host | It also makes `/run/inkfoldmail/spool-out`, 47105 : 47102, mode 0710. Without it the program does not start, so its tests as root would fail. The card's list of places that make the directories missed this file | No assert changes |
| `crates/inkfold-testkit/tests/install.rs` | the folders of a test install | One row more, for the same directory | Nothing lost |

## Open questions

None.
