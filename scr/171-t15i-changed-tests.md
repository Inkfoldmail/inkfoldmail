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
| `crates/edge-spool/src/main.rs` | `every_limit_of_the_start_is_as_written` | Asserts the actual production directory, owner, group and UID of the outgoing listener | Nothing lost |
| `crates/edge-spool/src/{one_thread,sandbox,sandbox_tests}.rs`, `sandbox_tests/starts.rs` | each `View` | It has `out: None`; `sandbox_tests.rs` also has one more program, `the pipe` | Nothing lost |
| `crates/edge-spool/src/{service,socket,vault}/tests.rs`, `sandbox_tests/work.rs` | each call of `run` (and the helper of `run_with`) | The binder returns the first listener and `None` for the second one | Nothing lost |
| `crates/edge-spool/src/sandbox_tests/work.rs` | the confined programs and tests | Also the program `pipe` and the test `the_pipe_of_edge_out_works_in_the_sandbox`: one test more | Nothing lost |
| `crates/edge-spool/tests/start.rs` | `Host::new` makes the folders of a host | It also makes `/run/inkfoldmail/spool-out`, 47105 : 47102, mode 0710. `a_started_spool_has_one_thread_at_confine_and_answers` checks that the actual process binds this socket under UID 47105 with mode 0666 | Nothing lost |
| `crates/inkfold-testkit/tests/install.rs` | the folders of a test install | One row more, for the same directory | Nothing lost |

The CTO accepted the following review fixes for pull request 417 on 2027-01-01 under the same delegation.

| File | Added evidence | Fault detected |
|---|---|---|
| `crates/edge-spool/src/service/tests.rs` | A live vault link with both real sockets and both directory locks held, a wrong UID, and failure of the second bind | The shared binder drops the second listener, a directory lock is released, or the second listener is never served, serves the wrong caller, or its failed bind is passed over |
| `crates/edge-spool/src/socket/tests.rs` | Either directory is invalid or locked while the other has a stale socket with its inode kept alive. Another test exchanges either locked directory before the identity checks and witnesses all stale socket inodes. A Linux test starts the service under UID 47105 and tries callers under UIDs 47102 and 47103, with and without directory access | A socket is replaced before both directories pass or the identity of one locked directory is unchecked. An allowed UID is refused, or directory access alone gives a stranger the service |
| `.github/workflows/ci.yml` | The new real-UID test is named in the existing loop in both musl jobs | The Linux test is only built |
| `crates/edge-spool/src/out/tests.rs` | The occupied-place test now distinguishes the first `Later` by ID and checks the in-progress write. Added tests cover the 48-byte frame, stale claims and writers, connection log rate and counts, priority with a ready record, flush completion and simultaneous closure | The wrong frame is sent, an old connection frees a new place, logging is unbounded, a record goes before a due ping or held frame, the place is freed before flush, or closure takes the wrong reason |

## Open questions

None.
