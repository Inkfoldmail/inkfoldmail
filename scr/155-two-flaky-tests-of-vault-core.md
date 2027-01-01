# SCR-155: Two tests of `vault-core` no longer depend on the speed of the machine

- Status: Accepted by the CTO under the CEO's delegation, 2027-01-01, with amendments A1 to A3 of its Fable 5.2 check
- Date: 2026-12-31
- Author: an engineer, for the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: `crates/vault-core/src/http/tests/transfers.rs`; `crates/vault-core/src/start/tests.rs`; `crates/vault-core/src/unlock.rs`

## What is asked

Two merged tests change. Neither is renamed, moved, deleted or skipped, no time value changes, and no product line changes.

1. `a_download_may_take_longer_than_an_answer_and_not_longer_than_its_own_deadline`, its last check, in both rounds.
   - Before: one whole download of another account, which had to answer `200 OK` at once with its whole blob.
   - Now: it asks, reads the status line only, and after a `503` asks again after 5 ms until the line is `HTTP/1.1 200 OK`; any other line fails.
2. `a_program_without_the_feature_refuses_at_step_6_and_reads_no_key`, through `Home::start`, which the start tests share.
   - Before: the write of the keys to the child's standard input had to succeed.
   - Now: in a build without the feature `test-install` it may also fail with `BrokenPipe`; any other error fails. With the feature nothing changes. Without the feature this test is the only caller.

## Why

1. The check asked for a second whole blob of 72 MiB under the round's download deadline, which is 600 ms in the second round. On a development machine under heavy load the server rightly cut it, and the client panicked with `early eof`. After a download that the server has cut, the place is given back by the thread that reads the store, which can be a moment after the client saw the end, so the first answer can be a 503. This is read from the code and was not measured: in 20 runs the first answer was `200 OK` in both rounds each time.
2. Without the feature `unlock` returns its refusal without reading its input. The child can therefore end before the parent writes. *Measured:* with a sleep of 2 s planted before the write, the test failed 3 of 3 with `BrokenPipe` at that line.

## What is lost

The two rounds of the first test no longer assert that the place is free at once. They assert that it is free within the test's time: an answer of `503` is asked again until the test's limit of 1 minute, and any other answer that is not `200 OK` fails at once. The body of that second download is no longer read; before, both rounds read all 72 MiB of it. A whole blob of that size is still read by the first download of the first round. The second test asserts nothing less than its name says: the exit code, the line of the log, the unchanged data and the missing socket are all as before.

## What is measured

- The first test, changed, alone: 30 of 30 runs passed on a development machine under heavy load.
- The second test, changed, alone, without the feature: 30 of 30 runs passed; and 1 of 1 with the 2 s sleep planted before the write.
- With a fault planted in the product, so that the install's place for a download is never given back, the first test fails after 1 minute with "the test took longer than a minute".

## What this does not decide

The first test can still fail in a third way, in either round: if the test's one thread stands still for longer than the 300 ms `answer` limit while the first download of a round runs, the server cuts that download and the test fails at `start.elapsed() >= 2 * SHORT`. *Measured:* with a pause of 400 ms planted at the first read of that download, the test failed in the first round (1 of 1) and in the second (2 of 2), before this change and after it. It is not fixed here.

With the feature, a start test whose child refuses before it reads its keys has the same race at the same write. It has not been changed.

## Open questions

None.
