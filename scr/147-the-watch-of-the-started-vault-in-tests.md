# SCR-147: The vault that the start tests run looks at its upkeep every 60 s

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: the CTO, on two investigations of one failing test
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: `crates/vault-core/src/start/tests.rs` (`the_start_that_a_test_runs`, `lines_of_a_sweep`); `crates/vault-core/src/upkeep.rs` (`watched`); `crates/vault-core/src/reserve.rs`; the second review of pull request 367

## What is asked

The setup that every test of a started vault shares changes one value: the period after which the watch of an upkeep call warns, `look`, goes from 1 s to 60 s. No test is renamed, moved, deleted or skipped, and no assert changes.

## Why

`the_running_vault_sweeps` compares the whole log of the started vault with exactly three lines. The watch warns when a call of the upkeep has made no progress from one look to the next, and only a finished account counts as progress: writing and syncing the 16 MiB reserve does not. On a development machine under heavy load that write took longer than two looks of 1 s, and a fourth line, "a call of the upkeep does not return", was in the log. *Measured:* with a pause of 2.5 s planted after the reserve is written the test failed 10 of 10 at 1 s and 0 of 5 at 60 s; under heavy disk load 5 of 15 at 1 s and 0 of 15 at 60 s; the call came back in every run.

## Why the tests are not weaker

- The waits of these tests (`until`) give up after 40 s. At 60 s a sweep that hangs ends the test at its wait, before the watch speaks. *Measured:* with a hang planted in the reserve the test still fails, after 41 s, with "no end of waiting for the reserve".
- The watch itself is tested in its own tests, in process, with its own periods; they do not change.
- The tests of a started vault that expect `degraded` get it from a missing reserve, not from this watch.
- The exact comparison of the log (INV-7) is unchanged.

## What this does not decide

The released program looks every 10 s. A disk that needs more than that for one account or for the reserve would log the same warning, and `/healthz` would say `degraded` until the call moves on. Whether progress is also counted for each blob and for each piece of the reserve is a card of its own; no mail is at risk by it.

No test of a started vault sees an idle close that hangs at 60 s.

## Open questions

None.
