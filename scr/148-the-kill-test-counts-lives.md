# SCR-148: The kill test of `inkfold-ingest` counts lives, not seconds

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: the CTO, on an investigation of one failing test
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: `crates/inkfold-ingest/tests/whole/kills.rs` (`nfr_no_acknowledged_mail_is_lost_when_the_vault_is_killed`); `plan/status/T17c.md`, "The limits and the times"

## What is asked

One guard of one merged test changes. The loop that kills the vault until 200 records are acknowledged ended with "no progress" after 300 s as a whole; it now ends with "no progress" after 200 lives of the vault. The test is not renamed, moved, deleted or skipped. Every check of what is stored, every kill and every limit inside a life is unchanged.

## Why

The 300 s did not measure progress. After each kill the test copies the data directory, opens the copy, reads everything back and deletes the copy. On a development machine under heavy disk load that work took most of the time: in the one failing run that was taken apart, 242 of 306 s went to writing and deleting the copies and about 25 s to the vault's own work, with 196 of 200 records acknowledged and none lost. *Measured:* 12 runs without a planted fault, 655 kills, each followed by the full check: no acknowledged record was missing in any.

## Why the test is not weaker

- A life must wait for up to 7 new acknowledgements before its kill unless the link breaks, so a sound run needs about 60 lives on any machine (the most seen: 68). 200 is the bound.
- *Measured, one run each:* a vault made to close every link after its `Welcome` fails with "no progress" after 200 kills, in 24 s; a record acknowledged without being stored fails with "acknowledged and not there".
- The limits inside a life stay: 30 s for the port, 60 s for the `Welcome`, 60 s for an `Ack`.

## What this does not decide

The test can take several minutes on a very busy disk; it no longer fails for that. A kill of the process is not a loss of power: this test does not show that data survives one.

## Open questions

None.
