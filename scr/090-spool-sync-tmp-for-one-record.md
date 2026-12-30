# SCR-090: A message with one record syncs `tmp` too before `250`

- Status: proposed. The code in the same pull request is built on it as a working reading (the CTO's ruling of 2026-12-29). Both are accepted and merged only after a Fable 5.2 check of the request and the code together. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.3, "Write order", in the texts that SCR-042 (change 2 and change 3) and SCR-050 gave it
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)". EVP does not change
- Human review needed: none beyond the CTO, who accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after the Fable 5.2 check. No cryptography is touched
- Sources: finding 1 of the Fable 5.2 re-read of the edge's mail queue at `783eb9e`, 2026-12-29 ("the finding" below), which calls it a suspicion; SCR-042; SCR-050; card T14, line 140 and OP-16; `crates/inkfold-spool` at `783eb9e`

*Observed* marks what was read in the code or a text. *Worked out* marks a step of logic. *Measured* marks a run. *Judgment*
marks an opinion.

## Summary

After the rename of a single record only `ready` is synced, so a power cut can bring its name in `tmp` back beside the one in
`ready`. The next start removes the name in `tmp`. On a file system that then has two names on a file with one link, that frees
an accepted record. This request adds a sync of `tmp` before the `250`, as a message with several records has already.

## The finding

- *Observed:* `commit_one` (`src/message.rs`, lines 157 to 169) renames, syncs `ready` and reports success. `recover` (`src/lib.rs`, lines 113 to 115)
  removes every record name that it finds in `tmp`. A message with several records syncs `tmp` before its success (`src/message.rs`, line 111).
- *Observed:* SCR-042 lets a file be under both names after a power cut. That the start may then remove one rests on its sentence "Two names
  that survive are two links to one file".
- *Worked out:* where the file counts one link instead, removing `tmp/N` frees the file that `ready/N` names. A message answered with `250` is lost.
- After a loss of power a change to a name may be missing unless its directory was synced: POSIX leaves it so. The spool may not rest on more than that.
- *Observed:* the file systems allowed for the spool are named nowhere. Card T14, OP-16, recommends naming them in the operator guide.
- **Not shown on a real disk.** No file system of a server was tried and no power was cut. The loss is shown only in the crate's fake file system,
  with the worse rule written by hand.

## Options

| Option | Gain | Cost |
|---|---|---|
| **1. Sync `tmp` before the `250` (recommended)** | Once a message is accepted, no power cut brings its name in `tmp` back, on any file system whose sync of a directory holds | A fourth sync for each message with one record: about 5 ms in the measurement below |
| 2. Name the allowed file systems, and `inkfoldmail doctor` checks for a journal. No code change in the spool | No time for each message. It also covers other things that such a file system can lose | The guide and the check do not exist yet; until then the risk stays. A check at one time does not see a later move of the spool |

**Recommendation:** option 1 now (*judgment*): a loss of accepted mail is the worst failure of the edge, and the cost is small. The guide and the
`doctor` check of option 2 stay worth having, as a later card.

### What the sync costs

*Measured* on 2026-12-29, one run of 60 s, by a program of its own and not by the crate. It makes the calls of a store through the Rust standard library:
create, write 20,000 bytes, sync the file, rename, sync `ready`, and for "after" sync `tmp`. The two orders alternate, and which one goes first changes every
pair. The removal after each store is not timed.

| | Stores | Mean | Median | 95 % | Longest |
|---|---|---|---|---|---|
| before | 1033 | 18.37 ms | 12.39 ms | 29.10 ms | 2147.97 ms |
| after | 1033 | 23.54 ms | 17.95 ms | 39.74 ms | 635.45 ms |

**Limits:** a development machine and not the system that the edge runs on, with a load average of 38 to 47 and an almost full disk, so the
numbers are noisy. The program is not in the repository. The looks and the locks of the spool are left out. The new sync is made under the lock that the sync of `ready` holds already, so
stores at the same time wait for it too; that was not measured. It says nothing about the disk of a rented server.

## Changes

### Change 1: B5.3, Write order, for one record
- **Now** (SCR-042, change 2): "The directory that is synced is `ready`." And (SCR-050, "Proposed text"): "For one record the order above is
  the whole order."
- **Proposed**, in two places:
  - In the text of SCR-042, change 2, in place of the sentence quoted from it:

> "The directory" that is synced means two, for a message with one record: `ready`, and then `tmp`. For one record: after the `fsync` of
> `ready`, `fsync` `tmp`, and only then reply `250`. If that sync fails there is no `250` and the spool stops; the record can then be
> delivered. The syncs of one record are 4.

  - In the text of SCR-050 the sentence quoted from it stays as it is. "The order above" is then the one with both syncs.

- **A failed sync of `tmp` gives no `250`.** The record is in `ready` by then, so the next opening can deliver it, and the sender's retry makes a second copy.
  SCR-042, change 4, accepts that. No record is taken before this sync has returned: the lock is held until then.
- **Why `ready` first:** the other order is safe for accepted mail too, since the `250` waits for both. The CTO accepted this one on 2026-12-29 (*judgment*), for symmetry
  with a message of several records. Its price: both names can be there until the second sync returns, which is the case that can leave the empty name of change 2.
  With `tmp` first that would end with the first sync, and between the two neither name could be there: that leaves nothing behind.
- **Invariants and tests:** FR-3; "Tests" below.

### Change 2: B5.3, the crash model
- **Now** (SCR-042, change 3): "Two names that survive are two links to one file."
- **Proposed**, after it:

> On some file systems two surviving names can be one file with one link, so that removing one name frees it. A start loses no message there
> that was answered with `250`.

- **What it covers:** accepted messages only. The tests pin it for a store of one record and of two. A power cut before the `250` can still leave both names, and the start then leaves
  a name in `ready` without its bytes. Its sender got no `250`. The check before sending refuses such a file as damaged and keeps it,
  so the name stays. **Owed:** a later card of the spool removes such names, by a sweep at the start (the CTO's ruling of 2026-12-29). It has no owner yet.
- **What it does not cover** (*worked out*): a file system that gives the freed blocks or the freed file to another record while the old name still points at it.
  Repairing that is the work of the file-system check before the mount. Option 2 is the answer to it.

### Change 3: card T14, line 140
- **Now:** "The syncs of one record are 3: its file, `ready` after the rename, `ready` after the removal."
- **Proposed:**

> The syncs of one record are 4: its file, `ready` after the rename, `tmp` after that, `ready` after the removal.

- The other places with the old number are under "Effects elsewhere".

## Tests

- **New:** `fr_3_a_start_that_frees_what_it_removes_keeps_every_accepted_record`. The fake file system gets the worse rule as an option that only this
  test and the next ask for, so every other test keeps the rule of SCR-042. The test first shows that the fake loses the record when both names are there. Without the
  new sync it fails.
- **New:** `fr_3_a_start_that_frees_what_it_removes_keeps_every_accepted_message`, the same for a message with two records. The merged code passes it: it pins
  the last sync of `tmp` that is there already.
- **New:** `fr_3_a_failed_sync_of_tmp_after_the_rename_is_no_success_and_stops_the_spool`. It also fails if the two syncs are exchanged.
- **Two merged tests change their expected values**, because they pin the old order:
  - `a_record_costs_three_syncs_and_a_failed_delivery_none` in `crates/inkfold-spool/src/tests/rules.rs`: a store makes 3 syncs, not 2. With the removal that is 4, so
    it is renamed to `a_record_costs_four_syncs_and_a_failed_delivery_none`. No test is lost.
  - `one_record_is_stored_as_before_without_a_list`: 9 operations and 3 syncs, not 8 and 2. The order it writes by hand gets the same last step, and it cuts
    the power at that step too.

  Both are tightened and not weakened: the numbers stay exact, every assertion stays, and a store that leaves the new sync out now fails them.

## What this does not change

The order for 2 to 100 records, the list, the undo, the start, the removal after an `Ack`, the byte limit, the file format, the link. No system call is new:
SCR-050 has the spool sync `tmp` outside a start already.

## Effects elsewhere

To be edited when this is accepted, and not edited here:

- Card T14, line 109 (the order of a store: `tmp` is synced after `ready`), line 140 (change 3), line 520 ("the number of syncs for a record (3)") and line 660
  (the tests on the number of syncs "pass with no other change": two of them change here).
- SCR-050, for a record stored alone:

| Line | It says | With this request |
|---|---|---|
| 142 | "Syncs up to `250`, N records": 2N for option A, N + 1 for A2 | 3N for A, by its own order; the columns of the message's own orders hold for N of 2 or more |
| 153 | D costs "two syncs more than A for two recipients, and fewer than A from five" | With A at 3N: the same 6 for two, fewer from three. D is favoured more, so the choice stands |
| 382 | "the 3 syncs do not change" | 4 |
| 392 | "Stays true for a message with one record" | 4. Its count for N records, 2N + 4, does not change |
| 480 | "the operations and the 2 syncs are those of today" | One operation more, and 3 syncs |
| 536 | "storing each record alone takes 4", for two records, and one sync under the lock | 6, and two under the lock |

And beside these:

- The operator guide and `doctor`: a later card names the allowed file systems and checks for a journal. No card exists.

## Open questions

None for this change. Whether a file system without a journal is refused or only reported belongs to the later card.

## Row for the decisions log

To be added when it is accepted:

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-090 accepted: a message with one record syncs `tmp` too before `250`** | CTO, under the CEO's delegation | On a file system that keeps both names of a rename on a file with one link, a start could free an accepted record | Only naming the allowed file systems | Not shown on a real disk; about 5 ms for each message on the machine that measured it |
