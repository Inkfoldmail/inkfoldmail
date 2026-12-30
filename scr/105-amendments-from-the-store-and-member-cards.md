# SCR-105: Amendments from the store and member cards

- Status: **B to F accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 225). Item A stands as the CTO's working reading and is open with the CEO: it is not in force as the CEO's. Each item writes down a ruling that the CTO had made already, as a working reading, while a card was built. Not reviewed by a cryptographer or any other human. `spec/SPEC.md`, the contract files and the text of the accepted requests are not edited here; five of them gain a pointer in the status line
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5: "Commit protocol", as SCR-038 words it (item B), and how a member's own change reaches `system.db`, as SCR-072 words it (E). A, C, D and F change the text of requests and no text meant for the spec
- Accepted requests changed: SCR-038 (decisions 1, 5 and 6, "Proposed text"), SCR-061 (1.5, sections 2 and 6), SCR-070 (decision 11, on top of change 1 of SCR-103), SCR-072 (change 3), and SCR-064 (decision 3: one more use of code 9)
- Protected parts touched: **INV-11 and the account-data rule** (A: what one of the four calls may do; the words of both stay). In B0.9: **the commit ordering of B5.5** (B, and the expiry in A) and **the error model of B5.6** (C). So acceptance needed the CTO's read of the whole text and a Fable 5.2 check; both are done
- Human review needed: none beyond the CTO for B to F. **A stays open with the CEO:** asked about the CTO's reading of his words, he answered "not sure" ("What is the CEO's"). No cryptography is chosen
- Sources: `plan/status/T16c1.md` and `plan/status/T32c4.md`, `plan/status/T22d6.md`, `plan/tasks/T16.md`, `T20.md`, `T32.md`, `T47.md`, `plan/status/T16c5.md`, the code; the reviews and the CTO's notes on pull requests 210, 212, 213 and 218; RFC 8620 in `vectors/third-party/jmap/rfc8620.txt`
- Line numbers: `main` at `096d2eca`, which has pull request 213. `038:347` is line 347 of `scr/038-account-database-for-mail-from-the-edge.md`, and so on

*Ruled* is a ruling of the CTO, with its place. *Worked out* is a step of logic by the author, for the reviewer to check. *Judgment* is an opinion. The author read the code and ran no test; the independent check ran all tests of `inkfold-store`, those of the member's calls in `inkfold-tenancy` and those of enrolment in `vault-auth` (pull request 225).

## The items

| # | Changes | In one line | Built in | Contract file |
|---|---|---|---|---|
| **A** | SCR-038, decision 6; SCR-061, section 6 | The sweep takes expired uploads away with their charge, and has a sixth result, `Damaged` | `main` (213) | no change |
| **B** | SCR-038, decision 5 and "Proposed text" | After a refused upload the store settles, asks for the row and then deletes the file | `main` (213) | no change |
| **C** | SCR-061, 1.5 and section 2 | A failed `COMMIT` is `serverFail`, and the client reads the state again; what the store leaves to its caller for mailboxes | the store: `main`. The wire: nobody yet | no change |
| **D** | SCR-038, decision 1 | `submission.created` is whole seconds too; the other two columns have that unit already | `main` (213) | none needed; a comment line is O1 |
| **E** | SCR-072, change 3 | `order_kill` takes no `answer`; at most 16 ids in a revocation; which ids the caller may pass | `main` (212). The caller T47b: not built | no change |
| **F** | SCR-070, decision 11; SCR-064, decision 3 | A device that exists with other content is code 7; a start that is no enrolment, for an account without a record, is code 9 | `main` (218) | no change |

## A. What the sweep may do (SCR-038, decision 6)

**Ruled on 2026-12-30** (`plan/status/T16c5.md`, "On the sweep and on a failed rollback"):

> The sweep, a call without a user, may (a) delete `upload` rows that have expired and that no submission names, with their charge, in one transaction, and their files; (b) answer a sixth result, `Sweeping::Damaged`, which repairs nothing. It still returns outcome codes and counts only, never a row, an id or bytes. It is no fifth call.

**It stands as the CTO's working reading and is open with the CEO.** Asked about it on 2026-12-30, he answered: "not sure". If he reads his words more narrowly, the expiry moves to a call with a user ("What is the CEO's").

**Why it came up.** SCR-061, section 6, orders the expiry and names nobody who does it. The review of pull request 213 found the sweep "outside the letter of SCR-038 on what the sweep changes and on its list of results", and asked for this text.

| Place | As it stands | As it should read |
|---|---|---|
| `038:347` | "*sweep*: removes leftover blobs of one account;" | "*sweep*: removes leftover blobs of one account, and its uploads that have expired and that no submission names, with their charge; it says whether the account is damaged, and repairs nothing;" |
| `038:358` | "done, with the number of files deleted and of files with a strange name; not migrated; no such account; busy; any other failure" | "done, with the number of files deleted and of files with a strange name; **damaged, with the same two numbers, the number of blobs that a row names and that have no file (`lost`), and whether the charge differs from the sum of what the account holds (`wrong_charge`)**; not migrated; no such account; busy; any other failure" |
| `038:365` | "*Sweep*: how many leftover and strange files it has. No call gives a row, a body, an envelope or a count of messages." | "*Sweep*: how many leftover and strange files it has, the files of its expired uploads among them; how many named blobs are lost, and whether the charge is wrong. No call gives a row, a body, an envelope or a count of messages; `lost` counts the messages, uploads and open submissions whose file is gone, never more than there are, and all of them if every file is gone." |
| `038:367` | "sweep deletes files" | "sweep deletes files and the rows of expired uploads, and lowers the use by what these were charged" |
| `061:405` | "An expired upload loses its row and its charge in one transaction, and then its file." | "The sweep takes an expired upload away: the row and the charge in one transaction, and then the file. An upload has expired from `expires` itself on. If the charge is too low to give back what the expired uploads hold, they all stay, the sweep goes on with the files, and its answer is *damaged*. If the expiry fails in another way, its commit included, the sweep ends with the answer that fits: *busy* if the writer of the account is taken at that moment, otherwise *any other failure*. Either way it takes no file in that round." |

The boundary at `expires` itself and the case of a charge that is too low are readings of the card, accepted by the CTO on the same day (`plan/status/T16c5.md`, "Readings").

**What it reveals, exactly.** Two numbers in *done*, three numbers and one yes or no in *damaged*, to whoever holds `SweepAccount`; only `vault-core` makes it. `038:352` ("Outcome codes, and for the sweep counts: never a row, an id or bytes of an account.") stays as it is: the ruling counts `wrong_charge` as part of the outcome. No code reaches a member (`038:361`). **A caller without a user learns from *damaged*:** how many files were deleted, how many have a strange name, how many rows name a file that is gone, and whether the charge is wrong. It learns no size, no time, no id, and not which item. The last half-sentence for `038:365` is *worked out*.

**What it destroys, exactly.**
- Rows of `upload` with `expires` at or before the `now` that the caller gives, all of one account in one transaction, and their charge in `used_bytes`.
- Then files that no row of `email`, `upload` or `submission` names, and that are at least 1 hour old. The files of the expired uploads are among them once they are that old.
- **Never** a row of `email` or `submission`. "That no submission names" holds without a question of its own: a create deletes the row in `upload` in the transaction that inserts the submission (`061:405`), and the expiry looks at `upload` again inside its own transaction.
- **Nothing that could still be sent, by the same clock.** A create takes an upload only while `expires` is after its `now`; the sweep takes it from `expires` itself on. There is no gap and no overlap. SCR-061, section 6, ordered this loss already; new is only who does it.
- *Damaged* changes nothing: a lost file stays lost and a wrong charge stays wrong.

**Costs.**
- A timer takes bytes away that a member has sent and not used. The client uploads again. How long an upload lives is open (T20, OP-12, recommends 24 hours).
- **A clock that is set ahead takes every unsent upload of the account at once, and nothing checks `now`.** The members' clients must upload again. The documentation of the call says that `now` must be the real clock, and no more. A check of the clock is not decided here.
- Each sweep holds the id of every named blob in memory and opens every named file. Only the quota bounds that. **Not measured on a large account** (T30).

**Code and tests** on `main` (pull request 213): `crates/inkfold-store/src/database/sweep.rs` and `upload.rs` (`drop_expired`, `any_expired`). In `database/tests/insert/submission.rs`: `an_expired_upload_loses_its_row_its_charge_and_its_file`, `an_upload_that_expires_right_now_is_taken_away`, `an_upload_that_is_sent_meanwhile_is_not_taken_away`, `a_charge_that_is_too_low_stops_no_sweep`, `a_failed_end_of_an_upload_deletes_nothing`, `a_sweep_tells_of_lost_files_and_a_wrong_charge`. `inv_11_each_call_for_a_leaves_b_byte_for_byte` in `doors.rs` beside it pins the six results.

**Contract file:** no change.

## B. The file of a refused upload (SCR-038, decision 5)

**Ruled on 2026-12-30** (the same place as A):

> After a failed rollback of a refused upload the store settles the account, asks for the row and then deletes the file. This departs from the letter of SCR-038, decision 5 ("the blob stays", written for a delivery), and is accepted as safe. The same amendment names it.

**As it stands,** twice:
- `038:294`: "If that `ROLLBACK` fails, the blob stays and the account is no longer settled; the sweep takes the blob later if no row names it."
- `038:545`, the text for B5.5: "If that rollback fails, the blob stays."

**As it should read.** Both sentences stay, for a delivery. After the paragraph of `038:294`:

> **An upload of a member** (SCR-061, section 6) differs in one point. The part of the store that runs its transaction does not say whether a rollback failed. So after any refusal or failure that comes once the store has reached the insert of the row and before `COMMIT` is sent, the store first settles the account, then asks inside a write transaction whether a row names the file, and deletes it there if none does. If the account cannot be settled, or the question fails, the file stays for the sweep. If the store had not yet reached the insert of the row, no row can name the file, and it is deleted at once, without settling and without a question, also when the transaction had begun. After a failed `COMMIT` it stays, as for a delivery.

After the sentence of `038:545`:

> For an upload of a member, once the store has reached the insert of its row, it then settles the account, asks whether a row names the blob, and deletes it if none does; if it cannot settle, the blob stays.

- *Wider than the words of the ruling:* the code (`add_upload`) asks after **every** such refusal and not only after a failed rollback, because it cannot tell them apart. That is a reading of the card, accepted by the CTO on the same day ("After a refused or failed upload the store asks before it deletes the file").
- *Why it is safe* (the review of pull request 213): it does what the sweep would do later, in the same order. The checkpoint comes before the question, so the answer cannot rest on a row that a crash takes back or brings back (*worked out*).
- *Costs:* one more write transaction for each refused upload, and a checkpoint if the account is not settled. Two kinds of write now treat the file differently.

**Code and tests** on `main` (pull request 213): `add_upload` in `crates/inkfold-store/src/database/upload.rs`, `drop_unnamed` in `sweep.rs`. `a_failed_rollback_keeps_the_file_of_an_upload` has both halves: the file stays while the account cannot be settled, and otherwise the checkpoint comes before the deletion. `an_upload_after_a_failed_commit_settles_first`; `an_upload_that_is_refused_leaves_nothing`. For a delivery, unchanged: `a_failed_rollback_keeps_the_blob_and_the_next_call_settles`.

**Contract file:** no change.

## C. A failed commit on the wire, and what the store leaves to its caller (SCR-061)

### C1. `CommitFailed`

**Ruled** as C4 of `plan/tasks/T16.md` (`T16.md:816`): "A `/set` whose `COMMIT` fails: the store says `CommitFailed` (outcome unknown), the wire says `serverFail`, and clients read the state again". `T16.md:657`: "SCR-061 is owed that sentence". SCR-072 has the same for an alias (`072:63`).

**As it stands:** SCR-061 is silent. 1.5 says "**The whole call is one write transaction.**" (`061:62`) and not what the client hears if the commit fails.

**As it should read,** a new point after `061:62`:

> - **If the `COMMIT` itself fails, nobody knows whether the call took effect** (SCR-038, decision 5). The store says `CommitFailed`, and the answer to the whole method call is the error `serverFail`; the other calls of the same request keep their answers. Here `serverFail` does not promise that nothing changed. So after a `serverFail` to a `/set` a client reads the state again before it repeats the call. A repeat is safe with `ifInState` set to the state that the client had **before the first try**: it is `stateMismatch` if the first took effect. A submission is repeated under its own `id`. For another type without a state the client reads the objects by their ids first.

- *Ruled* are the name on the wire and that the client reads the state again. *The rest is worked out:* the client sees one name for both cases, so it has to read again after each `serverFail` to a `/set`; and reading alone does not make the repeat of a create safe. The read can be trusted: the store settles the account before the next one.
- **This departs from RFC 8620, on purpose** (ruled again by the CTO on 2026-12-30). 3.6.2 says of `serverFail`: "The method call made no changes to the server's state" (`rfc8620.txt:1171-1172`). After a failed `COMMIT` that sentence may be untrue here. *Cost:* a client written for another server may repeat blindly. A repeated create of a mailbox can then make a second one. The other ways are under O2.
- *Not covered:* an upload is no `/set`. What its HTTP answer says after `CommitFailed` is T20d3's.

**Code and tests** on `main`: `crates/inkfold-store/src/database/set.rs`; `a_set_whose_commit_is_refused_is_not_done`, `an_error_at_every_step_leaves_the_whole_set_or_none` in `database/tests/insert/mailbox.rs`. **No handler puts it on the wire yet** (T19a), so no test shows `serverFail`.

### C2. Mailboxes: who checks what

**Ruled:** the store checks the length of a name itself (the CTO, 2026-12-29, `T16.md:675`). "the store trusts its caller for `role`, `sort` and the number of entries (now said in the rustdoc), so T16c2 and the JMAP layer must check them" (the CTO's note on pull request 210).

**As it stands:** the table of section 2 gives the limits of `role`, `encName` and `sort` (`061:105` to `061:108`) and not who checks them.

**As it should read,** a new point after "**Count.**" (`061:112`):

> - **Who checks.** The store checks the length of every `encName` before it writes; another length ends the whole call. It also gives the set errors below, which need the rows. It does not check which `role` is allowed, that `sort` is 0 to 2^31 − 1, or how many entries a call has. The JMAP layer checks these before it calls the store. It also passes the greatest number of mailboxes, 256, and gives each id in `destroy` once.

*Cost:* a caller that forgets a check stores a wrong value: the table has no `CHECK` for `role` or `sort`.

**Code and tests** on `main`: the documentation of `MailboxSet` in `crates/inkfold-store/src/database/mailbox.rs` ("The store checks only the length of each `enc_name`. The rest is left to the caller"); `the_length_of_every_name_is_checked_before_anything`, `an_account_has_256_mailboxes`. The caller's half is T19a's and not built.

**Contract file:** no change, for C1 and C2.

## D. Whole seconds (SCR-038, decision 1)

**Ruled on 2026-12-30** (`plan/status/T16c5.md`): "`upload.expires`, `submission.hold_until` and `submission.created` are whole seconds since 1970-01-01 00:00 UTC."

**As it stands** (`038:114`): "`upload.expires`, `submission.hold_until`, `submission.updated`, `device.created`, `push_outbox.created` | whole seconds since 1970-01-01 00:00 UTC". **So two of the three have their unit already.** `submission.created` came later, with SCR-061, section 6, and no accepted text was found that names its unit and its start. SCR-005 implies seconds: "21 days (1,814,400 s) have passed since `created`" (`005:256`).

**As it should read:**
- `038:114`: "`upload.expires`, `submission.hold_until`, **`submission.created`**, `submission.updated`, `device.created`, `push_outbox.created`", with the same unit.
- `038:106`: "`account.db` has seven" (time columns) becomes "has eight".
- `038:122`: "Whether the last five should be rounded" becomes "Whether the last six should be rounded".

*Cost:* none found. `created` is the moment at which a member sends, as exact as `updated` beside it.

**Code and tests** on `main` (pull request 213): `seconds` in `crates/inkfold-store/src/database.rs`; `a_submission_takes_over_the_file_and_the_charge` reads `created` back, `an_expired_upload_loses_its_row_its_charge_and_its_file` has `expires`.

**Contract file: a sentence in the request is enough.** `spec/account.sql` names the unit of `email.received_hour`, `ingest_dedupe.at` and `device.created` in comments, and that of no column of `upload` or `submission`. A comment line there would help a reader and changes nothing that runs. It would change `contracts.lock`, so it is not part of this item. The CTO places it with the next change of that file (O1).

## E. The member's calls on `system.db` (SCR-072, change 3)

**Accepted as working readings on the review of pull request 212** (`plan/status/T32c4.md`, readings 2 and 10; the number 16 is "the CTO's ruling").

**E1, E2. As it stands** (`072:74`): "It can: list the aliases of that account, order the kill of one, list the standing of its devices, and revoke some of them." Nothing says how many, or that ordering a kill takes no function `answer`. The common rule stands in a card and not in the request (`T32.md:321`): "**every function there that changes something for a call takes a function `answer`**", and "The one exception is the limit".

**As it should read,** added at the end of the paragraph of `072:74`:

> A revocation takes a function `answer`, which gets the outcomes before the commit; if it says no, nothing is changed. Ordering a kill takes none: its caller has written the answer before it orders (change 2, "The alias", steps 1 and 2). One call takes at most 16 ids to revoke; the two other lists, the ids that the databases have and those of the web, have no such limit. More ids to revoke are refused before anything is read, and nothing changes.

- *In the words of the card* (`T32.md:321`) `order_kill` is a second exception, beside the limit. That line is under "Effects elsewhere".
- *Why 16:* `Device/revoke` has "`ids` (1 to 16)" (`061:493`), and the reader of the wire refuses more first. This is the wall behind it. **No ids at all is not refused here;** only the wire has the 1.
- *Cost:* if the caller of `order_kill` has not written its answer first, nothing in the call notices.

**E3. As it stands:**
- `072:76`: "A device that the member's own `account.db` has and `device_index` has not is revoked by writing its row there, with `revoked` 1 (SCR-071, decision 5)."
- `072:85`: "`vault-core` asks the store for the account's device ids, under the lock for that account (SCR-071, decision 5), and gives them to the call. An id that neither place has is not found."

Both name `account.db` alone. SCR-071, decision 5, also has an id "that stands in `auth.db` alone" (`071:86`).

**As it should read:**

> A device that the account's own databases have and `device_index` has not is revoked by writing its row there, with `revoked` 1 (SCR-071, decision 5). These are `account.db`, and `auth.db` where it has the device for this account.

> `vault-core` looks for the ids under the lock for that account (SCR-071, decision 5): it asks the store, and `vault-auth` with `FindDevice`, which must say that the device is this account's. **It passes only ids that it found there, and never one that only the request has:** if an id is among those to revoke, stands in this list and has no row, the call writes one that is revoked, and the id is taken for good. An id that no place has is not found.

- *Owed for T47b* (`T32c4.md`, "For the cards that use it"). **Nothing in the call can check it:** `inkfold-tenancy` sees neither database. If T47b passed on the ids of a request, a member could fill `device_index` with ids that never existed, and so take ids that others might draw (*worked out*).

**Code and tests** on `main`: `crates/inkfold-tenancy/src/system/member.rs`; the constant `REVOKED` in `system/joining.rs`. `a_call_revokes_at_most_16_ids`, `an_id_that_only_the_store_has_gets_one_revoked_row`, `inv_11_the_device_of_another_account_is_not_found_and_stays`, `a_kill_that_is_finished_stops_the_alias_and_one_that_is_cancelled_does_not`. That 17 ids are refused *before anything is read* is shown by reading only (the review). T47b is not built.

**Contract file:** no change.

## F. Two answers of `vault-auth` (SCR-070, decision 11)

**Ruled on 2026-12-30:** "`Error::DeviceExists` from `add_device` is answered with code 7 of SCR-070" (`plan/status/T22d6.md`, "Ruled by the CTO", 1). The builder's readings are "accepted as working readings (code 9 for a `RegisterStart` without `first` on an account without a record)" (the CTO's note on pull request 218).

**As it stands** (`070:181`, with its third sentence as SCR-103, change 1, has it; accepted, pull request 224): "Code 7: something else is stored there already. For `RegisterStart` with `first`: the account has a record. It is asked before the budget of the account and before the password function, and moves neither."

**As it should read.** These sentences stay, that of SCR-103 word for word. Two additions. After "is stored there already.":

> For `AddDevice`: the device id is there with another key or for another account; its key and its tokens stay. The same id with the same key and account is `Done`.

After "and moves neither.":

> The same holds for `RegisterStart` without `first` for an account that has no record: it is `Refused` 9.

The rest of `070:181`, on the lengths, stays. **The table of the frames stays** (`070:172` to `070:179`): `AddDevice` has `Refused` 7 there, and "Every request has one more answer: `Refused` 9" (`064:58`).

**The code on `main` still has the wait** where SCR-103 says budget: both refusals come before that wait. T22d7 builds the budget. Test 5 of SCR-103 names this answer too: "the `Refused` 9 for a recovery of an account without a record".

**SCR-064, the row of code 9** (`064:86`). As it stands: "`vault-auth` failed: its database, its random numbers, a damaged setup, a time that does not fit". As it should read, added: "; or a `RegisterStart` without `first` for an account without a record (SCR-070, decision 11), which an honest `vault-core` never sends". What `vault-core` makes of it stays: "our fault, `500`".

- *Why 9:* 4 would say that the request is malformed and 7 that something is stored, and neither is true. The case cannot come from an honest `vault-core`: no recovery key is stored without a record.
- *Cost:* code 9 has two meanings that `vault-core` cannot tell apart. For this question it need not (*worked out*): a `RegisterStart` stores nothing in either case, and the answer is `500` in both. But this one stays the answer however often it is asked, so **`vault-core` does not repeat a `RegisterStart` after code 9 without a bound.**
- *Cost:* `vault-auth` logs no line for it. A fault in `vault-core` that sends it shows as a `500` and leaves no trace in `vault-auth`. Only `vault-core`, which makes the `500`, could show it to an operator; T37 does not say that it does (searched, not read whole). Owed to T37e.
- **The limit itself is SCR-103's,** with `070:182`. Nothing is decided on it here.

**Code and tests** on `main` (pull request 218): `register_start` and `add_device` in `crates/vault-auth/src/answers.rs`; `a_further_device_is_added_once_and_never_changed` and `a_start_that_does_not_fit_the_account_is_refused_before_the_wait_and_the_password_function` in `answers/tests/enrolment.rs`.

**Contract file:** no change. The bytes of the frames stay.

## What is the CEO's

**Item A rests on a reading of his words.**

- **The CEO's words are: "yes allow the INV-11 exception for the four store calls"** (2026-12-29, quoted in `CLAUDE.md`). "Sweep leftover blobs" is how that file describes one of the four calls that the question named; the decisions log (`docs/company/decisions.md:95`) has "sweep leftover files".
- **The CTO's reading, not the CEO's words:** an upload that has expired and that nothing names is a leftover, its row and charge go with it, and saying that an account is damaged belongs to sweeping it.
- **Asked on 2026-12-30** about this reading, that the sweep, a call without a user, may also delete expired uploads that no submission names, with their charge, **the CEO answered, in his words: "not sure".** (Passed on by the CTO, who had the answer from him.) That is neither a yes nor a no. So the reading stands as the CTO's working reading, and the question stays open with the CEO. The question as passed on does not name *damaged*.
- **The question that goes back to him names both halves:**
  > A timer cleans each mailbox's files without its member. May it also do two things? (1) Delete uploads that have expired and that no message to be sent uses, and give their space back. If the server's clock is set ahead, it deletes every unsent upload at once, and the app must upload again; nothing checks the clock today. (2) Report that a mailbox is damaged. The server then learns, without the member, how many files it deleted, how many have a strange name, how many stored items have lost their file, and whether the used space is counted wrongly. It learns no size, no time, no id, and not which item.
- `CLAUDE.md` and INV-11 are not edited here, and their words are not widened.

**If he reads the words more narrowly,** this is what happens: the expiry moves to a call with a user:
1. `drop_expired` leaves the sweep and runs behind `MessageStore::account(auth)`, in a call of the member. Which one is not ruled.
2. The sweep deletes only files that no row names. An expired upload keeps its row, so it keeps its file.
3. *Cost:* the expired uploads of a member who stays away stay charged until the next such call, and a full quota stops incoming mail.

If he also finds *damaged* outside his words, the look at lost files and at the charge leaves the sweep as well. It would then need a home that he has allowed.

**What the fallback changes in this text** (it can be built once O3 is ruled):
- `038:367` goes back to its old words, and so does the part of `038:347` on uploads. In `061:405` "the sweep" becomes that call.
- If *damaged* stays, so do `038:358`, `038:365` and the part of `038:347` on damage.
- A create still refuses an upload that has expired.
- The call with a user runs the expiry before its own look at the quota, so that the room counts for it.

## Effects elsewhere

None of these files is changed here.

- **`plan/tasks/T32.md:321`:** "The one exception is the limit" becomes two, with `order_kill` (E1).
- **`plan/tasks/T32.md:477`, T32c4's own text:** `in_account_db` "is the ids that the store has for this account" gains `auth.db` (E3), and "`web_device`, an id or none" is a list in the code.
- **`plan/tasks/T47.md`, T47b, deliverable 4:** "it gives T32c4 the ids that the store has" gains `auth.db` through `FindDevice`, and the rule of E3. "The id of the web device" becomes a list there too, with the remembered browsers.
- **`plan/tasks/T20.md:815`, T20d1b:** its list of the sweep's answers has no *damaged*. "a wrong time can cost the edge a second sending and no mail" gains: and a member the unsent uploads.
- **T19a:** C1 and C2, with a test that a failed commit is `serverFail`.
- **T37e:** the two points on code 9 under F: no repeat without a bound, and where an operator sees it.
- **Three texts that promise more than C1 holds:** the documentation of `Handlers::handle` in `crates/inkfold-jmap/src/door.rs` ("`serverFail`, which says that the call changed nothing"), `T16.md:656` and `plan/status/T18a2.md:28`. The order that they ask for, the answer before the commit, stays right.
- **SCR-103** (accepted, pull request 224) comes first: item F adds to its wording of `070:181` and takes nothing back.
- **At acceptance:** the pointers in the status lines of SCR-038, 061, 064, 070 and 072 came with it. Owed, in the next pull request of the records: the row in `docs/company/decisions.md`, which for A names the CTO's reading and the CEO's answer, "not sure", and keeps A apart: a working reading, open with the CEO, not in force as his.

## Open, for the CTO

| # | Point | Recommendation |
|---|---|---|
| **O1** | **A comment line for the units in `spec/account.sql`** (D). Only the CTO places it, and it changes `contracts.lock` | **Ruled by the CTO on 2026-12-30: not now; it is placed with the next change of that file.** The line: `-- SCR-038 1: upload.expires, submission.hold_until, submission.created and submission.updated: whole seconds since 1970-01-01 00:00 UTC.` High confidence that nothing breaks without it |
| **O2** | **`serverFail` for an outcome that is not known** (C1) is ruled and departs from RFC 8620. SCR-060 goes another way for the same doubt: when the work panics or passes its deadline, the vault closes the connection without an answer, "because it cannot say whether anything changed" (`060:227`). The same line ends: "so no `500` tells it that nothing changed". So both agree on what a client may conclude, and differ only in answering or closing | **Ruled by the CTO on 2026-12-30: the ruling stands,** and C1 states the departure. The grounds of the recommendation: our clients are the only ones, and one rule for them is enough. RFC 8620 also has `serverPartialFail`, after which a client "MUST resynchronise", but it says "Some, but not all, expected changes", which is not true here, and its use is "strongly discouraged" (`rfc8620.txt:1183-1185`). Medium confidence. What would change it: a client that is not ours |
| **O3** | **Which call with a user would carry the expiry,** if the CEO reads A narrowly | **Stays open** (the CTO, 2026-12-30). Recommendation: rule it only then. *Judgment:* the member's next upload, because it needs the room; medium confidence |

## Not checked

- The author ran no test, build or measurement. The names of tests and what they hold were read; what the reviews measured is theirs.
- Pull request 213 was read in `sweep.rs`, `upload.rs`, parts of `doors.rs` and of the tests, and its review; the rest of it was not.
- SCR-005, 060, 064, 071, 096 and 103 were read in the parts that touch these items. That no accepted text names the unit of `submission.created` rests on a search of SCR-005, 038, 061 and 096.
- The CEO's answer on item A is written as the CTO passed it on; it has no row in `docs/company/decisions.md` yet.
