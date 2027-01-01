# SCR-006: storage and JMAP, part: shredding

Only the part on shredding is written. The parts on message origin, restore and a member's view of routes are not.

- Status: the part on shredding is **accepted by the CTO under the CEO's delegation, 2026-12-31, with the amendments at the end**, after the CTO's whole read and a Fable 5.2 check. Not reviewed by a human cryptographer; that review (B6.9) stays owed before real mail. The other parts are not written
- Date: 2026-12-30
- Author: card writer (Sonnet 5.6), for the CTO
- Spec sections changed: B5.5 ("Crypto-shredding"); through SCR-061, the sentence of B5.6 on `destroy`
- Protected parts touched: B0.9: the commit ordering (B5.5) and the cryptographic design (what shredding achieves, B6.9)
- Human review needed: B6.9 cryptographer ("split-PKESK storage and what shredding achieves"). The decisions log, 2026-12-30: the CEO's words "I dont want paid cryptographer's review. Fable should do it thoroughly."; the reading that a Fable 5.2 second pass is that review is the CTO's. `CLAUDE.md`: the review "stays owed before real mail".
- Sources: B0.8 D3; B5.5; SCR-038 (decisions 3, 4, 8 and "Later"); SCR-061, sections 1.5 and 3.4; the store on `origin/main`

## Summary
`EncryptedEmail/set` `destroy` deletes the row of a message, then its body file, and then tries to empty the log. The text says what that protects and where it does not reach.

## Changes

### Change 1: B5.5, crypto-shredding
- **Now** (`spec/SPEC.md:663`): "**Crypto-shredding.** Set `pkesk = NULL` and delete the blob in one transaction, then run `wal_checkpoint(TRUNCATE)`. `secure_delete=ON` clears freed pages. Backups are encrypted and kept at most 35 days, so shredding is complete after 35 days, and the UI MUST say so."
- **Proposed**:

  > **Crypto-shredding.** Destroying a message deletes its row, with its links and keywords, gives back its charge and logs the destroyed id, in one transaction. After the commit the body file is deleted, and then `wal_checkpoint(TRUNCATE)` is run. `secure_delete=ON` clears freed pages. A file that was not deleted is taken by the sweep. Three conditions hold.
  > 1. The checkpoint is tried at once, after the deletion of the files, and its failure does not fail the call.
  > 2. While it is owed, the account is not settled: **every read and write of that account answers busy while another reader holds the log**, deliveries from the edge included, and a repeat of a delivery is not answered "stored already".
  > 3. It is tried again at the next use of the account, and once by the close of an idle account; a new process checkpoints an account at its first use. **For an account that is never used again there is no bound, if the process ends before the checkpoint or the close of the idle account is blocked too.**
  >
  > What this protects: the message cannot be opened by someone who later holds the member's key and reads the vault's files or its backups, because the `pkesk` and the envelope are gone from them. It never reaches: blocks of the disk that are free and not overwritten; snapshots of a file system; the edge's deleted spool file, which held the same `pkesk`; a backup, or a copy under `/data/snapshots`, until it is removed after 35 days, which happens only once code removes old sets. The delivery id with its hour and the entry of the change log stay; neither has content. The UI MUST say that copies in backups last up to 35 days.

- **Why**: B5.5 asks for one transaction over a row and a file, which cannot be (AF-23). Keeping the row with `pkesk = NULL` leaves the envelope readable (*measured* in SCR-038, "Later"); D3 of B0.8 asks that the `pkesk` be deleted, and deleting the row does that. Under this text shredding and deleting differ only by the checkpoint (SCR-038, "Later"), and every `destroy` is both.
- **Invariants and tests**: INV-11 (another account's id is `notFound`); FR-20 is not met by this. The tests are those of card T16c3.

### Change 2: SCR-061, what `destroy` answers
- **Now**: line 24: "`destroy` waits for the ruling on shredding (SCR-038, "Later"), and until then each id is answered `forbidden`". Line 249: "| destroy | `notFound` → `forbidden` (every id, until shredding is ruled) |". Line 251, the paragraph "**Destroy waits.**". Line 253, the last sentence: "Which bytes the vault erases, and in what order, stays with the cryptographer (SCR-038, "Later")." In the text for B5.6 (line 636): "`EncryptedEmail/set` answers `forbidden` to each `destroy` until the order of shredding is decided."
- **Also**: line 64 (section 1.5): "so while `EncryptedEmail` answers `forbidden` to a destroy nothing changes for that id". Line 420 (section 7): "`EncryptedEmail/set` `destroy`, for now;" in the row `forbidden`. Line 627, ruling 13: "`forbidden` until shredding is ruled". Line 658, the tests of T19: "until shredding is ruled, `forbidden`" and "`destroy`: `forbidden` for an id of the account". Line 668, "What shredding erases, and so when `destroy` works.", under "What this does not decide". Line 207: "show the form for the time after shredding is ruled". Line 675, under "Conflicts found between texts": "Row kept with `NULL`, or row deleted".
- **Proposed**: line 64: the words from "so while" go. Line 420: the words "`EncryptedEmail/set` `destroy`, for now;" go. Line 627 gains "(ruled: SCR-006)". Line 658: the two `forbidden` clauses go, and "Once shredding is ruled:" goes. Line 668: the sentence goes. Line 207: the second sentence goes. Line 675: the last cell gains "(ruled: SCR-006, the row is deleted)". Line 24: "yes". Line 249: "| destroy | `notFound` |". The paragraph "Destroy waits" goes. The last sentence of line 253 becomes "B5.5 says which bytes the vault erases, and in what order." The sentence of B5.6 goes.
- **Why**: change 1.
- **Invariants and tests**: cards T16c3 and T19.

## What this does not change
- No line of a schema, so `contracts.lock` is untouched. No delivery id is removed (SCR-038, decision 8) and the change log is not trimmed (decision 4).
- Nothing destroys a message but the member's own `destroy`.

## Effects elsewhere
- SCR-038, "Later": answered by option B for `destroy`. Its two contradictions: the sentence on 35 days now names what it waits for; the difference between shredding and deleting is the checkpoint.
- Card T16c3 may be built on this working reading for test installs only. `destroy` on real mail stays behind the CEO's approval to carry real mail.
- Card T19: the map of `Forbidden` goes. The client: the text on 35 days.

## Open questions
1. **The bound for an account that is never used again.** *Observed* on `origin/main`: the start of the vault opens no account database and so checkpoints none (`crates/vault-core/src/start.rs:243-244`: "Step 7g for the account databases waits for a call that lists the accounts"). Pull request 273 (T32b2, merged) brought the code that opens each account database before anyone is served (`crates/inkfold-tenancy/src/upgrade.rs`); nothing outside the tests of `inkfold-tenancy` calls it yet, and it has no `wal_checkpoint`; whether its opening or closing empties a log was not measured. Recommendation (*judgment*): when that call is on `main`, decide whether the start checkpoints every account.
2. **A second mark that only retries and blocks nothing**, in place of condition 2. It leaves the old bytes longer. Recommendation (*judgment*): no, keep one rule for settling.
3. **Snapshots of the file system** are outside the vault's control. Recommendation (*judgment*): the operator's guide says so.

## Amendments at acceptance (2026-12-31)

Each replaces or adds to the sentence it names, and holds where the text above differs. They come from the Fable 5.2 check of 2026-12-31. The CTO takes all twelve.

1. **Change 1, "What this protects", replace the first sentence with:** "What this protects, once the checkpoint has succeeded: the message cannot be opened by someone who later holds the member's key and reads the account's database, its log and its blob folder as the file system gives them, because the `pkesk` and the envelope are gone from them. Until the checkpoint succeeds, the `pkesk` and the envelope can still be read from the database file or the log."
2. **Change 1, replace "a backup, or a copy under `/data/snapshots`, until it is removed after 35 days, which happens only once code removes old sets" and the last sentence ("The UI MUST say …") with:** "a backup, or a copy under `/data/snapshots`, that was made before the destroy: it holds the whole message until it is removed. The removal after 35 days is not called by the vault yet (T32b2). Until it is, there is no bound and the UI MUST NOT name 35 days; from then on the UI MUST say that copies in backups last up to 35 days." **And in change 2, for SCR-061 line 253, replace "The UI **must** say that copies in backups last up to 35 days (B5.5)." with:** "The UI says what B5.5 says about copies in backups."
3. **Condition 1, add:** "The attempt waits for readers as long as the connection's busy timeout, inside the member's call and with the account's writer held; so does every later attempt until one succeeds."
4. **Condition 2, add:** "A reader is any connection with an open read transaction on that account's database, in the vault or in another program, a backup or a copy of the database included. Only the account of the destroy is refused; no other account is slowed."
5. **Change 1, first sentence, replace "and logs the destroyed id" with:** "and writes one row with the destroyed id to the change log (`changelog`); nothing is written to a log of the program (INV-7)".
6. **Change 1, replace "A file that was not deleted is taken by the sweep." with:** "A file that was not deleted is taken by the sweep once it is an hour old. The vault sweeps at its start and then once a day, so a body file can stay that long; without the `pkesk` it cannot be opened."
7. **Change 1, add after the three conditions:** "If the commit fails in a way that leaves its outcome unknown, the call says so (SCR-105). If the commit did take effect, the file waits for the sweep and the checkpoint for the next use of the account."
8. **Change 1, replace "`secure_delete=ON` clears freed pages." with:** "`secure_delete=ON` clears freed pages, and it is a setting of each connection: every program that writes an account's database has it on, and the store refuses a connection without it."
9. **"Effects elsewhere", add:** "Open question 1 is decided before the CEO is asked to approve real mail: either the vault checkpoints every account before it serves, or the text for members and operators says that an account that is never used again keeps the destroyed bytes without bound."
10. **Change 1, the list of what it never reaches, add:** "the memory and the swap of the vault's host; copies on the member's own devices".
11. **Change 2, add:** "Line 253: 'What it will be' becomes 'What it is'. The UI document (SCR-061, the list at line 700, for 3.4) may now offer 'delete for good', with the text of change 1 on what stays and for how long."
12. **"Effects elsewhere", add to the line for card T19 and the client:** "`plan/tasks/T19.md:205`, `plan/tasks/T16.md:731` and the comment at `crates/inkfold-wire/src/jmap/email.rs:280` still say `forbidden`; each is corrected by its owner."
