# Second review: storage
Reviewer: Fable 5.2, fresh context. Date: 2026-12-28.
Read in full: the directive; ADR-001 to ADR-020 and `adr/README.md`; `spec/review/step-0-findings.md`; SPEC B0 to B3.3, B5.1 to B5.13, B10, B11.6, Appendices E and F. Consulted: `step-0-reviewer-report.md` (R-07, R-11, R-12, R-23, R-27) and `scr/README.md`. That file lists SCR 001 to 010; none of them is in the tree, so every "goes through `scr/NNN`" in a record was read as a promise, not as text.

## Summary
19 findings: 0 critical, 3 high, 14 medium, 2 low.
- **ST-01, ST-02 (high).** The storage bounds are names without numbers (staging, work per message, the per-account share), and the per-account 14-day promise ignores the caps that fill during an outage. On the records' own figures, demonstration 1 driven from one sender network is refused from about day 5.
- **ST-03 (high).** Accepted mail is now kept without limit, but the vault still forgets delivery ids after 30 days (B5.3, unchanged). A lost acknowledgement followed by a longer outage stores the message twice.
- **ST-04, ST-10 (medium).** Demonstration 2 stops being determined at a half-written commit record and again at the first acknowledgement. Outbound, a lost `OutStatus` has no defined recovery, so recorded successes survive on the edge but may never reach the sender.

## Findings

### ST-01 · High · ADR-019 point 3; ADR-008 point 6 and Consequences; ADR-006 Consequences
**Problem.** Point 3 is headed "Bounds, each with a test". It gives one number, for memory, by pointing at B1.3. The rest are names.
- "Staging: one global byte budget": no size, and no share per sender network, which AF-02 asked for. With the only figure on record (AF-02's example, 256 MiB), five slow sessions from one /24 (B5.1 allows five) at the 50 MiB size limit hold 250 MiB, and a message over 6 MiB for the other account cannot be staged.
- "Work per message: caps on signatures verified, DNS queries and recipients sealed": no numbers, and no reply for when a cap is hit.
- "Per account: a share of the spool": no number and no formula. ADR-008's "1 GiB per account" sizes the whole spool; it is not a cap. Nothing says the shares sum to no more than the spool, so whether several full accounts can fill it for everyone is not determined.
- ADR-008 point 6 lists the "relative caps" (per message, per sender network) and leaves out the per-account share and staging. Its T14 test "fills the spool to each cap" leaves them out too.
- Outbound: ADR-006 says "Limits on outbound message size and queue depth still need numbers (finding R-23)". ADR-018 gives none, so `edge-out`'s spool has no bound.
- No record names a test for any of these, or says what "within measured limits" in demonstration 5 measures.
- B1.3 still contains "the peak per message is about one message plus 1 MB", the sentence AF-02 found false, beside the 1.5 MB per session figure.

**Breaks.** Directive, Delivery: "Bound memory, storage, work per message and per-account consumption." Demonstration 5 can neither pass nor fail.
**Smallest fix.** In ADR-019 point 3 put a number, a reply code and a test id beside each bound: the memory figure quoted, not referenced; staging bytes, with a share per sender network; signatures, DNS queries and sealed recipients per message; the per-account share as a formula, with "the shares sum to at most the spool limit". Name demonstration 5's two measurements for the other account: time from end of `DATA` to `250`, and time to arrive in the mailbox, each against a stated baseline. Add the per-account share and staging to ADR-008 point 6 and its T14 test. Put outbound size and queue-depth numbers in ADR-018 point 5.
**Confidence.** High that the numbers are absent. The 256 MiB example is AF-02's, not a record's.

### ST-02 · High · ADR-016 point 4; ADR-019 point 3; ADR-008 point 6
**Problem.** ADR-016 point 4 states the promise per account: "the edge receives for an account until its reception horizon", the earliest of the snapshot's expiry, the KeyBundle's expiry, the TLS certificate's expiry and "the day the spool would fill". Three storage limits that stop reception sooner are not in the list. While the vault is away nothing drains, so each of them only fills.
1. The account's own share of the spool (ADR-019 point 3). Once it is full the account gets `452 4.2.2` for the rest of the outage, while its horizon still reads 14 days. An outside sender can do this to one account on purpose: a 50 MiB message pads to 64 MiB (B5.2), so sixteen of them, sent from two networks, fill a share of 1 GiB.
2. The "mailbox full" flag. An account flagged full in the last snapshot receives nothing for the whole outage.
3. The sender-network cap (ADR-008 point 6): "5% of the spool or 512 MiB, whichever is larger". On the pilot's 8 GiB spool the cap is 512 MiB. Two accounts at the published 200 messages a day, at ADR-008's 256 KiB per record, are 100 MiB a day. A load generator on one /24 is refused from about day 5. At the ceiling (250 GiB, cap 12.5 GiB, 12.2 GiB a day) it is refused after one day. Senders give up about five days later.

**Breaks.** Directive, AF-01: "Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials, plus measured traffic and storage limits." Demonstration 1 ("Receive through hour 336 at published load") fails as scripted unless the load comes from several networks. ADR-016 point 4 and ADR-019 point 3 cannot both be true for an account at its share.
**Smallest fix.** ADR-016 point 4: add to the list "the day the account's own share of the spool would fill at that account's measured rate; and now, if the account is flagged full". Add: "Mail from a sender network at its cap (ADR-008 point 6) is deferred whatever the horizon; `doctor` reports the largest network's part of the spool." In ADR-016 Consequences, state how many sender networks demonstration 1's load uses.
**Confidence.** High on 1 and 2. Medium on 3: the arithmetic uses the records' own figures, but how concentrated real senders are has not been measured.

### ST-03 · High · ADR-019 points 6 and 7; SPEC B5.3
**Problem.** Point 6: "the edge sends the same id again and the vault recognises it." B5.3 says the vault "deduplicates on `(delivery_id, account)` for 30 days", and no record changes that. Point 7 and ADR-008 point 2 now let a record stay in the spool without limit. Steps:
1. The vault commits a record. The vault host loses power before the `Ack` leaves.
2. The host stays off for 31 days. ADR-019's Consequences expect outages past 14 days.
3. It restarts and drops delivery ids older than 30 days.
4. The edge reconnects and sends the same id. The vault stores the message a second time. Up to four records can be in flight (B5.3).

Also not stated: the reply to a recognised id (it must be `Ack`, or the record never leaves the spool), and that the id is checked before quota (otherwise a message already stored, whose mailbox has since filled, is refused for ever).
**Breaks.** Demonstration 2: "A lost vault acknowledgment must create no duplicate mailbox entry."
**Smallest fix.** Add to point 6: "The vault keeps delivery ids with no age limit; the 30 days of B5.3 is removed through `scr/004`. A recognised id is answered with `Ack`, before any quota check, and stores nothing."
**Confidence.** High that the two texts conflict. The scenario needs an outage longer than 30 days that begins with a lost `Ack`, so it is rare and touches at most four messages. By the letter of the scale this is critical; I rate it high for that reason.

### ST-04 · Medium · ADR-019 points 4 and 7
**Problem.** Point 4 replaces the settled write order of B5.3 ("write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory") with "writes every recipient's sealed record, syncs them, then writes and syncs one commit record". Four boundaries are left open.
1. A half-written commit record. "Before the commit record exists nothing is deliverable" does not say when a partial record "exists". If a restart accepts a partial record that lists only the first recipient, that recipient is delivered, the second record is removed as a "piece", and the sender, who had no `250`, retries. The first recipient gets two copies.
2. Directory sync. "Syncs them" drops B5.3's directory sync. A power cut after `250` can then lose the directory entry of a sealed record, or of the commit record itself, although the file contents were synced.
3. After the first `Ack`. The edge removes recipient A's record. The commit record still lists A and B. Nothing says when the commit record is removed, or how a restart reads "listed but absent": as delivered, or as lost. Read as delivered, a file lost to a disk fault is dropped in silence. If the commit record is removed too early, B's record becomes a "piece", and "a restart removes the pieces".
4. Between the commit sync and `250`. The edge crashes. Both recipients are delivered. The sender saw no `250`, retries, and both get a second copy. This is ordinary SMTP (RFC 5321 section 4.2.5), but no record says it is the accepted outcome, or defines "accepted message" (commit record durable, or `250` sent) for demonstration 1's count.

The record also does not say that point 4 changes the B5.3 write order. Its Consequences name only the sealed layout as the settled part that is reopened.
**Breaks.** Demonstration 2 ("An acknowledged message must recover both recipients") is not determined at boundary 3 and depends on the reading at 1 and 2. B0.9 (the spool write order) is changed without being named.
**Smallest fix.** Point 4: "Each sealed record and the commit record is written under a temporary name, synced, renamed, and its directory synced. The commit record carries a hash; one that fails it does not exist. The commit record is removed only after every record it lists has left the spool. Each departure is recorded durably first, so a listed record that is absent without that mark is reported as lost and never assumed delivered. A message counts as accepted once its commit record is durable; a crash before `250` can therefore deliver a message that the sender then sends again." Consequences: "Point 4 replaces the write order of B5.3 (settled, B0.9) through `scr/004`."
**Confidence.** High that the text is silent on 1 to 3. Medium on severity: a careful engineer would add 1 and 2 unasked, and 3 has two defensible readings.

### ST-05 · Medium · ADR-019 points 7 and 8; ADR-015 point 7
**Problem.**
1. Point 7: a record leaves "in two ways only: the vault acknowledges that it is durably stored, or delivery fails for good and a failure notice is produced." Point 8: "No notice is sent to a null return path." ADR-015 point 7: after a TPM loss "a failure notice cannot be sent for those". In both cases a record whose delivery fails for good has neither exit. One engineer keeps it for ever; another deletes it in silence.
2. "Fails for good" has one example, "the account was deleted". Not decided: a suspended account, a mailbox that stays full, a record whose hash fails on the edge's disk. No `Nack` code is defined to carry the verdict, though AF-11 asked for distinct codes. If a full mailbox ever counts, an outside sender with a forged return path can make the edge send notices to a third party. B5.1 refuses unknown addresses "never after `DATA`, which avoids backscatter"; point 8 sets no limit on notices.
3. "Sealed to an edge key" names no key, no process and no lifetime. If an engineer picks the weekly submission key, which `edge-keyd` already opens for `edge-out`, it is destroyed after 21 days (ADR-006 point 3), while a record may stay longer.
4. Only the return path is kept. A notice in RFC 3464 form must name the failed recipient, and the edge keeps only the account id. The address is inside the envelope sealed to the member.

**Breaks.** Directive, Delivery: "Preserve protected return-path data for required failure notifications and suppress notifications to a null return path." ADR-019 point 7 against its own point 8 and against ADR-015 point 7.
**Smallest fix.** Point 7: "…or delivery fails for good. A failure notice is then sent, unless the return path is null or can no longer be opened (ADR-015 point 7). Either way the removal is written to the edge audit chain." Point 8: list the conditions that are "for good" and the `Nack` code of each, saying yes or no for a suspended account; add "never because of age and never because a mailbox is full"; name the key ("a return-path key in `edge-keyd`, kept while any spooled record is sealed to it"); keep the `RCPT` address beside the return path; give notices a daily cap, as ADR-016 point 5 does for operator notices.
**Confidence.** High on 1 and 2. Medium on 3 (an engineer may well choose a long-lived key) and on 4 (the fixed template may be meant to omit the recipient).

### ST-06 · Medium · ADR-019 point 3; ADR-016 point 1; ADR-013 point 8
**Problem.** The per-account checks are made "at `RCPT`", where two things are not known.
1. Whether the mailbox is full now. The flag comes from the snapshot, sent "once a day". A mailbox that fills at 09:00 goes on being accepted until the next snapshot, and one that is emptied stays refused as long. No record lets the vault send the change at once, or lets the edge set the flag when the vault refuses a record as over quota.
2. How large the message is. A session that passes the share check with one byte left can then add 64 MiB. If every session does so at once (22 in the pilot, 300 at the ceiling) the overshoot is up to 1.4 GiB or 19 GiB. Nothing says whether bytes in flight count against the share, or what the edge answers at the end of `DATA` when a two-recipient message would take one recipient over its share. One reply covers both recipients.

Also:
- ADR-016 says "each account's quota state"; ADR-019 says "a 'mailbox full' flag". A flag and a byte count are different wire fields. Only a byte count lets the edge stop at the mailbox's free space during an outage.
- ADR-013 point 8 lists the snapshot's contents without quota state, pins or KeyBundles. ADR-016 point 1 includes all three.
- R-12's point that padding stores up to four times the bytes sent is not answered. No record says whether the share and the quota count padded bytes. ADR-019 claims to resolve R-12.

**Breaks.** Directive, Delivery: "Bound … per-account consumption." Demonstration 5: how long the full mailbox goes on being accepted is not determined.
**Smallest fix.** ADR-019 point 3: "The edge also sets the flag when the vault refuses a record as over quota, and clears it on the next snapshot or `Ack` for that account. The share counts sealed, padded bytes, including records being written. A message that would take a recipient over its share at commit is refused whole with `452 4.2.2`." ADR-016 point 1: say "a full flag" or "free bytes", one of them. Make the list in ADR-013 point 8 the same as ADR-016 point 1.
**Confidence.** High on 1 and on the two lists. Medium on 2: the overshoot is bounded by the session limit, and the record may accept that.

### ST-07 · Medium · ADR-019 point 1 (INV-1)
**Problem.** The new reading of INV-1, "ciphertext whose key exists only in memory is not plaintext at rest", rests the whole invariant on the per-message key. The record does not pin that key down.
1. No process is named. B3.1 gives `edge-smtpd` no writable path and denies it `O_CREAT`; `edge-spool` is the only writer under the spool. If the key is held or copied in the process that writes the file, it sits where B10.1 requires no `mlock` and where INV-1's enforcement (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, the seccomp rules in `edge-smtpd`) does not reach.
2. INV-1's test is "a canary marker in 1,000 messages, then a search of every disk". With staging, a key that reaches disk beside the staged ciphertext is plaintext at rest in effect, and the canary search still passes.

**Breaks.** INV-1 as point 1 re-reads it: the new reading has no enforcement and no test that can fail.
**Smallest fix.** Add to point 1: "`edge-smtpd` makes and holds the key, in locked memory, and never sends it to another process. It passes only ciphertext to `edge-spool`, which writes the staging files. Tests: the INV-1 scan also searches every disk, journal and core path for each staging key used in the run; and a kill during `DATA` leaves staged files that are gone after the restart."
**Confidence.** High that the process and the test are missing. Medium on impact: the obvious build puts the key in `edge-smtpd`. Swap and core dumps are covered by the existing INV-1 rules if it does.

### ST-08 · Medium · ADR-019 points 1, 3 and 4
**Problem.** What happens to staged bytes is defined only for a crash.
1. Budget used up: "the edge stops reading and answers `452`." During `DATA` a server cannot do both. A sender that is still transmitting reads no reply until it has sent the final dot, and if the edge stops reading, the sender never gets there. The session hangs until a timeout while its staged bytes keep the budget used. The engineer has to choose between reading and discarding to the end of data and then answering `452`, or closing with `421`. The record does not choose.
2. Removal. Staged bytes are deleted "at start"; uncommitted sealed records by "a restart". Nothing says they are removed when a message is rejected after `DATA`, when a session drops, when sealing fails, or after the commit. Read as written they stay, and count against the budgets, until the next restart.
3. "At start" of what. The edge is six processes. If `edge-smtpd` alone restarts, nothing starts on the side that owns the files. If `edge-spool` alone restarts and deletes staging, it deletes the files of live sessions.

**Breaks.** Directive, Delivery: "Bound … storage". Demonstration 2: "A definitive rejection must leave no delivery work" holds for deliverable work (point 5) but not for the files left behind.
**Smallest fix.** Point 3: "When the staging budget is used up, the edge stages no more of that message, reads and discards to the end of data (for `BDAT`, to the end of the chunk) and answers `452 4.3.1`." Point 1: "Staged bytes are deleted as soon as the message is committed, rejected or abandoned, and by `edge-spool` whenever it or `edge-smtpd` starts. A session whose staging was deleted answers `451`." Point 4: "the pieces are removed at once on any failure before the commit, and at restart".
**Confidence.** High.

### ST-09 · Medium · ADR-008 points 3 and 5; ADR-019 point 1; ADR-001 point 6; ADR-018 point 6
**Problem.** No record says what the edge's disks are.
1. Which storage survives re-provisioning. ADR-001 point 6 promises it for the pin store's volume only: "Re-provisioning replaces the OS image and never that volume." ADR-008 point 3 gives the spool "its own filesystem", to protect the system disk, and does not say it is kept. The image is re-provisioned monthly (B5.12). If that runs on schedule, a 14-day outage contains one nearly half the time. If the spool is not kept, every accepted message is lost.
2. The limit against the volume. `init` only "warns if the volume is smaller than the limit", and the limit may be set up to "the size of the volume". Staging is on the same filesystem (ADR-019 point 1) with a budget of its own. So are the commit records and, for all the records say, `edge-out`'s spool. The filesystem can therefore fill before the limit is reached. `doctor`'s days of cover, the reception horizon and the 70% and 90% alerts are all computed from the limit and would then be wrong. What the edge answers when a write fails for lack of space is not said.
3. A full spool and `edge-out`. ADR-018 point 6 has `edge-out` write "before acting". If its spool shares the filesystem, a full inbound spool stops outbound mail, and an unbounded outbound queue (ST-01) can stop inbound.

**Breaks.** Directive, Delivery: "Retain accepted messages through recovery and backlog clearance"; "Bound … storage".
**Smallest fix.** ADR-008 point 3: "The spool filesystem holds the inbound spool, staging and `edge-out`'s spool. It is persistent: re-provisioning never replaces it. It is not the filesystem of the pin store (ADR-001 point 6), so a full spool cannot block a snapshot or a pin change. `init` refuses a limit above the volume size less the staging budget, the outbound cap and a fixed reserve. A write that fails for lack of space before the commit is answered `452 4.3.1`."
**Confidence.** High that the texts do not say. Medium on 1: "its own filesystem" may be meant as persistent.

### ST-10 · Medium · ADR-018 points 3 and 6; ADR-006 point 8
**Problem.**
1. Two rules for one event. ADR-006 point 8: the edge "keeps the ids of the submissions it has finished … and drops a repeat." ADR-018 point 6 keeps "the ids of submissions it has accepted", and point 3 check 7 refuses a seen id "with a code that says which check failed, and written to the edge audit chain". Finished or accepted; dropped or refused.
2. A lost `OutStatus`. `edge-out` serves all three recipients of submission X, records it, and sends `OutStatus`. The link drops before the vault stores it. B5.4 says "The vault is authoritative until `OutStatus` arrives", so the vault sends `Submit` X again. The edge refuses it as seen. The vault now holds a refusal for a message that was delivered. If it marks X `failed`, the client "offers to send again" (ADR-006 point 4) and all three recipients get a second copy. No record makes the vault acknowledge `OutStatus`, or makes the edge answer a repeat with the recorded outcome, or says how long outcomes are kept.
3. "Writes … before acting on them … the outcome for each recipient" cannot be done: an outcome exists only after the act. And "does not send again to a recipient already served" claims more than can be kept. A crash between the remote server's `250` and the write sends again. The directive's own words are "recorded successes".
4. The text says "writes", not "syncs". ADR-019 point 4 says both.

**Breaks.** Directive, Identity: "preserve submission deduplication and per-recipient progress across restarts." Demonstration 5: the successes survive on the edge, but the records do not get them back to the sender.
**Smallest fix.** ADR-018 point 6: "…writes and syncs the id of each submission before sending anything, and each recipient's outcome as soon as the remote server gives it and before the next recipient. After a restart it does not send again to a recipient whose success is recorded. A `Submit` for a recorded id is not a failure: the edge sends nothing and answers with the recorded `OutStatus`, or with 'in progress'. It repeats `OutStatus` until the vault acknowledges it, and keeps outcomes as long as the id." Point 3 check 7: "`submission_id` is new, or is answered from the record (point 6)". ADR-006 point 8: "accepted", not "finished"; "answers a repeat from its record", not "drops".
**Confidence.** High on 1, 3 and 4. Medium on 2: what the vault does with a refused repeat is written nowhere, so the duplicate is one plausible reading.

### ST-11 · Medium · ADR-019 point 9; ADR-018 point 6; ADR-015 point 7; ADR-006 Consequences
**Problem.** "One encrypted spool volume" (ADR-019) and "its encrypted spool" (ADR-018) do not say what is encrypted beyond the sealed records, or under which key. The two readings lead to different losses.
- If the volume or its files are encrypted under a key in the TPM-sealed key file, ADR-015 point 7 is false. After a TPM loss the spool cannot be read, and "Mail already accepted survives a re-key" fails.
- If only the sealing protects it, the commit records, `edge-out`'s list of submission ids and "the outcome for each recipient" (recipient addresses with results) are on disk in clear, on storage that B3.1 labels "(ciphertext)".
- For `edge-out` the choice also decides what a hardware replacement loses. ADR-006 says that when the key file is lost "queued mail fails and is resubmitted", and that "the failure status must list the outcome per recipient so the user can choose". If the outcomes were encrypted under the lost key, that list cannot be made, and every recipient already served gets a second copy. ADR-015 point 7 says "only the protected return path" is lost.

**Breaks.** ADR-015 point 7 against one reading of ADR-019 point 9. ADR-006 Consequences against one reading of ADR-018 point 6.
**Smallest fix.** ADR-019 point 9: "'Encrypted' means that every message on the volume is sealed to its recipient. The volume itself is not encrypted under an edge key, so it can be read after a TPM loss." ADR-018 point 6: name the key that encrypts the ids and outcomes, and say whether it is in the TPM-sealed file. ADR-015 point 7: add what a TPM loss does to submissions in progress.
**Confidence.** Medium. The texts allow both readings and I cannot tell which is meant.

### ST-12 · Medium · ADR-019 point 9; ADR-020 point 4
**Problem.** The rule for primary mail is two sentences, and it cannot be built or tested from them.
- "Independent" is not defined. A second disk on the same host would satisfy the word.
- The records are "written", not synced or confirmed. "Unavailable" has no timeout.
- Nothing selects the class. No setting in the owner-signed configuration says "primary", so nothing makes an edge with one volume answer `451`. The pilot behaviour is the only one an install can have.
- Deletion and repair. After an `Ack` the record must leave both stores. What a restart does with a record found in one store only is not said.
- Recovery. How a new edge reads the second store is not said. The return paths in it cannot be opened, because the key went with the volume (ADR-015 point 6). ADR-015 point 7 says so for a TPM loss; this point does not.
- `edge-out`'s ids and outcomes (ADR-018 point 6) are "recoverable delivery state" too and are not mentioned.
- No test. ADR-020 point 4 requires "proof of recovery after the loss of the edge volume" and cites this point, which defines none. "The commit path of point 4 leaves the place for it" cannot be checked.

**Breaks.** Directive, Durability: "Persist the encrypted payload and recoverable delivery state in independent storage before acknowledgment. If redundancy is unavailable, temporarily defer new mail." Release table, Primary mail: "prove recovery after loss of the edge volume."
**Smallest fix.** Point 9: "The owner-signed configuration carries `durability`, either `pilot` or `primary`. Under `primary` the edge answers `250` only after the second store has confirmed that the sealed records and the commit record are synced; with no confirmation within N seconds it answers `451`. The second store shares no disk, host or provider account with the edge volume. A record leaves the second store after it leaves the first. At start, a record found in one store only is copied or delivered, never dropped. Failure notices cannot be sent for records recovered from the second store. Test: stop the second store and see `451`; destroy the edge volume after `250` with the vault away, start a new edge, and see both recipients of every acknowledged message delivered once." Say whether `edge-out`'s state goes to the second store.
**Confidence.** High that these are missing. Medium severity because the record says this is not built for the pilot.

### ST-13 · Medium · ADR-019 point 7; ADR-007 point 8
**Problem.** A record leaves the spool when "the vault acknowledges that it is durably stored". On the vault that is one synced commit on one host (B5.5). Steps:
1. Mail is delivered and acknowledged through the day. The edge deletes its copies.
2. The vault's disk fails before the nightly backup.
3. The vault is restored from the last backup (ADR-007).

Every message acknowledged since that backup is gone from both sides. ADR-007 point 8 makes the restored vault apply revocations and retired addresses again. No record mentions the mail, and nothing reports which messages are missing. Demonstration 4 restores an old backup on purpose and will show this.
**Breaks.** Directive, opening: "keep accepted mail safe". Delivery: "Retain accepted messages through recovery and backlog clearance." No record states the loss, so nobody has accepted it.
**Smallest fix.** State it. ADR-019 point 7: "'Durably stored' means committed and synced on the vault's own storage. Mail the vault acknowledged after its last backup is lost if the vault is restored from that backup. The restore reports the span of time affected (ADR-007 point 8)." Whether that is acceptable for the pilot is the CEO's decision, as the single spool volume was.
**Confidence.** High that the loss exists and is unstated. Medium on severity: it is the ordinary gap between backups, but the directive accepts only one named storage risk.

### ST-14 · Medium · ADR-016 points 3 and 9
**Problem.** "The edge verifies a snapshot, writes it to its persistent volume and answers with a signed acknowledgement". "Writes" requires neither a sync before the acknowledgement nor an atomic replacement of the old snapshot. Steps:
1. The edge overwrites yesterday's snapshot in place.
2. Power fails during the write. The vault goes away before the edge is back.
3. The edge restarts (point 9: "resumes from the snapshot on its volume"), finds no valid snapshot, and answers `451` for every address until the vault returns.

If the acknowledgement is sent before the sync, the vault also believes a version is installed that is not.
**Breaks.** Directive, AF-01: "Install and acknowledge a signed, receive-only routing snapshot daily". AF-06: "The edge must restart without the vault."
**Smallest fix.** Point 3: "…writes it under a new name, syncs it, makes it current by an atomic rename, syncs the directory, and only then acknowledges. The previous snapshot is removed after that."
**Confidence.** High that the wording allows it. The failure needs a power cut inside a short window.

### ST-15 · Medium · ADR-019 points 5 and 10; SPEC B5.3
**Problem.** The records bound what a full account can hold on the edge. None bounds what its undeliverable records do to delivery. B5.3 has "at most 4 frames in flight" and "backoff from 5 s, doubling to 10 minutes". Point 10 turns one record into many frames and restates neither. Not decided:
- whether the limit of four counts records or chunks;
- whether a `Nack` delays that record, that account or the whole connection;
- whether the vault refuses an over-quota record at the header frame or after the body.

If it refuses after the body, each retry of a 64 MiB record for a full mailbox sends 64 MiB over the home link again, up to every 10 minutes, for as long as the mailbox stays full. The other account's records wait behind them.
**Breaks.** Demonstration 5: "Confirm the other account still receives mail within measured limits."
**Smallest fix.** Point 10: "The vault accepts or refuses a record at its header frame, before any body chunk. A refusal delays only that account's records. At most 4 records are in flight, and at most one of them for any one account."
**Confidence.** Medium. The spec's backoff may be meant per record; the text does not say.

### ST-16 · Medium · ADR-008 points 1, 5 and 6
**Problem.** Point 6: "A message that can never fit gets a permanent `552 5.3.4`". Fit in what, and decided when, is not said. A 20 MB message pads to 64 MiB for each recipient, so the 512 MiB cap admits eight; B5.1 advertises 100. One engineer answers `552` at the end of `DATA` to the whole message, and all nine recipients of a nine-recipient message lose it for good. Another follows the resolution in AF-19, which this point cites: use the declared `SIZE` to refuse the ninth recipient at `RCPT` with `452 4.5.3`, so that the sender delivers the rest in a second transaction. The same question arises for a message larger than what is left of a recipient's share or a sender network's cap, which may fit later.
Wording: point 1 says the limit is "never less than 8 GiB"; point 5 lets it be set down to 4 GiB.
**Breaks.** AF-19 and R-27, which this point says it resolves.
**Smallest fix.** Point 6: "The edge uses the declared `SIZE` to refuse at `RCPT`, with `452 4.5.3`, each recipient beyond the number that fits in 512 MiB at that size. `552 5.3.4` is given only when the sealed record for a single recipient exceeds a cap that does not change: the per-message cap, the per-account share or the sender-network floor." Point 1: "the default is never less than 8 GiB".
**Confidence.** High that both builds satisfy the text.

### ST-17 · Medium · ADR-006 point 3; ADR-015 points 1 and 3
**Problem.** The TPM-sealed key file is not written once. ADR-006 adds a submission key every week and "destroys" one at 21 days. No record says how the file is replaced. If it is rewritten in place and power fails during the write, the file does not unseal. By ADR-015 point 3 the edge then "answers nothing on port 25", and the only recovery is a full re-key: an owner's signature and a DNS change (ADR-015 point 6).
A second point, with lower confidence. "Destroys" removes a key from the current file. The previous file's blocks stay on the disk until they are overwritten, and the TPM will still unseal an old copy. A key that ADR-006 counts as destroyed may then be recoverable by someone who later controls the running host and can read its raw disk.
**Breaks.** ADR-015 point 3 (no fallback, so the key file must never be left half-written). ADR-006 point 3: "and then destroys it".
**Smallest fix.** ADR-015 point 1: "The key file is replaced only by writing a new file, syncing it and renaming it over the old one." ADR-006 point 3: say what "destroys" guarantees on disk, or say that it holds only against a later reader of memory.
**Confidence.** High on the rewrite. Low on the second point: it depends on the seal design that `spec/crypto.md` is to fix.

### ST-18 · Low · ADR-013 Consequences; ADR-018 point 3
**Problem.** Two stores on the edge's persistent volume have no cap. The holder table: ADR-013 says "the limit on aliases must count deleted ones or be paired with a cap on records" and decides neither. The edge audit chain: ADR-018 point 3 writes an entry for every refused submission, and nothing limits how many `Submit` frames the vault sends (R-23). The snapshot and the pin store share that volume.
**Breaks.** Directive, Delivery: "Bound … storage", by the letter. Filling the volume this way needs control of the vault host.
**Smallest fix.** ADR-013: pick one, for example "deleted aliases count toward the 5,000". ADR-018 point 3: "at most N refusal entries per account per hour; further refusals are counted in one entry."
**Confidence.** Medium.

### ST-19 · Low · ADR-019 points 3 and 10
**Problem.** Point 3 gives the staging reply as `452` with no enhanced status code; the spool's is `452 4.3.1` and the account's is `452 4.2.2`. Point 10 caps body chunks at 256 KiB but not the header frame. AF-03 asked for 1 MiB on any frame, and the envelope and `pkesk` that travel in the header have no cap until AF-32 is fixed.
**Breaks.** Nothing in the directive. AF-03, which the point says it resolves, is resolved in part.
**Smallest fix.** Point 3: "`452 4.3.1`". Point 10: "no frame is larger than 1 MiB".
**Confidence.** High.

## Directive coverage

| Directive sentence (shortened) | Record and point | Covered? | Note |
|---|---|---|---|
| Delivery: stream into private encrypted staging | ADR-019 points 1, 2 | Fully in intent | Key holder, test and clean-up missing: ST-07, ST-08 |
| Delivery: bound memory | ADR-019 point 3, by B1.3 | Partly | A number exists; B1.3 still contradicts itself: ST-01 |
| Delivery: bound storage | ADR-019 point 3; ADR-008 points 1, 5, 6 | Partly | Spool sized; staging and outbound have no number: ST-01, ST-09, ST-18 |
| Delivery: bound work per message | ADR-019 point 3 | Partly | Caps named, no numbers: ST-01. Retry work unbounded: ST-15 |
| Delivery: bound per-account consumption | ADR-019 point 3; ADR-016 point 1 | Partly | Share has no number; flag is a day old: ST-01, ST-06 |
| Delivery: one durable commit covering all accepted recipients before final success | ADR-019 point 4 | Fully as a rule | Less precise than the B5.3 text it replaces: ST-04 |
| Delivery: workers consume only committed work | ADR-019 point 5 | Fully | One sentence; tested by demonstration 2 |
| Delivery: retain accepted messages through recovery and backlog clearance | ADR-019 point 7; ADR-015 point 7; ADR-016 point 8 | Partly | Re-provisioning (ST-09), vault restore (ST-13) and the exits (ST-05) are open |
| Delivery: day 14 never triggers automatic deletion | ADR-019 point 7; ADR-008 point 2 | Fully | The one age limit left that matters is the vault's 30-day id window: ST-03 |
| Delivery: preserve protected return-path data for required failure notifications | ADR-019 point 8; ADR-015 point 7 | Partly | Key unnamed; lost with the TPM (stated); recipient not kept: ST-05 |
| Delivery: suppress notifications to a null return path | ADR-019 point 8 | Fully | Conflicts with "two ways only" in point 7: ST-05 |
| Durability: one encrypted spool volume, pilot only | ADR-019 point 9; ADR-008 Consequences; ADR-020 point 3 | Fully | "Encrypted" undefined (ST-11); nothing enforces "pilot only" (ST-12) |
| Durability: primary mail survives loss of the edge volume, vault offline | ADR-019 point 9 | Partly | A rule with no definition, switch or test: ST-12 |
| Durability: persist payload and recoverable delivery state in independent storage before acknowledgment | ADR-019 point 9 | Partly | "Written", not synced; outbound state left out: ST-12 |
| Durability: if redundancy is unavailable, defer new mail | ADR-019 point 9 (`451`) | Fully as a rule | No timeout, no test: ST-12 |
| Durability: accept the extra storage cost and write latency | ADR-008 Consequences; ADR-019 Consequences | Fully | Storage doubled; latency left to pilot measurement |
| Identity: enforce outbound quotas at the edge | ADR-018 point 5 | Fully | Counters on the persistent volume. Size and queue depth have no number: ST-01 |
| Identity: preserve submission deduplication across restarts | ADR-018 point 6; ADR-006 point 8 | Partly | The two records differ; lost `OutStatus` undefined: ST-10 |
| Identity: preserve per-recipient progress across restarts | ADR-018 point 6 | Partly | "Writes", not "syncs"; unrecorded success re-sent: ST-10 |
| Outage: never redirect queued mail to a new owner | ADR-016 point 8; ADR-013 point 10 | Fully | The spooled record names its account and is sealed to it |
| AF-01: qualify the guarantee against measured traffic and storage limits | ADR-016 point 4; ADR-008 point 4 | Partly | Per-account and per-network caps left out: ST-02 |
| AF-01: install and acknowledge a snapshot daily (storage side) | ADR-016 point 3 | Partly | No sync or atomic replace before the acknowledgement: ST-14 |
| AF-06: the edge must restart without the vault (storage side) | ADR-016 point 9; ADR-015 point 1 | Fully | Key file replacement unstated: ST-17 |
| AF-06: test recovery after hardware replacement | ADR-015 point 7 and Consequences | Fully for inbound | Outbound state after a TPM loss unstated: ST-11 |
| Release, Primary mail: prove recovery after loss of the edge volume | ADR-020 point 4; ADR-019 point 9 | Partly | Required, but no test is defined: ST-12 |

## Demonstration walk-through

### Demonstration 2: a two-recipient write (A and B) interrupted at every commit boundary

| # | Interrupted at | On the edge's disk | The sender sees | After restart | Determined? |
|---|---|---|---|---|---|
| 1 | Refusal at `RCPT` | Nothing | The refusal | Nothing | Yes (ADR-019 point 3) |
| 2 | Crash during `DATA` | Staged ciphertext; its key is gone | Connection lost; retries | Staged bytes deleted at start | Yes (point 1) |
| 3 | Rejection after `DATA` | Staged bytes; no commit record | A 5xx reply | Nothing deliverable (points 4, 5) | Yes for delivery work. When the staged bytes go is not said (ST-08) |
| 4 | Crash while sealing: A's record synced, B's not | Staged bytes, A's record | Connection lost; retries | Pieces removed; the retry delivers once to each | Yes (point 4). This is AF-10, fixed |
| 5 | Crash after both records are synced, before the commit record | Both records | As 4 | As 4 | Yes |
| 6 | Crash while the commit record is being written | A partial commit record | Connection lost; retries | Depends on whether a partial record "exists" | **No. The records first run out here** (ST-04.1) |
| 7 | Crash after the commit record is synced, before `250` | Both records and the commit record | Connection lost; retries | Both delivered; the retry delivers both again | Yes for the edge. The duplicate is not stated as accepted (ST-04.4) |
| 8 | After `250`, before or during delivery of A | As 7 | `250` | A is sent again under the same id | Yes (points 5, 6) |
| 9 | The vault committed A; the `Ack` is lost | As 7 | Nothing more | The edge sends the same id; the vault "recognises it" | Yes within the id's life. The life and the reply are not stated (ST-03) |
| 10 | The `Ack` for A is processed and A's record removed; then a crash | B's record; a commit record that lists A and B | Nothing more | Depends on how "listed but absent" is read and whether the commit record remains | **No. The records run out again here** (ST-04.3) |
| 11 | The vault refuses B (mailbox full) | B's record | Nothing more | B stays, with no age limit (point 7) | The stay, yes. The exit "fails for good" is undefined (ST-05) |
| 12 | Both acknowledged | Records removed; the commit record's removal is not stated | Nothing more | Harmless under any reading | Yes |

One case follows from point 4 without being written: if B's key fails the check at sealing time, there is no commit and the whole message gets a temporary refusal.

Result against the directive's three assertions. "A definitive rejection must leave no delivery work": holds (rows 1 and 3). "An acknowledged message must recover both recipients": holds through row 9, undetermined at row 10. "A lost vault acknowledgment must create no duplicate mailbox entry": holds for 30 days, then fails (ST-03).

### Demonstration 5, first half: one full mailbox, slow large messages, the other account still receives
1. A's mailbox reaches its quota on the vault. The vault refuses A's records. The refusal code is not defined (ST-05).
2. The edge learns that A is full only from the next daily snapshot (ADR-016 point 1). Until then it accepts mail for A at `RCPT`, stages, seals, commits and answers `250`. The records stay in the spool, counted against A's share. **The records run out here:** the share has no number (ST-01) and bytes in flight are not counted (ST-06).
3. Slow, large messages each hold a session and staging bytes. The staging budget has no number and no share per sender network (ST-01). What the edge does when the budget is used up cannot be built as written (ST-08).
4. B's mail passes the checks at `RCPT`, needs staging and spool space, and is committed. Its delivery to the vault shares the link with A's refused records. Whether those delay it is not said (ST-15).
5. "Within measured limits": no record names a measurement (ST-01).

### Demonstration 5, second half: restart during partial outbound delivery
1. The vault sends `Submit` X for three recipients. `edge-out` makes its seven checks and writes the id (ADR-018 points 3, 6).
2. Recipient 1's server answers `250`. `edge-out` writes the outcome. A restart here resumes with recipients 2 and 3 only. Recorded successes survive: determined.
3. A crash between recipient 2's `250` and the write sends to recipient 2 again. The record's text says otherwise (ST-10.3).
4. After the restart the vault, still "authoritative until `OutStatus` arrives" (B5.4), may send `Submit` X again. The edge refuses it as seen. **The records run out here:** what the vault does next, and how a lost `OutStatus` is repaired, is not said (ST-10.2).
5. If the restart is a hardware replacement, the submission keys are gone and X fails with `key-expired`. Whether the per-recipient outcomes can still be read is not said (ST-11).

### Demonstration 1, storage side
1. The vault disconnects just before the refresh. The edge holds a snapshot about 24 hours old, valid for 15 more days, on its persistent volume (ADR-016 point 3).
2. Mail is staged, sealed and committed. Nothing drains. At the pilot's load the spool reaches about 1.4 GiB of 8 GiB by hour 336; at the ceiling, 171 GiB of 250 GiB (ADR-008). The whole spool does not fill. The per-account share (no number) and the sender-network cap (512 MiB in the pilot) do: **a load from one /24 is refused from about day 5** (ST-02).
3. Day-three reboot. Keys come from the TPM (ADR-015 point 1), the snapshot from the volume (ADR-016 point 9). Staged bytes are deleted and uncommitted pieces removed (ADR-019 points 1, 4). Committed records are intact. Determined.
4. Reconnect. The edge reconciles first (ADR-016 point 8), then drains while new mail arrives. Records beyond a mailbox's free space are refused and stay (ST-06).
5. "Account for every accepted message". The records give no definition of "accepted" (ST-04.4) and no ledger on the edge. The test has to compare the senders' `250` log with the mailboxes, and row 7 of demonstration 2 will show up as extra copies.

## Not checked
- The cryptography of staging (the chunk cipher, nonces, truncation) and the TPM seal policy. Both are for the B6.9 review.
- Routing, grants, pins and the seven outbound identity checks, except where they write to disk.
- The vault's own commit protocol in B5.5, beyond the points the records touch (delivery ids, quota, the acknowledgement).
- The ten SCR files. They are not in the tree.
- `spec/facts.md`, the D20 hosting report and `docs/plan.md`.
- Whether 256 KiB per sealed record is realistic. ADR-008 says no measurement exists.
- Client behaviour, including what a client does with a `failed` submission.
