# Attack on design C: the restricted vault

- Date: 2026-12-28. Reviewer: an independent agent with a fresh context.
- Attacked: `spec/review/second-review/redesign/C-restricted-vault.md`, as it stood on 2026-12-28.
- Read for it: the sister drafts `A-edge-rebuild.md` and `B-owner-material.md`;
  `fix-review-storage.md` (all of it); rulings X-15, X-25, X-30 to
  X-32 in `resolutions.md`; `adr/006`, `adr/007`, `adr/016` in full; the points of `adr/001`,
  `adr/002`, `adr/003`, `adr/009`, `adr/017`, `adr/018`, `adr/019` that the draft names; the
  directive of 2026-12-28; `spec/SPEC.md` B1.2, B3.1, B3.2, B5.10, B5.11.
- Nothing was edited. This file is the only output. No Stalwart source was opened. No web use.

**Marks.** *Checked* means I walked the claim against the quoted text. *Suspected* means it depends
on a reading the text does not settle, and I say which.

**Severity,** as in `fix-review-storage.md`. *Critical:* mail lost, exposed or misdelivered in
ordinary running with no way round. *High:* in a case the draft sets out to cover, following the
rule as written loses or blocks mail, or leaves the install stuck. *Medium:* a state, field or rule
is undefined or unverifiable, so two engineers would build different things. *Low:* wording, or a
gap with a one-line answer.

---

## 1. Verdict

**Fit to become the basis for the records and change requests, after the listed changes.**

The frame holds. One stored state on each host, the vault deferring every delivery, the edge
applying the lift first, and a lift bound to both tables: I could not break these, and they close
VB-03, VB-09, VB-10 and VB-11 as claimed. VB-04 is closed for every rollback that passes something
the vault signed. VB-05 and VB-08 can now be walked to an end.

It is not fit as it stands. Five things fail when the text is followed as written:

- the lift itself can leave the edge stuck in HOLDING (WC-01);
- demonstration 4, when its device is revoked as stolen, ends on the point the drafter is least
  sure of (WC-02);
- one operator step stops all reception while the vault is still away (WC-03);
- a rollback that loses acknowledged mail is silent, although both hosts hold the facts that show it
  (WC-04);
- the new rule on "no such account" has no way out in ordinary running (WC-05).

Each has a small change. Two of them (WC-02, WC-05) need text in records outside this design before
the restore drill can pass.

## 2. Counts

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 5 (WC-01 to WC-05) |
| Medium | 10 (WC-06 to WC-11, WC-13 to WC-16) |
| Low | 5 (WC-12, WC-17 to WC-20) |

---

## 3. Findings

### WC-01 · High · real hole · checked
**Between the lift on the edge and the end of the lift on the vault, the vault's own handshake puts
the edge back in HOLDING, and the lift is already used.**

**Attacks.** Section 3.3, E1: "The vault's handshake frame says it is restricted | NORMAL | ... |
HOLDING". E5: "NORMAL". E6: "The same lift again, after E5 | NORMAL | ... Answered 'applied'". E4:
"The vault says it is serving | HOLDING | Not enough | HOLDING". Section 3.6, "Half-delivered
lifts": "The edge has the lift and the vault does not: the edge offers deliveries, and the vault
defers them."

**Scenario.**
1. The owner signs the lift. The operator places it on the edge. E5: the edge is NORMAL.
2. The operator walks to the vault host. That takes minutes or hours. The vault is still RESTRICTED
   (V7 keeps it so until V8).
3. The link drops and comes back, or the vault restarts while it works through its `intent` rows.
   Both are ordinary. The vault's handshake frame says "restricted", which is true.
4. E1 has one condition, and it is met. The edge is HOLDING again.
5. The lift is placed on the vault. It needs the edge to show "that it has applied the same lift"
   (V7). E6 gives that answer in NORMAL only. Read strictly, the vault waits for good.
6. Read kindly, the edge still answers "applied", the vault finishes (V8) and says it is serving.
   E4: "not enough", the edge stays HOLDING. E5 needs a lift whose hashes match "the table as it
   stands now". The edge's table changed when it applied the lift, so the same lift fails (E7), and
   a serving vault makes no report. No row leaves HOLDING.

**What people see.** The edge's notice "the vault is restricted". All differing addresses at `451`,
or every address if the edge treats the old report as gone. Sending closed. The written steps were
followed.

**Smallest change.** The handshake frame names the hash of the report the vault is restricted
under. E1 fires only when the edge has not applied a lift over that report. One sentence in E1, and
one stored hash on the edge (it already keeps the lift).

### WC-02 · High · real hole, and it reaches outside this design · checked
**After a restore, a member whose keys were reset after the backup cannot get back in by any written
path, and the restored mail may be unreadable. Demonstration 4 creates that member whenever its
device is revoked as stolen.**

**Attacks.** Section 3.6, step 5 and "An account created empty": "The member brings them back with a
reset, from a device in the list, with the recovery words"; "An account whose wrap was deleted in
step 5 comes back the same way". Section 9, open points 2, 3 and 4.

**Why it is not an edge case.** Demonstration 4 says: "Restore an old backup after revoking a
device". Decision H43: "Revoking a device as stolen asks for the recovery words and resets the
account's keys in the same step". A device revoked by an admin, or retired by its member, makes no
reset, and the drill then passes this point. A device revoked as stolen is the common reason to
revoke one, and the drill should include it. Then the drill's own account has a reset that the
backup lacks.

**Scenario.**
1. Backup on Sunday. On Monday the member revokes a stolen phone. The client makes a reset: a new
   AIK, new words, a new wrap (ADR-017 point 6).
2. On Tuesday the vault is restored from Sunday. Reports, decisions, lift.
3. Step 5 deletes the restored wrap and recovery identity. That is right: they belong to the old
   words, which a thief may hold.
4. The member "comes back the same way", by a second reset. ADR-001 point 8 has a reset signed in a
   session, ADR-017 point 2 has a session start with a password login, and ADR-009 point 9 has the
   recovery endpoints reached with a registered recovery identity. The account now has none
   registered. The draft says this itself: "ADR-009 and ADR-017 must allow it".
5. Suppose it is allowed. The stored mail came back with its mail keys "wrapped for the old account
   key". The draft: "A device that holds both can wrap them again". No record says that a device
   keeps the old account key after a reset. One search of `adr/` and `spec/SPEC.md` for "old account key", "previous
   ARK" and "old ARK" found nothing; I did not read every record for it. If the
   device dropped it, every message stored before Monday is unreadable, for good: step 3 deleted the
   old wrap, and the member was told to destroy the old sheet.
6. A member who has a device and has lost the words (decision H34 lets that device "keep working")
   and whose account was created after the backup: the account is created empty, its spooled mail
   drains into it sealed to keys the device holds, and the device can never log in. The owner ends
   the account. That mail is deleted. It is not silent, but it is accepted mail lost.

**What is unnecessary in the draft.** In the step-5 case the restored password record is still
there (row 25), and the device is in the adopted device list. It can log in the ordinary way. It
needs only to register the wrap and the recovery identity that belong to the reset the vault has
just adopted from the edge. That is the rule ADR-001 point 8 already has ("only when it is shown
that link"). A second reset, with a third set of words and every other device linked again, is not
needed there. *Suspected:* the wrap and the recovery identity are derived from the words, which no
device stores, so the member must type the current words once. No record says how the vault ties
such a registration to the reset link, in a restore or in ordinary running.

**Smallest change.** Three sentences, two of them outside this design.
- Here, section 3.6: "An account whose chain has a reset the backup lacks keeps its password record.
  A listed device logs in, the member enters the current words, and the device registers the wrap
  and recovery identity of that reset. No new reset is made."
- ADR-017 point 6 or `spec/crypto.md`: "After a reset a device keeps the previous account key for
  as long as a backup made before the reset can exist: 35 days (B5.5)."
- ADR-009: one call, open to a listed and unstopped device of an account that has no password
  record, that carries a reset link and sets the wrap, the recovery identity and a password. It is
  refused unless the edge has acknowledged that link. This is the only new path, and it is needed
  only for an account created empty. For the cryptographer's review, as the draft says.
- The case of step 6 stays a loss. Say so in section 5, VB-06, where it is not stated.

### WC-03 · High · real hole · checked
**"No report yet: `451` for every recipient" stops all reception at one operator step, while the
vault is still away and the snapshot is still valid.**

**Attacks.** Section 3.1, row "Inbound mail", Edge HOLDING: "No report yet: `451` for every
recipient". E2. Section 8, step 7: "Place it on both hosts, the edge first." Section 9, choice 3:
"It should be minutes."

**Scenario.**
1. Day 0: the vault's disk fails. The edge receives on its snapshot, as the CEO's 14 days promise.
2. Day 4: the operator has a new host. They sign a configuration with its link keys and place it on
   the edge first, as told. E2: HOLDING. There is no report. Every recipient gets `451`.
3. The new vault does not link. A wrong WireGuard key, a closed port at home, a failed restore that
   must be run again, or the 72 hours of row 9.
4. From day 4 the edge receives nothing. Senders give up after about 5 days. Mail that the edge
   would have taken on day 3 is bounced on day 9, inside the 14 days.

**Why the rule buys nothing.** Before the report the edge knows nothing new. Its table is the one it
was receiving on an hour earlier. It seals to its own pins. In HOLDING the spool is "kept whole" and
nothing is handed over, so no mail can reach a doubtful vault. Deferring protects nothing here.

**Real hole or wording.** Real. It breaks the delivery rule "14 days of reception while the vault is
away" by a step in the draft's own procedure.

**Smallest change.** In the HOLDING cell: "No report yet: every address keeps its ordinary row, as
with the vault away." Deferral starts at E3, for the addresses that differ.

### WC-04 · High · real hole · checked for mail, suspected for the proposed cure
**A rollback that loses acknowledged mail is silent, although the edge holds a list of what it handed
over and the vault keeps every delivery id.**

**Attacks.** Section 4, row 4: "Mail acknowledged, and submissions cancelled, since the last
snapshot ... What people see: Nothing ... Residual." Section 9, point 3: "The vault signs nothing
when it acknowledges mail". V5: "The edge names something unknown and cannot produce it ... No
change."

**Scenario.**
1. 09:00: the daily snapshot. No stop, device or route change follows.
2. 09:00 to 21:00: forty messages are handed over and acknowledged. The edge removes them and keeps
   "the id, account and time of every record it handed over" (ADR-019 point 7).
3. 21:30: after a bad update the operator puts the volume back to 08:00 and starts the vault.
4. CHECKING. The edge shows snapshot and manifest. Both are in the log. V3: SERVING.
5. Forty accepted messages are in neither place. No member, sender or operator is told. The CEO's
   rule is "no accepted mail lost silently". Decision H38 accepts the loss but says "the restore
   lists what is missing". Here nothing lists anything.

**The facts exist.** ADR-019 point 6: "The vault keeps each delivery id with the stored message, and
keeps the id after the message is deleted. Ids have no age limit." So a vault that does not hold the
newest id on the edge's hand-over list has gone back. The same holds for the newest submission id
the edge accepted (ADR-018 point 6). This is an independent record in the sense of demonstration 4.

**Why the draft did not use it.** The hand-over list is "the edge's word", and V5 lets the edge's
word restrict nothing. But E1 lets the vault's bare word put the edge in HOLDING, "since this only
withholds". The same argument runs the other way. An edge host that lies here can make the vault
restricted. It can already stop all mail and, in public mode, all access.

**Smallest change.** In V3, the edge also shows the newest entries of its hand-over list and the
newest submission id it accepted. A vault that lacks one becomes RESTRICTED, cause `rolled back`.
The tool then lists the missing ids by member and hour, as it does after any restore. Row 4 shrinks
to: submissions cancelled on the vault since the last snapshot. Row 17 grows by: a lying edge can
force a lift. *Suspected:* this rests on the hand-over list having a home and a moment of writing,
which VB-12 leaves open. If the spool filesystem is lost or put back alone (VB-21), the edge's list
is the older one, it shows nothing the vault lacks, and no false restriction follows.

### WC-05 · High · real hole, new in ordinary running · checked
**"No such account" is final only with an owner-signed end, and no record of an end exists. Mail for
an offboarded account then waits on the edge for ever, and a deletion made after the backup is still
not applied again.**

**Attacks.** Section 3.7: "The edge treats that refusal as final only if it holds no pin for the
account, or holds the account's end, signed by an owner. Otherwise it is a deferral and an alert ...
The way in ordinary running is an open point." Section 9, "Open, for other records", point 1.
Section 3.4, rule row "An account ended on the edge, alive on the vault: it stays ended."

**Scenario A, nothing restored.**
1. An admin offboards an account and deletes it (B5.10). Mail for it is still in the spool, or
   arrives through an address not yet stopped.
2. The vault refuses: the account does not exist. The edge holds a pin for it, as it does for every
   account it ever sealed to. No end exists. So: "a deferral and an alert".
3. The records stay. No sender gets the notice of ADR-019 point 8. The account's share stays used.
   A move of one of its addresses waits on those records (ADR-016 point 8, step 2). No rule ends
   this. The alert repeats inside the 4 notices a day.

**Scenario B, the deleted account.**
1. Night: backup. Morning: the account is offboarded and deleted.
2. The vault is restored. The edge holds no end, because none exists outside a lift. Both tables
   show the account alive. The rule row above never applies to it.
3. The person's devices stay out: offboarding revokes them (B5.10, step 1), and a device stop
   "holds on both". But the restore brings back the mailbox that was deleted, with the wrap and the
   recovery identity. Step 5 of 3.6 removes those only after a reset.
4. After the lift the person, who still has the recovery words, recovers (ADR-009 point 9), adds a
   device and reads the mailbox the organisation deleted. *Suspected* for the last link: the edge
   must accept the new device list, and it does so for an account it holds as live.
5. The draft says the owner must know. So the second half of VB-06 is not closed, and the row in
   3.4 has no stored fact behind it for any account ended in ordinary running.

**Smallest change.** Define the end now, in this design, as one owner-signed record:
`{install_id, account_uuid, chain_head, serial}` under its own label, carried like an owner-signed
grant (ADR-013 point 4) and acknowledged by the edge. `Account/offboard` is not complete until the
edge holds it. Until the record exists in the contracts, keep ADR-019 point 7 as it is for ordinary
running (the vault's answer is final) and apply 3.7 only while the edge is HOLDING or rebuilding.
That keeps VB-06's first half closed and adds no stuck state. The residual of this interim rule: a
vault that was rolled back unseen and is serving (row 4) can still make the refusal final for an
account made since. WC-04's change narrows that to a rollback that passes no signed object, no
hand-over and no submission.

---

### WC-06 · Medium · real hole · checked
**An account that is live on the edge and unknown to the vault after the lift has no way in, and "it
opens by itself" has no frame behind it.**

**Attacks.** Section 3.4, "A closed account": "It opens by itself when the edge shows a live pin for
it. Each host can check this alone". "An account that design A still holds ... `create empty` takes
effect when the edge has the account's chain." Section 5, VB-08, step 5.

**What is wrong.**
- After V8 the vault is SERVING. No frame is named in which the edge shows a serving vault its
  pins. The edge report is made once, before the lift. So a closed account never opens.
- `create empty` exists only as a decision in a lift. Design A allows a supplement that adds an
  account while the install is *rebuilding*, which can be after the lift.

**Scenario** (both hosts lost; a member is abroad).
1. The edge is rebuilt without her card. Her account was made after the backup, so the vault lacks
   it too. It is in no list.
2. Reports, decisions, lift. The vault serves.
3. She returns. A supplement adds her account, and her chain matches. The edge holds a live account.
4. Mail for her is accepted. The vault says "no such account". 3.7: deferral and alert. No lift is
   open, so nobody can choose `create empty`. Her mail waits without end.

**Smallest change.** Make `create empty` and `end` one owner-signed account record (the record of
WC-05), valid inside or outside a lift. The lift's decisions then carry these records. And name the
frame: "the edge sends the vault each account that becomes live; the vault opens a closed account,
or applies a waiting `create empty`, on that frame, after it has verified the chain."

### WC-07 · Medium · real hole in part · checked
**The report under the snapshot's label: one of the rules that separates them refuses every report
from a restored vault, and the other needs a field that does not exist.**

**Attacks.** Section 3.4: "signed under `inkfoldmail/v1/sig/routing-snapshot`. It adds no record
kind, but it needs one new rule on the edge: a snapshot whose expiry is not later than its issue
time is never installed." Section 9, choice 6.

**What is wrong.**
- ADR-016 point 3: the edge "rejects one ... whose version is not higher than the one it holds". A
  restored vault's counter is old; that is the whole case. The draft raises the number only "after
  the lift" (3.5, rule 5). If the report is a snapshot, the edge refuses it by version, E3 never
  happens, and no lift can be signed. If the version rule does not apply to a report, the text must
  say so, and then the report is not "a routing snapshot" to the edge's parser.
- The snapshot has no issue time (VB-18, still open). The draft knows ("needed here"). Until that
  field exists the one separating rule cannot be evaluated.
- ADR-003 point 2 is headed "A distinct label per use". The report carries "whole pin chains, device
  lists and account states", which a snapshot does not. Two field lists under one label is what
  that rule exists to prevent. An attacker gains little today, because only the edge verifies either
  object and the vault can sign both. But every later verifier of a snapshot must remember the
  expiry trick.

**Smallest change.** Give the report its own label, `inkfoldmail/v1/sig/restore-report`, its own
field list with `issued`, and no version rule: the newest by `issued` from the linked vault
replaces the one held. That is one record kind, and it removes one rule on the edge and the
dependence on VB-18.

### WC-08 · Medium · rules with no stored fact · checked
**Three values the lift names cannot be checked by "each host for itself", and one of them moves
while the owner is reading.**

**Attacks.** Section 3.4: "Each host checks for itself ... It computes the differences again. Every
one to be decided has exactly one permitted value"; the decision rows "`accept`, which names the
count"; the edge report holds "the number of records handed over since the time the restored state
was made". Section 7: "can find the list already shortened".

**What is wrong.**
- *Submissions that will become "outcome unknown".* The count lives in the vault's queue. The report
  is "a routing snapshot with the contents of ADR-016 point 1", which has no such count. The edge
  cannot compute this difference, so it cannot refuse a lift that leaves it out or names a wrong
  number.
- *`newest_backup_seq`.* On a rebuilt edge there is no manifest, and the tool takes the number from
  the owner client (VB-08, step 5). Neither host can check it. Rule 5 of 3.5 then numbers the next
  backup above a number that only the tool vouches for.
- *The hand-over count.* It is in the edge report, and the lift names the report's hash. The list
  lives 35 days and is trimmed. Each trim changes the count, the hash, and so "the table as it
  stands now". With a backup near 35 days old a lift signed in the evening can fail in the morning.
  Not stuck, but the owner signs again each day until they are quick enough.

**Smallest change.** Put the two counts and both backup numbers in the lift as plain fields, and
drop the three `accept` decisions: they are acknowledgements, not choices. State which host checks
which field: the vault its queue count, the edge its hand-over count, and `newest_backup_seq` "the
edge, when it holds a manifest; otherwise nobody, and the tool says so". And: "The edge trims
nothing from the hand-over list while it is HOLDING."

### WC-09 · Medium · real hole, narrow · checked
**The last step of the lift leads to SERVING without the start-up check, so a volume put back to a
moment inside a lift serves old state.**

**Attacks.** V8: "The last step of the lift is done | RESTRICTED | The vault's own stored progress |
SERVING". Section 3: "Vault RESTRICTED. Stored. A restart in this state returns to it, not to
CHECKING." V9. E6.

**Scenario.**
1. March: a restore and a lift. A volume snapshot (an hourly ZFS or Btrfs one) is taken while the
   vault works through its `intent` rows.
2. June: the operator puts the volume back to that snapshot. The vault starts RESTRICTED, with the
   March lift stored and rows left.
3. The edge is out of reach. The vault finishes the rows from "its own stored progress". V8:
   SERVING, with state three months old. It never passed CHECKING. A device revoked in April has a
   session.
4. With the edge in reach, V9 catches it, if V9 is evaluated before the rows finish. E6 would
   otherwise answer "applied" for the March lift.

**Smallest change.** V8 leads to CHECKING, not SERVING. The log entries that V8 writes make V3 pass
at once in the honest case. V9 can then be deleted: V4 does its work.

### WC-10 · Medium · state with no written exit · checked
**A vault in CHECKING whose edge holds a damaged object stays there for good.**

**Attacks.** V5: "The edge names something unknown and cannot produce it, or its signature fails ...
No change. The vault alerts the operator. In CHECKING it still serves nobody." Section 3.1, CHECKING
column: "The snapshot: None issued".

**Scenario.**
1. A disk fault on the edge damages the stored snapshot, or the install manifest.
2. The vault restarts for an update. CHECKING. The edge shows the object's number and hash. The hash
   is not in the log, the whole object fails its signature. V5: no change.
3. The edge keeps the damaged object until a newer one replaces it. A vault in CHECKING issues none.
   Nobody is served. Only the row 3a path (run the restore tool on data in place, then a full lift)
   or a full edge rebuild ends it, and neither is written for this case. Row 17 covers a lying edge,
   not a faulty one.

**Smallest change.** V5, next state: "If the object fails its signature, the edge discards it, and
the check runs again without it. The edge writes this to its audit chain and alerts." A discarded
object cannot hide a rollback from an honest edge, and a dishonest one can withhold it anyway (row
18).

### WC-11 · Medium · judgement on the drafter's first doubt · checked
**CHECKING at every start: keep it, but the gain is narrower than the text says, and the cost is not
stated in product terms.**

**Attacks.** Section 9, choice 1: "the alternative lets a revoked device read mail after a rollback".

**Cost.** In tailnet mode, the default (B5.11), devices reach the vault without the edge. The edge
host fails (and no host with the TPM of ADR-015 fits the money cap, so this is likely). Design A's
rebuild takes days: a card from every member. Any restart of the vault in that time, an update or a
power cut, and nobody reads any mail until the edge is back. The household's stored mail now depends
on the rented server. No mail is lost.

**Gain.** Only the case of an honest operator who rolls back by accident while a revoked device is
in hostile hands and can reach the vault. Somebody who can roll the volume back on purpose and holds
that device needs no session: every device holds the account key (ADR-017 point 6), and the files
are on the volume.

**Judgement.** The default is right for a pilot: it fails closed, and the alternative reopens a
finding rated critical. Two changes. State the cost in the operator guide and in FR text: "after a
restart the vault serves nobody until it has reached the edge". And set the alert delay in CHECKING
short, minutes: at a restart the operator is present. I would not add an owner-signed override now.

### WC-12 · Low · wording, and a file to keep small · checked
**The request file carries both whole reports. The owner's tool needs far less.**

**Attacks.** Section 3.4: the report "carries each address with its grant, each account's pin chain,
KeyBundle, device list and state, and all stops and suspensions"; "A command on the vault host
writes both reports to one request file for the owner's tool." Section 9: "INV-11: see above", which
deals with submissions only.

**What I could and could not show.** I could not show a breach of INV-11. An owner already has
`Account/get`, `Address/get` and `Device/revoke` for others (B5.10), chains are "public data"
(ADR-001 point 6), and design A's daily list already gives the owner client every address entry.
What is new is smaller: one unencrypted file, on a USB stick or in an SSH copy, with every account's
state, device list and address commitments with their salts. Design A's open point 2 notes that a
salt beside a commitment lets a holder test guesses. The draft checked submissions against INV-11
and did not make the same check on this file.

**Smallest change.** The command writes a *difference file*: the two report hashes, the differences
that need a decision, the differences settled by rule as counts per kind, and the fields of WC-08.
The reports stay on the two hosts. Both hosts already recompute the differences (check 4), so the
tool does not have to. Add one sentence to section 9 that says what the file holds and why INV-11
is not touched.

### WC-13 · Medium · new failure in ordinary running · suspected
**A snapshot after each change, with a limit of 1,000 on the jump, lets one member wedge the snapshot
counter while the edge is out of reach.**

**Attacks.** Section 3.5, rule 2: "It also issues one ... after any stop, suspension, device change,
account change or route change." Rule 1: "writes and syncs the entry **before** the signed object
leaves the process." Rule 6: "The edge refuses a snapshot ... numbered more than 1,000 above the one
it holds ... This rule is new."

**Scenario.**
1. The edge is out of reach for an afternoon. Route changes are still allowed for 36 hours (ADR-016
   point 10).
2. A member's client, or a script on a member's device, kills and revives an alias 1,001 times.
   Each is a route change. Each gets a snapshot, numbered and logged before it leaves, and none
   arrives.
3. The link returns. The next snapshot is 1,001 above the edge's. Refused, and so is every later
   one. Sending stops after 36 hours. Reception stops when the old snapshot expires. No rule lowers
   the number.

*Suspected* because the text does not say whether a snapshot is numbered when the edge is out of
reach. Rule 1's "an entry the edge has never seen" says a number is used at signing.

**Cost, apart from that.** Trivial at two accounts. At 250 accounts and 5,000 aliases each alias
change sends and syncs the whole table, KeyBundles included. The draft says it must be measured.

**Smallest change.** "The vault issues a change snapshot only while the link is up, at most one a
minute, and numbers each snapshot one above the last the edge acknowledged plus those in flight."
Or drop rule 6 for the pilot: a 64-bit counter is not used up.

### WC-14 · Medium · the claim is right, the cure is half applied · checked
**The defect claimed in ADR-007 point 6 is real. The draft cures it on the edge only, and then asks
design A for a record that has the same defect.**

**Attacks.** Section 3.5, rule 3: "The signature covers every field of the manifest, so it cannot be
verified from those three." Section 9, "What this needs from design A", item 2.

**Is the claim right?** Yes. ADR-007 point 1: the signature "covers the label and then every field
of the manifest", and the hash "is taken over those signed bytes". ADR-003 point 2 defines every
signature over `label ‖ LP(field) ‖ …`, not over a hash. Ed25519 as used here needs the whole
message. Number, hash and signature do not verify.

**What remains.** ADR-001 point 4 has the receipt carry "the install manifest's
`(backup_seq, sha256)` together with the manifest's signature", and the owner client keeps that.
The draft wants this record in A's bundle "so that a vault that was rolled back while the edge was
being rebuilt is still caught". The vault would have to verify its own signature on it (V4), and
cannot. It can only trust the lost edge's signature on the receipt.

**Smallest change.** Either: the receipt and the owner client carry the whole manifest (larger
receipts at 250 accounts). Or, smaller: sign the install manifest as
`label ‖ LP(install_id) ‖ LP(backup_seq) ‖ LP(sha256(body))`. Then three values verify everywhere,
the edge and the receipt stay as ADR-007 has them, and rule 3 goes. This changes a signed form, so
it is for the cryptographer.

### WC-15 · Medium · cost not stated · checked
**An address that differs is deferred for as long as the owner takes, and senders give up after about
5 days. For an account made after the backup that is avoidable.**

**Attacks.** Section 3.1: "One on which they differ: `451`". Section 4, row 12: "No renewal". Section
9, choice 2.

**On renewal and the 14 days.** I could not show that dropping the renewal breaks the CEO's promise.
The snapshot runs its 16 days from issue whether the vault is dead or restricted. A restricted
vault is away, for the promise. What is lost is an improvement that X-25 added, not the promise.
The draft should say that in row 12: "the clock is not reset by the vault's return".

**What does cost mail.** The owner is away for a week. The vault was restored on day 1. From E3 the
new member's address (VB-06) answers `451`. On day 6 her senders bounce. The edge holds her live
pin and KeyBundle. It could have accepted the mail into a spool that is "kept whole" and hands
nothing over. Whatever the owner then chooses, the mail is safer accepted: `create empty` delivers
it, and `end` sends each sender a notice.

**Judgement.** Demonstration 4 says "defer uncertain routes". For an address stopped or moved on one
side the route is uncertain, and `451` is right. For an account that only the vault lacks, the route
is not uncertain: the edge holds the signed chain.

**Smallest change.** In the definition of "agrees": "An address whose account is live on the edge
and absent from the report keeps its ordinary row. Its mail stays spooled until the lift." State in
row 12 that a lift later than about 5 days after E3 bounces mail for the other differing addresses.

### WC-16 · Medium · seams with designs A and B · checked
**Fields C needs that A lacks, one event with two rules, and one field C asks for and does not need.**

- *The account's end.* A's list has no line for it (A says so). After an edge rebuild an ended
  account is live again on the edge if a list names it, and 3.7 then defers its mail for ever
  (WC-05). Needed before either design is a record.
- *The owner client's backup record in the bundle.* Needed, and unverifiable as it stands (WC-14).
- *The mark "a lift is outstanding".* **Not needed.** A rebuilt edge meets an honest restricted
  vault's handshake and E1 fires. A dishonest vault can hide a rollback anyway (row 16). Drop the
  request.
- *The report as carrier of bodies.* A's event 5: a chain for a held account that does not match is
  "refused, and nothing of it is stored". C's E3 has the edge store the whole report, chains
  included. Say that the report file is not the pin store and is never read for pins.
- *Suspensions after a rebuild.* A's event 16 opens sending on "the vault's word" that all
  suspensions are sent. C says that word may be given only after V8. Agreed, but only C says it.
  A's event 16 needs the words "by a vault that is serving".
- *"Members' apps can now connect and supply what is still missing"* (VB-08, step 6). A member whose
  account is held on the edge is closed on the vault, so that app cannot connect. Only the card,
  handed to the owner, works. Strike the sentence or limit it to live accounts.
- *Receipts.* A's event 17 shows a held member "waiting for the owner" through a receipt. Receipts
  are relayed by the vault (ADR-001 point 4), and a restricted vault admits no device. During a
  restore no app sees anything but "no connection". This follows from the CTO's ruling and is
  acceptable. Say it in section 8, "Each member".
- *The CTO's ruling on rosters.* C keeps it: no member device, so no roster served to apps. The cost
  is as B and C both state: after a restore in which the sheet was used, apps start their 72 hours
  at the lift. I found no further conflict.

---

### WC-17 · Low · wording, a delay of at most 72 hours · checked
**"Nobody can block a lift by keeping rosters waiting" is not true while the two hosts have different
rosters in force.**

**Attacks.** Section 3.4, check 1: "The signer is in the roster that this host has in force, and
`roster_serial` is that roster." Row 8.

**Scenario.** A delayed roster waits on the edge. The vault is restored and provisioned with the old
roster in force and the new one waiting (design B, 3.4, step 1). Its 72 hours start later than the
edge's. Between the two ends, the edge has the new roster and the vault the old. No one lift passes
check 1 on both. The VB-05 replay avoids this by provisioning the vault after the edge's wait ends.
Row 8 does not.

**Smallest change.** Row 8 and section 8, step 4: "A restored vault is provisioned only after the
edge reports no roster waiting, or with the roster the edge will have in force, marked in force."

### WC-18 · Low · undefined fields · checked
**For the cause `rolled back`, two things the lift and the edge report use are not defined.**

`restored_backup_seq` (there was no backup) and "the time the restored state was made" (the
hand-over count is measured from it). **Smallest change:** "For `rolled back`, the number is that of
the newest manifest in the vault's log, and the time is that of its newest log entry."

### WC-19 · Low · rows 17 and 18 say less than the edge host can do · checked
**A compromised edge host that kept any genuine object from before the restore can restrict the vault
again after every lift.**

**Attacks.** V4: "not in the vault's log, whatever its number". Row 17: "V5. Residual: denial ... at
a vault restart". Row 18: "The owner client warns".

V8 logs only the three objects "the edge report named". Every other snapshot the first vault signed
after the backup is genuine, absent from the restored log, and passes V4. An edge host that archived
them has a supply. That is more than row 17 states: sessions end and an owner must sign. In row 18
the warning also fails if the edge host shows clients the true record and the vault the old one.

**Smallest change.** After a lift, V4 applies to numbers above the vault's own highest. An unknown
object at or below it is an alert (V5). *Suspected* to be safe: the lift raises both counters above
all the edge held, so a real rollback always shows a higher number. Correct rows 17 and 18.

### WC-20 · Low · rows and words missing · checked
- **E2 while HOLDING.** A second restore (backup 41 after 38) brings a second configuration with
  other link keys. E2 is defined "in state NORMAL" only. Add: "HOLDING: stays, and the report held
  is discarded."
- **When the edge shows its objects.** V4 names "CHECKING or SERVING". Nothing says the edge shows
  them at every handshake. Row 5 ("then row 3") depends on it. Add it to V3.
- **"No old backup is removed either."** The vault can promise this only for its own pruning. A
  retention rule on the repository's own host still removes backups. Say so in section 8, step 1.
- **"No setting, password or local command ends it."** Root on the vault host can change one row
  in `system.db`. The true protection is E4: the edge stays HOLDING. Say that instead.
- **V6 has no stored fact.** It compares the edge's `store_head` or audit head with "one the vault
  holds". Section 6 lists no such fact on the vault. Add it, or say that V6 is a warning in the
  member's app only.
- **VB-06 replay, step 4.** "The member makes a reset with the words and reads the mail." Until
  that reset the account accepts no login at all, since it has no password record. Say that the
  account is closed until then, so nobody builds a login without a password.

---

## 4. Every row of the state table

| Row | Forged, hidden or blocked? | Result |
|---|---|---|
| V1, start | Anyone who can start the host causes it. It only withholds | Holds. A stored RESTRICTED skips it: WC-09 |
| V2, restore tool | Anyone with a login can make the vault restricted: denial. A crash of the tool before it writes the state leaves the backup's own state; the start then meets V4, or cannot link because the link keys are not in the backup | Holds |
| V3, nothing unknown | The edge can hide an object (row 18). A rebuilt edge shows nothing, so V3 passes after any rollback (the draft's request to design A, item 2) | Holds for an honest edge that has a memory. WC-04, WC-14 |
| V4, own signature | Cannot be forged. A genuine stale object can be replayed by the edge host | Holds. WC-19 |
| V5, unknown and not produced | A faulty edge blocks the vault in CHECKING for good | WC-10 |
| V6, edge behind | No stored fact on the vault | WC-20 |
| V7, lift arrives | Needs an owner key. Blocked when the edge has fallen back to HOLDING | WC-01 |
| V8, last step | Needs no contact with the edge, and skips the check | WC-09 |
| V9, rolled back past a lift | Works only if evaluated before the rows finish | WC-09 |
| E1, vault says restricted | The vault's word. Fires again after E5 | WC-01 |
| E2, new vault link keys | Needs an owner key. Cannot be hidden. Defined in NORMAL only | Holds. WC-03, WC-20 |
| E3, report arrives | Needs the vault's signature. A compromised vault can send a new report each minute, so that no lift's hash holds: denial, which it had before. The version rule of a snapshot would refuse it | WC-07 |
| E4, vault says serving | Not enough, rightly. It is what makes RESTRICTED hold against root on the vault host | Holds |
| E5, lift arrives | Owner key, both hashes, one durable write | Holds. The counts and one number are unchecked: WC-08 |
| E6, same lift again | Answered in NORMAL only | WC-01 |
| E7, other lift | Refused and audited | Holds |
| CHECKING column | Nobody is served, nothing is signed, nothing is acknowledged | Holds. Cost: WC-11 |
| RESTRICTED column | "Defers any delivery" and "None taken" close VB-03 | Holds |
| HOLDING column | "Kept whole" holds. "No report yet: `451` for every recipient" | WC-03 |

## 5. The paper walks: what is lost, duplicated, exposed or stuck

| Case | Result against the text |
|---|---|
| Wrong, older backup restored first, noticed before the lift | Holds. Nothing handed over, nothing removed, the second report replaces the first. Missing row: WC-20 (E2 while HOLDING) |
| The same, noticed after the lift | Mail taken since the lift is lost, stated (H38). A member who re-entered by reset meanwhile meets WC-02 again |
| Rollback without the tool, past a signed object | Holds: V4, stored, survives a restart |
| Rollback that passes nothing signed | Acknowledged mail lost silently: WC-04 |
| Restore on new hardware | Holds, by design B. But WC-03 stops reception at step 7, and WC-01 can strand the edge at step 10 |
| Restore while a roster waits | Not blocked for good. Up to 72 hours with no valid lift: WC-17 |
| Owner key lost with the vault | Holds: the sheet's roster goes to the edge by file. 72 hours, then as above |
| Edge lost during the restore | Holds for an honest vault. A lift half applied on the vault finishes from its rows; its unsigned decisions return to the new edge in the next snapshot. An `end` does not: WC-16 |
| Vault and edge both lost | Walks to the end. Stuck for an account added by a later supplement: WC-06. `newest_backup_seq` unchecked: WC-08 |
| Restore longer than the snapshot lives | Reception ends at 16 days from issue, stated. The promise holds: WC-15 |
| Vault restarts while the edge is down | Nobody reads mail until the edge is back: WC-11. No backups either, but nothing changes meanwhile |
| Compromised vault claims a restore | Denial only. It can also keep sending new reports so that no lift's hash holds. It could deny before |
| Compromised vault hides a restore | New host: caught by E2. Same host: residual of ADR-013, stated |
| Compromised edge shows a false record | Forged: nothing (V5). Genuine and stale: restricts the vault: WC-19 |
| Account created after the backup | Decided, created empty, mail drains. The member's way back in is not allowed yet: WC-02 |
| Account ended after the backup | Comes back alive on both sides: WC-05 |
| Account suspended after the backup | Holds: decided and stored on both. A lying edge can invent or hide one, stated in row 19 |
| Account re-keyed after the backup | Step 5 is right against the old sheet. The honest member is locked out and may lose stored mail: WC-02 |
| Device revoked after the backup | Holds if the stop reached the edge. If it did not, no trace, stated |
| Submission relayed after the backup | No duplicate found. It shows "outcome unknown" until the edge repeats its outcome, which X-31 keeps |

**The eight findings, replayed by me.** VB-03: closed. VB-04: closed for signed objects; open for
acknowledged mail (WC-04). VB-05: closed, with WC-17. VB-06: first half closed on the edge, not for
the member (WC-02); second half open (WC-05). VB-08: closed in outline, with WC-06 and WC-08.
VB-09: closed by design B; how the identity key travels is B's open point. VB-10: closed. VB-11:
closed.

## 6. Simplicity: what a two-account pilot could do without

1. **V9.** Gone once V8 leads to CHECKING (WC-09).
2. **The three `accept` decisions.** Plain fields of the lift (WC-08).
3. **The report as a kind of snapshot with an expiry trick.** One plain record instead (WC-07).
4. **Rule 6 of section 3.5,** the limit of 1,000 on snapshot and backup numbers (WC-13).
5. **The mark "a lift is outstanding"** asked of design A (WC-16).
6. **The decisions `suspended` or `released` and `stopped` or `released`.** They could follow the
   rule the draft already has for device stops: the stricter value holds on both, the tool shows it,
   and the owner releases afterwards by the ordinary admin call. Two decision kinds fewer. The cost:
   an address whose stop was lifted after the backup answers `550` after the lift until someone
   releases it. For two accounts that is a fair trade. For 250 it is not.
7. **"Opens by itself"** for a closed account. For the pilot: "a closed account opens by the owner's
   account record" (WC-06), and no automatic rule.
8. **The second reset** for an account whose wrap was deleted in step 5 (WC-02).

I would keep: CHECKING, RESTRICTED and HOLDING as stored states; the log; the lift bound to both
tables; the edge first; the owner deciding `create empty` or `end`.

## 7. What I tried to break without success

- **Forging V4 from the edge.** The edge cannot make the vault's signature. A forged object ends in
  V5.
- **Replaying an old lift.** Both hashes tie it to one pair of tables. E7 refuses it.
- **A vault that shows the owner a false edge report.** The edge compares the hash with its own
  table and refuses.
- **A lift that leaves a difference out.** Both hosts recompute, for everything that is in the two
  reports. The exceptions are in WC-08.
- **Making the lift a second rebuild list.** No decision admits a device, replaces a pin, revives a
  killed address or sets `may_send`. I found no path through `create empty`: the account is built
  from the edge's own chain and AIK-signed device list.
- **The holder of a replaced recovery sheet.** Step 5 removes what the old words open, and nothing
  is served before it runs.
- **Somebody with only the repository password.** No identity key, no listed link keys.
- **Duplicated mail from the restored submission queue.** Nothing is relayed from it. After an
  undetected rollback a submission the edge already accepted is answered from the edge's record.
- **Two backups with one number** (VB-03's second half). No backup is taken while restricted, and
  the next is numbered above the newest known.
- **A crash at each step of the lift on the vault.** The `intent` rows and the single final
  transaction hold. The only failure I found is on the edge's side of the handshake (WC-01).
- **Rolling a restricted vault back or forward.** It lands in RESTRICTED or meets V4, except inside
  a lift (WC-09).
- **The old vault host returning.** Its link keys are no longer listed.
- **Blocking a lift for good with waiting rosters.** At most 72 hours (WC-17).
- **VB-03's loss of the spool.** Both hosts refuse to move mail before the lift. Either alone would
  be enough.

## 8. What I did not check

- Designs A and B themselves. I read them for the seams only.
- Anything cryptographic beyond the one question on the manifest signature. `spec/crypto.md` and
  `spec/evp.md` do not exist yet, so no frame or procedure could be checked against them.
- The B5.5 schema, row by row, against section 6. I took the draft's five "Needed" entries as given.
- `adr/013`, `adr/014` and `adr/015` beyond the points quoted, and rulings X-16 and X-29.
- VB-12 to VB-37 against this design, beyond the table in the draft's section 5. I read them and
  used VB-12, VB-18, VB-20, VB-21 and VB-29 where a finding leans on them.
- Sizes: the report, the edge report and the lift at 250 accounts, and the cost of a snapshot after
  each change. Nothing was measured.
- Whether the hand-over list can carry WC-04. Its home and moment of writing are open (VB-12).
- A second edge. The draft assumes one.
- Whether a file placed by the operator touches INV-4. That is design B's question, and C depends on
  the answer.
