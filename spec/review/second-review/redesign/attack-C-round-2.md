# Attack on design C, round 2: the revision

- Date: 2026-12-28. Reviewer: the same independent agent as `attack-C.md`.
- Attacked: `spec/review/second-review/redesign/C-restricted-vault.md`, second draft, at head
  `0c30b1e`.
- Read for it: that file in full; my own `attack-C.md`; the revised `A-edge-rebuild.md` and
  `B-owner-material.md` at the same head, for the seams only (by search and the sections the search
  led to; of A the removed parts, the "[CEO decides]" table, the events and the account end; of B
  section 2, 3.1, 3.3, 3.4 and its requests to C; neither in full); `spec/SPEC.md` B5.5 (the tables `keyset`, `ingest_dedupe`, `submission`),
  B5.10, B6.1. The records read for round 1 were not read again.
- Nothing was edited. This file is the only output. No Stalwart source was opened. No web use.

**Marks.** *Checked:* walked against the quoted text. *Suspected:* rests on a reading the text does
not settle, and I say which. **Severity** as in round 1.

---

## 1. Verdict

**Fit to become the basis for the records and change requests, after the listed changes.** The list
is short now, and nothing in it is high.

All five high findings of round 1 are closed in this text or honestly handed to the record that
must close them. I re-ran each of my twenty scenarios against the new words. Sixteen are closed,
three are closed in part with the rest stated truly, and one is left open by choice as a fair
question for the CEO. The
new parts (V10, V11, the lift floor, the account frame, recovery on a closed account, the wrap set
aside, the difference file, one snapshot at a time) hold against what I tried, with eight new
findings: three medium and five low.

Two things stand outside the draft and block the restore drill, as the draft itself says: the five
requests for WC-02, and VB-12 (the home of the hand-over list), on which V10 rests.

## 2. Counts

**Round 1 findings.**

| State | Findings |
|---|---|
| Closed | 16: WC-01, 03, 05, 06, 07, 08, 09, 10, 12, 13, 14, 15, 16, 17, 18, 20 |
| Closed in part, rest stated honestly | 3: WC-02, WC-04, WC-19 |
| Open by choice, put to the CEO | 1: WC-11 |
| Open by oversight | 0 |

**New findings.**

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 3 (XC-01, XC-02, XC-03) |
| Low | 5 (XC-04 to XC-08) |

---

## 3. The round 1 findings against the new text

| # | State | New words, and my scenario run again |
|---|---|---|
| WC-01 | **Closed** | E1: "names the hash of its report. The edge holds no applied lift over that report". E6: "a handshake that names the report it lifted ... Stays NORMAL. Answered 'applied'". *Run:* lift on the edge; the link drops; the vault restarts and names the same report; E6, not E1. The lift is placed on the vault; V7; V8; CHECKING; V3 needs "the edge is NORMAL", which it is. *Checked.* One corner is left: XC-06 |
| WC-02 | **Partly, and stated honestly.** See 3.1 | 3.6, "Getting back in": "**no second reset is made**"; the wrap is "set *aside*"; the table of nine rows; requests 1 to 5 |
| WC-03 | **Closed** | 3.1: "**No report yet:** every address keeps its ordinary row, as with the vault away". *Run:* day 4, the configuration goes on the edge, E2, HOLDING, no report, the vault fails to link. The edge receives until the snapshot expires. E2a keeps this on a second restore. *Checked.* The new sentence "An edge with no valid snapshot ... answers `451` for all" is a different case, stated as a loss in VB-08 |
| WC-04 | **Partly, and stated honestly.** See 3.2 | V3: "for each account that has not ended, the newest delivery id on its hand-over list and the newest submission id it accepted". V10 |
| WC-05 | **Closed in this text.** The record is design A's | 3.7: the order of `Account/offboard`, "Only then does the vault delete the mailbox"; the interim rule; 3.4: "**The end is applied again.** The restored copy is deleted". *Run A:* mail in the spool is delivered while the account is `offboarding`, then the end makes the refusal final. Nothing waits for ever. *Run B:* the edge holds the end, the restored copy goes at the lift, and nobody could recover meanwhile. *Checked.* Small point in XC-08 |
| WC-06 | **Closed** | 3.4, "The account frame": "The edge sends it when an account becomes live or is ended, and again at each handshake until the vault has acknowledged it"; "an account that the vault lacks is created empty, with no choice to make". *Run:* supplements are gone from design A, so the late member needs a new rebuild; her chain matches, the frame creates her account on the serving vault. Mail before that was never accepted. *Checked.* The departure (no new record for `create empty`) is sound: the signature that made the account is the proof. Small points in XC-07 |
| WC-07 | **Closed** | 3.4: "a record of its own ... under `inkfoldmail/v1/sig/restore-report`"; "It has no version and no expiry, and the edge never installs it". The departure, "The last one that arrived over the pinned link", is right: a restored host's clock proves nothing, and my `issued` rule could have blocked every later report. *Checked* |
| WC-08 | **Closed** | 3.4, the table "What is checked, and by whom"; "`unknown_count`: Not checked: the edge cannot know the vault's queue"; "While HOLDING, the edge trims nothing from either list". *Checked.* One bound is missing: XC-05 |
| WC-09 | **Closed** | V8: "**CHECKING.**" 3.6, last row of the half-delivered lifts. *Run:* a volume put back to a moment inside the March lift, edge away: the rows finish, the vault is CHECKING and serves nobody. Edge in reach: the June snapshot is above the floor that V8 has just written from the March edge report, so V4 fires. *Checked* |
| WC-10 | **Closed** | V5: "The edge discards the object ... The check runs again without it." *Run:* damaged snapshot on the edge, vault restarts; the edge's own check fails, it discards, V3 passes, the serving vault issues the next. The second branch ("passes at the edge and fails at the vault") has its exit written: V2. *Checked* |
| WC-11 | **Open, by choice: kept and put to the CEO, fairly.** See 3.4 | Section 9, "For the CEO" |
| WC-12 | **Closed** | 3.4, "The difference file": "It holds no device list, commitment, salt, submission or delivery id. The two reports stay on the hosts." The INV-11 paragraph in section 9 is accurate. *Checked.* What the move of the comparison costs is XC-03 |
| WC-13 | **Closed** | 3.5, rule 2: "**It signs one only while the link is up and the edge has acknowledged the last one.**" *Run:* 1,001 alias changes while the edge is away sign nothing. The number stays one ahead. *Checked.* One gap in the new rule: XC-04 |
| WC-14 | **Closed** | 3.5, rule 3: "Design A has the owner client and the rebuild bundle carry the whole manifest too, and the receipt its hash." Design A's stored facts say the same. No signed form changes. *Checked* |
| WC-15 | **Closed** | 3.4: "*One kind of difference does not defer mail.*" Row 12; section 8, step 10: "within about 5 days of the first report". *Checked* |
| WC-16 | **Closed** | Design A has the end, the whole manifest, event 16 from "a vault that is serving", and "The report file is not the pin store". The mark for an outstanding lift is dropped. VB-08, step 6, is corrected. Section 8 tells members that the app shows only "no connection". *Checked* |
| WC-17 | **Closed** | Row 8: "The two hosts must have the same roster in force, or no lift passes on both"; section 8, step 4; VB-05, step 6. Design B refuses a lift signed under a waiting roster, which agrees. *Checked* |
| WC-18 | **Closed** | 3.4: "*For `rolled back` and `edge holding`,* the number is that of the newest manifest in the vault's log, and the time is that of its newest log entry." *Checked* |
| WC-19 | **Partly, and stated honestly.** See 3.3 | 3.5, rule 6, the lift floor; rows 17 and 18 |
| WC-20 | **Closed** | E2a; V3 "At every handshake"; section 8, step 1, on the retention job; the paragraph on root under 3.2; "takes no login at all before that"; V6 removed. *Checked* |

### 3.1 WC-02: is the remaining part stated honestly and completely?

**Honestly: yes.** The table of nine rows says who loses what, and rows 4, 8 and 9 are called
losses. "Whether a device keeps the old reading keys after a reset is written nowhere" is true. The
wrap set aside is a real improvement on my round 1 text: deleting it could not be undone. I tried
to reach it as the holder of an old sheet and failed: it goes "to nobody except a logged-in, listed
device", and the recovery identity that the old words open is removed.

**Completely: not quite.** Three things are missing.

1. *A member who no longer knows the restored password.* XC-02.
2. *The records already lean one way on request 1.* ADR-002 point 6 says a stolen device "must
   therefore end with new account keys", and speaks of "re-wrapping what was sealed to the old
   ones". So the branch "if a reset keeps them" is the unlikely one, row 2 is the expected case, and
   request 2 should be read as needed, not as conditional. The draft should say so.
3. *What decision H34 tells members.* ADR-017 says of a member with a device and no words: "The
   device keeps working". Row 8 makes that false after a restore, for an account made since the
   backup. The onboarding text of ADR-017 point 4 needs one sentence. It is not among the five
   requests.

### 3.2 WC-04: is the remaining part stated honestly and completely?

**Yes, with one line to add.** V10 does what I asked, and the departure is better than my proposal:
one newest id for the whole install would have made a deleted account look like a rollback. I tried
to make V10 fire falsely in ordinary running and could not (section 4, V10). "What is still silent"
names the cases truly, and "**WC-04 is closed only as far as VB-12 is**" is the right sentence.

*To add to the silent list:* mail that a member deleted comes back after an unseen rollback. The
list has "drafts, folders and read marks" and not deletions.

### 3.3 WC-19: is the remaining part stated honestly and completely?

**Honestly, yes.** The floor takes away the genuine stale objects, and the drafter's reason for a
stored floor instead of the vault's own highest number is right: my version could hide a real
rollback behind nightly backup numbers. Row 17 now says that the edge host "needs no forgery".

*Not complete in one respect:* row 17 says an owner "must sign, each time". It does not say that
the same edge host must also apply that lift (E5), and can decline. So a forced restriction ends
only when the edge host chooses, or when the edge is rebuilt. And each one costs more than a
signature: XC-01.

### 3.4 WC-11: is the question put fairly?

**Yes.** The cost is in plain words ("The household's own mail, in the household's own house, then
depends on the rented server"). The gain is not oversold ("One case"; "Someone who does this on
purpose gains nothing that the check could stop"). The recommendation is marked as one.

Two additions would make it complete. Since the revision the check also runs after every lift (V8),
so a restore cannot finish while the edge is down; say so. And say how likely the cost is: no host
with the TPM of ADR-015 fits the money cap, so a lost edge is not rare in the pilot.

---

## 4. What is new, attacked

| New part | What I tried | Result |
|---|---|---|
| **V10** | A false alarm in ordinary running: a deleted message (the vault keeps the id, ADR-019 point 6); a deleted submission (3.5, rule 8); a deleted account (the `deleted` row "outlives the mailbox"); an edge put back to an older list (it shows ids the vault has); a recognised repeat; the order of writes ("The vault commits and syncs a delivery before it acknowledges it") | **Holds.** A disk that loses a synced write after a power cut restricts the vault, and that is a true finding, not a false one. *Size:* two ids and an account id for each account, about 20 KiB at 250 accounts. No concern. *Condition:* XC-08, first item |
| **V11** | Can an edge host force it at will? Yes, by one word, and row 17 says so. What ends it? A lift that the same edge must apply. Deadlock between V11 and E1 to E6? I found none: the vault makes one report, the edge is already HOLDING, E3, lift, E5, V8, V3 | **Holds as a state machine.** Its cost in the honest case is XC-01 |
| **The lift floor** | Hide a rollback under it: a volume put back to after the lift (the newer object is above the floor); to before the lift (the old state has the older floor or none); to inside the lift (V8 writes the floor again from the old edge report). Raise it too far | **Holds.** No upper bound on one of its two numbers: XC-05 |
| **The account frame** | Forge an account from the edge host: it needs the owners' signature on a grant or a list. Replay a genuine one for a deleted account. Cut a chain short | **Holds.** A short chain on a new, empty account gains nothing. "The chain behind the owners' signature replaces the vault's" gives the list's signers a power over the vault's copy; that is design A's row 5 and is stated there. Three small gaps: XC-07 |
| **Recovery on a closed account** | The holder of a replaced sheet: refused when the reset is in the owner's daily list. Allowed when the reset is newer than that list; then they get the wrap and "no session", and must still pass the owner's comparison of the card in design A | **Holds, with the stated residual.** What proves the daily list on the vault host is not said: XC-08 |
| **The wrap set aside** | Reach it with an old sheet (no recovery identity, no listed device); with a stopped device (not in the index) | **Holds.** It has no end if never used: XC-08 |
| **One id for each account "and none for an ended one"** | What a deletion looks like | **Holds.** As V10 |
| **"The last report to arrive counts"** | Replay an old report: only the pinned vault can send one. A compromised vault that sends a new one each minute: row 13, stated | **Holds** |
| **The difference file, comparison on the vault host** | What the owner signs blind | **XC-03** |
| **One snapshot on its way** | Wedge it | **Mostly holds: XC-04** |
| **Mail accepted and spooled for an account only the vault lacks** | Fill the spool (the account's share bounds it); `end` after acceptance (each sender gets a notice, no worse than a deferral that runs out); `create empty` for a member who can never log in (the tool asks first; VB-06, step 5, says the senders then "do not know") | **Holds, and the loss is stated** |

---

## 5. New findings

### XC-01 · Medium · real hole · checked
**A restriction in which nothing was rolled back still ends every session and turns every queued
message into "outcome unknown".**

**Attacks.** V11: "RESTRICTED, cause `edge holding`. A report is made, and a lift follows." "*Why V11
exists* ... an owner changes the vault's link keys without any restore ... it usually has no
differences." 3.6, steps 3 and 4: "deletes every session, refresh token, open invite and open device
link"; "Every submission with no final outcome becomes 'outcome unknown' ... It is never sent again
unless the member asks."

**Scenario.**
1. The owner replaces the vault's WireGuard key, as good practice. A configuration with the new
   link keys goes on both hosts. E2: the edge is HOLDING.
2. The vault, which was serving and has lost nothing, meets V11. RESTRICTED. All sessions end.
3. The lift has no differences. The owner signs. The vault works through 3.6 for every account.
4. Every message a member had scheduled or queued is now "outcome unknown" and is never sent. Every
   open invite is gone. The vault's state was never old.

The same happens each time a lying edge host says "HOLDING" (row 17). Row 17 counts a signature and
a lockout. It does not count the members' queued mail.

**Real hole or wording.** Real: a message accepted from a member is not sent, in a case with no
rollback. I rate it medium and not high because the member is shown each one and can send it again:
nothing is lost in silence, and nothing is stuck.

**Smallest change.** 3.6: "For the cause `edge holding`, if every object and id that the edge showed
at that handshake was known to the vault, the vault applies the decisions and adopts newer signed
objects, and skips steps 3 to 6. Its own state is not old." The condition matters. Row 6 relies on
V11 to catch a vault that was put back to before its restriction while the edge is HOLDING. That
vault's state is old, V4 or V10 would also fire for it, and it must get every step. What the
condition cannot see is the residual of row 4, as in any unseen rollback. And one clause in row 17:
"and the edge host must itself apply the lift, so the restriction ends when it chooses or when the
edge is rebuilt".

### XC-02 · Medium · real hole, narrow · checked
**A member whose keys were reset after the backup, and who no longer knows the password that the
backup holds, is locked out with every key in hand.**

**Attacks.** 3.6, "Getting back in": "The password record is still there ... That device logs in
with the password." Step 6: "removes the restored recovery identity". The table, rows 1 to 4, each
of which assumes "A password".

**Scenario.**
1. Backup on the 1st. On the 10th a phone is stolen. The member recovers on a laptop with the
   words, which "then sets a new password" (ADR-017 point 2), and makes the reset.
2. On the 20th the vault is restored from the 1st. The password record is the one from the 1st.
3. The member does not remember it. ADR-017 point 2: "*A forgotten password* is replaced only with
   the recovery secret." The recovery endpoints need a registered recovery identity (ADR-009 point
   9). Step 6 removed it. Registering the present one needs a login.
4. The laptop holds the present keys, the member holds the present words, and no row lets them in.

With a nightly backup the old password is a day old and this is unlikely. With "an old backup", as
demonstration 4 has it, it is not.

**Smallest change.** Widen request 3 by one clause: the call is open to a listed and unstopped
device of an account "that has no password record, **or whose chain has a reset with no wrap
registered**". That member pays a second reset. Nobody else does. Add the row to the table.

### XC-03 · Medium · real hole, small change · checked
**The one thing the owner signs that cannot be undone, an account's end, is signed on the vault
host's word, although the owner's tool could check it against a list it can have.**

**Attacks.** 3.4, "The difference file": "each difference that the owner must decide, with the
account's login or the address in words"; "The two reports stay on the hosts". "The second witness":
"The operator copies the owner client's newest matched daily list ... to the vault host. The command
compares". Row 14: "a compromised vault can also leave the warning out. The owner should look at the
list in their own mail app before any `end`". Row 19: "this helps only while the vault is honest".

**What the owner signs blind.** Two report hashes that the tool cannot open. `unknown_count`, which
no other party checks. The words beside each difference: which login an account id has, which
address a stop belongs to. Most of this is harmless: the edge recomputes the differences, and a
compromised vault can set stops and suspensions in ordinary running anyway. One item is not: `end`.
It is threshold-signed, for the life of the install, and "nothing undoes it" (design A).

**Scenario 1, a dishonest vault.** It leaves a member's account out of its report, and names that
account id in the file as an old test account. The owner signs its end. Row 14 says this. The
defence is a sentence asking the owner to look in another app.

**Scenario 2, an honest vault and the wrong backup.** Backup 38 lacks an account that 41 has. The
owner, told "backup 38, newest known 41", lifts anyway and chooses `end` for the account. Backup 41
is then found and restored. The edge holds the end. 3.4: "The end is applied again. The restored
copy is deleted." The mailbox in backup 41 goes, by rule.

**Smallest change.** Two sentences.
- "The owner's tool reads the daily list from the owner client itself (section 8, step 2 already
  copies it to a file). For each `end` and `create empty` it shows whether that account id and head
  are in the list. It refuses an `end` for an id it cannot find there unless the owner confirms the
  id by hand."
- "While `restored_backup_seq` is lower than `newest_backup_seq`, the tool offers no `end`."

The comparison on the vault host can stay as it is. This adds the part that does not depend on the
vault, and uses nothing the tool does not already hold.

### XC-04 · Low · wording · checked
**"One snapshot on its way" does not say what happens when the edge refuses that one.**

**Attacks.** 3.5, rule 2: "After a break it first sends the unacknowledged one again. If that has
expired, it signs the next."

A snapshot that the edge refuses whole (ADR-016 point 3; VB-18 gives a healthy clock offset as a
cause) is never acknowledged. Read as written, the vault sends the same one until it expires, 16
days later. Sending stops after 36 hours. Under the old rule the next day's snapshot had its own
chance. A passing fault clears on the resend, so the harm is small. **Smallest change:** "A refusal
is an answer. The vault alerts and signs the next."

### XC-05 · Low · missing bound · checked
**`newest_backup_seq` has a lower bound on both hosts and no upper bound, and it becomes the floor.**

**Attacks.** 3.4, the table: edge, "Not lower than that of the manifest it holds"; vault, "Not lower
than `restored_backup_seq`". 3.5, rules 5 to 7.

A mistyped or wrong number is accepted. The floor for manifests is then far too high, so V4 treats
every later unknown manifest as "an alert ... and not a rollback". The next backup is "numbered
above `newest_backup_seq`", more than 1,000 above the edge's manifest, and the edge refuses it and
every later one (rule 7). **Smallest change:** the edge also refuses a lift whose
`newest_backup_seq` is more than 1,000 above the manifest it holds.

### XC-06 · Low · state with an unwritten exit · checked
**A vault put back to a moment inside a restriction, but before it received the edge report, is told
"applied" for a lift it cannot use.**

**Attacks.** E6. 3.6, last row of the half-delivered lifts: "It is RESTRICTED under the same report.
It takes the lift again".

That row assumes the vault still has the edge report the lift was signed over. If the volume goes
back to before that file arrived, the vault names the same report, the edge is NORMAL and answers
"applied", and the lift fails the vault's check of the edge report's hash. The edge refuses any
other lift while NORMAL (E7), and the vault makes no new report ("only if V2 runs again or the
stored file is lost"). The exit is V2 on the data in place, and no row says so. **Smallest change:**
"A restricted vault that is told 'applied' and cannot complete that lift makes a new report." The
new hash sends the edge to HOLDING by E1.

### XC-07 · Low · three gaps in the account frame · checked
- *An account the vault holds as `deleted`.* The frame's rules cover a closed account, one "that the
  vault lacks", and an ended one. In the interim before the end record exists, an edge can hold a
  live pin for an account the vault deleted. Say: "A frame for an account the vault holds as
  `deleted` is acknowledged and changes nothing."
- *Role and quota of an account created empty.* B5.5 makes both `NOT NULL`. Say: "member, with the
  default quota."
- *What "design A's signed list" means inside a frame.* The list covers every account and address.
  Say whether the vault receives it once and the frame names its hash, or with every frame. It
  matters for the parser's budget (INV-5).

### XC-08 · Low · small conditions and ends · checked, except where marked
- *V10 needs the vault to keep ids at least as long as the edge keeps its list.* ADR-019 point 6
  leaves the life of a delivery id as "a number still to set". If it is ever set below the 35 days
  of the hand-over list, V10 fires falsely. Add the condition to section 7.
- *The copy kept as ciphertext.* An organisation that keeps an offboarded account's ciphertext
  (B5.10, step 3) loses it at the lift, by the rule "The restored copy is deleted", unless someone
  acts on the tool's notice before the backup expires. Offer `keep as ciphertext` as the default
  where the vault held one.
- *The wrap set aside has no end* if no device ever reports that it can open the old mail. Give it
  the life of a backup, or say that it stays.
- *The daily list on the vault host.* The condition for recovery on a closed account, and the
  second witness, read "the list that was placed on its host". Nothing says that the vault verifies
  the receipt beside it, or with which key when the edge that signed it is lost. *Suspected:* it
  may follow from the configuration's list of seal keys.
- *After a rebuild the second witness compares the edge with the list it was built from.* It can
  find nothing then. Say so in VB-08, step 5.
- *Request 5's "least I would accept"* lets the first listed, logged-in device register the wrap
  and the recovery identity. A device copied after the reset could do it first. State that
  residual beside the request.

---

## 6. Three restores, walked end to end

**A. The wrong backup first, then the right one.**
1. Backup 38 is restored. V2: RESTRICTED, report R38. New link keys, a configuration, E2: HOLDING,
   and the edge goes on receiving.
2. Link, E3. The difference file says "38, newest known 41". Nothing was handed over.
3. Backup 41 is restored. V2 again: "An earlier report and lift are discarded." New link keys, a
   second configuration, E2a: R38 is discarded on the edge.
4. R41, differences, lift, E5, V7, V8, CHECKING. The edge shows manifest 41 and the newest ids. The
   lift logged the manifest and stored the missing ids. V3: SERVING.

*Stops:* nowhere. *Cost:* two configurations to sign, with the threshold. *Lost:* mail handed over
after backup 41, listed for each member (H38).

*If the first lift was signed and applied before 41 was found:* mail that drained into the vault of
backup 38 is lost and listed (row 2). A member who re-entered meanwhile is row 1 of the table. An
`end` chosen under backup 38 deletes that account from backup 41: XC-03.

**B. Vault and edge both lost.**
1. The roster is settled. The edge is rebuilt from the list and the cards. It has no snapshot and
   answers `451` for all.
2. The backup is restored, the identity key handed over, one configuration placed. The vault's
   handshake names its report: E1, HOLDING.
3. The report arrives. The edge takes from it the bodies its list fixes. Accounts become live.
4. The daily list goes to the vault host. The difference file, the decisions, the lift. The edge
   checks `newest_backup_seq` against the manifest from its bundle.
5. E5, V7, V8, CHECKING. The edge says that it has no hand-over list; "The vault alerts the operator
   and goes on." V3: SERVING. The first snapshot goes out. "**Only now does the new edge take
   mail.**"
6. A held account is closed on the vault. Its member hands a card to the owner, or runs recovery
   under the condition of 3.4. Either way it needs a new rebuild, in which "every account is held
   again".

*Stops:* nowhere for an account that is live. *Lost, as the draft lists:* the spool; the hand-over
list, so the missing mail cannot be listed; outcomes; unsigned stops since the daily list; and all
mail if the time from the loss of the edge to step 5 is longer than about 5 days. That last one is
the hard limit of this case, and section 8 should carry it as step 10 carries its 5 days. Not
listed: the second witness is empty here (XC-08).

**C. A member reset after the backup, with one device left.**
1. As the draft's "Demonstration 4, with a stolen phone", steps 1 to 6. I walked each and agree.
2. The laptop logs in with the password **of the backup**. If the member no longer knows it: XC-02.
3. The member enters the present words. The laptop registers the wrap and the recovery identity.
   *Stops here on paper:* nothing yet says how the vault accepts that (request 5).
4. Mail in the spool opens: it is sealed to the present keys. Mail stored before the backup opens
   only if the laptop kept the old reading keys (requests 1 and 2), or the member kept the sheet
   they were told to destroy.
5. Mail handed over between the backup and the restore is lost and listed.
6. Until step 3 is done the account has no recovery. If the laptop is lost first, it is row 4:
   everything is gone.

---

## 7. Seams with the revised A and B

| Seam | Result |
|---|---|
| **The account end** | Agrees. A defines `{install_id, account_uuid, chain_head, serial}`, has it travel "through the vault like an owner-signed grant ... or in the hand-over file", and makes `Account/offboard` complete "only when the edge has acknowledged the end". C's 3.7 is the same order. Both carry the same interim rule. A marks the threshold on it "[CEO decides]"; C works with either answer |
| **The whole manifest** | Agrees. In A's bundle, on the owner client, and on the edge; the receipt signs its hash |
| **The threshold on the lift** | Agrees with B ("The lift needs the **threshold**, not one key"). In a household it is one key |
| **Supplements, removed** | C does not rely on them. A search of C finds no use of the word. VB-06 and VB-08 say "a new rebuild epoch" and state its cost |
| **`finished`, removed** | C does not rely on it. The one hit in C is the plain word. C uses A's state *rebuilding*, which A still has |
| **The words-only path, removed** | C does not rely on it. It supplies what A now needs in its place: recovery on a closed account, with the condition that A's open point 5 repeats |
| **`allowlist_hash`, removed** | C does not use it |
| **The account frame** | A's events 4 and 7 send it. What "the signed list" is inside the frame is open: XC-07 |
| **A snapshot for a rebuilt edge** | Agrees: B lets a vault export one by file, and "A restricted vault does not" |
| **Setting the roster by hand** | C says B "lets the owner hand the new roster to an app directly". B has it ("Setting the roster by hand") |
| **Items marked "[CEO decides]" in A and B** | C names delegations only as "if there is one", and the threshold as a number. It depends on none of the choices |

*Basis.* The rows on the account end, the manifest, the threshold, the snapshot by file and the
roster by hand are checked against the passages of A and B that I read. The rows on the removed
parts are checked for C by a search of C, and for A by A's own list "Out of V1". "No event defined
twice with different rules" is *suspected*: I did not read A and B in full.

## 8. The five requests in section 9

| # | Is the text truly missing? | Note |
|---|---|---|
| 1 | **Yes.** ADR-017 point 6 leaves "the steps for replacing the keys and re-wrapping stored mail keys" to `spec/crypto.md`, which does not exist | The records lean towards "replaced" (ADR-002 point 6). Say so: 3.1 above |
| 2 | **Yes.** In round 1 one search of the records for the old account key found nothing | Needed, not conditional, for the same reason |
| 3 | **Yes.** ADR-009 point 2 lists four identities and none fits a listed device with no password record | Two things to add. Widen it for XC-02. And say the order: the vault must relay the reset link to the edge before it can refuse "unless the edge has acknowledged that link", so the call has two halves |
| 4 | **Yes, suspected.** B5.5's `keyset` holds `key_bundle`, `signed_device_list` and `wrapped_arks`. I did not find where the wrapped private keys of a KeyBundle are kept, so I could not confirm what a restore loses there | A plain KeyBundle refresh keeps the keys (ADR-002 point 2), so row 5 arises only after a key change |
| 5 | **Yes.** ADR-001 point 8 says the vault changes them "only when it is shown that link", and names nothing that ties them to it | The residual of the proposed minimum: XC-08, last item |

**Missing for WC-02 beyond the five:** the member who does not know the restored password (XC-02),
and one sentence for the onboarding text of ADR-017 point 4 (3.1, item 3).

## 9. What I tried to break without success

- The lift, half delivered, at every point: E6 holds the edge in NORMAL; a lost edge after E5 ends in
  one more lift through V11; a lost report file ends in one more lift.
- V10 by a false alarm in ordinary running (section 4).
- The lift floor, by rolling back to before, inside and after a lift.
- The account frame, by forging, replaying and truncating.
- The wrap set aside and recovery on a closed account, as the holder of a replaced sheet.
- E2 at first setup: design B's configuration 1 already names the vault's keys ("install, domains,
  the vault's keys, no edge"), so the edge's first configuration is not one "that names a vault
  after one that named none". At an ordinary edge rebuild with a healthy vault the vault's keys do
  not change. Neither enters HOLDING by mistake. B's configuration that "names no vault" is used
  only after a theft, where a restore and a lift follow anyway.
- V5: I looked for a way a faulty edge object could again leave the vault in CHECKING for good. The
  remaining branch has V2 written as its exit.
- The offboarding order of 3.7: no point at which mail waits for ever, or a deleted mailbox has no
  end on the edge.
- Design A's removed parts: C leans on none.

## 10. What I did not check

- Designs A and B in full. I searched them and read the parts the search led to.
- The drafter's claims about what A's events 4, 7 and 14 do beyond the rows I read.
- Anything cryptographic. `spec/crypto.md` and `spec/evp.md` do not exist.
- Where the wrapped private keys of a KeyBundle are stored (request 4).
- Whether the vault can verify a receipt of a lost edge (XC-08, fourth item).
- Sizes and costs. Nothing was measured; the 20 KiB for V10 is arithmetic on assumed id sizes.
- The records of round 1 against this text again, beyond the points quoted.
- A second edge.
