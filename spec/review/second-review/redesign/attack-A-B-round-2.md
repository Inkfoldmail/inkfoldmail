# Attack on designs A and B, round 2

Reviewer: the same independent agent as round 1, on Fable 5.2. Date: 2026-12-28.

**What was checked.** `A-edge-rebuild.md` and `B-owner-material.md` in this folder, as revised
(commits up to `0c30b1e`), against my own findings in `attack-A-B.md`. `C-restricted-vault.md` at
the same head was read at its seams only: the account end, the whole manifest, the threshold on the
lift, and recovery on a closed account. ADR-016 points 1, 3 and 6 were read for what a snapshot
carries and does.
Nothing was run. No web use. No Stalwart source was opened.

**Marks.** *Checked* means I walked my scenario against the new words. *Suspected* means it rests
on a rule the drafts leave open. New findings are XA-01 onward and XB-01 onward.

---

## 1. Verdicts

**Design A: fit after the listed changes.** Twelve of my fourteen findings are closed, one is closed
in part, and one waits for the CEO. The design is simpler than it was. One new rule is wrong: "the grant with the highest serial gives the
holder" lets a member write a grant for another member's alias and win it inside the owners' list
(XA-01, high). That is one sentence to change. Three costs the draft accepts can be avoided without
opening a hole (XA-02 to XA-04). One inference that round 1 broke lives on at the seam with C
(XA-08). WA-10 waits for the CEO.

**Design B: fit after the listed changes.** All eleven findings are closed or rightly left to the
CEO. One new mechanism needs two sentences before it is safe to write down: setting the roster by
hand (XB-01). Three low points follow.

## 2. Counts

| | Design A | Design B |
|---|---|---|
| Round 1 findings closed | 12 | 10 |
| Closed in part | 1 (WA-05) | 0 |
| Open, for the CEO | 1 (WA-10) | 1 (WB-09) |
| New, critical | 0 | 0 |
| New, high | 1 (XA-01) | 0 |
| New, medium | 4 (XA-02 to XA-04, XA-08) | 1 (XB-01) |
| New, low | 3 (XA-05 to XA-07) | 3 (XB-02 to XB-04) |

---

## 3. Round 1 findings on design A

All *checked*, by running my own scenario against the new text.

| Finding | Result | The new words, and what happened to my scenario |
|---|---|---|
| WA-01 | **Closed, residual stated** | "The app writes a card only after the member enters the current recovery words ... If the two differ, the app says 'this device is out of date, or these are not your current words' and writes no card." My card scenario stops at step 4: new words do not fit the tablet's chain. My words scenario is gone with the path: "The tool never takes a head from the daily list." The residual is judged in section 5 |
| WA-02 | **Closed** | Step 4: "the tool warns ... the member makes a new reset in front of the owner and hands over a second card. The tool accepts it if its chain is the first card's chain plus one reset". The honest member is no longer refused. With no chain body: "An account end and a new account". One gap: XA-06 |
| WA-03 | **Closed for holder and `may_send`**, residual stated | Step 7: signed grants first; "Receipts give only what no member or owner key signs"; "the tool shows both and writes nothing until the owner chooses". My forged receipt no longer wins by serial. `send_holder` and stops still rest on receipts, and open point 1 says so. But the rule that replaced "the higher serial wins" for receipts brings it back for grants: XA-01 |
| WA-04 | **Closed** | Event 8: "An operator with root wipes the pin store and the key file ... **This is the only way into a new rebuild epoch.**" The rolled-back volume is under "When it applies". Event 2 refuses "Any other list, for this epoch or another". The spool has its paragraph |
| WA-05 | **Partly** | Step 7 (e) lists an alias "that a card proves by the member's own grant, and that no receipt and no other card gives to anybody else". The attacker's own card can give it to somebody else. See XA-01 |
| WA-06 | **Closed** | "the code is at least 80 bits of the existing hash", with the model stated. The cryptographer confirms |
| WA-07 | **Closed**, for a threshold above 1 | "each signing owner's tool runs steps 1 to 10 again, against the daily list in that owner's own mail app." And: "it protects only as far as the person who provisions the edge is honest" |
| WA-08 | **Closed** | "A card counts for nothing until its code was compared ... An uncompared card changes no line and empties no head." A fork is settled by a reset. The departure is right: the tool cannot see which words were typed |
| WA-09 | **Closed** | `ended` in the line; `sha256(backup manifest)` in the signed fields; "A card for it is refused"; event 14: "An *ended* account never comes back". The mark for an outstanding lift is dropped with a reason that holds (the vault says so in its handshake) |
| WA-10 | **Open, put fairly** | Section 6 below |
| WA-11 | **Closed**, residual stated | `allowlist_hash` is gone. Event 12 takes a filter "if its serial is exactly the listed `allowlist_serial` and the AIK at the head of the account's live chain signed it". The drafter is right against my wording: "a key in the live chain" would have let a replaced key sign |
| WA-12 | **Closed** | "The device list goes in only when the vault is lost too." |
| WA-13 | **Closed** | "While the edge is holding (design C), events 15 and 16 wait for the lift, and event 3 takes bodies from the vault's report." |
| WA-14 | **Closed** | Event 12 names "a release"; the list names "the ones in force on the edge when the list is placed"; row 20 names the repair; "When one fits, it stores the text" |

## 4. Round 1 findings on design B

All *checked*.

| Finding | Result | The new words, and what happened to my scenario |
|---|---|---|
| WB-01 | **Closed**, residual stated | "From the vault, or as a file or a code from the owner by any other way. The signature decides". My scenario stops at the hand-over of the cancellation. The exit exists: "Setting the roster by hand". That exit is new surface: XB-01 |
| WB-02 | **Closed** | The cost is stated for app, vault and edge. "It refuses to sign a roster while any running host has not reported the last one in force" |
| WB-03 | **Closed** | "Provisioning always makes new keys ... A key file found on a blank host is destroyed." The old bundle is also refused by the configuration hash, so the rule does not rest on the epoch number alone. One clash of words: XB-03 |
| WB-04 | **Closed**, residual stated | Step 0, and the burglary replay: "It is in other hands, and the roster in force on the edge lists it for 72 hours more." Founding again is named as the end |
| WB-05 | **Closed**, for a threshold above 1 | "A configuration needs the threshold if ... it changes or removes any key that is already listed". The lift takes the threshold in C. One case slips through: XB-02 |
| WB-06 | **Closed** | "A new edge may be provisioned at once ... The tool asks which case it is". The fork I was asked to weigh is stated |
| WB-07 | **Closed** | "The tool treats every object as in force from the moment it is signed", with the way to withdraw each kind |
| WB-08 | **Closed** | Budgets for every parser; "the owner compares it with the host's console before it signs" |
| WB-09 | **Open, put fairly**, with one sentence too strong | Section 6 below |
| WB-10 | **Closed** | "The host signs its report with a key whose fingerprint the owner has checked"; the warning also "if no fresh receipt comes" |
| WB-11 | **Closed** | "A configuration may also name *no* vault"; the vault's own row in 3.1; the two clocks. A remainder on the clock: XB-04 |

---

## 5. New findings on design A

### XA-01 (high). "The grant with the highest serial gives the holder" lets a member take another member's alias inside the owners' list

**Attacks.** Section 2, step 7 (b): "The grant with the highest serial gives the holder, `kind`,
the serial, the state and `may_send`." Step 7 (e): "... and that no receipt and no other card gives
to anybody else". Section 5, VA-06, step 4: "**Stops here.**"

**What is wrong.** *Checked.* The tool ranks grants by serial. It does not ask whether the signer
was allowed to make the grant. A member's AIK may claim a free alias. Only an owner key may give an
address that has a holder to another account (ADR-013 point 4). The edge applied that rule when
grants arrived. The tool does not, and the edge that knew the order is gone. "Outranks nothing" is
said only of a replaced AIK and a removed owner key. A member in good standing signs with a current
key.

**Scenario.** The attacker is a member M with the vault. This is the attacker of VA-06.

1. B claims `x@`. Her grant has serial 1. The vault withholds her receipt, and her app shows
   "pending".
2. The edge is lost.
3. M signs an `address` grant for `x@` with his own current AIK and serial 2. He never sent it to
   any edge. It is in his card.
4. Both cards are compared honestly. Both grants verify.
5. Step 7 (e) does not apply: another card gives the alias to somebody else. Step 7 (b) applies:
   M's grant has the highest serial. No receipt shows `x@`, so step 7 (d) shows nothing.
6. The owners sign. On the new edge M holds `x@`, for good. A new rebuild gives the same result.

**Without the vault.** B has a receipt, so (d) fires and "the owner chooses". The tool shows a newer
signed grant against an older receipt. Many owners will pick the newer.

**If (b) is read more kindly.** Its last sentence, "If a receipt or another grant says otherwise,
the owner chooses", may be meant for every grant and not only for one from a replaced key. Then
B's grant says otherwise and the owner is asked. But nothing the tool shows says that M's grant was
never lawful. The owner chooses between two signed grants, and the newer looks like a move.

**Real hole or wording.** A real hole. WA-05 is not closed. I rate it above WA-05 for three
reasons: the false holder now stands inside the list that the owners sign; the same grants give the
same result at every later rebuild; and one form of it needs no vault.

**Smallest change.** Replace (b): "The tool applies the grants for one address in the order of
their serials, under the signer rule of ADR-013 point 4. A member's grant counts only if no earlier
grant, receipt or list entry gave the address to another account. Between two accounts, only an
owner-signed grant decides. A member's grant that fails this is shown as refused, with its
signer." Then (d) is left for real doubt.

### XA-02 (medium). A member who has lost the words loses the account at the next edge rebuild, and that can be avoided

**Attacks.** Section 8: "A member who has lost the words cannot make a card, even on a working
device. This account does not survive an edge rebuild."

**What is wrong.** *Checked.* The cost is a true consequence of the words check. It is heavy: lost
words cannot be replaced in V1, so such a member has a working account until a disk fails, and then
addresses that can never send again. It is also not needed. The words check protects an honest
member from an out-of-date device. It stops no thief, as the draft says: "His own program need not
ask for words." And a member without the words cannot have made a reset since losing them.

**Scenario.**

1. In the pilot one of two members lost the sheet a year ago. Phone and laptop work.
2. The edge's disk fails.
3. The app writes no card. The owner must end the account and make a new one.
4. Both of that member's addresses are receive-only for the life of the install.

**Real hole or wording.** An avoidable cost, not a hole.

**Smallest change.** A card without the words check, marked as such. The tool accepts it only when
the owner confirms, asks for a card from each device the member has, and keeps the longest chain
(step 6). It says what cannot be checked. This returns the residual of WA-01 for that member alone,
and gives no attacker a new move.

### XA-03 (medium). After both hosts are lost no mail is taken until the lift, because a rebuilt edge needs a snapshot that a restricted vault may not give

**Attacks.** Section 3: "A rebuilt edge also needs a routing snapshot before it takes any mail ...
Without a valid snapshot every row below is `451`." Section 5, VB-08, step 7. Design C, 3.5: "A
restricted vault exports none", and its VB-08 replay: "**Only now does the new edge take mail.**"

**What is wrong.** *Checked against ADR-016 points 1, 3 and 6 and design C, 3.1. Not read: the
table of point 11.* The cost is true as written. The lift comes after a restore, a comparison and
the owner's decisions, and after 72 hours more if the sheet was used. Senders give up after about 5
days. For *receiving*, the snapshot gives two things: authority for each destination ("only for
destinations that were authorised before contact was lost"), and a clock ("for every destination
once the snapshot has expired"). It carries grants, pins, KeyBundles, stops, suspensions, a
"mailbox full" flag and a client version. On an edge that has just taken the list, the list and the
cards give the authority, newer, and under the owners' signature. A suspension does not stop
reception. So only the clock is missing, and the list can start one.

**Scenario.**

1. Fire takes both hosts. Day 1: the edge is provisioned and has its list and every card.
2. Days 1 to 4: the backup is fetched and restored. The edge answers `451` to every sender, with
   every account live.
3. Day 4: the vault reports. By C's own rule an address on which the tables agree could receive,
   but the edge has no snapshot, so it still answers `451` for all.
4. Day 6: the lift. Mail first sent on day 1 has bounced.

**Real hole or wording.** An avoidable cost. I found no hole in avoiding it: the vault takes no
part, and whoever places the list is the bundle signer already.

**Smallest change.** "On an edge that has had no link in this epoch, the accepted list stands in
for the snapshot, for reception only, for the life of a snapshot counted from the moment the list
was accepted. The spool limits apply. Once the vault has reported, C's rule for HOLDING decides
address by address." The export of a snapshot by file in design B is then not needed either.

### XA-04 (medium). One member without a card blocks every new alias and account, and the only exits are to end that account or to rebuild again

**Attacks.** Section 3: "The install is *rebuilding* while at least one line of the list is
*held*." Event 9: "Anyone, an owner key included: refused." Section 5, VA-06: "nobody can make any
alias or account until B is brought in by a new rebuild, or her account is ended."

**What is wrong.** *Checked.* I looked for a deadlock and found none: event 7 always ends the
state. I found a lever. A held line with no head can never be filled in this epoch. So a member who
is away, or who will not hand over a card, stops all new aliases and accounts. The owner's choices
are to destroy that account for good, or to wipe the edge and hold every account again. A member
who returns one hour after the signing costs a full rebuild. The draft states the price. It does
not need to be this high.

**Scenario.**

1. An install of 30 rebuilds its edge. One member is abroad for three weeks.
2. The owner signs without that card, so that 29 people have mail.
3. For three weeks nobody can add an alias, and a new employee cannot get an account.
4. The member returns. The edge is wiped, and 30 accounts are held again until the new list is
   placed.

**Real hole or wording.** No hole. A cost and a lever, both larger than they need to be.

**Smallest change.** While *rebuilding*, the edge accepts a grant for an address outside the table
if the threshold signed it **and it came in a file placed on the edge**, never through the vault.
The party is then exactly the one that places the list (row 5), which could have put the address in
the list. Through the vault it would give row 12, the signers with the vault and no access to the
edge, an unreported alias of the absent member, which is what event 9 refuses. A held account still
goes live only by event 4. Also say
that the tool always puts the chain bodies in the hand-over file, so that the vault cannot keep an
account with a card held, and so cannot keep the install *rebuilding*.

### XA-05 (low). The residual of WA-01 has a bound that the draft does not use

**Attacks.** Row 9: "old sheet and old device together". Section 9: "Nothing that the device holds
can tell it that it is old."

**How bad.** *Checked.* It needs four things at once: the vault, a replaced key, a stale daily
list, and a member who kept a sheet she was told to destroy and types it into a device she no
longer uses. The thief then holds the account until the next rebuild epoch. That is small, and the
statement is honest. The same holds after a recovery in a fresh app from a compromised vault, which
can serve the old wrap and the old chain.

**The bound.** The new reset of step 4 cures it. A reset made now, on whatever chain the device
holds, ends in keys that only the member has. A replaced AIK and a replaced sheet can add nothing
after it, and the position beside it is taken.

**Real hole or wording.** A stated residual, and a small one. It can be made smaller at no cost in
the usual case.

**Smallest change.** When the tool cannot show that a card is fresh (the daily list is older than
its warning age, or the card's receipt is older than the number to set), it asks for the reset of
step 4 and not only for "another device".

### XA-06 (low, suspected). The reset in front of the owner needs a vault that can take the new wrap

**Attacks.** Step 4: "the member makes a new reset in front of the owner". Section 8: "no member's
app sees anything but 'no connection'."

A reset makes new words and a new wrap of the account key, and the vault stores the wrap. When the
vault is restricted or lost, the draft does not say whether the app may make a reset at all, or
where the wrap waits. VA-19 already asked how long a device keeps what a pending reset needs.

**Real hole or wording.** A missing rule. Without it step 4 cannot be carried out when both hosts
are lost.

**Smallest change.** One sentence: the app may make a reset with no vault, keeps the new wrap, and
shows the new words only when the vault has stored it; or step 4 waits for the vault.

### XA-07 (low). Small points

*Checked.*

- *Step 7 (e) and a replaced key.* A member's old alias grant was signed by an AIK that a later
  reset replaced. It "outranks nothing". Say that it still proves the member's own claim for (e)
  when a receipt agrees.
- *The account end's `serial`.* No counter is named for it.
- *An end signed under an earlier roster.* Event 7 asks for "the roster in force". An end that the
  vault holds as pending and that was signed before a roster change is then refused after a
  rebuild. Step 10 covers it only if the daily list or the owner device still has it.
- *The household exit.* "do not sign before both cards are there" is right. Add that this is also
  the only way not to meet XA-04.

### XA-08 (medium). Recovery on a closed account rests on the inference that round 1 broke, and it hands out the wrap with no check by a person

**Attacks.** Section 9, open point 5: "Design C lets it run recovery then, on one condition: the
vault's chain for it ends in the head that the owner's daily list names. That keeps a replaced
sheet out." Design C, 3.4: "The recovered app gets the wrap and the chain, and no session".

**What is wrong.** *Checked against both texts. Suspected in one point: that a reset wraps the same
account key again.* The condition shows that the backup was current when the daily list was made.
It says nothing about a reset after the list. This is the sentence of the old words-only path in
another place. After such a reset the backup holds the old wrap, so only the replaced words open
it, and the member's new words do not.

**Scenario.**

1. B makes a reset on Monday because her sheet was copied. The owner's newest daily list is from
   Sunday.
2. On Tuesday both hosts are lost. The backup is from Saturday. B's devices are lost too.
3. The edge is rebuilt. B has no card, so her line is held. The vault is restored and lifted.
4. The vault's chain for B ends in the head that Sunday's list names. The condition is met.
5. The holder of the old sheet runs recovery in a fresh app. The vault is honest and gives him the
   wrap. He opens it with the old words and holds B's account key.
6. B runs recovery with her new words. They open nothing. Her account is ended.
7. He has no session and no card. To go further he must be taken for B by the owner (row 10). But
   the key is his without any person having looked, and with a copy of the stored mail he reads
   it.

**Real hole or wording.** A real hole of medium weight. C states the residual in one line ("a
reset made after that list"). A says the condition "keeps a replaced sheet out", which is not so.

**Smallest change.** The owner is in this path already, since a card must follow. So the vault
releases the wrap of a closed account only on a permit that the owners sign for that account, by
the request file of design B. The tool asks first whether the member made a reset after the date
of the list. Correct the sentence in open point 5.

---

## 6. New findings on design B

### XB-01 (medium). Setting the roster by hand is offered when the attacker chooses, and the root of the chain is not named

**Attacks.** Section 3.2: "The app then needs a roster chain that contains this fingerprint, from
any carrier. It verifies the chain, puts that link in force without a wait, and drops the branch it
held." And: "The app offers it only while a link waits or while a receipt or a configuration does
not fit its own roster."

**What is wrong.** *Checked for the triggers. Suspected for the root.*

- Each trigger is in the attacker's hand. Anyone with the sheet can make a link wait at an app
  (row 2). The vault can show a configuration that does not fit.
- "It verifies the chain" does not say from where. If any chain that contains the fingerprint will
  do, the vault alone, with a telephone call, puts a roster of its own in force, with no key and no
  wait. If the chain must start at the first roster the app pinned, the caller needs the sheet or a
  removed owner key as well. That is still more than before: a removed key had power only over an
  app that was offline or recovering, and the sheet had to wait 72 hours in the open.
- An invite is used once, at a meeting that the owner arranged. This offer stands for the life of
  the app.

**Scenario.**

1. A thief has the vault and an owner key that was removed two years ago.
2. He signs a roster from the old link and a configuration with false edge keys. The vault shows
   the configuration to B's app. It does not fit, and the app offers the setting by hand.
3. He telephones B as the owner's helper and reads out a fingerprint. She types it.
4. His roster is in force at once. B's outgoing mail is sealed to his keys. No notice ran.

**Real hole or wording.** The residual is stated ("a member who is talked into it"). It is wider
than stated, and one reading of the text makes it a hole.

**Smallest change.** "The chain must start at the first roster this app pinned." The fingerprint is
scanned from the owner's screen and cannot be typed. The app shows in words what the new roster
changes: which owners leave and which join. Row 8 names a removed key with the vault and a call.

### XB-02 (low). One key can still give the edge a vault where the configuration named none

**Attacks.** Section 3.1: "it changes or removes any key that is already listed". Design C, E2:
"One that names a vault after one that named none counts too", with the threshold as its proof.

*Checked.* Naming a vault where none was listed neither changes nor removes a listed key. By B one
key may sign it. C assumes the threshold. The time with no vault is the time after a theft. One
stolen key of three, with a login, then links a vault of its own. The edge goes to HOLDING, and the
lift needs the threshold, so it ends as a denial.

**Real hole or wording.** A real gap between B and C, for a threshold above 1 only. It ends in a
denial.

**Smallest change.** "changes, removes, or adds a vault's keys or the identity key".

### XB-03 (low). "Always new keys" and the vault's first row say opposite things

**Attacks.** Section 3.1: "Provisioning always makes new keys ... A key file found on a blank host
is destroyed." The row above it: "*Make keys,* then *provision* with a configuration that already
lists exactly those keys".

*Checked.* On a vault, `init` or the restore tool makes the keys before provisioning. Read with the
rule, provisioning would destroy them.

**Real hole or wording.** Wording.

**Smallest change.** The rule is for the edge. For the vault: "the keys are those that `init` or
the restore tool made in the same run; any other key file is destroyed."

### XB-04 (low). Two remainders

*Checked.*

- *The clock after a restart.* "Then the wall clock alone decides." Somebody who can set the time
  from the network needs only one restart of the host, by any cause. Count the time the host has
  been up, across restarts, and let the wall clock lengthen the wait and never shorten it.
- *The question on INV-4* says that with a "no" the deadlocks "return". There is another way, which
  round 1 of the first review named under VA-14: a fifth identity for the owner device. It is worse,
  and it should still be named, so that the choice is put whole.

---

## 7. The two questions for the CEO

**WA-10.** *Put fairly.* It quotes INV-11 and the decision R-36, says what the signer can and
cannot reach, and says what "no" costs. Three things are missing from the residual:

- the same signers can now *end* any account for good (row 5 says so, the question does not);
- the exception is also used when an install is founded again, not only at a rebuild;
- with XA-02 unchanged, "yes" also means that an owner's rebuild ends the account of any member who
  has lost the words.

**WB-09.** *Put fairly,* with the precedent in B5.7, which I checked in round 1. The residual is
complete for hosts. Add one line: a placed file leaves no device identity in the audit trail, only
the login. See XB-04 for the sentence on "no".

## 8. The new mechanisms, attacked

| Mechanism | Result |
|---|---|
| Card only after the words match the chain head | **Holds for its purpose.** It protects an honest member from an old device. It is not a defence against a thief and is not claimed as one. Residual judged in XA-05; cost in XA-02 |
| The member's new reset in front of the owner | **Holds,** and is stronger than the draft uses (XA-05). An impostor with an old sheet who is taken for the member wins, as before (row 10). Gap: XA-06 |
| "A grant from a replaced or removed key outranks nothing" | **Right, and too narrow.** A current key that had no right to make the grant still outranks (XA-01) |
| Receipts only under a seal key the tool read back | **Holds.** A false configuration needs an owner key and the vault. It does nothing against an edge that was compromised and signs with the true key. The grants-first rule covers that, and open point 1 states the rest |
| Wiping the pin store and key file as the only way into a new epoch | **Holds.** Only root can do it, and root is total on the edge. No list from an earlier epoch fits. The cost falls on stragglers (XA-04) |
| The account end, by the threshold | **Holds.** `chain_head` stops a stale end. No epoch is needed. In a household one stolen key with the vault ends every account. Rows 5 and 12 say so, and founding again was already the end of that case (H35) |
| The filter grant signed by the present AIK | **Holds.** An older filter fails on the serial. A copied device with the present AIK can swap the filter, and could sign a new one in normal running |
| What ends *rebuilding* | **No deadlock. A lever** (XA-04). The vault cannot end it or, with bodies in the file, prolong it |
| Apps take a link or a cancellation from any carrier | **Holds.** The signature decides. New and stated: the sheet alone, or a removed key alone, can now reach an app by a file. The first runs 72 hours in the open. The second forks an app that was still counting |
| A member sets the roster by hand | **Needs two sentences** (XB-01) |
| Provisioning always makes new keys and a new epoch | **Holds** (WB-03). Words clash for the vault (XB-03) |
| The new edge takes the vault's newest snapshot by file | **No deadlock.** The vault signs it with the identity key and needs no roster for that. The edge checks it with the public half in its configuration. C lets one be exported and then waits for its acknowledgement over the link. A login can replay one that has not expired on a blank edge. It brings back no address, since the list is the authority. With XA-03 the step is not needed |

## 9. Removed mechanisms

*Checked by search of all three drafts.* Supplements, `finished`, the words-only path,
`recovery_hash`, `allowlist_hash` and configurations stored behind a waiting link appear only in
the lists of what was removed and in the status tables. No rule, row, field or replay depends on
one. Roster *links* are still stored behind a waiting link (B, 3.2 and FX-58). That is meant, and
FX-58 needs it. `seq` is gone from the list's signed fields.

One thing the search does not show. The words-only path is gone, but its inference is not. "The
chain ends in the head that the daily list names, so the words are current" now guards recovery on
a closed account (XA-08).

## 10. The stated costs

| Cost | True consequence? | Avoidable without a hole? |
|---|---|---|
| A member without recovery words does not survive an edge rebuild | Yes, of the words check | **Yes** (XA-02) |
| Both hosts lost means no mail until the lift | Yes, of the snapshot rule and of "a restricted vault exports none" | **Yes,** for the days before the vault reports and for every address on which the tables then agree (XA-03) |
| An admin cannot finish an offboarding without an owner | Yes. The end cannot be undone, and the CEO's rule gives an administrator suspension only | **No, and it should not be.** The cost is small: the admin's step already revokes the devices, suspends the account and stops its addresses. With a threshold of 2 each leaver costs two owner devices, which the choice of threshold settles |
| Every straggler costs a full rebuild; one absent member blocks new aliases | Yes, of one list for each epoch | **In part** (XA-04) |

## 11. Seams with the revised C

*Checked at the four points only.*

- **The account end.** A and C give the same record, `{install_id, account_uuid, chain_head,
  serial}`, by the threshold. A lift that ends an account carries an ordinary end, and A's line
  holds its hash. They agree. Remainder: XA-07, an end signed under an earlier roster.
- **The whole manifest.** A's list signs its hash, the bundle carries the body, and C's V3 and V4
  use it on a rebuilt edge. They agree. What is left is stated in both: a rollback that passes no
  manifest newer than the owner client's.
- **The threshold on the lift.** B asks for it and C has it. C's E2 also claims the threshold for a
  vault named after none, which B does not give (XB-02).
- **Recovery on a closed account.** A's open point 5 and C's 3.4 state the same condition: the
  vault's chain ends in the head that the owner's daily list names. The residual is in C: a reset
  made after that list. Then old words pass, and the app gets the wrap and no session (XA-08). A
  consequence that neither draft says in one place: after both hosts are lost, a member with words
  and no device needs the lift, then a recovery, then a card, then a second full rebuild.
- **Both designs and C** agree that the edge takes no mail before the lift after a double loss.
  That agreement is the cost in XA-03.

## 12. What I did not check

- Design C beyond the four seams.
- ADR-016 point 11, which XA-03 touches. ADR-009 on recovery. Whether a reset keeps the account key
  (XA-08).
- Whether a grant body holds the address text or its commitment. If it holds the text, the cards
  show the owner every alias of every member, which touches INV-11.
- The label and encoding of the account end, the host's report and the epoch field.
- The numbers that are still to set.
