# Attack on designs A and B

Reviewer: an independent agent with a fresh context, on Fable 5.2. Date: 2026-12-28.

**What was attacked.** `A-edge-rebuild.md` and `B-owner-material.md` in this folder, as they stood
on 2026-12-28. `C-restricted-vault.md` was read for the interfaces only. They were checked against
`fix-review-identity.md` (all of it), findings VB-05, VB-08, VB-09 and VB-35 of
`fix-review-storage.md`, the invariants in `spec/SPEC.md` B1.2, the CEO's rules in
`docs/company/decisions.md`, and single points of `adr/001`, `013`, `014`, `015`, `017` and `018`.
Nothing was run: this is a review of text. No web use. No Stalwart source was opened.

**Marks.** Each finding says *checked* (I walked it against the quoted text) or *suspected* (it
depends on a rule or a number the drafts leave open). Each says *real hole*, *deadlock*, *residual
understated* or *wording*.

---

## 1. Verdicts

**Design A: fit to become the basis after the listed changes.** The frame holds. Held and live, one
list, bodies taken by hash, no clock: I could not break these. The weak part is the one the drafter
named, the card. It proves that a file came from the member's app. It does not prove that the app
is up to date, and the words-only path rests on an inference that is false. WA-01 to WA-05 and
WA-09 must change before records are written from it. The verdict also depends on the CEO's answer
to WA-10, because the invariants and the CEO's rules are absolute.

**Design B: fit to become the basis after the listed changes.** The deadlocks of VA-04, VA-05,
VB-05 and VB-09 are gone, and the claim about a blank host held against every attack I tried. No
high finding. Six medium findings: three are missing rules, three are residuals stated too mildly.

## 2. Counts

| Severity | Design A | Design B |
|---|---|---|
| Critical | 0 | 0 |
| High | 1 (WA-01) | 0 |
| Medium | 9 (WA-02 to WA-10) | 6 (WB-01 to WB-06) |
| Low | 4 (WA-11 to WA-14) | 5 (WB-07 to WB-11) |

---

## 3. Findings on design A

### WA-01 (high). Out-of-date material from the member's own hand passes every check, and the account goes live under replaced keys

**Attacks.** Section 2, step 3: "A card from an old device fails here." Section 2, words-only path:
"If they are equal, no reset has happened since that list". Section 4, row 9: "Nothing, if the
member gave a card or the owner compared the words."

**What is wrong.** Step 3 catches an old card only when the tool holds a receipt newer than the
card's chain. The tool has two receipts: the one in the card and the one behind the owner's daily
list. The vault relays both kinds and can keep both old (VA-16). The second sentence is a false
inference. Equal hashes show that the words were current when the list was made. They say nothing
about a reset after it. After a reset, the only words that still match a stale list are the
replaced ones.

**Scenario, by card.** *Checked.*

1. A thief copied B's phone. B makes a reset on her laptop: new AIK, new words.
2. B's tablet has not been linked again. It holds the old chain and an old receipt.
3. The vault is compromised. It holds back new daily lists from the owner's app. The warning comes
   only after 48 hours, and "No rule here depends on it".
4. The edge is lost. B makes her card on the tablet, because it is at hand. The code matches on the
   call. Every check of section 2 passes: the chain verifies, and no receipt names a newer head.
5. The line names the old head. The vault supplies the chain cut at that head. Event 4: live.
6. The thief signs a rotation with the old AIK. Event 13 accepts it.
7. B's real reset is a second link at that position, and is refused. The draft's remedy is that she
   "signs it again over the newer link with the same words". That fails here. The edge's chain names
   the old recovery key, her new words derive another key, and she destroyed the old sheet as the
   app told her to. If she kept it, her new reset still travels through the vault. The repair that
   is left is a new seal epoch.

**Scenario, by words.** *Checked.* B has no device and kept both sheets. She reads the hash from
the old one. It equals the `recovery_hash` in the stale list. The tool "may use the list's own
head". Steps 5 to 7 follow. A holder of the old sheet who is taken for B gets the same result, and
that case is row 10. This case needs no impostor.

**Real hole or wording.** Real hole. It is VA-02 and VA-03 again, narrowed: it needs the vault, a
replaced key, a stale list and a slip by the member. Row 9 says a member's card closes it. It does
not.

**Smallest change.**

- The app makes a card only after the member enters the recovery words. It derives the recovery key
  and compares it with the one at the head of its own chain. If they differ, it says "this device is
  out of date" and writes no card. Every reset replaces the words, so current words pick out the
  newest reset. This adds no signed record.
- Rewrite the words-only sentence: "the words were current when the list was made". The tool asks
  the member whether they reset after the list's date, and says what a wrong answer costs.
- Row 9 reads "if the member gave a card from a device that holds the newest reset".

### WA-02 (medium). Step 3 refuses the honest member in the case row 19 claims to cure, and the account is held with no exit

**Attacks.** Section 2, step 3: "It refuses a card whose chain does not contain the head that the
newest receipt names." Row 19: "A reset in the member's card reaches it without the vault."
Section 3: "A held account whose list line is wrong or empty: a supplement."

**Scenario.** *Checked.* The link format is from ADR-001 point 6: each link names the hash of the
one before it.

1. A copied device holds B's current AIK and works with the vault (row 19).
2. It signs a rotation. The vault sends it to the edge and hides the link from B's app.
3. The edge is lost. The owner's daily list names the thief's rotation as head.
4. B's card holds her chain without that link. Step 3 refuses it as "from an old device".
5. B makes a reset. It sits on her last link, beside the thief's rotation. Her chain still does not
   contain the receipted head. The card is refused again.
6. A card from the thief's device passes every check. The tool now calls the member's card old and
   the thief's card good.
7. B stays held. Only the tool can write a head, and its rule refuses hers. No event in the table
   ends this.

**The same without an attacker.** *Checked.* Both hosts are lost, the backup is older than a link,
and the device that made the link is gone. No surviving app holds the chain up to the receipted
head. On the words-only path the daily list holds only a head hash, so nobody holds the chain body
at all, and "the tool may use the list's own head" gives a line that nothing can match.

**Real hole or wording.** Deadlock for one account. Nobody gains it. The member loses it: a new
account, and addresses that can never send again (H42).

**Smallest change.** Step 3 warns and does not refuse. The owner may accept a card that fails it
if the member makes a new reset in front of the owner. The edge needs no change: it checks the
chain against the line, not against receipts. This rests on the owner knowing the member, which the
design rests on already. For the case with no chain body, say that the account needs a new seal
epoch or a new account, or let a line whose head is a reset stand without the links before it. The
second is for the cryptographer.

### WA-03 (medium). Receipts are the only evidence for an address, and one of the three reasons for a rebuild is that the edge that signed them was compromised

**Attacks.** Section 1: "or an owner decides that the edge was compromised". Section 2, step 5:
"Address entries come from the newest receipt that names the address. The higher serial wins."
Section 9, open point 1.

This is my replay of VA-17, third point.

**What is wrong.** Open point 1 says the owner confirms `send_holder`, `assigned_by`, stops and the
catch-all history when the lost epoch "ended as compromised". Three things are missing.

- The holder and `may_send` of every address also come from receipts, and the higher serial wins.
- Steps 2 and 3 use receipts to refuse cards. A forged newer receipt makes the tool refuse the true
  card (WA-02).
- A compromise that nobody knew of is not marked. Whoever holds the edge can also wipe it and so
  cause the rebuild.

**Scenario.** *Checked against the text. Suspected in one point: the draft does not say against
which key the tool verifies a receipt.*

1. An attacker has root on the edge for a time, and one ordinary member account M.
2. The edge signs a receipt for M that shows a director's address with holder M, a high serial,
   `may_send` true and `send_holder` M.
3. The attacker wipes the volume. The owner rebuilds on a new host. Nothing marks the old epoch as
   compromised.
4. M's card carries the receipt. The higher serial wins. The owners sign the list.
5. The new, clean edge gives M the address for good. M receives its mail and sends from it. The
   rebuild that should end the compromise has made it permanent.

**Real hole or wording.** Real, of medium weight. Root on the edge is accepted as powerful. It is
not accepted as lasting past the loss of the host.

**Smallest change.** Apps keep their own signed grants, as VA-06's fix asked, and the card carries
them. The tool takes holder, serial and `may_send` from a signed grant where one exists, and from a
receipt only for what no key signs. It shows every address where a receipt and the grants disagree.
The edge still replays no grant. Say which configuration's seal key the tool accepts a receipt
under: the one the tool read back from that edge.

### WA-04 (medium). No event leads to a second rebuild, and two states of the edge have no row

**Attacks.** Section 3: "A live line that turns out to be wrong: no repair in this epoch. A new
seal epoch and a new bundle." Event 2: "Another list with `seq` 1, or one for another epoch: any
state: refused." Design B, 3.1: "Serving, *Provision*: refused. The pin store is not blank."

**What is wrong.** *Checked.* The only repair for a wrong live line is a new epoch. Event 2 refuses
its list, and B refuses the provisioning. The host must be made blank first. No row says who does
that, how, or what happens to the spool. Two more states have no row.

- *A volume put back to an older state.* ADR-001 point 7 had this case, and A replaces point 7
  whole. An older pin store is valid in itself: resets and stops are gone, and the edge serves.
  Section 1 does not list it under "When it applies".
- *A supplement with a `seq` the edge already holds and another hash.* Event 2 covers `seq` 1 only.

**Scenario.**

1. After WA-01 the owner learns that B's live line names a replaced key.
2. The owner signs a configuration for a new epoch and a new first list, and places the file.
3. Event 2 refuses the list. A supplement may not touch a live account. Provisioning is refused.
4. The table offers nothing more. The thief keeps the account until somebody wipes the host by a
   step that no record describes.

**Real hole or wording.** A missing rule. The honest path cannot be read from the table.

**Smallest change.** One event: "an operator with root wipes the pin store and the key file; the
host is blank". Say that this is the only way into a new epoch, that it holds every account again,
and what ADR-015 point 7 does with the spool. Add the rolled-back volume to "When it applies", with
the two receipts of VA-16 as its proof. Add the second supplement to event 2.

### WA-05 (medium). An alias whose receipt the vault withheld is left out of the list and is open to the first claim after `finished`

**Attacks.** Section 2, step 5: "An address that a card claims and no receipt shows is left out,
and the tool says so." Section 6: "Before that it shows the change as pending." Row 14: "Residual
only for a member the owner chose not to wait for."

**Scenario.** *Checked.*

1. B claims `x@`. The edge installs it and mail flows.
2. The vault withholds the receipt. B's app shows "pending". The alias works, so B does not mind.
3. The edge is lost. B gives her card. No receipt shows `x@`, so the tool leaves it out.
4. The owners set `finished`. B was asked, and nothing looks missing.
5. The attacker's member account claims `x@`. The vault relays that grant first and holds B's.
6. The attacker holds `x@` and is its `send_holder`. This is the scenario of VA-06.

**Real hole or wording.** Real. Row 14 limits the residual to an absent member. It also covers a
present member whose receipt was withheld.

**Smallest change.** The card carries the member's own grant for each address (WA-03). An alias
that a card proves by grant, and that no receipt and no other card gives to anybody else, goes into
the list with `assigned_by` `holder`. The app warns when a change stays pending for more than a
day.

### WA-06 (medium, suspected). The code that owner and member compare can be matched by search if it is short

**Attacks.** Section 2: "Both screens then show the hash of the card". Section 7: "The length of
the code ... Longer is harder to forge and more tiresome to read aloud."

**What is wrong.** The card is "not a new kind of signed record", so its bytes are free. Somebody
on the path between member and owner knows the member's code. They can vary a false card until its
code is the same. Each try costs one hash. A code of 40 bits falls in minutes, and one of 64 bits
falls to a rich attacker. The draft names the trade and not this model.

**Scenario.** A member mails the card through another mail service. The attacker on that path swaps
it for a card that ends in his rotation and shows the same eight characters.

**Real hole or wording.** Suspected: it depends on the number, which is not set.

**Smallest change.** State the model with the number: the attacker knows the target and searches
offline. Then either at least 80 bits, or a code from a slow hash over a fixed encoding of
`{account_uuid, head_hash, hash of the newest receipt}`.

### WA-07 (medium). The threshold signs the list, but only one owner checks the cards

**Attacks.** Section 8, step 6: "Sign with the threshold of owner keys." Row 4: "One owner key,
threshold 2 or more ... Cannot sign a list." Section 5, VA-01, step 6.

**What is wrong.** *Checked.* The comparing of codes is done by whoever builds the bundle. No text
says what the second signer sees or verifies. A fabricated chain looks valid in itself, because
"the line vouches" for the first link. So one dishonest owner builds a list with a head of his own
for B, and the second owner signs what the tool shows.

A second point, *checked*: the threshold is that of the roster which root marked on the blank edge
(design B, 3.1). An owner whose key was the only one in an older roster needs only whoever
provisions the edge. "With three owners, one stolen key cannot sign a list at all" needs that
condition.

**Scenario.**

1. An install has three owners. One of them, or a thief with that key, builds the bundle.
2. For B's account the bundle holds a chain made from nothing: a binding and an AIK of the
   builder's own. The tool on the second owner's device verifies the links. They verify.
3. The second owner sees 250 lines, no warning, and signs.
4. The edge takes the list. B's new mail is sealed to the builder's key.

**Real hole or wording.** Residual understated. The threshold is the main new defence against
VA-01 and the text does not make it bite.

**Smallest change.** Each signing owner's tool runs section 2 again, against the daily list of that
owner's own mail app, and shows every line that differs from it. A line whose chain does not
contain that list's head needs that owner's own comparison with the member.

### WA-08 (medium). Any second card for an account empties its head

**Attacks.** Section 2, step 7: "If two cards for one account end in different links, the tool
writes an empty `head_hash`". Section 5, VA-03, step 7.

**What is wrong.** *Checked.* The rule does not say that only a card whose code was compared
counts. Every object in a card passed through the vault, so the vault, or any holder of a replaced
key, can make a valid card for any account. If the owner imports it, that account is held.

**Scenario.** The vault mails the owner a card for each of 20 accounts, each ending in a link older
than the true head or in a forged rotation. The tool empties 20 heads. Their mail bounces after
about 5 days.

**Real hole or wording.** Wording, with a real denial behind it if built as written.

**Smallest change.** A card counts only after its code was compared. Of two compared cards, the
tool keeps the one made with the current words (WA-01) and names the other as a warning.

### WA-09 (medium). The list can bring back an ended account, and two more fields that C needs are missing

**Attacks.** Section 9: "read in its draft of 2026-12-28 and not yet built in". Design C, 3.7 and
section 9, "What this needs from design A", items 1 to 3.

**What is wrong.** *Checked.* The line has no field for an account that has ended. C makes "no
such account" final only if the edge holds the end. After a rebuild it holds none. The owner
client's backup record and the mark "a lift is outstanding" are also missing, so a vault that was
rolled back while the edge was rebuilt passes C's event V3: the new edge has nothing to show it.

**Scenario.** A member was offboarded last month. The edge is rebuilt. Their app still holds a
chain and makes a card. A hurried owner imports it. The account is live again, and its stored mail
on the vault has an owner.

**Real hole or wording.** A real gap at the seam. Both drafts name it and neither closes it.

**Smallest change.** Add `ended` to the line, with the rule that an ended account never matches.
Add the backup record and the outstanding lift to the signed fields. Replay C's V3 and E1 with
them.

### WA-10 (medium). The residual of row 5 crosses an invariant and a CEO rule, and only the CEO can accept it

**Attacks.** Row 5: "It can write its own head for any account". Section 4: "So every record that
says an owner key 'cannot reset a pin' ... needs the words 'except through the list that the owners
sign at an edge rebuild'."

**What is wrong.** *Checked.* The residual is stated honestly and I found no way to remove it: a
blank edge has only the list. But INV-11 says no admin can modify another account's keys or
devices, and the CEO ruled that an administrator has no authority to enrol devices for an account
or send as its owner. In a household the owner is the administrator. The invariants are absolute
(B1.2), so an exception is a change request and a decision of the CEO, not a sentence added to four
records.

**Scenario.**

1. In the pilot, one person holds the owner key and runs both hosts.
2. That person wipes the edge, signs a list with a head of their own for the other member, and
   places it.
3. The edge's software now seals the other member's new mail to that person's key and takes their
   submissions as the member's. No rule was broken: the list allowed it.

**Real hole or wording.** A stated residual, not a new hole. What is missing is the authority to
accept it.

**Smallest change.** A `ceo-decision` with the text of row 5 and of "The household, said plainly",
and a change request that names INV-11. Until then the residual is proposed, not accepted.

### WA-11 (low). `allowlist_hash` tells an owner more than the draft says

**Attacks.** Section 9, open point 2. *Checked.* The draft names the testing of a guess. Two more
things leak with no guess: that an alias has a sender filter at all, and each time it changes
(`allowlist_serial` and the hash both move). The daily list sits in an owner's mail app, and INV-11
names metadata. A random field in the grant ends the guessing and not these two.

**Smallest change.** Either accept and state all three, or drop the hash: the edge takes the
`allowlist` grant with exactly the listed `allowlist_serial`, signed by a key in the account's live
chain. Then the list carries a serial only. For the cryptographer.

### WA-12 (low). The card gives the owner another account's device list

**Attacks.** Section 2: "its newest KeyBundle and its device list". *Checked.* INV-11 names
devices. The member hands the card over, but must do so to get mail back. The tool needs the
KeyBundle for the floor. It needs the device list only when both hosts are lost.

**Smallest change.** The device list travels in the card only when the vault is lost too. Say so
beside INV-11.

### WA-13 (low). Events 3, 15 and 16 are defined again in design C, with another answer

**Attacks.** Event 15: "Any, account held or live ... Applied and stored." Design C, 3.1, edge
HOLDING: "None applied before the lift". *Checked.* When the edge is rebuilding and the vault is
restricted, both tables apply. A says a stop is applied. C says it is not. C also moves the bodies
of event 3 into its report and delays event 16 until after V8.

**Smallest change.** One sentence in A: "While the edge is holding (design C), events 15 and 16
wait for the lift, and event 3 takes bodies from the report."

### WA-14 (low). Small rules that are missing

*Checked, each against the quoted place.*

- *The release has no epoch.* "Why the seal epoch goes into every grant": the release of ADR-013
  point 4 is `{label, install_id, addr_commit, from_account, to_account, serial}`. Serials come back
  through the list, so an unused release signed before the loss still fits a new grant.
- *What a supplement must name.* The signed fields hold `sha256(roster)` and
  `sha256(configuration)`. Events 6 to 8 say "as event 1". Say that both must be the ones in force
  when the supplement is placed.
- *Row 20* says "the address comes back as it was". Add that the repair is a new epoch, because an
  owner's move leaves `send_holder` with the member who hid the change.
- *Event 6* refuses a whole supplement that touches an address of a live account. One owner key can
  move an address of a held account to a live one at any time. The tool must read the edge back
  before it builds a supplement.
- *The address text.* The card holds commitments and no text. Section 6 covers this at `RCPT`. Say
  that the edge stores a text it has proved there.

---

## 4. Findings on design B

### WB-01 (medium). Against the sheet and the vault, a cancellation cannot reach an app, and an app on a wrong branch has no exit

**Attacks.** Row 10: "keeps the owner's app and the cancellation in the dark". Section 3.2,
"Forks": "Nothing merges them." Section 9: "Apps have no direct path." Open point 1: "I left it
out".

**What is wrong.** *Checked.* The 72 hours are worth something only if a cancellation can arrive.
A host gets one by file. An app gets one from the vault and from nowhere else. So members see the
notice, call the owner, the owner signs, and the vault drops it. After 72 hours every app follows
the thief. The louder warning is "never a gate". The same gap is behind row 8: an app that took a
late cancellation from a removed key holds a chain that the true owners will never extend. The
draft gives a host an exit (made blank) and an app none.

**Scenario.**

1. A thief has the owner's sheet and the vault. He shows the apps R2.
2. A member sees "the owners of this install are changing" and calls the owner.
3. The owner cancels R2 and places the cancellation on both hosts. The edge never held R2.
4. The vault does not pass the cancellation on. After 72 hours the apps take R2, then a
   configuration with false edge keys. Their outgoing mail is read.

**Real hole or wording.** The residual is stated. The remedy is missing, and it is cheap.

**Smallest change.** An app takes a roster link or a cancellation from any carrier: a file or a
code that the owner hands over. The signature decides, as it does on a host. Add the step that
open point 1 left out, as the exit for an app on a wrong branch: the member sets the roster in
force from a fingerprint that the owner gives in person, as an invite does. With these two, the
CTO's ruling that a restricted vault serves no app costs nothing (section 7).

### WB-02 (medium). A fork is repaired by making the host blank, which for the edge is a full rebuild

**Attacks.** Section 3.2, "Forks": "The host that took the wrong roster is made blank and
provisioned again." Open point 5.

**What is wrong.** *Checked.* A blank edge is design A's rebuild: a new seal epoch, every account
held, a card from every member, new DNS. A blank vault is design C's restore and lift. The draft
gives the remedy in one line and its cost nowhere. Two owners with a threshold of 1 can cause it by
accident. So can one owner who places a quick roster on one host while a sheet-signed one waits on
the other: each host keeps the first it verified, and no later roster is valid on both.

**Scenario.** Two owners each add a device key on the same evening. One file reaches the edge
first, the other the vault. Each refuses the second. The install is repaired by a full edge
rebuild.

**Real hole or wording.** No secrecy is lost. It is a cost that is not stated, and a slip can
cause it.

**Smallest change.** State the cost. The tool refuses to sign a roster while any host has not
reported the last one in force. For two owners, the tool asks for both signatures on a roster
change, or the guide says that one owner signs rosters.

### WB-03 (medium). A pin store that is lost while the key file survives is "serving" by design B and "not serving" by design A, and an old list fits it

**Attacks.** Section 6: "Whether the host is blank, keyed or serving: follows from the pin store".
Section 3.1, *Keyed*: "It has made its own keys ... The configuration does not list them". Design
A, section 3: "Before the first bundle is accepted the edge is not serving at all", and event 1.

**What is wrong.** *Checked against both drafts. Suspected in one point: neither says whether
provisioning makes new keys when a key file exists.* If it does not, the newest configuration
already lists the host's keys. By B the host is serving. By A it holds no list, no rebuild epoch
and no `finished`. The first list of that epoch, signed at the last rebuild, is a valid event 1:
same `edge_id`, same epoch, a configuration that lists these keys. The tool keeps "a copy of each
bundle", so an honest operator is likely to place exactly that file.

**Scenario.** The pin store is damaged and the key file is not. The operator provisions the host
and places the bundle kept from last year's rebuild. Every account that made a reset since then is
live under its replaced keys. With the vault and an old key, that is VA-03.

**Real hole or wording.** A real hole if keys are kept, wording if they are always made new. The
drafts must say which.

**Smallest change.** "Provisioning always makes new keys and a new seal epoch. A key file found on
a blank host is destroyed." Then the state follows from one fact, and the two drafts agree.

### WB-04 (medium). The replay of VB-05 treats a theft as a loss

**Attacks.** Section 5, VB-05: "A burglary takes the vault and the only owner key ... **The lift is
within reach.**" and "Remaining cost: apps that had only R1 count their own 72 hours."

**What is wrong.** *Checked.* The key was stolen, not lost. For at least 72 hours the old roster is
in force on the edge "with all its powers". In that time the burglar holds:

- the threshold of the roster in force, since the owner was alone;
- the stolen vault, whose link keys the edge still pins;
- very likely the operator's login, which was on the same computer.

He can cancel R2 if he can place a file (H35). With the stolen vault as carrier he can sign an
`account` grant for an account of his own and move any address to it, and so read new mail. He can
take the spool, which is then gone from the edge. Nothing owner-signed can take the old vault out
of the configuration before R2 is in force.

**Scenario.**

1. The burglar starts the stolen vault somewhere else. The edge accepts its link: the keys are
   pinned.
2. He signs, with the stolen owner key, an `account` grant for an account of his own and a move of
   a member's address to it. The stolen vault carries both to the edge.
3. The edge accepts them. The roster that lists his key is in force there for 72 hours more.
4. New mail for that address is sealed to him. The stolen vault takes the spool and acknowledges
   it.
5. If he also has the login, he places a cancellation of R2, and the owner's 72 hours never end.

**Real hole or wording.** Residual understated. The replay ends as if the case were closed.

**Smallest change.** Say it in the replay and in section 8. Add a first step to section 3.4 for a
theft: the operator blocks the vault link on the edge host and changes the logins, before anything
is signed. Say that if the burglar cancels R2, the end is founding the install again (ADR-014
point 7).

### WB-05 (medium). One owner key signs a configuration, and the configuration now names the vault

**Attacks.** Section 2: "The configuration gains one thing: the vault's link keys". Row 5: "Signs
configurations, grants and moves, as today." ADR-014 point 3: "Any one owner in the current roster
may sign configuration".

**What is wrong.** *Checked.* Row 5 says "as today". It is more than today. With three owners, one
stolen key and a login on the edge can now place a configuration that lists other vault link keys.
The edge drops the true vault and goes to HOLDING (design C, E2). With no report it answers `451`
for every recipient. A configuration that leaves out the edge's own keys takes the edge out of
service. An honest owner can sign the next configuration, but the way back out of HOLDING is a
report and a lift.

**Scenario.**

1. One of three owner keys is copied, with the operator's login.
2. The thief places a configuration with link keys of his own.
3. The edge is HOLDING. The true vault is cut off. All mail is deferred.
4. The owners place a correcting configuration. That is E2 again, and the install needs a lift.

*Suspected, and not shown:* that the thief can go further and get a lift accepted. C takes a report
only on the vault's own signature, and a stolen owner key without the sheet has no identity key (C,
row 21). C lets one owner key sign a lift, and a lift can `end` an account. So if the identity key
is also known, one key below the threshold ends accounts. I did not find where the edge learns the
identity key.

**Real hole or wording.** Residual understated: a lasting denial by one key below the threshold,
through a field that B adds.

**Smallest change.** A configuration that changes the vault's link keys or removes an edge needs
the threshold. Row 5 names what one key can do with a login. C's lift takes the threshold too, as
its own open choice 4 suggests.

### WB-06 (medium). The rule against provisioning under a waiting roster has no stored fact, stops no thief, and costs the honest owner 72 hours without an edge

**Attacks.** Section 3.4: "A host is never provisioned under a roster that a running host still
holds as waiting. That is the whole rule for VA-04." Section 5, VA-04 scenario A, step 4 and the
last paragraph.

**What is wrong.** *Checked.* A blank host cannot check the rule: it is told. A thief ignores it
(row 4). So it binds only the honest owner, in scenario A, where the edge is lost. For 72 hours no
edge exists and no mail is taken. That leaves "about 2 days for the rebuild" before senders give
up, and the rebuild needs a card from every member. Without the rule, the new edge is provisioned
at once with R2 in force, takes the list, and spools sealed mail for live accounts. The vault does
not know the signer of its configuration for 72 hours, so no link comes up and nothing is handed
over. That is what row 4 gives a thief already.

**Scenario.**

1. A sole owner loses the owner device and the edge on Monday. The key is lost, not stolen.
2. The sheet signs R2. The vault counts until Thursday. No edge exists, so no sender is answered.
3. On Thursday the edge is provisioned. Two members are away, and their cards come on Sunday.
4. Mail first sent on Monday has bounced.

**What the rule does avoid.** One fork. If the old key was stolen and its holder cancels R2 at the
vault after the edge was provisioned under R2, the edge and the vault differ, and the edge is made
blank again. But that holder can cancel during the wait just as well, and then H35 applies and the
install is founded again in either order. So the rule saves one wasted rebuild in the case of a
theft, and costs three days of mail in the case of a loss.

**Real hole or wording.** The rule costs more than it protects, and no stored fact stands behind
it.

**Smallest change.** Replace it with: "A new edge may be provisioned under a roster that the vault
still counts. It receives and spools. The link comes up when the vault's own 72 hours end. If the
old key may be in other hands, wait." The tool asks which case it is. Keep the read-back.

### WB-07 (low). A signed file that the owners chose not to use stays usable by anyone with a login

**Attacks.** Section 2: "Somebody who can only place files can replay old ones, and old ones are
refused by serial and version." *Checked.* A file that was never placed is not old. A supplement, a
cancellation, a lift or a list with `finished` that the owners signed and then set aside can be
placed later by anyone with a login and a copy.

**Smallest change.** The tool treats every signed object as in force from the signing. To withdraw
one, it signs and places a successor that uses up the serial. It keeps a list of what was signed
and not yet read back.

### WB-08 (low). The owner device takes in files from parties in doubt

**Attacks.** Five sentences: "The device that holds an owner key never connects to anything."
Section 3.5. *Checked.* It reads cards from members, a differences file written by a restored
vault, and request files with host keys. Those are untrusted parsers on the most sensitive device
(INV-5). Section 7 sets a size limit for hosts only. A host's public keys in a request file are
"not proven", and the draft does not say that the owner compares them by eye with the console.

**Smallest change.** A size limit and a budget for every file the tool reads. The tool shows each
fingerprint it is about to list, and the owner compares it with the host.

### WB-09 (low). INV-4: the reading is fair, and it needs the CEO's word

**Attacks.** Section 3.5: "I read INV-4 as not touched." *Checked.* The spec has a local command
that is authorised by an owner signature and not by a device key: `inkfoldmail-admin unlock` "must
be signed by an owner's config-signing key" (B5.7). So the reading has a precedent. Three unsigned
things do change state through the command: the mark for the roster in force, the bodies that a
list names by hash, and the identity key on its medium. The first is root's word on a blank host.
The second is covered by a signed hash. The third is a secret with no check stated.

**Smallest change.** A change request that adds to INV-4: "a command run on the host changes state
only on an owner signature, or on a blank host". A negative test for each kind of file. A check of
the identity key against its public half in the configuration.

### WB-10 (low). The read-back and the louder warning both pass through the party in doubt

**Attacks.** Section 3.1: "The report comes back as a file or on the console." Section 3.2: "the
next fresh receipt of an edge it already trusts". *Checked.* The operator carries the report, and
it has no signature. The vault carries the receipt and can withhold it. Neither fails open, but
both are weaker than they read.

**Smallest change.** The host signs its report with a key the owner has checked. The app treats
"no fresh receipt while a link waits" as the louder warning too.

### WB-11 (low). Small rules that are missing

*Checked, each against the quoted place.*

- *A configuration with no vault.* When both hosts are lost and the edge is rebuilt first, the
  newest configuration names the lost vault's keys. If that vault was stolen, the new edge would
  pin the thief. Say that a configuration may name no vault.
- *The vault at first setup.* In 3.3 step 2, `init` makes the vault's keys before any
  configuration exists, and configuration 1 already lists them. Table 3.1 has no row from blank to
  serving, and "nothing starts" (INV-8) needs a word on `init`.
- *The clock.* "Whoever can do that controls the host or the device." Time from the network is not
  authenticated on most hosts. Count with a clock that cannot be set from outside while the host
  runs, and take the later of the two readings.
- *"Root, once."* Root can wipe the pin store and provision again at any time. The word "once"
  promises more than the table gives.

---

## 5. The points the drafter was least sure of

| Point | Result |
|---|---|
| (a) The card rests on the owner knowing the member and comparing a code | **Broken in part.** The code proves the file, not that the app is current (WA-01). It refuses the honest member in one case (WA-02). A short code can be matched (WA-06). Only one owner compares (WA-07). The residual "the owner is talked out of the check" is honest |
| (b) A blank host is told by root which roster is in force | **Tried, not broken.** Section 6 below |
| (c) Supplements give a held account a head at any later time | **Holds as stated.** It needs the threshold and a login. It is row 5 and no more. A held account is open to it for good, which WA-02 makes more common. See WA-07 for what the threshold is worth |
| (d) The sheet with a compromised vault | **Residual honest, remedy missing** (WB-01) |
| (e) An app kept on an old roster by the vault and a removed key | **Residual honest and wider than it reads.** Every recovery starts from the roster in the wrap, so every recovering member is exposed for as long as nobody compares a fingerprint. The app has no exit (WB-01) |
| (f) A placed file and INV-4 | **Fair reading**, with a precedent in the spec. It needs the CEO's word (WB-09) |
| (g) The allowlist hash and INV-11 | **Leaks more than stated** (WA-11). Can be removed |
| (h) Every grant names an epoch, and delegations end at a rebuild | **Holds.** Signing ahead for the next epoch gains nothing, because the signer is judged when the grant arrives. The release is the one object left out (WA-14) |

## 6. What I tried to break and could not

**Design A.** *All checked against the text.*

- *VA-01.* A vault frame carries no list. One key below the threshold signs none. A second first
  list is refused and reported. What is left is row 5, and WA-07.
- *VA-02 and VA-03, with a true and fresh list.* A cut chain does not match. A reset or a rotation
  on a held chain is refused and nothing is stored, so no position is taken. No confirmation
  exists to forge. With a stale list they return as WA-01.
- *VA-06, while rebuilding.* Events 9 and 10 refuse every claim outside the table. The vault ends
  nothing by asking for receipts or by waiting. After `finished` it returns as WA-05.
- *VA-15.* Every frame the earlier list left out has an event: stops and suspensions (15),
  rotations of a live account (13), receipt questions (17), rosters and configurations by file.
- *VA-16.* A needless rebuild gives nobody an account. It still makes the window for WA-01.
- *VA-18.* The floor alone is checkable. A replay below the truth and above the floor needs the
  current AIK, which can sign a new bundle anyway.
- *VB-08 and VB-35.* The hand-over file ends the circle, and an alias no longer waits for a
  colleague.
- *Bodies by hash.* Each link names the one before it, so the head fixes the whole chain. A carrier
  cannot change, shorten or lengthen it.
- *Event 16.* A false word from the vault lets a suspended account send. The vault can lift a
  suspension in normal running, so nothing is added.
- *The epoch in grants.* Old grants, ended delegations and grants of a removed key are refused.

**Design B.** *All checked against the text.*

- *The blank host.* I tried the sheet with root on a new edge; one key of an older roster with the
  person who provisions; and a swapped file given to an honest operator. In each, the false roster
  gives the edge's software nothing that root on the edge lacks: mail in the clear and the domain
  key. The vault and the apps refuse the edge's configuration, or the read-back shows the roster.
  The claim holds because root on the edge is already total. It would fail if a later design gave
  the edge a secret that root cannot reach.
- *VA-04, both scenarios.* No verifier needs a receipt from an edge it does not yet trust.
- *VA-05.* The configuration is placed on the edge it opens.
- *FX-58.* A successor stands behind the waiting link and is void with it.
- *FX-12, on hosts.* A rebuilt edge and a restored vault are told the roster in force, and a late
  cancellation is refused. On an app it is row 8.
- *FX-41.* Reopened on purpose for a blank host, and covered by the claim above.
- *VB-09.* New link keys, listed in a configuration placed on the edge. A holder of the repository
  password alone gets no link.
- *One wait for a chain received whole,* and *waiting stops nothing.* I found no shortcut and no
  block.

**Replays with a mixed result.** *Checked, except where marked.*

- *VA-11.* Not changed by either draft. A copied device with the current AIK and an owner key still
  give a release for good (A, row 16). The receipt now shows `send_holder`, which is a gain. The
  delay is still open, and the release carries no epoch (WA-14).
- *VA-12.* The delegation attack is closed if the first list of a founded-again install holds the
  old addresses: events 9, 11 and 14 then refuse the administrator. B's step 6 in 3.3 says the list
  is "empty and has `finished` set", and only B's table of findings says otherwise. The re-anchor
  is not walked in either draft. *Suspected:* with a line present, event 14 refuses the re-anchor's
  `account` grant, so each member re-anchors through a card and a supplement, and `finished` must
  wait for all of them. The vault's own check on a re-anchor is still open, as A says.
- *VA-14.* Closed by files, on the reading of INV-4 in WB-09. No device call to a restricted vault
  is needed.
- *VA-17.* For rosters it is closed: nobody judges a receipt to put a roster in force. For facts
  the edge made it is WA-03.

## 7. Residuals, seams and what could go

**Residuals.** A's "The household, said plainly" is honest and complete. I would add one line: with
root on the edge that person needs no rebuild and leaves no trace at all. B's row 6 is honest.
Stated too mildly: A rows 4 (WA-07), 9 (WA-01), 14 (WA-05), 19 (WA-02) and 20 (WA-14); B row 5
(WB-05), row 8 (no exit, WB-01) and the VB-05 replay (WB-04).

**Seams between A, B and C.**

- A lacks the three fields C asks for (WA-09).
- Stops and suspensions on a holding, rebuilding edge are defined twice (WA-13).
- The state of an edge with keys and no list is defined twice (WB-03).
- B puts the vault's link keys in a configuration that one key signs, so one key can put the edge
  into C's HOLDING. C also lets one key sign the lift (WB-05).
- A's list names the hash of one configuration. B's order for both hosts lost needs a configuration
  before the vault has keys (WB-11, first item).

**The CTO's ruling: a restricted vault serves no app.** *Checked.* The cost is smaller than B and C
say. An app cannot send only if "the only configuration it can use for the current edge stands
behind the waiting link". In VB-05 the edge is unchanged, and the app's old configuration still
lists its keys. So the app sends, with a warning about a newer configuration. The full cost, 72
hours without sending after the lift, falls only when the edge was also replaced under the new
roster. During the restriction no member sees "the owners are changing", so the edge's own notice
to the operator is the only alarm. I found no hole that the ruling opens. With the file path of
WB-01 the cost is nil.

**What a two-account household pilot could do without.** None of these opens a hole there.

- *Delegations,* with their epoch field and their end at a rebuild. A household has no delegated
  administrator.
- *Supplements and the `finished` mark.* Both members are in one house. One list for each epoch,
  always finished. A missed member means a new epoch. This removes events 6 to 10 and point (c).
- *The words-only path and `recovery_hash`.* A member with no device waits for a new epoch after
  recovering. The draft itself says the field "adds nothing once the head matches".
- *`allowlist_hash`,* if per-alias sender lists are not in the pilot, or by the serial rule of
  WA-11.
- *Catch-all fields in the domain entry,* if the pilot domain has no catch-all.
- *Configurations stored behind a waiting link,* and the louder warning. With one owner the only
  delayed roster is the sheet's, and the owner can sign the configuration after the wait.
- *Thresholds above 1 and the rule on two successors between owners.*

## 8. What I did not check

- Design C beyond its interfaces. Another reviewer has it.
- Rulings X-8, X-9, X-16, X-20, X-23 and X-29 in full. I read the findings they answered and the
  lines of `resolutions.md` on FX-12, FX-41 and FX-58.
- ADR-016 and ADR-018 beyond the points the drafts cite. ADR-006, ADR-007 and ADR-019 not at all.
- Whether the device list a live account publishes is tied to its KeyBundle on a rebuilt edge. The
  line has a floor for the KeyBundle and none for the device list.
- How an invite carries the roster fingerprint and who can alter it (B, row 16).
- Labels, key derivations and encodings. The cost of the commitment test at `RCPT` under load.
- Whether root on a running edge can in fact reach the sealed keys. The claim about a blank host
  rests on the records saying so.
- The numbers. WA-06 depends on one that is not set.
