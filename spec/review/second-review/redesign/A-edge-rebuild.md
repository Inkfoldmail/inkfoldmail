# Design A: rebuilding the edge

Status: revised after the attacks in `attack-A-B.md` and `attack-A-B-round-2.md`. Not accepted.
Date: 2026-12-28.

**The design in five sentences.** A rebuilt edge knows nothing. The owner's tool gives it one signed
list that says, for every account and every address, exactly what must come back. The vault may only
supply bytes that the list fixes. An account is either *held* or *live*, and one event joins the
two: its pin chain ends in exactly the hash the list gives. No clock releases anything, and a wrong
list is replaced only by starting again.

**Where the direction did not work as given.** "Accept a chain only when its head equals the list's"
does not stop a list that is out of date. If the list is older than a member's reset, a vault that
cuts the chain at the listed head matches it exactly, and the replaced key is live again. The list
must therefore be made fresh when it is signed, by a party that is not the vault. This design uses
each member's own app for that (section 2, "the card"). A member with no card stays held.

## The findings of the attack

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| WA-01 | Closed, with one residual | Section 2, "The card": no card unless the words entered match the head of the app's own chain. Residual: old words typed into an old device, or a card made without the words (row 9) |
| WA-02 | Closed | Section 2, step 4: a warning, and a new reset in front of the owner. Where no chain body exists: a new account (section 3, last table) |
| WA-03 | Closed, with two residuals | Section 2, steps 3 and 7: signed grants first, receipts only under a seal key the tool read back. Residuals: facts no key signs (section 9, open point 1), and a lost owner device (step 3) |
| WA-04 | Closed | Section 3, event 8; section 1, "When it applies" |
| WA-05 | Closed after round 2 (XA-01) | Section 2, step 7 (b) and (e); section 6, "What makes the card complete" |
| WA-06 | Closed, number to confirm | Section 2, "The code"; section 7 |
| WA-07 | Closed | Section 2, "A second signer". Works only with a threshold above 1, which the CEO decides |
| WA-08 | Closed, with a departure | Section 2, steps 1 and 6. The tool cannot see which words were typed, so a fork is settled by a reset it can verify |
| WA-09 | Closed | `ended` and the hash of the backup manifest in the list; events 4, 7 and 14; the replay in section 5 |
| WA-10 | **Open** | Only the CEO can accept it. Question at the end of section 9 |
| WA-11 | Closed, with one residual and one departure | `allowlist_hash` is gone; event 12. The serial still shows that a filter exists and when it changes |
| WA-12 | Closed | Section 2, "The card": the device list only when the vault is lost too |
| WA-13 | Closed | Section 3, "While the edge is holding" |
| WA-14 | Closed | Release: section 6 and event 12. Row 20. Address text: section 6. Its two points on supplements fell away with them |

**The second attack.**

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| XA-01 | Closed after the review (YA-01), with one residual | Section 2, step 7 (a), (b), (d) and (e); section 5, XA-01; the tests at the end of section 6. Residual: two members' own claims with no receipt, or one such claim while an account has no card, where the owner has to choose (row 14) |
| XA-02 | Closed: the cost is avoided | Section 2, "A card without the words"; section 8. Residual in row 9 |
| XA-03 | Closed here: the cost is avoided | Section 3, "The list stands in for the snapshot". Design C matches (its "Seams with A and B") |
| XA-04 | **Not in force, waits for the CEO** (WA-10 and WB-09) | Section 3, event 9 and the box "Only if WA-10 and WB-09 are both yes" |
| XA-05 | Closed | Section 2, step 4: the reset is also asked for when a card cannot be shown to be fresh |
| XA-06 | **Not settled** | Section 2, step 4: a reset with no vault in reach, only when the vault is lost (YC-01). What is open there is in section 9, "Not settled: a reset with no vault in reach (step 4)". How long a device may hold the new words is VA-19 (section 9, open point 8) |
| XA-07 | Closed | Section 2, step 7 (e) and step 10; section 3, "The account end"; section 8, last paragraph |
| XA-08 | **Open.** The inference is removed; the form of the check is not decided | Section 9, open point 5 and "Open after round 2" |

**The review of pull request 11 (Y), and the read that verified its fixes (Z).** Findings on design
C or B stand here only where this design answers them.

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| YA-01 | Closed, with a residual | Section 2, step 7 (a), (b), (d) and (e); row 14; section 5, VA-06 and XA-01; the test in section 6 |
| YA-02 | Closed | Section 3, the box "Only if WA-10 and WB-09 are both yes", and the passages that point to it |
| YA-03 | Closed | Section 9, WA-10: four parts, and what a "no" costs |
| YA-04 | Closed, on one open point | Section 3, "The account end"; `roster_serial` is open point 7 |
| YA-05 | Closed | Section 3, "The list stands in for the snapshot" |
| YA-06 | Closed | The row of XA-03; section 9, "What this needs from design C" |
| YA-07 | Closed, number to set | Sections 6 and 7 |
| YC-01 | **Not settled** | Section 2, step 4; section 9, "Not settled: a reset with no vault in reach (step 4)" |
| ZA-01 | **Open** | Section 9, "Not settled: a reset with no vault in reach (step 4)" |
| ZA-02 | **Open** | The same |
| ZA-03 | **Open** | The same; row 6 |
| ZC-01 | **Open** | The same; design C, "Open after round 2", item 4 |

---

## 1. Scope

**It replaces:**

- ADR-001 point 7, whole: the four chain cases, the confirmation under `rebuild-confirm`, the 24
  hours, the limit on the list's age and the rule "has published a bundle since the rebuild". Also
  the residual on the rebuild list in its Consequences, and its rebuild tests.
- ADR-013 point 9 from "During a rebuild" to its end, the use of `signer_ref` by the edge in point
  7, and the rebuild tests.
- ADR-015 point 6, where it says how the pin store and route table are filled.
- ADR-016 points 2, 4 and 6, on a rebuilt edge, where they rest reception on a snapshot; point 10,
  "During a rebuild" and "When a rebuild ends", and the Rebuild column of point 11.
- Rulings X-9, X-16 points 1 and 2, X-20 points 1 to 4, X-24 point 2, and X-29 points 3, 11 and 16.

**It does not touch:** the rules of normal running (pins, grants, the seven checks, `send_holder`,
stops), except for the fields it adds (section 6) and the account end (event 7); what mail in the
spool does after a TPM loss (ADR-015 point 7); submissions when an epoch ends (ADR-006 point 4);
outbound counters, which start at the daily cap (ADR-018 point 5). How the files reach the edge, and
which roster is in force there, is design B.

**When it applies.**

- The edge's volume or its TPM is lost. A pin store that outlived its TPM is discarded (ADR-001
  point 7, kept).
- An owner decides that the edge was compromised.
- The edge's volume was put back to an older state. Such a store is valid in itself, so the edge
  does not notice. The proof is two receipts of the same edge and epoch in which the later one shows
  the older state (ADR-015 point 6). The alert carries both, and the owner's tool verifies both
  before it advises a rebuild.
- A live line of the list turned out to be wrong, or a member who was left out must come in.

Re-provisioning the image with the volume kept is not a rebuild. The first setup of an install is a
rebuild with an empty list (design B).

**Out of V1.** These were in the first draft and are removed. No rule below depends on them.

- *Supplements,* a second list in the same epoch. There is one list for each rebuild. A wrong or
  missing line needs a new rebuild epoch. The box in section 3 would bring a narrow part of this
  back, and is not in force (WA-10, part 3).
- *The `finished` mark.* The edge works out by itself when the rebuild is over (event 6).
- *The words-only path and `recovery_hash`.* A member with the words and no device first recovers in
  a fresh app, which then makes a card like any other.
- *`allowlist_hash`.*

**The CEO decides whether V1 has these.** The text keeps them and marks them. The simpler design
stands beside each.

| Mechanism | With it | The simpler design |
|---|---|---|
| Delegations | Each names a seal epoch and ends at a rebuild | None in V1. An owner key signs every new account. A household has no delegated administrator. Rows 8 and 15 and half of event 12 go |
| Catch-all fields | The domain entry has `catchall_account`, `catchall_serial` and `ever_catchall` | No catch-all in V1. The domain entry is `{domain, state, domain_serial}`, and an unknown address gets `550` once the rebuild is over |
| Owner thresholds above 1 | "A second signer" in section 2 | Threshold 1. One owner signs. Rows 4 and 11 merge into rows 5 and 12 or 13 |

I recommend the simpler design for all three in the pilot. None of them opens a hole there. The
attack says the same (its section 7).

---

## 2. Parties and what each holds

| Party | Holds | Trusted here for |
|---|---|---|
| Rebuilt edge | New seal, link and WireGuard keys; a new seal epoch; an empty pin store | Applying the rules below |
| Owner's tool, on the owner device | Owner key; the roster chain; every configuration, grant, account end and list it signed | Building an honest bundle |
| Owner client (the mail app of an owner's account) | The newest daily list that matched an edge receipt, with that receipt (ADR-001 point 7); the newest install manifest, whole | Nothing beyond what the receipt proves |
| Member's app | Its account's whole pin chain, with a link not yet acknowledged; its newest receipt with the route entries; the newest signed grant for each of its addresses; its newest KeyBundle and device list | Saying what the member's own account is |
| Member | The recovery words; knowledge of when they last reset | Answering the owner in person or on a call the owner recognises |
| Vault | Copies of chains, grants, KeyBundles and device lists | Nothing. It is a carrier |

**The bundle.** A file with three signed parts: the roster chain, the configuration that lists the
new edge's keys, and the *list*. The list is signed under the existing label
`inkfoldmail/v1/sig/rebuild-list` by the threshold of the roster in force. The signed fields are
`{install_id, edge_id, seal_epoch, sha256(roster), sha256(configuration), sha256(backup manifest),
count, hash}`. At a first setup there is no backup yet, and that field is empty. The roster and the
configuration must be the ones in force on the edge when the list is placed. Beside the signed parts
the file carries bodies that the list fixes, and the newest install manifest, whole. The tool always
puts in the pin chain and the newest KeyBundle of every account that has a card. So the vault can
neither keep such an account held nor hold back the keys that reception needs.

The list holds:

- *One line for each account:* `account_uuid`, `head_hash` (the hash of the last link of the pin
  chain, or empty), `keybundle_floor` (the lowest KeyBundle version that may be served), the device
  stops, and `ended` (the hash of the owner signature that ended the account, or empty).
- *One entry for each address:* the fields of section 6, all of them. The entry is the authority
  after a rebuild. The edge replays no old grant.
- *One entry for each domain:* its state and serial. **[CEO decides]** Also its catch-all's account
  and serial, and whether it ever had a catch-all.
- *No delegation.* **[CEO decides]** If V1 has delegations, every one ends at a rebuild and an owner
  signs a new one.

**The card.** A file that a member's app writes. It is not a new kind of signed record. It holds
objects that exist already: the account's pin chain, its newest receipt from the lost edge with the
entries behind `routes_head`, the newest signed grant for each of its addresses, and its newest
KeyBundle. The device list goes in only when the vault is lost too. INV-11 names devices, the tool
does not need the list, and a healthy vault supplies it to the edge.

*The app writes a card only after the member enters the current recovery words.* It derives the
member recovery key from them and compares it with the recovery key at the head of its own chain. A
reset that the edge has not yet acknowledged counts as the head. If the two differ, the app says
"this device is out of date, or these are not your current words" and writes no card. Every reset
replaces the words, so the newest words fit only a chain that holds the newest reset. The check
protects an honest member from an old device. It stops no thief, whose own program need not ask for
words.

*A card without the words.* A member who has lost the words can still hand over a card. The app then
writes it without the check and marks it "words not checked". The mark is for the owner to read. It
is not a defence, because a thief's program can leave it out. The tool accepts such a card only when
its code was compared, the owner has confirmed with the member that the words are lost, and the
owner has asked for a card from every device the member has. The tool keeps the longest chain, as in
step 6. It says what it cannot check: that no reset is missing from that chain. If the newest
receipt names a head that the chain does not contain, or if the cards fork, only a reset could
settle it, and this member cannot make one. The account is then ended (section 3, last table).

This opens no hole that the words check had closed. A member without the words cannot have made a
reset since losing them. What comes back, for that member alone, is the residual of an old device
(row 9).

**The code.** Both screens show a code taken from the hash of the card file, and the two people
compare it in person or on a call. The attacker of the code knows the true one and searches offline
for a false card that gives the same. Every byte of a card is his to vary, and one try costs one
hash. So the code is at least 80 bits of the existing hash. That figure is the reviewer's (WA-06),
and the cryptographer confirms it. A slow hash with a shorter code was the other choice. I did not
take it, because it adds a function that this step does not have.

The app also says in words how many resets the chain has and when the receipt was issued. The member
confirms both to the owner.

**How the owner's tool builds the list.**

1. *Compared cards only.* A card counts for nothing until its code was compared. The tool asks for
   the code before it reads anything else out of the card. An uncompared card changes no line and
   empties no head.
2. It verifies the chain in the card, link by link.
3. It verifies the receipts it has for this account: the one in the card and the one behind the
   owner's daily list. It accepts a receipt only under a seal key that stands in a configuration the
   owners signed after reading that key back from that edge (ADR-014 point 5). It takes the newest
   by `issued_at`, which one clock wrote, the lost edge's. If the owner device itself was lost, the
   tool takes that configuration from the owner client or a running host and verifies it under the
   roster chain. A false one then needs an owner key together with the vault, which is the residual
   of ADR-014 point 8.
4. *If the card's chain does not contain the head that the newest receipt names, the tool warns.*
   There are two causes: the card comes from an old device, or a copied device added a link that
   this app never saw. The owner first asks for another device. If there is none, the member makes a
   new reset in front of the owner and hands over a second card. The tool accepts it if its chain is
   the first card's chain plus one reset, signed by the recovery key the chain named. The tool can
   check all of that. The edge compares a chain with the line and never with a receipt, so it needs
   no rule for this.
   - *The tool asks for the same reset when it cannot show that a card is fresh:* on the day the
     edge was lost, the daily list was older than its warning age, or the card's receipt was older
     than the number to set (section 7). The owner enters that day. Another device is still asked
     for first. A reset made now ends in keys that only the member has, whatever chain the device
     holds. A replaced AIK or a replaced sheet can add nothing after it. It costs the member new
     words and a new link for each other device. A member without the words cannot do this, and "A
     card without the words" applies.
   - *With no vault in reach* (not settled, see "Not settled: a reset with no vault in reach (step
     4)" in section 9) the app may make the reset **only when the vault is lost:** its host or its
     data is gone, and a backup takes its place, whether or not that is running yet. The owner says
     so, because an app cannot tell a lost vault from one that is checking or restricted. The card
     then carries the device list too, and a lift always follows. With it the vault adopts the
     reset, drops the recovery identity that the reset replaced and sets the old wrap aside (design
     C, section 3.6). Otherwise this step waits: for a healthy vault until it serves, and for one
     that is restricted and not lost until the lift.
   - *What waiting costs.* A healthy vault that has restarted serves nobody until it has reached an
     edge, and here the edge is the one being rebuilt. The owner then signs without this card, and
     the account is held. When the vault serves, the member makes the reset, and a new rebuild epoch
     brings the account in. If the vault is restricted and not lost, the rebuild cannot wait for the
     lift, because the lift needs the rebuilt edge. The account is held then too, and it stays so
     after the lift. This cost is not settled either (section 9).
   - *Where the reset is allowed,* the app does this. It keeps the new wrap, and it shows the new
     words only when the vault has stored that wrap. Until then the member keeps the old sheet. The
     app writes the second card at once and does not ask for the new words, because the current ones
     have just signed the reset. If that device is lost before the vault has the wrap, nobody has
     words that fit the new head, and the account is ended.
5. `head_hash` is the last link of the chain in the card. It may be newer than the receipt, when a
   reset had not yet reached the lost edge.
6. *Two compared cards for one account.* If one chain contains the other, the tool keeps the longer
   and names the other as a warning. If they fork, it uses neither until the member makes a reset in
   front of the owner, as in step 4.
7. *Address entries.*
   - (a) The tool gathers the signed grants: those in the compared cards and those the owner device
     signed. It verifies each under the key at the place `signer_ref` names, in the card's chain or
     in the roster chain. An entry of the last rebuild list counts as a grant, since the owners
     signed it. **One whose `assigned_by` is `holder` counts only as that member's own claim, and
     not as an owner-signed grant.**
   - (b) *Who was allowed to sign gives the holder. The serial alone does not.* The tool applies the
     grants for one address in the order of their serials, under the signer rule of ADR-013 point 4,
     as the edge did when they arrived. **Between two accounts, only an owner-signed grant
     decides.** A member's grant never takes an address from another account. If the last
     owner-signed grant, or an entry of the last list with `assigned_by` `owner`, gives the address
     to somebody else, the tool shows the member's grant as refused, with its signer. It also
     refuses any other grant that the signer rule forbids. A receipt alone refuses no grant, since a
     compromised edge can sign a false one: (d) applies. Where two members each claim an address and
     nothing that an owner signed settles it, with a receipt or without, the serials prove nothing,
     neither the higher nor the lower, because each member writes their own. Then (d) applies. Among
     the grants that count for the holder, the last one gives `kind`, the serial, the state and
     `may_send`. A grant signed by a replaced AIK or by an owner key that has left the roster can be
     made up late, with an old `signer_ref` and any serial. So it decides nothing against a receipt
     or another grant. The owner chooses, as in (d).
   - (c) Receipts give only what no member or owner key signs: `send_holder`, `assigned_by`, the
     stop flag, and **[CEO decides]** whether a domain ever had a catch-all.
   - (d) Where a receipt and the grants disagree, or two members claim one address, the tool shows
     both and writes nothing until the owner chooses. It says which claim a receipt or the last list
     supports, whether an owner assigned that entry of the list, and that a later grant by a member
     is not a move. The same holds for an address that only a receipt proves. The choice stands in
     the list, which the owners sign, with `assigned_by` `owner`. So it counts as owner-signed at
     the next rebuild. The price is that the member can no longer set `may_send` to true alone,
     since ADR-013 point 4 allows that only for an alias the member claimed.
   - (e) An alias that a card proves by the member's own grant, and that no receipt, no owner-signed
     grant and no other member's claim gives to anybody else, goes in with that member as holder and
     with `assigned_by` `holder`. A grant that (b) shows as refused is no such claim. A grant signed
     by an AIK that a later reset replaced still proves the member's own claim if a receipt agrees.
     If none does, the owner is asked. **While any account that has not ended has no card, an alias
     that only a member's own grant proves, with no receipt, is put before the owner as in (d).**
     The tool names the accounts with no card and says that the alias might be theirs. The owner may
     also leave it out of this list.
8. `keybundle_floor` belongs to the AIK at `head_hash`, because the version counter starts again
   when the pin changes (ADR-002 point 7). It is the higher of two versions: that of the KeyBundle
   in the card, if that AIK signed it, and that in the newest receipt, if the receipt names this
   same head. If neither applies it is zero. The device list is checked against a hash in the
   KeyBundle (ADR-018), so the floor covers it too. Device stops come from the daily list. The vault
   sends later ones as stop frames.
9. An account with no card gets an empty `head_hash`. Its addresses still go in. Before signing, the
   tool names each such account and says what it costs: the account is held until the next rebuild.
   Until then, or until those accounts are ended, nobody can add an alias or an account, the owners
   included. (If WA-10 and WB-09 are both yes, the message says instead that only the owners can, as
   in the box in section 3.) The owner may wait for the card, sign without it, or end the account.
10. *Ended accounts.* If the daily list, an account end that the owner device signed, or the last
    rebuild list says that an account has ended, the line says `ended` and has no head. That
    includes an end that the edge never acknowledged, and one signed under an earlier roster. A card
    for it is refused.

**A second signer [CEO decides].** With a threshold above 1, each signing owner's tool runs steps 1
to 10 again, against the daily list in that owner's own mail app. It shows every line that differs
from that list. A line whose chain does not contain that list's head needs that owner's own
comparison with the member. Without this, the second owner signs whatever the first one built. In
the simpler design there is one signer and nothing to repeat.

The threshold is that of the roster which root marked as in force on the blank edge (design B,
section 3.1). So it protects only as far as the person who provisions the edge is honest.

---

## 3. The state table

There are two small machines. They are stored in the pin store and survive a restart.

**The install:** *rebuilding*, then *open*. **Each account:** *held*, then *live*; and *ended* from
either. Before the list is accepted the edge is not serving at all (design B, states *blank* and
*keyed*).

An account with no line is *unlisted*. That is not another state: the edge holds nothing about it.

**What ends *rebuilding*.** The install is *rebuilding* while at least one line of the list is
*held*. When every line is *live* or *ended*, it is *open*. The edge works this out from the lines
it has stored. Nobody declares it, no clock runs, and the vault cannot bring it about, because only
a match or an owner's signature takes a line out of *held*. An empty list has no held line, so a
first setup is open at once.

### What the edge does in each state

**The list stands in for the snapshot, for reception only.** In ordinary running a snapshot gives
reception two things: authority for each destination, and a date on which it ends (ADR-016 points 1
and 6). On an edge that has just accepted the list, the list gives the first, newer and under the
owners' signature. For the second, the edge counts the life of a snapshot, 16 days, from the moment
it accepted the list. So it takes mail for every live account at once, with or without a vault. The
list stands in until the edge installs the first snapshot of this epoch, and never for longer than
those 16 days. That snapshot does not shorten the time. The vault may have issued it before the edge
was lost, so for reception the edge keeps the later of the two ends. After that, with no valid
snapshot, every row below is `451`. The limits on the spool apply (ADR-019 point 3).

*It never stands in for sending,* nor for a link, a recovery, an enrolment or a route change by a
member. Those need a snapshot issued in the last 36 hours, as before (ADR-016 point 10).

*While the edge is HOLDING* it installs no snapshot (design C). The list then goes on standing in,
as the snapshot in force does there. Once the vault has reported, design C's rule decides address by
address.

I looked for a hole in this and found none. The vault takes no part, and whoever places the list is
the bundle signer already (row 5). It has one cost. The edge does not know a stop that the vault
made after the daily list until the vault sends it. Until then it accepts mail for that address, for
the account that holds it.

When a snapshot arrives, the edge ignores any grant in it that is older than the rebuild epoch.

| | Inbound mail | Submissions |
|---|---|---|
| Address of a **live** account | The ordinary table of ADR-016 point 11. A KeyBundle is served only if the current AIK signed it and its version is at least `keybundle_floor`; otherwise `451 4.7.0` | The seven checks of ADR-018 point 3, once the vault has sent its suspensions (event 16) |
| Address of a **held** account | `451`, never `550`, never the catch-all. No time limit | Deferral. The submission waits on the vault (ADR-018 point 8) |
| Address of an **ended** account | `550 5.1.1`, until an owner moves it to a live account | Refused |
| Address **not in the list**, install *rebuilding* | `451`, never `550`, never the catch-all | None is possible: no account holds it |
| Address **not in the list**, install *open* | The ordinary table: `550 5.1.1`, or the catch-all where V1 has one | As above |

The records use `451 4.3.0` for these answers, but the spec does not have that code (VA-22). The
enhanced code is left to ADR-016's table.

### Events

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| 1 | The list for this epoch | Edge *keyed*, no list held | The operator places it. The threshold of owner signatures under the roster in force, this `edge_id`, this seal epoch, and the hash of the configuration in force, which lists this edge's own keys | Every line starts *held*, or *ended* if it says so. All address and domain entries are installed as they stand. The install manifest is stored if its hash is the listed one. The edge stores the moment, from which the 16 days of reception run. Then event 6 is tested |
| 2 | Any other list, for this epoch or another | A list is held | Anyone who can place a file | Refused. The edge sends its own notice to the operator |
| 3 | A body that the list fixes: a pin chain, by `head_hash`; the text of an address, by its commitment | Any | Any carrier: the vault, or the hand-over file. The hash proves it | A chain leads to event 4 or to event 5. An address text is stored |
| 4 | **Match.** The edge holds a line with a `head_hash` and no `ended`, and a chain for that account whose last link has exactly that hash and whose links verify as said below | Account *held* | Nobody decides it. The edge computes it | Account *live*. From here every ordinary rule applies. The edge tells the vault, by the account frame of design C |
| 5 | A chain, link, reset, rotation, KeyBundle or confirmation for a held account that does not lead to event 4 | Account *held* | The vault, a device, a holder of old words | Refused, and nothing of it is stored |
| 6 | **No line is held any more** | *Rebuilding* | Nobody decides it. The edge computes it after events 1, 4 and 7 | Install *open*. It never goes back in this epoch |
| 7 | An *account end* (below) | Account *held* or *live*, in a rebuild or in ordinary running | The threshold of owner keys, under the roster in force. It names this account and the head the edge holds for it | Account *ended*, for the life of the install. The chain is kept. Every address it holds answers `550`, because its holder has ended, and not through the stop flag. So the vault cannot lift it, and an owner's move of the address does. The edge acknowledges it and tells the vault, by the account frame of design C. Another end for the same account changes nothing |
| 8 | **Start again.** An operator with root wipes the pin store and the key file | Any | Root on the host | The host is *blank* (design B). **This is the only way into a new rebuild epoch.** Every account is held again |
| 9 | A grant that names an account or an address that is not in the table | *Rebuilding* | Anyone, an owner key included | Refused. The signer signs again when the install is *open*. If WA-10 and WB-09 are both yes, the box below adds one exception |
| 10 | A grant that adds a domain, or **[CEO decides]** sets a catch-all | *Rebuilding* | An owner key | Refused, by file too: it would take mail for an address that may only be missing |
| 11 | A grant for an address in the table | Any | The ordinary signer of ADR-013 point 4. The grant names an epoch from the *rebuild epoch* (the one the edge's list was signed for) up to the edge's current epoch. An AIK counts only if its account is *live* | The ordinary rule |
| 12 | A grant, a release, or a delegation, that names an epoch older than the rebuild epoch or newer than the current one | Any | The vault, replaying; or a signer preparing for the next rebuild | Refused. One exception: an `allowlist` grant from before the loss is taken if its serial is exactly the listed `allowlist_serial` and the AIK at the head of the account's live chain signed it |
| 13 | A link, KeyBundle or device list for a *live* account | Any | The ordinary rule | The ordinary rule |
| 14 | An `account` grant for an account id that has a line or a chain | Any | Anyone | Refused. An *ended* account never comes back |
| 15 | A stop on an address or a device, a suspension, or the lift of a stop on an address or of a suspension | Any, account *held* or *live* | The vault, with no signature, as in normal running | Applied and stored. It never makes an account live |
| 16 | The vault declares that it has sent every suspension it holds | Any | The word of a vault that is serving. A restricted vault cannot give it (design C) | The edge may relay submissions of live accounts. Until then it defers them all |
| 17 | A receipt question for a *held* account | Any | Anyone, as in normal running | The edge answers with a signed receipt whose chain fields are empty, and with the account's address entries. The app shows "waiting for the owner" |

**While the edge is holding (design C),** events 15 and 16 wait for the lift, and event 3 takes
bodies from the vault's report. The report file is not the pin store and is never read for pins.

#### Only if WA-10 and WB-09 are both yes

> **One absent member (event 9). Not in force, waits for the CEO** (CTO, 2026-12-28). For WA-10 this
> is its part 3. The exception widens the signer rule of ADR-013 point 4 and uses a file placed on
> the edge, so the CTO does not accept it as a working reading. Every other passage of designs A and
> B that mentions it means this box.
>
> *Until both answers are yes,* event 9 is refused for everyone, by file too, and this cost stands.
> A held line keeps the install *rebuilding*, and a line with no head can never match in this epoch.
> So one member who is away, or who will not hand over a card, stops every new alias and account.
> The owner can then only end that account for good, or rebuild again and hold everybody.
>
> *The exception.* While *rebuilding,* the edge takes an `account` or `address` grant that names an
> account or an address outside the table, if the threshold of owner keys signed it, under the
> roster in force, **and it came in a file placed on the edge**. For an alias, the threshold's
> signature stands in the place of the account's AIK, and `assigned_by` is `owner`. In all else the
> ordinary rule applies. The same grant through the vault is refused.
>
> - *It gives nobody a new power.* The party is the one that placed the list (row 5), and could have
>   put the same address in it. The vault gains nothing, not even with the signers' keys (row 12).
> - *It does not reach the absent member's account.* It changes no address in the table, no held
>   line, no head and no device list. The account still goes live only by event 4. So the owner
>   cannot by this rule read the member's mail, enrol a device for the member or send from an
>   address the account is known to hold. An owner may suspend an account, and nothing here adds to
>   that.
> - *What it costs.* Each such alias or account takes the owners' signatures and a visit to the
>   edge. For an alias this widens the signer rule of ADR-013 point 4, which asks for the AIK of the
>   account that receives it. It does so by file and while *rebuilding* only. Until the install is
>   *open*, members cannot claim an alias themselves, and a new domain still waits. Bringing the
>   absent member in still takes a new rebuild epoch.
> - *Residual.* The owners can give away an alias of the absent member that nobody reported, and its
>   new account becomes the `send_holder`. The same signers could have listed it so. An honest owner
>   does it only by mistake. Before signing, the tool names every account with no card, and says
>   whether the vault knows the address, which is a hint only. If the member returns with a grant of
>   their own, the owner-signed one stands. The owner can move the alias back, but the member can
>   send from it only with a release.
> - *Still open.* Once the vault serves, nothing here says how it learns of an alias added this way,
>   so its next snapshot would lack the alias (design C, "Open after round 2", item 3).

**Starting again (event 8), and the spool.** Provisioning always makes new keys and a new seal epoch
(design B), so an old list never fits the new host. If the link is up, the operator first lets the
vault take the spool until it is empty. If not, the spool files are kept, and ADR-015 point 7
applies as after the loss of a TPM. The records can still be delivered to the vault. If one fails
for good, no failure notice can go out. Submissions the edge had taken become "outcome unknown".
Mail that was sealed to a wrong key while a wrong line was live stays sealed to that key, and the
member cannot read it.

**The first link of a chain.** In normal running a chain is rooted in its `account` grant. After a
rebuild that grant is neither needed nor judged. Its signer may since have been removed, and it
names an old epoch. The signature on the list stands in its place. The edge verifies from the
enrolment binding onwards: the hashes that join the links, and the signature of each rotation and
reset under the key that the earlier links name. The binding's own signature needs the invite key,
which only the grant names, so the line vouches for that too. An account that is made after the list
has its grant, and the ordinary rule applies to it.

**The account end.** One owner-signed record, usable at any time and not only in a rebuild:
`{install_id, account_uuid, chain_head, serial}`, under a label of its own, signed by the rule of
ADR-003 point 2. It travels through the vault like an owner-signed grant (ADR-013 point 4), or in
the hand-over file.

- `chain_head` is the head the edge holds: that of the live chain, or the `head_hash` of a held
  line, which may be empty. If it does not fit, the edge refuses and returns the head it holds. The
  owner looks and signs again with the next `serial`.
- `serial` counts the ends that the owner device has signed for this account. It is one above the
  last, or 1. The owner device keeps the count. It only tells two copies apart, since the first end
  that fits is final.
- The roster in force when the end arrives judges it. The edge refuses an end whose signers no
  longer meet the threshold of the roster in force. The end names no roster, so one whose signers
  still meet that threshold is taken, also if it was signed earlier (open point 7). If the roster
  changes before the edge has acknowledged an end, the owners sign it again. The tool names each
  such end when it signs a roster. At a rebuild step 10 of section 2 covers it.
- `Account/offboard` is complete only when the edge has acknowledged the end. An admin who offboards
  an account makes a request that an owner device signs (design B, section 3.5). Until then the
  account is suspended and its addresses are stopped.
- With it the edge can take "the account no longer exists" as final (ADR-019 point 7). Without it
  the refusal is a deferral. *Until the record exists in the contracts,* ADR-019 point 7 stays as it
  is in ordinary running, and design C's stricter rule applies only while the edge is holding or
  rebuilding.
- It asks for the threshold because nothing undoes it. In the simpler design that is one owner key.
- It names no epoch. An account that was ended before a loss stays ended after it, so a replay does
  no harm.
- An owner can move an ended account's addresses to another account. They are receive-only there for
  good, since nobody can sign a release (H42).

**What each kind of claim needs.**

| Claim | Needs |
|---|---|
| An account or address in the list | Event 4. No new signature |
| A new alias, or an alias the list misses | Install *open*, and a new grant for the current epoch by the AIK of a live account; an owner key where ADR-013 points 3 and 4 ask for one. While *rebuilding*: refused; if WA-10 and WB-09 are both yes, as in the box above |
| A new account | Install *open*, and a new `account` grant for the current epoch by an owner key **[CEO decides]** or under a new delegation. While *rebuilding*: refused; if WA-10 and WB-09 are both yes, as in the box above |
| An account made before the loss and missing from the list | A new rebuild epoch |
| A held account whose line is wrong or empty | A new rebuild epoch, with that member's card |
| A live line that turns out to be wrong | A new rebuild epoch |
| An account whose chain nobody can produce up to an acceptable head | An account end and a new account. No rebuild helps. Its addresses are receive-only in the new account |
| A move of a held account's address to another live account | An owner key, as always. It is receive-only there without a release |

**Why the seal epoch goes into every grant.** The edge cannot tell a new claim from an old one
replayed (VA-06, point 2). With the epoch as a signed field, "a new signature" is something the edge
can check. The number comes from the owner-signed configuration, which every app holds. The test is
against the epoch of the last rebuild, not the newest epoch, so changing a seal key without a loss
ends nothing. The release needs the field too. Serials come back through the list, so an unused
release from before the loss would otherwise still fit a new grant.

**Why the filter must be signed by the present AIK.** The attack proposes "a key in the account's
live chain". A key that a reset replaced is in that chain, and its holder could sign another filter
with the listed serial. So only the head AIK counts. An app whose account was reset after the filter
was made signs the filter again, with the next serial, when it sees its account live. Until then the
alias answers `451`.

**What the owner is told before signing.** The edge cannot know what it has not been told. The tool
therefore shows, before it offers to sign: every account with no card; every account that the vault
lists and the owner's list does not (a hint only, but an honest vault prevents an oversight); and,
where V1 has delegations, a reminder to ask each administrator what they created since the last
daily list.

---

## 4. Attacker table

"Old key" means an AIK that a reset has replaced. "Bundle signer" means whoever holds the roster's
threshold. The default threshold is 1 with one or two owners and 2 with three or more (ADR-014 point
2). So **in a household one owner key is the threshold**, and rows 4 and 5 are one row.

| # | Party | Incoming mail, outgoing mail, addresses | What the member sees | Stopped by, or residual |
|---|---|---|---|---|
| 1 | Member's copied device, AIK still current | As in normal running: sign as the member. The rebuild adds nothing | As in normal running | Residual of normal running, ended by a reset (H43) |
| 2 | Member's copied device, old key | Nothing | Nothing | Events 4 and 5 |
| 3 | Replaced recovery sheet | Nothing. A reset on a held chain is refused, and a live chain names the new recovery key | Nothing | Events 4 and 5 |
| 4 | One owner key, threshold 2 or more **[CEO decides]** | Moves addresses, receive-only, as always. Cannot sign a list. It can build a false one and ask a second owner to sign | An address gone, at the next receipt check | Event 1; ADR-013 point 4; "A second signer". Residual: a second owner who skips the comparison, or a person who provisions the edge under an older roster |
| 5 | Bundle signer who can place a file on the edge | **Everything new.** It can write its own head for any account, any `send_holder`, any `may_send`, any stop. If WA-10 and WB-09 are both yes, it can also add an address that the list lacks while the install is *rebuilding* (the box in section 3), as it could have in the list. It then reads that account's new mail and sends as it. It can end any account. It reads no stored mail and opens no mailbox key | The member's app shows a chain head that is not its own, at its first receipt. It cannot repair it | **Residual, proposed and not accepted** (WA-10). The only repair is a new rebuild epoch with an honest list |
| 6 | Vault | Delay or drop. It cannot keep an account held that has a card, because the hand-over file always carries the chain. It cannot shorten, extend or replace a chain, or end the rebuild | "Waiting for the owner", from the receipt of event 17, or no receipt at all | Events 3 to 6; residual: denial. By not answering, it can also hold up the reset that a stale card needs, until a backup replaces that vault, on a new host or on the same host after its data was lost (section 2, step 4; not settled, see "Not settled: a reset with no vault in reach (step 4)" in section 9) |
| 7 | Edge host (root) | Reads SMTP in the clear and signs with the domain key, rebuild or not | Nothing | Residual the spec accepts. It does not outlast the host for anything a member or owner key signs (section 2, step 7) |
| 8 | Delegated administrator **[CEO decides]** | Nothing. The delegation ended with the epoch | Nothing | Event 12 |
| 9 | Old key and vault | Nothing, if the member gave a card from a device that holds the newest reset. The words check makes sure of that unless the member types *old* words into an *old* device. If that happens with a stale daily list, or if the owner takes the thief for the member, he takes the account | A foreign chain head | Section 2, "The card" and steps 1, 4 and 6. **Residual:** old sheet and old device together, while the tool has no reason to doubt that the card is fresh; an old device of a member who has lost the words; or an owner talked out of the check. The app shows the number of resets, and the member confirms it |
| 10 | Replaced sheet and vault | As row 9. The sheet recovers nothing once the vault holds the new wrap. A compromised vault can serve the old wrap, and the thief then has a device with an old chain and the words that fit it. He needs the owner to compare a code with him as if he were the member | As row 9 | As row 9 |
| 11 | One owner key and vault, threshold 2 or more **[CEO decides]** | During the rebuild: nothing more than row 4. When the install is *open*: can bind again an account id that nobody reported, or assign an address that nobody reported | The member of that account: a foreign chain, or an address gone | Events 9 and 14 for all that is listed. Residual for what is not |
| 12 | Bundle signer and vault, without access to the edge | Cannot place a list. If WA-10 and WB-09 are both yes, it cannot use the box in section 3 either, which is by file only. Can send an account end through the vault. Can list a false seal key and forge receipts, as in normal running (ADR-014 point 8) | A new seal epoch, or an account gone | Event 1 for the list. The rest is the known residual |
| 13 | Bundle signer, vault and edge access | Row 5, and hides it with forged receipts | A new seal epoch, which an honest rebuild also shows | **Residual** (WA-10) |
| 14 | Ordinary member and vault | At the edge, nothing while *rebuilding*. In the member's own card, a grant for another member's alias, whatever its serial, is refused or put before the owner. That holds also when the other member gave no card. When *open*: can claim an alias that is in no card, no receipt and no grant the owner holds | The owner of the alias: an address gone | Events 6 and 9; section 2, step 7 (b), (d) and (e). An absent member who has a line keeps the install *rebuilding*, so nobody can take their alias at the edge. A claim to it in another member's card goes into the list only by the owner's choice (step 7 (e)). **Residual:** an account that nobody listed at all; an alias its own member's app does not know; and a claim with no receipt, against another member's claim or while a member is absent, if the owner believes the wrong member |
| 15 | Delegated administrator and vault **[CEO decides]** | Old delegation: nothing. With a new one, when *open*: as row 11, but only for an account or address that is not in the table | As row 11 | Events 9, 12 and 14 |
| 16 | Copied device (current AIK) and an owner key | A release, and a move of the address for good. Same as normal running | An address gone | Residual of normal running (VA-11) |
| 17 | Old key and an owner key, threshold 2 or more **[CEO decides]** | Nothing: a release is checked against the AIK at the head of the live chain | Nothing | Event 4 |
| 18 | Vault and edge host | Row 7, and the vault's delay | Nothing | Residual the spec accepts |
| 19 | Copied device (current AIK) and vault | As in normal running: signs as the member, lists itself as active, rotates the key, and can hide that link from the member. If the member resets, this becomes row 9 | A chain that grew without the member | Residual of normal running, ended by a reset that reaches the edge (H43). A reset in the member's card reaches it without the vault, also when the daily list already names the thief's link. The member can make it without the vault only once the vault is lost (section 2, step 4; not settled, see "Not settled: a reset with no vault in reach (step 4)" in section 9) |
| 20 | Member who hides something in their own card | Can leave out a grant or a receipt that shows a stop or a move, if the daily list and the owner's own copies lack it too. The address comes back as it was | Nothing | Residual. The tool shows the receipt's age. The vault sends stops again (event 15). The repair is a new rebuild epoch, because an owner's move would leave `send_holder` with the member who hid the change |

**The household, said plainly.** In a household, and in the two-account pilot, one person holds the
owner key, is the threshold, and runs both hosts. That person can cause a rebuild at any time, sign
any list and place it. They can then receive and send as the other member. They can do the same
without a rebuild, with root on the edge, and that leaves no trace at all. No rule here prevents it.
What the other member keeps is their stored mail and their keys. What they see is a new seal epoch,
and a foreign chain head only if that person does not also forge receipts. Demonstration 3 shows
that the edge's software refuses. It does not show that this person is unable.

So every record that says an owner key "cannot reset a pin", "cannot add a device" or "cannot send
as a member" is wrong as it stands. If the CEO accepts the residual, each needs the words "except
through the list that the owners sign at an edge rebuild".

---

## 5. The findings, replayed

### VA-01: one owner key rewrites every account

1. The household's owner key was copied. The thief also controls the vault. Same start.
2. The edge fails. The owner sets up a new one and signs the true list.
3. The vault offers the thief's list. **Stops here:** no frame from the vault carries a list. A list
   is taken only from a file placed on the edge.
4. If the thief can also place files on the edge, he can place his list first. The owner's list is
   then a second one. It is refused (event 2), the edge tells the operator, and the owner's tool
   sees a foreign list when it reads the edge's state back. The owner starts again (event 8). This
   is row 5, a stated residual.
5. The 24-hour release of the original step 5 no longer exists.
6. *What he can do through the vault* is send an account end (row 12). It destroys no key and no
   stored mail, but the account is over.
7. With a threshold of 2, one stolen key signs no list and no end, provided the edge was provisioned
   under the true roster.

After the rebuild the owner's app compares the first list it fetches with the bundle the tool kept,
and warns on any difference.

### VA-02: a replaced recovery sheet

1. B made a reset. Her chain is binding, reset.
2. The edge is rebuilt. The vault replays only the binding.
3. B enters her current words. They match the reset at the head of her app's chain, so the app
   writes a card with both links. The line names the reset as head. The binding alone does not
   match. The account stays held.
4. The holder of the old sheet signs a reset on top of the binding. The account is held, and the new
   link does not give the listed head. **Stops here** (event 5). Nothing is stored, so no position
   is taken.
5. B's app sends the real chain, or the hand-over file already carries it. Event 4. B is live under
   her new keys.
6. A reset signed by the old sheet is now refused by the ordinary rule: the chain names the new
   recovery key.

*With a stale daily list, made before B's reset.* The list alone would name the binding, and the
vault's cut chain would match it. The tool never takes a head from the daily list. It takes one only
from a compared card.

### WA-01: the card from an old device

1. A thief copied B's phone. B made a reset on her laptop: new AIK, new words.
2. B's tablet was not linked again. It holds the old chain and an old receipt.
3. The vault holds back new daily lists, so the owner's list is old too. The edge is lost.
4. B picks up the tablet and enters her words. The recovery key they give is not the one at the head
   of the tablet's chain. **Stops here:** "this device is out of date". There is no card, and
   nothing to compare.
5. She uses the laptop. The words match. The card names her reset.
6. *If she types the old words into the tablet,* they match. This needs an old sheet that she was
   told to destroy. The tablet then says "no resets" and shows an old receipt date. If she does not
   notice, she loses the race that VA-03 describes. That is the residual of row 9.

### VA-03: a replaced AIK extends the chain

1. B revokes a stolen phone and makes a reset: a new AIK and new words.
2. The edge is rebuilt. The owner's daily list is from before that reset.
3. The vault holds the newer list back.
4. The vault replays B's chain up to the old AIK. The thief adds a rotation to a key of his own.
5. B's card names her reset as head. The thief's chain does not match. **Stops here.** There is no
   confirmation to sign: `rebuild-confirm` is gone.
6. Nothing took the position of her reset. Her chain arrives and matches.
7. *The thief sends the owner a card of his own.* It holds a valid chain, ending in his rotation.
   His own program need not ask for words. Nobody compared its code with B, so it counts for nothing
   (section 2, step 1). If the owner accepts the thief as B, he wins. That is row 9, and no rule in
   the software can stop it.

*Reset against rotation, and two resets, at one position.* While an account is held the question
does not arise, since only the listed head counts. Once live, the edge keeps one link for each
position. A member whose reset lost the race to a thief's rotation signs it again over the newer
link with the same words, because a rotation names no recovery key (ADR-017 point 6). Two resets for
one position both need the current words. Whoever holds a copy of current words is, to the edge, the
member. That is so in normal running too.

### WA-02: a hidden rotation

1. A copied device holds B's current AIK. It signs a rotation. The vault gives it to the edge and
   hides it from B's app.
2. The edge is lost. The owner's daily list names the thief's link as head.
3. B's card does not contain that link. The tool warns and does not refuse.
4. B makes a reset in front of the owner, under the condition on the vault in section 2, step 4, and
   hands over a second card. It is the first chain plus one reset under the right recovery key. The
   line names it.
5. B is live under new keys. The thief's link has no place in her chain. **The hold ends here,** and
   so does the copy.
6. *If the device that made the newest link is gone and no app holds the chain,* a reset over the
   shorter chain gives the same way out, as long as the member has the words that fit it. If not,
   nobody can make a chain, and the account is ended and replaced.

### VA-06: the window that protected nothing

1. B makes the alias `x@` in the afternoon. The daily list is from the morning.
2. The edge is rebuilt.
3. The vault withholds B's grant, and the receipt too. That does not matter. B's card holds her own
   signed grant, so the list has the entry (section 2, step 7 (e)). If another member has given no
   card, the owner is asked first, and chooses B.
4. The attacker claims `x@`. While *rebuilding* the edge refuses it. When the install is *open*, the
   address is in the table and has a holder. **Stops here.**
5. The vault can no longer end anything by asking for receipts, and no time passes that helps it.

*If the vault also hides the text of `x@`,* the edge still finds the entry. It tests an unknown
address against the commitment of every entry whose text it lacks (section 6).

*If B is away and the owner does not wait,* B's line has no head and is held. So the install stays
*rebuilding*, and no member can claim `x@` at the edge, with or without the vault. A member can
still put a claim to `x@` in their own card. With no receipt it goes before the owner, who is told
that B gave no card (section 2, step 7 (e)). Until B is brought in by a new rebuild, or her account
is ended, nobody can add an alias or an account. If WA-10 and WB-09 are both yes, the owners can, as
in the box in section 3, and could give away `x@` in that way if nobody reported it.

*An account made after the list:* its member brings a card and the owner lists the account. If
nobody reports it, it does not exist on the new edge. Its id could be bound again once the install
is open, by an owner key or by a new administrator (rows 11 and 15).

### XA-01: a member signs a grant for another member's alias

1. B claims `x@`. Her grant has serial 1. The vault withholds her receipt, and her app shows the
   alias as pending.
2. The edge is lost. M, a member with the vault, signs an `address` grant for `x@` to himself, with
   his own current AIK and serial 2. No edge ever saw it. It goes into his card.
3. Both cards are compared honestly, and both grants verify.
4. M's higher serial gives him nothing. Two members claim one address, and no owner signed for
   either. **Stops here** (section 2, step 7 (b) and (d)): the tool writes nothing, shows both
   claims and says that neither serial proves which came first. The owner asks both members.
5. *With the same serial as B's, or a lower one,* the result is the same. M cannot make his claim
   the earlier one by writing a smaller number.
6. *Without the vault,* B's card has a receipt that names her. The tool still asks. It shows that
   the receipt supports B, and that M's later grant is a member's claim and not a move. The owner
   chooses B.
7. *If an owner had signed the address to B,* M's grant is refused and nobody has to choose.
8. The owner's choice stands in the signed list, with `assigned_by` `owner`. At a later rebuild M's
   grant meets an owner-signed entry and is refused.
9. *If B is away and gives no card* (YA-01), M's grant is the only claim, and no receipt names
   anybody. **Stops here** (step 7 (e)): it is put before the owner, who is told that B gave no card
   and that the alias might be hers. If an entry with `assigned_by` `holder` does stand in a list,
   it counts at the next rebuild as that member's own claim only (step 7 (a)). B's earlier grant is
   then not refused. The two claims go before the owner.

### WA-03: a compromised edge signs a false receipt

1. For a time an attacker has root on the edge, and an ordinary account M.
2. The edge signs a receipt that shows a director's address with holder M and a high serial.
3. The attacker wipes the volume. The owner rebuilds.
4. M's card carries the receipt, and no grant for that address. The director's card carries the
   grant. The two disagree, and the tool shows it. **Stops here:** the grant gives the holder, and
   nothing is written before the owner has looked.
5. If the director has no card, the owner device may still hold the grant, since an owner key signs
   every first address. If nobody has it, the owner sees "proved by a receipt only" and decides.
6. `send_holder` and the stop flag have no signature. A false one in a receipt can still pass if the
   owner does not notice it (section 9, open point 1).

### WA-09: an ended account, and a vault rolled back during the rebuild

1. A member was offboarded last month. An owner signed the account end, and the edge acknowledged
   it.
2. The edge is lost. Their app still holds a chain and the words, and makes a card.
3. The daily list says `ended`. The tool refuses the card. If the owner device signed the end, the
   tool also has its own copy. **Stops here.**
4. On the new edge the line is *ended*. Event 4 needs a line that is not. Event 14 refuses a new
   `account` grant for the id.
5. *Design C, V3.* The vault starts and asks the edge for its signed objects. The new edge shows the
   install manifest that came in the bundle, whole. If the vault made it and remembers it, the vault
   serves.
6. *Design C, V4.* If the vault was rolled back while the edge was being rebuilt, that manifest is
   not in its log. It verifies its own signature on it and restricts itself. Without the whole
   manifest it could verify nothing (WC-14).
7. *Design C, E1.* The vault then says in its handshake that it is restricted, and the edge goes to
   HOLDING. So the bundle needs no mark that a lift is outstanding, and it has none.
8. A rollback that passes no newer manifest than the owner client's is not caught here. Design C
   states that residual.

### VB-08: the vault and the edge both lost

1. Both hosts are gone. The backup is older than B's reset and older than some aliases.
2. The owner settles the roster and provisions both hosts (design B, section 3.4). The vault is not
   needed for the next steps.
3. The edge gets the bundle, built from the daily list and the cards. Members give their cards
   straight to the owner, so a restricted vault that serves no app does not matter. The cards also
   carry the device lists.
4. The restored vault's chain for B is too old. It does not match, and B is held. **The deadlock
   ends here:** the hand-over file also carries the chain, the KeyBundle and the device list from
   B's card. The edge takes a body from any carrier. B goes live.
5. The restored vault then takes chains, stops and device lists from the edge, as after any restore.
   "The edge's lists" are the owners' list as the edge holds it.
6. The lift is signed over the table of the rebuilt edge, after the list was accepted.
7. The edge takes mail for each live account from step 4 on, because the list stands in for the
   snapshot (section 3). It spools until the lift. Once the vault has reported, an address on which
   the two tables differ is deferred, as design C says. Nobody can send before the lift.
8. *Lost, and stated:* the spool; the list of what was handed over; a stop or a suspension made
   after both the daily list and the backup; the outcome of queued submissions, which are "outcome
   unknown".
9. *A member with the words and no device* cannot recover while the vault is restricted, so has no
   card. Section 9, open point 5 and "Open after round 2".

### VB-35: the window longer than senders keep trying

1. A member claims an alias the day before the loss. It is not in the daily list.
2. The member's card carries it. If a colleague has given no card and no receipt shows the alias,
   the owner confirms it first (section 2, step 7 (e)). The alias answers as soon as that member is
   live.
3. Another member's device is offline for a week. That holds back only that member's own addresses,
   and every new alias or account (event 9). **The alias does not wait for a colleague.**
4. The absent member's mail does bounce once senders give up, after about 5 days (ADR-002, Context).
   So does mail for an address that nobody reported, and mail that a catch-all would have taken, for
   as long as the install is *rebuilding*. Stated as a loss.

### The other findings

| Finding | Outcome | Why |
|---|---|---|
| VA-07 | Closed by this design | `kind` and `assigned_by` are in the holder record, the receipt entry, the daily list and the bundle |
| VA-08 | Closed by this design | Each grant type has its own serial. The entry has the `allowlist_serial`. Until that grant arrives the alias answers `451`, so it never opens without its filter |
| VA-11 | Partly | `send_holder` is in the receipt entry, and entries are returned to the holder and to the `send_holder`. A release now names an epoch. The delay before a release takes effect is still open |
| VA-12 | Partly | Walked below. The vault's own check on a re-anchor is still open |
| VA-14 | Design B | |
| VA-15 | Closed by this design | The sentence is turned round: events 5, 9, 10 and 12 are what the edge refuses, and everything else follows its ordinary rule. A stop or a suspension is accepted in every state (event 15). A new account enrols when the install is *open* |
| VA-16 | Closed as an attack, open as a nuisance | A needless rebuild gives nobody an account. It still costs an outage. The alert carries the two receipts that show the step backwards, and the tool verifies them |
| VA-17 | Design B for rosters | For facts that only the edge made, section 2, step 7, and section 9, open point 1 |
| VA-18 | Closed by this design | Only the floor remains. "Published since the rebuild" is deleted |

*VA-12, an install founded again.* The new install has a new `install_id` and a blank edge. Each
member's app answers a re-anchor invite with a new binding under the same AIK and recovery key
(ADR-014 point 7). That binding is the whole new chain. The member enters the words, they match it,
and the card carries it. A member who has lost the words hands over a card without them. The owner
signs one list that has a line with that head for every member and an entry for every old address.
The `account` grant of the invite never reaches the edge, so event 14 has nothing to refuse: the
line stands for the first link, as after any rebuild. Each account goes live by event 4 and then
makes the reset that ADR-014 asks for, if the member has the words. If not, the account works and
has no recovery (ADR-014 point 7). No address is ever unheld, so a delegation cannot take one. All
members must bring their cards before the owner signs, or a new rebuild epoch follows.

---

## 6. Stored facts

**The address entry.** One field list, used in four places: the holder record on the edge, the
receipt entry, the daily list and the bundle.

`{addr_commit, salt, account_uuid, kind, assigned_by, address_serial, state, stop, may_send,
send_holder, allowlist_serial}`

- `kind` is `primary` or `alias`.
- `assigned_by` says who gave the address to its present holder: `owner` (an owner key or a
  delegation) or `holder` (the member's own claim). A move by an owner sets it to `owner`, and so
  does an owner's choice under section 2, step 7 (d).
- `address_serial` counts `address` and `account` grants. `allowlist_serial` counts `allowlist`
  grants. Neither moves the other. Zero means that there is no filter.

| Fact | Used by | Where it is stored |
|---|---|---|
| `seal_epoch`, `edge_id` | Events 1, 2 | The owner-signed configuration, on the edge's volume |
| Roster in force | Events 1, 7 | Pin store (design B) |
| The rebuild epoch: the `seal_epoch` of the list. The current epoch comes from the configuration | Events 11, 12 | Pin store |
| The hash of the list accepted, and the moment it was accepted | Event 2, read back; the end of the 16 days of reception | Pin store |
| For each account: `head_hash`, `keybundle_floor`, and *held*, *live* or *ended* | Events 4 to 7, 14 | Pin store |
| *Rebuilding* or *open* | Events 6, 9, 10; the answer for unlisted addresses | Pin store, written with the last line that changed. It follows from the lines |
| The account end, or its hash after a rebuild | Events 7, 14; ADR-019 point 7 | Pin store, for the life of the install; the daily list; the owner device that signed it |
| The newest install manifest, **whole** | Design C, V3 and V4 | Pin store; the owner client; the bundle. The receipt signs its hash and the body comes beside it |
| Whether the vault has declared its suspensions sent, and the suspensions themselves | Events 15, 16 | Pin store. The declaration starts as "no" with the list |
| The pin chain of a live or ended account | Event 13, releases | Pin store. For a held account no chain is stored that does not match |
| Device stops | ADR-018 check 1 | Pin store, from the line, then from stop frames |
| The address entry | Every routing and sending rule | Pin store, the holder record |
| The text of an address, and whether it is known | The test below | Pin store: the index under the edge's lookup key |
| Domain entry `{domain, state, domain_serial}`, and **[CEO decides]** `{catchall_account, catchall_serial, ever_catchall}` | Resolution, claims under a catch-all | Pin store |
| `seal_epoch` in each grant, release and delegation | Events 11, 12 | A signed field of each |
| The member's whole chain, with a link not yet acknowledged | The words check, the card | The member's app |
| The newest signed grant for each address the account holds, an owner's grant included | Section 2, step 7 | The member's app. **New:** the vault passes an owner's grant on to the holder's app |
| The member's newest receipt with entries | The card | The member's app |
| Which cards were compared, by which owner, and which were made without the words | Section 2, step 1; "A card without the words" | The owner device, with the bundle |
| The newest matched daily list with its receipt | The bundle | The owner client |
| A copy of each bundle, configuration, grant and account end it signed. For the ends, the last `serial` for each account | Section 2, steps 3, 7 and 10; comparison after the rebuild | The owner device |
| The new words and the new wrap of a reset made with no vault in reach | Section 2, step 4 | The member's app, until the vault has stored the wrap |

**The test for an address whose text is missing.** The list holds commitments, not addresses. The
edge needs the text to build its index. The vault supplies it, and the commitment proves it. Until
then, for any address at `RCPT` or in a claim that the index does not know, the edge hashes that
address with the salt of each entry that has no text and compares. When one fits, it stores the
text, so the search happens once for each address. The work is bounded by the number of entries:
5,000 aliases (B0.3) and one first address for each account.

**What makes the card complete.** A route change, a rotation or a reset is *done* when the app holds
a receipt that shows it. So the app asks for a receipt after each of these, not only once a day.
Before that it shows the change as pending. If a change stays pending for longer than a number to
set (section 7), the app warns the member. The card carries the grant either way.

**What the install manifest shows.** It lists the hash of each account's manifest, and so the number
of accounts. The receipt therefore signs only its hash. The vault hands the body on to owner clients
and not to other members.

**What nobody's software can check.** That the owner really compared a card with the member. That
the member did not type old words into an old device. That a member who says the words are lost has
shown every device. That the vault really was lost when a reset was made without it. No stored fact
stands behind any of these. They are rules for people, and section 4 counts them as residuals.

**Tests this revision adds.** Each is a negative test unless it says otherwise.

- A member's grant for an alias that another member claimed, with a higher, an equal and a lower
  serial, with and without a receipt for the other: the tool never writes the signer as holder
  without the owner's choice.
- The same grant against an owner-signed grant, or an entry of the last list with `assigned_by`
  `owner`: refused, with its signer shown.
- The sequence of YA-01. B claims `x@` after the newest daily list, the edge is lost, and B gives no
  card. M's card has a grant for `x@` that M signed, and no receipt. The tool writes nothing for
  `x@` without the owner's choice. At the next rebuild B's card has her earlier grant: it is not
  refused because of an entry of the last list whose `assigned_by` is `holder`. The test ends with B
  keeping `x@` or with the owner choosing, and never with M as holder by the tool's own decision.
- With a card from every account, an alias in a card whose only rival is a refused grant goes in for
  its member (positive).
- A card without the words is refused until the owner has confirmed it, and refused when its chain
  does not contain the head of the newest receipt.
- A stale daily list, or a card with an old receipt: the tool asks for a reset and signs nothing
  before it or the owner's confirmation of a card without the words.
- With the list and no snapshot, a live account receives (positive), and every submission, link,
  recovery and enrolment is refused. After 16 days with no snapshot every address answers `451`,
  after a restart too. A first snapshot that ends before those 16 days does not end reception.
- While *rebuilding,* a grant for an address outside the table is refused, whoever signed it,
  through the vault and by file. If WA-10 and WB-09 are both yes, it is taken by file with the
  threshold (positive) and still refused below it and through the vault. A held account stays held,
  and its addresses stay where they were.
- An account end whose signers no longer meet the threshold of the roster in force is refused by the
  edge, and the tool offers it for signing again.

---

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| How long senders retry | About 5 days | ADR-002 Context |
| Daily receipt check | At least daily | ADR-001 point 4 |
| Warning on the age of the daily list | 48 hours | ADR-001 point 7. Above it, on the day the edge was lost, the tool also asks for a reset (section 2, step 4) |
| How long the list stands in for a snapshot, for reception only | 16 days from the moment the edge accepted it. The first snapshot does not shorten this | The life of a snapshot, ADR-016 point 1. Its use from that moment is new here |
| Snapshot issued no longer ago than | 36 hours | ADR-016 point 10, for authority to send and enrol |
| Aliases, deleted ones included | 5,000 | B0.3 |
| Senders in one allowlist | 64 | ADR-013 point 1 |
| Largest jump of a serial or version | 1,000 | ADR-013 point 1, ADR-002 point 7 |
| Threshold | 1 with one or two owners, 2 with three or more | ADR-014 point 2. **[CEO decides]** whether V1 goes above 1 |
| Operator notices | At most 4 a day | ADR-016 point 5 |
| Code that owner and member compare | At least 80 bits | The reviewer's figure (WA-06). For the cryptographer to confirm |

**Gone:** the 24 hours for a missing chain, the 7-day window, and the limit on the list's age.

**Numbers to set:**

- *The age of the receipt in a card, on the day the edge was lost, above which the tool asks for
  another device and then for a reset.* Number to set. Lower catches an old laptop sooner, and costs
  a member who was away new words.
- *How long a change may stay pending before the app warns the member* (section 6, "What makes the
  card complete"). Number to set. Shorter alarms people in every short outage. Longer leaves a
  withheld receipt unnoticed.
- *The largest bundle file the edge will parse, and the largest card the tool will parse* (INV-5).
  Number to set, from the size of a full list at 250 accounts and 5,000 aliases, with the chains.
  Too low blocks a large install. Too high costs memory.
- *How long a device may hold the new words of a reset that no vault has taken yet* (section 9, open
  point 8). Number to set, with VA-19. Short leaves the member without the new words. Long leaves
  the recovery secret on a device.

---

## 8. What a rebuild costs people

**The owner, who is also the operator in a household:**

1. Set up the new host and read its key fingerprints (design B). If the old host still runs, let the
   vault take the spool first, then wipe it (event 8).
2. Copy the newest daily list and backup manifest from the owner's mail app to the owner device.
3. Ask every member for a card. Compare the code with each of them, in person or on a call.
4. **[CEO decides]** Ask each delegated administrator what they created since the last daily list.
5. Read what the tool shows: accounts with no card, aliases that might belong to one of them,
   addresses that no signature proves, conflicts, ended accounts. Decide whether to wait for a
   missing member.
6. Sign. Place the file on the edge and read its state back.
7. Afterwards: new invites for any that were unused, and **[CEO decides]** new delegations.
8. Change DNS for the new domain signing key (ADR-015 point 6).

**Each member:** open the app on a device in use, enter the recovery words, save the card, hand it
over, read the code to the owner. Afterwards, look at the app's comparison of the new receipt with
its last copy. If the card cannot be shown to be fresh, make a reset in front of the owner first,
when section 2, step 4 allows it: new words, and a new link for each other device.

**A member with the words and no device** first recovers in a fresh app, which a healthy vault
allows (section 9, open point 5). Then as above.

**A member who has lost the words** and still has a working device hands over a card without them
(section 2). The owner confirms that with the member and asks for a card from every device. The
account survives. It is lost only if the newest receipt names a head that no card contains, or if
the cards fork, because only a reset could settle that. Then the member gets a new account, and the
old addresses are receive-only there. A member with neither the words nor a device loses the account
in any case.

**What does not work meanwhile:** mail for a held account is deferred, and bounces after about 5
days. A held account cannot send. A live account cannot send either until the edge has a fresh
snapshot from a serving vault. While any account is held, nobody can add an alias or an account. If
WA-10 and WB-09 are both yes, the owners can, each by a file on the edge. Mail to an address nobody
listed gets `451` instead of `550`, so mistyped addresses take days to come back. Catch-all mail
waits, where V1 has it.

**If the vault is being restored at the same time,** no member's app sees anything but "no
connection". Only the card handed to the owner works.

**When a mistake is found, or an absent member returns:** steps 1 to 8 again, from a wiped host.
Every account is held again for that time. A member whose keys and addresses have not changed can
hand over the old card again.

**In a two-account household** this means: do not sign before both cards are there. There is then
one rebuild and no waiting state. It is also the only way not to meet the cost of an absent member
(the box in section 3). It cannot be had if a card needs a reset and the vault is not lost, but only
waiting for the edge or for a lift. Section 2, step 4 has the cost.

---

## 9. Open points and changes elsewhere

**What I could not make work as directed.**

- *Exact match alone* does not cover a stale list. Explained at the top. The nearest thing that
  works is the member's card. It costs an act by every member.
- *"The chain is relayed by the vault"* deadlocks when both hosts are lost and the backup is older
  than the chain (VB-08). The nearest thing: any carrier, because the hash decides.
- *"State from only two sources."* Three kinds of body besides chains come through the vault:
  allowlist grants, address texts, and KeyBundles with device lists. Each is accepted only by a
  listed serial or hash, or under a live AIK and above the floor. None is taken on the vault's word.
  Suspensions are, as in normal running.
- *A check of "current" words.* The app can check the words against its own chain only. Old words in
  an old device pass. Nothing that the device holds can tell it that it is old.
- *Of two compared cards, keep the one made with the current words* (WA-08). The tool cannot see
  which words were typed. It can verify a reset, so a fork is settled by a new one.

**Open.**

1. *Facts that only the lost edge made:* `send_holder`, `assigned_by`, stops, and whether a domain
   ever had a catch-all. No member or owner key signs them. The tool shows each one that rests on a
   receipt alone. If the lost epoch ended as *compromised*, the owner confirms them all, for each
   address. A compromise that nobody noticed can still leave a false one behind.
2. *`allowlist_serial` in the daily list* tells an owner that an alias has a filter, and each time
   it changes. It no longer tells whom the member allows. INV-11 names metadata, and the question to
   the CEO below says so. Leaving the serial out would let an old filter come
   back.
3. *A second edge.* If an optional second MX survives, its store is better evidence than any list.
   Not designed. Each edge has its own bundle.
4. *A member who can never be asked* (no device, no words, or gone). The owner ends the account. Its
   addresses can move, receive-only (H42).
5. *Recovery while the edge is lost.* The vault refuses recovery when the edge has been out of reach
   for 36 hours (ADR-016 point 10). That would leave a member with the words and no device without a
   card for ever. So a healthy vault must allow recovery while the edge is lost or rebuilding. The
   card and the list then record what the edge would have. ADR-009 and ADR-016 must say so. A
   healthy vault knows of every reset, so it serves the present wrap only. When the vault is
   restricted too, no recovery is possible. After the lift such an account is closed on the vault,
   because the edge holds no live pin for it. A restored vault may hold a wrap that the member has
   since replaced, so recovery there needs a check by a person. See "Open after round 2". If the
   member does recover, the app makes a card, and a new rebuild brings the account in. If not, the
   account is ended.
6. *VA-25, suspensions.* Event 16 takes over its proposed rule. The frame that carries the
   declaration has no name yet (`spec/evp.md`). A dishonest vault can declare falsely, as it can
   lift a suspension at any time.
7. *The label and the encoding of the account end,* and the epoch field in the release. Both are for
   the cryptographer and the contracts. So is a `roster_serial` in the end, as the lift of design C
   has one. Without it the edge cannot refuse an end only because its roster is an earlier one.
8. *How long a device may hold the new words of a reset* that no vault has taken yet (section 2,
   step 4). VA-19 asks the same of a reset that waits for the edge. While the device holds them, a
   thief who opens it has the recovery secret too. The answer belongs in ADR-017 point 6.
9. *An alias chosen by the owner* (section 2, step 7 (d) and (e)). The text does not say which
   `send_holder` the choice writes when no receipt exists. And (e) sends an honest member's own
   alias through (d) whenever a colleague has given no card, so that member too loses the right to
   set `may_send` alone. Both are from the read that verified the fixes.

**What this needs from design C (the restricted vault).**

- A restricted vault may give a rebuilding edge pin chains, KeyBundles, device lists, allowlist
  grants and address texts, inside its report. The edge judges each by the list, so this trusts the
  vault with nothing.
- A restored vault takes the rebuilt edge's store as "the edge's lists". A held account stays closed
  on the vault too.
- The lift is signed only after the list was accepted.
- *Changed after round 2.* A rebuilt edge with no snapshot receives under the list (section 3). In
  HOLDING the list counts as the snapshot in force. The limit of about 5 days runs to the moment the
  edge accepts the list. Design C has it so.
- *Changed after round 2.* No snapshot travels by file. Design C, section 3.5, rule 2, has it so.
- *Changed after round 2.* An end that is pending on the vault, and whose signers no longer meet the
  threshold of the roster in force, is refused by the edge. The owners sign it again. Design C has
  it so.
- *Changed after round 2.* A device that made a reset with no vault in reach registers its wrap when
  the vault serves, after the lift, and nobody is asked for words that the member has not seen.
  Design C, "Getting back in", has it so.
- When both hosts were lost, every submission in the restored queue that is not final is "outcome
  unknown".
- The vault gives the word of event 16 only when it is serving.
- One exception to "closed": an account that is held on the edge may run recovery, once the vault
  serves, and only with the owners' word ("Open after round 2"). Design C's third draft has it so.
- A lift that ends an account carries an ordinary account end, and the line's `ended` holds the hash
  of that. Design C has it so.

*What design C asks of this one* is built in: the account end, in the list and in ordinary running
(WC-05); the whole install manifest (WC-14). The mark that a lift is outstanding is not needed
(WC-16) and is not here.

**Records that must change to match.**

| Record | Change |
|---|---|
| ADR-001 | Point 4: the entry fields; entries for the `send_holder` too; a receipt after each change; the manifest's hash in the receipt and its body beside it. Point 7: replaced. `store_head` covers every field of section 6. Label `rebuild-confirm` retired |
| ADR-002 | Point 7: on a rebuilt edge the version held is the floor |
| ADR-003 | The label list: the account end; the AIK no longer signs a confirmation |
| ADR-007 | Point 6: the whole install manifest, in place of number, hash and signature |
| ADR-008 | No change to a limit. `doctor` has no 7-day measurement after a rebuild and must say so |
| ADR-009 | Point 9: recovery while the edge is lost or rebuilding |
| ADR-013 | Point 1: `seal_epoch` in each grant, a serial for each type. Point 4: the account end; the release names an epoch. **Only if WA-10 and WB-09 are both yes:** while *rebuilding,* the threshold by file in the place of the receiving account's AIK (event 9, the box in section 3). Point 5: the entry fields. Point 6: `seal_epoch` in a delegation, and it ends with the epoch, or no delegations. Points 7 and 9: replaced |
| ADR-014 | Point 3: the account end needs the threshold. Point 7: founding again uses one list with all re-anchored heads; a member without the words is carried over by a card without them |
| ADR-015 | Point 6: refer to this design |
| ADR-016 | Points 2, 4 and 6: on a rebuilt edge the accepted list stands in for the snapshot, for reception only, for 16 days at most, and the first snapshot does not shorten that. Point 3: a snapshot's grant older than the rebuild epoch is ignored and named in the acknowledgement, since the edge holds the entry. Point 10: "not in a rebuild" becomes "the account is live", and for enrolment "the install is open"; recovery as in open point 5. **Only if WA-10 and WB-09 are both yes:** for enrolment also "or the account's grant came by file under event 9". Point 11: the Rebuild column becomes the table of section 3 |
| ADR-017 | Point 6: a reset with no vault in reach, only when the vault is lost; when the new words are shown; and VA-19. **Not settled, see "Not settled: a reset with no vault in reach (step 4)" in section 9. Not to be rewritten from this before then** |
| ADR-014, ADR-017, ADR-018 | The sentences on what an owner key cannot do, and the residual on a false list, as in section 4, if the CEO accepts it |
| ADR-019 | Point 7: "the account no longer exists" is final only with an account end, once that record is in the contracts. While the install is *rebuilding* it is never final without one |
| B5.10 in the spec | `Account/offboard` is complete when the edge has acknowledged the account end |
| Rulings | X-16, X-20 and X-29 as listed in section 1 |

### Open after round 2

**XA-08: recovery on a closed account.** *A seam with design C, for the CTO to reconcile.* The
second draft let a restored vault hand out the wrap if its chain ended in the head that the owner's
daily list names, and said that this kept a replaced sheet out. It does not. The match shows that
the backup was current when the list was made. It says nothing about a reset made after that. In
that case the holder of the replaced sheet passes and gets the account key, and the member's new
words open nothing. The inference is removed here.

*What this design requires.* The rest of the design trusts no words and no card until an owner has
settled the matter with the member. So a restored vault gives out the wrap of a closed account only
after the owners have allowed it, for that one account, by their signature. Before they sign, the
tool asks whether the member has made a reset since the date of the daily list. If so, or if nobody
knows, they do not sign. The match with the daily list stays necessary, because a mismatch proves
that the words were replaced. It is no longer enough. The owners' word is added to the recovery
words and never replaces them. **Until this is settled, a closed account runs no recovery.** It
stays closed, or the owner ends it.

*What is not decided.* What carries the signature. One of the lift's signed decisions could, with no
new record, for accounts that are closed at the lift. A separate permit, as the reviewer proposes,
would be a new signed record with a label of its own. That goes beyond these drafts. *Residual in
either form:* an owner who is talked into taking the thief for the member (row 10).

*The sentence of design C it depends on* (third draft, section 3.4, "Recovery on a closed account"):
"So the vault hands out the wrap of a closed account only when it also has the owners' signed
approval for that one account." Design C says there too that the path stays shut until the form of
the approval is settled. The two designs now ask for the same thing, and only that form is open.

#### Not settled: a reset with no vault in reach (step 4)

This is section 2, step 4: the reset at a rebuild, its vault-less path, and what waiting for the
vault costs. The findings below come from the read that verified the fixes. They are recorded here
and not answered. **No record is rewritten from this path before it is settled, with a read of its
own.** That is due when ADR-017 and ADR-003 are rewritten from these designs.

*How the gap arises (YC-01).* When the vault is restricted and not lost, step 4 makes the reset wait
for the lift. The lift is signed only after this edge accepted the list, so the account is held by
then. At the lift the vault closes an account with no live pin on the edge, and "No device of it has
a session" (design C, section 3.4). So the member cannot make the reset through the vault after the
lift either, and a second rebuild alone does not help.

**ZA-01 (medium). "Vault lost" does not map to design C's states, and both wrong answers reopen a
hole.** Step 4 says "its host or its data is gone, and a backup takes its place". Design C has three
causes: `restored`, `rolled back` and `edge holding`. The text does not say where a rollback falls,
or the restore tool run on data in place.

- *The owner says "lost" and it is not.* The vault is only in CHECKING. The reset is made, no lift
  follows, and the two sequences of YC-01 run as the review found them: the words that the reset
  replaced still open the old wrap at the vault, and a copied device in the vault's old index can
  register a wrap and a recovery identity of its own before the member does. Section 6, "What
  nobody's software can check", names the wrong answer and not this consequence.
- *It is read as "not lost", and the vault's state is old.* This is ZC-01 below.
- "A lift always follows" holds for design C's V2 and E2. For a backup put back without the tool it
  rests on V4 and V10, which design C calls a residual that is wider on a rebuilt edge.

**ZA-02 (medium). The gap can cover every account, and "another device" does not help.**

1. The vault is restricted and not lost for more than 48 hours. It serves no app, so the owner
   client gets no daily list.
2. The edge is lost. The daily list is older than its warning age.
3. Step 4 says "the daily list was older than its warning age, or the card's receipt was older". As
   the reader takes the "or", the tool asks every member for a reset. Another device does not cure
   the age of the owner's list.
4. No reset is allowed. Every line is signed with no head, and every account is held.
5. After the lift every account is closed. Every account must be ended.

The same follows with a healthy vault and an owner who has not opened the mail app for two days, at
the cost of two rebuilds. (*Drafter's note, not the reader's:* that is so when the healthy vault
cannot be reached or is still CHECKING. If it serves the members, they make the reset through it at
once.)

*Two ways round it that the reader found, and that the text neither names nor excludes elsewhere.*
Root can make the vault "lost", by the restore tool on data in place (design C, V2) or by a backup
on a new host. Step 4 then allows the reset and a lift follows. It costs what the vault took since
that backup, every session, a second lift and a second rebuild. And a member who says that the words
are lost can hand over a card "words not checked", which the owner confirms. The tool cannot tell.
That is a rule for people, and it is where a held member will go.

**ZA-03 (low). The vault can prolong *rebuilding* again.** Row 6 says that the vault "cannot keep an
account held that has a card". With a stale card it now can, by not answering. One held line stops
every new alias and account for the whole install. Row 6 and step 4 state only the one account's
cost.

**ZC-01 (low, or medium if ZA-01 is answered "not lost"). A member with a device and the words is
locked out.**

1. A member resets in ordinary running.
2. The vault is put back to before the reset, and is not "lost".
3. The edge is lost. The card is fresh and carries no device list.
4. The rebuilt edge holds the reset and no list under the new AIK.
5. At the lift, step 2 of design C, section 3.6, counts the vault's old list as none.
6. No device is listed. No login is possible, request 3 is open only to "a listed and unstopped
   device", and step 6 removed the recovery identity.

Design C's "Getting back in" assumes that the device that made the reset is in the adopted device
list. Its table in section 3.6 has no row for this member.

*Three questions to settle.*

1. Which of design C's causes count as "vault lost"?
2. Which sentence of design C governs a held account after a lift with the cause `edge holding` in
   which nothing was lost: "Sessions, invites and device links go on" (section 3.6), or "No device
   of it has a session" (section 3.4)?
3. Does a stale daily list alone ask every member for a reset?

*Proposed, not decided (the reader's direction).* Sessions go on after a lift with the cause `edge
holding` in which nothing was lost, so the member resets through the serving vault. A vault with old
state, `restored` or `rolled back`, counts as lost. Counting `rolled back` as lost widens when a
card carries a member's device list, and so touches INV-11. That part is the CEO's.

### Question for the CEO (WA-10)

**May whoever signs the rebuild list replace a member's key on the edge?**

*The rules it touches.* INV-11: "No member or admin can read, enumerate or modify another account's
mail, keys, devices or metadata". The CEO's decision of 2026-12-28 (R-36), "No organisation recovery
in V1": "An administrator may suspend an account, and has no authority to read its mail, enrol
devices for it or send as its owner." In a household the owner is the administrator. *Why the list
is not organisation recovery:* it names a member's public key, and gives nobody a copy of the
member's recovery key, a way into stored mail or a way to get either.

*Four parts.* Each can be answered alone, but parts 2 and 3 need a "yes" to part 1.

1. The list that the owners sign at an edge rebuild may name the key of every member.
2. The same list may be used when an install is founded again after its root was lost or stolen.
3. The exception for one absent member (event 9, finding XA-04). It also needs a "yes" to WB-09.
4. The owner's daily list may show each alias's `allowlist_serial`.

*Part 1, the residual.* A blank edge knows only what the owners' list tells it. Whoever holds the
owner key (or the threshold of owner keys) and can place a file on the edge can wipe it, sign a list
with a key of their own for another member, and place it. From then on that person receives the
member's new mail and can send as the member. They cannot read mail that is already stored, and they
obtain none of the member's keys. The same signers can also end any member's account for good, at
any time. Its addresses can then receive only, and only in another account. The member's app shows a
foreign key at its next check, unless that person also forges the receipts. In a two-person
household this is one person. The same person can already read incoming mail with root on the edge,
and that leaves no trace. I found no way to remove this, and neither did the reviewer.

*Part 2, founding again.* There too the owners sign a list that names a key for every member, on a
blank edge. The residual is that of part 1.

*A member without the recovery words (parts 1 and 2).* A "yes" does not cost them the account, as
long as they have a working device and the owner confirms them in person or on a call. Nothing then
checks that the device is up to date. If a newer key change is known that none of their devices
shows, the account is ended at the rebuild. A member with neither words nor device loses the
account.

*Part 3, one absent member.* While the install is rebuilding, the same signers may add an alias or
an account by a file placed on the edge, with no signature of the account that receives it. That
widens the signer rule of ADR-013 point 4. They can so give away an alias of an absent member that
nobody reported. The same signers could have put it in the list. The first draft had a second list
in the same epoch, a "supplement", and it was removed (section 1). A "yes" here brings a narrow part
of that back: an owner-signed addition to the table within one epoch. The rules are in the box "Only
if WA-10 and WB-09 are both yes" (section 3).

*Part 4, a smaller point under the same rule.* The owner's daily list then shows that a member's
alias has a sender filter, and when it changes, but not whom the member allows.

*What a "no" costs.*

- *Part 1:* an edge that loses its volume cannot be rebuilt for existing accounts. Every member
  starts again with a new account. The old addresses are then receive-only for good, because nobody
  can sign a release.
- *Part 2:* an install whose root was lost or stolen cannot carry its members over. Every member
  starts again with a new account.
- *Part 3:* one member without a card stops every new alias and account, until the owner ends that
  account or rebuilds again. A two-account household avoids this by waiting for both cards.
- *Part 4:* a rebuild could let an old filter come back (open point 2).

*My recommendation: accept parts 1, 2 and 4 for the pilot.* Part 4 is there because the design as
written needs it (open point 2). The design works without part 3. Parts 1 and 2 are accepted as a
written exception to INV-11 for the edge rebuild and for founding an install again, and for nothing
else, through a change request (`scr/`). The threat model, the onboarding text and the operator
guide state it in the words of "The household, said plainly". Do not promise a member protection
from the person who runs the edge.
