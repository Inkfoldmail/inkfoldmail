# Design A: rebuilding the edge

Status: revised after the attack in `attack-A-B.md`. Not accepted. Date: 2026-12-28.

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
| WA-01 | Closed, with one residual | Section 2, "The card": no card unless the words entered match the head of the app's own chain. Residual: old words typed into an old device (row 9) |
| WA-02 | Closed | Section 2, step 4: a warning, and a new reset in front of the owner. Where no chain body exists: a new account (section 3, last table) |
| WA-03 | Closed, with two residuals | Section 2, steps 3 and 7: signed grants first, receipts only under a seal key the tool read back. Residuals: facts no key signs (section 9, open point 1), and a lost owner device (step 3) |
| WA-04 | Closed | Section 3, event 8; section 1, "When it applies" |
| WA-05 | Closed | Section 2, step 7 (e); section 6, "What makes the card complete" |
| WA-06 | Closed, number to confirm | Section 2, "The code"; section 7 |
| WA-07 | Closed | Section 2, "A second signer". Works only with a threshold above 1, which the CEO decides |
| WA-08 | Closed, with a departure | Section 2, steps 1 and 6. The tool cannot see which words were typed, so a fork is settled by a reset it can verify |
| WA-09 | Closed | `ended` and the hash of the backup manifest in the list; events 4, 7 and 14; the replay in section 5 |
| WA-10 | **Open** | Only the CEO can accept it. Question at the end of section 9 |
| WA-11 | Closed, with one residual and one departure | `allowlist_hash` is gone; event 12. The serial still shows that a filter exists and when it changes |
| WA-12 | Closed | Section 2, "The card": the device list only when the vault is lost too |
| WA-13 | Closed | Section 3, "While the edge is holding" |
| WA-14 | Closed | Release: section 6 and event 12. Row 20. Address text: section 6. Its two points on supplements fell away with them |

---

## 1. Scope

**It replaces:**

- ADR-001 point 7, whole: the four chain cases, the confirmation under `rebuild-confirm`, the 24
  hours, the limit on the list's age and the rule "has published a bundle since the rebuild". Also
  the residual on the rebuild list in its Consequences, and its rebuild tests.
- ADR-013 point 9 from "During a rebuild" to its end, the use of `signer_ref` by the edge in point
  7, and the rebuild tests.
- ADR-015 point 6, where it says how the pin store and route table are filled.
- ADR-016 point 10, "During a rebuild" and "When a rebuild ends", and the Rebuild column of point
  11.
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
  missing line needs a new rebuild epoch.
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
configuration must be the ones in force on the edge when the list
is placed. Beside the signed parts the file carries bodies that the list fixes, and the newest
install manifest, whole.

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
replaces the words, so the newest words fit only a chain that holds the newest reset.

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
5. `head_hash` is the last link of the chain in the card. It may be newer than the receipt, when a
   reset had not yet reached the lost edge.
6. *Two compared cards for one account.* If one chain contains the other, the tool keeps the longer
   and names the other as a warning. If they fork, it uses neither until the member makes a reset in
   front of the owner, as in step 4.
7. *Address entries.*
   - (a) The tool gathers the signed grants: those in the cards and those the owner device signed.
     It verifies each under the key at the place `signer_ref` names, in the card's chain or in the
     roster chain. An entry of the last rebuild list counts as a grant, since the owners signed it.
   - (b) The grant with the highest serial gives the holder, `kind`, the serial, the state and
     `may_send`. A grant signed by a replaced AIK or by an owner key that has left the roster can be
     made up late, with an old `signer_ref` and a high serial. So it outranks nothing. If a receipt
     or another grant says otherwise, the owner chooses, as in (d).
   - (c) Receipts give only what no member or owner key signs: `send_holder`, `assigned_by`, the
     stop flag, and **[CEO decides]** whether a domain ever had a catch-all.
   - (d) Where a receipt and the grants disagree, the tool shows both and writes nothing until the
     owner chooses. The same holds for an address that only a receipt proves.
   - (e) An alias that a card proves by the member's own grant, and that no receipt and no other
     card gives to anybody else, goes in with that member as holder and with `assigned_by` `holder`.
     If some account has no card, the tool says that the alias might be that member's.
8. `keybundle_floor` belongs to the AIK at `head_hash`, because the version counter starts again
   when the pin changes (ADR-002 point 7). It is the higher of two versions: that of the KeyBundle
   in the card, if that AIK signed it, and that in the newest receipt, if the receipt names this
   same head. If neither applies it is zero. The device list is checked against a hash in the
   KeyBundle (ADR-018), so the floor covers it too. Device stops come from the daily list. The vault
   sends later ones as stop frames.
9. An account with no card gets an empty `head_hash`. Its addresses still go in. Before signing, the
   tool names each such account and says what it costs: the account is held until the next rebuild,
   and until then nobody can make an alias or an account (event 6). The owner may wait for the card,
   sign without it, or end the account.
10. *Ended accounts.* If the daily list, an account end that the owner device signed, or the last
    rebuild list says that an account has ended, the line says `ended` and has no head. A card for
    it is refused.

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

A rebuilt edge also needs a routing snapshot before it takes any mail (ADR-016 points 3 and 6). The
vault sends one over the new link, or its operator exports the newest one to the hand-over file
(design B). The edge installs it, and ignores any grant in it that is older than the rebuild epoch.
Without a valid snapshot every row below is `451`.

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
| 1 | The list for this epoch | Edge *keyed*, no list held | The operator places it. The threshold of owner signatures under the roster in force, this `edge_id`, this seal epoch, and the hash of the configuration in force, which lists this edge's own keys | Every line starts *held*, or *ended* if it says so. All address and domain entries are installed as they stand. The install manifest is stored if its hash is the listed one. Then event 6 is tested |
| 2 | Any other list, for this epoch or another | A list is held | Anyone who can place a file | Refused. The edge sends its own notice to the operator |
| 3 | A body that the list fixes: a pin chain, by `head_hash`; the text of an address, by its commitment | Any | Any carrier: the vault, or the hand-over file. The hash proves it | A chain leads to event 4 or to event 5. An address text is stored |
| 4 | **Match.** The edge holds a line with a `head_hash` and no `ended`, and a chain for that account whose last link has exactly that hash and whose links verify as said below | Account *held* | Nobody decides it. The edge computes it | Account *live*. From here every ordinary rule applies. The edge tells the vault, by the account frame of design C |
| 5 | A chain, link, reset, rotation, KeyBundle or confirmation for a held account that does not lead to event 4 | Account *held* | The vault, a device, a holder of old words | Refused, and nothing of it is stored |
| 6 | **No line is held any more** | *Rebuilding* | Nobody decides it. The edge computes it after events 1, 4 and 7 | Install *open*. It never goes back in this epoch |
| 7 | An *account end* (below) | Account *held* or *live*, in a rebuild or in ordinary running | The threshold of owner keys, under the roster in force. It names this account and the head the edge holds for it | Account *ended*, for the life of the install. The chain is kept. Every address it holds answers `550`, because its holder has ended, and not through the stop flag. So the vault cannot lift it, and an owner's move of the address does. The edge acknowledges it and tells the vault, by the account frame of design C. Another end for the same account changes nothing |
| 8 | **Start again.** An operator with root wipes the pin store and the key file | Any | Root on the host | The host is *blank* (design B). **This is the only way into a new rebuild epoch.** Every account is held again |
| 9 | A grant that names an account or an address that is not in the table | *Rebuilding* | Anyone, an owner key included | Refused. The signer signs again when the install is *open* |
| 10 | A grant that adds a domain, or **[CEO decides]** sets a catch-all | *Rebuilding* | An owner key | Refused, for the same reason: it would take mail for an address that may only be missing |
| 11 | A grant for an address in the table | Any | The ordinary signer of ADR-013 point 4. The grant names an epoch from the *rebuild epoch* (the one the edge's list was signed for) up to the edge's current epoch. An AIK counts only if its account is *live* | The ordinary rule |
| 12 | A grant, a release, or a delegation, that names an epoch older than the rebuild epoch or newer than the current one | Any | The vault, replaying; or a signer preparing for the next rebuild | Refused. One exception: an `allowlist` grant from before the loss is taken if its serial is exactly the listed `allowlist_serial` and the AIK at the head of the account's live chain signed it |
| 13 | A link, KeyBundle or device list for a *live* account | Any | The ordinary rule | The ordinary rule |
| 14 | An `account` grant for an account id that has a line or a chain | Any | Anyone | Refused. An *ended* account never comes back |
| 15 | A stop on an address or a device, a suspension, or the lift of a stop on an address or of a suspension | Any, account *held* or *live* | The vault, with no signature, as in normal running | Applied and stored. It never makes an account live |
| 16 | The vault declares that it has sent every suspension it holds | Any | The word of a vault that is serving. A restricted vault cannot give it (design C) | The edge may relay submissions of live accounts. Until then it defers them all |
| 17 | A receipt question for a *held* account | Any | Anyone, as in normal running | The edge answers with a signed receipt whose chain fields are empty, and with the account's address entries. The app shows "waiting for the owner" |

**While the edge is holding (design C),** events 15 and 16 wait for the lift, and event 3 takes
bodies from the vault's report. The report file is not the pin store and is never read for pins.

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
which only the grant names, so the line vouches for that too.

**The account end.** One owner-signed record, usable at any time and not only in a rebuild:
`{install_id, account_uuid, chain_head, serial}`, under a label of its own, signed by the rule of
ADR-003 point 2. It travels through the vault like an owner-signed grant (ADR-013 point 4), or in
the hand-over file.

- `chain_head` is the head the edge holds: that of the live chain, or the `head_hash` of a held
  line, which may be empty. If it does not fit, the edge refuses and returns the head it holds. The
  owner looks and signs again with the next `serial`.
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
| A new alias, or an alias the list misses | Install *open*, and a new grant for the current epoch by the AIK of a live account; an owner key where ADR-013 points 3 and 4 ask for one |
| A new account | Install *open*, and a new `account` grant for the current epoch by an owner key **[CEO decides]** or under a new delegation |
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
| 5 | Bundle signer who can place a file on the edge | **Everything new.** It can write its own head for any account, any `send_holder`, any `may_send`, any stop. It then reads that account's new mail and sends as it. It can end any account. It reads no stored mail and opens no mailbox key | The member's app shows a chain head that is not its own, at its first receipt. It cannot repair it | **Residual, proposed and not accepted** (WA-10). The only repair is a new rebuild epoch with an honest list |
| 6 | Vault | Delay or drop. It can keep an account held by withholding its chain, unless the hand-over file carries it. It cannot shorten, extend or replace a chain, or end the rebuild | "Waiting for the owner", from the receipt of event 17, or no receipt at all | Events 3 to 6; residual: denial |
| 7 | Edge host (root) | Reads SMTP in the clear and signs with the domain key, rebuild or not | Nothing | Residual the spec accepts. It does not outlast the host for anything a member or owner key signs (section 2, step 7) |
| 8 | Delegated administrator **[CEO decides]** | Nothing. The delegation ended with the epoch | Nothing | Event 12 |
| 9 | Old key and vault | Nothing, if the member gave a card from a device that holds the newest reset. The words check makes sure of that unless the member types *old* words into an *old* device. If that happens with a stale daily list, or if the owner takes the thief for the member, he takes the account | A foreign chain head | Section 2, "The card" and steps 1, 4 and 6. **Residual:** old sheet and old device together, or an owner talked out of the check. The app shows the number of resets, and the member confirms it |
| 10 | Replaced sheet and vault | As row 9. The sheet recovers nothing once the vault holds the new wrap. A compromised vault can serve the old wrap, and the thief then has a device with an old chain and the words that fit it. He needs the owner to compare a code with him as if he were the member | As row 9 | As row 9 |
| 11 | One owner key and vault, threshold 2 or more **[CEO decides]** | During the rebuild: nothing more than row 4. When the install is *open*: can bind again an account id that nobody reported, or assign an address that nobody reported | The member of that account: a foreign chain, or an address gone | Events 9 and 14 for all that is listed. Residual for what is not |
| 12 | Bundle signer and vault, without access to the edge | Cannot place a list. Can send an account end through the vault. Can list a false seal key and forge receipts, as in normal running (ADR-014 point 8) | A new seal epoch, or an account gone | Event 1 for the list. The rest is the known residual |
| 13 | Bundle signer, vault and edge access | Row 5, and hides it with forged receipts | A new seal epoch, which an honest rebuild also shows | **Residual** (WA-10) |
| 14 | Ordinary member and vault | Nothing while *rebuilding*. When *open*: can claim an alias that is in no card, no receipt and no grant the owner holds | The owner of the alias: an address gone | Events 6 and 9; section 2, step 7 (e). An absent member who has a line keeps the install *rebuilding*, so nobody can take their alias. **Residual:** an account that nobody listed at all, and an alias its own member's app does not know |
| 15 | Delegated administrator and vault **[CEO decides]** | Old delegation: nothing. With a new one, when *open*: as row 11, but only for an account or address that is not in the table | As row 11 | Events 9, 12 and 14 |
| 16 | Copied device (current AIK) and an owner key | A release, and a move of the address for good. Same as normal running | An address gone | Residual of normal running (VA-11) |
| 17 | Old key and an owner key, threshold 2 or more **[CEO decides]** | Nothing: a release is checked against the AIK at the head of the live chain | Nothing | Event 4 |
| 18 | Vault and edge host | Row 7, and the vault's delay | Nothing | Residual the spec accepts |
| 19 | Copied device (current AIK) and vault | As in normal running: signs as the member, lists itself as active, rotates the key, and can hide that link from the member. If the member resets, this becomes row 9 | A chain that grew without the member | Residual of normal running, ended by a reset that reaches the edge (H43). A reset in the member's card reaches it without the vault, also when the daily list already names the thief's link (section 2, step 4) |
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
4. B makes a reset in front of the owner and hands over a second card. It is the first chain plus
   one reset under the right recovery key. The line names it.
5. B is live under new keys. The thief's link has no place in her chain. **The hold ends here,** and
   so does the copy.
6. *If the device that made the newest link is gone and no app holds the chain,* a reset over the
   shorter chain gives the same way out, as long as the member has the words that fit it. If not,
   nobody can make a chain, and the account is ended and replaced.

### VA-06: the window that protected nothing

1. B makes the alias `x@` in the afternoon. The daily list is from the morning.
2. The edge is rebuilt.
3. The vault withholds B's grant, and the receipt too. That does not matter. B's card holds her own
   signed grant, so the list has the entry (section 2, step 7 (e)).
4. The attacker claims `x@`. While *rebuilding* the edge refuses it. When the install is *open*, the
   address is in the table and has a holder. **Stops here.**
5. The vault can no longer end anything by asking for receipts, and no time passes that helps it.

*If the vault also hides the text of `x@`,* the edge still finds the entry. It tests an unknown
address against the commitment of every entry whose text it lacks (section 6).

*If B is away and the owner does not wait,* B's line has no head and is held. So the install stays
*rebuilding*, and nobody can claim `x@`. The price is that nobody can make any alias or account
until B is brought in by a new rebuild, or her account is ended.

*An account made after the list:* its member brings a card and the owner lists the account. If
nobody reports it, it does not exist on the new edge. Its id could be bound again once the install
is open, by an owner key or by a new administrator (rows 11 and 15).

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
7. The edge takes no mail before the lift, since only a serving vault can issue a snapshot.
8. *Lost, and stated:* the spool; the list of what was handed over; a stop or a suspension made
   after both the daily list and the backup; the outcome of queued submissions, which are "outcome
   unknown".
9. *A member with the words and no device* cannot recover while the vault is restricted, so has no
   card. Section 9, open point 5.

### VB-35: the window longer than senders keep trying

1. A member claims an alias the day before the loss. It is not in the daily list.
2. The member's card carries it. The alias answers as soon as that member is live.
3. Another member's device is offline for a week. That holds back only that member's own addresses,
   and new aliases and accounts. **The alias does not wait for a colleague.**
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
and the card carries it. The owner signs one list that has a line with that head for every member
and an entry for every old address. The `account` grant of the invite never reaches the edge, so
event 14 has nothing to refuse: the line stands for the first link, as after any rebuild. Each
account goes live by event 4 and then makes the reset that ADR-014 asks for. No address is ever
unheld, so a delegation cannot take one. All members must bring their cards before the owner signs,
or a new rebuild epoch follows.

---

## 6. Stored facts

**The address entry.** One field list, used in four places: the holder record on the edge, the
receipt entry, the daily list and the bundle.

`{addr_commit, salt, account_uuid, kind, assigned_by, address_serial, state, stop, may_send,
send_holder, allowlist_serial}`

- `kind` is `primary` or `alias`.
- `assigned_by` says who gave the address to its present holder: `owner` (an owner key or a
  delegation) or `holder` (the member's own claim). A move by an owner sets it to `owner`.
- `address_serial` counts `address` and `account` grants. `allowlist_serial` counts `allowlist`
  grants. Neither moves the other. Zero means that there is no filter.

| Fact | Used by | Where it is stored |
|---|---|---|
| `seal_epoch`, `edge_id` | Events 1, 2 | The owner-signed configuration, on the edge's volume |
| Roster in force | Events 1, 7 | Pin store (design B) |
| The rebuild epoch: the `seal_epoch` of the list. The current epoch comes from the configuration | Events 11, 12 | Pin store |
| The hash of the list accepted | Event 2, read back | Pin store |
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
| Which cards were compared, and by which owner | Section 2, step 1 | The owner device, with the bundle |
| The newest matched daily list with its receipt | The bundle | The owner client |
| A copy of each bundle, configuration, grant and account end it signed | Section 2, steps 3, 7 and 10; comparison after the rebuild | The owner device |

**The test for an address whose text is missing.** The list holds commitments, not addresses. The
edge needs the text to build its index. The vault supplies it, and the commitment proves it. Until
then, for any address at `RCPT` or in a claim that the index does not know, the edge hashes that
address with the salt of each entry that has no text and compares. When one fits, it stores the
text, so the search happens once for each address. The work is bounded by the number of entries:
5,000 aliases (B0.3) and one first address for each account.

**What makes the card complete.** A route change, a rotation or a reset is *done* when the app holds
a receipt that shows it. So the app asks for a receipt after each of these, not only once a day.
Before that it shows the change as pending. If a change stays pending for more than a day, the app
warns the member. The card carries the grant either way.

**What the install manifest shows.** It lists the hash of each account's manifest, and so the number
of accounts. The receipt therefore signs only its hash. The vault hands the body on to owner clients
and not to other members.

**What nobody's software can check.** That the owner really compared a card with the member. That
the member did not type old words into an old device. No stored fact stands behind either. They are
rules for people, and section 4 counts them as residuals.

---

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| How long senders retry | About 5 days | ADR-002 Context |
| Daily receipt check, and the warning on a pending change | At least daily; more than a day | ADR-001 point 4; WA-05 |
| Warning on the age of the daily list | 48 hours | ADR-001 point 7. It stays a warning. No rule here depends on it |
| Snapshot issued no longer ago than | 36 hours | ADR-016 point 10, for authority to send and enrol |
| Aliases, deleted ones included | 5,000 | B0.3 |
| Senders in one allowlist | 64 | ADR-013 point 1 |
| Largest jump of a serial or version | 1,000 | ADR-013 point 1, ADR-002 point 7 |
| Threshold | 1 with one or two owners, 2 with three or more | ADR-014 point 2. **[CEO decides]** whether V1 goes above 1 |
| Operator notices | At most 4 a day | ADR-016 point 5 |
| Code that owner and member compare | At least 80 bits | The reviewer's figure (WA-06). For the cryptographer to confirm |

**Gone:** the 24 hours for a missing chain, the 7-day window, and the limit on the list's age.

**Numbers to set:**

- *The age of the receipt in a card above which the tool asks for another device.* Number to set.
  Lower catches an old laptop sooner, and annoys a member who was away.
- *The largest bundle file the edge will parse, and the largest card the tool will parse* (INV-5).
  Number to set, from the size of a full list at 250 accounts and 5,000 aliases, with the chains.
  Too low blocks a large install. Too high costs memory.

---

## 8. What a rebuild costs people

**The owner, who is also the operator in a household:**

1. Set up the new host and read its key fingerprints (design B). If the old host still runs, let the
   vault take the spool first, then wipe it (event 8).
2. Copy the newest daily list and backup manifest from the owner's mail app to the owner device.
3. Ask every member for a card. Compare the code with each of them, in person or on a call.
4. **[CEO decides]** Ask each delegated administrator what they created since the last daily list.
5. Read what the tool shows: accounts with no card, addresses that no signature proves, conflicts,
   ended accounts. Decide whether to wait for a missing member.
6. Sign. Place the file on the edge and read its state back.
7. Afterwards: new invites for any that were unused, and **[CEO decides]** new delegations.
8. Change DNS for the new domain signing key (ADR-015 point 6).

**Each member:** open the app on a device in use, enter the recovery words, save the card, hand it
over, read the code to the owner. Afterwards, look at the app's comparison of the new receipt with
its last copy.

**A member with the words and no device** first recovers in a fresh app, which a healthy vault
allows (section 9, open point 5). Then as above.

**A member who has lost the words** cannot make a card, even on a working device. This account does
not survive an edge rebuild. The member gets a new account, and the old addresses are receive-only
there. This cost is new with the words check, and it is heavy. The onboarding text and the app must
say it before the words are lost, and an owner should ask each member about the words long before a
rebuild.

**What does not work meanwhile:** mail for a held account is deferred, and bounces after about 5
days. A held account cannot send. Nobody can make a new alias or account while any account is held.
Mail to an address nobody listed gets `451` instead of `550`, so mistyped addresses take days to
come back. Catch-all mail waits, where V1 has it.

**If the vault is being restored at the same time,** no member's app sees anything but "no
connection". Only the card handed to the owner works.

**When a mistake is found, or an absent member returns:** steps 1 to 8 again, from a wiped host.
Every account is held again for that time. A member whose keys and addresses have not changed can
hand over the old card again.

**In a two-account household** this means: do not sign before both cards are there. There is then
one rebuild and no waiting state.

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
   card and the list then record what the edge would have. ADR-009 and ADR-016 must say so. When the
   vault is restricted too, no recovery is possible. After the lift such an account is closed on the
   vault, because the edge holds no live pin for it. Design C lets it run recovery then, on one
   condition: the vault's chain for it ends in the head that the owner's daily list names. That
   keeps a replaced sheet out. The member then makes a card, and a new rebuild brings the account
   in. If the condition fails, the account is ended.
6. *VA-25, suspensions.* Event 16 takes over its proposed rule. The frame that carries the
   declaration has no name yet (`spec/evp.md`). A dishonest vault can declare falsely, as it can
   lift a suspension at any time.
7. *The label and the encoding of the account end,* and the epoch field in the release. Both are for
   the cryptographer and the contracts.

**What this needs from design C (the restricted vault).**

- A restricted vault may give a rebuilding edge pin chains, KeyBundles, device lists, allowlist
  grants and address texts, inside its report. The edge judges each by the list, so this trusts the
  vault with nothing.
- A restored vault takes the rebuilt edge's store as "the edge's lists". A held account stays closed
  on the vault too.
- The lift is signed only after the list was accepted.
- When both hosts were lost, every submission in the restored queue that is not final is "outcome
  unknown".
- The vault gives the word of event 16 only when it is serving.
- One exception to "closed": an account that is held on the edge may run recovery, once the vault
  serves. Design C has it, with the condition in open point 5.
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
| ADR-013 | Point 1: `seal_epoch` in each grant, a serial for each type. Point 4: the account end; the release names an epoch. Point 5: the entry fields. Point 6: `seal_epoch` in a delegation, and it ends with the epoch, or no delegations. Points 7 and 9: replaced |
| ADR-014 | Point 3: the account end needs the threshold. Point 7: founding again uses one list with all re-anchored heads; a member without the words cannot be carried over |
| ADR-015 | Point 6: refer to this design |
| ADR-016 | Point 3: a snapshot's grant older than the rebuild epoch is ignored and named in the acknowledgement, since the edge holds the entry. Point 10: "not in a rebuild" becomes "the account is live", and for enrolment "the install is open"; recovery as in open point 5. Point 11: the Rebuild column becomes the table of section 3 |
| ADR-014, ADR-017, ADR-018 | The sentences on what an owner key cannot do, and the residual on a false list, as in section 4, if the CEO accepts it |
| ADR-019 | Point 7: "the account no longer exists" is final only with an account end, once that record is in the contracts. While the install is *rebuilding* it is never final without one |
| B5.10 in the spec | `Account/offboard` is complete when the edge has acknowledged the account end |
| Rulings | X-16, X-20 and X-29 as listed in section 1 |

### Question for the CEO (WA-10)

**May whoever signs the rebuild list replace a member's key on the edge?**

*The rules it touches.* INV-11: "No member or admin can read, enumerate or modify another account's
mail, keys, devices or metadata". The CEO's decision of 2026-12-28 (R-36): "An administrator may
suspend an account, and has no authority to read its mail, enrol devices for it or send as its
owner." In a household the owner is the administrator.

*The residual.* A blank edge knows only what the owners' list tells it. Whoever holds the owner key
(or the threshold of owner keys) and can place a file on the edge can wipe it, sign a list with a
key of their own for another member, and place it. From then on that person receives the member's
new mail and can send as the member. They cannot read mail that is already stored, and they obtain
none of the member's keys. The member's app shows a foreign key at its next check, unless that
person also forges the receipts. In a two-person household this is one person. The same person can
already read incoming mail with root on the edge, and that leaves no trace. I found no way to remove
this, and neither did the reviewer. A smaller point under the same rule: the owner's daily list
shows that a member's alias has a sender filter, and when it changes, but not whom the member
allows.

*My recommendation: accept it for the pilot,* as a written exception to INV-11 for the edge rebuild
only, through a change request (`scr/`). The threat model, the onboarding text and the operator
guide state it in the words of "The household, said plainly". Do not promise a member protection
from the person who runs the edge. If the answer is no, an edge that loses its volume cannot be
rebuilt for existing accounts, and every member starts again with a new account.
