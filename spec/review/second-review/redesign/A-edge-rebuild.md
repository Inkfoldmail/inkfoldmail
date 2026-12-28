# Design A: rebuilding the edge

Status: draft for attack by an independent reviewer. Nothing here is accepted. Date: 2026-12-28.

**The design in five sentences.** A rebuilt edge knows nothing. The owner's tool gives it one signed
list that says, for every account and every address, exactly what must come back. The vault may only
supply bytes whose hash the list names. An account is either *held* or *live*, and one event joins
the two: its pin chain ends in exactly the hash the list gives. No clock releases anything.

**Where the direction did not work as given.** "Accept a chain only when its head equals the list's"
does not stop a list that is out of date. If the list is older than a member's reset, a vault that
cuts the chain at the listed head matches it exactly, and the replaced key is live again. The list
must therefore be made fresh when it is signed, by a party that is not the vault. This design uses
each member's own app for that (section 2, "the card"). A member who has not been asked stays held.

---

## 1. Scope

**It replaces:**

- ADR-001 point 7, whole: the four chain cases, the confirmation under `rebuild-confirm`, the 24
  hours, the limit on the list's age and the rule "has published a bundle since the rebuild". Also
  the residual on the rebuild list in its Consequences, and its rebuild tests.
- ADR-013 point 9 from "During a rebuild" to its end, the use of `signer_ref` in point 7, and the
  rebuild tests.
- ADR-015 point 6, where it says how the pin store and route table are filled.
- ADR-016 point 10, "During a rebuild" and "When a rebuild ends", and the Rebuild column of point
  11.
- Rulings X-9, X-16 points 1 and 2, X-20 points 1 to 4, X-24
  point 2, and X-29 points 3, 11 and 16.

**It does not touch:** the rules of normal running (pins, grants, the seven checks, `send_holder`,
stops), except for fields it adds (section 6); what mail in the spool does after a TPM loss (ADR-015
point 7); submissions when an epoch ends (ADR-006 point 4); outbound counters, which start at the
daily cap (ADR-018 point 5). How the files reach the edge, and which
roster is in force there, is design B.

**When it applies.** When the edge's volume or its TPM is lost, or an owner decides that the edge
was compromised. A pin store that outlived its TPM is discarded (ADR-001 point 7, kept).
Re-provisioning the image with the volume kept is not a rebuild. The first setup of an install is a
rebuild with an empty list (design B).

---

## 2. Parties and what each holds

| Party | Holds | Trusted here for |
|---|---|---|
| Rebuilt edge | New seal, link and WireGuard keys; a new seal epoch; an empty pin store | Applying the rules below |
| Owner's tool, on the owner device | Owner key; the roster chain; a copy of each bundle it signed | Building an honest bundle |
| Owner client (the mail app of an owner's account) | The newest daily list that matched an edge receipt, with that receipt (ADR-001 point 7) | Nothing beyond what the receipt proves |
| Member's app | Its account's whole pin chain; its newest edge receipt with the route entries; its newest KeyBundle and device list | Saying what the member's own account is |
| Member | The recovery words; knowledge of when they last reset | Answering the owner in person or on a call the owner recognises |
| Vault | Copies of chains, grants, KeyBundles and device lists | Nothing. It is a carrier |

**The bundle.** A file with three signed parts: the roster chain, the configuration that lists the
new edge's keys, and the *list*. The list is signed under the existing label
`inkfoldmail/v1/sig/rebuild-list` by the threshold of the roster in force. The signed fields are
`{install_id, edge_id, seal_epoch, seq, sha256(previous list), sha256(roster),
sha256(configuration), finished, count, hash}`. `seq` is 1 for the first list of an epoch. A later
list of the same epoch is a *supplement*: it has the next `seq` and names the hash of the list
before it. `finished` is a yes or no, explained in section 3.

The list holds:

- *One line for each account:* `account_uuid`, `head_hash` (the hash of the last link of the pin
  chain, or empty), `recovery_hash` (the hash of the current member recovery key), `keybundle_floor`
  (the lowest KeyBundle version that may be served), and the device stops.
- *One entry for each address:* the fields of section 6, all of them. The entry is the authority
  after a rebuild. No old grant is replayed.
- *One entry for each domain:* its state, its serial, its catch-all's account and serial, and
  whether it ever had a catch-all.
- *No delegation.* Every delegation ends at a rebuild. An owner signs a new one.

**The card.** A file that a member's app writes. It is not a new kind of signed record. It holds
objects that exist already: the account's pin chain, its newest receipt from the lost edge with the
entries behind `routes_head`, its newest KeyBundle and its device list. The member gives it to the
owner by any means that does not depend on the vault being honest. Both screens then show the hash
of the card, and the two people compare it in person or on a call. The app also says in words: how
many resets the chain has, and when the receipt was issued.

**How the owner's tool builds a line.**

1. It verifies the chain in the card, link by link.
2. It verifies the receipts it has for this account: the one in the card and the one behind the
   owner's daily list. It takes the newest by `issued_at`, which one clock wrote, the lost edge's.
3. It refuses a card whose chain does not contain the head that the newest receipt names. A card
   from an old device fails here.
4. `head_hash` is the last link of the chain in the card. It may be newer than the receipt, when a
   reset had not yet reached the lost edge.
5. Address entries come from the newest receipt that names the address. The higher serial wins. An
   address that a card claims and no receipt shows is left out, and the tool says so.
6. `keybundle_floor` belongs to the AIK at `head_hash`, because the version counter starts again
   when
   the pin changes (ADR-002 point 7). It is the higher of two versions: that of the KeyBundle in the
   card, if that AIK signed it, and that in the newest receipt, if the receipt names this same head.
   If neither applies it is zero. Device stops come from the daily list. The vault sends later ones
   as stop frames.
7. If two cards for one account end in different links, the tool writes an empty `head_hash` and
   tells the owner to ask the member again.
8. An account with no card gets an empty `head_hash`. Its addresses still go in, from the daily
   list.

*A member who has the words and no device* cannot make a card. A fresh app derives the member
recovery key from the words, offline, and shows its hash. The owner compares it with `recovery_hash`
for the account in the daily list. If they are equal, no reset has happened since that list, and the
tool may use the list's own head. The member then recovers and makes a reset, as ADR-017 point 6
already asks.

---

## 3. The state table

There are two small machines. They are stored in the pin store and survive a restart.

**The install:** *rebuilding*, then *finished*. **Each account:** *held*, then *live*. Before the
first bundle is accepted the edge is not serving at all (design B, states *blank* and *keyed*).

An account with no line is *unlisted*. That is not a third state: the edge holds nothing about it.

### What the edge does in each state

| | Inbound mail | Submissions |
|---|---|---|
| Address of a **live** account | The ordinary table of ADR-016 point 11. A KeyBundle is served only if the current AIK signed it and its version is at least `keybundle_floor`; otherwise `451 4.7.0` | The seven checks of ADR-018 point 3, once the vault has sent its suspensions (section 9) |
| Address of a **held** account | `451`, never `550`, never the catch-all. No time limit | Deferral. The submission waits on the vault (ADR-018 point 8) |
| Address **not in the list**, install *rebuilding* | `451`, never `550`, never the catch-all | None is possible: no account holds it |
| Address **not in the list**, install *finished* | The ordinary table: the catch-all, or `550 5.1.1` | As above |

The records use `451 4.3.0` for these answers, but the spec does not have that code (VA-22). The
enhanced code is left to ADR-016's table.

### Events

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| 1 | First list, `seq` 1 | Edge *keyed*, no list held | The operator places it. The threshold of owner signatures under the roster in force, this `edge_id`, this seal epoch, and a configuration that lists this edge's own keys | *Rebuilding*, or *finished* if the list says so. Every line starts *held*. All address and domain entries are installed as they stand |
| 2 | Another list with `seq` 1, or one for another epoch | Any | Anyone who can place a file | Refused. The edge sends its own notice to the operator |
| 3 | A body whose hash the list names: a pin chain; an allowlist grant; the text of an address, checked against its commitment | Any | Any carrier: the vault, or the hand-over file. The hash proves it | The body is stored, although it was signed before the loss: event 12 does not apply to a body that the list names. A chain can lead to event 4 |
| 4 | **Match.** The edge holds a line with a `head_hash`, and a chain for that account whose last link has exactly that hash, whose links verify as said below, and whose current recovery key has `recovery_hash` | Account *held* | Nobody decides it. The edge computes it | Account *live*. From here every ordinary rule applies |
| 5 | A chain, link, reset, rotation, KeyBundle or confirmation for a held account that does not lead to event 4 | Account *held* | The vault, a device, a holder of old words | Refused, and nothing of it is stored |
| 6 | A supplement: the next `seq`, naming the last list | *Rebuilding* | As event 1 | It may add accounts and addresses, and may replace the line and entries of a *held* account. If it touches a *live* account or an address of one, the whole supplement is refused |
| 7 | A supplement | *Finished* | As event 1 | It may replace the line of a *held* account, and nothing else |
| 8 | A list or supplement with `finished` set | *Rebuilding* | As event 1. It is the owners' statement that nothing is missing | Install *finished*. It never goes back |
| 9 | A grant that names an account or an address that is not in the table | *Rebuilding* | Anyone, an owner key included | Refused. The signer signs again after *finished*, or the owner adds it in a supplement |
| 10 | A grant that sets a catch-all or adds a domain | *Rebuilding* | An owner key | Refused, for the same reason: it would take mail for an address that may only be missing |
| 11 | A grant for an address in the table | Any | The ordinary signer of ADR-013 point 4. The grant names an epoch from the *rebuild epoch* (the one the edge's first list was signed for) up to the edge's current epoch. An AIK counts only if its account is *live* | The ordinary rule |
| 12 | A grant, or a delegation, that names an epoch older than the rebuild epoch or newer than the current one | Any | The vault, replaying; or a signer preparing for the next rebuild | Refused |
| 13 | A link, KeyBundle or device list for a *live* account | Any | The ordinary rule | The ordinary rule |
| 14 | An `account` grant for an account id that has a line or a chain | Any | Anyone | Refused |
| 15 | A stop on an address or a device, a suspension, or the lift of a stop on an address or of a suspension | Any, account *held* or *live* | The vault, with no signature, as in normal running | Applied and stored. It never makes an account live |
| 16 | The vault declares that it has sent every suspension it holds | Any | The vault's word | The edge may relay submissions of live accounts. Until then it defers them all |
| 17 | A receipt question for a *held* account | Any | Anyone, as in normal running | The edge answers with a signed receipt whose chain fields are empty, and with the account's address entries. The app shows "waiting for the owner" |

**The first link of a chain.** In normal running a chain is rooted in its `account` grant. After a
rebuild that grant is neither needed nor judged. Its signer may since have been removed, its
delegation has ended, and it names an old epoch. The threshold signature on the line stands in its
place. The edge verifies from the enrolment binding onwards: the hashes that join the links, and the
signature of each rotation and reset under the key that the earlier links name. The binding's own
signature needs the invite key, which only the grant names, so the line vouches for that too.

**What each kind of claim needs.**

| Claim | Needs |
|---|---|
| An account or address in the list | Event 4. No new signature |
| An alias made before the loss and missing from the list | *Rebuilding:* a supplement. *Finished:* a new grant, as for a new alias |
| A new alias | *Finished*, and a new grant for the current epoch by the AIK of a live account; an owner key where ADR-013 points 3 and 4 ask for one |
| A new account | *Finished*, and a new `account` grant for the current epoch by an owner key or under a new delegation |
| An account made before the loss and missing from the list | *Rebuilding:* a supplement, built from the member's card |
| A held account whose list line is wrong or empty | A supplement |
| A move of a held account's address to another account | An owner key, as always. It is receive-only there without a release |
| A live line that turns out to be wrong | No repair in this epoch. A new seal epoch and a new bundle |

**Why the seal epoch goes into every grant.** The edge cannot tell a new claim from an old one
replayed (VA-06, point 2). With the epoch as a signed field, "a new signature" is something the edge
can check. The number comes from the owner-signed configuration, which every app holds. The test is
against the epoch of the last rebuild, not the newest epoch, so changing a seal key without a loss
ends no delegation.

**Why `finished` is a signature and not a timer or a count.** The edge cannot know what it has not
been told. Only people can say that every member has been asked. The tool shows, before it offers
`finished`: every account with no card; every account that the vault lists and the owner's list does
not (a hint only, but an honest vault prevents an oversight); and a reminder to ask each delegated
administrator what they created since the last daily list. The owner may still set `finished` with
an account unasked. The tool then names the risk of section 4, row 14.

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
| 4 | One owner key, threshold 2 or more | Moves addresses, receive-only, as always. Cannot sign a list | An address gone, at the next receipt check | Event 1; ADR-013 point 4 |
| 5 | Bundle signer who can place a file on the edge | **Everything new.** It can write its own head for any account, any `send_holder`, any `may_send`, any stop. It then reads that account's new mail and sends as it. It reads no stored mail and opens no mailbox key | The member's app shows a chain head that is not its own, at its first receipt. It cannot repair it | **Residual.** The only repair is a new seal epoch with an honest list |
| 6 | Vault | Delay or drop. It can keep an account held by withholding its chain, unless the hand-over file carries it. It cannot shorten, extend or replace a chain | "Waiting for the owner", from the receipt of event 17, or no receipt at all | Events 3 to 5; residual: denial |
| 7 | Edge host (root) | Reads SMTP in the clear and signs with the domain key, rebuild or not | Nothing | Residual the spec accepts |
| 8 | Delegated administrator | Nothing. The delegation ended with the epoch | Nothing | Event 12 |
| 9 | Old key and vault | Nothing, if the member gave a card or the owner compared the words. If the owner signs a head that no member confirmed, it takes the account | A foreign chain head | Section 2, steps 3, 7 and 8. Residual: the owner is talked out of the check |
| 10 | Replaced sheet and vault | As row 9. The words-only path compares with `recovery_hash`, and old words match only a stale list. So the owner must know to whom they are speaking | As row 9 | As row 9 |
| 11 | One owner key and vault, threshold 2 or more | During the rebuild: nothing more than row 4. After `finished`: can bind again an account id that nobody reported, or assign an address that nobody reported | The member of that account: a foreign chain, or an address gone | Events 9 and 14 for all that is listed. Residual for what is not |
| 12 | Bundle signer and vault, without access to the edge | Cannot place a list. Can list a false seal key and forge receipts, as in normal running (ADR-014 point 8) | A new seal epoch | Event 1 for the list. The rest is the known residual |
| 13 | Bundle signer, vault and edge access | Row 5, and hides it with forged receipts | A new seal epoch, which an honest rebuild also shows | **Residual** |
| 14 | Ordinary member and vault | Nothing while *rebuilding*. After `finished`: can claim an alias that its owner never reported | The owner of the alias: an address gone | Event 9; the list's entries. Residual only for a member the owner chose not to wait for |
| 15 | Delegated administrator and vault | Old delegation: nothing. With a new one, after `finished`: as row 11, but only for an account or address that is not in the table | As row 11 | Events 9, 12 and 14 |
| 16 | Copied device (current AIK) and an owner key | A release, and a move of the address for good. Same as normal running | An address gone | Residual of normal running (VA-11) |
| 17 | Old key and an owner key, threshold 2 or more | Nothing: a release is checked against the AIK at the head of the live chain | Nothing | Event 4 |
| 18 | Vault and edge host | Row 7, and the vault's delay | Nothing | Residual the spec accepts |
| 19 | Copied device (current AIK) and vault | As in normal running: signs as the member, lists itself as active, rotates the key. If the member resets before the rebuild, this becomes row 9 | A chain that grew without the member | Residual of normal running, ended by a reset that reaches the edge (H43). A reset in the member's card reaches it without the vault |
| 20 | Member who hides something in their own card | Can bring a receipt older than a stop or a move that the daily list also lacks. The address comes back as it was | Nothing | Residual. The tool shows the receipt's age. The vault sends stops again (event 15), and an address that two cards name goes to the higher serial |

**The household, said plainly.** In a household, and in the two-account pilot, one person holds the
owner key, is the threshold, and runs both hosts. That person can cause a rebuild at any time, sign
any list and place it. They can then receive and send as the other member. They can do the same
without a rebuild, with root on the edge. No rule here prevents it. What the other member keeps is
their stored mail and their keys. What they see is a new seal epoch, and a foreign chain head only
if that person does not also forge receipts. Demonstration 3 shows that the edge's software refuses.
It does not show that this person is unable.

So every record that says an owner key "cannot reset a pin", "cannot add a device" or "cannot send
as a member" needs the words "except through the list that the owners sign at an edge rebuild".

---

## 5. The findings, replayed

### VA-01: one owner key rewrites every account

1. The household's owner key was copied. The thief also controls the vault. Same start.
2. The edge fails. The owner sets up a new one and signs the true list.
3. The vault offers the thief's list. **Stops here:** no frame from the vault carries a list. A list
   is taken only from a file placed on the edge.
4. If the thief can also place files on the edge, he can place his list first. The owner's list is
   then a second `seq` 1. It is refused, the edge tells the operator, and the owner's tool sees a
   foreign list when it reads the edge's state back. The owner starts a new epoch. This is row 5, a
   stated residual.
5. The 24-hour release of the original step 5 no longer exists.
6. With three owners, one stolen key cannot sign a list at all.

After the rebuild the owner's app compares the first list it fetches with the bundle the tool kept,
and warns on any difference.

### VA-02: a replaced recovery sheet

1. B made a reset. Her chain is binding, reset.
2. The edge is rebuilt. The vault replays only the binding.
3. B's card carries both links. The line names the reset as head. The binding alone does not match.
   The account stays held.
4. The holder of the old sheet signs a reset on top of the binding. The account is held, and the new
   link does not give the listed head. **Stops here** (event 5). Nothing is stored, so no position
   is taken.
5. B's app sends the real chain, or the hand-over file already carries it. Event 4. B is live under
   her new keys.
6. A reset signed by the old sheet is now refused by the ordinary rule: the chain names the new
   recovery key.

*With a stale daily list, made before B's reset.* The list alone would name the binding, and the
vault's cut chain would match it. The tool does not use that head without a card. B's card holds a
newer receipt and the longer chain, so step 3 holds. If B cannot be asked, her line has no head and
she stays held.

### VA-03: a replaced AIK extends the chain

1. B revokes a stolen phone and makes a reset: a new AIK and new words.
2. The edge is rebuilt. The owner's daily list is from before that reset.
3. The vault holds the newer list back.
4. The vault replays B's chain up to the old AIK. The thief adds a rotation to a key of his own.
5. B's card names her reset as head. The thief's chain does not match. **Stops here.** There is no
   confirmation to sign: `rebuild-confirm` is gone.
6. Nothing took the position of her reset. Her chain arrives and matches.
7. *The thief sends the owner a card of his own.* It holds a valid chain, ending in his rotation.
   The tool now has two cards that differ, or one card and a hash that B does not read out. It
   writes no head (section 2, step 7). If B is never asked and the owner accepts the thief as B, he
   wins. That is row 9, and no rule in the software can stop it.

*Reset against rotation, and two resets, at one position.* While an account is held the question
does not arise, since only the listed head counts. Once live, the edge keeps one link for each
position. A member whose reset lost the race to a thief's rotation signs it again over the newer
link with the same words, because a rotation names no recovery key (ADR-017 point 6). Two resets for
one position both need the current words. Whoever holds a copy of current words is, to the edge, the
member. That is so in normal running too.

### VA-06: the window that protected nothing

1. B makes the alias `x@` in the afternoon. The daily list is from the morning.
2. The edge is rebuilt.
3. The vault withholds B's grant. That does not matter, since grants are not replayed. B's card
   holds the receipt that shows `x@`, so the list has the entry.
4. The attacker claims `x@`. While *rebuilding* the edge refuses it. After *finished* the address is
   in the table and has a holder. **Stops here.**
5. The vault can no longer end anything by asking for receipts, and no time passes that helps it.

*If the vault also hides the text of `x@`,* the edge still finds the entry. It tests an unknown
address against the commitment of every entry whose text it lacks (section 6).

*If B is away and the owner does not wait,* the owner sets `finished` without her card. `x@` is then
open to the first claim. The tool said so. This is row 14.

*An account made after the list:* its member brings a card and the owner adds the account. One
clock, and no second path. If nobody reports it, it does not exist on the new edge, and its id could
be bound again after `finished` by an owner key, or by a new administrator (rows 11 and 15).

### VB-08: the vault and the edge both lost

1. Both hosts are gone. The backup is older than B's reset and older than some aliases.
2. The owner settles the roster and provisions both hosts (design B, section 3.4). The vault is not
   needed for the next steps.
3. The edge gets the bundle, built from the daily list and the cards. Members give their cards
   straight to the owner, so a restricted vault that serves no app does not matter.
4. The restored vault's chain for B is too old. It does not match, and B is held. **The deadlock
   ends here:** the hand-over file also carries the chain, the KeyBundle and the device list from
   B's card. The edge takes a body from any carrier, because the hash decides. B goes live.
5. The restored vault then takes chains, stops and device lists from the edge, as after any restore.
   "The edge's lists" are the owners' list as the edge holds it.
6. The lift is signed over the `store_head` of the rebuilt store, after the list was accepted.
7. *Lost, and stated:* the spool; the list of what was handed over; a stop or a suspension made
   after both the daily list and the backup; the outcome of queued submissions, which are "outcome
   unknown".

Steps 5 to 7 need design C to allow them (section 9).

### VB-35: the window longer than senders keep trying

1. A member claims an alias the day before the loss. It is not in the daily list.
2. The member's card carries it. The alias answers as soon as that member is live.
3. Another member's device is offline for a week. That holds back only that member's own addresses,
   and `finished`. **The alias does not wait for a colleague.**
4. The absent member's mail does bounce once senders give up, after about 5 days (ADR-002, Context).
   So does mail for an address that nobody reported, and mail that a catch-all would have taken, for
   as long as the install is *rebuilding*. Stated as a loss.

### The other findings

| Finding | Outcome | Why |
|---|---|---|
| VA-07 | Closed by this design | `kind` and `assigned_by` are in the holder record, the receipt entry, the daily list and the bundle |
| VA-08 | Closed by this design | Each grant type has its own serial. The entry names the hash of the allowlist grant. Until that grant arrives the alias answers `451`, so it never opens without its filter |
| VA-11 | Partly | `send_holder` is in the receipt entry, and entries are returned to the holder and to the `send_holder`. The delay before a release takes effect is still open |
| VA-12 | Partly | When an install is founded again, its first list carries the old addresses with their holders, so a delegation cannot take one. An account comes into force only through a line, so a binding by an inviter alone does not. The vault's own check on a re-anchor is still open |
| VA-14 | Design B | |
| VA-15 | Closed by this design | The sentence is turned round: events 5, 9, 10 and 12 are what the edge refuses, and everything else follows its ordinary rule. A stop or a suspension is accepted in every state (event 15). A new account enrols after `finished` |
| VA-16 | Closed as an attack, open as a nuisance | A needless rebuild no longer gives anybody an account. It still costs an outage. The alert should carry the two receipts that show the step backwards, and the tool should verify them |
| VA-17 | Design B | For facts that only the edge made, see section 9 |
| VA-18 | Closed by this design | Only the floor remains. "Published since the rebuild" is deleted |

---

## 6. Stored facts

**The address entry.** One field list, used in four places: the holder record on the edge, the
receipt entry, the daily list and the bundle.

`{addr_commit, salt, account_uuid, kind, assigned_by, address_serial, state, stop, may_send,
send_holder, allowlist_serial, allowlist_hash}`

- `kind` is `primary` or `alias`.
- `assigned_by` says who gave the address to its present holder: `owner` (an owner key or a
  delegation) or `holder` (the member's own claim). A move by an owner sets it to `owner`.
- `address_serial` counts `address` and `account` grants. `allowlist_serial` counts `allowlist`
  grants. Neither moves the other.
- `allowlist_hash` is the hash of the current `allowlist` grant, or empty.

| Fact | Used by | Where it is stored |
|---|---|---|
| `seal_epoch`, `edge_id` | Events 1, 2 | The owner-signed configuration, on the edge's volume |
| Roster in force | Events 1, 6 to 8 | Pin store (design B) |
| The rebuild epoch: the `seal_epoch` of the `seq` 1 list. The current epoch comes from the configuration | Events 11, 12 | Pin store |
| `seq` and hash of the last list accepted | Events 2, 6, 7 | Pin store |
| `finished` | Events 7 to 10; the answer for unlisted addresses | Pin store |
| Whether the vault has declared its suspensions sent, and the suspensions themselves | Events 15, 16 | Pin store. The declaration starts as "no" with the first list |
| For each account: `head_hash`, `recovery_hash`, `keybundle_floor`, held or live | Events 4 to 7 | Pin store |
| The pin chain of a live account | Event 13, releases | Pin store. For a held account no chain is stored that does not match |
| Device stops | ADR-018 check 1 | Pin store, from the line, then from stop frames |
| The address entry | Every routing and sending rule | Pin store, the holder record |
| Whether the entry's address text is known | The test below | Pin store: the index under the edge's lookup key |
| Domain entry `{domain, state, domain_serial, catchall_account, catchall_serial, ever_catchall}` | Resolution, claims under a catch-all | Pin store |
| `seal_epoch` in each grant and delegation | Events 11, 12 | A signed field of the grant and of the delegation |
| The member's newest receipt with entries, and the whole chain | The card | The member's app |
| The newest matched daily list with its receipt | The bundle | The owner client |
| A copy of each bundle | Comparison after the rebuild | The owner device |

**The test for an address whose text is missing.** The list holds commitments, not addresses. The
edge needs the text to build its index. The vault supplies it, and the commitment proves it. Until
then, for any address at `RCPT` or in a claim that the index does not know, the edge hashes that
address with the salt of each entry that has no text and compares. The work is bounded by the number
of entries: 5,000 aliases (B0.3) and one first address for each account.

**What makes the card complete.** A route change, a rotation or a reset is *done* when the app holds
a receipt that shows it. So the app asks for a receipt after each of these, not only once a day.
Before that it shows the change as pending. Without this rule an alias in use for some hours could
be missing from every receipt.

**What the edge cannot check.** That the owner really compared a card with the member. No stored
fact stands behind that. It is a rule for the tool and for people, and section 4 counts it as a
residual.

---

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| How long senders retry | About 5 days | ADR-002 Context |
| Daily receipt check | At least daily | ADR-001 point 4 |
| Warning on the age of the daily list | 48 hours | ADR-001 point 7. It stays a warning. No rule here depends on it |
| Snapshot issued no longer ago than | 36 hours | ADR-016 point 10, for authority to send and enrol |
| Aliases, deleted ones included | 5,000 | B0.3 |
| Senders in one allowlist | 64 | ADR-013 point 1 |
| Largest jump of a serial or version | 1,000 | ADR-013 point 1, ADR-002 point 7 |
| Threshold | 1 with one or two owners, 2 with three or more | ADR-014 point 2 |
| Operator notices | At most 4 a day | ADR-016 point 5 |

**Gone:** the 24 hours for a missing chain, the 7-day window, and the limit on the list's age.

**Numbers to set:**

- *The length of the code that owner and member compare.* Number to set. Longer is harder to forge
  and more tiresome to read aloud.
- *The age of the receipt in a card above which the tool asks for another device.* Number to set.
  Lower catches an old laptop sooner, and annoys a member who was away.
- *The largest bundle file the edge will parse* (INV-5). Number to set, from the size of a full list
  at 250 accounts and 5,000 aliases, with the chains. Too low blocks a large install. Too high costs
  memory.

---

## 8. What a rebuild costs people

**The owner, who is also the operator in a household:**

1. Set up the new host and read its key fingerprints (design B).
2. Copy the newest daily list from the owner's mail app to the owner device.
3. Ask every member for a card. Compare the code with each of them, in person or on a call.
4. Ask each delegated administrator what they created since the last daily list.
5. Read what the tool shows: accounts with no card, addresses that no receipt proves, conflicts. Set
   `finished` or leave it open.
6. Sign with the threshold of owner keys. Place the file on the edge and read its state back.
7. Later: a supplement for each member who was away. New delegations. New invites for any that were
   unused.
8. Change DNS for the new domain signing key (ADR-015 point 6).

**Each member:** open the app, save the card, hand it over, read the code to the owner. Afterwards,
look at the app's comparison of the new receipt with its last copy.

**What does not work meanwhile:** mail for a held account is deferred, and bounces after about 5
days. A held account cannot send. Nobody can make a new alias or account until `finished`. Mail to
an address nobody listed gets `451` instead of `550`, so mistyped addresses take days to come back.
Catch-all mail waits.

**When a mistake is found:** a held line is corrected with a supplement. A live line is corrected
only by a new seal epoch: steps 1 to 6 again, except that cards may be reused if nothing changed.

---

## 9. Open points and changes elsewhere

**What I could not make work as directed.**

- *Exact match alone* does not cover a stale list. Explained at the top. The nearest thing that
  works is the member's card. It costs an act by every member.
- *"The chain is relayed by the vault"* deadlocks when both hosts are lost and the backup is older
  than the chain (VB-08). The nearest thing: any carrier, because the hash decides.
- *"State from only two sources."* Three kinds of body besides chains come through the vault:
  allowlist grants, address texts, and KeyBundles with device lists. The first two are accepted only
  by a hash in the list. The last is accepted only under a live AIK and above the floor. None is
  taken on the vault's word. Suspensions are, as in normal running.
- *"One list per seal epoch."* A member who was away needs a line later, and a new epoch for each
  such
  member would put every live account back to *held*. The nearest thing is the supplement. It is
  bound to the list before it. It can never change a live account or an address of one, and after
  `finished` it can add nothing. A second *first* list is still refused and raises the notice. What
  remains: the bundle signer can give a held account a head at any later time. That is row 5 again.
- *`recovery_hash`* adds nothing once the head matches, because the chain names the key. It is kept
  as a check, and because the words-only path needs it.

**Open.**

1. *Facts that only the lost edge made:* `send_holder`, `assigned_by`, stops, and whether a domain
   ever had a catch-all. No member key signs them. If the lost epoch ended as *compromised*, its
   receipts prove nothing (VA-17). The tool must then show these facts for each address and have the
   owner confirm them. A chain still proves itself.
2. *The hash of an allowlist grant* lets the owner test a guess at whom a member allows, since the
   salt is in the entry. That touches INV-11. A random field in the grant body would end it. For the
   cryptographer.
3. *A second edge.* If an optional second MX survives, its store is better evidence than any list.
   Not designed. Each edge has its own bundle.
4. *A member who can never be asked* (no device, no words, or gone). The account stays held for
   good. An owner key can move its addresses, receive-only (H42).
5. *VA-25, suspensions.* Event 16 takes over its proposed rule. The frame that carries the
   declaration has no name yet (`spec/evp.md`). A dishonest vault can declare falsely, as it can
   lift
   a suspension at any time.
6. *An unlisted account and "the account no longer exists"* (ADR-019 point 7). While the install is
   *rebuilding* that is never a final failure.

**What this needs from design C (the restricted vault).**

- A restricted vault may send a rebuilding edge: pin chains, KeyBundles, device lists, allowlist
  grants and address texts. The edge judges each by the list, so this trusts the vault with nothing.
- A restored vault takes the rebuilt edge's store as "the edge's lists". A held account stays closed
  on the vault too.
- The lift names the `store_head` of the rebuilt store, and is signed only after a list was
  accepted.
- When both hosts were lost, every submission in the restored queue that is not final is "outcome
  unknown", not `restored`.

*What design C asks of this one,* read in its draft of 2026-12-28 and not yet built in: a line that
says an account has *ended*, so that a rebuild never brings it back; the owner client's record of
the
newest backup in the bundle; and a mark that a lift is outstanding. Each is one more field that the
owners sign. I see no conflict with the rules above, but none has been replayed here.

**Records that must change to match.**

| Record | Change |
|---|---|
| ADR-001 | Point 4: the entry fields; entries for the `send_holder` too; a receipt after each change. Point 7: replaced. `store_head` covers every field of section 6. Label `rebuild-confirm` retired |
| ADR-002 | Point 7: on a rebuilt edge the version held is the floor |
| ADR-003 | The label list; the AIK no longer signs a confirmation |
| ADR-008 | No change to a limit. `doctor` has no 7-day measurement after a rebuild and must say so |
| ADR-013 | Point 1: `seal_epoch` in each grant, a serial for each type. Point 5: the entry fields. Point 6: `seal_epoch` in a delegation, and it ends with the epoch. Points 7 and 9: replaced |
| ADR-015 | Point 6: refer to this design |
| ADR-016 | Point 3: a snapshot's grant older than the rebuild epoch is ignored and named in the acknowledgement, since the edge holds the entry. Point 10: "not in a rebuild" becomes "the account is live", and for enrolment "the install is finished". Point 11: the Rebuild column becomes the table of section 3 |
| ADR-014, ADR-017, ADR-018 | The sentences on what an owner key cannot do, and the residual on a false list, as in section 4 |
| ADR-019 | Point 7: open point 6 above |
| Rulings | X-16, X-20 and X-29 as listed in section 1 |
