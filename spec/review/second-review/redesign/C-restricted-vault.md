# Design C: the restricted vault

Status: third draft, revised after two independent attacks (`attack-C.md`, `attack-C-round-2.md`).
It was then brought in line with the revised designs A and B. Nothing here is accepted.
Date: 2026-12-28.

**The design in seven sentences.** A vault serves nobody after a start until the edge has shown it
nothing that it signed, stored or sent and does not remember. If the edge shows such a thing, or the
restore tool ran, the vault is *restricted*, and that is stored. While it is restricted the edge
hands over no mail, and the vault serves no member, relays nothing and takes no backup. The vault
reports its table once, and the edge defers the addresses on which the two disagree. The owner's
tool shows the differences, and the owner signs one *lift* over both tables and over a choice for
each difference. The edge applies the lift first and the vault second, and each refuses a lift that
leaves a difference out. The vault then passes the same start-up check as after any start, and only
then serves.

**Where the direction did not work as given.** Four places, explained in section 9:

- The owner cannot decide each pending submission. INV-11 forbids showing a member's submissions to
  an owner. They are settled by one rule, and the owner sees a count.
- The owner does not decide differences that a signature already settles, such as a newer device
  list. Letting an owner choose there would give an owner key powers that ADR-014 point 8 denies it.
- No evidence shows a rollback in which nothing signed, handed over or submitted was lost. The gap
  is made small, and what remains is stated.
- A stop, or a change of keys, that never reached the edge leaves no trace on either side.

**The first attack's findings.** "Closed" means closed in this text, on paper. "Departs" means that
the change is not the reviewer's own, and the section says why.

| Finding | State | Where, and by which rule |
|---|---|---|
| WC-01 | Closed | E1, E6: the handshake names the report, and the edge keeps the lift it applied over that report. V11 is added for the cases that this alone leaves stuck |
| WC-02 | Closed here in part. **Open** in other records: ADR-001, ADR-009, ADR-017 and `spec/crypto.md` | 3.6, "Getting back in"; requests 1 to 5 and the onboarding sentence in section 9. Request 2 is needed, not conditional. No second reset where the member knows the password that the backup holds |
| WC-03 | Closed | 3.1, inbound mail: ordinary rows until the report arrives |
| WC-04 | Closed for what the hand-over list still holds. **Open** where VB-12 is open | V3, V10. Departs: the newest entry of each account, not the newest of all. Row 4 says what stays silent, deleted mail that comes back included |
| WC-05 | Closed here. The record itself is design A's | 3.7; 3.4, rule for an ended account; section 5, VB-06 |
| WC-06 | Closed | 3.4, "The account frame", and design A, events 4 and 7. Departs: no new record is needed for `create empty`, and outside a lift nobody has to choose it |
| WC-07 | Closed | 3.4: label `inkfoldmail/v1/sig/restore-report`. Departs: the last one to arrive counts, not the newest by `issued` |
| WC-08 | Closed | 3.4: plain fields in the lift, and the table of who checks which |
| WC-09 | Closed | V8 leads to CHECKING. V9 is gone |
| WC-10 | Closed | V5: the edge checks the object itself, discards a faulty one, and the check runs again |
| WC-11 | Kept, cost stated. **For the CEO** | Section 9, last part, with the two additions of round 2 and one from the review of the pull request (YC-03) |
| WC-12 | Closed | 3.4, "The difference file". The comparison with the owner client's list moves to the vault host, since the tool no longer sees the reports. The tool checks each account id itself (XC-03) |
| WC-13 | Closed | 3.5, rule 2: one snapshot on its way at a time. Departs: no limit for each minute |
| WC-14 | Closed | 3.5, rule 3, and design A: the edge, the owner client and the bundle keep the whole manifest. No signed form changes |
| WC-15 | Closed | 3.1 and 3.4: an account that only the vault lacks keeps its mail. Row 12 |
| WC-16 | Closed | Section 9, "What this needs from design A". The account end and the backup manifest are in A now, and the mark for an outstanding lift is dropped. |
| WC-17 | Closed | Row 8; section 8, step 4 |
| WC-18 | Closed | 3.4, "The report" |
| WC-19 | Closed in part, the rest stated | V4 and the lift floor in 3.5, rule 6. Departs: the floor is stored, not taken from the vault's own highest number. Rows 17 and 18. A forced restriction ends only when the edge host chooses, or when the edge is rebuilt |
| WC-20 | Closed | E2, V3, V11, 3.2 last paragraph, 3.6, section 8 step 1. V6 is gone |

**The second attack's findings.**

| Finding | State | Where, and by which rule |
|---|---|---|
| XC-01 | Closed | 3.6, "A restriction in which nothing was lost"; V11; row 17. Goes further than the reviewer in one point: the edge report must be known too, not only what the handshake showed |
| XC-02 | Closed here. **Open** in ADR-009 and ADR-017 | Request 3, widened, with its two halves in order; row 10 of the table in 3.6 |
| XC-03 | Closed | 3.4, "What the tool checks itself"; section 8, steps 2 and 8. The cost of having no `end` is stated there |
| XC-04 | Closed | 3.5, rule 2. Goes further than the reviewer: after a refusal the next one waits for the daily time |
| XC-05 | Closed | 3.4, the table of checks; 3.5, rule 7. No new number |
| XC-06 | Closed | 3.3, "One report for each restriction"; 3.6, half-delivered lifts |
| XC-07 | Closed | 3.4, "The account frame" |
| XC-08 | Closed, except where a kept mailbox is marked, which is for the schema | 3.4, 3.6, section 6, section 7, VB-08 step 5, request 5 |

**The review of pull request 11 (Y), and the read that verified its fixes (Z).** Findings on design
A stand here only where this design changed for them.

| Finding | State | Where, and by which rule |
|---|---|---|
| YC-01 | **Not settled** | 3.6, step 2, "Getting back in" and row 11; request 5; design A, section 9, "Not settled: a reset with no vault in reach (step 4)" |
| YC-02 | Closed, with ZC-02 open | 3.4, "The account frame" |
| YC-03 | Closed | Section 9, "For the CEO", what the check costs |
| YA-04 | Closed | 3.4, the differences settled by rule and "The second witness"; the seam tests |
| YA-05 | Closed | 3.1, inbound mail |
| ZC-01 | **Open** | "Open after round 2", item 4 |
| ZC-02 | **Open** | "Open after round 2", item 5 |

---

## 1. Scope

**It replaces:**

- ADR-007 point 6, "How a restore uses it", "What it can do" and "After a lifted restore"; what the
  edge stores as the backup record; and point 8, whole, with the tests of both.
- ADR-016 point 8, last paragraph (the "four things" and the renewal); in point 10, the condition
  "the vault has not declared itself restricted"; in point 11, the bullet on a restricted vault.
- ADR-019 point 7, the two sentences on a restored vault, and the case "the account no longer
  exists" under "Fails for good".
- ADR-006 point 9, whole, and the code `restored`. ADR-018 point 6, "After a vault restore".
- ADR-017 point 8, "After a restore".
- ADR-001 point 6, last paragraph; ADR-003 point 4, last paragraph; ADR-009 point 2, the paragraph
  on a restored vault; ADR-013 point 8, last paragraph. Each repeats a rule replaced here.
- Rulings X-15 (points 1 to 5 and 7), X-25 (points 1, 2, 4 and 5), and the parts of X-16 point 5 and
  X-29 point 6 on a restored vault.

**It also changes seven things in ordinary running,** because a rollback happens there:

- a vault serves nobody after a start until it has compared notes with the edge (3.2). This adds to
  the start-up order of B3.2;
- the vault issues a snapshot after each change as well as once a day, and only while the link is up
  (3.5). This changes ADR-016 point 1;
- "no such account" is final only when the edge holds the account's end, signed by the owners (3.7);
- the vault keeps the id of each submission it has relayed, also after the member deletes the
  submission (3.5);
- the edge's word that it is HOLDING, or that it handed over something the vault lacks, restricts a
  serving vault (V10, V11);
- an offboarding is complete only after an owner has signed the account's end (3.7);
- the edge tells the vault when an account becomes live or is ended (3.4, the account frame).

**It keeps:** ADR-007 points 1 to 5 and 7 (the manifests, and the identity key sealed to the sheet);
rulings X-30 to X-32; X-15 points 6, 8 and 9; decision H38 (mail acknowledged after the backup is
lost, accepted for the pilot).

**It does not touch:** what the edge receives in an ordinary outage; what a rebuilt edge accepts
(design A); how owner files travel and when a roster is in force (design B); founding the install
again (ADR-014 point 7); primary mail (ADR-019 point 9). It assumes one edge.

## 2. Parties, and what each holds

| Party | Holds | Independent of the vault? |
|---|---|---|
| Vault | The identity key; its own state; a log of the snapshots and manifests it signed; the id of every delivery and submission; members' stored data. After a restore, all of it is old | No. This is the party in doubt |
| Edge | Its table: pin chains, grants or list entries, device lists, stops, suspensions, account ends. The newest snapshot and install manifest, both signed by the vault. The hand-over list. Submission ids and outcomes | Yes, as a store. The vault's signature on the snapshot and manifest is also proof that the edge did not make them up. Stops, suspensions, the hand-over list and submission ids are the edge's word |
| Owner's tool, on the owner device | The owner key, the roster chain, the configuration, and a copy of everything it signed, account ends included (design B) | Yes |
| Owner client (an owner's mail app) | The newest daily list that matched a receipt, that receipt, and the newest install manifest, whole (ADR-001 point 7, design A) | Yes. It passed through the vault, but the edge signed the receipt that covers it |
| Member's app | Its account's pin chain, newest KeyBundle, device list and receipt; the account's keys | Yes, for its own account only |
| Backup repository | Old copies of the vault. Anyone with its password can swap or remove them | It is what is being checked |
| Recovery sheet | The key that opens the identity backup; the owner recovery key | Yes |

The *independent trusted record* of demonstration 4 is what the edge holds: the two signed objects,
and the ids of what it handed over and accepted. What the owner client keeps is a second witness,
for the case where the edge is also old or lost.

**Words.** The *report* is the restored vault's table, signed by the vault. The *edge report* is the
edge's table and lists. *Differences* are computed from the two. The *difference file* is what the
owner's tool reads. A *decision* is the owner's choice for one difference. The *lift* is the
owner-signed statement that ends the state. An *account end* is the owner-signed record, defined in
design A, that an account is over. The *threshold* is the number of owner keys that the roster asks
for: one with one or two owners (ADR-014 point 2).

## 3. The state table

The vault has three states and the edge has two toward it. Design A's machine for a rebuilt edge
runs beside this one.

- **Vault CHECKING.** Every start begins here, and so does the time after a lift. It is not stored,
  because every start enters it.
- **Vault SERVING.** Ordinary running, a later outage of the edge included.
- **Vault RESTRICTED.** Stored. A restart in this state returns to it, not to CHECKING. The only way
  on is through CHECKING.
- **Edge NORMAL.** The vault may be linked or away.
- **Edge HOLDING.** Stored. The vault is restored, rolled back, or on a new host.

### 3.1 What happens in each state

| | Vault CHECKING | Vault SERVING | Vault RESTRICTED | Edge NORMAL | Edge HOLDING |
|---|---|---|---|---|---|
| Inbound mail | Defers any delivery | Ordinary rules | Defers any delivery. Acknowledges none, refuses none for good | ADR-016 point 11 | **No report yet:** every address keeps its ordinary row, as with the vault away. **With the report:** an address on which the tables agree keeps its row, and so does one whose account the report lacks (3.4). Any other that differs: `451`. On a rebuilt edge the owners' list counts as the snapshot in force, for reception only (design A, section 3): until the first snapshot of the epoch, and for at most 16 days from the moment the edge accepted the list. That snapshot does not shorten the time: the edge keeps the later of the two ends. An edge with neither answers `451` for all |
| The spool | Unchanged | Drains | Unchanged | Drains | Kept whole. The edge sends no delivery. The limits of ADR-019 point 3 go on applying |
| The snapshot | None issued | Issued as in section 3.5 | None. Only the report | Installed as ADR-016 point 3 | None is installed. The one in force, or the list that stands in for it, runs to its expiry, then `451` for all |
| New submissions | Accepts and relays none | Ordinary rules | Accepts and relays none | ADR-018 | Relays none: no authority for the install |
| Submissions the edge had accepted | Outcomes are not acknowledged | Ordinary rules | Outcomes are not acknowledged | Ordinary rules | It goes on trying them, keeps every id and outcome (X-31), and repeats it after the lift |
| Submissions in the vault's queue | Untouched | Ordinary rules | Untouched. Settled at the lift, or left as it is if nothing was lost (3.6) | Not known to it | Not known to it |
| The hand-over list | Read | Read | Read | Grows, and is trimmed at its age limit | Neither grows nor is trimmed |
| Member logins | None, for any device or account | Ordinary rules | None. No enrolment, link, recovery or invite either | Not involved | Not involved |
| Rosters, configurations, cancellations | By file, placed on the host (design B) | The same | The same. Never blocked | The same | The same. Never blocked |
| Stops, suspensions, grants from the vault | None sent | At once | None sent, except inside the report | Ordinary rules | None applied before the lift |
| Backups | None taken, none removed | Nightly, numbered as in 3.5 | None taken. **The vault removes no old backup either**, so a newer one does not expire while the owner looks for it | Keeps the newest manifest | Accepts no manifest. Keeps the one it has |

*Why the edge keeps receiving before the report.* It has learned nothing new at that point. It seals
to its own pins, and in HOLDING it hands nothing over. Deferring would protect nothing and would
break the 14 days of reception.

### 3.2 Events on the vault

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| V1 | Start | Any but RESTRICTED | Anyone who can start the host. The start needs a valid owner-signed configuration (INV-8) | CHECKING |
| V2 | The restore tool finishes | Not running | The operator. The tool writes the state before the first start. It also clears the roster, configuration and link keys that came with the backup, so the host is *blank* and is provisioned by file (design B). It can also be run on data that is already in place, for example after a rollback | RESTRICTED, cause `restored`, with the backup's number. An earlier report and lift are discarded, and a new report is made |
| V3 | **Nothing unknown.** At every handshake the edge shows: its snapshot and its newest manifest, by number and hash; for each account that has not ended, the newest delivery id on its hand-over list and the newest submission id it accepted; and its own state. The vault knows every one, and the edge is NORMAL | CHECKING | The edge, over the pinned link | SERVING. If the edge has no hand-over list, for example after a rebuild, it says so. The vault alerts the operator and goes on. A rebuilt edge shows the manifest that came in its bundle (design A) |
| V4 | **Own signature, not remembered.** The snapshot or the manifest is not in the vault's log, and its number is above the lift floor (3.5, rule 6). The vault asks for the whole object and verifies its own signature and `install_id` on it | CHECKING or SERVING | Only the vault's identity key can have made it. The edge cannot | RESTRICTED, cause `rolled back`. All sessions end at once. A report is made |
| V5 | **A faulty object.** The edge cannot produce the whole object, or the object fails its signature | CHECKING or SERVING | The edge checks the object itself, as it did when it installed it | The edge discards the object, writes that to its audit chain and alerts the operator. The check runs again without it. Without its snapshot the edge answers `451` for all until the next, which a serving vault issues at once. If the object passes at the edge and fails at the vault, or its number is at or below the lift floor, nothing is discarded and nothing is restricted: both alert. In the first case a vault in CHECKING still serves nobody, and the operator's way on is V2. In the second the object counts as known, and V3 can pass |
| V7 | A valid lift arrives, and the edge says that it has applied the same lift | RESTRICTED | The threshold of owner keys, checked as in 3.4 | Stays RESTRICTED while it applies the lift (3.6) |
| V8 | The last step of the lift is done | RESTRICTED | The vault's own stored progress | **CHECKING.** One transaction ends RESTRICTED and enters in the log what the lift accepted (3.6). In the honest case V3 then passes at once. After it the vault issues a new snapshot and takes a backup |
| V10 | **Something handed over or submitted, not remembered.** The edge shows a delivery id or a submission id that the vault lacks | CHECKING or SERVING | The edge's word, over the pinned link. That is enough, since this only withholds | As V4 |
| V11 | **The edge is HOLDING** and the vault did not know of it | CHECKING or SERVING | The edge's word, for the same reason | RESTRICTED, cause `edge holding`. If V4 or V10 applies as well, the cause is `rolled back`. A report is made, and a lift follows. No member is served meanwhile, but sessions are not ended here: 3.6 says when they are |

There is no other way out of RESTRICTED in the software. Root on the vault host can change the
stored row. What holds against that is the edge: it stays HOLDING until it has an owner-signed lift
(E4), and V11 then restricts the vault again.

*Why V10 looks at each account.* A delivery id lives in the account's own database and goes with it
when the account is deleted. If the edge showed one newest id for the whole install, deleting that
account would look like a rollback. So the edge shows one for each account, with the account id, and
none for an ended one. An entry for an account that the vault itself holds as `deleted` counts as
known. That row of `system.db` outlives the mailbox, and a vault put back to before the deletion
does not have it. So deleting an account never looks like a rollback, also before the end record is
in the contracts (3.7).

*Why V10 cannot be false.* The vault commits and syncs a delivery before it acknowledges it, and it
stores a submission before it relays it. The edge writes its entry later than that in both cases.

*Why V11 exists.* Two honest cases would otherwise leave a serving vault and an edge that holds for
good: the edge is lost after it applied a lift and before the vault finished it; and an owner
changes the vault's link keys without any restore. Both now end in an ordinary lift. In the second
it usually has no differences, and the vault then keeps its sessions and its queue (3.6).

*Two numbers are not used:* V6 and V9 of the first draft. An edge that is behind what the vault
remembers of it is not a vault problem. ADR-001 point 7 and design A deal with it, and a RESTRICTED
vault stays so meanwhile.

### 3.3 Events on the edge

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| E1 | The vault's handshake frame says that it is restricted, and names the hash of its report. The edge holds no applied lift over that report | NORMAL | The vault, over the pinned link. Its word is enough, since this only withholds | HOLDING |
| E2 | A configuration comes into force that lists other vault link keys than the one before it. (At first setup configuration 1 already lists them, so nothing changes.) One that names a vault after one that named none counts too. One that drops the vault does not: the vault is then simply away | NORMAL | The threshold of owner keys (design B, section 3.1) | HOLDING. **A restore on a new host cannot be hidden from the edge** |
| E2a | The same | HOLDING | The same | HOLDING. The report held is discarded, and the ordinary rows apply until the next one |
| E3 | The report arrives | HOLDING | The vault's signature, under the report's own label, and the pinned link | HOLDING. The edge stores it in place of an earlier one, computes the differences and defers those addresses |
| E4 | The vault says it is serving or checking | HOLDING | Not enough | HOLDING. The edge says so, and the vault meets V11 |
| E5 | A valid lift arrives | HOLDING | The threshold of owner keys, checked as in 3.4 | NORMAL. The lift, the hash of the report it lifted, the decisions and the new state go into the pin store in one durable write |
| E6 | The same lift again, or a handshake that names the report it lifted | NORMAL | Anyone; the vault | Stays NORMAL. Answered "applied", with the hash of the lift |
| E7 | A lift made for other tables, or any other lift while NORMAL | Any | Anyone | Refused, and written to the audit chain |

On entering HOLDING the edge sends the operator notice that ADR-016 point 5 already has for this.

**One report for each restriction.** The vault makes its report when it enters RESTRICTED, before
its next handshake, and stores it with the state. So the handshake of a restricted vault always
names one. While restricted, the vault's table does not change, so it sends the same report after
every restart. It makes another in three cases only: V2 runs again; the stored file is lost; or the
edge has answered "applied", and the vault holds that same lift and cannot use it, because it does
not have the edge report that the lift names. (The last happens to a vault put back to a moment
before that report arrived. A vault that is only waiting for the lift to be placed makes none.) The
new hash then puts the edge back in HOLDING, and the owner signs again. That costs a second lift and
strands nobody.

### 3.4 The two reports, the differences and the lift

**The report** is a record of its own, signed by the vault's identity key under
`inkfoldmail/v1/sig/restore-report`, by the rule of ADR-003 point 2:

`{install_id, cause, restored_backup_seq, restored_state_time, issued, count, sha256(body)}`

The body carries each address with its grant, each account's pin chain, KeyBundle, device list and
state, and all stops and suspensions. It has its own label because its fields are not a snapshot's
(ADR-003 point 2, "a distinct label per use"). It has no version and no expiry, and the edge never
installs it.

- *Which one counts.* The last one that arrived over the pinned link. The reviewer proposed the
  newest by `issued`. A restored host's clock is not proved, and a clock that was once ahead would
  block every later report. `issued` is for people to read.
- *For the cause `restored`,* the number is that of the backup, and the time is when it was made.
- *For `rolled back` and `edge holding`,* the number is that of the newest manifest in the vault's
  log, and the time is that of its newest log entry.

**The edge report** holds: the list behind `store_head`; the suspensions; the account ends; the
number and hash of the snapshot in force, or that there is none and the list stands in for it; the
newest install manifest; the hash and length of the hand-over list; the number of records handed
over since `restored_state_time`; the hash of the list of submission ids; and the vault report's
hash. The vault gets it over the link, with the signed objects and the two lists behind it, and
keeps it on the vault host. While HOLDING, the edge trims nothing from either list, so the hash does
not move while the owner reads.

The vault verifies every signed object it is sent. After an edge rebuild, address entries have no
grant behind them, and the owner-signed list proves them instead (design A). If one fails, the
command below offers no lift. The edge is then treated as faulty, and design A comes first.

**An address agrees** when both tables give it the same holder account, serial, state and stop flag,
and that account is live in both. An address that neither side holds agrees if the catch-all of its
domain agrees. Everything else differs. A newer pin, KeyBundle or device list on the edge does not
make an address differ, since the edge seals to its own pin.

*One kind of difference does not defer mail.* If the account is live on the edge and absent from the
report, the route is not in doubt. The edge holds the account's signed chain, and only the vault
forgot it. Its addresses keep their ordinary rows, and the mail stays in the spool until the lift.
Whatever the owner then chooses, that mail is safer accepted: `create empty` delivers it, and `end`
sends each sender a notice.

**The difference file.** A command on the vault host writes one file for the owner's tool. It holds:

- the hashes of the two reports, and the fields of the lift that the vault can fill in;
- each difference that the owner must decide, with the account's login or the address in words;
- for each account to decide, its account id and the head that the edge holds for it. The tool needs
  both to sign an `end`. The `serial` is one above the last end that the owner device signed for
  that account, or 1. If the head does not fit, the edge refuses and returns the one it holds
  (design A);
- the differences settled by rule, as a count for each kind;
- the closed accounts and the ended accounts, by name where the vault has one and by id otherwise;
- what the second witness found (below).

Apart from those heads, which are hashes, it holds no pin chain. It holds no device list,
commitment, salt, submission or delivery id. The two reports stay on the hosts. Both hosts compute
the differences again for themselves, so the owner's tool need not. A vault that shows the owner a
false file gets a lift that the edge refuses.

**Differences settled by rule.** The owner has no choice.

| Difference | Outcome at the lift |
|---|---|
| A signed object is newer on the edge: a chain link, grant, KeyBundle, device list or delegation | The vault adopts it |
| A signed object is newer on the vault: a change that never reached the edge | It stays on the vault as pending. After the lift the vault sends it, and the edge judges it as usual |
| A device stop on one side | It holds on both. Only an AIK-signed list of a higher version clears it (ADR-018 point 7) |
| An account end on the edge, the account alive on the vault | **The end is applied again.** The account has no login, no recovery and no address. Only what becomes of its stored mail is a choice (next table) |
| An account end on the vault only | It is signed, so it is sent after the lift like any pending change, and the mailbox stays until the edge has acknowledged it (3.7). **If its signers no longer meet the threshold of the roster in force, the edge refuses it, and the owners sign it again** with the next `serial` (design A, "The account end"). The tool names each such end before the lift |
| An account on the vault in state `invited`, with no pin on the edge | Removed. The owner makes a new invite |
| An account `active` on the vault, with no live pin on the edge | Kept, and closed until the edge has one |
| Submissions in the restored queue | Section 3.6 |

**Differences the owner decides.** Each needs exactly one value. The tool fills in none by itself.

| Difference | Values |
|---|---|
| The edge holds an account, live or held, that the vault lacks or shows as deleted, and the edge holds no end for it | `create empty`, with a login name; or `end`, which carries the account end of design A, signed for the head that the edge holds |
| An account suspended on one side only (`offboarding` counts as suspended) | `suspended` or `released` |
| An address stopped on one side only | `stopped` or `released` |
| The stored mail of an account that has an end on the edge and is alive on the vault | `keep as ciphertext` or `delete` |

*The last row* is the choice of B5.10, offboarding step 3. The tool names the account, shows `keep
as ciphertext` first and says that `delete` cannot be undone. The owner still has to choose. In both
cases the password record, the recovery identity and the wrap go, so nobody can log in or recover.

These choices are within what an owner or admin may already do (B5.10). None can admit a device,
replace a pin, revive an address its member killed, or set `may_send`. So the lift does not become a
second rebuild list. The two numbers and two counts that the first draft made the owner "accept" are
plain fields of the lift now. They are facts to read, not choices.

*A closed account.* If the vault holds an `active` account and the edge has no live pin for it, the
account stays **closed** on the vault after the lift. No device of it has a session, and nothing is
deleted. The tool names every closed account. If the owner's own list names one that the edge does
not know, the edge has lost state, and design A comes first.

*Recovery on a closed account.* A closed account may do one thing, which is to run recovery, for a
member who has the words and no device and needs a fresh app to make the card of design A. Design A
asks for this. The vault allows it only when it serves, only while the edge holds the account as
*held*, and only if its own chain ends in the head that the owner client's daily list names for the
account. The vault checks this at the lift, from the list that was placed on its host, and stores
the answer. Otherwise the words in the backup may be ones that the member has replaced, and an old
sheet would open the mailbox.

*That check is not enough alone.* A reset made after the list leaves the head as it was, and the
holder of the replaced sheet would get the wrap with no person having looked. So the vault hands out
the wrap of a closed account only when it also has the owners' signed approval for that one account.
Before they give it, the tool shows the date of the list and asks whether the member made a reset
since. Until the form of that approval is settled with A and B (section 9, "Seams with A and B"),
the vault hands out no wrap on this path. With both, the recovered app gets the wrap and the chain,
and no session, until the account is live. *Residual:* an owner who approves although the member did
make a reset, or who takes someone else for the member.

*The account frame.* A serving vault learns of accounts from the edge by one frame, whose name is
for `spec/evp.md`. The edge sends it when an account becomes live or is ended, and again at each
handshake until the vault has acknowledged it. It carries the account id, the state, the pin chain,
and the owners' signature that stands behind the account: the `account` grant with its delegation if
there is one, or design A's signed list. That list covers every account, so the edge sends it once,
as a file of its own with its own size limit, before the first frame that needs it. Each frame then
carries only its hash. The vault verifies them. Then:

- a closed account opens when the chain verifies, after steps 1, 2 and 6 of 3.6 were done for it
  with that chain. If the chain does not continue the vault's own, for example because a thief's
  rotation was cut out of it, the chain behind the owners' signature replaces the vault's, and the
  account counts as reset;
- an account that the vault lacks is created empty, with no choice to make. Its login is its account
  id until an owner or admin gives it a name by the ordinary call. Its role is member, and its quota
  and sending limit are the install's defaults. The same holds for `create empty` at a lift;
- an ended account is ended. For this state the frame carries the account end itself. If the edge
  was rebuilt since, it holds only the hash of that end, and design A's signed list, whose line has
  the hash, stands in its place. The vault verifies the one or the other and ends nothing on the
  edge's word alone. The mailbox then follows 3.7, step 4;
- a frame for an account that the vault holds as `deleted` is acknowledged and changes nothing,
  unless a lift chose `create empty` for that account.

So `create empty` outside a lift needs no new record. The reviewer proposed one. The signature that
made the account is already the proof, and creating an empty mailbox destroys nothing. An owner who
does not want the account signs its end. An account that design A still holds is not live, so
`create empty` for it waits for the same frame.

**The second witness.** The operator copies the owner client's newest matched daily list, with its
receipt, to the vault host. The command compares the edge report with that list. The owner's tool
verifies the owner client's manifest, compares its number with the edge's, and the ended accounts
with the ends it has signed itself. If the edge holds less than the list, or an older manifest than
the owner client, the tool refuses and says that the edge is old or lost. If an end is missing on
the edge, the owner places it there by file and runs the command again. If its signers no longer
meet the threshold of the roster in force, the owners sign it again first, because the edge would
refuse it. That repeats a decision already made, so the rule on an older backup below does not stop
it.

*The receipt beside the list.* The command verifies it before it uses the list, here and for
recovery on a closed account. It accepts only a seal key that stands in an owner-signed
configuration, as design A does. If the edge that signed it is lost, that is an earlier
configuration. The owner device has it, and the operator places it beside the list; the command
verifies it under the roster chain and uses it for nothing else. A list whose receipt does not verify
counts as no list.

**What the tool checks itself.** An `end` cannot be undone, so it does not rest on the vault host's
word. The owner's tool reads the same daily list and receipt, as the owner client wrote them to a
file (section 8, step 2), and never takes them from the vault host. It verifies the receipt itself, by
the same rule.

- *Each account id.* For each `end` and each `create empty` the tool looks for the account id and
  the head in that list, and shows whether they are there and under which name the list has them, if
  it has one. It refuses an `end` for an id that is not in the list, unless the owner confirms that
  id by hand. An account made since the list is such a case.
- *An older backup.* While `restored_backup_seq` is lower than the newest number known, **the tool
  offers no `end`.** The newest number known is the higher of the edge's manifest and the owner
  client's. Otherwise an `end` chosen under backup 38 would remove a mailbox that backup 41 has.
- *What this costs.* If the newer backup is never found, the owner has only `create empty` for an
  account that the vault lacks. After the lift they can end it in the ordinary way (3.7). The mail
  accepted for it has then drained into the mailbox, and its senders get no notice.

Neither host checks these two rules. They protect the owner from a false file and from a mistake,
and an owner key without the tool could sign the end in any case.

**The lift** is

`{install_id, sha256(vault report), sha256(edge report), restored_backup_seq, newest_backup_seq,
handed_over_count, unknown_count, decision_count, sha256(decisions), roster_serial, config_version,
issued}`

signed by the threshold of the roster in force under `inkfoldmail/v1/sig/restore-lift`, by the rule
of ADR-003 point 2. The first draft asked for one key. Design B asks for the threshold, because the
lift is the way out of HOLDING and can end an account (WB-05). In a household that is one key. The
decisions travel beside it. `store_head` is no longer a field, because it is inside the edge report.

**What is checked, and by whom.** A host refuses the lift if one of its checks fails.

| Field | Edge | Vault |
|---|---|---|
| Signers and `roster_serial` | They meet the threshold of the roster this host has in force, and that is the roster named. Another that is waiting changes nothing (design B) | The same |
| `config_version` | The configuration in force | The same |
| Both report hashes | The report it holds; its own table as it stands now | Its own stored report; the edge report it was sent |
| The decisions | It computes the differences again. Every one to be decided has exactly one permitted value, and there is no decision for anything else | The same |
| `restored_backup_seq` | The one in the report | The same |
| `newest_backup_seq` | Not lower than that of the manifest it holds. A rebuilt edge has one from its bundle. Not so high that the next backup, numbered one above it, would be refused by rule 7 of 3.5. If the edge holds none, neither bound can be checked there, and the tool says so | Not lower than `restored_backup_seq` |
| `handed_over_count` | The count in its own edge report | The count in the edge report it was sent |
| `unknown_count` | Not checked: the edge cannot know the vault's queue | Its own count of submissions that this lift makes "outcome unknown": those with no final outcome, or 0 if nothing was lost (3.6) |

So the rule "no lift with one undecided" does not rest on the owner's tool. If the table changed on
the edge since the owner looked, the hash check fails and the command runs again. Mail arriving and
submissions finishing are not in the edge report, so they do not disturb it.

**Single use.** Both hashes tie the lift to one restriction. After it, the edge's table and snapshot
number have moved on, and the old hashes match nothing.

### 3.5 Numbers and the log

1. The vault keeps a log of each snapshot and install manifest it has signed: kind, number and hash.
   It writes and syncs the entry **before** the signed object leaves the process. A crash in between
   leaves an entry the edge has never seen, which is harmless. So a healthy vault never meets V4.
2. The vault issues a snapshot once a day, as now. It also issues one when it enters SERVING, and
   after any stop, suspension, device change, account change or route change. **It signs one only
   while the link is up and the edge has acknowledged the last one.** Changes made meanwhile go into
   the next. After a break it first sends the unacknowledged one again. If that has expired, it
   signs the next. **A refusal is an answer:** the vault alerts and signs the next, once at its
   daily time and not at each change, so refusals cannot run the number ahead. No snapshot travels
   by file (design B). The edge acknowledges a repeat of the snapshot it holds. So the number is
   never far ahead of the edge's, however many changes a member makes while the edge is away. The
   reviewer proposed at most one a minute. One at a time needs no such number, and whether a pause
   is also wanted is a number to set (section 7).
3. The edge keeps the **whole** signed install manifest. ADR-007 has it keep the number, the hash
   and the signature. The signature covers every field of the manifest, so it cannot be verified
   from those three. Design A has the owner client and the rebuild bundle carry the whole manifest
   too, and the receipt its hash. The vault can then verify its own signature on it wherever it
   comes from. The reviewer's other choice, a smaller signed form, would change what is signed, and
   is not needed.
4. While RESTRICTED the vault takes no backup, so there is nothing to number.
5. After the lift, the next snapshot is numbered above the highest the edge holds. The next backup
   is numbered above `newest_backup_seq` and carries `restored_from`.
6. *The lift floor.* The lift stores on the vault the snapshot number of the edge report and
   `newest_backup_seq`. From then on an unknown object numbered at or below the floor is an alert
   (V5) and not a rollback. A real rollback past the lift, or past anything signed after it, shows a
   number above the floor that the rolled-back vault holds, or an id that it lacks (V10). The
   reviewer proposed the vault's own highest number as the limit. That can hide a real rollback: a
   vault put back while the edge is away goes on numbering its nightly backups, and could pass the
   number of the manifest that would betray it.
7. The edge refuses a snapshot or a manifest numbered more than 1,000 above the one it holds. The
   same limit exists for grants and KeyBundles (ADR-013 point 1, ADR-002). A vault that was once
   compromised then cannot use up a counter. This is new for these two numbers. An honest vault does
   not come near it: rule 2 keeps the snapshot number close, and backups are nightly. The edge holds
   `newest_backup_seq` in a lift to the same limit, counted for the backup that follows the lift. A
   mistyped number would otherwise raise the lift floor out of reach and have every later manifest
   refused.
8. *Submission ids.* The vault keeps the id of each submission it has put in a `Submit`, also after
   the member deletes the submission. V10 needs it. No id is removed for now, as ADR-019 point 6 has
   it for delivery ids.
9. An operator's `inkfoldmail-admin rollback` (B3.3) needs no rule of its own. If the failed version
   never reached SERVING, nothing was signed or taken in, and the vault serves. If it did, V4 or V10
   applies.

### 3.6 Applying the lift

The edge goes first, in one durable write (E5):

- `end` stores the account end and keeps the pin chain. The account's addresses answer `550`,
  because their holder has ended (design A, event 7). From then on a refusal that the account does
  not exist is final, and each sender gets a notice as ADR-019 point 8 says.
- `released` and `stopped`, `released` and `suspended` are set as decided.
- All other addresses return to their ordinary rows. Sending stays closed until the vault's next
  snapshot, because authority needs one issued in the last 36 hours (ADR-016 point 10) by a vault
  that serves.

The vault goes second. It stores the lift, then writes one `intent` row for each account (B5.5 has
the table), and works through them. Each step can be run twice with the same result. After a crash
it goes on from the rows, still RESTRICTED. For each account it:

1. adopts the newer signed objects, the stops and the decisions. An account with an end that the
   edge holds is closed for good here: its devices, sessions, password record, recovery identity,
   wrap and queue go, and its stored mail is deleted or kept as decided. The steps below are
   skipped;
2. builds the device index from the adopted device list, less the stopped devices. A list that the
   AIK at the head of the adopted chain did not sign counts as none (ADR-003 point 4). What this
   costs a member is not settled ("Open after round 2", item 4);
3. deletes every session, refresh token, open invite and open device link that came from the backup;
4. **settles the submission queue.** Every submission with no final outcome becomes "outcome
   unknown". This covers `held`, `queued` and `sending`, whether or not the edge knows the id. It is
   never sent again unless the member asks. When the edge later repeats a final `OutStatus`, that
   replaces "outcome unknown" (ADR-006 point 4). A submission id on the edge's list that the vault
   lacks is stored in the account's database, as "outcome unknown" until its outcome comes;
5. **stores what is missing.** Each delivery id on the hand-over list that the account lacks is
   stored in the account's database, marked *missing*, with its time. The member's list of lost mail
   is made from these. The id is then known, so V10 does not fire on it again;
6. if the adopted chain has a **reset** that the backup lacks, removes the restored recovery
   identity and sets the restored wrap of the account key *aside*. Both belong to words the member
   has replaced. "Getting back in" says what follows.

**A restriction in which nothing was lost.** For the cause `edge holding` the vault **skips steps 3
to 6**, but only if it knew everything that the edge showed, at the handshake and in the edge
report:

- the snapshot and the manifest are in its log. Being below the lift floor is not enough;
- it has every delivery id and submission id on the two lists;
- it has every signed object, account, stop and suspension that the edge has, and none is newer
  there.

Then its own state is not old. Sessions, invites and device links go on, and queued messages follow
the ordinary rules. Steps 1 and 2 still run. If one thing was unknown, or the cause is another, the
vault does **the full lift**. The vault works this out before the first `intent` row and stores the
answer with the lift, because steps 1 and 5 would change it after a crash. The difference file says
which of the two it will be. What the condition cannot see is an unseen rollback (section 4, row 4).
An edge that was rebuilt has no lists to show, so that residual is wider there.

When the last row is done, one transaction on `system.db` ends RESTRICTED and writes the raised
counters, the lift floor, and log entries for the snapshot and the manifest that the edge report
names. The edge goes on showing those two old objects until the new snapshot and the new backup
reach it. Without the entries, V4 would restrict the vault again. The vault is then CHECKING (V8),
and the edge must be within reach before it serves.

**Half-delivered lifts.**

| Situation | What happens |
|---|---|
| The edge has the lift and the vault does not | The edge stays NORMAL, also when the link drops or the vault restarts (E6). It offers deliveries, and the vault defers them. Nothing is lost. The operator places the lift on the vault |
| The vault has the lift and the edge does not | The vault waits (V7). The operator places the lift on the edge |
| Different lifts on the two hosts | The vault applies only the one the edge shows. The operator places that one on the vault |
| The edge refuses after the vault has stored it | The tables changed. The vault drops it when a newer one arrives |
| The edge is lost after it applied the lift | The rebuilt edge knows no lift, so E1 makes it HOLDING. If the vault had seen "applied", it finishes, and V11 restricts it again. Either way one more lift is needed |
| The vault is put back to a moment inside the lift | *With the edge report still there:* it is RESTRICTED under the same report. It takes the lift again, placed once more if it no longer has it, finishes the rows and is CHECKING. The edge shows a newer snapshot, manifest or id, and V4 or V10 applies. *Put back to before the edge report arrived:* the edge answers "applied", and the lift fails the vault's check of that report's hash. The vault makes a new report, E1 puts the edge in HOLDING, and one more lift is needed |

**Getting back in.** *(Not settled for a reset with no vault in reach, and for a device that is in
no adopted list: "Open after round 2", item 4.)* Most members log in as before. Two kinds cannot,
because the vault lost something that belongs to their present keys.

*An account whose keys were reset after the backup.* The password record is still there, and the
device that made the reset is in the adopted device list. So **no second reset is made.** That
device logs in with the password. The member enters the present words once. The device registers the
wrap and the recovery identity that belong to the reset the vault has just adopted. ADR-001 point 8
already allows that change "only when it is shown that link". Until then the account works on its
listed devices and has no recovery.

*The member may not have seen the present words yet.* Design A lets a device make a reset with no
vault in reach, but only when the vault is lost (its section 2, step 4). The member's card then
carries the device list under the new AIK, and a lift always follows. Steps 2 and 6 have then run
for the account before any device of it logs in, at the lift or, for an account closed at the lift,
with the account frame (3.4). The words that the reset replaced recover nothing, and a device that
is not in the list under the new AIK gets no session. The device that made the reset keeps the new
wrap, the recovery identity and the new words, and the member keeps the old sheet. In that case
nobody is asked to enter the words. When the vault serves after the lift, the device logs in and
registers the wrap and the recovery identity that it holds. The vault treats them like any other: it
takes them only for the reset link in its adopted chain, and only while no wrap is registered for
that link (request 5). It confirms when they are stored, and only then does the device show the
words. The vault cannot tell whether the member has seen them, and no rule here rests on it. *If the
device is lost before the words are shown,* it is row 4, and the old sheet opens nothing: the owner
ends the account.

*When the vault is not lost,* that reset waits: for a vault that is CHECKING until it serves, and
for one that is RESTRICTED and not lost until the lift. After that lift the account is closed, and
how its member then makes the reset is not settled ("Open after round 2", item 4).

*One exception: the member does not know the password that the backup holds,* for example because it
was changed with the reset. Recovery would replace it, but step 6 removed the recovery identity, and
registering the present one needs a login. For this member only, the call of request 3 is open. It
costs a second reset.

*An account created empty.* The edge's pin chain and AIK-signed device list are enough for the vault
to know the account and its devices (ADR-003 point 4). It has no password record, no recovery
identity and no wrap. **It is closed until its member has set all three, and takes no login at all
before that.** Mail drains into it meanwhile. The way to set them is request 3.

*What the wrap set aside is for.* If a reset replaces the account key, the restored wrap may hold
the last copy of the key that opens the mail in the backup. Deleting it, as the first draft did,
could not be undone. So the vault gives it to nobody except a logged-in, listed device of that
account, and deletes it when that device has registered the present wrap and says that it can open
the old mail. The holder of an old, copied sheet still gets nothing: the recovery identity is gone,
so the recovery endpoints refuse them (ADR-009 points 2 and 9), and they have no listed device. If
no device ever says so, the wrap **stays**. It has no age limit, since it may be the last key to
mail that is still stored. It goes with the account.

**Which key a member must still hold.** *Old reading keys* open the mail stored before the reset.
*Present reading keys* open what was sealed since, the mail in the spool included. In the terms of
the spec, reading keys are the OpenPGP secret key with its subkeys (B6.4) and the MEK, both wrapped
by the ARK (B6.1). No record says in so many words whether a reset replaces them (request 1). The
records lean to "replaces": ADR-002 point 6 says that revoking a stolen device must "end with new
account keys", and speaks of "re-wrapping what was sealed to the old ones". So the first case below
is the expected one:

- *If a reset replaces them,* a device must still hold the earlier OpenPGP secret key and the
  earlier MEK, or the earlier ARK that wraps them, to open mail stored before the reset. Without
  them that mail is unreadable.
- *If a reset keeps them,* old and present are the same keys, and every listed device holds them.
  Rows 1 and 2 are then one row, and nothing in the backup is lost to that member.

Every row that ends in a login needs a listed device, except row 6, which is a recovery. It also needs
the password that the backup holds, except rows 6, 7 and 10, where a new one is set.

| # | Case | The member still has | Outcome | Not readable, for good |
|---|---|---|---|---|
| 1 | Reset after the backup | A listed device with old and present reading keys; the present words | Logs in, registers wrap and recovery identity, reads everything restored | Nothing beyond what the restore lost |
| 2 | The same | A listed device with the present reading keys only; the present words | As row 1, but restored mail stays closed. The wrap set aside opens it only if the member kept the old sheet | All mail stored before the reset, without the old sheet |
| 3 | The same | A listed device; no words | The device works. No recovery and no further device by recovery, as decision H34 has it for lost words | As row 1 or 2, by the keys on the device |
| 4 | The same | The words; no device | No way in: the vault has no wrap that the present words open | All of it. The owner ends the account |
| 5 | Keys not reset, but a newer KeyBundle than the backup has | A device with the newer private keys | Logs in. The device must hand the vault its wrapped copy again (request 4) | Nothing |
| 6 | The same | The words; no device | Recovers, and reads what the older keys open | Mail sealed to the newer keys |
| 7 | Account made after the backup | A listed device; the words | Closed until request 3 is met. Then as row 1 | Nothing beyond what the restore lost |
| 8 | The same | A listed device; no words | **No way in. A real loss** | The spooled mail |
| 9 | The same | The words; no device | No way in, as row 4 | The spooled mail |
| 10 | Reset after the backup | A listed device; the present words, or the device that still holds them unseen; not the password that the backup holds | Closed until request 3 is met. Then the member sets a new password at the cost of a second reset, and links the other devices again | As row 1 or 2, by the keys on the device |
| 11 | Reset made with no vault in reach, while the vault was lost (design A, section 2, step 4). Not settled: "Open after round 2", item 4 | The device that made it, in the device list under the new AIK, which holds the new wrap and the words that the member has not seen | After the lift it logs in and registers the wrap and the recovery identity. Then it shows the words, and the member writes them down | As row 1 or 2, by the keys on the device |

Whether a device keeps the old reading keys after a reset is written nowhere. Rows 1 and 2 turn on
it, and request 2 asks for it. Rows 4, 8 and 9 stay losses. For rows 8 and 9 the tool asks the
owner, at each `create empty`, whether the member has both a device and the words. If not, `end` is
the better choice: each sender of the spooled mail then gets a notice, where `create empty` would
put that mail in a box that nobody can open. The tool offers `end` only when the newest known backup
is the one restored (3.4).

### 3.7 "The account no longer exists"

**The rule.** The edge treats that refusal as final only if it holds the account's end, or holds
neither a pin nor a line for the account. While the install is *rebuilding* (design A) it is final
only with an end. In every other case it is a deferral and an alert.

**The way there in ordinary running.** The end is the owner-signed record that design A defines,
`{install_id, account_uuid, chain_head, serial}`, signed by the threshold. `Account/offboard` goes
in this order:

1. The vault revokes the devices, suspends the account and stops its addresses. An admin may do
   this. The account is `offboarding`.
2. The owners sign the end on an owner device. If an admin started the offboarding, it waits here
   for an owner. The mailbox is kept, and mail that was already in the spool is delivered to it.
3. The vault sends the end to the edge, as it sends an owner-signed grant, and the edge acknowledges
   it.
4. Only then does the vault delete the mailbox and set `deleted`. From here a refusal is final, and
   senders of spooled mail get their notice.

So no account that the vault has deleted is without an end on the edge, and no mail waits for a
deleted account. The cost is that an admin who is not an owner cannot finish a deletion alone.

*Until the end record is in the contracts,* ADR-019 point 7 stays as it is in ordinary running, and
the rule above applies only while the edge is HOLDING or rebuilding. Otherwise mail for every
offboarded account would wait for ever. The cost of that interim: a vault that was rolled back
unseen (row 4) could make a false refusal final.

## 4. Failures and attackers

| # | Case | Lost or exposed | What people see | Stopped by, or residual |
|---|---|---|---|---|
| 1 | Wrong backup restored, noticed before the lift | Nothing | The tool names both numbers | No delivery was taken and no backup removed by the vault. Restore again: V2 makes a new report, and E2a discards the old one |
| 2 | Wrong backup, noticed after the lift | Mail taken since the lift, if a newer backup is then restored | The owner had signed a lift with both numbers in it | **Residual** (H38) |
| 3 | Rollback without the tool, past a signed snapshot or manifest, a delivery or a submission | What changed since, as in any restore | "Restricted: rolled back". No member can log in. The lift then lists the missing mail for each member | V4, V10 |
| 3a | Rollback to a time before an edge re-key or a roster change | As row 3 | The vault stays in CHECKING, with an alert | It cannot verify the edge. The operator's step is in VB-04 |
| 4 | Rollback that passes none of these, or whose traces the edge has lost | See "What is still silent" below | Nothing | **Residual** |
| 5 | A running machine put back while the edge is out of reach | Members are served from the old state until the link returns | Then row 3, since V3 is asked at every handshake | **Residual.** A restart instead of a live revert meets CHECKING |
| 6 | Rollback of a restricted vault to a time before, inside or after the restriction | Nothing | Restricted again | V11, V4 or V10; 3.6, last row of the half-delivered lifts |
| 7 | The old vault host comes back after a restore on a new host | Nothing | It stays in CHECKING | The configuration no longer lists its link keys (INV-9) |
| 8 | Restore while a roster waits out its 72 hours | Nothing, if a key of the roster in force can sign: the lift goes ahead. If none can, the time until the new one is in force | "A roster is waiting" and "restricted" | 3.4, first check. The two hosts must have the same roster in force, or no lift passes on both. So the vault is provisioned after the edge reports no roster waiting, or with the roster that the edge will have in force, marked in force. In the second case the lift waits for the edge. If that roster changes between signing and placing, the lift is signed again |
| 9 | Owner key lost with the vault | 72 hours, counted at the edge | As row 8. The edge receives as in an outage meanwhile. Members' apps can send as soon as the vault serves, because the configuration they hold still lists the unchanged edge (section 9, design B) | The sheet signs a roster, and it is placed on the edge by file. Section 5, VB-05 |
| 10 | Owner key and sheet both lost | The install's root, and the identity key | No lift is possible | Found the install again (ADR-014 point 7) |
| 11 | Edge lost during the restore | The spool, the hand-over list, outcomes | The command finds no edge | Design A first. The old edge report is void. The new edge takes mail again for each live account from the moment it accepts the owners' list, with the vault still restricted. **It hands nothing over and nobody can send until the lift.** Mail sent between the loss and that moment bounces after about 5 days. Section 5, VB-08 |
| 12 | Long restriction | *Addresses that differ:* a lift later than about 5 days after the report bounces their mail. *All addresses:* reception ends when the snapshot expires, 16 days after its issue, or on a rebuilt edge 16 days after it accepted the list. Then senders retry for about 5 days | "A horizon is short", then "expired" | **Residual, chosen.** The clock is not reset by the vault's return. For the 14 days a restricted vault counts as away (section 9, choice 2) |
| 13 | Compromised vault claims a restore, or sends new reports so that no lift ever fits | Mail for addresses it makes differ is deferred. All sending stops. It could already do both | The edge's own notice. The owner sees odd differences | Residual: denial. It reaches no key and no mail |
| 14 | Compromised vault leaves an account out of its report | The owner may choose `end`, and that account's mail bounces | The tool shows that the edge and the owner's own list both hold the account | **Residual:** an owner's mistake. The tool warns at each `end`. The comparison runs on the vault host, so a compromised vault can also leave the warning out. So the tool looks up the id in the daily list itself and shows that it is a listed account, with its name if the list has one (3.4). The owner can still choose wrongly |
| 15 | Compromised vault hides a restore on a new host | Nothing | HOLDING, and the notice | E2: the link keys changed |
| 16 | Compromised vault hides a rollback on the same host | What a compromised vault can do in any case. The edge keeps its newer table | Members' apps warn at their next receipt check | **Residual** of ADR-013 |
| 17 | Compromised edge host restricts the vault | Members are locked out, and an owner must sign, each time it does so. **The same edge host must also apply that lift (E5), and can decline. So a forced restriction ends only when it chooses, or when the edge is rebuilt.** If it only says that it is HOLDING, sessions and queued mail survive (3.6). If it also shows something the vault does not know, members log in again and every queued message becomes "outcome unknown". It needs no forgery. It can name an id the vault never had, say that it is HOLDING, or show a genuine snapshot that it kept from before the restore and did not show at the lift | "Restricted", and a difference file with odd counts or none | **Residual:** denial. An edge host can already stop all mail and, in public mode, all access. The lift floor takes away the objects that it showed, or that are older |
| 18 | Compromised edge host hides a rollback | As row 4, without its limits | The owner client warns that its manifest is newer than the receipt's, unless the edge shows clients the true record and only the vault the old one | **Residual.** Needs a rollback and the edge host together |
| 19 | Compromised edge gives a false table during a restore | A stop or suspension can be hidden or made up. Signed objects cannot be forged | The command compares with the owner's own list. It runs on the vault host, so this helps only while the vault is honest. The tool's own check of each account id does not depend on the vault | The second witness, for all but suspensions, which are not in that list. The rest is the live edge compromise the spec accepts |
| 20 | Someone with only the repository password starts a copy | Nothing from the edge | Nothing | It has no identity key (ADR-007 point 7), no listed link keys and no configuration |
| 21 | Stolen owner keys and a copied backup | Without the sheet: no mail. With a login on the edge, a configuration that lists another vault cuts off the true one and puts the edge in HOLDING. It needs the threshold, as the way out does | A new configuration, and the notice | The identity key needs the sheet. With both, the install is taken; that is ADR-014's residual |
| 22 | An old lift is replayed | Nothing | An audit entry on the edge | Both hashes, and E7 |
| 23 | Revoked device after the restore | Nothing | It gets no session, before or after the lift | No logins while restricted; step 2 of 3.6 |
| 24 | Holder of a replaced recovery sheet after the restore | Nothing | Nothing | Step 6 of 3.6 |
| 25 | Password changed after the backup | The old password logs in again. It still needs a registered device key, and opens no mail by itself (ADR-017 point 2) | Members are told to change it again | **Residual** |
| 26 | Vault was compromised, so its identity key is known | Every record it signs is worthless as proof | Whatever led to the finding | Outside this design. A restore does not cure it |
| 27 | A member who re-keyed, or whose account was made, after the backup | By the table in 3.6 | The app says which mail it cannot open | **Residual** for rows 2, 4, 6, 8 and 9 of that table |
| 28 | The edge is away when the vault restarts | Nobody can read mail, old mail included, until the edge is back | "The server is waiting for its edge" | **Chosen.** Section 9, the question for the CEO |

**What is still silent.** After a rollback without the tool, nobody is told of the following:

- *Changes that only the vault knew:* a held message that was cancelled since the last snapshot, and
  may then go out; drafts, folders and read marks; a changed password. Mail that a member deleted
  comes back.
- *A stop, suspension, device or route change* that had not reached the edge in a snapshot or frame.
- *Mail handed over, when the edge's list no longer shows it.* The home of that list and its moment
  of writing are open (VB-12). If it is on the spool filesystem and that is lost or put back too
  (VB-21), if a crash falls between the handing over and the list entry, or if the edge was rebuilt,
  the edge has nothing to show. Accepted mail is then lost and nobody is told. **WC-04 is closed
  only as far as VB-12 is.** The smallest fix that VB-12 proposes, one synced write for the
  departure and the entry, removes the crash case.

## 5. The findings, replayed

### Demonstration 4, with a stolen phone

1. Sunday: backup. Monday: the member revokes a stolen phone. The client makes a reset, with new
   keys and new words. Mail arrives and is handed over.
2. Tuesday: the vault is restored from Sunday. RESTRICTED (V2). The edge is HOLDING (E1 or E2) and
   goes on receiving.
3. The report arrives. The member's addresses agree, since a newer pin does not make them differ.
   Mail for them is accepted into the spool.
4. The owner reads the counts and signs. The edge applies the lift and is NORMAL. The link drops,
   and the vault restarts. Its handshake names the same report. **The edge stays NORMAL** (E6).
5. The lift is placed on the vault. The vault adopts the reset and the device list. The phone has no
   session. The old recovery identity is removed, and the old wrap is set aside.
6. V8, CHECKING. The edge shows Monday's newest delivery id. Step 5 of 3.6 stored it as missing. V3:
   SERVING.
7. The member logs in on the laptop with the password that the backup holds (if they no longer know
   it: row 10 of the table in 3.6), enters Monday's words and registers the new wrap. Mail from
   before Sunday opens if the laptop kept the old reading keys (request 2). Monday's mail is on the
   list of missing mail.

### VB-03: mail acknowledged before the backup is confirmed

1. The disk fails. The edge spools six days of mail.
2. The operator restores backup 38. The vault is RESTRICTED (V2), and the edge is HOLDING (E2).
3. The edge sends no delivery, and the vault would defer one. **Stops here.** The spool is whole.
4. The tool shows "backup 38, newest known 41".
5. The operator finds 41. The vault has removed nothing. They restore it. The new link keys need a
   new configuration. The first host is no longer listed, and its report is discarded (E2a).
6. The new report arrives (E3). The owner signs. Six days of mail drain into backup 41.
7. The vault restarts before its first new backup. The edge still shows manifest 41. The lift put it
   in the log, so V3 applies and the vault serves.

No backup was taken while restricted, so no number was used twice.

### VB-04: a rollback without the tool

1. Monday: a phone is revoked. The vault sends the stop, then issues snapshot *n* (3.5, rule 2). A
   held message is cancelled.
2. Tuesday: the volume is put back to Sunday and the vault starts. It is in CHECKING. The phone gets
   no session.
3. The edge shows snapshot *n*. It is not in the vault's log. The vault verifies its own signature.
   **Stops here** (V4). RESTRICTED is stored and survives a restart.
4. The cancelled message is in the restored queue. At the lift it becomes "outcome unknown". It is
   never relayed.
5. After the lift the snapshot number is above the edge's, so no snapshot is refused.
6. Monday's new account is a difference to decide.

*If only mail was handed over after the last snapshot:* forty messages between nine in the morning
and nine at night, and the volume is put back to eight. The snapshot and the manifest are in the
log. The edge also shows its newest delivery ids. The vault lacks them. **Stops here** (V10). After
the lift each member sees their own missing messages, by hour.

*If only a cancellation fell after the last snapshot,* the rollback is not seen. That is row 4.

*If the edge was re-keyed, or the roster changed, after the point of the rollback,* the vault holds
an old configuration and an old roster. It cannot verify the edge, so it stays in CHECKING. It
serves nobody and alerts, but V4 cannot fire. The operator places the newest roster chain and
configuration on it by file. If the chain has a delayed roster that the vault no longer remembers,
the vault would count its 72 hours again. The operator then runs the restore tool on the data in
place (V2). The host becomes blank, is told the roster in force, and makes new link keys. This needs
no proof, because it only makes the vault stricter. From there it is VB-09, step 2.

### VB-05: the roster that could not reach the edge

1. The vault and the only owner key are gone. The sheet remains.
2. *If they were stolen, not lost,* the operator first blocks the vault's link on the edge host and
   changes the logins. Until the new roster is in force, the thief holds a key that the edge still
   accepts, and link keys that it still pins. Design B says what that allows.
3. The owner makes a new owner key. The sheet signs a new roster. It is placed on the edge by file,
   and the edge starts the 72 hours (design B).
4. The edge is still NORMAL, with the vault away. It receives as in any outage.
5. The owner's tool opens the identity backup with the sheet. The operator brings the identity key
   to the new host. The vault is RESTRICTED and has no link yet.
6. The new vault host is provisioned with the new roster marked in force. After 72 hours the edge
   reports that it has it in force too. Only then the new key signs a configuration that lists the
   new vault's link keys. It is placed on both. **The deadlock ends here:** nothing waited for the
   vault to carry anything.
7. The edge is HOLDING (E2) and goes on receiving. The link comes up. Report, decisions, lift.

If a thief holds the sheet too, an owner key can cancel. If a thief with the owner key cancels the
new roster, or no owner key is left to cancel a thief's, ADR-014 point 7 applies.

### VB-06: the account made after the backup, and the account deleted after it

1. Backup at night. A member is enrolled in the morning and mail arrives.
2. The vault is restored. The edge holds a live pin for the account, and the report has no such
   account. New mail for it is accepted and spooled. Nothing is handed over.
3. The tool shows the account. The owner chooses `create empty`. A lift without that choice is
   refused by both hosts.
4. The vault makes the account from the chain and the device list. The spool drains into it. **No
   refusal happens.** The account is closed: it has no password record and takes no login. The
   member, with a listed device and the words, sets a new password, wrap and recovery identity by
   the call of request 3, and reads the mail.
5. *If that member has a device and no words,* nothing lets them in. The mail that was accepted for
   them is lost. The senders know if the owner chose `end`. They do not know if the owner chose
   `create empty`. The tool asks before the choice (3.6), and offers `end` only when no newer backup
   is known (3.4).
6. If the vault still said "no such account", the edge would defer and alert (3.7).

*The account that the edge does not know.* The edge was rebuilt last month, and the list left member
D out. The vault is restored from an older backup that has D's account. The edge has no pin for D.
At the lift D is closed: no login, and the stored mail is kept. D needs a line, and in design A that
means a new rebuild epoch. When D's chain matches the line, the account is live, the edge sends the
account frame, and the vault opens the account. The lift does not wait for any of this.

*The deleted account.* Night: backup. Morning: a member is offboarded, an owner signs the end, the
edge acknowledges it, and the vault deletes the mailbox. The vault is restored. The restored copy
has the mailbox, its wrap and its recovery identity. The edge holds the end. At the lift the end is
applied again: login, recovery identity and wrap go, and the owner chooses whether the stored mail
is deleted or kept as ciphertext. While the vault was restricted, nobody could recover it. **Stops
here.** If the edge was rebuilt meanwhile, its list carries the end. If the end was signed and never
reached the edge, the owner's tool still has it and says so before the lift (3.4, second witness).

### VB-08: the vault and the edge both lost

One order, edge first:

1. The owner settles the roster. No host is left that remembers the old one, so nothing waits here,
   even if the sheet had to sign (design B). Members' apps still wait.
2. The edge is rebuilt by design A, from the owner's bundle and the members' cards. It needs nothing
   from the vault. Its table is now the owners' list.
3. The backup is restored, and the identity key is handed over. One configuration lists the edge's
   three keys and the vault's two. It is placed on the edge with the list, then on the vault. **If
   the vault is not ready, the list does not wait for it:** the edge gets it with a configuration that
   names no vault, and a later one, signed by the threshold, adds the vault (design B). The vault's
   handshake names its report, and the new edge has no lift over it: HOLDING (E1).
4. The vault reports. The edge may take from the report any body whose hash its list names, as from
   any other carrier (design A). It verifies and stores that body in its pin store. The report file
   itself is never read for pins. **The deadlock ends here:** the report is the replay, and a
   restricted vault may send it.
5. The new edge holds the install manifest from its bundle, so `newest_backup_seq` is checked as in
   any restore. The second witness can find nothing here: the edge was built from the same daily
   list that it is compared with. The owner decides and signs. The lift does not wait for accounts
   that design A still holds. Each of those that the vault lacks is decided now, and `create empty`
   takes effect when the account becomes live.
6. The new edge has taken mail for each live account since it accepted the list,
   because the list stands in for the snapshot (design A, section 3). It spools that mail. Since
   step 4 it defers the addresses on which the two tables differ. The vault now applies the lift,
   checks, serves and issues a snapshot. **Only now is the spool handed over, and only now can
   anyone send.** If the first snapshot does not come within 16 days of the list, reception stops
   until it does. A member whose account became live can connect. A member whose account is still
   held cannot, and only a card handed to the owner helps there.

*If a member is found later* who was in no list and whose account the vault lacks too: a new rebuild
of design A has a line for her. Her chain matches and she is live. The account frame creates her
account on the serving vault, and mail that arrives from then on reaches it. Mail sent to her before
that was answered `451` or `550` and never accepted. The cost is a whole rebuild: every account is
held again until its card is in the new list.

*Lost, and stated plainly:*

- mail that senders gave up on, if the time from the loss of the edge to the moment the new edge
  accepts the list is longer than about 5 days. For an account that is still held it runs until the
  account is live, and for an address that differs it runs from the report to the lift;
- all mail that the edge had accepted and not handed over. It cannot be listed;
- all mail handed over since the backup. Without the hand-over list it cannot be listed either;
- any stop, suspension or device stop made after both the backup and the owner's last daily list and
  receipts. These come back as they were. The owner must make them again from memory;
- every outcome of a submission. All that were not final are "outcome unknown", for good;
- an account made after the backup whose member brings no card. It must be made again.

### VB-09: how a restored vault reaches the edge

1. The vault's link keys are not in the backup. The new host makes its own.
2. The owner reads their public halves from the host itself, as for the edge (ADR-014 point 5). The
   identity key, the roster chain and the newest configuration are brought to the host (design B).
3. The owner signs a configuration that lists them, and it is placed on both hosts. Both ends are
   pinned, and INV-9 holds. The vault pins a re-keyed edge from the same file. **The missing step is
   written.**
4. If the new vault then fails to link, because of a wrong key, a closed port or a second attempt at
   the restore, the edge is HOLDING with no report. It goes on receiving on its valid snapshot. The
   14 days hold.
5. A thief with the repository password has none of this (row 20).
6. No device calls a restricted vault. The owner's tool works through signed files placed on the
   hosts. INV-4 then needs no exception, on the reading that design B asks to have confirmed.

### VB-10: the edge never sees the vault's table

The report is that table. "Agree" and "differ" are defined in 3.4, and the edge does the comparing.
The vault cannot choose what is deferred except by changing its own table, which only adds deferrals
(row 13). The hand-over list goes to the vault with the edge report, and after the lift the vault
tells each member which of theirs are missing, by hour. Both of the reviewer's engineers now build
the same thing.

### VB-11: nothing is said about the time after the lift

1. An account is suspended after the backup. The vault is restored.
2. The tool shows the difference. The owner chooses `suspended`.
3. Both hosts store it. After the lift the vault's own state says suspended. **Stops here.** The
   same holds for a stop, so no daily notice about an omitted stop follows.
4. The decisions are kept with the lift on both hosts, so there is a record of what was chosen.

Tests after the lift: the revoked device has no session; the stopped address is stopped on both
sides; the suspended account cannot send; an old sheet cannot recover; an ended account stays ended;
a second lift is refused; the vault restarts at once and serves; the link drops between the two
halves of the lift and the edge stays NORMAL.

Tests added after the second attack:

- *Nothing was lost.* The vault's link keys are changed on a healthy vault with a queued message, an
  open invite and a session. After the lift the message is sent, and the invite and the session
  work.
- *Something was lost.* The same, but the vault lacks one older id on the hand-over list while it knows
  the newest, or the edge has one newer device list. The cause is still `edge holding`. After the lift there is no session and no invite, and the message is "outcome
  unknown". A crash after the first `intent` row does not change which of the two is done.
- *Negative, a false file.* The difference file names an account id that is not in the daily list.
  The tool refuses its `end` until the owner confirms the id by hand.
- *Negative, an older backup.* Backup 38 is restored and 41 is known. The tool offers no `end` for
  any account. With 41 restored it does.
- *A forgotten password.* A member with a reset after the backup, a listed device and the present
  words, but not the old password, gets in by request 3. The second half is refused before the edge
  has acknowledged the link. The same call without the words, or from a stopped device, is refused.
- The edge refuses a snapshot; the vault alerts, and the next one is signed at the daily time.
- A lift whose `newest_backup_seq` would make the next backup break rule 7 is refused by the edge.
- The vault is put back to before the edge report arrived, and the lift is placed: it makes a new
  report, and the edge is HOLDING. A vault that only waits for its lift makes none.
- A frame for a `deleted` account changes nothing.
- A closed account whose head matches the list, with no approval from the owners, gets no wrap.
- An ended account that is kept as ciphertext can neither log in nor recover.

Tests for the seams with A and B:

- A rebuilt edge that is HOLDING, with a list and no snapshot, receives for a live account, before
  the report and after it where the tables agree. It relays no submission. When the 16 days are over
  it answers `451` for all.
- A device that holds a wrap from a reset made with no vault in reach, and that is in the adopted
  device list, registers it after the lift, and shows the words only after the vault has confirmed.
  A different wrap for the same link is then refused.
- The same reset, made because a device was copied. That device is in the vault's old index and not
  in the list under the new AIK. After the lift it gets no session and registers nothing.
- An end on the vault whose signers no longer meet the threshold of the roster in force is refused
  by the edge, and the mailbox stays. Signed again under the roster in force, it is accepted, and
  only then does the mailbox go.

### Ruling X-31 and a restored submission

1. The backup holds a submission in state `sending`. It goes out. The edge reports the final
   outcome, the vault acknowledges it, and the submission key's life ends. The edge may now forget
   the id.
2. The vault is restored from that backup. The edge does not know the id.
3. ADR-006 point 9 would mark it `restored` and offer it as safe to send again. The recipients would
   get it twice.
4. Here it becomes "outcome unknown". "The edge does not know it" proves nothing and is used by no
   rule. The client says that the message may or may not have gone out.

The cost: a message that was only held, and never left, also shows as unknown. The vault cannot tell
the two apart, because its record of having relayed it is as old as the backup. The rule in ADR-006
point 4 for one "never put in a `Submit`" therefore does not apply to a restored queue.

### The other findings that touch a restore

| Finding | Outcome | Why |
|---|---|---|
| VB-12 | **Still open, and needed here** | V10 and the lists of missing mail rest on the hand-over list. Its home and its moment of writing are not settled. Section 4, "What is still silent" |
| VB-13 | Closed | Every non-final submission in a restored queue is unknown, whatever the edge remembers |
| VB-14 | Partly | Settled: what a restore marks, and outcomes for ids the vault lacks. The full table of states, and the B5.5 list that lacks "outcome unknown", are open |
| VB-17 | Open | Its fix must read "while the vault is unreachable **or restricted**". No `Ack` clears the flag here |
| VB-18 | Open, and no longer needed here | The report has its own `issued` field |
| VB-20 | Partly | A restricted vault gives one answer, defer. The table of refusals in ordinary running is open |
| VB-21 | Open | A lost spool filesystem loses the hand-over list. The tool must show "unknown", not zero |
| VB-23 | Not touched | One edge is assumed |
| VB-26 | Not touched | The order of notices on a busy day matters more here |
| VB-29 | Open | Hours are enough for this design |
| VB-31 | Not touched | |
| VB-33 | Closed | While restricted, no device has a session. After the lift, only listed devices that are not stopped |
| VB-34 | Partly | `restored_from` still has to join the manifest's field list. The other seams are not touched |
| VB-37, first item | Partly | After both are lost, the report and the lift settle suspensions before anything is sent. A rebuild with a healthy vault is design A's |

VB-01, VB-02 and VB-07 are settled by X-30 to X-32, and this design relies on X-31. VB-35 is design
A's.

## 6. Stored facts

| Fact | Used by | Where it is stored | New? |
|---|---|---|---|
| Vault RESTRICTED or not, the cause, and the number and time of the restored state | V1, V2, V4, V7, V8, V10, V11 | `system.db`, one row for the install. The restore tool writes it over the restored copy | Yes |
| Log of signed snapshots and manifests `(kind, number, sha256)`, and of the old ones a lift accepted | V3, V4, V8 | `system.db`, synced before sending. Kept from the oldest entry the edge may still hold | Yes |
| Snapshot and backup counters | 3.5 | `system.db`, the log's highest numbers | Existing |
| The lift floor: one snapshot number and one backup number | V4, V5 | `system.db`, written with V8 | Yes |
| Whether the edge has acknowledged the last snapshot | 3.5, rule 2 | `system.db`, with the log entry | Yes |
| The vault's own report, one for each restriction | E1, V7, 3.4 | A file beside `system.db`, written with the state | Yes |
| The edge report it received, with the two lists | 3.4, 3.6 | Files beside `system.db`, removed after the next lifted backup | Yes |
| The lift and its decisions | V7, V8, E5 to E7, VB-11 | Vault: `system.db`, for the install. Edge: pin store | Yes |
| **The hash of the report that the last applied lift lifted** | E1, E6 | Pin store, inside that lift | Yes |
| Progress in applying it | 3.6 | The `intent` table in `system.db` (B5.5) | Existing table, new kind |
| Closed accounts | 3.4 | Vault: with the lift in `system.db`, as a list of account ids for the install | Yes |
| Which closed accounts have a chain that ends in the listed head, and which of them the owners approved for recovery | 3.4 | Vault: `system.db`, with that list. The first is written at the lift, the second when the approval arrives | Yes |
| Whether this lift is the full one or skips steps 3 to 6 | 3.6 | Vault: `system.db`, with the lift, before the first `intent` row | Yes |
| That an ended account's stored mail is kept as ciphertext | 3.4, 3.6 step 1 | **No home in B5.5.** `account.state` has no value for it | Needed |
| Design A's signed list, as the edge sent it | 3.4, the account frame | A file beside `system.db`, one at a time | Yes |
| Which account frames the vault has acknowledged | 3.4, the account frame | Pin store, one mark for each account | Yes |
| Edge state NORMAL or HOLDING, and since when | E1 to E7, V11 | Pin store | Yes |
| The report the edge holds | E2a, E3 | A file beside the pin store, one at a time. **It is not the pin store and is never read for pins** | Yes |
| Snapshot in force, whole and signed | V3, V4 | Edge volume (ADR-016 point 3) | Existing |
| Newest install manifest, **whole** and signed | V3, V4, `newest_backup_seq` | Pin store, beside the pins | Changed: today only number, hash and signature |
| Newest install manifest on the owner client, **whole** | The second witness; the bundle | The owner's mail app | Changed, design A |
| Newest matched daily list, with its receipt | The second witness; the tool's check of each account id | The owner's mail app (ADR-001 point 7). Copied by file to the vault host and to the tool | Existing |
| **The account end** | 3.4, 3.6, 3.7 | Edge: pin store, kept for the life of the install, and in the daily list. Vault: `system.db`. Owner device: a copy. Design A defines it | Yes, design A |
| Suspensions and device stops on the edge | 3.4 | Pin store | Existing |
| Delivery ids, received and *missing* | V3, V10, 3.6 step 5 | `account.db`, `ingest_dedupe` (B5.5). A mark for "missing" is new | Changed |
| Ids of relayed submissions, kept after deletion | V3, V10 | `account.db`. The `submission` row goes when the member deletes it, so the id needs a place of its own | Needed |
| Hand-over list | V3, V10, the counts, each member's missing ids | Edge. **Its home is open** (VB-12) | Existing |
| Accepted submission ids | V3, V10, 3.6 step 4 | Edge, the outbound record of ADR-018 point 6 | Existing |
| The wrap set aside, and the mark that no recovery identity is registered | 3.6 | `account.db`, `keyset`. `wrapped_arks` must be able to be empty, for an account created empty | Needed |
| Whether an account has a password record | 3.6, a closed account created empty | `auth.db` | Existing |
| The newest roster chain, configuration and account ends | VB-04, the second witness | The owner device keeps everything it signed (design B) | Design B |
| Suspension on the vault | 3.4 | `account.state` in `system.db` | Existing |
| Stop flag of an address on the vault | 3.4 | **No home today.** B5.5's `address.state` has `active` and `killed` only | Needed |
| Serial, `send_holder` and grant for each address on the vault | The report | **No home in B5.5.** ADR-013 adds the grants to the contracts | Needed |
| Text of each address on the edge | Sending a newer address back to the vault | Pin store. Lookup-key rotation already needs it (ADR-013 point 2), but no field list has it | Needed |
| Pin chains and device lists on the vault | The report | ADR-001 point 6 says the vault keeps a copy. `keyset` has the device list, and nothing has the chain | Needed |
| "Outcome unknown" | 3.6 | `submission.state` in `account.db`. The `CHECK` list lacks it | Needed |
| Vault link public keys, and their owner-signed version | E2, INV-9 | The configuration, on both hosts | New field, design B |
| Roster in force | 3.4, first check | Edge: pin store. Vault: `system.db` (design B) | Design B |

No per-account field is added to `system.db`. The closed accounts and the ends are lists of account
ids for the install, and delivery and submission ids stay in each account's own database.

*Rules with no stored fact behind them.* Two are left, and both are marked in the text: whether a
member's device still has the old reading keys (request 2), and what ties a wrap to a reset (request
5). The question at `create empty`, whether the member has a device and the words, is for people.

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| Life of a snapshot | 16 days from issue | ADR-016 point 1 |
| How long the owners' list stands in for the snapshot on a rebuilt edge, for reception only | At most 16 days from the moment the edge accepted it | The life of a snapshot, ADR-016 point 1; design A, section 7 |
| Reception after contact is lost | At least 14 days, if the last refresh was no more than 48 hours old | ADR-016 point 4 |
| Snapshot interval | At most 24 hours, while the link is up | ADR-016 point 1 |
| Authority to send | A snapshot issued in the last 36 hours | ADR-016 point 10 |
| How long senders retry | About 5 days | ADR-008, Alternatives; B3.3 |
| Wait of a delayed roster, at each verifier that has a memory | 72 hours | ADR-014 point 4; design B |
| Life of a backup | At most 35 days | B5.5 |
| Life of the hand-over list | 35 days, a starting value. Not counted while HOLDING | ADR-019, "Numbers still to set" |
| How long a device keeps the old reading keys after a reset | 35 days, **asked for, not decided** | The life of a backup, B5.5; request 2 |
| Largest jump of a version | 1,000 | ADR-002, ADR-013 point 1, ADR-014 point 3. Extended to snapshot and backup numbers in 3.5 |
| Snapshots on their way at one time | 1 | 3.5, rule 2. A rule, not a measurement |
| Operator notices | At most 4 a day | ADR-016 point 5 |

**Numbers to set:**

- *How long the vault waits in CHECKING before it alerts the operator.* It should be minutes,
  because at a restart the operator is present. Shorter means an alert at every slow link. Longer
  means members are locked out and nobody knows.
- *The shortest pause between two snapshots that follow a change.* None is needed for safety. Longer
  saves work on a large install, where each one sends the whole table. It also lengthens the time in
  which a rollback can lose a change unseen (row 4).
- *The largest report, edge report and lift a host will parse* (INV-5). Too low blocks a large
  install. Too high costs memory. The edge report comes with the hand-over list, which grows with 35
  days of mail. Design A needs the same kind of figure for its bundle, and the vault needs it for
  the signed list that comes with the account frames.

**A condition on a number of another record.** The vault must keep each delivery id and submission
id at least as long as the edge keeps it on its lists. ADR-019 point 6 leaves the life of a delivery
id to be set. If it were shorter than the life of the hand-over list, V10 would fire with no
rollback.

A restore from the oldest backup can find the hand-over list already shortened before the edge was
HOLDING. The tool says so when it happens.

## 8. A restore, step by step

**The operator and the owner** (one person in a household):

1. Do not wipe the old disk. Keep the old host switched off. If the old host was stolen, block its
   link on the edge host and change the logins first (design B, section 3.4, step 0). **Stop any
   retention job that runs on the backup repository's own host.** The vault stops its own pruning,
   but it cannot stop that one, and it could remove the backup you are looking for.
2. Read three things in the owner's mail app: the identity key's fingerprint, the newest backup
   number, and the date of the newest daily list. Copy that list with its receipt to a file. It goes
   to two places: the vault host and the owner device.
3. If the edge is lost too, rebuild it first (design A), and only then go on. **You have about 5
   days from the loss of the edge until the new edge accepts the owners' list.** After that, mail
   starts to bounce, the oldest first. *Where the figure comes from:* senders retry for about 5 days
   (section 7), and no edge takes mail before the list is accepted. Do not wait for the vault: the list
   can go on the edge with a configuration that names none (design B). So a message first tried just
   after the loss is given up about 5 days later. The restore and the lift are not in that time,
   because from then on the list stands in for the snapshot (3.1). They have a limit of their own:
   16 days from the moment the list was accepted, the life of a snapshot. After it the edge answers
   `451` until the vault serves and issues its first snapshot. Mail for a member who gave no card is
   deferred all the while.
4. If the owner key is lost, sign a new roster with the sheet and place it on the edge. Wait 72
   hours, until the edge reports it in force. Step 5 can be done meanwhile. If the edge is lost too,
   there is nothing to wait for. In every case the vault is told the roster that the edge has in
   force, or will have when its wait ends. Two hosts with different rosters accept no common lift.
5. Restore the backup on the new host. Look for a newer one if the numbers differ.
6. Enter the sheet's words in the owner's tool on the owner device, never on a host. Bring the
   identity key, the roster chain with its mark, and the newest configuration to the new host. Read
   the host's new link keys.
7. Sign a configuration that lists those keys. Place it on both hosts, the edge first. The link
   comes up. The edge goes on receiving, also if the link does not come up at once.
8. Put the daily list on the vault host. Run the command there that writes the difference file, and
   take that file to the owner device, where the tool also reads the daily list from step 2. Decide
   each difference. For each account that is new to the vault, ask its member: do you have a device
   that works, and do you have the words? Without both, choose `end`. The tool does not offer `end`
   while a newer backup than yours is known: look for that backup first (3.4). Ask yourself, and
   each admin, what was stopped or suspended lately that the file does **not** show.
9. Read the counts: mail that will be missing, and submissions that will be unknown.
10. Sign the lift, with the threshold of owner keys. **Do this within about 5 days of the first
    report,** or mail for the addresses that differ starts to bounce. Place it on the edge, then on
    the vault. Read both states back.
11. Check that the vault says it is serving and that the first backup has run. Send and receive a
    test message. Start the retention job again.
12. Tell the members what is below.

**After a rollback without the tool:** place the newest roster chain and configuration on the vault.
If the link comes up, go to step 8. If it does not, or if the vault counts an old roster's 72 hours
again, run the restore tool on the data in place and go to step 6. The sheet's words are not needed,
because the identity key is still on the host.

**After any restart of the vault:** it serves nobody until it has reached the edge. If the edge is
down, members cannot read mail, old mail included. The operator guide and the product text must say
this in these words.

**Each member:**

1. Until the lift, the app shows "no connection" and nothing else. No receipt, no notice about the
   owners and no "waiting for the owner" can reach it, because a restricted vault admits no device.
   The owner has to tell members by other means.
2. Log in again. If the password was changed since the backup, the old one is back. Change it again.
   If you do not know the old one and your keys were replaced since the backup, you need a device
   you had then and your **present** words. You set a new password, write down new words, destroy
   the old sheet and link your other devices again.
3. Look at the list of messages with an unknown outcome. Send one again only if you know it did not
   arrive.
4. Look at the hours for which mail is missing.
5. Read marks, folders and drafts changed since the backup may be gone.
6. If the app asks for the recovery words, your keys were replaced, or your account was made, after
   the backup. Use the device you had then, and enter your **present** words. If your keys were
   replaced and you could log in, nothing else changes: no new sheet, and your other devices stay
   linked. If your account was made after the backup, you also set a new password, write down new
   words, destroy the old sheet and link your other devices again.
7. If you replaced your keys while the server could not be reached, the app has not shown you the
   new words yet. It shows them after you log in. Write them down then, and keep the old sheet until
   then.
8. If the app says that it cannot open mail from before a date, and you still have the sheet that
   you replaced, enter those words when it asks.

## 9. Open points

### What I could not make work as directed

1. **The owner deciding each submission.** INV-11 says that no admin can enumerate another account's
   metadata, and B5.10 gives admins no method for submissions. The nearest thing: one rule for all,
   a count for the install before the lift, and each member's own list after it. The count of
   missing mail is given the same way.
2. **The owner deciding every difference.** Signed facts, device stops and past ends are shown and
   not chosen. A choice would let an owner key drop a member's reset or admit a device.
3. **Detecting every rollback.** The snapshot after every change, the hand-over list and the
   submission ids leave the cases under "What is still silent" in section 4, and rows 5 and 18.
4. **An invisible stop.** A stop, a suspension or a change of keys that was made on the vault and
   never reached the edge leaves no trace on either side after a restore. Only people's memory
   covers it. An account end is no longer among these: the edge must hold it before the mailbox
   goes, and the owner device has a copy.
5. **WC-02, whole.** What a member needs is said in 3.6. The five requests below belong to other
   records, and rows 4, 8 and 9 of that table stay losses.

### Requests to other records, for WC-02

None of these is improvised here. Each is for the CEO's and the cryptographer's review.

| # | To | The missing text | Without it |
|---|---|---|---|
| 1 | `spec/crypto.md`, ADR-017 point 6 | Whether a reset replaces the account key (ARK) and the reading keys, or only the AIK and the words. ADR-017 leaves "the steps for replacing the keys" to `spec/crypto.md`, which does not exist yet | Rows 1 and 2 of the table in 3.6 cannot be told apart. The records lean to "replaced" (ADR-002 point 6), so row 2 is the expected case |
| 2 | ADR-017 point 6, `spec/crypto.md` | **Needed, not conditional on request 1** (ADR-002 point 6). "After a reset the device that made it keeps the earlier reading keys for as long as a backup from before the reset can exist: 35 days (B5.5)." And whether a device that is linked again afterwards receives them too | A restore makes all mail stored before the reset unreadable (row 2), after the very act that H43 asks of a member with a stolen phone. The cost of having it: a device copied in those 35 days also opens the older mail, which it mostly holds already |
| 3 | ADR-009 points 2 and 9, ADR-017 point 2 | One call in two halves, open to a listed and unstopped device of an account that was created empty and has no password record, **or whose chain has a reset with no wrap registered**. *First,* the device sends a reset link made with the present words, and the vault relays it to the edge. *Second,* when the edge has acknowledged that link, the device sends the wrap, the recovery identity and a password, and the vault sets the three together. It refuses the second half before that acknowledgement. Each half can be sent again after a break | An account made after the backup can never be entered (row 7). A member who was reset after the backup and does not know the restored password is locked out with every key in hand (row 10) |
| 4 | `spec/crypto.md` | How a device hands the vault again what a restore lost: the wrapped private keys of a newer KeyBundle, and stored mail keys that must be wrapped again; safe against a crash half way | Rows 1 and 5: the mail opens on that device and is lost with it |
| 5 | ADR-009 point 9, ADR-001 point 8 | How the vault ties a wrap and a recovery identity to the reset link it is "shown". The link names `recovery_pub`, which signs resets and nothing else, and no record says what proves that the other two come from the same words. The question exists in ordinary running too. *The least I would accept:* the call comes from a listed device that has logged in with the password, for an account whose chain has a reset with no wrap registered for it; or it is the second half of request 3. *Residual of that minimum:* the first listed device to log in registers them. A device copied after the reset could do it before the member. So could a device copied before the reset, if its key still stands in the device list that the vault adopted. After a reset made without the vault that list comes from the member's card, since such a reset is made only when the vault is lost. *For the cryptographer, not decided here:* should the registration be signed by the AIK at the head of the adopted chain? Right after a reset only the device that made it holds that key | Two engineers would build two checks |

*One sentence for the onboarding text* (ADR-017 point 4). Decision H34 tells a member who has a
device and no words that the device keeps working. After a restore that is false for an account made
since the backup (row 8). The text needs: "If the server is restored from a backup made before your
account, you need your device and your words to get back in; with the device alone, the account is
lost."

### Blocking the restore drill, outside this draft

The drill cannot pass until these are settled. As the second attack gives them:

| Item | Is the text truly missing? | Note |
|---|---|---|
| Request 1 | Yes. ADR-017 point 6 leaves the steps to `spec/crypto.md`, which does not exist | The records lean to "replaced" (ADR-002 point 6) |
| Request 2 | Yes | Needed, not conditional, for the same reason |
| Request 3 | Yes. ADR-009 point 2 lists four identities, and none fits a listed device with no password record | Widened for XC-02, and its order is stated |
| Request 4 | Yes, suspected. The reviewer did not find where the wrapped private keys of a KeyBundle are kept, so what a restore loses there is not confirmed | A plain refresh keeps the keys (ADR-002 point 2), so row 5 arises only after a key change |
| Request 5 | Yes. ADR-001 point 8 names nothing that ties the wrap and the recovery identity to the link | The residual of the minimum is stated in the request |
| VB-12 | Yes. The home of the hand-over list and its moment of writing are open | V10 and every list of missing mail rest on it |

### Seams with A and B

Read again on 2026-12-28, after A and B were revised for the second attack.

| Seam | State | The sentence it matches |
|---|---|---|
| XA-03, reception on a rebuilt edge | **Agrees** (3.1, row 11, VB-08 step 6, section 8 step 3) | A, section 3: "The list stands in for the snapshot, for reception only." And: "*While the edge is HOLDING* it installs no snapshot (design C). The list then goes on standing in" |
| No snapshot by file | **Agrees** (3.5, rule 2) | B, requests to C: "No vault exports a snapshot to a file." |
| A wrap whose words the member has not seen | **Agrees** (3.6, "Getting back in", row 11), also that such a reset is made only when the vault is lost. How a member makes the reset after a lift, when the vault was restricted and not lost, is not settled (A, section 9, "Not settled: a reset with no vault in reach (step 4)"). What ties a wrap to its link is still request 5, and how long a device may hold the words is A's open point 8 | A, section 2, step 4: "It keeps the new wrap, and it shows the new words only when the vault has stored that wrap." |
| An end whose signers no longer meet the threshold of the roster in force | **Agrees** (3.4) | A, "The account end": "If the roster changes before the edge has acknowledged an end, the owners sign it again." |
| XB-02, a vault named after none | **Agrees** (E2). C needs the threshold there, and E2 makes the edge HOLDING whoever signed | B, section 3.1: "It also needs the threshold if it adds a vault's link keys or an identity key where the one in force names none." |
| XA-08, recovery on a closed account | **Agrees on the rule, open on the form** ("Open after round 2", item 1). The vault hands out the wrap only when its chain ends in the head that the daily list names **and** it has the owners' signed approval for that one account | A, "Open after round 2": "The match with the daily list stays necessary, because a mismatch proves that the words were replaced. It is no longer enough." |
| An alias given by file on a rebuilding edge (A, event 9, in force only if WA-10 and WB-09 are both yes) | **Open** ("Open after round 2", item 3) | None found |

### Open after round 2

1. *The form of the owners' approval for recovery on a closed account:* its fields, its label and
   the file that carries it. A names two: one of the lift's signed decisions, for accounts that are
   closed at the lift, or a separate permit with a label of its own. The choice is not made here.
   Until it exists the path stays shut, and a member with words, no device and a closed account
   cannot get in.
2. *A stored mailbox kept as ciphertext after an end.* B5.10 allows it, and B5.5 has no state or mark
   for it. The change request for the schema has to name one. Until then only `delete` can be built.
3. *An alias that the owners give by file on a rebuilding edge* (design A, event 9, in force only if
   WA-10 and WB-09 are both yes). While the vault is restricted, the edge report shows it and the
   lift adopts it. If the vault is already serving, no text says how it learns of the alias: the
   account frame carries no address grants. Until it knows, its next snapshot lacks the alias.
4. *A reset with no vault in reach, and a device in no adopted list (ZC-01).* Not settled. The
   findings, the questions and a proposed direction are in design A, section 9, "Not settled: a
   reset with no vault in reach (step 4)". ZC-01 in short: a member resets in ordinary running, the
   vault is put back to before the reset and is not "lost", and the edge is lost. The card carries
   no device list. At the lift, step 2 of 3.6 counts the vault's old list as none, so no device is
   listed. No login is possible, request 3 is open only to "a listed and unstopped device", and step
   6 removed the recovery identity. The table in 3.6 has no row for this member, who has a device
   and the words.
5. *The signed list in the place of an account end (ZC-02),* in the account frame of 3.4. The
   mailbox then follows 3.7, step 4, which deletes it, while the same end at a lift offers `keep as
   ciphertext`. The text does not say under which roster the vault verifies the list. It does not
   say what the `ended` hash holds when only the daily list says that the account ended (design A,
   section 2, step 10). Beside design A's subsection, this too waits for the rewriting of the
   records.

### Choices the reviewer should press on

1. **CHECKING at every start.** Below, for the CEO.
2. **No renewal.** A restricted vault no longer extends the snapshot. The promise of 14 days is not
   touched, because it is counted from the last refresh and a restricted vault counts as away. What
   is lost is an improvement that X-25 had added. Bringing it back needs one frame and one rule.
3. **The edge's bare word restricts the vault** (V10, V11). It is the mirror of E1, and it only
   withholds. A lying edge host can so force an owner to sign as often as it likes (row 17).
4. **Recovery on a closed account.** It is the one way into an account that is not live, and design
   A needs it for a member with no device. The check against the owner's daily list and the owners'
   approval stand between it and an old sheet.
5. **The size of extra snapshots.** One after each change is cheap for the pilot. At 250 accounts
   and 5,000 aliases it must be measured.
6. **The second witness is a check on the vault host and in the tool.** Neither host refuses a lift
   for the lack of it. If it were skipped, an old or false edge table could get through.
7. **An admin cannot finish a deletion** (3.7). It follows from an end that only owners sign.

### Open, for other records

1. *A member without words, or with words and no device,* cannot enter an account that was created
   empty. The owner ends it and makes a new one. Its addresses are then receive-only (H42), because
   no release can be relayed without a password login. This is a real loss.
2. *Client synchronisation.* The restored change counters are behind the clients'. The vault must
   make every client start afresh after a lift. No record says how. `cannotCalculateChanges` exists
   for it.
3. *The facts marked "Needed" in section 6* belong to the change request for the schema.
4. *The device CA key and `ServerSetup`.* This design assumes both come back with `auth.db`. ADR-017
   leaves open what unlocks `ServerSetup`.
5. *VB-12,* for V10 and for every count of missing mail.
6. *Frames for `spec/evp.md`:* the handshake that names the report; what the edge shows at each
   handshake; the account frame, and the signed list sent before it; the edge report with its lists.

No exception to an invariant is asked for. INV-4: no device call exists while restricted, and a
placed file is the operator's act (design B asks for that reading to be confirmed). INV-8: the vault
starts only under a signed configuration. INV-9: both ends are pinned from it. INV-11: the
difference file names accounts, addresses, states and counts for the install, which an owner can
already read through `Account/get` and `Address/get` (B5.10). It also holds the chain head of each
account to decide. That is a hash of public data (ADR-001 point 6), and the owner's daily list
carries the same field. It holds nothing about any member's messages, submissions, devices or keys.
The full reports, which hold device lists, stay on the two hosts.

### What this needs from design A

Read as revised after its attack, on 2026-12-28. It has what this design asked for: the account end,
in the list and in ordinary running; the whole install manifest in the bundle; the word on
suspensions only from a serving vault; stops and suspensions that wait while the edge is HOLDING;
and a report file that is never read for pins. The mark that a lift is outstanding is **not needed**
and no longer asked for: an honest restricted vault says so in its handshake, and E1 fires.

A also has the three points that this draft raised after reading it: its events 4 and 7 send the
account frame of 3.4; an account ended by a lift carries an ordinary account end; and recovery on a
closed account has the first condition of 3.4. The second, the owners' approval, A now requires too.
See "Seams with A and B".

### What this needs from design B

Read as revised after its attack, on 2026-12-28. It gives what this design depends on: files placed
on each host, the decisions beside the lift, the vault's link keys in the configuration, a restored
host that is told the roster in force, a restore tool that clears the old one, and no block on a
lift while another roster waits. Since its third draft it also gives the threshold of XB-02. This
design takes B's demand that the threshold signs the lift.

**The ruling stands that a restricted vault admits no member device,** for rosters and
configurations too. The first draft gave its cost wrongly. The right cost is this:

- *The edge was not replaced.* The configuration that an app already has still lists the edge's
  keys. The app can send as soon as the vault serves, with a warning about a newer configuration. It
  does not wait out 72 hours first.
- *The edge was replaced as well, under the new roster.* Then the app cannot check the new edge's
  keys until its own 72 hours are over. It sends nothing in that time. The owner can shorten this: B
  lets the owner hand the new roster to an app directly, while the vault is still being restored.
- *In both cases* the app sees no notice about the owners from the vault during the restriction. The
  edge's own notice to the operator is the only automatic one.

### For the CEO

**After a restart, may the vault serve members while the edge is out of reach?**

*What the design does.* No. After every start the vault waits until it has reached the edge.

*What it costs.* In tailnet mode, the default, members reach the vault without the edge. Without
this rule a broken VPS stops new mail and leaves old mail readable. With it, if the VPS is down
**and** the vault restarts, after an update or a power cut, nobody can read any mail, old mail
included, until the VPS is back or rebuilt. A rebuild needs a card from the members and can take
days. The household's own mail, in the household's own house, then depends on the rented server. No
mail is lost.

Three more things belong to the cost. The check also runs after every lift (V8), so a restore cannot
finish while the edge is down. While the edge is lost, a vault in CHECKING neither runs the recovery
of design A's open point 5 nor stores the wrap of a reset (design A, section 2, step 4), so a member
who needs either has no card and stays held until a second rebuild. And a lost edge is not rare
without a host that has a TPM: ADR-015 found no qualifying host that fits the money cap.

*What it buys.* One case. The operator puts the vault back to an older state by accident, and a
device that was revoked since then is in hostile hands and can reach the vault. Without the check
that device gets a session and reads mail. Someone who does this on purpose gains nothing that the
check could stop.

*My recommendation:* **keep the check.** It fails closed, and the review of the storage records
rated the other case critical (RS-02). Say the cost in the operator guide and in the product text,
in one sentence: "after a restart, the vault serves nobody until it has reached the edge". Alert the
operator within minutes. Look at it again after the pilot, with the number of times it happened. A
command by which an owner lets the vault serve without the edge is possible, and I would not add it
now.
