# Design C: the restricted vault

Status: draft for attack by an independent reviewer. Nothing here is accepted. Date: 2026-12-28.

**The design in six sentences.** A vault serves nobody after a start until the edge has shown it
nothing that it signed and does not remember. If the edge shows such a thing, or the restore tool
ran, the vault is *restricted*, and that is stored. While it is restricted the edge hands over no
mail, and the vault serves no member, relays nothing and takes no backup. The vault reports its
table, and the edge defers every address on which the two disagree. The owner's tool shows the
differences, and the owner signs one *lift* over both tables and over a choice for each difference.
The edge applies the lift first and the vault second, and each refuses a lift that leaves a
difference out.

**Where the direction did not work as given.** Four places, explained in section 9:

- The owner cannot decide each pending submission. INV-11 forbids showing a member's submissions to
  an owner. They are settled by one rule, and the owner sees a count.
- The owner does not decide differences that a signature already settles, such as a newer device
  list. Letting an owner choose there would give an owner key powers that ADR-014 point 8 denies it.
- Evidence signed by the vault cannot show a rollback in which nothing signed was lost. The gap is
  made small, and what remains is stated.
- A deletion or a stop that never reached the edge leaves no trace on either side.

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

**It also changes three things in ordinary running,** because a rollback happens there:

- a vault serves nobody after a start until it has compared notes with the edge (3.2). This adds to
  the start-up order of B3.2;
- the vault issues a snapshot after each change as well as once a day (3.5). This adds to ADR-016
  point 1;
- "no such account" is final only with an owner's signature (3.7).

**It keeps:** ADR-007 points 1 to 5 and 7 (the manifests, and the identity key sealed to the sheet);
rulings X-30 to X-32; X-15 points 6, 8 and 9; decision H38 (mail acknowledged after the backup is
lost, accepted for the pilot).

**It does not touch:** what the edge receives in an ordinary outage; what a rebuilt edge accepts
(design A); how owner files travel and when a roster is in force (design B); founding the install
again (ADR-014 point 7); primary mail (ADR-019 point 9). It assumes one edge.

## 2. Parties, and what each holds

| Party | Holds | Independent of the vault? |
|---|---|---|
| Vault | The identity key; its own state; a log of everything it signed for the edge; members' stored data. After a restore, all of it is old | No. This is the party in doubt |
| Edge | Its table: pin chains, grants or list entries, device lists, stops, suspensions, account ends. The newest snapshot and install manifest, both signed by the vault. The hand-over list. Submission outcomes | Yes, as a store. The vault's signature on the snapshot and manifest is also proof that the edge did not make them up. Stops, suspensions and the hand-over list are the edge's word |
| Owner's tool, on the owner device | The owner key, the roster chain, the configuration, copies of bundles it signed (design A) | Yes |
| Owner client (an owner's mail app) | The newest daily list that matched a receipt, that receipt, and the highest backup record it has seen (ADR-001 point 7, ADR-007 point 6) | Yes. It passed through the vault, but the edge signed it |
| Member's app | Its account's pin chain, newest KeyBundle, device list and receipt | Yes, for its own account only |
| Backup repository | Old copies of the vault. Anyone with its password can swap or remove them | It is what is being checked |
| Recovery sheet | The key that opens the identity backup; the owner recovery key | Yes |

The *independent trusted record* of demonstration 4 is the edge's copy of the two signed objects.
The owner client's record is a second witness, for the case where the edge is also old or lost.

**Words.** The *report* is the restored vault's table, in the form of a routing snapshot. The *edge
report* is the edge's table and counts. *Differences* are computed from the two. A *decision* is the
owner's choice for one difference. The *lift* is the owner-signed statement that ends the state.

## 3. The state table

The vault has three states and the edge has two toward it. The edge may also be *rebuilding*, which
is design A's machine and runs beside this one.

- **Vault CHECKING.** Every start begins here. It is not stored, because every start enters it.
- **Vault SERVING.** Ordinary running, a later outage of the edge included.
- **Vault RESTRICTED.** Stored. A restart in this state returns to it, not to CHECKING.
- **Edge NORMAL.** The vault may be linked or away.
- **Edge HOLDING.** Stored. The vault is restored, rolled back, or on a new host.

### 3.1 What happens in each state

| | Vault CHECKING | Vault SERVING | Vault RESTRICTED | Edge NORMAL | Edge HOLDING |
|---|---|---|---|---|---|
| Inbound mail | Defers any delivery | Ordinary rules | Defers any delivery. Acknowledges none, refuses none for good | ADR-016 point 11 | An address on which the two tables agree: its ordinary row. One on which they differ: `451`. No report yet: `451` for every recipient |
| The spool | Unchanged | Drains | Unchanged | Drains | Kept whole. The edge sends no delivery. The limits of ADR-019 point 3 go on applying |
| The snapshot | None issued | Issued as in section 3.5 | None that can be installed. Only the report | Installed as ADR-016 point 3 | None is installed. The one in force runs to its expiry, then `451` for all |
| New submissions | Accepts and relays none | Ordinary rules | Accepts and relays none | ADR-018 | Relays none: no authority for the install |
| Submissions the edge had accepted | Outcomes are not acknowledged | Ordinary rules | Outcomes are not acknowledged | Ordinary rules | It goes on trying them, keeps every outcome (X-31), and repeats it after the lift |
| Submissions in the vault's queue | Untouched | Ordinary rules | Untouched. Settled at the lift (3.6) | Not known to it | Not known to it |
| Member logins | None, for any device or account | Ordinary rules | None. No enrolment, link, recovery or invite either | Not involved | Not involved |
| Rosters, configurations, cancellations | By file, placed on the host (design B) | The same | The same. Never blocked | The same | The same. Never blocked |
| Stops, suspensions, grants from the vault | None sent | At once | None sent, except inside the report | Ordinary rules | None applied before the lift |
| Backups | None taken, none removed | Nightly, numbered as in 3.5 | None taken. **No old backup is removed either**, so a newer one cannot expire while the owner looks for it | Keeps the newest manifest | Accepts no manifest. Keeps the one it has |

### 3.2 Events on the vault

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| V1 | Start | Any but RESTRICTED | Anyone who can start the host. The start needs a valid owner-signed configuration (INV-8) | CHECKING |
| V2 | The restore tool finishes | Not running | The operator. The tool writes the state before the first start. It also clears the roster, configuration and link keys that came with the backup, so the host is *blank* and is provisioned by file (design B). It can also be run on data that is already in place, for example after a rollback | RESTRICTED, cause `restored`, with the backup's number |
| V3 | **Nothing unknown.** The edge has shown its snapshot, manifest and any report it holds, by number and hash, and each is in the vault's log | CHECKING | The edge, over the pinned link | SERVING |
| V4 | **Own signature, not remembered.** One of them is not in the vault's log, whatever its number. The vault asks for the whole object and verifies its own signature and `install_id` on it | CHECKING or SERVING | Only the vault's identity key can have made it. The edge cannot | RESTRICTED, cause `rolled back`. All sessions end at once |
| V5 | The edge names something unknown and cannot produce it, or its signature fails | CHECKING or SERVING | The edge, or its host | No change. The vault alerts the operator. In CHECKING it still serves nobody |
| V6 | The edge's `store_head` or audit head is behind one the vault holds | Any | A receipt or an acknowledgement signed by the edge | Not a vault problem: the edge is old or lost. Design A first. A RESTRICTED vault stays so |
| V7 | A valid lift arrives, and the edge shows that it has applied the same lift | RESTRICTED | An owner key, checked as in 3.4 | Stays RESTRICTED while it applies the lift (3.6) |
| V8 | The last step of the lift is done | RESTRICTED | The vault's own stored progress | SERVING. The same transaction enters in the log the snapshot, manifest and report that the edge report named, so they cannot trigger V4 again. Then it issues a new snapshot and takes a backup |
| V9 | RESTRICTED, but the edge holds a snapshot newer than the one named in its edge report | RESTRICTED | The vault's own signature on that snapshot | The vault was rolled back again, past an earlier lift. That lift is dead. A new report is made |

There is no other way out of RESTRICTED. No setting, password or local command ends it.

### 3.3 Events on the edge

| # | Event | In state | Who may cause it, and what proves it | Next state and effect |
|---|---|---|---|---|
| E1 | The vault's handshake frame says it is restricted | NORMAL | The vault, over the pinned link. Its word is enough, since this only withholds | HOLDING |
| E2 | A configuration comes into force that lists other vault link keys than the one before it. (At first setup configuration 1 already lists them, so nothing changes) | NORMAL | An owner key | HOLDING. **A restore on a new host cannot be hidden from the edge** |
| E3 | The report arrives | HOLDING | The vault's signature. Its expiry equals its issue time, which marks it as a report (3.4) | HOLDING. The edge stores it in place of an earlier one, computes the differences and defers those addresses |
| E4 | The vault says it is serving | HOLDING | Not enough | HOLDING. The edge shows the report it holds. A vault that does not remember it meets V4 |
| E5 | A valid lift arrives | HOLDING | An owner key, checked as in 3.4 | NORMAL. The lift, the decisions and the new state go into the pin store in one durable write |
| E6 | The same lift again, after E5 | NORMAL | Anyone | Answered "applied". Nothing changes |
| E7 | A lift made for other tables, or while NORMAL | Any | Anyone | Refused, and written to the audit chain |

On entering HOLDING the edge sends the operator notice that ADR-016 point 5 already has for this.

### 3.4 The two reports, the differences and the lift

**The report** is a routing snapshot with the contents of ADR-016 point 1, signed under
`inkfoldmail/v1/sig/routing-snapshot`. It adds no record kind, but it needs one new rule on the
edge: a snapshot whose expiry is not later than its issue time is never installed. It carries each
address with its grant, each account's pin chain, KeyBundle, device list and state, and all stops
and suspensions. When the edge is rebuilding, the same report is the source for the bodies that
design A takes from any carrier.

**The edge report** holds: the list behind `store_head`; the suspensions; the account ends; the
number and hash of the snapshot in force; the newest install manifest; the number of records handed
over since the time the restored state was made; and the vault report's hash. The vault gets it over
the link, with the signed objects behind it. A command on the vault host writes both reports to one
request file for the owner's tool, as design B has it. The edge report needs no signature of its
own. The lift names its hash, and the edge compares that with its own table. A vault that shows the
owner a false edge report gets a lift that the edge refuses.

The vault verifies every signed object it is sent. After an edge rebuild, address entries have no
grant behind them, and the owner-signed list proves them instead (design A). If one fails, the tool
offers no lift. The edge is then treated as faulty, and design A comes first.

**An address agrees** when both tables give it the same holder account, serial, state and stop flag,
and that account is live in both. An address that neither side holds agrees if the catch-all of its
domain agrees. Everything else differs. A newer pin, KeyBundle or device list on the edge does not
make an address differ, since the edge seals to its own pin.

**Differences settled by rule.** The tool shows them. The owner has no choice.

| Difference | Outcome at the lift |
|---|---|
| A signed object is newer on the edge: a chain link, grant, KeyBundle, device list or delegation | The vault adopts it |
| A signed object is newer on the vault: a change that never reached the edge | It stays on the vault as pending. After the lift the vault sends it, and the edge judges it as usual |
| A device stop on one side | It holds on both. Only an AIK-signed list of a higher version clears it (ADR-018 point 7) |
| An account ended on the edge, alive on the vault | It stays ended. The restored copy is deleted |
| An account on the vault in state `invited`, with no pin on the edge | Removed. The owner makes a new invite |
| An account `active` on the vault, with no live pin on the edge | Kept, and closed until the edge has one |
| Submissions in the restored queue | Section 3.6 |

**Differences the owner decides.** Each needs exactly one value. The tool fills in none by itself.

| Difference | Values |
|---|---|
| The edge holds a live account that the vault lacks or shows as deleted | `create empty`, with a login name; or `end` |
| An account suspended on one side only (`offboarding` counts as suspended) | `suspended` or `released` |
| An address stopped on one side only | `stopped` or `released` |
| The restored backup is older than the newest known | `accept`, which names both numbers |
| Mail handed over since the restored state was made | `accept`, which names the count for the install |
| Submissions that will become "outcome unknown" | `accept`, which names the count for the install |

These choices are within what an owner or admin may already do (B5.10). None can admit a device,
replace a pin, revive an address its member killed, or set `may_send`. So the lift does not become a
second rebuild list.

*A closed account.* If the vault holds an `active` account and the edge has no live pin for it, the
account stays **closed** on the vault after the lift. No device of it has a session, and nothing is
deleted. It opens by itself when the edge shows a live pin for it. Each host can check this alone,
and the owner decides nothing. The tool names every closed account. If the owner's own list names
one that the edge does not know, the edge has lost state, and design A comes first.

*An account that design A still holds.* If the vault lacks it too, `create empty` takes effect when
the edge has the account's chain.

**The second witness.** Before the tool offers a lift it compares the edge report with the owner
client's newest matched list and backup record. If the edge holds less than that list, or an older
manifest than that record, the tool refuses and says that the edge is old or lost.

**The lift** is

`{install_id, restored_backup_seq, newest_backup_seq, sha256(vault report), sha256(edge report),
decision_count, sha256(decisions), roster_serial, config_version, issued}`

signed by one owner key of the roster in force under `inkfoldmail/v1/sig/restore-lift`, by the rule
of ADR-003 point 2. The decisions travel beside it. `store_head` is no longer a field, because it is
inside the edge report.

**Each host checks for itself:**

1. The signer is in the roster that this host has in force, and `roster_serial` is that roster.
   Another roster that is still waiting changes nothing (design B, section 3.2).
2. `config_version` is the configuration in force.
3. Both report hashes are those of the report it holds and of the table as it stands now.
4. It computes the differences again. Every one to be decided has exactly one permitted value, and
   there is no decision for anything else.

So the rule "no lift with one undecided" does not rest on the owner's tool. If anything changed on
the edge since the owner looked, check 3 fails and the tool lists again. Mail arriving and
submissions finishing are not in the edge report, so they do not disturb it.

**Single use.** Both hashes tie the lift to one restore. After it, the edge's table and snapshot
number have moved on, and the old hashes match nothing.

### 3.5 Numbers and the log

1. The vault keeps a log of each snapshot, report and install manifest it has signed: kind, number
   and hash. It writes and syncs the entry **before** the signed object leaves the process. A crash
   in between leaves an entry the edge has never seen, which is harmless. So a healthy vault never
   meets V4.
2. The vault issues a snapshot once a day, as now. It also issues one when it enters SERVING, and
   after any stop, suspension, device change, account change or route change. A rollback past any of
   these then meets V4.
3. The edge keeps the **whole** signed install manifest. ADR-007 has it keep the number, the hash
   and the signature. The signature covers every field of the manifest, so it cannot be verified
   from those three.
4. While RESTRICTED the vault takes no backup, so there is nothing to number.
5. After the lift, the next snapshot is numbered above the highest the edge holds. The next backup
   is numbered above `newest_backup_seq` and carries `restored_from`.
6. The edge refuses a snapshot or a manifest numbered more than 1,000 above the one it holds. The
   same limit exists for grants and KeyBundles (ADR-013 point 1, ADR-002). A vault that was once
   compromised then cannot use up a counter. This rule is new for these two numbers.
7. An operator's `inkfoldmail-admin rollback` (B3.3) needs no rule of its own. If the failed version
   never reached SERVING, nothing was signed and the vault serves. If it did, V4 applies.

### 3.6 Applying the lift

The edge goes first, in one durable write (E5):

- `end` marks the account ended, keeps its pin chain, and stops its addresses. From then on a
  refusal that the account does not exist is final, and each sender gets a notice as ADR-019 point 8
  says.
- `released` and `stopped`, `released` and `suspended` are set as decided.
- All other addresses return to their ordinary rows. Sending stays closed until the vault's next
  snapshot, because authority needs one issued in the last 36 hours (ADR-016 point 10).

The vault goes second. It stores the lift, then writes one `intent` row for each account (B5.5 has
the table), and works through them. Each step can be run twice with the same result. After a crash
it goes on from the rows, still RESTRICTED. For each account it:

1. adopts the newer signed objects, the stops and the decisions;
2. builds the device index from the adopted device list, less the stopped devices;
3. deletes every session, refresh token, open invite and open device link that came from the backup;
4. **settles the submission queue.** Every submission with no final outcome becomes "outcome
   unknown". This covers `held`, `queued` and `sending`, whether or not the edge knows the id. It is
   never sent again unless the member asks. When the edge later repeats a final `OutStatus`, that
   replaces "outcome unknown" (ADR-006 point 4). An outcome for an id the vault lacks is stored
   under that id and acknowledged;
5. if the adopted chain has a **reset** that the backup lacks, deletes the restored wrap of the
   account key and the restored recovery identity. Both belong to words the member has replaced.
   Without this step the holder of an old, copied sheet could recover the account.

When the last row is done, one transaction on `system.db` writes SERVING, the raised counters, and
log entries for the snapshot, the manifest and the report that the lifted edge report names. The
edge goes on showing those old objects until the new snapshot and the new backup reach it. Without
the entries, a restart in that gap would restrict the vault again.

**Half-delivered lifts.**

| Situation | What happens |
|---|---|
| The edge has the lift and the vault does not | The edge offers deliveries, and the vault defers them. Nothing is lost. The operator places the lift on the vault |
| The vault has the lift and the edge does not | The vault waits (V7). The operator places the lift on the edge |
| Different lifts on the two hosts | The vault applies only the one the edge shows. The operator places that one on the vault |
| The edge refuses after the vault has stored it | The tables changed. The vault drops it when a newer one arrives |

**An account created empty.** The edge's pin chain and AIK-signed device list are enough for the
vault to know the account and its devices (ADR-003 point 4). Three things cannot come from the edge:
the password record, the recovery identity, and the wrap of the account key. The member brings them
back with a reset, from a device in the list, with the recovery words (ADR-001 point 8). The words
prove the member, and the reset makes a new wrap and a new recovery identity. The member then sets a
password. An account whose wrap was deleted in step 5 comes back the same way. Section 9 lists what
this needs.

### 3.7 "The account no longer exists"

This rule holds in every state. The edge treats that refusal as final only if it holds no pin for
the account, or holds the account's end, signed by an owner. Otherwise it is a deferral and an
alert. On a rebuilding edge it is never final (design A). The lift is one way to sign an end. The
way in ordinary running is an open point.

## 4. Failures and attackers

| # | Case | Lost or exposed | What people see | Stopped by, or residual |
|---|---|---|---|---|
| 1 | Wrong backup restored, noticed before the lift | Nothing | The tool names both numbers | No delivery was taken and no backup removed. Restore again |
| 2 | Wrong backup, noticed after the lift | Mail taken since the lift, if a newer backup is then restored | The owner had signed `accept` with both numbers | **Residual** (H38) |
| 3 | Rollback without the tool, past any signed snapshot or manifest | What changed since, as in any restore | "Restricted: rolled back". No member can log in | V4 |
| 3a | Rollback to a time before an edge re-key or a roster change | As row 3 | The vault stays in CHECKING, with an alert | It cannot verify the edge. The operator's step is in VB-04 |
| 4 | Rollback that passes no signed object | Mail acknowledged, and submissions cancelled, since the last snapshot. A cancelled message may go out | Nothing | **Residual.** At most a day (ADR-016 point 1). A device, route, stop or account change falls in it only if the edge did not install the snapshot that followed it |
| 5 | A running machine put back while the edge is out of reach | Members are served from the old state until the link returns | Then row 3 | **Residual.** A restart instead of a live revert meets CHECKING |
| 6 | Rollback of a restricted vault to a time before or after the restriction | Nothing | Restricted again | E4 with V4, or V9 |
| 7 | The old vault host comes back after a restore on a new host | Nothing | It stays in CHECKING | The configuration no longer lists its link keys (INV-9) |
| 8 | Restore while a roster waits out its 72 hours | Nothing, if a key of the roster in force can sign: the lift goes ahead. If none can, the time until the new one is in force | "A roster is waiting" and "restricted" | 3.4, check 1. Nobody can block a lift by keeping rosters waiting. If the new roster comes into force between signing and placing, the lift is signed again |
| 9 | Owner key lost with the vault | 72 hours, counted at the edge. Members' apps then count their own 72 hours before they send | As row 8. The edge receives as in an outage meanwhile | The sheet signs a roster, and it is placed on the edge by file. Section 5, VB-05 |
| 10 | Owner key and sheet both lost | The install's root, and the identity key | No lift is possible | Found the install again (ADR-014 point 7) |
| 11 | Edge lost during the restore | The spool, the hand-over list, outcomes | The tool finds no edge | Design A first. The old report hash is void. Section 5, VB-08 |
| 12 | Long restriction | Reception ends when the snapshot expires, 16 days after its issue. Then senders retry for about 5 days | "A horizon is short", then "expired" | **Residual, chosen.** No renewal (section 9) |
| 13 | Compromised vault claims a restore | Mail for addresses it makes differ is deferred. All sending stops. It could already do both | The edge's own notice. The owner sees odd differences | Residual: denial. It reaches no key and no mail |
| 14 | Compromised vault leaves an account out of its report | The owner may choose `end`, and that account's mail bounces | The tool shows that the edge and the owner's own list both hold the account | **Residual:** an owner's mistake. The tool warns at each `end` |
| 15 | Compromised vault hides a restore on a new host | Nothing | HOLDING, and the notice | E2: the link keys changed |
| 16 | Compromised vault hides a rollback on the same host | What a compromised vault can do in any case. The edge keeps its newer table | Members' apps warn at their next receipt check | **Residual** of ADR-013 |
| 17 | Compromised edge shows a false record to restrict the vault | Nothing | An alert that the edge is faulty. A vault in CHECKING serves nobody | V5. Residual: denial by an edge that shows false records at a vault restart |
| 18 | Compromised edge shows an old record to hide a rollback | As row 4, without the limit of a day | The owner client warns: its backup record is higher than the receipt's | **Residual.** Needs a rollback and the edge host together |
| 19 | Compromised edge gives a false table during a restore | A stop or suspension can be hidden or made up. Signed objects cannot be forged | The tool compares with the owner's own list | The second witness, for all but suspensions, which are not in that list. The rest is the live edge compromise the spec accepts |
| 20 | Someone with only the repository password starts a copy | Nothing from the edge | Nothing | It has no identity key (ADR-007 point 7), no listed link keys and no configuration |
| 21 | Stolen owner key and a copied backup | Without the sheet: nothing | A new configuration | The identity key needs the sheet. With both, the install is taken; that is ADR-014's residual |
| 22 | An old lift is replayed | Nothing | An audit entry on the edge | Both hashes, V9 and E7 |
| 23 | Revoked device after the restore | Nothing | It gets no session, before or after the lift | No logins while restricted; step 2 of 3.6 |
| 24 | Holder of a replaced recovery sheet after the restore | Nothing | Nothing | Step 5 of 3.6 |
| 25 | Password changed after the backup | The old password logs in again. It still needs a registered device key, and opens no mail by itself (ADR-017 point 2) | Members are told to change it again | **Residual** |
| 26 | Vault was compromised, so its identity key is known | Every record it signs is worthless as proof | Whatever led to the finding | Outside this design. A restore does not cure it |

## 5. The findings, replayed

### VB-03: mail acknowledged before the backup is confirmed

1. The disk fails. The edge spools six days of mail.
2. The operator restores backup 38. The vault is RESTRICTED (V2), and the edge is HOLDING (E2).
3. The edge sends no delivery, and the vault would defer one. **Stops here.** The spool is whole.
4. The tool shows "backup 38, newest known 41" as a difference to decide.
5. The operator finds 41. It has not expired, since nothing was removed. They restore it. The new
   link keys need a new configuration. The first host is no longer listed.
6. The new report replaces the old one (E3). The owner signs. Six days of mail drain into backup 41.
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

*If only the cancellation fell after the last snapshot,* the rollback is not seen. That is row 4.

*If the edge was re-keyed, or the roster changed, after the point of the rollback,* the vault holds
an old configuration and an old roster. It cannot verify the edge, so it stays in CHECKING. It
serves nobody and alerts, but V4 cannot fire. The operator places the newest roster chain and
configuration on it by file. If the chain has a delayed roster that the vault no longer remembers,
the vault would count its 72 hours again. The operator then runs the restore tool on the data in
place (V2). The host becomes blank, is told the roster in force, and makes new link keys. This needs
no proof, because it only makes the vault stricter. From there it is VB-09, step 2.

### VB-05: the roster that could not reach the edge

1. A burglary takes the vault and the only owner key. The sheet remains.
2. The owner makes a new owner key. The sheet signs a new roster. It is placed on the edge by file,
   and the edge starts the 72 hours (design B, section 3.4).
3. The edge is still NORMAL, with the vault away. It receives as in any outage.
4. The owner's tool opens the identity backup with the sheet. The operator brings the identity key
   to the new host. The vault is RESTRICTED and has no link yet.
5. After 72 hours the edge reports the roster in force. The new vault host is provisioned with it in
   force. The new key signs a configuration that lists the new vault's link keys. It is placed on
   both. **The deadlock ends here:** nothing waited for the vault to carry anything.
6. The link comes up. Reports, decisions, lift.

If a thief holds the sheet too, an owner key can cancel. If there is none, ADR-014 point 7 applies.

### VB-06: the account made after the backup, and the account deleted after it

1. Backup at night. A member is enrolled in the morning and mail arrives.
2. The vault is restored. The edge holds a pin for the account, and the report has no such account.
   New mail for it gets `451`. Spooled mail stays.
3. The tool shows the account. The owner chooses `create empty`. A lift without that choice is
   refused by both hosts.
4. The vault makes the account from the chain and the device list. The spool drains into it. **No
   refusal happens.** The member makes a reset with the words and reads the mail on the device that
   holds the old keys.
5. If the vault still said "no such account", the edge would defer and alert (3.7).

*The account that the edge does not know.* The edge was rebuilt last month, and nobody reported
member D. The vault is restored from an older backup that has D's account. The edge has no pin for
D. At the lift D is closed: no login, and the stored mail is kept. If design A's `finished` is not
yet set, a supplement adds D, D's chain matches, and the account opens. If it is set, D needs a new
seal epoch and bundle, or a new account. The other members are not held up.

*The deleted account.* If the edge holds its end, the restored copy is deleted at the lift. If the
end never reached the edge, the edge and the vault both show it alive, and nothing shows a
difference. The owner must know. The operator's steps ask the question (section 8, step 8).

### VB-08: the vault and the edge both lost

One order, edge first:

1. The owner settles the roster. No host is left that remembers the old one, so nothing waits here,
   even if the sheet had to sign (design B, section 3.4). Members' apps still wait.
2. The edge is rebuilt by design A, from the owner's bundle and the members' cards. It needs nothing
   from the vault. Its table is now the owners' list.
3. The backup is restored, and the identity key is handed over. One configuration lists the edge's
   three keys and the vault's two. It is placed on the edge with the list, then on the vault. E2, or
   E1 at the first handshake, makes the edge HOLDING.
4. The vault reports. The edge takes from the report the bodies whose hash its list names. **The
   deadlock ends here:** the report is the replay, and a restricted vault may send it.
5. The tool compares, with the owner client's backup record as the newest known, since the new edge
   has none. The owner decides and signs. The lift does not wait for accounts that design A still
   holds. A held account stays closed on the vault until the edge shows a live pin.
6. The vault applies the lift. Members' apps can now connect and supply what is still missing.

*Lost, and stated plainly:*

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
4. A thief with the repository password has none of this (row 20).
5. No device calls a restricted vault. The owner's tool works through signed files placed on the
   hosts. INV-4 then needs no exception, on the reading that design B asks to have confirmed.

### VB-10: the edge never sees the vault's table

The report is that table. "Agree" and "differ" are defined in 3.4, and the edge does the comparing.
The vault cannot choose what is deferred except by changing its own table, which only adds deferrals
(row 13). The hand-over count is in the edge report. After the lift the edge gives the vault the
ids, and the vault tells each member which of theirs are missing, by hour. Both of the reviewer's
engineers now build the same thing.

### VB-11: nothing is said about the time after the lift

1. An account is suspended after the backup. The vault is restored.
2. The tool shows the difference. The owner chooses `suspended`.
3. Both hosts store it. After the lift the vault's own state says suspended. **Stops here.** The
   same holds for a stop, so no daily notice about an omitted stop follows.
4. The decisions are kept with the lift on both hosts, so there is a record of what was chosen.

Tests after the lift: the revoked device has no session; the stopped address is stopped on both
sides; the suspended account cannot send; an old sheet cannot recover; a second lift is refused.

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
| VB-12 | **Still open, and needed here** | This design counts on the hand-over list. Its home and its moment of writing are not settled |
| VB-13 | Closed | Every non-final submission in a restored queue is unknown, whatever the edge remembers |
| VB-14 | Partly | Settled: what a restore marks, and outcomes for ids the vault lacks. The full table of states, and the B5.5 list that lacks "outcome unknown", are open |
| VB-17 | Open | Its fix must read "while the vault is unreachable **or restricted**". No `Ack` clears the flag here |
| VB-18 | **Still open, and needed here** | The report needs the `issued` field that its fix adds |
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
| Vault state, cause and the time of the restored state | V1, V2, V4, V7 to V9; the hand-over count | `system.db`, one row for the install. The restore tool writes it over the restored copy | Yes |
| Log of signed objects `(kind, number, sha256)`, and of the old ones a lift accepted | V3, V4, V8, V9 | `system.db`, synced before sending. Kept from the oldest entry the edge may still hold | Yes |
| Snapshot and backup counters | 3.5 | `system.db`, the log's highest numbers | Existing |
| The vault's own report, and the edge report it received | 3.4 | Files beside `system.db`, removed after the next lifted backup | Yes |
| The lift and its decisions | V7, V8, E5, E6, VB-11 | Vault: `system.db`, for the install. Edge: pin store | Yes |
| Progress in applying it | 3.6 | The `intent` table in `system.db` (B5.5) | Existing table, new kind |
| Closed accounts | 3.4 | Vault: with the lift in `system.db`, as a list of account ids for the install | Yes |
| Edge state NORMAL or HOLDING, and since when | E1 to E7 | Pin store | Yes |
| The report the edge holds | E3, E4 | Pin store volume, one at a time | Yes |
| Snapshot in force, whole and signed | V3, V4 | Edge volume (ADR-016 point 3) | Existing |
| Newest install manifest, **whole** and signed | V3, V4, `newest_backup_seq` | Pin store, beside the pins | Changed: today only number, hash and signature |
| Backup record on the owner client | The second witness | The owner's mail app (ADR-007 point 6) | Existing |
| Newest matched daily list | The second witness | The owner's mail app (ADR-001 point 7) | Existing |
| Account end, with the hash of the owner signature that made it | 3.6, 3.7 | Pin store, kept for the life of the install. In the daily list, so that it survives a rebuild | Yes |
| Suspensions and device stops on the edge | 3.4 | Pin store | Existing |
| The newest roster chain and configuration, after a rollback | VB-04, step for an old roster | The owner device keeps everything it signed (design B) | Design B |
| Suspension on the vault | 3.4 | `account.state` in `system.db` | Existing |
| Stop flag of an address on the vault | 3.4 | **No home today.** B5.5's `address.state` has `active` and `killed` only | Needed |
| Serial, `send_holder` and grant for each address on the vault | The report | **No home in B5.5.** ADR-013 adds the grants to the contracts | Needed |
| Text of each address on the edge | Sending a newer address back to the vault | Pin store. Lookup-key rotation already needs it (ADR-013 point 2), but no field list has it | Needed |
| Pin chains and device lists on the vault | The report | ADR-001 point 6 says the vault keeps a copy. `keyset` has the device list, and nothing has the chain | Needed |
| "Outcome unknown" | 3.6 | `submission.state` in `account.db`. The `CHECK` list lacks it | Needed |
| Hand-over list | The counts, and each member's missing ids | Edge. Its home is open (VB-12) | Existing |
| Vault link public keys, and their owner-signed version | E2, INV-9 | The configuration, on both hosts | New field, design B |
| Roster in force | 3.4, check 1 | Edge: pin store. Vault: `system.db` (design B) | Design B |

No per-account field is added to `system.db`.

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| Life of a snapshot | 16 days from issue | ADR-016 point 1 |
| Reception after contact is lost | At least 14 days, if the last refresh was no more than 48 hours old | ADR-016 point 4 |
| Snapshot interval | At most 24 hours | ADR-016 point 1. It bounds row 4 |
| Authority to send | A snapshot issued in the last 36 hours | ADR-016 point 10 |
| How long senders retry | About 5 days | ADR-008, Alternatives; B3.3 |
| Wait of a delayed roster, at each verifier that has a memory | 72 hours | ADR-014 point 4; design B |
| Life of a backup | At most 35 days | B5.5 |
| Life of the hand-over list | 35 days, a starting value | ADR-019, "Numbers still to set" |
| Largest jump of a version | 1,000 | ADR-002, ADR-013 point 1, ADR-014 point 3. Extended to snapshot and backup numbers in 3.5 |
| Operator notices | At most 4 a day | ADR-016 point 5 |

**Numbers to set:**

- *How long the vault waits in CHECKING before it alerts the operator.* Short means noise at every
  restart. Long means members are locked out and nobody knows.
- *The largest edge report and lift a host will parse* (INV-5). Too low blocks a large install. Too
  high costs memory. Design A needs the same figure for its bundle.

The hand-over list and the oldest backup both have 35 days. A restore from the oldest backup that
then takes some days can find the list already shortened. The tool says so when it happens.

## 8. A restore, step by step

**The operator and the owner** (one person in a household):

1. Do not wipe the old disk. Keep the old host switched off.
2. Read three things in the owner's mail app: the identity key's fingerprint, the newest backup
   number, and the date of the newest daily list.
3. If the edge is lost too, rebuild it first (design A), and only then go on.
4. If the owner key is lost, sign a new roster with the sheet and place it on the edge. Wait 72
   hours, until the edge reports it in force. Step 5 can be done meanwhile. If the edge is lost too,
   there is nothing to wait for.
5. Restore the backup on the new host. Look for a newer one if the numbers differ.
6. Enter the sheet's words in the owner's tool on the owner device, never on a host. Bring the
   identity key, the roster chain with its mark, and the newest configuration to the new host. Read
   the host's new link keys.
7. Sign a configuration that lists those keys. Place it on both hosts, the edge first. The link
   comes up.
8. Run the command on the vault host that writes the request file, and take it to the owner device.
   Open the list of differences. Decide each one. Ask yourself, and each admin, what was stopped,
   suspended or deleted lately that the list does **not** show.
9. Read the counts: mail that will be missing, and submissions that will be unknown.
10. Sign the lift. Place it on the edge, then on the vault. Read both states back.
11. Check that the first backup has run. Send and receive a test message.
12. Tell the members what is below.

**After a rollback without the tool:** place the newest roster chain and configuration on the vault.
If the link comes up, go to step 8. If it does not, or if the vault counts an old roster's 72 hours
again, run the restore tool on the data in place and go to step 6. The sheet's words are not needed,
because the identity key is still on the host.

**Each member:**

1. Log in again. If the password was changed since the backup, the old one is back. Change it again.
2. Look at the list of messages with an unknown outcome. Send one again only if you know it did not
   arrive.
3. Look at the hours for which mail is missing.
4. Read marks, folders and drafts changed since the backup may be gone.
5. If the app asks for the recovery words, your account was made, or its keys were replaced, after
   the backup. Enter the words, write down the new ones, destroy the old sheet, and link your other
   devices again.

## 9. Open points

### What I could not make work as directed

1. **The owner deciding each submission.** INV-11 says that no admin can enumerate another account's
   metadata, and B5.10 gives admins no method for submissions. The nearest thing: one rule for all,
   a count for the install before the lift, and each member's own list after it. The count of
   missing mail is given the same way.
2. **The owner deciding every difference.** Signed facts, device stops and past ends are shown and
   not chosen. A choice would let an owner key drop a member's reset or admit a device.
3. **Detecting every rollback from the vault's own signature.** The vault signs nothing when it
   acknowledges mail or cancels a message. The nearest thing is a snapshot after every change that
   matters. The rest is rows 4, 5 and 18.
4. **An invisible deletion.** An account or stop that changed on the vault and never reached the
   edge leaves no trace on either side after a restore. Only the owner's memory covers it.

### Choices the reviewer should press on

1. **CHECKING at every start.** With the edge down, a vault that restarts serves nobody, even for
   old mail. I chose this because the alternative lets a revoked device read mail after a rollback,
   which was rated critical (RS-02). The alternative is to serve and to accept that risk for the
   length of the edge's outage.
2. **No renewal.** A restricted vault no longer extends the snapshot. That is one case fewer, and a
   vault in doubt extends nothing. If a restore outlasts the snapshot, reception stops and senders
   retry for about 5 days. Bringing it back needs one frame and one rule.
3. **All mail deferred between the new configuration and the first report** (E2, E3). It should be
   minutes. If the new vault then fails to link, it lasts until the operator acts or senders give
   up.
4. **One owner key signs the lift.** With three or more owners, one key can end an account through
   `end`. Design A asks for the threshold on its list. The CTO may want the same here.
5. **The size of extra snapshots.** One after each change is cheap for the pilot. At 250 accounts
   and 5,000 aliases it must be measured.
6. **The report reuses the snapshot's label.** It carries more than ADR-016 point 1 lists: whole pin
   chains, device lists and account states. Only the expiry rule of 3.4 keeps a report from being
   taken for a snapshot. A label of its own would be cleaner and is a new record kind. For the
   cryptographer.
7. **The second witness is a check in the tool.** Neither host can make it. A tool that skipped it
   would let an old or false edge table through.

### Open, for other records

1. *An account's end in ordinary running.* It needs an owner's signature, or a stale vault could
   make it final. No record kind exists for it outside the lift. Until one does, offboarding by an
   admin stops the addresses, and mail already spooled for the account waits, with an alert.
2. *Re-entry by a reset.* The reset exists, and so does the rule that the vault changes the wrap and
   the recovery identity only when shown that link (ADR-001 point 8). Not written: a device in the
   list that makes it with no password login, on a vault that has no password for the account.
   ADR-009 and ADR-017 must allow it. It is for the cryptographer's review.
3. *A member without words, or with words and no device,* cannot re-enter an account that was
   created empty or lost its wrap. The owner ends it and makes a new one. Its addresses are then
   receive-only (H42), because no release can be relayed without a password login. This is a real
   loss.
4. *Stored mail after a reset the backup lacks.* The restored mail keys are wrapped for the old
   account key. A device that holds both can wrap them again. `spec/crypto.md` must cover it.
5. *Client synchronisation.* The restored change counters are behind the clients'. The vault must
   make every client start afresh after a lift. No record says how. `cannotCalculateChanges` exists
   for it.
6. *The three facts marked "Needed" for the vault in section 6* belong to the change request for the
   schema.
7. *The device CA key and `ServerSetup`.* This design assumes both come back with `auth.db`. ADR-017
   leaves open what unlocks `ServerSetup`.

No exception to an invariant is asked for. INV-4: no device call exists while restricted, and a
placed file is the operator's act (design B asks for that reading to be confirmed). INV-8: the vault
starts only under a signed configuration. INV-9: both ends are pinned from it. INV-11: see above.

### What this needs from design A

Read as it stood in `A-edge-rebuild.md` on 2026-12-28.

A's draft of the same day names items 1 to 3 as asked for and not yet built in. Until they are,
those three gaps stand.

1. The list needs the **account end** and must refuse to bring an ended account back.
2. A bundle for a lost edge should carry the owner client's **backup record**, so that a vault that
   was rolled back while the edge was being rebuilt is still caught. Without it the new edge has
   nothing to show, and V3 passes.
3. It should also say whether a **lift is outstanding**, so that an edge lost during a restore
   starts in HOLDING even if the vault does not say so.
4. A asks that the lift name the `store_head` of the rebuilt store. It does, inside the edge report.
5. A asks that a restricted vault may send chains, KeyBundles, device lists, allowlist grants and
   address texts. They are in the report. A frame of their own is not needed.
6. The vault's word that it has sent every suspension (A, event 16) may be given only after V8.
   While restricted it has no complete set to speak for.
7. A supplement changes the edge's table. One that is placed between the owner's look and the lift
   makes the lift fail, and the tool lists again.

### What this needs from design B

Read as it stood in `B-owner-material.md` on 2026-12-28. It gives what this design depends on: files
placed on each host, the vault's link keys in the configuration, a restored host that is told the
roster in force, and no block on a lift while another roster waits. B's draft of the same day
records all four points below.

1. The hand-over file must also carry the **decisions** beside the lift.
2. **One suggestion of B is not taken.** It says that a restricted vault may still serve rosters,
   cancellations and configurations to apps, so that their 72 hours start sooner. This design admits
   no member device at all. The cost: after a restore in which the sheet was used, an app that was
   online starts its wait at the lift, and cannot send until it ends. Serving those three public
   files alone would be safe for mail, but the vault would be answering devices whose list it knows
   to be old.
3. On a restored vault, the roster facts in `system.db` come from the backup. The restore tool must
   **clear** them, or the host is not blank and refuses to be provisioned.
4. B lets the vault relay the lift. Here each host takes it by file only. That is one path fewer.
