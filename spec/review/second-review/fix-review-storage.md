# Review of the fixes: storage, outage, restore and scope

- Date: 2026-12-28. Reviewer: an independent agent with a fresh context, on Fable 5.2.
- Reviewed: `adr/006`, `adr/007`, `adr/008`, `adr/015`, `adr/016`, `adr/019` and `adr/020`, as last
  changed by commit `1a66c06`, against `spec/review/second-review/resolutions.md`, the owner's decision
  in `docs/company/directives/2026-12-28-architecture-decision.md`, `spec/SPEC.md` and the reports under
  `spec/review/second-review/fix-reports/`. The other seven records were read only where these point
  into them.
- While this report was being written, commit `5d44ae3` reopened the rules for an edge rebuild, a
  delayed roster and first setup, after the review of the identity records (`fix-review-identity.md`,
  VA-01 to VA-06). It added a banner to ADR-016 and changed no point of the seven records, so every
  point number below still holds. VB-05, VB-08, VB-09 and VB-35 reach into the reopened rules. They are
  best handed to that redesign as cases it must cover, not fixed one by one.
- Nothing was edited. This file is the only output.

**Words used here.** The *edge* is the rented server that speaks SMTP. The *vault* is the server at home
that stores mail. The *spool* is the edge's store of mail that the vault has not yet taken. A *sealed
record* is one message encrypted for one account. The *commit record* is the one small file that says a
message was accepted for all its recipients. The *snapshot* is the daily signed routing table the vault
gives the edge; it expires after 16 days. A *share* is the part of the spool one account may fill. A
*restricted* vault is one that was restored from a backup and may not yet serve anyone; the *lift* is the
owner's signed statement that ends that. The *roster* is the signed list of owner keys. A *seal epoch* is
the life of one set of edge keys. The *hand-over list* is the edge's list of the records it gave the
vault. A *submission* is an outgoing message on its way from a member's device through the vault to the
edge.

**Severity.** *Critical:* mail is lost, exposed or misdelivered in ordinary running, with no way round.
*High:* in a failure case the records set out to cover, following the rule as written loses, duplicates
or blocks mail, or leaves the install stuck. *Medium:* a state, a field or a reply is undefined, or two
records disagree, so that two engineers would build different things; it must be settled before the
change request or the wire format is written. *Low:* wording, an unsupported figure, or a gap with a
one-line answer and no path to lost mail.

**Marks.** Each finding carries one of: *claimed fixed, is not*; *records disagree*; *the rule itself
fails*; *invented or unsupported*; *open point judged*.

---

## 1. Verdict

The seven records are not yet fit to be the basis for the change requests and wire formats of four
things: the spool's commit record, the states of a submission, the frames a restored vault and the edge
exchange, and the snapshot. The ordinary path for receiving mail, its arithmetic and its crash
behaviour are sound, and almost every ruling is in the text it claims to be in. But three rules lose or
duplicate mail when followed as written (VB-01, VB-02, VB-07), and the restore path cannot be walked to
its end: it can lose a whole outage's mail, miss a rollback, bounce a new member's mail, and leave the
vault restricted for good (VB-03 to VB-06, VB-08). Those eight must change before `scr/004` and
`scr/005` are written and before the restore drill; the seventeen medium findings must be settled
before the formats are frozen.

**Two notes on the verdict.**

- Five of the eight high findings are in one mechanism: what a restored vault and the edge may do
  before the lift. The rulings on it were made point by point (X-15, X-25, X-29), and each fix here
  would be one more point. A judgment, not a finding: it should be written once as a single table of
  states, as the CTO has now decided for the edge rebuild, with VB-03 to VB-06 and VB-08 to VB-11 as
  the cases that table must pass.
- Two things outside the text also stand between these records and the pilot. Every record is still
  "Proposed", including two exceptions to the owner's delivery rules that the CTO decided (H38, H41).
  And no host with the TPM that ADR-015 requires fits the money cap, which is the owner's decision.

## 2. Counts

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 8 (VB-01 to VB-08) |
| Medium | 17 (VB-09 to VB-25) |
| Low | 12 (VB-26 to VB-37) |

By mark: the rule itself fails, 15; records disagree, 13; claimed fixed, is not, 3; open point judged,
5; invented or unsupported, 1.

## 3. Findings

### VB-01 · High · the rule itself fails
**A message for two members is refused whole, on every retry, whenever one of them is within one record
of its share.**

**Records.** ADR-019 point 3 ("Per account", "Fit") and its test; ADR-008 point 6 ("Per account");
ADR-016 point 11 (row "the account's share of the spool used"). Row ST-06, "Fixed as proposed".

**What is wrong.** The share is "checked at `RCPT`", but that check does not know how large the message
is. The size is first counted at commit, and a message that would take one recipient over its share is
then "refused whole". Because every commit that would pass the share is refused, an account's use never
goes over its share. So the check at `RCPT` ("over its share", "share used") never becomes true: the
account stops just under its share and stays there. From then on every message that names that account
passes `RCPT`, is transmitted in full, and is refused after `DATA`. When the message also names another
account, that account is refused with it, on every retry. While the vault is away nothing drains, so
this lasts to the end of the outage.

**Scenario** (the pilot's figures: an 8 GiB spool, two accounts, a starting share of 4 GiB each).
1. The vault is away. By day 6 account A's share is within 10 MiB of full. A sender can bring this about
   on purpose: sending A mail is all it takes.
2. Someone sends a 20 MB message to A and B. `RCPT` for A is accepted, because A is not over its share.
   `RCPT` for B is accepted.
3. The message is read into staging. At commit, A's record (a 64 MiB bucket) would take A over its
   share. The whole message gets `452 4.2.2`.
4. The sender retries. The result is the same each time, because A cannot drain before the vault returns.
5. After the sender's retry period (about 5 days, by ADR-008's own figure) the message is bounced for B
   as well, although B had room. Every message addressed to both members ends the same way. Each attempt
   also reads up to 50 MB into staging before it is refused.

This breaks the owner's rule to bound consumption per account, and the purpose of demonstration 5.

**Smallest fix.** ADR-019 point 3: "At `RCPT` the edge refuses, with `452 4.2.2`, a recipient whose
remaining share cannot hold this message, padded, at its declared `SIZE`, or at the advertised size limit
when no `SIZE` is declared. The space counts as being written from that moment." This is the reckoning
the "Fit" rule already makes for the 512 MiB cap. "Refused whole" then remains only for a message that
turned out larger than it declared, and the record says that this residual exists.

### VB-02 · High · the rule itself fails
**`key-expired` is taken as proof that the edge never accepted a submission, but the edge forgets what
it accepted on the day it destroys the key.**

**Records.** ADR-006 points 3, 4, 8 and Consequences; ADR-018 point 6; ADR-015 point 7; rulings X-26
point 1 and X-29 point 13. Part of this is listed as a gap in
`fix-reports/fix-4-records-006-016-018-later-passes.md` (Report 4).

**What is wrong.** Three statements do not hold together.
- ADR-006 point 4: a `Submit` that names a destroyed or unknown key gets `{failed, key-expired}`, the edge
  "knows it never accepted the message", and sending again "is safe".
- ADR-006 point 8 and ADR-018 point 6: the edge keeps the ids it accepted, and their outcomes, "as long
  as their key lives", 13 to 21 days after the message was sealed.
- ADR-018 point 6: the edge "repeats `OutStatus` until the vault acknowledges it".

Once the key is destroyed the edge no longer knows what it accepted, so the first statement is false, and
the third cannot be kept beyond the second. The rule that a `Submit` with no answer counts as accepted is
written only under "when a seal epoch ends". The fixers saw the case of no answer in ordinary running.
The hole is wider: it also covers a submission that the edge answered and finished.

**Scenario A** (inside the 14-day promise).
1. A member sends a message sealed to key K on K's last valid day, 8 days after K was issued. The vault
   relays it. The edge records the id, answers "in progress" and delivers to the outside recipients
   within the hour.
2. Before the final `OutStatus` reaches the vault, the link drops. The vault is away for 14 days.
3. Thirteen days after the sealing, K is 21 days old and is destroyed. The id and the outcomes go with it.
4. The vault returns. It holds the submission as `sending` with no final outcome. Either it waits for an
   `OutStatus` that never comes, and the submission is stuck for good; or it repeats the `Submit` and gets
   `{failed, key-expired}`.
5. The client shows that the message was not sent and that sending again is safe. The member sends
   again. The recipients get it twice.

**Scenario B** (no long outage). A message is held for 7 days and sealed on the key's last valid day. It
is relayed on day 15 after the key's issue. One recipient's server fails for the 5 days of the queue, so
the final outcome is reached on day 20. The vault is unreachable from day 20 to day 22. The key is
destroyed on day 21, and the list of which recipients succeeded goes with it. The "1 day (slack)" of
ADR-006 point 3 is the whole margin.

**Smallest fix.** Two sentences. ADR-018 point 6: "The edge keeps an accepted id and its final outcome
until the vault has acknowledged that outcome, even after the submission key is destroyed." ADR-006 point
4: "The vault applies `key-expired` only to a submission it has never put in a `Submit`. For one it has
relayed, `key-expired`, or no answer, means 'outcome unknown', in ordinary running as well as when an
epoch ends."

### VB-03 · High · the rule itself fails
**A restricted vault acknowledges mail before anyone has confirmed that its backup is the one to keep.**

**Records.** ADR-007 point 6 ("How a restore uses it", "After a lifted restore") and point 8
("Deliveries"); ADR-019 point 7; ADR-016 point 8.

**What is wrong.** A restricted vault "acknowledges or defers a delivery", and the edge removes a record
when it is acknowledged. The restore tool compares the backup with the edge's independent record "once
the link is up", which is the same moment. So by the time the tool has told the operator that the backup
is not the newest, the edge may already have handed over its spool. A restore usually follows a failure
of the vault, so the spool then holds the whole outage's mail. If the operator does what the tool's
message invites, and restores the newer backup, everything the first restored vault acknowledged is in
neither place. Nothing warns of this. It is also not said whether a restricted vault takes backups or
how it numbers them: the numbering rule begins "after a lifted restore", so a backup taken while
restricted can carry a number that the edge's record already holds with another hash.

**Scenario.**
1. The vault's disk fails. The edge spools six days of mail, inside the promise.
2. The operator restores backup 38, the newest the repository shows. The vault starts restricted, says
   so, and the link comes up.
3. The edge begins to deliver six days of spool. The vault acknowledges. The edge removes each record
   and keeps only its id, account and time.
4. The tool asks the edge, which holds the record of backup 41, and names the gap.
5. The operator finds backup 41 in a second repository and restores it.
6. Six days of accepted mail, for every account, is lost. The restore can list ids and times, and
   nothing more.

**Smallest fix.** ADR-007 point 8, "Deliveries": "A restricted vault defers every delivery and
acknowledges none until the lift." Nobody can read mail while the vault is restricted, so nothing is
gained by taking it sooner; the cost is that the spool goes on filling until the lift. And point 6: "A
restricted vault numbers any backup above the value the edge holds."

### VB-04 · High · the rule itself fails
**The restricted state begins only because the vault says it was restored. A vault put back to an older
state in any other way is not detected, although the edge holds the proof.**

**Records.** ADR-007 points 6 and 8; ADR-016 point 3. Directive, demonstration 4: "Detect the older
state using an independent trusted record."

**What is wrong.** The edge treats the vault as restored when "the restored vault says in the vault's
handshake frame that it was restored". The independent record "never decides whether the vault starts
restricted". A vault that goes back to an older state without the restore tool does not know it and says
nothing: a snapshot of the storage volume rolled back, a virtual machine reverted, files copied back by
hand. The edge holds a snapshot version signed by the vault that is higher than the vault's own, and a
backup record above the vault's own, and no rule uses either. The mirror rule exists for the edge
(ADR-015 point 6: an audit head that goes backwards makes the edge "treated as re-keyed"). There is none
for the vault. Whether the restricted state survives a restart of the vault is not said either.

**Scenario.**
1. Monday: an admin revokes a stolen phone, and a member cancels a held message.
2. Tuesday: after a bad update the operator rolls the vault's volume back to Sunday and starts it.
3. The vault does not say "restored". It serves accounts. The stolen phone is active again in the
   vault's index and reads the mailbox. This is the outcome of RS-02, which was rated critical.
4. The cancelled message is in the queue again. At its hold time the vault relays it. The edge has never
   seen its id, and sends it. ADR-006 point 9 names this as the thing the restored-queue rule prevents.
5. The vault's next snapshot has a version that is not higher than the one the edge holds. The edge
   refuses it, and each later one until the vault's counter has passed the edge's, which takes about as
   long as the rollback went back. After a rollback of more than 36 hours sending stops meanwhile. After
   one of more than 16 days the edge ends up answering `451` to all mail. No record says how the vault
   leaves this state sooner.
6. An account made on Monday is unknown to the vault, with the result of VB-06.

**Smallest fix.** ADR-007 point 8: "The edge's handshake frame carries the version and signature of the
snapshot it holds, and the backup record it holds. Both are signed with the install identity key, so the
edge cannot make them up. A vault that verifies its own signature on a snapshot version or a backup
number above its own has been rolled back. It enters the restricted state by itself, as if the tool had
restored it. The restricted state is stored, and survives a restart."

### VB-05 · High · records disagree
**A new roster cannot reach the edge while the vault is restricted, so the lift can be out of reach for
good.**

**Records.** ADR-007 point 8 ("four things and nothing else", "The lift", "The 72 hours"); ADR-016 point
8; ruling X-25 point 1; against ADR-014 points 4, 6 and 7.

**What is wrong.** A roster reaches the edge only through the vault (ADR-014 point 6, in a `Config`
frame). A roster signed with the recovery sheet takes effect "72 hours after the edge first receives
it". A restricted vault sends the edge four things "and nothing else", and a roster is not one of them.
Yet ADR-014 point 7 and ADR-007 point 8 both plan for a roster that waits during a restore. So when the
owner key has to be replaced during a restore, the new roster cannot reach the edge, its 72 hours never
begin, the edge can never verify a lift, and the vault stays restricted. The direct channel from the
owner's tool to the edge (ADR-014 point 5) is defined for an edge re-key only.

**Scenario.**
1. A burglary takes the vault and the owner's computer, which held the only owner key. The recovery
   sheet remains.
2. The owner restores the vault on new hardware, with the sheet. It starts restricted.
3. The lift must be signed by an owner key of the current roster. That key is gone. The owner signs a
   new roster with the sheet's recovery key.
4. The roster must reach the edge to start its 72 hours. The only path is the vault's `Config` frame. A
   restricted vault may not send it.
5. No lift can be verified. Members cannot read mail. The only way out the records offer is to found
   the install again.

**Smallest fix.** Add a fifth item to the list in ADR-007 point 8, ADR-016 point 8 and ruling X-25 point
1: "rosters, cancellations and configurations, which the edge verifies itself against its pinned chain".
The vault is only their carrier (ADR-014 point 6), so this trusts the restored vault with nothing.

### VB-06 · High · the rule itself fails
**After the lift, mail for an account that was created after the backup is bounced; and nothing
re-applies an account's deletion.**

**Records.** ADR-019 point 7 ("Fails for good") and point 8; ADR-007 point 8 and its test "a delivery
for an account created after the backup is deferred"; ADR-017 point 8; spec B5.10 (offboarding). Rows
RS-07 and RS-02.

**What is wrong.** "No refusal is final until the lift." Nothing says what is different after it. A
restored vault does not have an account that was created after the backup: no database, no login record,
no device certificates. No record says that the vault creates the account from what the edge sends back,
or how the member's device gets in again. So after the lift the vault refuses that account's mail because
the account does not exist, which is one of the two failures that are final. The edge sends a failure
notice for each spooled message and removes it. It then goes on accepting new mail for the account,
because it still holds a valid pin and KeyBundle, and bouncing it after acceptance.

The opposite case is also open. An account that was offboarded and deleted after the backup comes back
from the restore with its stored mail. Nothing on the edge records that an account was deleted, and
"deletion", which the fix for RS-02 listed among the things to re-apply, is in neither ADR-007 point 8(b)
nor ruling X-15 point 3.

Behind both: whether "the account no longer exists" is decided by the vault's answer alone, while the
edge may hold a live pin chain and grants for the same account. A stale vault (VB-04) makes that answer
final.

**Scenario.**
1. Night: backup.
2. Morning: a new member is enrolled, and mail arrives for them.
3. Afternoon: the vault's disk fails. It is restored from last night's backup and starts restricted. The
   new member's mail is deferred, and the record's test passes.
4. The owner signs the lift.
5. The edge delivers the new member's records. The vault answers that the account does not exist. The
   edge treats this as final, sends each sender a notice and removes the records.
6. New mail for the member is accepted at `RCPT` and bounced afterwards, until the KeyBundle expires or
   someone stops the address.

With a nightly backup the exposure is accounts made in the last day. It is wider when an old backup is
restored, which is what demonstration 4 does.

**Smallest fix.** ADR-019 point 7: "A refusal that says the account does not exist is final only if the
edge holds no pin for that account, or holds the account's end, which the vault sends and the edge
acknowledges as it does a stop. Otherwise it is a deferral and raises an alert." ADR-007 point 8: "Before
the lift the owner's tool lists every account that one side holds and the other does not. The owner
decides each one, and no lift is signed while one is undecided. An account the vault lacks is created
empty, and its member's device enrols into it again, or it is ended."

### VB-07 · High · the rule itself fails
**A commit record that is damaged after it was safely written makes the edge delete every recipient's
copy, silently.**

**Records.** ADR-019 point 4 and the test "a partial commit record is treated as absent". Row ST-04,
"Fixed as proposed".

**What is wrong.** "The commit record carries a hash. One that fails it does not exist." And: "the
pieces are removed ... at restart." A commit record is written under a temporary name, synced and
renamed, so a half-written one can exist only under the temporary name. A commit record under its final
name that fails its hash was therefore written whole and damaged later. The rule treats it as never
written. The sealed records it listed become "pieces" and are removed at the next start. That is
accepted mail, for every recipient of the message, deleted by rule, with no audit entry, no notice and
no entry in the hand-over list. Damage to one sealed record is handled with care (a final failure, a
notice, an audit entry). Damage to the commit record, which covers more, is not.

**Scenario.**
1. A message for A and B is committed and answered `250`. The vault is away.
2. A disk fault damages the commit record.
3. The edge restarts. Demonstration 1 restarts it on day three.
4. The hash fails, so the commit record "does not exist". Both sealed records are unlisted pieces and
   are removed.
5. Neither member gets the message. No sender is told. The audit chain is silent.

**Smallest fix.** ADR-019 point 4: "A commit record under a temporary name does not exist. One under its
final name that fails its hash is damage, and nothing is removed because of it. The edge keeps every
sealed record that no valid commit record lists, writes the damage to the audit chain, alerts the
operator, and delivers those records. Each carries its own delivery id, account and hash (B5.3)." A
record delivered this way whose sender never had `250` is a duplicate at worst.

### VB-08 · High · open point judged
**The vault and the edge both lost at once (FX-27): a real deadlock, with silent regressions on top.**

**Records.** ADR-007 point 8 (last item); ADR-016 point 10; ADR-013 point 9; ADR-015 point 6. Listed as
open in `resolutions.md`.

**Judgement.** This is more than a missing order.
- The restored vault must take "those lists and stops from the edge before it admits any device". The
  rebuilt edge has none.
- The rebuilt edge needs the vault's replay of grants, chain links, KeyBundles and device lists. A
  restricted vault may send four things, and the replay is not one of them.
- The lift is signed over the difference between two tables, one of which is now empty, and it carries a
  `store_head` that belonged to a store that no longer exists.
- The vault pins the edge from the owner-signed configuration, which a restored vault must first take
  "from the edge or an owner client": over a link it cannot yet verify, or from a client it cannot yet
  admit.

What is lost without a word: the spool and the hand-over list went with the edge, so mail accepted since
the backup is gone and cannot even be listed. A device revoked, an address stopped or an account
suspended after both the owner's last daily list and the backup comes back. Every submission in the
restored queue is "unknown to the edge", so each is marked `restored` and offered again, including those
that went out.

**How bad.** No mail is exposed. The install cannot be brought back by any written step except founding
it again (ADR-014 point 7), which costs every member a re-anchor and a reset. The case does not need two
disasters on one day: a restore that takes days and an edge host that fails in that time is enough. It
must be settled before the restore drill, as the records say.

**Smallest rule.**
1. The edge is re-keyed first (ADR-015 point 6) and takes the owner's list. This needs nothing from the
   vault.
2. The restore tool takes the roster chain and the configuration as files from the owner's tool (VB-09),
   so that the vault can pin the new edge.
3. For a restricted vault, "the edge's lists" are then the owner-signed list as the rebuilt edge holds it.
4. While the edge is in a rebuild, a restricted vault may send it the replay that the rebuild consists
   of (ADR-016 point 10). The edge checks each item against the owner's list, so a stale vault brings back
   nothing older than the list.
5. The lift is signed only after the edge has accepted the list. Its `store_head` is that of the rebuilt
   store.
6. Every submission in the restored queue that is not final is marked "outcome unknown".
7. The loss is stated: whatever was unsigned and changed after the owner's last list and after the
   backup; the spool; and the list of what was handed over.

---

### VB-09 · Medium · claimed fixed, is not
**How a restored vault reaches the edge is not written (RS-06, item 2).**

**Records.** ADR-007 points 5 to 8. Row RS-06, "Fixed, ruling X-15 point 5". B1.2: INV-4, INV-9.

**What is wrong.** The tool "asks the edge once the link is up", and owner devices "reach the
reconciliation calls". RS-06 asked how. The ruling and the record still do not say:
- where the restored vault's EVP certificate key and WireGuard key come from. If they are in the backup,
  point 7 protects only the identity key from someone who holds the repository password. If they are new,
  nothing says how the edge pins them: the owner-signed configuration lists the edge's keys, not the
  vault's;
- how the vault pins an edge that was re-keyed after the backup. It needs the newer configuration, which
  it is told to take over a link it cannot yet verify, or from a client it cannot yet admit;
- how an owner's device is known to a vault whose restored device index may not contain it, given INV-4,
  and over which channel it "hands the identity key to the new host".

**Scenario.**
1. The backup is restored on a new host. The vault needs keys for the link.
2. If they come from the backup: anyone with the repository password can start a host that the edge takes
   for the vault, declare a restore, and acknowledge the spool. The mail is sealed, so it is not read.
   It is removed from the edge.
3. If they are new: the edge refuses the link, because INV-9 pins both ways, and no written step makes it
   accept.
4. Either way demonstration 4 stops at its first step.

**Smallest fix.** ADR-007 point 7: "The vault's link keys are not in the backup. A restored vault makes
new ones. In the step in which the owner's tool hands over the identity key, it also gives the restore
tool the roster chain and the current configuration as files, verified from roster 1. The owner signs a
configuration that lists the vault's new link keys and gives it to the edge directly, over the channel of
ADR-014 point 5. The restore tool knows the owner's tool by its roster signature, not by the restored
device index."

### VB-10 · Medium · the rule itself fails
**The edge is to defer "every address on which the two tables differ", but it is never given the vault's
table.**

**Records.** ADR-007 point 8 (a) to (c), "What the vault does while restricted", "Mail acknowledged after
the backup"; ADR-016 points 8 and 11.

**What is wrong.** A restricted vault sends acknowledgements, "the reconciliation frames described
below", a renewal and the lift. Below, only what the *edge* sends is described. A snapshot with content
is not among the four. What the vault's reconciliation frames contain is said nowhere. "Differ" is not
defined: once the vault has adopted every newer signed record, what remains is unsigned (stops and
suspensions), changes that were pending at backup time and never reached the edge, and accounts that one
side lacks. And the restore "lists what is missing from the edge's record of what it handed over", but
that record is not among the things the edge sends back under (b).

**Scenario.** Two engineers. One has the vault send its whole table and the edge compare. The other has
the vault compute the difference and send a list of addresses, which the edge defers on the vault's
word. The first never defers an address whose only difference is a suspension. The second lets the
restored vault choose what is deferred. The test "answers `451` for an address on which the tables
differ" passes for both, for the one case it tries.

**Smallest fix.** ADR-007 point 8: "The vault's reconciliation frame carries, for each address, the
serial, the state and the stop flag the vault holds. The edge compares them with its own. It defers
every address for which any of the three differs, and every address of an account that one side lacks.
The edge also sends back its list of what it handed over since the backup was made."

### VB-11 · Medium · the rule itself fails
**Every rule and every test stops at the lift. What is true afterwards is not said.**

**Records.** ADR-007 point 8 ("The lift", "Suspensions") and tests; ADR-013 point 5; ADR-016 point 5.

**What is wrong.**
- The vault "verifies the signed ones and adopts those newer than its own". Stops and suspensions are not
  signed, so the vault does not adopt them. The edge keeps its stops, because only an explicit lift
  removes one. After the lift an address is then stopped on the edge and live on the vault, and the
  edge's notice "a snapshot omits a stop" fires every day.
- "Until the lift, an account stays suspended if either side holds it suspended." After the lift, whose
  word stands is not said.
- The owner is shown the differences before signing, but the lift statement carries no choice, so
  nothing records what the owner decided.
- Demonstration 4 says "until trust is restored". The tests check the device and the address while the
  vault is restricted, and never afterwards.

**Scenario.**
1. An account is suspended after the backup. The vault is restored and restricted. The account stays
   suspended, because the edge holds the suspension.
2. The owner signs the lift.
3. The vault's own state says the account is not suspended. If the vault's word decides, as it does for
   every suspension, the account can send again the moment the lift lands. That is what FX-15 was raised
   to prevent.

**Smallest fix.** ADR-007 point 8: "At the lift the vault adopts every stop and suspension the edge
holds. Each stays until someone lifts it explicitly." Add three tests after the lift: the revoked device
still has no session, the stopped address is still stopped on both sides, and the suspended account is
still suspended.

### VB-12 · Medium · open point judged
**The hand-over list and the audit chain have no stated home, no stated moment of writing, and nothing
independent to be counted against.**

**Records.** ADR-019 point 7 ("A list of what was handed over") and Consequences; ADR-015 Consequences
(the hardware-replacement test); ADR-001 point 6; ADR-008 point 3. Listed as a gap in
`fix-reports/fix-5-records-007-008-015-019-020-later-passes.md`.

**Judgement.** A real hole, in three parts.
- *Where.* No record says which volume holds the hand-over list or the edge audit chain. If they are
  with the pin store they are discarded at a TPM loss ("a pin store without its TPM is discarded"), and
  ADR-015's own test, which replaces the TPM and then counts every accepted message against those two,
  cannot be run.
- *When.* If the list entry and the durable departure mark of ADR-019 point 4 are two writes, a crash
  between them leaves a record that has left the spool and is in neither.
- *Against what.* The list and the chain are written by the code under test, and a commit record is
  removed once its records have left. "Accounted for" then only shows that the edge's records agree
  with each other.

**Scenario.**
1. The harness of demonstration 1 sends a number of messages and logs a `250` for each.
2. After the drain one is missing from the mailboxes.
3. The hand-over list and the audit chain agree with each other. Nothing says that a message is missing,
   or which. The harness cannot match a `250` to a delivery id.

**Smallest fix.** ADR-019 point 7: "The hand-over list is kept beside the commit records on the spool
filesystem and is kept when the pin store is discarded. The departure mark is the list entry: one synced
write. The audit chain takes one entry for each commit record when it becomes durable, with its delivery
ids, and the count for 'accounted for' starts from those entries. The edge gives the commit's identifier
in the text of its `250`."

### VB-13 · Medium · open point judged
**A restore from a backup older than the edge's memory of submissions offers sent messages again.**

**Records.** ADR-006 point 9; ADR-007 point 8 ("The restored submission queue"); ADR-018 point 6. Listed
as a gap in `fix-reports/fix-4-records-006-016-018-later-passes.md` (Report 4).

**Judgement.** Real and narrow. The edge keeps an id for 13 to 21 days after the message was sealed.
B5.5 keeps backups for up to 35 days, and demonstration 4 restores "an old backup". A submission that
went out and that the edge has since forgotten is "one the edge does not know".

**Scenario.**
1. The backup of day 0 holds a queued submission. It goes out on day 1.
2. On day 22 the vault is restored from the backup of day 0. The edge has dropped the id.
3. The submission is marked `failed`, `restored`. The client offers to send it again. The recipients get
   a second copy.

**Smallest fix.** ADR-006 point 9: "A restored submission whose `key_id` the edge no longer holds is
marked 'outcome unknown', not `restored`."

### VB-14 · Medium · records disagree
**"Outcome unknown" is not a state, and four other states of a submission are not decided.**

**Records.** ADR-006 points 4, 6 and 9; ADR-018 points 6, 7 and 8; ADR-015 point 7; ADR-016 point 10;
spec B5.5 (`submission.state`).

**What is wrong.**
- Four records have the vault "mark" a submission "outcome unknown" and the client show it. B5.5 lists
  six states and this is not one. ADR-006 adds two codes to the registry, `key-expired` and `restored`,
  and this is not one either.
- ADR-006 point 6 empties the sealed message at `delivered`, `failed` or `canceled`. Whether "outcome
  unknown" is one of these decides whether the sealed message is kept, and the sender may need it to send
  again.
- ADR-018 point 8: without authority the edge "sends no submission". For one it had already accepted, it
  is not said whether the edge goes on trying. If it stops, the queue's 5 days run out during a long
  outage and the message fails without being tried; the sum in ADR-006 point 3 assumes 5 days of trying.
- A suspended account's submission that is already on the edge is held. One that is still on the vault
  is refused by check 1 if the vault relays it, and a refusal is final. Nothing tells the vault to hold
  it: ADR-016 point 10 has the vault hold submissions only when it has no fresh acknowledgement.
- After a vault restore the edge reports outcomes for ids that the restored vault has never seen. What
  the vault does with them is not said.

**Scenario.**
1. A member schedules two messages. One has reached the edge. The other is still held on the vault.
2. An admin suspends the account for a day.
3. At its hold time the vault relays the second. The edge refuses it under check 1, and it is `failed`.
4. The suspension is lifted. The first message goes out. The second does not, although "lifting a
   suspension restores the same state".

**Smallest fix.** One table in ADR-018: every state and reason a submission can have, who sets it,
whether the sealed message is kept, and what the client offers. Two sentences beside it: "The vault holds
the submissions of a suspended account and relays none." "The edge goes on trying a submission it has
accepted while it has no authority."

### VB-15 · Medium · claimed fixed, is not
**The rule for `552 5.3.4` describes a case that cannot happen under the defaults, allows one that
rejects ordinary mail for good, and forbids the one reply that is needed.**

**Records.** ADR-008 point 6 and its last test; ADR-019 point 3 ("Fit"); ruling X-5 point 3. Row ST-16,
"Fixed as proposed".

**What is wrong.** "A permanent `552 5.3.4` is given only when the sealed record for a single recipient
exceeds a cap that does not change: the per-message cap, the per-account share or the sender-network
floor."
- One record is at most one 64 MiB bucket, because a message stops at 50 MB. The per-message cap and the
  sender-network floor are 512 MiB. Under the default of 1 GiB per account the share is 1 GiB. So under
  the defaults the condition is never true, and the test "a record that is too large for one recipient
  gets `552 5.3.4`" cannot be run on a correctly sized install.
- The share is not "a cap that does not change". It is the limit divided by the number of accounts. Point
  5 allows a limit of 4 GiB. With 64 accounts or more (4 GiB divided by 64 MiB) the share is smaller
  than one record of the largest bucket. `init` does not refuse that.
- "Only" forbids `552 5.3.4` for a message over the size limit, and no record of this group gives that
  case another reply.

**Scenario.**
1. An operator sets the spool to 4 GiB for 100 accounts. The share is about 41 MiB.
2. A 20 MB message arrives for one member. Its record is a 64 MiB bucket, which exceeds the share.
3. The edge answers `552 5.3.4`. The sender bounces the message. So does every message over 16 MiB, to
   every account, for as long as the setting stands.

**Smallest fix.** ADR-008 point 6: "`552 5.3.4` is given for a message over the size limit, and in no
other case. `init` and the configuration check refuse a spool limit under which one account's share is
smaller than one record of the largest bucket."

### VB-16 · Medium · claimed fixed, is not
**"Eight recipients fit" is true only in one of two units the records use, and a message at a bucket's
edge can still be one that no retry delivers (FX-28).**

**Records.** ADR-008 point 6 and tests; ADR-019 point 3 and test; ruling X-28 point 3; spec B5.1, B5.2,
B5.3. Row FX-28, "Fixed".

**What is wrong.**
- *The unit.* B5.1's cap, which ADR-008 keeps "unchanged", is on "the sum of sealed bytes". A sealed
  record is its padded content plus a key packet, an envelope, a header and a hash (B5.3). A record for a
  message at the size limit is therefore larger than 64 MiB, and eight of them are larger than 512 MiB.
  ADR-019 point 3 says both things: "the sealed records of one message hold at most 512 MiB" and "sizes
  count as padded". Built on sealed bytes, the eighth recipient is admitted at `RCPT`, the total passes
  the cap after `DATA`, B5.1 answers `452 4.3.1`, and every retry does the same. That is the hole FX-28
  was raised to close, for exactly eight recipients. The same question applies to the sender-network
  floor, which exists "so that one message of the largest allowed size always fits", and to the share.
- *The edge of a bucket.* The count at `RCPT` uses the declared `SIZE`. The bucket is set by the real
  size plus the sealing overhead. A message whose real size is within that overhead of 16 MiB, or whose
  sender declared a little less than it sent, lands in the 64 MiB bucket, where eight fit, after 32 were
  admitted. With nine to 32 recipients it is refused after `DATA` on every attempt, because the sender
  declares the same size each time. The same happens at the 4 MiB edge with more than 32 recipients. So
  "no message is left that no retry can deliver" is not true as written. I did not compute the overhead;
  the case exists for any overhead above zero.

**Scenario.**
1. A message of just under 16 MiB is sent to 20 recipients, with its size declared honestly.
2. 32 fit at the 16 MiB bucket. All 20 are accepted.
3. After sealing, the content is just over 16 MiB, and each record is a 64 MiB bucket. 20 of them pass
   512 MiB. The edge answers `452 4.3.1`.
4. The retry is identical. The message is bounced after the sender's retry period.

**Smallest fix.** ADR-008 point 6, one sentence for the unit: "For the per-message cap, the
sender-network cap and the share, a record counts as its padding bucket; the overhead is not counted."
For the edge of a bucket, either "a declared `SIZE` within the slack of a bucket's edge is reckoned in
the next bucket", with the slack listed under "Numbers still to set" (set from the overhead in
`spec/crypto.md` and the measured gap between declared and real sizes in the pilot); or delete the
sentence "No message is left that no retry can deliver" and state the residual.

### VB-17 · Medium · the rule itself fails
**A mailbox that is flagged full when contact is lost is refused for the whole outage, while its own
share of the spool stands empty.**

**Records.** ADR-019 point 3 ("Mailbox full"); ADR-016 points 1, 4, 5 and 11.

**What is wrong.** The flag is set by a snapshot or by an over-quota refusal, and cleared "on the next
snapshot or `Ack` for that account". While the vault is away there is neither. The account's horizon is
"now", and it gets `452 4.2.2` from the first minute of the outage, although its share of the spool
exists to bound exactly this case. Senders give up after about 5 days, so the member loses the outage's
mail. A second fault: an `Ack` for a recognised id is given "before any quota check" and stores nothing,
yet it clears the flag. The next record is refused, the flag is set again, and the notice that is sent
"once when the flag is set" goes out again.

**Scenario.**
1. A's mailbox fills at 09:00, and the flag is in that day's snapshot.
2. The link drops at 10:00, for 14 days.
3. Every message for A gets `452 4.2.2`. A's 4 GiB share is unused.
4. From about day 5, senders bounce A's mail.

**Smallest fix.** ADR-019 point 3: "While the vault is unreachable the flag is not applied, and the
account's share alone bounds it. The flag is cleared by a snapshot, or by an `Ack` that stored a record."
ADR-016 point 4: the term "now, if the account is flagged full" applies only while the vault is reachable.

### VB-18 · Medium · the rule itself fails
**The snapshot's acceptance rule has no room for a clock that is a fraction of a second behind, and the
snapshot has no field for the moment it was issued.**

**Records.** ADR-016 points 1, 3 and 10, and the first test; spec B3.3 (clock).

**What is wrong.**
- The vault sets the expiry "16 days after issue". The edge "rejects one whose expiry is more than 16
  days ahead". If the edge's clock is behind the vault's by more than the time the snapshot takes to
  arrive, every snapshot is more than 16 days ahead and is refused. B3.3 treats an offset of up to 1
  second as healthy. The spec's old rule had room, because the vault could set less than the maximum.
  This one has none.
- Authority needs "a snapshot issued in the last 36 hours". The snapshot's field list has no issue time,
  and it cannot be worked out from the expiry unless the expiry is always exactly 16 days, which the
  acceptance rule does not require.
- The two 36-hour clocks start from different events: the edge counts from the snapshot's issue, the
  vault from the age of the acknowledgement it holds. When a snapshot is installed late, the vault
  believes the edge has authority after the edge has stopped having it.

**Scenario.**
1. The edge's clock is 0.4 seconds behind, which is healthy.
2. The vault issues a snapshot that expires 16 days after issue. It arrives 50 milliseconds later.
3. At the edge the expiry is 16 days and 0.35 seconds ahead. The snapshot is refused. The same happens
   the next day.
4. After 36 hours sending and changes stop. After 16 days the edge answers `451` to all mail.

**Smallest fix.** ADR-016 points 1 and 3: "The snapshot carries `issued`. The edge accepts it when
`expiry` less `issued` is at most 16 days, and `issued` is not ahead of the edge's clock by more than the
5 minutes that B3.3 already allows for skew. Both 36-hour rules count from `issued`, which the
acknowledgement repeats."

### VB-19 · Medium · records disagree
**After a restart the edge cannot know how much each sender network holds.**

**Records.** ADR-019 point 9 ("A commit record holds delivery ids, account ids and hashes, and no
address") and point 3; ADR-008 point 6; ADR-016 point 4; demonstration 1.

**What is wrong.** The cap on a sender network counts what that network holds in the spool. A sealed
record carries the sender's network only inside the envelope, which is sealed to the recipient. The
commit record, by its stated content, does not carry it. After a restart the edge can rebuild each
account's use, because the account ids are there, but not each network's. Either the count starts at
zero after every restart, which makes the cap void across restarts, or the edge keeps the sender's
network of every spooled record somewhere that no record names, which is new data at rest for the threat
model. Demonstration 1 restarts the edge on day three, with this cap deciding whether its load is
accepted.

**Scenario.**
1. On day 3 network X holds 500 MiB.
2. The edge restarts.
3. In one build X now holds nothing and delivers another 512 MiB by day 6. In the other X is still at
   500 MiB. The same load passes one build and is refused by the other.

**Smallest fix.** ADR-019 point 9: "The commit record also carries the sender's network prefix, so that
the cap can be counted again after a restart", with a line in the threat model; or say that the count
starts at zero after a restart.

### VB-20 · Medium · the rule itself fails
**Only two of the vault's refusals have a meaning. Any other can hold an account's mail for ever.**

**Records.** ADR-019 points 7 and 10; ADR-016 point 8; spec B3.2 and B3.3.

**What is wrong.** Two refusals are defined: over quota, which is never final, and no such account,
which is. The vault can refuse for other reasons. Its disk is full (B3.3). The account's database is
being migrated (B3.2). It cannot verify the record's edge signature, or does not accept its seal epoch.
The hash in the end frame does not match. None of these is final, and nothing says what the edge does
next. With "at most one in flight for any one account" and no rule about order, a record that the vault
refuses every time can hold the account's whole queue. The share then fills, the account's mail is
refused, and a move of any of its addresses waits for ever at the gate of ADR-016 point 8.

**Scenario** (the cause in step 1 is an example; no record says either way).
1. After an edge re-key the vault does not accept a record sealed under the retired epoch.
2. The edge sends A's oldest record again, in order, and is refused each time.
3. A's later mail waits behind it. A's share fills. A's senders get `452 4.2.2`.

**Smallest fix.** ADR-019 point 10: a table of every refusal the vault can give at the header frame and
at the end frame. For each: whether it is final, whether the edge goes on to the account's next record,
and whether it alerts. And: "A refusal that is neither over quota nor no such account never holds the
account's other records, and alerts the operator at once."

### VB-21 · Medium · open point judged
**The edge has two persistent stores, and the loss rules are written for one.**

**Records.** ADR-008 point 3; ADR-015 points 6 and 7; ADR-006 point 7; ADR-018 point 6. Part of this is
listed as a gap in `fix-reports/fix-5-records-007-008-015-019-020-later-passes.md`.

**Judgement.** A real hole. The edge keeps the pins and the key file on one volume, and the inbound
spool, staging and the outbound record on the spool filesystem. The rules say "the volume".
- If the spool filesystem alone is lost, or put back to an older state by the host, nothing detects it.
  The vault watches the audit head and `store_head`, which are on the other volume. Mail accepted since
  the older state is gone with no report. An older outbound record has forgotten ids it accepted since,
  so a repeated `Submit` is taken as new and the message goes out twice.
- "`edge-out` starts with no outbound record" makes the edge destroy every submission key, which cannot
  be undone. No record says how "no record" is told from a filesystem that is not mounted yet, or from
  the first start.

**Scenario.**
1. The edge restarts, and the spool filesystem is slow to mount.
2. `edge-out` starts and finds no outbound record.
3. It destroys every submission key and reports the loss. Every accepted submission becomes "outcome
   unknown", and every held one `key-expired`.
4. The filesystem appears, with the record intact.

**Smallest fix.** ADR-008 point 3: "The spool filesystem carries a header, written at the first start,
with an identifier that is also in the key file and a counter that rises with every commit and every
accepted submission. `edge-spool` and `edge-out` do not start without the header. `edge-out` treats the
outbound record as lost only when the header is present and the record is not. The edge reports the
counter in its handshake frame, and the vault treats a counter that goes backwards as it treats an audit
head that goes backwards (ADR-015 point 6)."

### VB-22 · Medium · records disagree
**INV-2 says the edge's own keys live only in `edge-keyd`. Two keys in these records do not, or may not.**

**Records.** ADR-019 point 1 and Consequences; ADR-018 point 6; ADR-020 point 2; spec B1.2 (INV-2).

**What is wrong.** ADR-019 point 1 creates a key that `edge-smtpd` "makes and holds" and "never sends to
another process". ADR-018 point 6 encrypts `edge-out`'s record under "a key in the TPM-sealed key file"
and does not say whether `edge-out` is given that key or asks `edge-keyd` for every read and write.
ADR-019 sends INV-1's new reading through `scr/001` and says nothing of INV-2. The invariants are
absolute under the project's rules.

**Scenario.** An engineer builds staging as ADR-019 point 1 says. The review reads INV-2 by its letter.
The work stops until a change request settles it.

**Smallest fix.** `scr/001` also carries a reading of INV-2: "keys that are sealed to the TPM live only
in `edge-keyd`; a key made for one message and held only in locked memory is not one of them." ADR-018
point 6 says which process holds the key of the outbound record.

### VB-23 · Medium · records disagree
**A second edge is in the spec's V1 and is neither kept nor deferred by the scope record, and these
records are written for one edge.**

**Records.** ADR-020 point 1 (the table); spec B8 ("a twin-VPS emergency MX | v1") and B3.3; ADR-001
point 5 ("where a second edge exists"); ADR-014 point 5 ("lists every edge"); ADR-006, ADR-016, ADR-018
and ADR-019 as a whole.

**What is wrong.** With two edges, authority (ADR-016 point 10) is per edge, and the vault's 36-hour rule
does not say whose acknowledgement counts. A submission accepted by one edge is unknown to the other, so
"answers a repeat from its record" does not stop a second sending. The install-wide outbound cap is
"held there", on each edge, so it doubles. The gate of ADR-016 point 8 must hold on both spools. Each
edge has its own hand-over list and its own copy of the backup record.

**Scenario.**
1. A submission is sent to edge 1, which accepts it and sends it.
2. The link to edge 1 drops before the answer.
3. The vault tries edge 2. The message is sealed to edge 1's key, so edge 2 answers `key-expired`. The
   client seals it again, and edge 2 sends it. The recipients get it twice.

**Smallest fix.** One row in ADR-020's table: "A second edge (the spec's optional emergency MX) | one
edge | the configuration's list of edges stays", and `scr/008` takes it out of V1's feature table.

### VB-24 · Medium · the rule itself fails
**Staging and sessions keep slow senders apart only while fewer than four or five networks are slow, and
the load of demonstration 5 is not defined.**

**Records.** ADR-019 point 3 ("Staging"), the first two rows and the last row of its table, and
Consequences (demonstration 5); spec B5.1 (sessions and timeouts).

**What is wrong.** One sender network may use a quarter of the staging budget, so four slow networks
hold all of it. A fifth sender then has its whole message read and discarded before it is told
`452 4.3.1`. Sessions run out sooner. The pilot has 22 (`min(300, 20 + accounts)` with two accounts), and
one network may hold 5, so five slow networks hold every session. B5.1 gives "10 minutes for DATA". Read
as a total, that bounds one session and lets the same networks come straight back. Read as a wait for
each block, it bounds nothing. These records say which in neither case. Demonstration 5 says "slow, large
messages"; its baselines are listed as a number still to set, but its load is not: how many sender
networks, how slow, how large. With two slow networks it passes. With five the other account receives
nothing. A smaller point: at the 4 GiB minimum, one network's part of staging is 128 MiB, less than the
250 MiB that the starting value was derived from.

**Scenario.**
1. Five networks open five sessions each and send 50 MB messages slowly.
2. No session is left. The reply to the next sender is not stated in these records.
3. The other account's mail waits for as long as they keep it up.

**Smallest fix.** ADR-019, "Numbers still to set": add "the load of demonstration 5: how many sender
networks, how slow and how large", with the measurement that sets it. Say which reading of the 10
minutes holds. State in point 3 that, at the starting values, the separation holds for fewer than four
slow networks.

### VB-25 · Medium · the rule itself fails
**During an outage a sender network at its cap is deferred until its mail bounces, and nobody is told.**

**Records.** ADR-016 points 4 and 5; ADR-008 point 6.

**What is wrong.** The cap counts what a network holds in the spool. While the vault is away nothing
leaves the spool, so the cap becomes a total for the whole outage: 512 MiB for each network in the
pilot. The record says honestly that the promise does not cover a network at its cap, and that a load
from one network is refused near day 5. What it does not provide is a signal. The horizon does not move.
None of the nine notices fires. `doctor` shows the figure only when someone runs it. The operator is
told that reception is good to day 15 while the install's largest correspondent is being deferred.

**Scenario.**
1. On day 5 of an outage network X reaches 512 MiB. From then on its mail gets `452 4.3.1`.
2. About five days later X's servers give up and bounce.
3. There is no notice at any point, and the horizon still says day 15.

**Smallest fix.** ADR-016 point 5: add the trigger "a sender network has reached its cap while the vault
is unreachable", with a count. Point 4: the promise sentence says "from each sender network that stays
under its cap".

---

### VB-26 · Low · invented or unsupported
**Figures stated as settled that have no source and are not listed as numbers still to set.**

**Records.** ADR-016 points 3, 4 and 5; ADR-008 points 4 and 5; ADR-006 point 3.

**What is wrong.** The rule in force is to quote an existing figure or list the number with the
measurement that will set it. These have neither a source in the spec, nor a ruling, nor an entry in
ADR-019's table: the notice after the vault has been unreachable for 6 hours; the spool notices at 70%
and 90%; "at most 4 notices a day"; the WARN below 3 days of cover; the 4 GiB minimum; the "1 day
(slack)" inside the 21 days. Three more are fixed by rulings X-3 and X-4 with no source and no mark of
judgment: the 36 hours, "at least hourly", and the 7-day window for the measured rate. The figures in
ADR-016 points 3 and 5 were in the record before the fixes (commit `5213456`), so the fixes did not
bring them in; they also did not list them. The 4 a day now covers nine triggers, and only two have a
stated order.

**Scenario.** On a day with a restore, a waiting roster, a rebuild and a spool at 90%, the fifth and
later notices are dropped, in an order no record gives. The test "an unsealing failure or an expiry is
not crowded out" still passes.

**Smallest fix.** Move each to ADR-019's table as a starting value marked as judgment, with its
measurement, or cite its source. Give the order of the nine triggers.

### VB-27 · Low · records disagree
**The table of answers at `RCPT` has no order between its rows and lacks five replies.**

**Records.** ADR-016 point 11; ADR-008 point 3.

**What is wrong.** The rows are not exclusive. An address stopped by the vault whose account has no valid
KeyBundle is `550 5.1.1` by one row and `451 4.7.0` by another: a permanent answer against a temporary
one. The same holds for a killed address whose grant cannot be verified. Missing are the replies when
the whole spool or its filesystem is full, when the sender network is at its cap, when no session is
free, and for a message over the size limit (VB-15). The note "accept is still subject to the limits"
covers only the cells that say "accept".

**Scenario.** Two builds answer the first case differently. One bounces mail that the other would have
kept for a retry.

**Smallest fix.** "The first row that applies decides", with the rows in that order, and the missing
replies as rows of a second table. On the two `[OPEN]` cells (FX-36): `550 5.1.1` is consistent, because
retiring a domain is owner-signed and in the owner's list (ADR-013 point 9).

### VB-28 · Low · the rule itself fails
**The return path is kept "with the record", and a record "reported as lost" has no outcome.**

**Records.** ADR-019 points 4, 7 and 8.

**What is wrong.** "Each spooled record keeps the sender's return path"; where is not said. If it is in
the record's own file, then in the case "the record is damaged on the edge's disk", one of only two final
failures, the return path is likely to be unreadable too, and a record that is "absent without that
mark" has no file at all. Neither case is among the reasons for sending no notice, and "reported as
lost" is not one of the four outcomes of "accounted for".

**Scenario.** A spool file disappears after a disk fault. The restart reports it as lost. No notice can
be sent, and the count has no class for it.

**Smallest fix.** ADR-019 point 8: "The sealed return path and recipient are kept in the commit record."
Point 4: "A lost record is handled as a damaged one: removed with an audit entry, and with a notice if
the return path can be read."

### VB-29 · Low · records disagree
**The hand-over list is a new record, at rest on the edge, of who received mail and when.**

**Records.** ADR-019 point 7 and its table (35 days); spec B2 (`received_hour`).

**What is wrong.** The list keeps "the id, account and time of every record" for a starting 35 days. The
spec has the vault keep only the hour. Whether "time" here is exact, and whether the list is encrypted,
is not said, and the threat model's account of what a copy of the edge's disk reveals is not updated.

**Scenario.** Someone copies the edge's disk, which is ADR-015's stated adversary. Before this list they
would learn what is in the spool now. With it they learn five weeks of delivery times for each account.

**Smallest fix.** ADR-019 point 7: "time" is the hour, as in `received_hour`; and `scr/002` names the
list in the threat model.

### VB-30 · Low · the rule itself fails
**Two of the notices have no sender that exists.**

**Records.** ADR-016 point 5; ADR-015 point 3; spec B3.2.

**What is wrong.** When unsealing fails, the notice is sent "by a process that needs no key". No such
process is named. In B3.2's start order nothing starts before `edge-keyd`, and ADR-015 point 3 says the
edge "answers nothing". The full-mailbox notice goes "by the edge's ordinary alerts", which no record
defines; while the vault is away, the direct notice of point 5 is the only channel that works. With the
flag cleared by any `Ack` (VB-17), the notice that is sent "once" repeats.

**Scenario.** The TPM fails. By the letter of B3.2 no edge process runs, and no notice leaves. The
operator learns of it from bounces.

**Smallest fix.** Name the process, say that it runs before `edge-keyd`, verifies the configuration and
sends without a signature straight to the operator address's mail server. Define "ordinary alerts" or
delete the phrase.

### VB-31 · Low · records disagree
**ADR-020 lists two things to settle before primary mail. The other records name more.**

**Records.** ADR-020 point 4; ADR-019 points 6 and 9 and its table; ADR-018 point 6.

**What is wrong.** Besides the second store and the rule about signed backups, these are "settled before
primary mail": how long the vault keeps a delivery id; the time limit for the second store's
confirmation; where the second store is and how a re-keyed edge is admitted to it; and whether the
outbound record is kept there.

**Scenario.** The owner approves primary mail against ADR-020's list while four items are open elsewhere.

**Smallest fix.** ADR-020 point 4 points to ADR-019's table for everything marked "before primary mail".

### VB-32 · Low · records disagree
**"The relay field stays in the schema, empty" against INV-14.**

**Records.** ADR-020 point 1 (push previews); spec B1.2 (INV-14) and B5.8.

**What is wrong.** INV-14 says `ct` "has a fixed size", 3,072 bytes. An empty field is not that, and a
wake-up with an empty `ct` can be told apart from a later one that carries a preview.

**Scenario.** An engineer builds an empty `ct`. The schema test for INV-14 fails.

**Smallest fix.** "The field keeps its fixed size and carries padding only."

### VB-33 · Low · records disagree
**ADR-007 point 8 gives two rules for devices in one paragraph, and tests the narrower.**

**Records.** ADR-007 point 8 ("What the vault does while restricted") and its first test.

**What is wrong.** "It serves no account to any device", and three sentences later "no session for a
device that is absent from, or stopped in, the device list the edge holds". The second is the rule for
after the lift, written in the paragraph about the restricted state. The test checks only "the device
gets no session".

**Scenario.** An engineer takes the narrower rule as the rule and admits a listed device while the vault
is restricted. That is RS-02 again.

**Smallest fix.** Split the sentence: "While restricted: no session for any device. After the lift: no
session for a device that is absent from, or stopped in, the list the vault took from the edge." Test
both.

### VB-34 · Low · records disagree
**Six small seams.**

- "Lifting a suspension restores the same state" (ADR-018 point 7, ADR-017 point 8), while queued
  submissions fail when the queue's time limit runs out during the suspension. *Fix:* "except for
  submissions that failed at the queue's time limit meanwhile."
- `not_before` is the start of a key's validity in ADR-006 point 1 and the hold time of a submission in
  ADR-006 point 8 and ADR-018 point 1, where the vault calls it `hold_until`. *Fix:* one name for each.
- `restored_from` is written "in the install manifest" (ADR-007 point 6) and is not in the manifest's
  field list (point 3). *Fix:* add it.
- ADR-006, ADR-007 and ADR-008 name no change request, though each changes spec text: the hold cap and
  `key_id` in `EmailSubmission/set`; the manifest in B5.5; the spool default and the caps of B5.1.
  *Fix:* name the request in each record's Consequences.
- `init` "refuses a limit above the volume size less the staging budget, the outbound cap and a fixed
  reserve" (ADR-008 point 3). Two of the three have no value, so the test cannot be written yet. *Fix:*
  say so beside the test.
- ADR-018 has no check that the id in the `Submit` frame is the id in the signed body. A repeat is found
  by the first and judged new by the second (ruling X-29 point 9). This belongs to the other reviewer's
  group and is noted here because ADR-006 point 8 relies on it. *Fix:* one more check.

**Scenario** (for the last). A vault sends a message under a frame id that differs from its signed id.
The edge records it. An honest repeat under the signed id is not found by the frame id, fails check 7
and comes back as refused, though the message went out. The member sends again.

### VB-35 · Low · records disagree
**The rebuild window of up to 7 days is longer than the 5 days after which senders give up.**

**Records.** ADR-016 point 10 ("or 7 days have passed") and point 11 (the Rebuild column); ADR-008
Alternatives ("senders give up after about 5 days"); spec B3.3.

**What is wrong.** A record that waits out the whole window at `451 4.3.0` is deferred for longer than
senders keep trying.

**Scenario.** A member claims an alias the day before the edge is lost. It is not in the owner's last
list. It is held until every account has checked its receipt. One member's device is offline for a
week. From day 5 the alias's mail bounces.

**Smallest fix.** ADR-016 point 10 states it as a loss, or the starting value is set under the 5 days
that the same records quote.

### VB-36 · Low · records disagree
**"About 45% headroom" is true for the install and not for an account.**

**Records.** ADR-008 point 1; ADR-019's table (the share is the limit divided by the accounts); ADR-016
point 4.

**What is wrong.** With equal shares each account has its own 45%. An account that receives more than
about 1.45 times the planning rate fills its share before day 14 while the spool as a whole is half
empty (1 GiB against 0.68 GiB for 14 days at 200 messages a day and 256 KiB). The horizon reports this
for each account. The sentence in ADR-008 does not. In the pilot each account has 4 GiB and it does not
arise.

**Scenario.** At the design point one member receives 300 messages a day. Their share fills before the
14 days are up. The install's cover check shows more than 14 days.

**Smallest fix.** ADR-008 point 1 adds: "for the install as a whole; one account's cover is its share
(ADR-016 point 4)."

### VB-37 · Low · open point judged
**Five open points that are small, or already closed.**

- *After a rebuild a suspended account can send until the vault sends the suspension again*
  (`fix-4`, Report 4). Real and small. The edge relays no submission for an account until it is
  released, so the vault has the chance to speak first. *Rule:* "After a rebuild the vault sends every
  suspension and device stop before it relays a submission, and the edge relays none until the vault has
  said that its list is complete." *Scenario:* an account is suspended; the edge is rebuilt; the account
  is released; its device submits before the vault has sent the suspension again; the message goes out.
- *What the edge does at the caps on signatures verified and DNS queries* (FX-25, ADR-019 point 3). Until
  it is chosen, the owner's rule to bound work per message is not met. One choice leaves no message that
  can never be delivered: stop verifying at the cap, record the result as not verified, and accept. A
  temporary refusal fails the same way on every retry. A permanent one bounces mail whose only fault is
  many signatures.
- *The two `[OPEN]` cells* (FX-36): no hole; see VB-27.
- *A roster whose `effective_at` passed unseen* (`fix-5`, Report 3): closed. Ruling X-29 point 1 says it
  waits again, and ADR-015 point 6 follows it.
- *The frame in which the edge reports a lost outbound record:* a name for `spec/evp.md`, and no hole.
  How the edge notices the loss is VB-21.

---

## 4. The failure walks

| # | Case | Outcome as the records stand | Acceptable? |
|---|---|---|---|
| 1 | Vault away 14 days at the pilot's load, then back | Mail is received until the snapshot expires, which is day 15 when the last refresh was a day old. The spool drains while new mail arrives. | Yes, if the snapshot installs at all (VB-18) and the load comes from at least three sender networks |
| 2 | The same, with the edge restarted on day 3 | Keys unseal from the TPM. The snapshot is read from the volume. Staging is cleared. Committed work is kept. What each sender network holds is unknown. | Yes, except VB-19 |
| 3 | The same, with one mailbox flagged full when contact is lost | That account is refused for the whole outage, with its share empty. | No (VB-17) |
| 4 | The same, with one account's share filling | That account gets `452 4.2.2`, which is the stated outcome. Mail addressed to it and to another account is refused whole. | No (VB-01) |
| 5 | The same, with one sender network at its cap | Its mail is deferred and then bounced, with no notice. | No (VB-25) |
| 6 | The same, with a submission in flight when contact is lost | The edge forgets the outcome when the key is destroyed. The message is stuck or sent twice. | No (VB-02) |
| 7 | Back after more than 36 hours, with an address moved meanwhile | The move waits until the older records of the previous account have left. Other accounts' moves go through. | Yes |
| 8 | Vault restored with the tool from the newest backup | Restricted. The revoked device stays out. Differing addresses get `451`. Mail acknowledged after the backup is lost and listed (H38). Nothing is defined after the lift. | Partly (VB-10, VB-11) |
| 9 | Vault restored from an older backup, then from the newer | The outage's mail is lost. | No (VB-03) |
| 10 | Vault rolled back without the tool | Not detected. The revoked device reads mail. A cancelled message is sent. Snapshots are refused. | No (VB-04) |
| 11 | Restore after the owner key was lost with the vault | The lift cannot be reached. | No (VB-05) |
| 12 | Restore with an account created after the backup | Its mail is deferred until the lift and bounced after it. | No (VB-06) |
| 13 | Restore with submissions held, queued or sent | Right while the edge still holds the id. Offered again when it does not. | Partly (VB-13) |
| 14 | Restore during the 72 hours of a waiting roster | The restore waits. The snapshot is renewed. Reception goes on. | Yes |
| 15 | Edge loses its TPM; volumes intact | The edge does not start. Senders retry. The owner re-keys. The pin store is rebuilt. The spool is delivered. Return paths are lost (H41). Sent submissions are "outcome unknown". | Yes for the pilot, except VB-12; mail bounces if the re-key takes longer than senders retry, which is stated |
| 16 | Edge loses the volume with the key file | As case 15. | As case 15 |
| 17 | Edge loses the spool filesystem alone, or it is rolled back | Not detected. Mail is lost with no report. A late mount destroys the submission keys. | No (VB-21) |
| 18 | Edge loses both | The spool is lost, which is accepted for the pilot only. Re-key and rebuild. | Yes for the pilot |
| 19 | Edge crashes during `DATA` | Staged bytes cannot be read and are deleted at the start. The sender retries. | Yes |
| 20 | Crash after sealing, before the commit record | The pieces are removed at the start. The sender retries. No duplicate. | Yes |
| 21 | Crash while the commit record is being written | It is under a temporary name and counts as absent. As case 20. | Yes |
| 22 | Crash after the commit record is durable, before `250` | Both recipients are delivered. The sender retries and both get a second copy. Stated and accepted. | Yes |
| 23 | Crash after the vault's `Ack`, before the departure mark | The record is sent again, recognised by its id, acknowledged and stored once. | Yes |
| 24 | Crash between the mark and the list entry | Undefined if they are two writes. | Minor (VB-12) |
| 25 | Commit record damaged after it was written | Every recipient's record is deleted, silently. | No (VB-07) |
| 26 | No declared `SIZE`, nine recipients | The ninth gets `452 4.5.3` and is served in a second transaction. | Yes; with exactly eight at the size limit it depends on the unit (VB-16) |
| 27 | Declared `SIZE` at a bucket's edge, many recipients | Refused after `DATA` on every attempt. | No (VB-16) |
| 28 | Vault and edge both lost | Deadlock. | No (VB-08) |

## 5. The five demonstrations

1. **Fourteen days without the vault.** It cannot be run as the records stand, and the records say so:
   the published load is not set. More is missing. On the records' own figures the load must come from
   at least three sender networks (1.4 GiB over 14 days against 512 MiB for each network). The count
   after the restart on day three depends on VB-19. "Account for every accepted message" has nothing
   independent to count against (VB-12). The host needs a TPM that no free offer provides, which is the
   owner's decision. Once those are settled the walk passes.
2. **A two-recipient write interrupted at every boundary.** It can be run once `scr/004` gives the spool
   layout. Every boundary has a determined outcome (cases 19 to 23). Expect, and do not count as a
   failure, the two second copies of case 22. Add case 25 as a boundary, because it fails today.
3. **Nobody sends as another member.** It belongs to the other reviewer's records. Nothing in these seven
   blocks it.
4. **Restore an old backup.** It cannot be run end to end. The first step, linking the restored vault to
   the edge, is not written (VB-09). The comparison that decides which addresses are deferred is not
   written (VB-10). No test looks at the device, the address or a suspension after the lift (VB-11). The
   parts that are written do pass on paper: the vault starts restricted, the device gets no session, a
   stop held by the edge is kept, and the tool names the gap from the edge's copy and from the owner's
   app.
5. **One full mailbox, slow large messages, and a restart during outbound delivery.** The second half
   can be run and passes: ADR-018 point 6 records each recipient's outcome before the next. The first
   half needs its baselines measured, which is listed, and its load defined, which is not (VB-24). With
   the vault present the full mailbox is handled rightly: the vault refuses at the header frame, the
   edge sets the flag, later mail is refused at `RCPT`, and the other account's records are not delayed.

## 6. What I checked and found sound

- **The arithmetic.** ADR-008's table (0.24, 2.4 and 12.2 GiB a day; 3.4, 34 and 171 GiB for 14 days),
  "about 3 days", "about 16 hours" and "about 45% headroom". ADR-006's 21 days, four keys, "13 to 21
  days", and the alternative's 44 days and seven keys. Sixteen days less 48 hours. "Refused near day 5".
  One eighth of 8 GiB, and five sessions at 250 MiB within a quarter of it. "One eighth" at the 4 GiB
  minimum. The one figure that fails is "eight recipients fit" (VB-16).
- **The claims.** Every row of `resolutions.md` that names these records and says "Fixed" or "CTO
  decision" is in the text it names, in the points, the tests and the Consequences, with these
  exceptions: RS-06 item 2 (VB-09); the "deletion" of RS-02's fix (VB-06); ST-16 and FX-28, whose text
  was applied and is itself faulty (VB-15, VB-16); ST-04 and ST-06, the same (VB-07, VB-01).
- **Installing a snapshot** (ADR-016 point 3): written, synced, renamed, directory synced, then
  acknowledged. A power cut leaves one whole snapshot.
- **The order of one commit** (ADR-019 point 4) and every crash boundary except damage after the fact.
- **No duplicate after a lost acknowledgement:** ids without an age limit, and `Ack` before the quota
  check.
- **"A record leaves the spool in two ways only"** is said the same way in ADR-013, ADR-015, ADR-016 and
  ADR-019, and nowhere is accepted mail deleted because of its age.
- **The gate on reconnection** (ADR-016 point 8): per address and previous account, so one mailbox does
  not hold other accounts' moves, and an admin has ways to end a wait.
- **Restart without the vault** (ADR-015 points 1 to 3) and the replacement of the key file.
- **The "four things"** are worded the same in ADR-007, ADR-016 and the rulings. The 36-hour rule is
  worded the same in ADR-009, ADR-016, ADR-017 and ADR-018. The snapshot's contents are the same in
  ADR-013 point 8 and ADR-016 point 1.
- **The scope table** of ADR-020 matches what the directive defers, apart from the second edge (VB-23).
- **The invariants.** INV-1: the reading for staging is stated and its test extended. INV-6 and INV-16:
  a missing or expired KeyBundle gives `451 4.7.0`. INV-7: the hand-over list, the commit record and
  the audit entries hold no address. INV-8: nothing in these records starts a process without a signed
  configuration. INV-2, INV-4, INV-9 and INV-14 are touched by VB-22, VB-09 and VB-32. The others are
  not affected by these records.
- **The owner's rules.** Streaming into encrypted staging, one commit before `250`, delivery from
  committed work only, no deletion at day 14, and no notice to a null return path are all in the text.
  Two rules are met only with a stated exception that the CTO decided (H38, H41), and "bound work per
  message" is not yet met (VB-37).

## 7. What I did not check, and why

- **The cryptography** of staging, of the return-path sealing and of the TPM policy. It needs the B6.9
  review. I did not verify whether sealing to the Secure Boot state has hazards of its own.
- **The seven records of the other group** (ADR-001, 003, 009, 013, 014, 017, 018) beyond the points
  cited here. VB-05, VB-08, VB-09 and the last item of VB-34 reach into them and should be read with the
  other reviewer's report.
- **The change requests.** `scr/README.md` plans ten and none is in the tree.
- **`spec/facts.md`, the D20 host check and `docs/plan.md`.** The host figures in ADR-015 are taken as
  given.
- **Whether 256 KiB a record is realistic.** There is no measurement, and the record says so.
- **The sealing overhead in bytes** (VB-16) and the reading of "10 minutes for DATA" (VB-24). Both
  findings say what rests on them.
- **Client behaviour** and the vault's own commit path, except where these records touch them.
- **ADR-004, 005, 010, 011 and 012,** which are deferred or outside the task.
- **Anything by running it.** No code exists. Every walk is on paper.
