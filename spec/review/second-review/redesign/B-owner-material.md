# Design B: how owner-signed material arrives and comes into force

Status: draft for attack by an independent reviewer. Nothing here is accepted. Date: 2026-12-28.

**The design in five sentences.** Everything that the owners sign for a server travels as a file
that the operator places on that server. The signatures authenticate the file; the way it got there
does not. A server that is being set up is told which roster is in force, because whoever sets it up
controls it anyway. Everyone who already holds a roster counts the 72 hours alone, from the moment
they first verified the new one. The device that holds an owner key never connects to anything.

**Where the direction needed a reason or an addition.**

- "The owner's tool gives a new edge the roster in force" reopens FX-41 and VA-17 if a person who is
  not in control of the host can do it. Here only root on the host can, once, while the host is
  blank. Section 3.1 says why that gives a thief nothing new.
- Direct delivery repairs the edge's side only. The vault has the same deadlock after a restore
  (VB-05, VB-09). The same rule is applied to it.

---

## 1. Scope

**It replaces:**

- ADR-014 point 4, "The 72 hours", except the length and the right to cancel; point 5 from "The
  first setup, in order" to its end; point 6; and in point 7 the sentences that stop seal epochs and
  restore lifts while a roster waits.
- ADR-001 point 1, where the pin of the roster is described; the sentences in points 4 and 7 on
  `effective_at` and on the roster handed over.
- ADR-015 point 6, "The roster".
- The `Config` frame from the vault to the edge.
- Rulings X-8 points 2 and 4, X-16 point 5, X-20 point 5, X-23, X-29 points 1 and 15. In X-21 point
  4 only the part that blocks seal epochs and lifts.

**It does not touch:** who may sign what (ADR-014 point 3); the threshold; what the recovery sheet
can do; the mutual veto of H35; founding an install again; owner-signed grants and delegations,
which still travel through the vault to the edge (ADR-013).

---

## 2. Parties and what each holds

| Party | Holds | Learns of a new roster |
|---|---|---|
| Owner device, with the owner's tool | The owner key; every roster, configuration and list it signed | It signs or imports it |
| Edge | Pin store: the roster in force, the chain, a waiting link with its clock | From a placed file only |
| Vault | The same facts, in `system.db` | From a placed file only |
| App | The same facts, in its own store | From the vault |
| Operator | A login on each host; root for setting one up | |
| Owner client (the mail app of an owner's account) | The daily list, receipts, requests waiting for a signature | From the vault, like any app |

A *verifier* is the edge, the vault or an app.

**The hand-over file.** A plain container. It has no signature of its own and is not a new kind of
signed record. It holds any of these, each signed on its own: roster links, a configuration, a list
for a rebuild (design A), a restore lift, and unsigned bodies that a list names by hash. The
operator places it at a fixed path on the host and runs one command that reads it. SSH copy is the
usual way. A USB stick at a console works too.

**What authenticates it.** Towards the host: the signatures, checked against the roster the host has
in force. The channel is not trusted. Somebody who can only place files can replay old ones, and old
ones are refused by serial and version.

**The other direction is different.** When the owner reads a new host's keys, the channel *is* what
authenticates them. That stays as ADR-014 point 5 has it: over SSH with the host key checked at the
console, or by comparing the fingerprint on the console.

**The configuration gains one thing:** the vault's link keys (its EVP certificate key and its
WireGuard key), beside the three keys of each edge. INV-9 asks for pins both ways, and no record
said where the edge gets its pin.

---

## 3. The state tables

### 3.1 A host

This table is for the edge. The vault has the same three states, with "accepts links from the edge
and from apps" in place of mail.

| State | Event | Who, and what proves it | Next state | Inbound mail | Submissions |
|---|---|---|---|---|---|
| **Blank.** No configuration; nothing starts (INV-8) | *Provision:* a file with the roster chain, a mark for the link that is in force, and a configuration valid under it | Root on the host, once. The host checks every signature in the chain and in the configuration | Keyed | No listener. Senders try again | None |
| **Keyed.** It has made its own keys and shows their fingerprints. The configuration does not list them | *Listed:* a file with a higher configuration that lists exactly these keys and, for an edge, a first list for this epoch (design A) | The operator. Signatures under the roster in force | Serving | No listener | None. No link from the vault |
| **Serving** | *Update:* a file with a roster link, a configuration, or both | The operator. Signatures; section 3.2 decides when it takes force | Serving | As design A and ADR-016 say. **A waiting roster changes nothing** | The same |
| Serving | *Provision* | Anyone | Refused. The pin store is not blank | No change | No change |

*Why a blank host may be told.* A blank host has no memory to check the claim with. Making it wait
72 hours protects nothing: the person at its console has root, can run other software on it, and can
read all mail that reaches it. A thief with the sheet and root on a new edge gets an edge that
trusts his roster. The vault and the apps do not. They hold the old roster and wait, so they refuse
the configuration that lists his edge. "The delay is always counted by somebody" (X-29 point 1)
stays true, and the somebody is every party with a memory. If no host with a memory is left, the
apps still count.

*Reading back.* After each file the owner's tool compares what the host reports with what it signed:
the hash of the roster in force, of a waiting link, of the configuration, and of the list. The
report comes back as a file or on the console. This is how a truncated roster chain on a blank host
is found.

*Judging a file.* Roster links first, then the configuration, then the list or the lift. Each is
accepted or refused alone, and the command prints which. Each accepted item is written, synced and
renamed into place, as ADR-016 point 3 does for a snapshot. A configuration with the version the
host already holds and another hash is refused with an alert. One more than 1,000 above it is
refused.

### 3.2 A roster link, at one verifier

A *quick* roster is signed by the threshold of owner keys and leaves both recovery keys alone. A
*delayed* roster is signed by the owner recovery key, or changes a recovery key.

| State of the link | Event | Who, and what proves it | Next state | Which roster decides meanwhile |
|---|---|---|---|---|
| Unknown | A quick roster arrives, next serial, naming the last link by hash | Its signatures | **In force** at once | The new one |
| Unknown | A delayed roster arrives, next serial, naming the last link by hash | Its signatures | **Waiting.** The verifier stores the moment by its own clock | The old one, with all its powers |
| Waiting | 72 hours have passed since the stored moment, and no valid cancellation is held | The verifier's own clock | **In force** | The new one |
| Waiting | A cancellation that names this link arrives | An owner key of the roster in force, for a link signed with the sheet. The owner recovery key of the roster in force, for an owner-signed link that changes a recovery key | **Cancelled.** Everything behind it is void. The cancellation is the last link, and the next roster names it and takes the next serial | The old one |
| In force | A cancellation that names this link arrives | Anyone | Refused, with an alert | No change |
| Waiting or in force | A second valid successor of the same earlier link | Anyone | Refused, with an alert. The first one verified stands | No change |
| Waiting | Links or a configuration signed under the waiting roster arrive | Their signatures | Stored behind it. They take force when it does, never before. Of several configurations the highest is kept | The old one |

**Three rules that follow.**

1. *A successor shortens nothing.* What stands behind a waiting link waits with it.
2. *One wait for a chain received whole.* Each delayed link has a clock of its own, started when
   this verifier first verified it. A verifier that receives a long chain at once starts all of its
   clocks at once, and is done after one period of 72 hours.
3. *Waiting stops nothing.* Seal epochs, rebuild lists and lifts can be signed under the roster in
   force while another waits. The old rule let whoever kept a roster waiting block them.

**What an app shows and does while a link waits.** It shows "the owners of this install are
changing", with the time left, so a member can ask the owner. It goes on under the old roster: it
reads mail, receives, and sends to the edge it knows. If the only configuration it can use for the
current edge stands behind the waiting link, it cannot check that edge's keys. It then shows new
mail as "not verified yet" and sends nothing until the wait is over.

*A louder warning.* While a link waits at an app, the app looks at the next fresh receipt of an edge
it already trusts. If that receipt shows neither this link in force nor this link waiting, the app
says: "your server has not been told of this change; speak to an owner before you go on". It is a
warning and never a gate, so no wait depends on a receipt.

**Forks.** Two verifiers can end up apart: a cancellation reaches one just before its 72 hours end,
and another just after. Nothing merges them. Apps see a roster hash in the receipt that is not their
own, and warn. The host that took the wrong roster is made blank and provisioned again. To avoid it,
a cancellation is placed on every host that has the waiting link before it is sent anywhere else,
and the tool reads each host back.

### 3.3 First setup

1. On the owner device: make the owner key and the sheet. Enter the words again. Sign roster 1.
2. On the vault host: `init` takes the owner's public keys and makes the vault's keys. It writes a
   request file with the domains and the vault's link keys.
3. The tool signs configuration 1: install, domains, the vault's link keys, no edge.
4. Provision the vault and the edge with roster 1, marked in force, and configuration 1. Both start
   under a signed configuration (INV-8).
5. The edge makes its keys. The owner checks the fingerprints of all three with the edge itself.
6. The tool signs configuration 2, which lists them, and a first list for epoch 1 that is empty and
   has `finished` set.
7. Place the file **on the edge**. It is *serving*. Place it on the vault. The vault pins the edge
   from it and dials.

Configuration 2 never travels over the link that it opens. The same steps serve every re-key:
"configuration 1" is then whatever configuration is newest, and it need not list the new edge.

### 3.4 One order for replacing a host

This is for the edge, for the vault, and for both, whether or not a roster is waiting.

1. **Settle the roster.**
   - If the keys of the roster in force can still sign, go to step 2 under that roster. If another
     one is waiting, first cancel it, or put it in the file as waiting.
   - If they cannot, sign a new roster with the sheet and place it on every host that is still
     running. Wait until those hosts report it in force. If no host is left, there is nothing to
     wait for here.
2. **Provision** each missing host with that roster marked in force, and the newest configuration.
3. **Check** the new host's keys with the host itself.
4. **Sign and place** the next configuration on every host, the edge first. For a new edge, add the
   list of design A. For a restored vault, add the lift when design C allows it.

A host is never provisioned under a roster that a running host still holds as waiting. That is the
whole rule for VA-04.

### 3.5 How an owner device gets what it must sign

The owner device has no address, no certificate and no connection. Two files pass between it and the
world.

| What | The request file comes from | The signed result goes to |
|---|---|---|
| A grant or a delegation | The owner's mail app. It holds the request and who asked | Back to the owner's mail app, which sends it to the vault as an ordinary call with its own device certificate |
| A roster, a cancellation, a configuration | The tool itself, or a host's request file with its public keys | The hosts, as a hand-over file. The vault then serves it to apps |
| A list for a rebuild | The owner's mail app (daily list and receipt) and the members' cards | The edge |
| A restore lift | The restored vault, which writes the differences to a file | The restored vault and the edge |

Before it signs, the tool shows in words what the signature will do. It verifies every signed object
in the request itself and marks the rest "not proven". It never shows only a hash.

So the vault needs no fifth identity (ADR-009 point 2), and a restricted vault need not serve
anybody to receive its lift. A file placed on a host is an act of its operator, not a call, so I
read INV-4 as not touched. Section 9 asks for that reading to be confirmed.

---

## 4. Attacker table

"Sheet" is the *owner's* recovery sheet. "Threshold" is the roster's: with one or two owners, one
owner key is the threshold.

| # | Party | Incoming mail, outgoing mail, addresses | What the member sees | Stopped by, or residual |
|---|---|---|---|---|
| 1 | Member's copied device, or a member's replaced recovery sheet | Nothing here. Neither signs owner material | Nothing | See design A |
| 2 | Sheet alone | Nothing. It can sign a roster but place it nowhere | Nothing | Section 2: files need a login |
| 3 | Sheet and a login on a running host | A roster that waits there 72 hours in the open. If no owner key cancels it, it is in force on that host | Nothing until the vault serves it. Then the notice, for 72 hours | Section 3.2; the operator notice (ADR-016 point 5); a cancellation |
| 4 | Sheet and root on a blank edge | An edge under his roster. The vault and the apps refuse it. Mail that senders bring there he could read with root alone | Receipts stop or fail to verify | Section 3.1. Residual: the edge host |
| 5 | One owner key, threshold 2 or more | Signs configurations, grants and moves, as today. Cannot change the roster or sign a rebuild list | A moved address, at the next receipt check | ADR-014 point 3 |
| 6 | Threshold of owner keys, with a login on the hosts | Everything the owners can do: remove other owners at once; list any keys; design A row 5 | Changed roster and seal epoch | **Residual.** In a household this is one key and one person |
| 7 | A removed owner key alone | Nothing. A late cancellation is refused wherever the new roster is in force | Nothing | Section 3.2 |
| 8 | A removed owner key and the vault | Nothing against the edge or an app that has the new roster. An app that has not seen it can be kept on the old one: shown false edge keys, it seals its outgoing mail to them and believes forged receipts | A new seal epoch. The owner can compare the roster fingerprint shown in the app | **Residual**, for a recovering app and one that was offline |
| 9 | Vault | Withholds rosters and configurations from apps. Cannot forge one, and cannot affect the edge | A receipt whose roster or configuration is newer than the app's own: a warning at once (ADR-001 point 4) | Signatures; receipts. Residual: delay |
| 10 | Sheet and vault | Shows the apps a new roster, keeps the owner's app and the cancellation in the dark, and after 72 hours lists false edge keys to the apps. Reads their outgoing mail. The true edge is not touched, so incoming mail and addresses are safe | For 72 hours: "the owners are changing". Then a new seal epoch. Receipts of the true edge still show the old roster | **Residual.** Narrower in effect: the true edge never takes his roster, and every app must show the notice. Weaker in one way: the edge's own notice (ADR-016 point 5) does not fire, since the edge never sees the link. The louder warning in section 3.2 is what replaces it |
| 11 | One owner key and vault | As today: lists a false seal key, reads outgoing mail sealed to it, forges receipts | A new seal epoch | Residual stated in ADR-014 point 8 |
| 12 | Sheet and one owner key (a sole owner) | The whole install, after 72 hours for the sheet and at once for the rest | The notice | Residual. Found the install again |
| 13 | Stolen owner key against the sheet, or the reverse | Each cancels the other's roster (H35). Rebuilds and lifts are no longer blocked meanwhile | Repeated notices | H35 stands |
| 14 | Edge host (root) | Reads SMTP in the clear. Can show any roster in its receipts | A mismatch with the app's own roster | Residual the spec accepts |
| 15 | Edge host and vault | Row 14, and withholding | "Edge unreachable", or a mismatch | Residual |
| 16 | Delegated administrator, alone or with the vault | Nothing here. Can invite a member with a false roster fingerprint, since the invite carries the anchor | The new member sees nothing at first | Residual that exists today: whoever makes the invite is trusted for it |

---

## 5. The findings, replayed

### VA-04, scenario A: sole owner's device and the edge both lost

1. The roster in force, R1, lists only the lost key.
2. The owner signs R2 with the sheet. It lists a new key.
3. Section 3.4 step 1: R1's key cannot sign, so R2 is placed on the vault, which is running. The
   vault starts its clock. It serves R2 to the apps, and each starts its own.
4. After 72 hours the vault reports R2 in force. Nobody needed a receipt. **The deadlock ends
   here.**
5. The new edge is provisioned with R2 marked in force. It makes its keys. The new owner key signs
   the configuration that lists them, and the list of design A.
6. The file goes on the edge, then on the vault. The vault knows the signer, pins the edge and
   dials.
7. An app that was online has R2 in force by then. One that comes online later waits its own 72
   hours, reads its stored mail meanwhile, and cannot send until then.

Mail is deferred for the 72 hours and the time of the rebuild. Senders try for about 5 days, which
leaves about 2 days for the rebuild. If a second owner key had been kept, step 3 would not wait.

### VA-04, scenario B: later, after the sheet was once used

R2 has long been in force. The edge is then replaced, under a configuration signed by a key that
only R2 lists.

- *A vault restored from an older backup* is provisioned by the operator with R2 in force. No wait.
- *An app that recovers with the words* pins the older roster from its wrap. It receives the chain
  and waits once, 72 hours. It can read stored mail. It then trusts the edge.
- *A newly enrolled app* gets the fingerprint of the roster in force from the invite, not that of
  roster 1. No wait.
- *A device that was offline* is as the recovering app.

No case needs a receipt from an edge it does not trust yet.

### FX-58: two rosters with the sheet

1. A thief with the sheet signs R2, listing his key, and with that key R3.
2. He gets both to a verifier that has R1 in force.
3. R2 waits. R3 is stored behind it. **The successor gives R2 nothing.**
4. An owner key of R1 cancels R2. R3 is void with it.
5. If nobody cancels within 72 hours, he has won, as the sheet's design says. That is a wait in the
   open, not a shortcut.

### FX-12: the removed key cancels

1. R2 removed key K1, by the sheet. R2 is in force everywhere.
2. The edge is rebuilt. The holder of K1 signs a cancellation of R2.
3. The new edge was told that R2 is in force. The cancellation is late and is refused. **Stops
   here.**
4. The vault, running or restored, is the same. An honest vault therefore never passes the
   cancellation on.
5. A recovering app that has R1 in force and sees R2 waiting would accept the cancellation. Only a
   compromised vault would show it one. That vault could as well hide R2. This is row 8, a residual.
   It cannot be closed by signatures: to an app that knows only R1, a rightful and a late
   cancellation look the same.

### VA-05: the configuration that lists the edge's keys

1. The owner signs configuration 1. The edge is provisioned with it and shows its fingerprints.
2. The owner checks them and signs configuration 2.
3. The file is placed on the edge itself. **Stops here:** the edge does not need the link to receive
   what opens the link.
4. The edge holds a configuration that lists it, and a first list. It serves. The vault gets the
   same file and dials.
5. The test "it serves after version 2" can pass. At a re-key the steps are the same.

### VB-05: a new roster while the vault is restricted

1. A burglary takes the vault and the only owner key. The sheet and the edge remain.
2. The owner restores the vault on new hardware. She signs R2 with the sheet.
3. Section 3.4 step 1: the edge is the host still running. R2 is placed **on the edge, by file**. No
   frame from the vault is needed. The edge starts its clock.
4. For 72 hours the edge goes on receiving under its snapshot, which is valid for 16 days from its
   issue. The restored vault has no link yet.
5. The edge reports R2 in force. The restored vault is provisioned with R2 in force.
6. The new owner key signs a configuration that lists the vault's new link keys. It goes on the
   edge, then on the vault. The link comes up.
7. The vault reconciles, writes the differences to a file, and the owner signs the lift. The edge
   can verify it, because R2 is in force there. **The lift is within reach.**

Remaining cost: apps that had only R1 count their own 72 hours. Those that were online cannot have
seen R2 before the vault was back, so their wait starts then. Section 9 gives this as an open point.

### VB-09: how a restored vault reaches the edge

1. The vault's link keys are not in the backup. The restored vault makes new ones, as a keyed host
   does.
2. The owner device opens the identity backup with the sheet. The identity key goes to the new host
   on the medium that carries the hand-over file. It is a secret, so it is not in the file itself
   (section 9).
3. The vault is provisioned with the roster chain and the newest configuration. It verifies them
   from roster 1. So it can pin an edge that was re-keyed after the backup.
4. The owner signs a configuration with the vault's new link keys and places it on the edge. The
   edge now refuses the old keys and accepts the new ones. INV-9 holds both ways.
5. Somebody who holds only the repository password can start a host, but its link keys are in no
   configuration. **The edge refuses it.**
6. The owner's device is known by what it signed, not by the restored device index.

### VB-08: both hosts lost

1. The vault and the edge are gone. The owner device or the sheet remains.
2. *Settle the roster.* If the owner key remains, nothing changes. If it is lost, the owner signs R2
   with the sheet. No host is running, so there is no host to wait for.
3. *Provision both hosts* with that roster marked in force and the newest configuration, from the
   owner device's own copies. Neither host asks the other for anything. **The first circle, a vault
   that needs the edge's configuration and an edge that needs the vault's replay, ends here.**
4. *Check the keys* of both: three on the edge, two on the vault.
5. *Sign one configuration* that lists all five, and the list of design A. Place the file on the
   edge, then on the vault. Each pins the other from it, and the link comes up.
6. The edge fills its store from the list and from the bodies in the file (design A).
7. The vault, still restricted, takes the edge's store, and the owner signs the lift, which is
   placed
   by file. Design C must allow this step.
8. If R2 was needed in step 2, every app still counts its own 72 hours. A thief with the sheet gains
   two hosts of his own by this path, and no app that trusts them before that time.

### The other findings

| Finding | Outcome | Why |
|---|---|---|
| VA-07, VA-08, VA-15, VA-16, VA-18 | Design A | |
| VA-11 | Not touched | A release is not owner material |
| VA-12 | Not touched here | Founding again uses section 3.3 with a list that is not empty (design A) |
| VA-14 | Closed by this design, if the reading of INV-4 is confirmed | Section 3.5. "On their phone" in ADR-013 point 6 must go |
| VA-17 | Closed by this design for rosters | No receipt is needed to show a roster in force, so nobody has to judge one. For facts the edge made, see design A |
| VB-35 | Design A | |

---

## 6. Stored facts

| Fact | Used by | Where it is stored |
|---|---|---|
| Whether the host is blank, keyed or serving | 3.1 | Follows from the pin store (on the vault, `system.db`): no configuration; a configuration without its own keys; one with them |
| Fingerprint of the first roster, and the whole chain with cancellations | 3.2 | Edge: pin store. Vault: `system.db`. App: its own store |
| Which link is in force, and whether by provisioning or by its own count | 3.2, read back | The same |
| For each delayed link: the moment first verified | 3.2 | The same, written before the link counts as received |
| Links and the one configuration behind a waiting link | 3.2 | The same |
| Configuration: version, hash, `roster_serial` it was signed under | 3.1 | The same |
| The edge's three keys and the vault's two link keys | Pins both ways | The owner-signed configuration |
| The host's own private keys | *Keyed* | Edge: the TPM-sealed key file. Vault: its key store, not in the backup |
| The roster fingerprint an app starts from | 3.2 | The invite, for a new account. The wrap under the recovery words, for recovery. The sealed link message, for a second device |
| `roster_serial` and hash of the roster **in force**; `pending_roster` and the end of **the edge's own** wait | Warnings in apps | `PinReceipt`. The app never uses the edge's time as its own |
| Everything the owner device has signed | Read back; the next version number | The owner device |

*The clock.* A verifier uses its own. If its clock is found earlier than the stored moment, the wait
starts again from the new reading. A clock set forward ends the wait early. Whoever can do that
controls the host or the device.

---

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| Wait of a delayed roster | 72 hours | ADR-014 point 4, ruling X-8 point 2. A judgment (VA-23) |
| Threshold | 1 with one or two owners, 2 with three or more | ADR-014 point 2 |
| Largest jump of a configuration version | 1,000 | ADR-014 point 3 |
| Life of a snapshot | 16 days from issue | ADR-016 point 1 |
| How long senders retry | About 5 days | ADR-002 Context |
| Warning when the edge's roster or configuration is behind the app's | 24 hours | ADR-001 point 4 |

**Numbers to set:**

- *Links and size of one hand-over file* (INV-5). Number to set. Too low, and an install with a long
  roster history cannot be provisioned. Too high costs memory on a small host.
- *How long an app waits for a configuration that stands behind a roster before it tells the member
  to call the owner.* Number to set. Short alarms people in every honest change. Long hides a
  withheld file.

---

## 8. What it costs people

**First setup:** two visits to the edge host, one with roster 1 and configuration 1, one with
configuration 2. One to read the keys in between. The same on the vault. The older design had the
same visits to the edge and could not finish.

**Every change of the roster or the configuration:** one file, placed on both hosts. The older
design sent it through the vault with no visit. This is the main new cost. For a household that
changes its configuration rarely it is small. For an organisation with many changes it would not be.

**Replacing a host:** section 3.4. With a second owner key: no wait. With only the sheet: 72 hours
first.

**Members:** nothing, except a notice while the owners change. A member who recovers with an old
sheet, after the owners once used theirs, waits up to 72 hours before sending.

---

## 9. Open points and changes elsewhere

**What I could not make work as directed.**

- *"Each verifier counts from when it first verified the roster"* has no meaning on a blank host,
  which has never verified anything. The nearest thing that works is that root tells it, once. It
  rests on one claim: root on a new edge already has everything that a false roster there would
  give. A reviewer should attack that claim first.
- *Apps have no direct path.* They still get rosters through the vault. A compromised vault can keep
  an app on an old roster (row 8). The only check that does not pass through the vault is that
  people compare the fingerprint the app shows.

**Open.**

1. *Scenario VB-05 and the apps.* Apps cannot see R2 until the restored vault is back, so they lose
   up to 72 hours more before they can send. A member could instead type or scan the fingerprint of
   the roster in force, given by the owner in person, as an invite does. I left it out, since it is
   one more path and one that a caller could misuse.
2. *Reading of INV-4.* Section 3.5 treats a placed file as an act of the operator. If the CEO reads
   INV-4 more strictly, the command that reads the file needs a declared exception.
3. *How the identity key travels* from the owner device to a restored vault host. ADR-007 point 7
   says that it is handed over, not how. It is a secret on a removable medium in this design, unless
   it is sealed to the new host's key. That would be a new use of a key, so I leave it to the
   cryptographer.
4. *A configuration signed by a key that was since removed* stays in force until the next version
   (ADR-014 point 3). The tool should always sign a new configuration together with a roster that
   removes a key. I made that a habit of the tool, not a rule of the verifier.
5. *Two owners with a threshold of 1* can each sign a quick roster first. The first one verified
   stands, and hosts may differ. Section 3.2, "Forks", is the only remedy.
6. *A second edge* needs its own file at every change. One that is missed shows in the receipts.

**What this needs from design C (the restricted vault).**

- A restored vault starts *blank* and is provisioned by file. It takes no roster and no
  configuration from the edge or an app.
- The rule "no restore can be lifted during the 72 hours" goes. A lift is valid if the edge and the
  vault both have its signer's roster in force.
- The lift reaches the vault and the edge as a file. The vault may also relay it.
- The differences that the owner must see are written to a file by a command on the vault host. The
  "reconciliation calls" for owner devices are then not needed.
- A restricted vault may still serve rosters, cancellations and configurations to apps, so that
  their clocks can start.

*What design C says back,* read in its draft of 2026-12-28. The hand-over file also carries the
owner's decisions beside the lift. The restore tool clears the roster, configuration and link keys
that came with the backup, or the vault is not *blank*. The lift goes by file only, so the vault
need
not relay it. C does not take the last point of the list above: a restricted vault serves no app at
all. The cost is the longer wait of open point 1. The CTO should choose.

**Records that must change to match.**

| Record | Change |
|---|---|
| ADR-001 | Point 1: the invite names the roster in force; how the pin is set. Point 4: meaning of `roster_serial`, `pending_roster` and `effective_at`. Point 7: refer to design A |
| ADR-002, ADR-008, ADR-019 | No change from this design. `spool` and `durability` settings reach the edge by file |
| ADR-007 | Point 7: link keys are not in the backup. Point 8: the lift, the source of the roster, the 72 hours, how the owner device takes part |
| ADR-009 | Point 2: no fifth identity; delete "Owner devices may reach the reconciliation calls only" |
| ADR-013 | Point 6: "one confirmation on their phone" becomes a signature on the owner device |
| ADR-014 | Points 4 to 7 as in section 1; the vault's link keys in the configuration |
| ADR-015 | Point 6: refer to designs A and B |
| ADR-016 | Point 5: the notice for a waiting roster starts from the edge's own clock. Point 8: a restricted vault sends no roster and no lift that the edge depends on |
| ADR-017 | Point 3: the wrap may hold an older roster, and what the app does then |
| Rulings | X-8, X-16, X-20, X-21, X-23, X-29 as in section 1; X-25 point 1 with design C |
