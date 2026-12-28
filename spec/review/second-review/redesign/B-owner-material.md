# Design B: how owner-signed material arrives and comes into force

Status: revised after the attacks in `attack-A-B.md` and `attack-A-B-round-2.md`. Not accepted.
Date: 2026-12-28.

**The design in five sentences.** Everything that the owners sign for a server travels as a file
that the operator places on that server. The signatures authenticate the file; the way it got there
does not. A server that is being set up is told which roster is in force, because whoever sets it up
controls it anyway. Everyone who already holds a roster counts the 72 hours alone, from the moment
they first verified the new one. The device that holds an owner key never connects to anything, but
it does read files, and it treats them as hostile.

**Where the direction needed a reason or an addition.**

- "The owner's tool gives a new edge the roster in force" reopens FX-41 and VA-17 if a person who is
  not in control of the host can do it. Here only root on the host can, while the host is blank.
  Section 3.1 says why that gives a thief nothing new.
- Direct delivery repairs the edge's side only. The vault has the same deadlock after a restore
  (VB-05, VB-09). The same rule is applied to it.

## The findings of the attack

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| WB-01 | Closed, with one residual | Section 3.2: an app takes a link or a cancellation from any carrier, and "Setting the roster by hand". Residual: a member who is talked into scanning a false fingerprint |
| WB-02 | Closed | Section 3.2, "Forks": the cost, and the tool's refusal to sign while a host has not reported |
| WB-03 | Closed | Section 3.1, "Always new keys" |
| WB-04 | Closed, with one residual | Section 3.4, step 0; the replay of VB-05; section 8. A burglar who cancels in time still forces the install to be founded again |
| WB-05 | Closed, for a threshold above 1 | Section 3.1, "What one key may not sign alone". With a threshold of 1 there is no second key, and row 6 applies |
| WB-06 | Closed | Section 3.4, "Provisioning while the vault still counts". No snapshot is carried: the list stands in for it (design A, XA-03) |
| WB-07 | Closed | Section 3.5, "Signed means in force" |
| WB-08 | Closed, number to set | Section 3.5, "What the tool reads" |
| WB-09 | **Open** | Only the CEO can confirm the reading of INV-4. Question at the end of section 9. The rules it asks for are in section 3.1 |
| WB-10 | Closed | Section 3.1, "Reading back"; section 3.2, "A louder warning" |
| WB-11 | Closed | Section 2 (a configuration may name no vault); section 3.1 (the vault's first start; "root, once" is gone); section 6, "The clock" |

**The second attack.**

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| XB-01 | Closed, with one residual | Section 3.2, "Setting the roster by hand": when it is offered, when it is refused, and the root of the chain. Residual: row 8 |
| XB-02 | Closed, for a threshold above 1 | Section 3.1, "What one key may not sign alone": naming a vault after none needs the threshold, as design C, E2, assumes |
| XB-03 | Closed | Section 3.1, "Always new keys" |
| XB-04 | Closed | Section 6, "The clock"; the question at the end of section 9 |
| XA-03 | Applied here | The snapshot by file is removed (sections 2, 3.1 and 3.4) |
| XA-04 | **Not in force, waits for the CEO** (WA-10 and WB-09) | Sections 1, 2 and 3.5 only point to the box in design A, section 3, "Only if WA-10 and WB-09 are both yes" |

**The review of pull request 11 (Y), and the read that verified its fixes (Z).**

| Finding | Status | Closed by (section and rule), or why open |
|---|---|---|
| YB-01 | Closed: the acts are listed. The question stays the CEO's | Section 9, WB-09, "Acts that the proposed sentence does not cover"; section 3.1 |
| YB-02, YA-02 | Closed | Sections 1, 2, 3.5 and 9 carry the condition or point to design A's box |
| ZB-01 | **Open** | Section 9, WB-09 |

---

## 1. Scope

**It replaces:**

- ADR-014 point 4, "The 72 hours", except the length and the right to cancel; point 5 from "The
  first setup, in order" to its end; point 6; and in point 7 the sentences that stop seal epochs and
  restore lifts while a roster waits.
- ADR-014 point 3, for the configurations that section 3.1 names: they need the threshold.
- ADR-001 point 1, where the pin of the roster is described; the sentences in points 4 and 7 on
  `effective_at` and on the roster handed over.
- ADR-015 point 6, "The roster".
- The `Config` frame from the vault to the edge.
- Rulings X-8 points 2 and 4, X-16 point 5, X-20 point 5, X-23, X-29 points 1 and 15. In X-21 point
  4 only the part that blocks seal epochs and lifts.

**It does not touch:** the rest of who may sign what (ADR-014 point 3); what the recovery sheet can
do; the mutual veto of H35; founding an install again; owner-signed grants, account ends and
delegations, which still travel through the vault to the edge (ADR-013). An account end may also go
by file. If WA-10 and WB-09 are both yes, so must a grant that an edge takes while *rebuilding*
(design A, event 9 and the box in its section 3).

**Out of V1.** These were in the first draft and are removed.

- *Configurations stored behind a waiting roster.* No verifier keeps one. The owner signs the
  configuration, or places it again, when the wait is over.
- *A second list in one rebuild epoch* (design A). A hand-over file carries one list for each epoch.
- *A routing snapshot carried by file.* It was in the second draft. On a rebuilt edge the owners'
  list stands in for the snapshot, for reception (design A, section 3).

**The CEO decides whether V1 has these.** The text keeps them and marks them. The simpler design
stands beside each.

| Mechanism | With it | The simpler design |
|---|---|---|
| Owner thresholds above 1 | Two owners sign a roster, a rebuild list, an account end, and the configurations of section 3.1 | Threshold 1. One owner signs everything, and one owner device is named as the one that signs rosters. Row 5 merges into row 6 |
| Delegations | An owner signs them, by the request file of section 3.5 | None in V1. Every request of an administrator goes to an owner device. Row 16 is then only about the owner |

Catch-all fields are design A's, and nothing here depends on them. I recommend the simpler design
for the pilot. A second owner *key* on a second device is a different thing, and worth having with
either: it saves the 72 hours (section 8).

---

## 2. Parties and what each holds

| Party | Holds | Learns of a new roster |
|---|---|---|
| Owner device, with the owner's tool | The owner key; every roster, configuration, list, grant and account end it signed; what is signed and not yet read back | It signs or imports it |
| Edge | Pin store: the roster in force, the chain, a waiting link with its clock | From a placed file only |
| Vault | The same facts, in `system.db` | From a placed file only |
| App | The same facts, in its own store | From the vault, or from a file or code that the owner hands over |
| Operator | A login on each host; root for setting one up | |
| Owner client (the mail app of an owner's account) | The daily list, receipts, requests waiting for a signature | From the vault, like any app |

A *verifier* is the edge, the vault or an app.

**The hand-over file.** A plain container. It has no signature of its own and is not a new kind of
signed record. It holds any of these, each signed on its own: roster links, a configuration, a list
for a rebuild and an account end (design A), and a restore lift with its decisions (design C). If
WA-10 and WB-09 are both yes, it may also hold a grant signed by the threshold for an edge that is
*rebuilding* (design A, the box in section 3). It may hold unsigned bodies that a list fixes by
hash, and the KeyBundles and device lists that members' keys signed. The operator places it at a
fixed path on the host and runs one command that reads it. SSH copy is the usual way. A USB stick at
a console works too.

**What authenticates it.** Towards the host: the signatures, checked against the roster the host has
in force. The channel is not trusted. Somebody who can only place files can replay old ones, and old
ones are refused by serial and version. One that was signed and never placed is not old. Section 3.5
has the rule for that.

**The other direction is different.** When the owner reads a new host's keys, the channel *is* what
authenticates them. That stays as ADR-014 point 5 has it: over SSH with the host key checked at the
console, or by comparing the fingerprint on the console.

**The configuration gains two things.**

- *The vault's link keys* (its EVP certificate key and its WireGuard key), beside the three keys of
  each edge. INV-9 asks for pins both ways, and no record said where the edge gets its pin. A
  configuration may also name *no* vault. The edge then accepts no link. That is for the time when
  the old vault is lost or stolen and the new one has no keys yet.
- *The public half of the install identity key.* The edge checks snapshots and reports with it, and
  a vault checks the private key it is handed against it.

---

## 3. The state tables

### 3.1 A host

This table is for the edge. The vault has the same three states, with "accepts links from the edge
and from apps" in place of mail.

| State | Event | Who, and what proves it | Next state | Inbound mail | Submissions |
|---|---|---|---|---|---|
| **Blank.** No configuration; nothing starts (INV-8) | *Provision:* a file with the roster chain, a mark for the link that is in force, and a configuration valid under it | Root on the host. The host checks every signature in the chain and in the configuration. It takes the mark on root's word | Keyed. New keys are made | No listener. Senders try again | None |
| **Blank**, the vault only | *Make keys,* then *provision* with a configuration that already lists exactly those keys | Root on the host, as above. `init` or the restore tool makes the keys. It is a command that ends, not a service: it opens no listener and no link, so INV-8 holds | Serving | Not applicable | None before it serves |
| **Keyed.** It has made its own keys and shows their fingerprints. The configuration does not list them | *Listed:* a file with a higher configuration that lists exactly these keys and, for an edge, the list for this epoch (design A) | The operator. Signatures under the roster in force | Serving | No listener | None. No link from the vault |
| **Serving** | *Update:* a file with a roster link, a configuration, or both | The operator. Signatures; section 3.2 decides when a link takes force | Serving | As design A and ADR-016 say. **A waiting roster changes nothing** | The same |
| Serving or keyed | *Provision* | Anyone | Refused. The host is not blank | No change | No change |
| Any | *Wipe:* the pin store (on the vault, `system.db`'s roster and configuration) and the key file are removed | Root on the host | Blank. For the edge this is event 8 of design A | No listener | None |

*Always new keys.* Provisioning an edge always makes new keys and needs a new seal epoch. A key file
found on a blank edge is destroyed. On a vault the link keys are those that the last run of `init`
or the restore tool made, and the configuration must list exactly those. Provisioning keeps them,
and destroys any other link key file. So a host whose pin store was lost while its key file survived
is *blank*, not *serving*. A list from an earlier rebuild cannot fit it, because its epoch has
passed and its configuration lists other keys.

*Why a blank host may be told.* A blank host has no memory to check the claim with. Making it wait
72 hours protects nothing: the person at its console has root, can run other software on it, and can
read all mail that reaches it. Root can also wipe a serving host and provision it again, at any
time. A thief with the sheet and root on a new edge gets an edge that trusts his roster. The vault
and the apps do not. They hold the old roster and wait, so they refuse the configuration that lists
his edge. "The delay is always counted by somebody" (X-29 point 1) stays true, and the somebody is
every party with a memory. If no host with a memory is left, the apps still count.

*Reading back.* After each file the owner's tool compares what the host reports with what it signed:
the hash of the roster in force, of a waiting link, of the configuration, and of the list. This is
how a truncated roster chain on a blank host is found. The host signs its report with a key whose
fingerprint the owner has checked: the edge with its seal key, the vault with the install identity
key. Before the owner has checked a key, the report is read on the console. Nobody who only carries
a report can then change it. A host that is itself compromised can still lie.

*Judging a file.* The command has a limit for the size and the number of links (INV-5). Roster links
come first, then the configuration, then everything else. Each is accepted or refused alone, and the
command prints which. Each accepted item is written, synced and renamed into place, as ADR-016 point
3 does for a snapshot. A configuration with the version the host already holds and another hash is
refused with an alert. One more than 1,000 above it is refused.

*What the command may do without an owner's signature.* Three things only. (Other acts on a host
that no owner signs are listed under WB-09 in section 9.) On a blank host it takes root's mark for
the roster in force. It takes bodies that an owner-signed list fixes by hash, and KeyBundles and
device lists signed by the account key that such a list fixes. And it takes the install identity key
on a restored vault, after it has checked it against the public half in the configuration. Every
kind of file has a negative test: unsigned, signed by a removed key, for another install, too old,
too large.

*What one key may not sign alone* **[CEO decides]**. A configuration needs the threshold if,
compared with the one in force on the verifier, it changes or removes any key that is already
listed: the vault's link keys, the identity key, or a key of an edge. It also needs the threshold if
it adds a vault's link keys or an identity key where the one in force names none. So a vault that is
named after a time with no vault takes the threshold. Each verifier makes that comparison itself.
Without this rule, one stolen key of three and a login could cut off the true vault and put the edge
into HOLDING (design C), and only a report and a lift would lead out. In the time after a theft,
when no vault is named, the same key could link a vault of its own. All other configurations need
one key, as today. In the simpler design the threshold is 1 and the rule asks nothing more.

### 3.2 A roster link, at one verifier

A *quick* roster is signed by the threshold of owner keys and leaves both recovery keys alone. A
*delayed* roster is signed by the owner recovery key, or changes a recovery key.

| State of the link | Event | Who, and what proves it | Next state | Which roster decides meanwhile |
|---|---|---|---|---|
| Unknown | A quick roster arrives, next serial, naming the last link by hash | Its signatures | **In force** at once | The new one |
| Unknown | A delayed roster arrives, next serial, naming the last link by hash | Its signatures | **Waiting.** The verifier stores the moment by its own clock | The old one, with all its powers |
| Waiting | 72 hours have passed since the stored moment, and no valid cancellation is held | The verifier's own clock (section 6) | **In force** | The new one |
| Waiting | A cancellation that names this link arrives | An owner key of the roster in force, for a link signed with the sheet. The owner recovery key of the roster in force, for an owner-signed link that changes a recovery key | **Cancelled.** Everything behind it is void. The cancellation is the last link, and the next roster names it and takes the next serial | The old one |
| In force | A cancellation that names this link arrives | Anyone | Refused, with an alert | No change |
| Waiting or in force | A second valid successor of the same earlier link | Anyone | Refused, with an alert. The first one verified stands | No change |
| Waiting | A roster link signed under the waiting roster arrives | Its signatures | Stored behind it. It takes force when it does, never before | The old one |
| Waiting | A configuration, a list, a lift or an account end signed under the waiting roster arrives | Its signatures | Refused, and not stored. "Place it again when the roster is in force" | The old one |
| Any, at an app only | The member sets the roster by hand (below) | The member, with a fingerprint scanned from the owner's screen, and a chain from the first roster this app pinned | The named link is **in force** at this app | The named one |

**Three rules that follow.**

1. *A successor shortens nothing.* What stands behind a waiting link waits with it.
2. *One wait for a chain received whole.* Each delayed link has a clock of its own, started when
   this verifier first verified it. A verifier that receives a long chain at once starts all of its
   clocks at once, and is done after one period of 72 hours.
3. *Waiting stops nothing.* Seal epochs, rebuild lists and lifts can be signed under the roster in
   force while another waits. The old rule let whoever kept a roster waiting block them.

**How an app gets a link.** From the vault, or as a file or a code from the owner by any other way.
The signature decides, as it does on a host. So a cancellation reaches an app also when the vault
drops it, and a rightful new roster can start an app's 72 hours before the vault is back. When a
link comes into force, the app asks the vault again for the newest configuration.

**What an app shows and does while a link waits.** It shows "the owners of this install are
changing", with the time left, so a member can ask the owner. It goes on under the old roster: it
reads mail, receives, and sends to an edge that its own configuration lists. If its configuration
does not list the present edge, it cannot check that edge's keys. It then shows new mail as "not
verified yet" and sends nothing until the wait is over and a newer configuration has come.

**A louder warning.** While a link waits at an app, the app looks at the next fresh receipt of an
edge it already trusts. If that receipt shows neither this link in force nor this link waiting, the
app says: "your server has not been told of this change; speak to an owner before you go on". It
says the same if no fresh receipt comes while the link waits, since the vault carries receipts and
can hold them back. It is a warning and never a gate, so no wait depends on a receipt.

**Setting the roster by hand.** This is the exit for an app on a wrong branch. The owner's tool
shows the fingerprint of the roster in force as a code, and the member scans it from that screen,
with the owner present. The app then needs a roster chain that contains this fingerprint, from any
carrier. **The root of the chain is the first roster this app pinned** (section 6), and the app
verifies every link from there. It shows in words which owners the new roster removes and which it
adds. If the member agrees, it puts that link in force without a wait, and drops the branch it held.

- *When it is offered:* only while a link waits, or while a receipt or a configuration does not fit
  the app's own roster.
- *When it is refused:* at any other time; when the fingerprint is typed, pasted or opened from a
  file, and not scanned with the camera; and when the chain does not start at the first roster this
  app pinned, or a link in it does not verify.

The app says that the owner must be there in person. A thief can cause the offer: the sheet can make
a link wait, and the vault can show a configuration that does not fit. So the offer is no sign that
something is right. The vault alone gains nothing, since it can sign no link. *Residual:* a thief
who has the vault, and the sheet or a removed owner key, and who persuades a member to scan a code
that is not on the owner's screen. The app cannot tell whose screen it is. That member then trusts
the thief's edge keys at once, with no notice first.

**Forks.** Two verifiers can end up apart. A cancellation reaches one just before its 72 hours end,
and another just after. Two owners with a threshold of 1 each sign a quick roster on the same
evening. One owner places a quick roster on one host while a delayed one waits on the other. Nothing
merges the branches, and no later roster is valid on both.

- *The cost.* An app is set by hand. A vault is wiped, provisioned and lifted, which is a restore
  (design C). An edge is wiped and provisioned, which is a full rebuild (design A): a new seal
  epoch, every account held, a card from every member, a DNS change.
- *How the tool avoids it.* It refuses to sign a roster while any running host has not reported the
  last one in force, or reports one waiting. Two exceptions: a cancellation, and a roster signed
  with the sheet when the old keys are gone. Two owner devices do not see each other's work. So one
  of them is named as the one that signs rosters, or, with a threshold of 2 **[CEO decides]**, both
  sign.
- A cancellation is placed on every host that has the waiting link before it is sent anywhere else,
  and the tool reads each host back.

### 3.3 First setup

1. On the owner device: make the owner key and the sheet. Enter the words again. Sign roster 1.
2. On the vault host: `init` takes the owner's public keys and makes the vault's keys. It writes a
   request file with the domains, the vault's link keys and the public identity key. It then ends.
   Nothing runs yet.
3. The owner compares the fingerprints of the vault's keys with the vault host itself. The tool
   signs configuration 1: install, domains, the vault's keys, no edge.
4. Provision the vault and the edge with roster 1, marked in force, and configuration 1. The vault
   finds its own keys in it and is *serving*. The edge is *keyed*. Both start under a signed
   configuration (INV-8).
5. The edge makes its keys. The owner checks the fingerprints of all three with the edge itself.
6. The tool signs configuration 2, which lists them, and an empty list for epoch 1. An empty list
   has no held account, so the rebuild of design A is over as soon as it is accepted.
7. Place the file **on the edge**. It is *serving*. Place it on the vault. The vault pins the edge
   from it and dials.

Configuration 2 never travels over the link that it opens. The same steps serve every re-key:
"configuration 1" is then whatever configuration is newest, and it need not list the new edge. *An
install that is founded again* uses these steps too, but its list is not empty: it carries every
member and every old address (design A, VA-12).

### 3.4 One order for replacing a host

This is for the edge, for the vault, and for both, whether or not a roster is waiting.

0. **If anything was stolen,** act before anything is signed. On the edge host, block the vault link
   with the host's own means, for example its firewall. Change the logins of every host that is
   still running. A stolen vault otherwise takes the spool, and carries what a stolen owner key
   signs. This step uses no command of ours and changes no state of ours. It must last through a
   restart of the host.
1. **Settle the roster.**
   - If the keys of the roster in force can still sign, go to step 2 under that roster. If another
     one is waiting, first cancel it, or put it in the file as waiting.
   - If they cannot, sign a new roster with the sheet and place it on every host that is still
     running. If no host is left, there is nothing to wait for here. Otherwise the next paragraph
     says when to wait.
2. **Provision** each missing host with that roster marked in force, and the newest configuration.
3. **Check** the new host's keys with the host itself.
4. **Sign and place** the next configuration on every host, the edge first. For a new edge, add the
   list of design A. For a restored vault, add the lift when design C allows it. If the old vault
   was stolen and the new one has no keys yet, this configuration names no vault. The later one that
   names the new vault needs the threshold (section 3.1).

**Provisioning while the vault still counts.** *(Replaces the rule that a host is never provisioned
under a roster that a running host holds as waiting.)* A new edge may be provisioned at once with
the new roster marked in force. It takes its list and its bodies by file. From the moment it accepts
the list it receives and spools for every live account, for at most the life of a snapshot (design
A, section 3). The vault refuses the new configuration, because it still counts. When its own 72
hours end, the operator places that configuration on the vault again, and the link comes up. Nobody
can send until then.

The tool asks which case it is:

- *The old key was lost.* Go on at once. Nobody can cancel the new roster.
- *The old key may be in other hands.* Wait until every running host reports the new roster in
  force. Its holder could cancel the roster at the vault, and the new edge would then stand on
  another branch and need a second rebuild. No host can check this rule, and it stops no thief. It
  saves the owner one wasted rebuild.

### 3.5 How an owner device gets what it must sign

The owner device has no address, no certificate and no connection. Two files pass between it and the
world.

| What | The request file comes from | The signed result goes to |
|---|---|---|
| A grant, an account end or **[CEO decides]** a delegation | The owner's mail app. It holds the request and who asked | Back to the owner's mail app, which sends it to the vault as an ordinary call with its own device certificate. An account end may also go to a host by file. If WA-10 and WB-09 are both yes, a grant for an address outside the table of an edge that is *rebuilding* goes to that edge by file, signed by the threshold, and in no other way (design A, the box in section 3) |
| A roster, a cancellation, a configuration | The tool itself, or a host's request file with its public keys | The hosts, as a hand-over file. The vault then serves it to apps. The owner may also hand a roster or a cancellation to an app |
| A list for a rebuild | The owner's mail app (daily list, receipt, install manifest) and the members' cards | The edge |
| A restore lift | The restored vault, which writes the differences to a file | The restored vault and the edge |

Before it signs, the tool shows in words what the signature will do. It verifies every signed object
in the request itself and marks the rest "not proven". It never shows only a hash.

**What the tool reads.** Cards come from members, differences from a restored vault, and keys from a
host that may be false. So every file has a size limit, and every parser in the tool takes a budget,
as INV-5 asks of a server. The tool shows each fingerprint that it is about to list, and the owner
compares it with the host's console before it signs. Until then the key is "not proven" and the tool
refuses.

**Signed means in force.** The tool treats every object as in force from the moment it is signed,
whether or not it was placed. Anyone with a copy and a login could place it later. It keeps a list
of what was signed and not yet read back from a host, and shows it at every start. To withdraw an
object:

- a roster or a configuration: sign a successor and place it. It uses up the serial or the version;
- a lift: nothing to do once the edge's table has changed, because its hashes no longer fit (design
  C). Until then, destroy the copies or let a new report be made;
- a list for a rebuild: wipe the edge again. The next epoch makes the old list useless. Until then
  it can only be placed on a blank edge whose keys its configuration names;
- a cancellation or an account end: neither can be withdrawn. The tool says so before it signs.

So the vault needs no fifth identity (ADR-009 point 2), and a restricted vault need not serve
anybody to receive its lift. A file placed on a host is an act of its operator, not a call, so I
read INV-4 as not touched. The CEO must confirm that reading (end of section 9).

---

## 4. Attacker table

"Sheet" is the *owner's* recovery sheet. "Threshold" is the roster's: with one or two owners, one
owner key is the threshold.

| # | Party | Incoming mail, outgoing mail, addresses | What the member sees | Stopped by, or residual |
|---|---|---|---|---|
| 1 | Member's copied device, or a member's replaced recovery sheet | Nothing here. Neither signs owner material | Nothing | See design A |
| 2 | Sheet alone | Nothing on a host: files need a login. It can hand a roster to a member's app, which then shows the notice and counts | "The owners are changing" | Section 2. The owner cancels, and hands the cancellation to that app |
| 3 | Sheet and a login on a running host | A roster that waits there 72 hours in the open. If no owner key cancels it, it is in force on that host | Nothing until the vault serves it. Then the notice, for 72 hours | Section 3.2; the operator notice (ADR-016 point 5); a cancellation |
| 4 | Sheet and root on a blank edge | An edge under his roster. The vault and the apps refuse it. Mail that senders bring there he could read with root alone | Receipts stop or fail to verify | Section 3.1. Residual: the edge host |
| 5 | One owner key, threshold 2 or more **[CEO decides]** | Signs grants and moves, as today. With a login on a host it can also place a configuration that adds an edge or a seal key, changes settings, or raises the version by up to 1,000. It cannot replace or drop the vault, name one where none was named, replace or drop a listed edge, change the roster, sign a rebuild list or end an account | A moved address, or a new seal epoch, at the next receipt check | ADR-014 point 3; section 3.1, "What one key may not sign alone". Residual: with the vault, row 11 |
| 6 | Threshold of owner keys, with a login on the hosts | Everything the owners can do: remove other owners at once; list any keys, the vault's included; end accounts; design A row 5 | Changed roster and seal epoch | **Residual.** In a household this is one key and one person |
| 7 | A removed owner key alone | Nothing. A late cancellation is refused wherever the new roster is in force. An app that still counts, or a recovering one, accepts a cancellation that is handed to it | Nothing, or "the change was cancelled" | Section 3.2. The way out for the app: setting the roster by hand |
| 8 | A removed owner key and the vault | Nothing against the edge or an app that has the new roster. An app that has not seen it can be kept on the old one: shown false edge keys, it seals its outgoing mail to them and believes forged receipts. **Every recovery starts from the roster in the wrap,** so every recovering member is exposed until somebody compares a fingerprint | A new seal epoch. The app shows the roster fingerprint, and at the end of a recovery it asks the member to compare it with the owner | **Residual**, for a recovering app and one that was offline. The way out is setting the roster by hand. **Residual of that way out:** with the removed key and the vault, a thief who persuades a member to scan his code puts his own roster in force at that app, at once. A fingerprint read out on a call is refused |
| 9 | Vault | Withholds rosters and configurations from apps. Cannot forge one, and cannot affect the edge | A receipt whose roster or configuration is newer than the app's own: a warning at once (ADR-001 point 4) | Signatures; receipts; the owner can hand the file over. Residual: delay |
| 10 | Sheet and vault | Shows the apps a new roster and withholds the cancellation. After 72 hours it lists false edge keys to the apps and reads their outgoing mail. The true edge is not touched, so incoming mail and addresses are safe | For 72 hours: "the owners are changing", and the louder warning, also when receipts stop. Then a new seal epoch | The member asks the owner, and the owner hands over the cancellation, which the app takes. **Residual:** a member who ignores the notice for 72 hours. Setting the roster by hand repairs the app afterwards. The edge's own notice (ADR-016 point 5) does not fire, since the edge never sees the link |
| 11 | One owner key and vault | As today: lists a false seal key, reads outgoing mail sealed to it, forges receipts | A new seal epoch | Residual stated in ADR-014 point 8 |
| 12 | Sheet and one owner key (a sole owner) | The whole install, after 72 hours for the sheet and at once for the rest | The notice | Residual. Found the install again |
| 13 | Stolen owner key against the sheet, or the reverse | Each cancels the other's roster (H35). Rebuilds and lifts are no longer blocked meanwhile. **While the stolen key is in the roster in force it keeps all its powers:** with the stolen vault it can create an account and move addresses to it (section 5, VB-05) | Repeated notices | H35 stands; section 3.4, step 0. Residual: found the install again |
| 14 | Edge host (root) | Reads SMTP in the clear. Can show any roster in its receipts, and sign a false report | A mismatch with the app's own roster | Residual the spec accepts |
| 15 | Edge host and vault | Row 14, and withholding | "Edge unreachable", or a mismatch | Residual |
| 16 | Delegated administrator **[CEO decides]**, or an owner, alone or with the vault | Nothing here. Can invite a member with a false roster fingerprint, since the invite carries the anchor | The new member sees nothing at first | Residual that exists today: whoever makes the invite is trusted for it |

---

## 5. The findings, replayed

### VA-04, scenario A: sole owner's device and the edge both lost

1. The roster in force, R1, lists only the lost key.
2. The owner signs R2 with the sheet. It lists a new key.
3. Section 3.4 step 1: R1's key cannot sign, so R2 is placed on the vault, which is running. The
   vault starts its clock. It serves R2 to the apps, and each starts its own.
4. The key was *lost*, not stolen. The new edge is provisioned at once with R2 marked in force. It
   makes its keys. The new owner key signs the configuration that lists them, and the list of design
   A.
5. The file goes on the edge. The edge receives and spools for every member who gave a card. **The
   deadlock ends here.** Nobody needed a receipt.
6. The vault refuses that configuration while it counts, and says so. After 72 hours it reports R2
   in force. The operator places the configuration again. The vault knows the signer, pins the edge
   and dials. The spool drains.
7. An app that was online has R2 in force by then. One that comes online later waits its own 72
   hours, reads its stored mail meanwhile, and cannot send until then.

Mail is deferred only for the time of the rebuild itself. Nobody can send for 72 hours. *If the key
may have been stolen,* the owner waits before step 4. Senders try for about 5 days, which leaves
about 2 days for the rebuild. A second owner key removes the wait in both cases.

### VA-04, scenario B: later, after the sheet was once used

R2 has long been in force. The edge is then replaced, under a configuration signed by a key that
only R2 lists.

- *A vault restored from an older backup* is provisioned by the operator with R2 in force. No wait.
- *An app that recovers with the words* pins the older roster from its wrap. It receives the chain
  and waits once, 72 hours. It can read stored mail. It then trusts the edge. With the owner
  present, the member sets the roster by hand and does not wait.
- *A newly enrolled app* gets the fingerprint of the roster in force from the invite, not that of
  roster 1. No wait.
- *A device that was offline* is as the recovering app.

No case needs a receipt from an edge it does not trust yet.

### FX-58: two rosters with the sheet

1. A thief with the sheet signs R2, listing his key, and with that key R3.
2. He gets both to a verifier that has R1 in force.
3. R2 waits. R3 is stored behind it. **The successor gives R2 nothing.** A configuration signed by
   R3's key is refused outright.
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
5. A recovering app that has R1 in force and sees R2 waiting would accept the cancellation, from a
   compromised vault or from whoever hands it over. This is rows 7 and 8, a residual. It cannot be
   closed by signatures: to an app that knows only R1, a rightful and a late cancellation look the
   same. The app is not stuck: the owner gives the fingerprint of R2 in person, and the app takes
   it.

### WB-01: the sheet, the vault, and a cancellation that is dropped

1. A thief has the owner's sheet and the vault. He shows the apps R2.
2. A member sees "the owners of this install are changing". No receipt of the edge shows R2, or no
   receipt comes at all, so the louder warning stands beside it. She calls the owner.
3. The owner cancels R2. The vault does not pass it on.
4. The owner hands the cancellation to the member as a file or a code. The app verifies it under R1.
   **Stops here:** R2 is void at that app.
5. A member who did nothing for 72 hours follows the thief. The owner then gives her the fingerprint
   of the true roster in person, and the app returns.

### VA-05: the configuration that lists the edge's keys

1. The owner signs configuration 1. The edge is provisioned with it and shows its fingerprints.
2. The owner checks them and signs configuration 2.
3. The file is placed on the edge itself. **Stops here:** the edge does not need the link to receive
   what opens the link.
4. The edge holds a configuration that lists it, and an empty list. It serves. The vault gets the
   same file and dials.
5. The test "it serves after version 2" can pass. At a re-key the steps are the same.

### VB-05: a new roster while the vault is restricted

*The key and the vault are lost, for example in a fire.*

1. The sheet and the edge remain.
2. The owner restores the vault on new hardware. She signs R2 with the sheet.
3. Section 3.4 step 1: the edge is the host still running. R2 is placed **on the edge, by file**. No
   frame from the vault is needed. The edge starts its clock.
4. For 72 hours the edge goes on receiving under its snapshot, which is valid for 16 days from its
   issue. The restored vault has no link yet. It can be provisioned with R2 in force meanwhile.
5. The edge reports R2 in force. Only now does the new owner key sign a configuration that lists the
   vault's new link keys. One signed earlier would have been refused by the edge. It goes on the
   edge, then on the vault. The link comes up.
6. The vault reconciles, writes the differences to a file, and the owner signs the lift. The edge
   can verify it, because R2 is in force there. **The lift is within reach.**

*A burglary takes the vault and the only owner key.* The key is not lost. It is in other hands, and
the roster in force on the edge lists it for 72 hours more. In that time the burglar has the
threshold of that roster, a vault whose link keys the edge still pins, and perhaps the operator's
login from the same computer.

1. If nothing is done, he starts the stolen vault elsewhere. He signs a new account of his own and a
   move of a member's address to it. The edge accepts both, and he reads that member's new mail. He
   also takes the spool.
2. **Step 0 of section 3.4 comes first:** the owner blocks the vault link on the edge host and
   changes its login. The stolen vault now reaches nothing. The edge receives as in any outage.
3. The owner signs R2 with the sheet and places it on the edge. The steps above follow.
4. What he did before step 0 stays done. Each grant he signed is in the edge's audit chain, and the
   owner reviews it (ADR-014 point 7).
5. If he still has a login, he places a cancellation of R2, and the owner's 72 hours never end
   (H35). **The end is then to found the install again** (ADR-014 point 7).

*What apps pay.* An app whose configuration still lists the present edge goes on sending after the
lift, with a warning about a newer configuration. Here the edge was not replaced, so that is every
app. Only if the edge was replaced under R2 as well does an app wait out its own 72 hours before it
can send. The owner can hand R2 to the apps early, so that this time runs while the vault is being
restored.

### VB-09: how a restored vault reaches the edge

1. The vault's link keys are not in the backup. The restore tool clears whatever roster and
   configuration came with it and makes new link keys.
2. The owner device opens the identity backup with the sheet. The identity key goes to the new host
   on the medium that carries the hand-over file. It is a secret, so it is not in the file itself
   (section 9). The host checks it against the public half in the configuration.
3. The vault is provisioned with the roster chain and the newest configuration. It verifies them
   from roster 1. So it can pin an edge that was re-keyed after the backup.
4. The owner signs a configuration with the vault's new link keys, with the threshold, and places it
   on the edge. The edge now refuses the old keys and accepts the new ones. INV-9 holds both ways.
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
   edge, then on the vault. Each pins the other from it, and the link comes up. If the new vault is
   not ready, the configuration names no vault, and a later one adds it, signed by the threshold.
   The old vault, which may have been stolen, is pinned nowhere.
6. The edge fills its store from the list and from the bodies in the file (design A).
7. The vault, still restricted, takes the edge's store, and the owner signs the lift, which is
   placed by file. The edge takes mail for each live account from step 6 on, because the list stands
   in for a snapshot (design A). It hands the mail over after the lift.
8. If R2 was needed in step 2, every app still counts its own 72 hours, unless the member sets the
   roster by hand. A thief with the sheet gains two hosts of his own by this path, and no app that
   trusts them before that time.

### WB-03: the pin store is lost and the key file is not

1. The pin store is damaged. The key file still opens.
2. The host has no roster and no configuration, so it is *blank* and does not start.
3. The operator provisions it. The old key file is destroyed and new keys are made.
4. The operator places last year's bundle, which the tool kept. Its configuration lists the old
   keys, and its epoch has passed. **Refused.** No account comes back under a replaced key.
5. The tool builds a new list from new cards.

### XB-01: a removed owner key, the vault and a telephone call

1. A thief has the vault and an owner key that was removed long ago.
2. He signs a roster from the old link, and a configuration with false edge keys. The vault shows
   the configuration to B's app. It does not fit, and the app offers the setting by hand.
3. He telephones B as the owner's helper and reads out a fingerprint. **Stops here:** the app takes
   no typed fingerprint. It asks B to scan the owner's screen, with the owner there.
4. *If he has the vault only,* he cannot make a chain from the first roster that B's app pinned. A
   scanned code is refused too.
5. *If he meets B, or sends her a picture of a code, and she scans it,* his chain does start at that
   roster. The app shows which owners leave and which join. If she agrees all the same, he has won
   at her app. That is the residual of row 8.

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
| Whether the host is blank, keyed or serving | 3.1 | Follows from the pin store (on the vault, `system.db`): no configuration; a configuration without its own keys; one with them. An edge also needs its list. A key file alone counts for nothing |
| Fingerprint of the first roster, and the whole chain with cancellations | 3.2 | Edge: pin store. Vault: `system.db`. App: its own store |
| Which link is in force, and whether by provisioning, by its own count or, at an app, by hand | 3.2, read back | The same |
| For each delayed link: the wall-clock moment first verified, and the time this machine has been up since then | 3.2 | The same. The moment is written before the link counts as received. The time up is added to as it runs, and kept across restarts |
| Roster links behind a waiting link | 3.2 | The same |
| Configuration: version, hash, `roster_serial` it was signed under | 3.1, also for the comparison that decides whether the threshold is needed | The same |
| The edge's three keys, the vault's two link keys or "no vault", and the public identity key | Pins both ways; snapshots; the check of a handed-over identity key | The owner-signed configuration |
| The host's own private keys | *Keyed*; signing the report | Edge: the TPM-sealed key file. Vault: its key store. Its link keys are not in the backup |
| The roster fingerprint an app starts from: the first roster it pinned | 3.2, also as the root of a chain set by hand | The invite, for a new account. The wrap under the recovery words, for recovery. The sealed link message, for a second device. Setting the roster by hand does not change it |
| `roster_serial` and hash of the roster **in force**; `pending_roster` and the end of **the edge's own** wait | Warnings in apps | `PinReceipt`. The app never uses the edge's time as its own |
| Everything the owner device has signed, and for each host what it has read back | Read back; the next version number; the refusal to sign a roster; "Signed means in force" | The owner device |
| Which fingerprints the owner has compared | Listing a key; checking a report | The owner device |

*The clock.* Time from the network is not authenticated on most hosts. So a verifier stores its wall
clock when it first verifies the link, and from then on it counts the time that its machine has been
up. It adds that time up across restarts, from a running clock that nobody can set from outside. The
wait ends when both show 72 hours. **The wall clock can lengthen the wait and never shorten it.** So
a false time from the network gains nothing, with a restart or without. If the wall clock is found
earlier than the stored moment, the wait starts again from the new reading.

*The cost.* Time in which the machine is off does not count, nor does the time since the count was
last stored when it stops without warning. A vault that is switched off at night, or a member's
laptop that is seldom on, waits longer than 72 hours. That is the safe side, and setting the roster
by hand is the way out for an app.

**Tests this revision adds.** Each is a negative test unless it says otherwise.

- Setting by hand is not offered while nothing waits and everything fits. It is refused for a typed
  fingerprint, for a chain that starts at another roster than the first this app pinned, and for a
  chain with one bad link.
- A configuration that names a vault, after one that named none, is refused with one signature where
  the threshold is 2.
- Provisioning a vault keeps the link keys that the last run of `init` or the restore tool made
  (positive) and destroys any other. Provisioning an edge destroys every key file it finds.
- With the wall clock set ahead by more than 72 hours, before or after a restart, a waiting link
  stays waiting until the machine has been up for 72 hours.
- A routing snapshot in a hand-over file is refused.

---

## 7. Numbers

| Number | Value | Source |
|---|---|---|
| Wait of a delayed roster | 72 hours | ADR-014 point 4, ruling X-8 point 2. A judgment (VA-23) |
| Threshold | 1 with one or two owners, 2 with three or more | ADR-014 point 2. **[CEO decides]** whether V1 goes above 1 |
| Largest jump of a configuration version | 1,000 | ADR-014 point 3 |
| Life of a snapshot, and the longest time that the list stands in for one (design A) | 16 days from issue; 16 days from the moment the edge accepted the list | ADR-016 point 1 |
| How long senders retry | About 5 days | ADR-002 Context |
| Warning when the edge's roster or configuration is behind the app's | 24 hours | ADR-001 point 4 |

**Numbers to set:**

- *Links and size of one hand-over file, and the size of each file that the owner's tool reads*
  (INV-5). Number to set. Too low, and an install with a long roster history cannot be provisioned.
  Too high costs memory on a small host.
- *How long an app that cannot check the present edge waits for a newer configuration before it
  tells the member to call the owner.* Number to set. Short alarms people in every honest change.
  Long hides a withheld file.
- *How often a verifier stores the time that its machine has been up* (section 6, "The clock").
  Number to set. Seldom loses more of the count at a sudden stop, and lengthens the wait. Often
  costs writes.

---

## 8. What it costs people

**First setup:** two visits to the edge host, one with roster 1 and configuration 1, one with
configuration 2. One to read the keys in between. On the vault: `init`, then a visit for each
configuration. The older design had the same visits to the edge and could not finish.

**Every change of the roster or the configuration:** one file, placed on both hosts, and a report
read back from each. The older design sent it through the vault with no visit. This is the main new
cost. For a household that changes its configuration rarely it is small. For an organisation with
many changes it would not be.

**After the sheet was used:** the configuration that follows is placed on a host only when that host
reports the new roster in force. That can be one more visit.

**Replacing a host:** section 3.4. With a second owner key: no wait. With only the sheet: 72 hours
before the new and the old host talk to each other. A new edge can receive in that time, if the key
was lost and not stolen.

**After a theft:** step 0 of section 3.4 at once, before anything else. Then 72 hours in which the
thief's key still counts. If the thief can place files, founding the install again, which costs
every member a card and a reset.

**A fork:** a full rebuild of the edge, or a restore of the vault (section 3.2).

**Members:** nothing, except a notice while the owners change. A member who recovers with an old
sheet, after the owners once used theirs, waits 72 hours in which the device is on before sending,
or meets the owner and sets the roster by hand.

---

## 9. Open points and changes elsewhere

**What I could not make work as directed.**

- *"Each verifier counts from when it first verified the roster"* has no meaning on a blank host,
  which has never verified anything. The nearest thing that works is that root tells it. It rests on
  one claim: root on a new edge already has everything that a false roster there would give. The
  reviewer attacked that claim and it held. It would fail if a later design gave the edge a secret
  that root cannot reach.
- *Apps depend on people for a path beside the vault.* A cancellation or a fingerprint can now reach
  an app from the owner's hand. No software makes sure that the owner and the member meet.
- *A theft of the only owner key* has no repair by signatures while the thief can place files (H35).

**Open.**

1. *The label of the host's signed report.* The seal key and the identity key exist, but a signature
   needs a label of its own (ADR-003 point 2). For the cryptographer and the contracts.
2. *How the identity key travels* from the owner device to a restored vault host. ADR-007 point 7
   says that it is handed over, not how. It is a secret on a removable medium in this design, unless
   it is sealed to the new host's key. That would be a new use of a key, so I leave it to the
   cryptographer.
3. *A configuration signed by a key that was since removed* stays in force until the next version
   (ADR-014 point 3). The tool should always sign a new configuration together with a roster that
   removes a key. That is a habit of the tool, not a rule of the verifier.
4. *Two owners with a threshold of 1* who ignore the rule in "Forks" can still fork the install,
   because their two devices do not see each other's work.
5. *A second edge* needs its own file at every change. One that is missed shows in the receipts.
6. *An app that was set by hand* has no memory of the 72 hours for that link. That is meant, but it
   is the one place where a person's word replaces the wait. The cryptographer and the CPO should
   both look at its wording.
7. *Recorded elsewhere:* the acts that INV-4's new sentence must cover (ZB-01, under WB-09 below),
   and a reset with no vault in reach, which is not settled (design A, section 9, "Not settled: a
   reset with no vault in reach (step 4)").

**What this needs from design C (the restricted vault).**

- A restored vault starts *blank* and is provisioned by file. The restore tool clears the roster,
  the configuration and the link keys that came with the backup. It takes no roster and no
  configuration from the edge or an app.
- The rule "no restore can be lifted during the 72 hours" goes. A lift is valid if the edge and the
  vault both have its signer's roster in force.
- The lift needs the **threshold**, not one key. It can end an account, and it is the way out of
  HOLDING, which a configuration signed by the threshold brings about (WB-05).
- The lift and the owner's decisions reach the vault and the edge as a file, and in no other way.
- The differences that the owner must see are written to a file by a command on the vault host. The
  "reconciliation calls" for owner devices are then not needed.
- *Changed after round 2.* No vault exports a snapshot to a file. Design C, section 3.5, rule 2, has
  it so.
- An edge whose configuration named no vault and now names one goes to HOLDING, like any other
  change of the link keys. After the loss of both hosts that is right, since a lift follows anyway.
  Such a configuration needs the threshold, which is what design C, E2, assumes.

*The CTO's ruling that a restricted vault serves no app* stands here. Its cost is small: apps go on
sending if the edge was not replaced, and the owner can hand the roster to an app directly.

**Records that must change to match.**

| Record | Change |
|---|---|
| ADR-001 | Point 1: the invite names the roster in force; how the pin is set, also by hand, and that the chain starts at the first roster the app pinned. Point 4: meaning of `roster_serial`, `pending_roster` and `effective_at`. Point 7: refer to design A |
| ADR-002, ADR-008, ADR-019 | No change from this design. `spool` and `durability` settings reach the edge by file |
| ADR-007 | Point 7: link keys are not in the backup; the identity key is checked against the configuration. Point 8: the lift, the source of the roster, the 72 hours, how the owner device takes part |
| ADR-009 | Point 2: no fifth identity; delete "Owner devices may reach the reconciliation calls only". Point 9: a recovered app shows the roster fingerprint |
| ADR-013 | **Only if WA-10 and WB-09 are both yes,** point 4: while an edge is *rebuilding,* an owner's grant for an address outside its table goes by file (design A, the box in section 3). Point 6: "one confirmation on their phone" becomes a signature on the owner device |
| ADR-014 | Points 4 to 7 as in section 1; the vault's link keys, "no vault" and the public identity key in the configuration. Point 3: which configurations need the threshold, and the lift. Point 7: step 0 after a theft |
| ADR-015 | Point 6: refer to designs A and B; a key file on a blank host is destroyed |
| ADR-016 | Point 5: the notice for a waiting roster starts from the edge's own clock. Point 8: a restricted vault sends no roster and no lift that the edge depends on |
| ADR-017 | Point 3: the wrap may hold an older roster, and what the app does then |
| Rulings | X-8, X-16, X-20, X-21, X-23, X-29 as in section 1; X-25 point 1 with design C |

### Question for the CEO (WB-09)

**May a file that an owner signed, placed on a server by its operator, change that server's state
without a registered device key?**

*The rule it touches.* INV-4: "Every state-changing call is bound to a registered, non-revoked
device key". A command that reads a file on the host is not a call from a device. The spec already
has one command of this kind: `inkfoldmail-admin unlock` "must be signed by an owner's
config-signing key" (B5.7). So I read the invariant as not broken. But invariants are absolute, and
the reading should be yours.

*The residual.* If you agree, whoever has a login on a host can place files there, and the owner's
signature is the only thing that decides. No device can be revoked to stop that person. An old file
is refused by its number. A file that was signed and never used can still be placed (section 3.5). A
placed file also leaves no device identity in the audit trail, only the login that placed it. On a
*blank* host the command also believes root about which roster is in force. Root on that host can
already do everything a false roster would give, so nothing is added.

*My recommendation: yes,* by a change request (`scr/`) that adds one sentence to INV-4: "A command
run on the host changes state only on an owner signature, or on a blank host." Two narrow cases need
to be named beside it: bodies that an owner-signed list fixes, by hash or by the account key that
signed them, and the identity key, checked against the owner-signed configuration. Each kind of file
gets a negative test.

*Acts that the proposed sentence does not cover.* The designs also have these. Each changes the
state of a host that may not be blank, and no owner signs it.

- *Acts of root that only make a host stricter:*
  1. The restore tool, run on data that is already in place (design C, V2). It makes the vault
     RESTRICTED and clears its roster, its configuration and its link keys.
  2. The wipe (section 3.1; design A, event 8). The host is then blank and serves nobody.
- *Evidence that the edge signed, checked under an owner-signed configuration:*
  3. The owner client's daily list with its receipt, copied to the vault host. From it the vault
     stores which closed accounts may run recovery (design C, section 3.4). That path stays shut
     until the owners' approval has a form.

An invariant is absolute. So with a "yes", either the sentence names these two groups as well, or it
is worded so that it covers them. Which of the two is part of the question.

*The list is not whole (ZB-01, open).* The spec's own `inkfoldmail-admin rollback` (B3.3) also
changes a host on its operator's word. The spec also has `fsck` (quota recount), upgrades with
migrations, and a restart (design C, V1: SERVING to CHECKING). No design here adds the first three,
and the wording has to allow for them all. One option is to scope the sentence to "a command that
reads a hand-over file", which is shorter than a list. It is named here and not chosen.

*What else rests on a "yes".* Design A's exception for one absent member (event 9, finding XA-04) is
a file of this kind. It is not in force unless this answer and the answer to WA-10, part 3, are both
yes.

*The other way.* The owner device could become a fifth identity that the vault accepts, beside the
four of ADR-009 point 2: a certificate whose key is registered for an owner key of the roster in
force. It would reach only the calls that take owner-signed documents and the reconciliation calls.

- *What it gives.* INV-4 stays as it is written, for every call to the vault. The owner device can
  be revoked, and the audit trail names it. The owner needs no login on the vault host for a lift, a
  roster or a configuration.
- *What it costs.* The device that holds the owner key must connect to the vault, which may be the
  party in doubt. In this design it never connects to anything. A restricted vault must listen to
  it, against the ruling that it admits no device. The verifier gets one more kind of certificate,
  with its registration, its revocation and its tests.
- *What it does not solve alone.* It reaches the vault and not the edge. A new edge that has no link
  yet, or whose vault is lost, still needs a file or a listener of its own for owners. A blank host
  knows no roster, so somebody with root must still tell it one.

If the answer is no, this way must be designed, for the edge as well as the vault. With neither, a
server that is new or restored cannot be told anything while its vault or its device list is
missing, and the deadlocks VA-04, VA-05, VB-05 and VB-08 return.
