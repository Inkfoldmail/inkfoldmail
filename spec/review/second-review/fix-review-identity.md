# Review of the fixed records: identity and routing

Reviewer: an independent agent with a fresh context, on Fable 5.2. Date: 2026-12-28.

**What was reviewed.** The records `adr/001-aik-pin-bootstrap.md`, `adr/003-device-list-key-and-aik.md`,
`adr/009-enrolment-before-certificate.md`, `adr/013-rerouting-by-compromised-vault.md`,
`adr/014-owner-key.md`, `adr/017-login-is-separate-from-decryption.md`,
`adr/018-permission-to-send.md`, and the small `adr/002-keybundle-lifetime.md` and
`adr/011-local-mail-through-edge.md`, as they stood at commit `1a66c06`. They were checked against the
rulings in `spec/review/second-review/resolutions.md`, the invariants in `spec/SPEC.md` (B1.2), the
owner's directive in `docs/company/directives/2026-12-28-architecture-decision.md`, and the "design
gaps" lists in `spec/review/second-review/fix-reports/`. Nothing was run: this is a review of text.

**Words used in this report.**

- The *edge* is the rented server that receives and sends mail. The *vault* is the server at home that
  stores mail it cannot read. A member's app talks only to the vault, so everything between an app and
  the edge passes through the vault.
- An *owner key* is the signing key of an owner of the install, kept on a dedicated device. The
  *roster* is the signed list of owner keys; each roster names the one before it. The *owner recovery
  sheet* is 24 words on paper that can sign a new roster, which then waits 72 hours (a *delayed
  roster*). The *configuration* is an owner-signed document that lists, among other things, each
  edge's public keys.
- The *AIK* is the signing key of one account. Every device of the account holds it. The *member
  recovery key* comes from the member's own 24 recovery words. It alone can replace the AIK. That
  step is a *reset*, and it also replaces the words.
- The *pin chain* is the edge's signed history of which AIK is current for an account: a first
  *binding*, then *rotations* (signed by the current AIK) and resets.
- A *grant* is a signed statement that gives an address to an account. The *holder record* is what the
  edge remembers for ever about an address. Its field `send_holder` names the account whose signature
  (a *release*) is needed before any other account may send from the address.
- A *receipt* is the edge's signed answer to an app that asks what the edge holds for its account.
- A *rebuild* (or *re-key*) happens when the edge loses its disk or its hardware key. A new edge with
  new keys (a new *seal epoch*) is filled again from copies the vault holds, and checked against a
  list that an owner signs (the *owner's list*). `451` is the SMTP answer "try again later"; `550` is
  "no such address".

---

## 1. Verdict

The records in this group are **not yet fit** to be the basis for spec change requests and wire
formats. In normal running, the rule that only a member's own device sends from that member's address
holds against an owner key, a delegated administrator and a compromised vault, and I could not break
it. The rules for an edge rebuild do not hold against the parties they name: a replaced key or a
replaced recovery sheet takes an account, one owner key can rewrite every account through the list it
signs, and the waiting period that protects members' addresses can be ended by the vault. The rules for
a delayed roster and for the first setup contain deadlocks, so a legitimate install or recovery cannot
complete as written. Those six points (VA-01 to VA-06) must change first, and the holder record, the
receipt entries and the owner's list must gain the fields the rules depend on (VA-07, VA-08, VA-11).

## 2. Counts

| Severity | Count | Findings |
|---|---|---|
| Critical | 0 | |
| High | 6 | VA-01 to VA-06 |
| Medium | 14 | VA-07 to VA-20 |
| Low | 5 | VA-21 to VA-25 |

A note on the scale. The first review rated RS-03 critical. VA-02 and VA-03 are the same class of
failure. I rate them high, because each needs an edge rebuild and a second compromised party. A reader
who keeps the first review's scale should read VA-02, VA-03 and VA-06 as critical.

Each finding carries one mark: *claimed fixed, is not*; *records disagree*; *the rule itself fails*;
*invented or unsupported*; or *open point judged*.

---

## 3. Findings

### VA-01 (high). One owner key can rewrite every account through the rebuild list, and the stated residual covers only `send_holder`

**Records.** ADR-001 point 7 and Consequences; ADR-013 point 9 and Consequences; ADR-014 points 3, 6
and 8; ADR-017 point 8; ADR-018 Consequences. Rulings X-9, X-16 point 1, X-17 point 5, X-29 point 3.

**What is wrong.** After a rebuild the owner's list is the only truth the new edge has, and one owner
key signs it. Three things follow that the records do not say.

1. The records admit one consequence of a false list: a false `send_holder`. A false list can do much
   more. It can leave an account out. That account is then "missing from the list", and its chain is
   released by "a device of the account" after 24 hours in which no other chain arrives. So a false
   list plus a new `account` grant replaces the keys of any account. ADR-001 point 8 says "No owner or
   admin key can reset a pin". ADR-014 point 8 says an owner key "cannot … add a device to an account,
   reset an account's pin or send as a member". ADR-017 point 8 says the same. None of them names the
   rebuild as an exception.
2. The records say a false list "takes control of the edge host as well as an owner key". That is true
   only if the attacker must cause the rebuild. When the edge is really lost, it is not needed. No
   record says how the signed list reaches the edge, or what the edge does with a second list for the
   same seal epoch. The only path the records give for owner-signed documents is through the vault
   (ADR-014 point 6). So a stolen owner key, working with a compromised vault, gets its own list in at
   any real rebuild.
3. With three or more owners, a change to the roster needs two signatures (the default threshold).
   The list can rewrite every account and every address, and it needs one.

**Scenario.**

1. A household has a sole owner. The owner key was copied from an unlocked owner device. Decision H35
   says such a key cannot be removed. The thief also controls the vault.
2. The edge's disk fails. The owner sets up a new edge, confirms its keys and signs the true list.
3. The vault gives the edge the thief's list instead. It is signed with the same owner key, for the
   same seal epoch. It leaves out member B's account and keeps B's addresses under B's account id.
4. The thief signs a new `account` grant for B's account id, with an invite key of his own, and a
   binding that names his own AIK. The vault relays both and withholds B's real chain.
5. After 24 hours with no other chain, the thief's device releases the chain. The edge now seals B's
   new mail to the thief's keys and accepts the thief's submissions from B's addresses.
6. B's app can warn at its next receipt, because the fingerprint is not its own AIK. It cannot repair
   anything: B's real chain is now a second chain for the account. The owner's app sees nothing,
   because no rule compares the list fetched after the rebuild with the list the owner signed.

**Smallest fix.**

- The owner's tool hands the signed list to the edge over the direct channel of ADR-014 point 5, in the
  same step as the roster. The edge takes one list for each seal epoch, from that channel only. A
  second list raises the edge's own notice to the operator.
- The list needs the roster's threshold of signatures, like a roster change.
- After a rebuild, each owner app compares the first list it fetches with the last list it held and
  warns on every account or address that is gone or changed.
- Every sentence that says an owner key "cannot reset a pin", "cannot add a device" or "cannot send as
  a member" gains the words "except through the list it signs at an edge rebuild", and the residual in
  ADR-001, ADR-013 and ADR-018 names accounts, stops, delegations and catch-alls, not only
  `send_holder`.

**Mark:** the rule itself fails.

### VA-02 (high). After a rebuild, a replaced recovery sheet can take the account

**Records.** ADR-001 point 7 ("It is shorter than the list says") and point 8; ADR-017 points 3 and 6.
Ruling X-16 point 1. Finding RS-03, listed as "Fixed … residual stated".

**What is wrong.** A chain that is shorter than the owner's list stays at `451` "until the missing links
are supplied or the member recovery key signs a new reset". The edge takes the member recovery key from
"the latest link of the chain that names one", and the chain it holds is the short one. If a withheld
link is a reset, the key the edge finds is the one the member replaced. Whoever holds the old words can
then sign a reset and take the account. The record blocks the device that holds a replaced AIK and
overlooks the replaced recovery key. A fresh and correct list does not help, because the list holds
only the hash of the chain's newest link.

**Scenario.**

1. Member B believes her recovery sheet was copied. She makes a reset, which ADR-017 point 3 names as
   the remedy. Her chain is now: binding, reset. She has new words.
2. Later the edge is rebuilt. The vault is compromised and works with the person who copied the old
   sheet. It replays only the binding. The owner's list is correct: it names the reset as the newest
   link.
3. The edge finds the chain shorter than the list. It answers `451`, and no device may release it.
4. The holder of the old sheet derives the old member recovery key and signs a reset on top of the
   binding, naming an AIK and a recovery key of his own. The binding is "the latest link that names
   one", and it names the old key. The signature is valid.
5. The record releases the chain when "the member recovery key signs a new reset". The edge now seals
   B's new mail to the thief and accepts his submissions from her addresses.
6. B's app re-sends her real reset. The position is taken, and the edge accepts one link for each
   position. Her new words sign nothing the edge accepts.

**Smallest fix.** The owner's list states, for each account, the hash of its current member recovery
key. The edge already holds that key, so `store_head` can cover it. On a chain shorter than the list,
the edge accepts a reset only when that key signed it. A member with her current words can then repair
the account, and old words cannot.

**Mark:** claimed fixed, is not.

### VA-03 (high). The confirmation of a longer chain proves nothing, and a forged extension is permanent

**Records.** ADR-001 point 6 ("one link per position"), point 7 ("It is longer than the list says", the
rule for a list past its age, "the member's own device repairs", "The residual") and point 8; ADR-018
point 7. Rulings X-9 point 3, X-16 point 1, X-20 point 3. Finding FX-07, listed as "Fixed".

**What is wrong.** A chain longer than the owner's list is released by a signature of "the AIK at the
head of the chain". Whoever wrote the extra link chose that key. The check therefore says nothing about
who extended the chain. A person who holds a replaced AIK can extend the chain from the list's newest
link with a rotation to a key of his own, sign the confirmation with that key, and be released.

The rule for an old list has the same flaw. When the list is past its age limit, a chain equal to it
"needs the same confirmation as a longer chain". The newest key of a chain that equals an old list is
the replaced key itself. So the age limit gives no protection against the one party it is for.

The stated residual is too mild. ADR-001 says a chain cut short "can be served under its older key"
between the rebuild and the member's next check, and that "the member's own device repairs" it. Once a
forged link holds the position, the member's real reset is refused for good, because the edge accepts
one link for each position. A further reset must be signed by the recovery key named before the forged
link. That is the member's old key, whose words she was told to destroy.

**Scenario.**

1. A thief copies the keys of B's phone and holds B's AIK. The owner app's daily list records B's chain
   with that AIK as newest.
2. B revokes the phone as stolen. Her app makes a reset: a new AIK and new words. ADR-018 point 7 says
   "Only a reset ends that."
3. The edge is rebuilt before a newer list reaches the owner's app. The vault relays that list and can
   hold it back; the app warns only when its newest matched list is older than 48 hours.
4. The compromised vault replays B's chain up to the old AIK and withholds her reset. The thief signs a
   rotation from the old AIK to a key of his own.
5. The chain is now longer than the list. The thief signs the confirmation with his new key. The edge
   releases the chain.
6. B's app re-sends her reset for the same position. The edge refuses it as a second link. Her new
   words cannot sign a later reset, because the chain names her old recovery key.
7. The thief receives B's new mail and sends as B. B's only remedy is a new account. Her addresses can
   never send again (decision H42), because `send_holder` is the account she lost.

**Smallest fix.**

- A reset outranks a rotation. A reset signed by the member recovery key that the chain names before a
  position replaces a rotation at that position and every link after it. This also makes "Only a reset
  ends that" true outside a rebuild.
- State the residual as it is: after a rebuild, a holder of a replaced AIK who works with the vault
  holds the account for as long as the vault withholds the member's reset. Remove the claim that the
  list's age limit protects against that holder.
- Correct the test "the member's own device repairs the chain by re-sending the missing link": it must
  also pass when a forged link already holds the position.

**Mark:** the rule itself fails.

### VA-04 (high). The rules for a delayed roster deadlock when the edge is replaced

**Records.** ADR-014 points 2, 4, 5 and 7 and its tests; ADR-001 point 7; ADR-017 point 3. Rulings X-8
point 2, X-20 point 5, X-29 points 1 and 15. Findings FX-12, FX-41 and FX-58, each listed as "Fixed".

**What is wrong.** Three sentences cannot all hold.

- "A delayed roster is in force when a receipt of an edge the verifier already trusts shows it in
  force, and in no other way" (point 4).
- "During the 72 hours of a pending roster no seal epoch can be signed … An edge re-key … that falls in
  them waits" (point 7).
- "If the edge is lost too, the 72 hours run at the rebuilt edge from the hand-over" (points 5 and 7),
  while ADR-001 point 7 has the owner confirm the new edge's keys and hand over the roster "in one
  step".

The vault and every app trust an edge only through a configuration that lists its key and that an owner
key of the roster they hold in force has signed. After a delayed roster, the only owner key that can
sign may be one that only the delayed roster lists. The verifier then needs the roster to trust the
edge, and the edge to accept the roster.

**Scenario A.** This is the case ruling X-29 point 1 names as working.

1. A sole owner loses the owner device, and the edge is lost too. The roster in force lists only the
   lost key.
2. The owner signs the next roster with the sheet. It lists a new owner key.
3. A new edge is set up. No configuration that lists its keys may be signed while the roster waits, and
   the wait runs at the new edge. No record says under which configuration that edge runs meanwhile.
4. After 72 hours the new edge holds the new roster in force. The new owner key signs the configuration
   that lists the new edge.
5. The vault and every member's app still hold the old roster. To them the signer of that configuration
   is unknown, so the new edge's key is not trusted, so its receipts do not count, so the new roster is
   never in force. The vault pins an edge "from the owner-signed configuration only". No mail flows,
   and nothing in the records ends this state.

**Scenario B.** An install once used the sheet. Everyone saw the delayed roster come into force. Later
the edge is replaced, and the configuration for the new edge is signed by a key that only the delayed
roster lists. From then on, four kinds of verifier are stuck:

- a vault restored from a backup older than that roster, which "verifies them from roster 1";
- an app that recovers with the words and pins the roster inside the wrapped key (ADR-017 point 3);
- a newly enrolled app, which pins roster 1 from the invite (ADR-014 point 2);
- a device that was offline through the change.

Each must walk past the delayed roster, and the only edge whose receipt could show it is one that the
verifier cannot yet trust. The test "a restored vault accepts one that a receipt of the current edge
shows in force" assumes the restored vault already trusts the current edge.

**Smallest fix.**

- Give verifiers a second way, and delete "in no other way". A verifier that cannot get such a receipt
  counts 72 hours itself from the moment it first verifies the delayed roster, and a valid cancellation
  in that time voids it. The roster still always waits somewhere, which is the principle of X-29
  point 1.
- An invite names the roster in force when it is made, not roster 1, so a new member does not wait.
- Write the order of scenario A as one rule: the roster chain is handed to the new edge; the 72 hours
  run; then the seal epoch is signed. Remove "in one step" for this case.

**Mark:** the rule itself fails.

### VA-05 (high). The configuration that lists the edge's keys has no way to reach the edge

**Records.** ADR-014 point 5 ("The first setup, in order", "At a re-key") and point 6; ADR-001 point 7.
Ruling X-23. Finding FX-18, listed as "Fixed". Invariant INV-8.

**What is wrong.** Version 2 of the configuration is the first that lists the edge's keys. The only
carrier the records name from the owner to the edge is the vault's `Config` frame (ADR-014 point 6).
But "an edge whose keys the current configuration does not list accepts no mail and no link from the
vault". The edge needs version 2 to open the link that carries version 2. The same holds at every
re-key.

The direct channel of point 5 is defined for reading the edge's keys, and at a re-key for the roster
chain. One of its two forms is the owner reading a fingerprint off the edge's console and typing it
into the signing tool. That form carries nothing towards the edge, so "hands the edge the current
roster chain directly, over the same channel" has no meaning there. For a rebuilt edge, no record says
which signed configuration it starts under, which INV-8 requires.

**Scenario.**

1. The owner signs version 1. The edge starts under it and shows the fingerprints of its keys.
2. The owner types the fingerprints into the tool and signs version 2.
3. The tool gives version 2 to the vault. The vault dials the edge.
4. The edge holds version 1, which does not list its keys. It refuses the link.
5. Nothing else carries version 2. The test "it serves after version 2" cannot pass.

**Smallest fix.** One paragraph in ADR-014 point 5. The owner's tool hands the edge the signed
configuration directly, by a named means that works with both forms of the check: a copy over SSH, or a
file that the operator places on the edge. At a re-key it hands over the roster chain and the owner's
list the same way (VA-01). The edge verifies each against its pinned roster. A rebuilt edge starts
under the newest configuration given to it at provisioning, which does not yet list its new keys, as in
the first setup.

**Mark:** claimed fixed, is not.

### VA-06 (high). The waiting period for members' claims after a rebuild protects nothing, and the vault can end it

**Records.** ADR-013 point 9 and its tests; ADR-001 points 4 and 7 and its tests; ADR-016 point 10.
Rulings X-9 point 5, X-20 points 1 and 2, X-29 points 11 and 16. Findings FX-06 and FX-59, listed as
"Fixed".

**What is wrong.**

1. *The window has no mechanism behind it.* A grant that a member signed after the owner's last list is
   held "until every account in the list has completed a receipt check, or for 7 days", because "a
   vault that withholds old grants could make a held address look unclaimed". Two things defeat this.
   - A receipt check is an unsigned 16-byte number that the vault relays (ADR-001 point 4). The edge
     cannot tell a member's question from one the vault made up. The vault ends the window when it
     likes.
   - An honest receipt check repairs nothing. The app re-sends links of its pin chain. No record has
     it keep or re-send its own route grants. A withheld grant stays withheld, and when the window
     ends the address looks unclaimed.
2. *One object, two verbs.* ADR-013 point 9, ADR-001 point 7 and ADR-016 point 10 say the edge "refuses
   new claims signed by a member or under a delegation". The list of cases says such a grant "is held"
   and is later "installed only if no other grant for the same address arrived meanwhile". The edge
   cannot tell a new claim from a replayed grant that the list does not name: both are a member-signed
   grant outside the list. The tests assert both ("a member's new claim is refused"; "a member's grant
   that is not in the list is still held").
3. *An account made after the list has two clocks.* Its pin chain is "missing from the list" and is
   released after 24 hours. Its `account` grant is a holder record "not in the list": installed at once
   if an owner key signed it, held for the window if a delegation did. No record says which governs.
   No record says what happens when a second chain for the same account does arrive. The test says only
   that the first is not released.

**Scenario.** The attacker has the vault and one ordinary member account. ADR-013's own Context names
this attacker.

1. Member B makes the alias `x@` in the afternoon. The owner's newest list is from the morning.
2. That night the edge is rebuilt.
3. The vault withholds B's grant for `x@`. It asks the edge for a receipt for every account itself, or
   it simply waits 7 days.
4. The window ends. The attacker's own account signs a claim for `x@`, an address the rebuilt edge has
   never routed. The edge installs it. The attacker is the holder and, as the first account the edge
   saw, the `send_holder`.
5. Mail for `x@` is sealed to the attacker. B's app warns at its next receipt that an address is gone.
   B cannot take it back: only an owner key moves it, and `send_holder` stays with the attacker.

ADR-013 says a compromised vault "cannot send an address's mail to another account". The stated
residual names "an owner key working with a compromised vault". No owner key is needed here. A
delegated administrator with the vault can do the same to an account made after the list, with a
second `account` grant for the same account id.

**Smallest fix.**

- In a rebuild, a receipt check counts only when the account's AIK signed the question. The question
  states the account's newest chain link and the hash of its own route entries, and carries the grants
  for any entry the edge lacks. Apps keep their own grants, as they keep their chain.
- If the window ends by time and not because every account has checked, a claim signed by a member or
  under a delegation for an address outside the list needs an owner key.
- Use one verb: such grants are held.
- Say which clock governs an account made after the list, and that two chains for one account stay at
  `451` until an owner key chooses.

**Mark:** claimed fixed, is not.

### VA-07 (medium). The edge does not store the facts that the member's `may_send` rule needs

**Records.** ADR-013 points 4, 5, 9 and 11; ADR-001 points 4 and 7; ADR-018 point 4.

**What is wrong.** A member's AIK may set `may_send` to true "only for an alias it claimed itself". The
edge must therefore know whether an address is an alias, and whether its holder claimed it or an owner
assigned it. The holder record (ADR-013 point 5), the receipt entry (point 11) and the entry in the
owner's list (point 9) carry neither fact. After any later grant, and always after a rebuild, the edge
cannot apply the rule. This is the same class as FX-01: a rule with no stored fact behind it.

**Scenario.**

1. The configuration allows members to set `may_send` on their own aliases.
2. The owner gives member B the alias `team@` as receive-only. This is the receive-only alias of
   demonstration 3.
3. The edge is rebuilt. The list restores `team@` with holder B, `send_holder` B and `may_send` false.
4. B's AIK signs a grant with `may_send` true. Nothing the edge holds says an owner assigned the alias.
   The edge accepts it, and B sends from an address the owner made receive-only.

**Smallest fix.** Add two fields to the holder record, the receipt entry and the list entry: `kind`
(primary or alias) and who first assigned the address (an owner key or the holder).

**Mark:** the rule itself fails.

### VA-08 (medium). The replay rule lets one grant per address survive a rebuild, and the allowlist is lost

**Records.** ADR-013 points 1 and 9; ADR-001 point 7. Ruling X-29 point 3. Open points in
`fix-reports/fix-2-records-002-011-013-later-passes.md` (allowlist grants after a rebuild; no field
form for a domain or a delegation in the list).

**What is wrong.** `serial` "rises with every change to the same address or domain". An `address` grant
and an `allowlist` grant for one alias therefore share one counter, and by the text so do a `domain`
grant and a `catch-all` grant. After a rebuild, a replayed grant below the list's serial is refused,
and the one with the list's serial "is the grant the list describes". So one grant for each address
comes back.

- If the newest grant is the `address` grant, the earlier `allowlist` grant is refused. The list does
  not carry the allowed senders. The alias comes back without its sender filter.
- If the newest grant is the `allowlist` grant, no record says whether it counts as "its grant" for
  installing the holder record.
- For a domain the list gives a serial for the catch-all and none for the domain. Neither a domain
  entry nor a delegation entry has a stated field form.

**Is it a real hole?** Yes, of medium weight. An alias that its member limited to named senders opens
to every sender after a rebuild, with no notice, or it stops receiving until the member signs again.

**Scenario.**

1. B makes the alias `shop@` and limits it to one sender (serial 2). Later B turns `may_send` off
   (serial 3).
2. The edge is rebuilt. The list gives serial 3 for `shop@`.
3. The vault replays both grants. The edge refuses serial 2.
4. `shop@` now accepts mail from anyone.

**Smallest rule.** Each grant type keeps its own serial for an address or a domain. The list entry for
an address carries the serial and the hash of its current `allowlist` grant. The list entry for a
domain carries the serial of its `domain` grant and of its `catch-all` grant. The records state the
field form of a domain entry and a delegation entry, as they do for a holder record.

**Mark:** open point judged.

### VA-09 (medium). Check 4 of a submission does not say whose permission it tests

**Records.** ADR-018 point 3 (checks 3 and 4), point 9, the tests and the demonstration 3 list.

**What is wrong.** Check 3 says the envelope sender is "an address this account has permission to send
from". Check 4 says the message has one `From` address and "that address has permission to send". It
does not name the account. Permission is the `may_send` field of the address's holder record, so the
literal reading is "the holder of that address may send". No test and no case of demonstration 3 has a
member put another member's sending address in `From`. Point 9 states the intent clearly, so this is a
defect of wording. But the seven checks are what a task card and its tests will copy.

**Scenario.**

1. A and B each hold an address they may send from.
2. A's device signs a submission with the envelope sender `a@` and the header `From: b@`.
3. Check 3 passes. Check 4, as written, passes: `b@` has permission to send.
4. The edge signs the message for the domain. The recipient sees mail from B.

**Smallest fix.** Check 4 reads "this account has permission to send from that address". Add the test,
and add the case to demonstration 3.

**Mark:** records disagree.

### VA-10 (medium). Four residuals in normal running are stated more mildly than they are

**Records.** ADR-017 points 6 and 8; ADR-014 point 8 and Consequences; ADR-001 Consequences; ADR-013
Consequences; ADR-018 point 7 and Consequences.

**What is wrong.**

1. ADR-017 point 8 says a reassignment by an owner "is visible to the member". The member sees it only
   through receipts. ADR-014 point 8 says an owner key with the vault "can forge receipts". That pair
   can therefore move a member's address to an account of its own and hide the move. It then reads all
   *incoming* new mail for the address. The stated residual lists outgoing mail only. The one trace is
   the warning that a new seal epoch appeared, which an honest hardware replacement also produces.
2. The records say a false `send_holder` "takes control of the edge host as well as an owner key". In
   a household, and in the two-account pilot, one person holds the owner key and runs both hosts. For
   that person it is no extra bar. Demonstration 3 shows that the edge's software refuses. It does not
   show that this person cannot read or send as the other member: with root on the edge they can, as
   the records accept elsewhere. No record says this in one place.
3. "Only a reset ends that" (ADR-018 point 7, ADR-017 point 6) is said of a copied device that works
   with a compromised vault. A reset reaches the edge only through that vault.
4. "The daily list bounds this." The vault relays the list and can hold it back, with a warning only
   after 48 hours. And an owner-key holder who is the attacker signs whatever list he likes (VA-01).

**Scenario.** An owner key and the vault work together. They list a seal key of their own in a new
configuration. An owner-signed grant moves `b@` to an account they control, receive-only. B's app asks
for a receipt. The pair answers with a receipt signed by their own seal key that shows `b@` unchanged.
B sees one warning about a new seal epoch. Every new message to `b@` is read by the pair.

**Smallest fix.** Correct the four sentences in place. Add one table to the threat model: for each
party and each pair of parties, what it can do to a member's incoming mail, outgoing mail and
addresses, and what the member sees. Say there what demonstration 3 does and does not show for an
install whose administrator holds the owner key and runs both hosts.

**Mark:** records disagree.

### VA-11 (medium). The two limits on a release are weaker than stated, and the member cannot see a release

**Records.** ADR-013 point 4, point 11 and Consequences; ADR-017 points 2 and 4; ADR-018 point 4 and
Consequences; ADR-001 points 4 and 6 and Consequences. Ruling X-29 points 12 and 17. Finding FX-55,
listed as "Fixed: … the residual is stated". Open points in three fix reports.

**What is wrong.**

1. Ruling X-29 point 12 says of the password check: "a compromised vault can skip that check". No
   record says it. The records name the password as a limit and leave out the limit's own limit.
2. The second limit is that the member's other devices warn. ADR-013 Consequences, ADR-017 and ADR-018
   point 4 say "at once". ADR-013 point 11, ADR-001 and ADR-014 say "within a day". The ruling says "at
   their next receipt check". Nothing pushes a warning. The daily receipt check is the only mechanism.
3. That check cannot show a release. The receipt's entries cover only addresses whose *holder* is the
   asking account, and they carry no `send_holder`. If the address was moved first, it is no longer
   among the member's entries when the release arrives, and nothing shows. If the move and the release
   travel in one grant (X-29 point 17), the member sees "an address is gone", exactly as for a
   receive-only move. The member cannot tell "moved, and nobody can send as me" from "moved, and my
   right to send was given away for good".
4. A member with one device has no other device to warn.

**Is it a real hole?** Yes. It needs a copied or unlocked device and an owner key, and the vault to skip
the password. The result cannot be undone: "a later reset does not undo it".

**Scenario.**

1. A thief holds B's copied AIK and works with an owner key and the vault.
2. The owner key signs a grant that moves `b@` to account C with `may_send` true. It carries a release
   signed with B's AIK. The vault relays it with no password login.
3. The edge accepts it. C is the `send_holder`.
4. B's next receipt shows `b@` gone. B makes a reset. C still sends as `b@`, for good.

**Smallest rule.**

- The receipt lists every address whose holder *or* `send_holder` is the asking account, with
  `send_holder` in each entry. A release then shows as a release.
- A grant that carries a release takes effect after a waiting time, a starting value to be set by
  judgment. A reset of the releasing account in that time cancels it, and so does a withdrawal signed
  by that account's AIK. A reset then does undo a release. This is narrower than the delayed release
  that decision H42 rejected, because it still needs the holder's signature.
- Write "a compromised vault can skip the password check" into ADR-013, ADR-017 and ADR-018.
- Use one wording for the warning in every record: "at the next receipt check, within a day".

**Mark:** claimed fixed, is not.

### VA-12 (medium). After the install is founded again, a delegation can send from any old address, and the re-anchor invite has no rules on the vault

**Records.** ADR-014 point 7; ADR-001 point 3; ADR-009 point 1; ADR-013 points 4 and 6. Rulings X-18
point 1 and X-29 point 10. The owner's directive (an administrator has no authority to send as a
member or to enrol devices).

**What is wrong.**

1. In the new install the edge's store is empty. Every address "has no holder record and never had
   one". A delegation may create an account with `may_send` true on such an address, and the records
   give the reason "such an address was never another member's". On the day after founding again that
   reason is false. The stated residual gives this power to the owner. A delegated administrator is not
   the owner.
2. A re-anchor invite "names the member's existing account". No record says who may issue one. No
   record has the vault check that the binding carries the AIK and recovery key it holds for that
   account, or that the step adds no device. The binding is signed with the invite key, which the
   inviter made. An inviter can bind a key of his own to a member's account id. The member's own
   re-anchor then fails as a second binding.

**Scenario.**

1. The install is founded again. Before the members have re-anchored, the owner gives administrator D a
   delegation to create member accounts.
2. D signs an `account` grant for a new account with the first address `b@` and `may_send` true.
3. The edge accepts it: `b@` never had a holder in this install.
4. D's new account sends as `b@`, which was B's address in the old install.

**Smallest fix.**

- When an install is founded again, the owner signs with the new roster the list of addresses the old
  install held. The edge treats an address on that list as having had a holder, so only an owner key
  assigns it.
- Only an owner key signs the `account` grant of a re-anchor. The vault accepts a re-anchor binding
  only when its AIK and recovery key equal those it holds for the account, and the step adds no device.

**Mark:** the rule itself fails.

### VA-13 (medium). The first holder keeps the say over sending for good, and four ordinary cases end with an address that can never send

**Records.** ADR-013 point 4 and Consequences; ADR-001 points 8 and 9; ADR-017 points 2 and 4; ADR-018
point 4. Decision H42. Open points in `fix-reports/fix-2-…-later-passes.md` and
`fix-reports/fix-3-…-later-passes.md`.

**Is it a real hole?** It does not break secrecy. It is a lasting loss that any member can cause and
that ordinary accidents cause, with no repair in V1. It is of medium weight in a household and heavier
in an organisation, where one member who leaves can lock a role address for the life of the install.

1. *Squatting.* In a domain without a catch-all, any member may claim any free name that is not on the
   fixed reserved list, for example `sales@` or `billing@`. That member is then `send_holder` for good.
   An owner can move the address. Nobody else can ever send from it without that member's release. A
   delegated administrator can do the same with `account` grants.
2. *An owner's mistake.* An address given to the wrong account has the same result.
3. *An enrolment that stops halfway.* ADR-001 point 9 says the vault "removes the half-created account
   when the invite expires". It covers the case where the edge was never reached. No record covers the
   case where the edge has pinned the account and the call that activates it never comes. If the vault
   removes the account there too, the edge still holds it as `send_holder` of its first address, and
   the address can never send. I mark this case as unstated, not as proven.
4. *A member with a device and neither words nor password.* ADR-001 point 8 says "While a device
   remains, the old account can sign a release". ADR-017 point 2 says a release needs the password,
   and that this member's remedy is "a new account". Together: the new account can never send from the
   old addresses. The onboarding list in ADR-017 point 4 does not say so for this case.

**Scenario.** A member claims `sales@` as an alias and later leaves on bad terms. The owner moves
`sales@` to the new sales account. That account receives. It can never send from `sales@`.

**Smallest rules.** None of them is a delayed release, so H42 stands.

- The owner-signed configuration may add reserved names to the fixed list. A claim on one needs an
  owner key. The rule exists already and gains one input.
- The operator guide tells owners to assign role addresses to a role account before members may make
  aliases.
- The vault never removes an account that the edge has pinned.
- ADR-001 point 8 and the onboarding list state the case of a device with neither words nor password.

**Mark:** open point judged.

### VA-14 (medium). An owner device has no way to reach the vault, and the hand-off to the signing tool is undefined

**Records.** ADR-009 points 2 and 3; ADR-014 points 1 and 6; ADR-013 point 6; ADR-001 point 7.
Invariant INV-4, and the promise of ADR-009 point 2 that no HTTP byte is read before mutual TLS.

**What is wrong.** The vault's verifier accepts four identities (ADR-009 point 2). An owner key is not
one of them. Yet "Owner devices may reach the reconciliation calls only" on a restored vault, and every
roster, configuration, owner-signed grant, rebuild list and lift must travel from a device that is "not
used for daily mail" and so holds no device certificate. ADR-013 point 6 says an administrator's
request waits for "one confirmation on their phone", which reads as the daily phone and contradicts
ADR-014 point 1.

The signing tool also needs things that the owner's mail app holds: the daily list with its receipt,
and the administrator's unsigned request. No record says how they travel in either direction, or what
the tool shows the owner before it signs. ADR-009 point 3 declares exceptions to INV-4 for invites,
links and recovery. It declares none for an owner device.

**Scenario.**

1. A vault is restored and is restricted. It "serves no account to any device".
2. The owner must deliver the lift. The owner device connects. It has no certificate the verifier
   accepts.
3. The owner's mail app has a certificate, but the vault serves no account to it.
4. No connection the records define can carry the lift.

**Smallest fix.** Choose one of two and write it down.

- Add a fifth accepted identity to ADR-009 point 2: a certificate whose key is registered for an owner
  key of the current roster. It reaches only the endpoints that take owner-signed documents and the
  reconciliation calls. Declare it beside the exceptions to INV-4 in ADR-009 point 3.
- Or say that the owner's mail app carries every owner-signed document, and that a restricted vault
  accepts such documents from it and nothing else.

In both cases define the file that passes between the owner's mail app and the signing tool. Signed
documents are safe to carry, and the tool verifies a receipt itself. Correct "on their phone".

**Mark:** records disagree.

### VA-15 (medium). The list of what the edge accepts during a rebuild is closed, and it leaves out what the rebuild needs

**Records.** ADR-013 point 9; ADR-001 point 7; ADR-016 point 10. Ruling X-29 point 11. Finding FX-54,
listed as "Fixed".

**What is wrong.** "It accepts only what the rebuild itself consists of", and a list follows. The list
leaves out:

- routing snapshots, which the edge needs for "authority for the install" (ADR-016 point 10);
- stops on addresses, device stops and suspensions, which the records say "the vault sends again after
  a rebuild";
- rosters, cancellations and configurations, including the cancellation of a waiting roster that
  ADR-014 point 5 relies on;
- `allowlist` grants, which members sign;
- a rotation by an account that is already released;
- receipt questions.

It is also unclear whether a new account can enrol during a rebuild of up to 7 days. Enrolment needs
authority for the install, which the edge lacks in a rebuild, yet an owner-signed `account` grant is
"installed at once".

**Scenario.** The rebuild starts on day 1. On day 2 a device of member B is stolen, and the vault sends
a device stop. By the letter of "accepts only", the edge refuses the frame. The stolen device holds
B's AIK, signs the confirmation for B's chain and sends.

**Smallest fix.** Turn the sentence round. "During a rebuild the edge refuses two things: a claim
signed by a member or under a delegation, which it holds (VA-06), and a submission of an account that
is not released. It accepts everything else under its ordinary rule." Say whether a new account can
enrol during a rebuild.

**Mark:** claimed fixed, is not.

### VA-16 (medium). The vault can call for a rebuild with no evidence, and it controls the age of the list

**Records.** ADR-001 point 7 ("A volume put back to an older state"; "Who keeps it").

**What is wrong.** The rebuild rules defend against a compromised vault. That same vault chooses when a
rebuild happens and how old the list is. "If the vault sees the edge's audit head go backwards … it
alerts every owner, and the edge is treated as re-keyed": the alert rests on the vault's word. The
daily list reaches the owner's app through the vault, and the app warns only after 48 hours.

**Scenario.**

1. The vault is compromised and wants one of VA-02, VA-03 or VA-06.
2. It stops handing fresh lists to the owner's app.
3. Within the 48 hours it reports that the edge's audit head went backwards.
4. The owner follows the guide, re-keys the edge and signs the stale list.

**Smallest fix.** The alert carries the two edge-signed receipts that show the step backwards. The
owner's tool verifies them against its own kept receipt before it offers a re-key. The tool shows the
age of the list at signing and what a stale list means.

**Mark:** the rule itself fails.

### VA-17 (medium). Nobody is named to check the receipt that shows a delayed roster in force, and a receipt from a compromised epoch must not count

**Records.** ADR-014 point 5 ("a delayed roster that a receipt already showed as in force"); ADR-001
point 7. Ruling X-20 point 5. Open point in `fix-reports/fix-1-…-later-passes.md`.

**Is it a real hole?** Yes, if the answer is "the owner's tool says so". Anyone at the edge's console
with the sheet can then make that claim, and the shortcut that FX-41 closed is open again. The rebuilt
edge must check the receipt itself. Three limits follow.

- The receipt is signed with the lost edge's key. The new edge knows that key only from a
  configuration. That configuration must have been signed under a roster *earlier* than the delayed
  one. Otherwise a thief with the sheet signs the roster, a configuration with a key of his own, and a
  receipt.
- A receipt from an epoch that ended as *compromised* proves nothing. Whoever held that edge could sign
  any receipt.
- The same holds for facts the edge made itself and no member key signed: `send_holder`, stops, and
  whether a domain ever had a catch-all. They return through the list as the old edge reported them.
  If that epoch ended as compromised, they return as the attacker left them.

**Scenario.** The edge is lost. A thief with the sheet and access to the new edge's console signs the
next roster, hands over the chain, and states that a receipt showed the roster in force. If the tool's
word is enough, the roster is in force at once, with no 72 hours.

**Smallest rule.** "The rebuilt edge verifies the receipt itself. It counts only if its key is listed in
a configuration signed under a roster earlier than the delayed roster, and that epoch is not marked
compromised. Otherwise the roster waits 72 hours." The owner's list names the epoch its receipt came
from, and the tool warns when that epoch is marked compromised.

**Mark:** open point judged.

### VA-18 (medium). "Has published a bundle since the rebuild" cannot be checked

**Records.** ADR-001 point 7 ("Three more rules"). Ruling X-16 point 2. Finding RS-10, listed as
"Fixed". `spec/SPEC.md` B5.1 (the KeyBundle's fields).

**What is wrong.** After a rebuild an account is served "only when its KeyBundle version is at least
the one in the owner's list, or when one of its devices has published a bundle since the rebuild". A
KeyBundle is `{account_uuid, version, cert, mek_pub, push_pubs, device_list_hash, expires}`, with
`install_id` added by ruling X-27. Nothing in it says when it was made. The edge cannot tell a bundle
published since the rebuild from an old one that the vault replays. The second half of the rule lets
through what the first half refuses.

**Scenario.** The list gives version 9 for B. The vault replays version 7, which has not expired and
names an encryption key that B has since replaced. The edge takes it as "published since the rebuild"
and seals B's new mail to the old key.

**Smallest fix.** Delete the second half. A bundle that a device publishes after the rebuild has a
version above every earlier one, so it passes the first half.

**Mark:** claimed fixed, is not.

### VA-19 (medium). A pending reset keeps the recovery key on a device, with no time limit

**Records.** ADR-001 point 5; ADR-003 point 4; ADR-017 point 6; ADR-018 point 7. Ruling X-29 point 4.
Open points in `fix-reports/fix-1-…-later-passes.md` and `fix-reports/fix-3-…-later-passes.md`.

**What is wrong.** When the edge is out of reach, a reset waits, and the app "keeps what it needs to
sign it again over a newer link". A reset names the hash of the link before it. To sign it again the
app needs the member recovery key. So the device keeps that key, or the words, for as long as the edge
is away. ADR-003, ADR-017 and ADR-018 rest the whole remedy for a stolen device on "the recovery
signing key, which no device stores". The records give no time limit. They do not say which words are
valid meanwhile, when the member may destroy the old sheet, or whether the vault accepts a device link
while a reset is pending.

**Is it a real hole?** Of medium weight. The window is as long as the edge is unreachable. In it, one
device holds the one key that the design says no device holds.

**Scenario.**

1. B revokes her phone as stolen from her laptop and enters the words. The edge is out of reach.
2. The laptop keeps the recovery key and shows the reset as pending. B writes down the new words and
   destroys the old sheet.
3. That night the laptop's disk fails.
4. The edge still names B's old recovery key, and B holds only the new words. No reset is possible, and
   the thief's AIK is still current.

**Smallest rule.**

- The device keeps only the derived signing key for resets, in the platform's key store, for a bounded
  time that is a starting value set by judgment. It then drops the key and tells the member that the
  reset must be made again with the old words.
- The app shows the new words only when the edge has acknowledged the reset. The member destroys the
  old sheet only then.
- The vault accepts no device link for an account whose app has reported a pending reset.

**Mark:** open point judged.

### VA-20 (medium). The 7-day hold is longer than the time senders keep trying

**Records.** ADR-013 point 9; ADR-001 point 7; ADR-016 point 10; ADR-002 Context.

**What is wrong.** The hold ends early only when *every* account in the list has completed a receipt
check. One member away, or one account with no device left, and the window is the full 7 days. In an
install of many accounts that is the usual case. An address held for the window answers `451` for 7
days. ADR-002 says "Senders retry for about 5 days and then bounce." Mail to those addresses bounces.
All new claims by members and all accounts made under a delegation also stop for 7 days. The value is
marked as a judgment, which is right. Its starting value is past the limit the records themselves
cite.

**Scenario.** B makes an alias on Monday. The edge is rebuilt on Tuesday. One colleague is offline for
two weeks. B's alias answers `451` until the next Tuesday. A message first sent on Tuesday has bounced
before then.

**Smallest fix.** Choose a starting value below the figure for sender retries that the records use. Let
an owner key confirm any held grant before the window ends; the records allow this today only when two
grants conflict. Do not count an account that has no device left.

**Mark:** the rule itself fails.

### VA-21 (low). The decision table and the open questions still state rules that the rulings replaced

**Records.** `adr/000-decisions.md` rows H32, H35 and H42; `spec/review/second-review/resolutions.md`,
"Open questions carried forward". Findings FX-42 and FX-47, listed as "Fixed … corrected in place".

**What is wrong.**

- H42 says "An address whose last sender can no longer sign". FX-42 replaced the last sender with the
  first account the address was given to. The open questions repeat "whose last sender cannot sign".
- H32 says "only if the account that held it before also signs". The rule is now the `send_holder`.
- H35 says "while they contest the install cannot change its owners". FX-47 ruled that too broad.

**Scenario.** An engineer reads the decision table first, as agents are told to, and builds
`send_holder` as "the last account that sent". That is the rule FX-42 showed to be broken.

**Smallest fix.** Reword three rows and one line.

**Mark:** claimed fixed, is not.

### VA-22 (low). Fields, a signature and reply codes are stated as settled with nothing behind them

**Records.** ADR-013 points 5, 6 and 9; ADR-001 points 3, 4 and 7; ADR-014 points 3 and 4; ADR-016
point 11; ADR-018 point 9. Finding RT-12, listed as "Fixed".

**What is wrong.**

- ADR-013 point 5: when a snapshot omits a stop, "the edge reports the difference in its receipt". The
  receipt of ADR-001 point 4 has no field for it.
- ADR-013 point 9: a grant may "be confirmed by" a current owner key or AIK. The only confirmation
  with a label and a list of fields is the one for a pin chain. A confirmation of a grant has neither.
- Reply codes in a rebuild. ADR-013 point 9 gives `451 4.3.0`. ADR-001 point 7 gives a bare `451`.
  ADR-001 point 3 gives `451 4.7.0` for an account with no valid chain, which in a rebuild is every
  account. ADR-016's table gives `451 4.3.0` in its rebuild column, except one row with a bare `451`.
  `4.3.0` does not appear in `spec/SPEC.md`.
- A delegation is `{install_id, admin_account_uuid, scope, expires, serial}`. It names neither its
  signer nor the roster serial. ADR-014 point 3 says "Every signature names the roster serial it was
  made under", and a delegation "ends when a roster removes the key that signed it", so the edge must
  know which key that was. The cancellation of a roster has the same gap.
- "No grant can give [`mailer-daemon`] `may_send`" stands in ADR-018 point 9 only. ADR-013 lists the
  name only among those that need an owner key.

**Scenario.** Two engineers write the answer for a recipient during a rebuild, one from ADR-013 and one
from ADR-001. Their codes differ, and each one's conformance test fails the other's code.

**Smallest fix.** Add the missing fields or delete the sentences. Put one reply code for each state in
ADR-016's table, and let the other records cite it.

**Mark:** invented or unsupported.

### VA-23 (low). Most numbers are judgments and are not marked as such

**Records.** All nine. Only two values carry the words "starting value, judgment": the 24 hours for a
chain missing from the list, and the 7-day window.

**What is wrong.** These values are stated as fixed and have no measurement or spec text behind them. A
text search of `spec/SPEC.md` found none of them in the sense used:

- 72 hours for a delayed roster; 36 hours for the age of an acknowledgement; 48 hours for the warning
  on the list's age; the 24-hour limits in the app's warnings;
- 1,000 as the largest jump of a serial or a configuration version;
- 90 days for a delegation; 64 senders in an allowlist; 15 minutes for a device link; 180 days of grace
  for an expired certificate;
- 64 unused invites, 4 unused links, 10 and 5 handshakes an hour; 16 devices for an account;
- the default thresholds of 1 and 2.

Each has a ruling or an earlier record as its source, so none is invented outright. I did not trace
each one to its ruling. The 90-day device certificate, the 24-hour invite and `550 5.1.1` are in the
spec. The 100 recipients (B5.4) and the 5,000 aliases (B0.3) are cited to the spec, and I did not
re-check those two.

**Scenario.** The wire format fixes "72 hours" as a constant. The pilot shows another value is needed.
That is then a change to a frozen contract.

**Smallest fix.** Mark each as "starting value, judgment". List each under "Numbers still to set" with
the measurement that will set it. Carry them in the owner-signed configuration, not in the wire format.

**Mark:** invented or unsupported.

### VA-24 (low). Small rules that are missing

**Records.** ADR-001 points 4 and 7; ADR-013 points 1 and 4; ADR-014 point 3; ADR-018 points 3 and 6.
Ruling X-29 point 9.

**What is wrong.** Each of these needs one sentence.

- No record and no test says the rebuild list must be signed by a key in the roster that is in force at
  the rebuilt edge. The tests name "a grant or a confirmation" under a removed key, not the list.
- A configuration is refused when its version is "more than 1,000 above" the one held. Nothing says one
  that is not above it is refused, or what happens to two with one version. Rosters have such a rule.
- It is not said whether the grant's signature covers the release it carries. That decides who signs
  first and whether the vault can strip the release.
- A release has no expiry and cannot be withdrawn. It stays usable until its serial is used or the AIK
  changes.
- The id in the `Submit` frame and the `submission_id` in the signed body need not be equal, and the
  records do not say which one the outbound record is keyed on.
- `roster_serial` in the receipt is "the newest owner-signed … roster the edge holds". When a roster
  waits, the records do not say whether that is the waiting one or the one in force. VA-04 depends on
  the answer.

**Scenario.** A vault sends a member's old signed submission again under a new frame id. Whether the
edge refuses it depends on which id the outbound record is keyed on, and the records do not say.

**Smallest fix.** One sentence each, in the record that owns the object.

**Mark:** invented or unsupported.

### VA-25 (low). The remaining open points, judged

**Records.** ADR-014 points 5 and 7; ADR-018 points 6 and 7; ADR-006 and ADR-007 at the points these
cite. Open points in `fix-reports/fix-3-…-later-passes.md` and `fix-reports/fix-4-…-later-passes.md`.

- *A stolen sheet can cause the 72-hour wait at any loss of the edge.* This is not a hole in secrecy.
  It is a delay that needs the sheet and a lost edge, and an owner key can cancel the roster. Smallest
  rule: before the hand-over, the owner's tool shows any waiting roster and offers to cancel it. The
  cancellation is handed over with the chain, and nothing waits.
- *A suspended account after a rebuild.* Suspensions are the vault's word and are not in the list.
  Against a dishonest vault this is no new hole, since that vault can lift a suspension at any time.
  With an honest vault there is a gap in which a suspended account could send. Smallest rule: the edge
  relays no submission after a rebuild until the vault has declared that it has sent its suspensions.
- *Submission ids and old backups.* The edge keeps the outcome of a submission for the life of the
  submission key. A vault restored from an older backup marks a submission that the edge no longer
  knows as `failed`, `restored`, and offers to send it again, although it may have gone out. Smallest
  rule: a restored submission older than the edge keeps outcomes is marked "outcome unknown". This
  rests on ADR-006, which is outside my group and which I read only at the cited points.
- *A `Submit` with no answer.* ADR-006 already says it counts as accepted and is never `key-expired`.
  The protocol text needs the same sentence. It is not a hole.

**Scenario.** An honest vault restores after an edge rebuild. An account that was suspended for abuse
is released by its own device, and sends before the vault's suspension frame arrives.

**Mark:** open point judged.

---

## 4. The two attacks

### A. Sending from a moved address

"Send as B" means: mail leaves the edge, signed for the domain, from an address whose holder or
`send_holder` is B's account, without B's device.

| State | Attack | Works? | Why |
|---|---|---|---|
| Normal running | Owner key moves `b@`, then signs a second grant with `may_send` true | No | `send_holder` is still B; the edge refuses without B's release |
| Normal running | Owner key moves `b@` with `may_send` true in one grant | No | Refused unless it carries the release or returns the address to its `send_holder` |
| Normal running | Delegated administrator moves `b@` | No | A delegation never covers a move |
| Normal running | Delegated administrator creates an account on an address that had a holder | No | Needs an owner key, and then the row above applies |
| Normal running | Compromised vault alone | No | It holds no key that signs a grant, a release or a submission |
| Normal running | Stolen device of A, to send as B | No | It holds A's AIK only |
| Normal running | A member puts B's address in `From` | Refused only if check 4 is read as intended | The wording and the test are missing (VA-09) |
| Normal running | Holder turns an owner-assigned receive-only alias into a sending one | Yes, where the configuration lets members set `may_send` | The edge does not store who assigned the alias (VA-07) |
| Normal running | Stolen device of B with an owner key signs a release | Yes | Stated. The password is the limit, and the vault can skip it; the member cannot see a release (VA-11) |
| Normal running | Copied device of B with a compromised vault, after B stops it | Yes, until a reset reaches the edge | Stated, but "only a reset ends that" omits that the vault relays the reset (VA-10) |
| Normal running | Owner key with the vault hides a move | Reads new incoming mail; cannot send | The residual names outgoing mail only (VA-10) |
| Normal running | Root on the edge host uses the domain key | Yes | Stated, and honest |
| After a vault restore | Second owner-signed grant with `may_send` true | No | The edge keeps its own table, and `send_holder` stays |
| After an edge rebuild | Owner key signs a false list | Yes | Stated for `send_holder` only; it also replaces whole accounts (VA-01) |
| After an edge rebuild | Stolen owner key with the vault puts in its own list at a real rebuild | Yes | No control of the edge host is needed (VA-01) |
| After an edge rebuild | Owner key with the vault rewrites an address made after the list | Yes | Stated |
| After an edge rebuild | Any member, or a delegated administrator, with the vault takes an address made after the list | Yes | Not stated (VA-06) |
| After an edge rebuild | Holder of a replaced AIK extends the chain | Yes, for good | VA-03 |
| After an edge rebuild | Holder of a replaced recovery sheet signs a reset on a shortened chain | Yes, for good | VA-02 |
| After an edge rebuild | Second owner-signed grant with `may_send` true, with a true list | No | `send_holder` returns from the list |
| Moved away and back | The account in between sends | No | It never becomes `send_holder` without a release |
| Catch-all | The catch-all's account sends from an address under it | No | A catch-all gives reception only |
| Catch-all | A member claims an address under a catch-all and sends | No | The claim needs an owner key |
| Receive-only alias | The next holder sends, after an owner moves it | No | The first holder is `send_holder` |
| Founding again | The owner assigns B's address to another account that may send | Yes | Stated, and honest |
| Founding again | A delegated administrator creates an account on B's old address | Yes | Not stated (VA-12) |
| Founding again | The inviter binds a key of his own to B's account id | Not ruled out | The vault's checks on a re-anchor are not written (VA-12) |

**Which stated residuals are honest.** Root on the edge host; founding again by the owner; the mutual
veto of H35; the sheet with the vault suppressing the 72-hour alert. **Which understate.** The false
list (VA-01); the address made after the list (VA-06); the stolen device with an owner key (VA-11); the
owner key with the vault (VA-10); "only a reset ends that" (VA-10, and VA-03 after a rebuild).

### B. Release of records after an edge rebuild

| Attack | Works? | Why |
|---|---|---|
| Vault cuts a chain back to the list's newest link | Yes | Stated: a change after the last list can be cut off |
| The same with a list held back by the vault | Yes | The age limit asks for a confirmation by the newest key, which is the replaced key (VA-03) |
| A device with a replaced key releases a chain shorter than the list | No | Never released by a device |
| A replaced recovery key signs a reset on a shortened chain | Yes | VA-02 |
| A replaced AIK extends the chain past the list and confirms it | Yes, for good | VA-03 |
| A missing chain with a second `account` grant, while the vault withholds the real one | Yes, for an account made after the list; for any account with a false list | VA-01, VA-06 |
| Two chains arrive for one account | Neither is released | No rule says who resolves it (VA-06) |
| An owner key signs a false list | Yes | VA-01 |
| A list signed for an earlier seal epoch | No | Refused |
| A list signed by a removed owner key | Not stated, not tested | VA-24 |
| An older roster chain handed over at the console | Yes | By design: the direct check is the anchor, and it needs the console |
| An older roster sent through the vault afterwards | No | The edge accepts no older roster |
| A sheet-signed roster after the edge is lost | Waits 72 hours | But the honest case then deadlocks (VA-04) |
| A claim that "a receipt showed it in force" | Not ruled out | Nobody is named to check it (VA-17) |
| A stale KeyBundle replayed as "published since the rebuild" | Yes | The clause cannot be checked (VA-18) |
| An old catch-all grant or an ended delegation, with a true list | No | Refused by serial |
| A stop that the vault does not send again, with a true list | No | The list carries it |
| The vault ends the 7-day window with receipt questions of its own | Yes | The question is unsigned (VA-06) |
| An older allowlist grant | Refused, and the allowlist is lost | VA-08 |

**Do the pin-chain rules and the holder-record rules contradict?** For an account made after the list
they give two clocks and no order (VA-06, point 3). The words "refuse" and "hold" are used for the same
grants (VA-06, point 2). Otherwise they do not contradict.

**Can a legitimate rebuild complete?** Not as written. The configuration cannot reach the edge (VA-05).
A delayed roster deadlocks (VA-04). The closed list of accepted frames leaves out what the rebuild
needs (VA-15). Addresses made after the list answer `451` for longer than senders retry (VA-20).

---

## 5. What I checked and found sound

- **The claims.** For the rows of the RT, RC, SG, RS and FX tables that name my records and say
  "Fixed" or "CTO decision", the record says what the ruling says, in its points, tests, Alternatives
  and Consequences, except those named in the findings: FX-06, FX-07, FX-12, FX-18, FX-41, FX-42,
  FX-44, FX-47, FX-54, FX-55, FX-58, RS-03, RS-10 and RT-12.
- **The `send_holder` rule in normal running.** It holds against an owner key, a delegation and a
  compromised vault, in every row of table A marked "No". The three places that define it (ADR-001
  point 6, ADR-013 point 4, ADR-018 point 4) agree word for word, and so does the release.
- **After a vault restore.** The edge never lowers a serial or a version and never removes a stop, and
  `send_holder` lives on the edge.
- **After a rebuild with a true list.** Records in the list survive: stops, catch-all history, ended
  delegations and `send_holder`. An address in the list cannot be claimed. A removed owner key and a
  replaced AIK cannot sign or confirm a grant. A list for an earlier seal epoch is refused.
- **Enrolment.** A second `account` grant for an account that has a chain is refused on a running edge.
  The device-link hand-over is signed. The trust anchor for recovery sits inside the wrapped key. The
  direct check reads back the roster fingerprint the edge has pinned.
- **The invariants.** INV-8 holds by the letter of ruling X-23, but the letter cannot complete (VA-05).
  INV-16 holds by its letter after a rebuild, because the edge seals only to the pinned AIK; VA-01 to
  VA-03 show that the pinned key need not be the member's. The exceptions to INV-4 for invites, links
  and recovery are declared; the one an owner device needs is not (VA-14). INV-12 is met: V1 has no
  organisation recovery key (ADR-017 point 7). The owner's list gives an owner's mail app every
  account's chain and address commitments. The spec already gives owners the administration of
  addresses (B5.10), so I do not count that as a breach of INV-11, but no record says so. I found
  nothing in these records that touches INV-1, INV-5, INV-7, INV-14 or INV-15.
- **The owner's decisions.** No record creates a copy of a member recovery key that an administrator or
  an owner holds, and no key is wrapped to one. An administrator may suspend an account and may not
  reset its password. The limits of "may not read mail, enrol a device or send as a member" are in
  VA-01, VA-10 and VA-12.
- **ADR-002 and ADR-011.** I found nothing wrong in either beyond the figure used in VA-20.

## 6. What I did not check, and why

- Records 006, 007, 008, 015, 016, 019 and 020, beyond the points that my records cite. They belong to
  the other reviewer.
- The case where the vault and the edge are both lost (FX-27). It is open, and the records say so.
- Whether the labels and key derivations are cryptographically sound. That is the cryptographer's
  review.
- Address normalisation and byte-level encodings. They belong to later documents.
- How the edge learns the vault's key, at first setup and after the vault moves to a new host. It is
  outside my records, and VA-05 touches it. For the same reason I did not judge INV-9 (both ends of
  the link between vault and edge are pinned) or INV-13.
- Whether each number in VA-23 traces to a ruling, and the spec's text for 100 recipients and 5,000
  aliases.
- The full text of the first review's reports `routing.md`, `recovery.md`, `signing.md` and
  `restore.md`. I read each finding's smallest fix, and RT-01 to RT-03 in full.
- `docs/company/decisions.md` and the files under `scr/`.
- VA-13 point 3 is marked as unstated, not proven: the records do not say what the vault does with an
  account that the edge has pinned and that is never activated.
- Nothing was run. No source code of the Stalwart mail server was opened, and no web access was used.
