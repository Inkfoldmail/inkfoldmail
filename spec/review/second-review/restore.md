# Second review: restore
Reviewer: Fable 5.2, fresh context. Date: 2026-12-28.
Read in full: the CEO directive of 2026-12-28; `adr/README.md`; ADR-001 to ADR-020; `spec/review/step-0-findings.md`. Consulted: `spec/SPEC.md` B0.4 to B0.9, B1, B2, B3, B5.1 to B5.13, B6, B10.4 to B10.6; `step-0-reviewer-report.md` (R-10, R-16, R-17, R-18, R-29, R-30).

## Summary

17 findings: 3 critical, 6 high, 7 medium, 1 low.

- **The freshness test asks the wrong question and the restricted state restricts the wrong things (RS-01, RS-02).** ADR-007 compares backup numbers, so restoring the newest backup counts as fresh although every revocation since it is gone; and even when the rollback is seen, the device revoked after the backup can still log in and read the mailbox.
- **After a vault restore the edge holds the newer state, and no record moves state from the edge back to the vault (RS-04, RS-05).** What the edge defers, what the owner compares, and what proof lifts the restriction are all undefined. Demonstration 4 stops being determined at the moment the restored vault starts.
- **When the vault is old and the edge is rebuilt together, a stolen device can confirm its own superseded key (RS-03).** ADR-001 point 7 lets "one of the account's own devices" release a pin that is shorter than the owner's list says.

## Findings

### RS-01 · Critical · ADR-007 points 6 and 8

**Problem.** The independent record is a backup counter, not a state counter. Point 6 records "the install manifest's `(backup_seq, sha256)`". Point 8 restricts only "if the record of point 6 cannot be reached, or shows that the backup is older than the newest one".

1. Backup 41 runs at night. The record everywhere says 41.
2. At 10:00 an admin revokes device D (ADR-003 point 4) and stops address X (ADR-013 point 4, last row).
3. At 14:00 the vault's disk dies. The operator restores backup 41.
4. The restore compares 41 with 41. It is "the newest one". The vault starts unrestricted.
5. D is not revoked in the restored `device_index`. X is not stopped in the restored table.

The same holds for any number of days if the nightly run was failing. The record cannot tell "nothing happened since backup 41" from "ten revocations happened since backup 41".

**Breaks.** Directive, demonstration 4: "Detect the older state using an independent trusted record." The state is older and nothing detects it.

**Smallest fix.** Point 8, first sentence: "A restored vault always starts restricted. A restore always loses what changed after the backup was taken." Keep point 6 for what it is good at (naming a substituted older backup). The restriction then ends by the reconciliation of RS-04, not by a comparison of backup numbers.

**Confidence.** High. The text has no other trigger, and no record publishes a state counter (the audit head of point 3 is inside the backup, as the record's own Consequences say).

### RS-02 · Critical · ADR-007 point 8; ADR-003 point 4; ADR-009 points 2 and 7; ADR-017 point 8

**Problem.** The restricted state is three refusals: "the vault accepts no route change, no enrolment and no submission". Reading is not among them.

1. Device D of account A is revoked after the backup: by an admin with no signature (ADR-003 point 4), by offboarding, or on a member's report of a stolen phone.
2. The backup is restored. The rollback is detected (a newer backup existed) and the vault starts restricted.
3. D connects. Its certificate is "issued by the device CA and not revoked" in the restored index (ADR-009 point 2). Its refresh token, if under 30 days old, is the one the restored `auth.db` holds.
4. D reads the mailbox over JMAP. D holds the account key (ADR-017 point 6: "Every device holds the ARK"), so it decrypts everything stored, and everything delivered while the restriction lasts.
5. If the account's keys were replaced after the theft, the backup predates the re-wrap, so the stored mail in it is still under the keys D holds.

Further actions that point 8 does not name and that D, or any device, can still take: publish a KeyBundle or a device list, change a quota, delete mail, lift a suspension, create an invite (if "enrolment" means only finishing one).

**Breaks.** Directive, demonstration 4: "restrict sensitive actions". R-36: an administrator "may suspend an account"; the suspension is undone by the restore and nothing restores it. Mail reaches a device its owner revoked.

**Smallest fix.** Point 8: replace the three refusals with "the vault serves no account to any device, and relays nothing to the edge but deliveries' acknowledgements, until the reconciliation of [RS-04] has re-applied every device stop, device list, suspension and deletion the edge and the owner hold. Owner devices may reach the reconciliation calls only."

**Confidence.** High on the text. Medium on step 3's token detail (the spec's token rules are not restated in the records).

### RS-03 · Critical · ADR-001 point 7; ADR-013 point 9

**Problem.** In a rebuild, a pin that is behind the owner's list can be released by the device that holds the superseded key.

Point 7, third bullet: "A record that is missing from the list, shorter than the list says, or newer than the list … stays at `451` until one of the account's own devices confirms it with a receipt check."

1. Member M's phone is stolen. M resets the pin with the recovery key: the chain goes from length 3 to 4 (ADR-001 point 8). The owner's list records 4.
2. The vault is restored from a backup that predates the reset (or a compromised vault withholds link 4). The vault's copy of the chain has length 3.
3. The edge's hardware is replaced. The pin store is rebuilt "by replaying the chains the vault holds". The edge verifies links 1 to 3. They are genuine.
4. The owner signs the list. M's record is "shorter than the list says". It stays at `451` until "one of the account's own devices confirms it with a receipt check".
5. The stolen phone is a device of the account under link 3: it is in the device list that key signed, and the restored vault has un-revoked it (RS-02). Its receipt check passes every test of point 4: "the fingerprint is … its own AIK", and `chain_len` 3 is not "lower than one it has already seen".
6. M's real devices fail the same check, because the fingerprint is not their key. Only the thief can confirm.
7. The edge serves the account under the thief's key. New mail is sealed to it.

Two weaker forms of the same hole, both from the owner's list being older than the change:

- If the owner's last matched list predates the reset, the list says 3, the record "matches it" and "is served again at once". The record says "Two checks catch that"; neither does when the list is stale. ADR-014 point 1 makes the owner device one "not used for daily mail", so a stale list is the normal case (RS-06).
- An alias that member V claimed after the owner's last list, whose grant the vault withholds or lost, has no holder record after the rebuild. Once the owner has signed, member-signed claims are accepted again (ADR-013 point 9 refuses them only "until then"), and any other member may claim it as "never routed" (ADR-013 point 4).

**Breaks.** INV-16 in substance; ADR-001 point 8 ("No owner or admin key can reset a pin" — here no key resets it at all); ADR-013 point 5 ("the edge never forgets a holder"). Keys for new mail reach the wrong party.

**Smallest fix.** Point 7, third bullet, split by case: "A record *newer* than the list is released by a device of the account. A record *shorter* than the list is never released by a device: it stays at `451` until the missing links are supplied (each client keeps its own account's chain and re-sends it) or the recovery key signs a new reset. A record *missing* from the list is released by a device of the account only after 24 hours in which no other claim for it arrives." Add: "If the list the owner signs is more than N days old, every record is treated as newer than the list."

**Confidence.** Medium. "Confirms it with a receipt check" is not defined anywhere, so a stricter reading is possible; as written, nothing excludes step 5.

### RS-04 · High · ADR-007 point 8; ADR-016 points 1, 3 and 8; ADR-013 points 5 and 8; ADR-001 point 6; ADR-003 point 4

**Problem.** After a vault restore the edge is the party with the newer state. Every record moves state one way only, from the vault to the edge ("the edge installs every revocation, stop flag and newer grant the vault holds", ADR-016 point 8). Nothing says what the edge does when the vault is the stale side. Four things are undetermined:

1. **How the edge learns of a restore.** No frame, counter or field tells it. Point 8 has the edge defer mail, but the edge has no trigger.
2. **Which routes it defers.** "The edge defers mail for any route it cannot confirm." The edge holds a verified grant for every route, so it can confirm all of them. One engineer defers nothing, a second defers everything, a third defers the routes on which the two tables differ.
3. **The first snapshot from the restored vault.** Its `version` is lower than the highest the edge persists (ADR-001 point 6: "the highest Directory and KeyBundle versions"; spec B5.1: "It rejects lower versions"). Read strictly, the edge rejects every snapshot until the vault's counter catches up; no acknowledgement comes back; the reception horizon (ADR-016 point 4) runs down to zero. No record says how the vault learns the edge's counter.
4. **Unsigned stops.** If instead the edge accepts the snapshot, signed grants are safe (ADR-013 point 1: "the edge keeps the highest and rejects a lower one"), but a stop is "a flag in the Directory, not a grant … lifting it restores the same account" (ADR-013 point 5). The restored snapshot does not carry the stop, so address X of demonstration 4 comes back to life, and so does a suspended account, and so does a stopped device's permission to submit (ADR-018 point 7).

**Breaks.** Directive, demonstration 4: "defer uncertain routes until trust is restored". Directive, "During an outage": "Apply known revocations immediately". ADR-007 point 8 cannot be built or tested as written on the edge's side.

**Smallest fix.** ADR-007 point 8, add: "The restored vault says in `Hello` that it was restored, and from which `backup_seq`. From then until the lift (RS-05) the edge (a) keeps its own table and accepts no snapshot content that lowers a serial or a version or removes a stop; (b) sends the vault every grant, pin-chain link, roster, configuration, KeyBundle, device list and stop it holds; the vault verifies the signed ones and adopts those newer than its own; (c) answers `451` for every address on which the two tables still differ. The vault sets its snapshot version above the edge's before it sends one." ADR-016 point 8 gains one sentence pointing here.

**Confidence.** High that the behaviour is undefined. Medium on item 3, which depends on ADR-016's snapshot inheriting the Directory's version rule (ADR-013 point 8 says it "replaces the Directory").

### RS-05 · High · ADR-007 point 8; ADR-014 points 2, 3 and 6

**Problem.** The restriction ends when "an owner has compared the two states and confirmed which revocations and retired addresses must be applied again". Three gaps:

1. **No second state to compare.** The newer state died with the vault. The record of point 6 is a number and a hash. The owner's list of ADR-001 point 7 covers chain heads and holder records only. Nothing lists the unsigned changes: admin revocations, stops, suspensions, deleted accounts.
2. **No proof.** No signed statement is defined, nor who checks it. The edge must stop deferring at some point and is given nothing to verify.
3. **The wrong roster checks it.** The restored vault verifies owner signatures "against its pinned chain" (ADR-014 point 6), and that chain is the backup's. An owner key removed after the backup (ADR-014 point 7, "An owner key is stolen") is current again in the vault's eyes. The holder of the stolen key can lift the restriction and confirm that nothing needs re-applying. The real owner, if added after the backup, is unknown to the vault.

**Breaks.** Directive, demonstration 4: "until trust is restored" has no testable end. ADR-014's test "a signature under a removed owner key is refused from the next roster on" fails on a restored vault.

**Smallest fix.** Point 8: "The lift is a statement `{install_id, restored_backup_seq, store_head, roster_serial, issued}` signed by an owner key under its own label. The vault first takes the newest roster and configuration from the edge or an owner client (they verify from roster 1) and refuses a lift made under an older roster. The edge verifies the same statement before it ends the deferral. The owner's tool shows, for confirmation, the difference between the vault's table and the edge's (RS-04 b), and for unsigned changes the edge's stop set."

**Confidence.** High for gaps 1 and 2. Medium for gap 3: it needs the thief to reach the vault's owner calls.

### RS-06 · High · ADR-007 points 5 and 6; ADR-014 point 1; ADR-001 point 7

**Problem.** The "independent trusted record" is named but not built. Who holds it, how the restoring machine gets it, and what makes it trusted are open.

1. **Held by whom.** "Every owner client fetches it daily and keeps the highest it has seen." ADR-014 point 1 puts the owner key on "a hardware security key, or a spare phone or computer that is not used for daily mail". A security key fetches nothing; a spare phone in a drawer fetches nothing daily. If "owner client" means the owner's ordinary mail app, the records never say so, and the list that app keeps must still reach the signing device (ADR-001 point 7: "After a rebuild an owner signs that list"). The same doubt covers the daily list of chain heads.
2. **Reached how.** "A restore compares the backup it was given with those values." The restore runs on a new host. To ask the edge it needs the vault's EVP and WireGuard credentials, and no record says whether those are in the backup (the key inventory is still open, finding AF-17). To ask an owner client, the client must push a value to a vault that cannot yet authenticate anyone. Point 5 has the same gap: the restore checks signatures against "the install identity public key that owner devices have pinned", with no path from the owner device to the new host.
3. **Carried how.** Point 6 sends it "to the edge as an event (finding AF-15)". AF-15's `Event` frame runs from the edge to the vault. There is no frame in this direction.
4. **Forged, withheld or rolled back by the checked party.** The vault publishes the record, stores the comparison and enforces the result on itself. That is sound only against a writer of the backup repository, which is all the record claims ("not against the vault"). But the edge's copy sits "beside the pins" on a volume the edge host can snapshot and roll back (ADR-001's withdrawn test: "The edge alone cannot tell a restored snapshot of its volume from the current state"), and it is gone if the edge volume is lost. In the double failure the only copy is the owner's, with the staleness of item 1.
5. **After a restore the counter forks.** The vault restored from backup 38 writes a new backup 39 while the record says 41. A second restore within three nights is "older than the newest one" though it is the newest. And a later backup 41 has the recorded number with a different hash; point 6 only "names the gap if it is older".

**Breaks.** Directive, demonstration 4: "using an independent trusted record". Two engineers would build different records.

**Smallest fix.** Point 6: "The record is the install manifest's `(backup_seq, sha256)` together with the manifest's signature. It is held (a) by the edge, sent in a `BackupHead` frame from vault to edge and returned in every `PinReceipt`; (b) by every client of an owner's account, which takes it from the receipt. The operator gives the restore tool the value shown by an owner's app and the install identity fingerprint shown there; the tool also asks the edge once EVP is up, and uses the higher. After a lifted restore the vault numbers its next backup above the recorded value and writes `restored_from` in the manifest." ADR-001 point 7 and ADR-007 point 6 say which app "owner client" is.

**Confidence.** High that it is underspecified. Medium on item 2: the missing path may be intended as a manual step.

### RS-07 · High · ADR-019 points 6, 7 and 8; ADR-007 point 8

**Problem.** Two losses of accepted mail around a vault restore, neither stated.

1. **Mail acknowledged after the backup is gone, and nothing counts it.** A record leaves the spool when "the vault acknowledges that it is durably stored" (ADR-019 point 7). The vault's disk dies; the backup is from last night. Every message delivered since then was accepted with `250`, acknowledged, deleted from the edge, and is now nowhere. No record says so, bounds it, or lets the restore report which messages were lost: the edge keeps no list of what it handed over.
2. **A stale vault can fail live mail for good.** Account B was created after the backup. Its mail is in the spool. The restored vault does not know B. ADR-019 point 7 lets a record leave the spool when "delivery fails for good", and point 8 gives the example "because the account was deleted". An unknown account is the same answer. The edge bounces B's mail and drops it, while B's member still holds devices and keys. Point 8 of ADR-007 does not say whether a restricted vault ingests, defers or refuses.

ADR-019 point 6 itself is sound across a restore: the id is stored with the record, so a re-sent record is stored once.

**Breaks.** Directive, "Delivery": "Retain accepted messages through recovery and backlog clearance." ADR-015's test "every accepted message is accounted for" has no ledger to check against after a restore.

**Smallest fix.** ADR-019 point 7, add: "A vault restored from a backup loses the mail it acknowledged after that backup. The edge keeps, for 35 days, the id, account and time of every record it handed over, so that a restore can list what is missing. This loss is stated in the threat model." ADR-007 point 8, add: "While restricted, the vault acknowledges or defers a delivery and never refuses one for good; the edge treats no refusal as final until the lift."

**Confidence.** High on item 1 as a fact; medium on its severity, since the directive may mean only outage recovery by "recovery". Medium on item 2: "fails for good" is not defined, which is the problem.

### RS-08 · High · ADR-014 points 2 and 4; ADR-001 point 7; ADR-013 point 7

**Problem.** The 72-hour rule cannot be evaluated by a verifier that replays the roster chain, and every rebuild and every restore replays it.

"A roster signed by it alone takes effect 72 hours after it is published … any current owner key can cancel it." The roster carries `created`, set by its signer. Neither the publication time nor a cancellation is a link in the chain.

1. If the clock is `created`: whoever stole the sheet dates the roster three days back. It takes effect at once. The delay protects nothing.
2. If the clock is each verifier's first sight: a rebuilt edge follows the chain from roster 1 (ADR-001 point 1) and meets a recovery-signed roster from last year. It waits 72 hours. For that time the previous roster is current on that edge, so a key the recovery roster removed, for example a stolen owner key, "can cancel it" there. The same happens on a restored vault and on a client that was offline.
3. A cancellation that reached the edge and not a client (it travels through the vault, as the record's own residual says) leaves two parties on different rosters, with no rule for which wins. Nor is there a rule when roster *n* has two valid successors: one recovery-signed, one signed by the threshold.

**Breaks.** ADR-014's test "a recovery-signed roster is refused before 72 hours and after a cancellation" cannot be written for a rebuilt edge. ADR-013 point 7 verifies old grants "against the roster chain … at the position `signer_ref` names", which needs one chain everyone agrees on.

**Smallest fix.** Point 4: "The edge counts the 72 hours, once, from the moment it first receives the roster, and records that moment in its audit chain and in every `PinReceipt` (`pending_roster`, `effective_at`). A cancellation is a roster with the same serial signed by a current owner key; it is a chain link. A recovery-signed roster that already has a successor in the chain is accepted on replay with no delay. `created` is never used as a clock."

**Confidence.** High that the rule is not replayable as written. Medium on which of readings 1 and 2 an engineer would pick.

### RS-09 · High · ADR-015 point 7 and Consequences; ADR-019 points 8 and 9; ADR-018 point 6; ADR-020 point 4

**Problem.** "Mail already accepted survives a re-key" rests on three things the records do not settle.

1. **What encrypts the spool.** ADR-019 point 9 keeps mail on "one encrypted spool volume"; ADR-018 point 6 has `edge-out` write "to its encrypted spool". No record names the key. If it is in the TPM-sealed key file, a new TPM cannot read the spool, and ADR-015 point 7 ("A spooled record can be delivered to the vault without any key from the lost TPM") is false. If "encrypted" means only that records are sealed to members, then the commit record, the outbound ids and the per-recipient outcomes are in clear on disk. Two engineers would build opposite things.
2. **The return path is lost, against the directive.** ADR-019 point 8 seals it "to an edge key". ADR-015 point 7: "What is lost with the TPM is only the protected return path of records still in the spool, so a failure notice cannot be sent for those." A record that then fails for good is neither delivered nor bounced. The directive says "Preserve protected return-path data for required failure notifications" and, for primary mail, "Persist the encrypted payload and recoverable delivery state in independent storage". The record states the loss as a fact, not as an exception the CEO must accept.
3. **The second store.** ADR-020 point 4 makes "proof of recovery after the loss of the edge volume (ADR-019 point 9)" a condition of primary mail. Point 9 says only that records "are written to a second, independent store before `250`". Nothing says where it is, how a replacement edge with new keys is admitted to it, or how that edge knows which records were already acknowledged. The proof cannot be planned from this text.

Also, ADR-015's test "every accepted message is accounted for" does not say against what count.

**Breaks.** Directive, "Delivery" and "Durability" (quoted above); the primary-mail milestone "prove recovery after loss of the edge volume".

**Smallest fix.** ADR-019 point 8: "The return path is sealed to a key that survives the loss of the edge's TPM" and name it, or ADR-015 point 7 lists the loss under a heading "Exception to the directive, for the CEO". ADR-019 point 9: name the spool's encryption key and say that sealed records and the commit record need no edge key to be read; add one sentence each on where the second store is, how a re-keyed edge authenticates to it, and that delivery state (acknowledged or not) is stored there too. ADR-015 Consequences: "accounted for" means delivered, still spooled, or bounced, counted against the edge's commit records.

**Confidence.** High for items 1 and 3 (silence). High for item 2 (the record says it).

### RS-10 · Medium · ADR-001 points 6 and 7; ADR-018 points 3, 5 and 7; ADR-002 point 7

**Problem.** The rebuild checks cover less than the pin store holds. The owner's list is "every account's chain head and every address's holder record". The store also holds "the highest Directory and KeyBundle versions", each account's device list (ADR-018 Consequences), device stops (ADR-018 point 7) and the outbound counters (ADR-018 point 5).

After a rebuild the edge takes these from the vault with nothing to compare. An old vault, or a vault that withholds, hands back an earlier KeyBundle that is still within its 90 days, with the device list that goes with it. Both are genuinely signed by the pinned key. The edge then seals to keys the account replaced, and check 1 of ADR-018 point 3 passes for a device the member's signed list had removed. The member's client warns only when "the version lags its latest KeyBundle by more than 24 hours". Device stops are simply gone in the double failure, and the daily outbound counters restart at zero.

**Breaks.** ADR-002 point 7 (the edge "rejects" a lower version; after a rebuild it cannot). Directive, demonstration 3 in the rebuilt state: a revoked device may submit again.

**Smallest fix.** ADR-001 point 4: add each account's `device_list_hash` to what `store_head` covers (the KeyBundle version is already in the receipt). Point 7: "After a rebuild an account is served only when its KeyBundle version is at least the one in the owner's list, or one of its devices has published a bundle since the rebuild. Device stops are part of the list. Outbound counters start at the daily cap, not at zero, until the next day."

**Confidence.** Medium. The harm is bounded by the client's 24-hour warning and by ADR-002's rule that a stolen device needs a pin reset, not a version bump.

### RS-11 · Medium · ADR-015 point 6; ADR-014 point 5; ADR-001 point 7

**Problem.** The vault cannot tell a re-keyed edge from an impostor by anything the records require.

1. ADR-015 lists what a re-key replaces: "new keys, a new seal epoch signed by an owner (ADR-014), a new DKIM selector in DNS". The edge's EVP certificate and WireGuard key are new too (ADR-015 Context names "its EVP credentials"). INV-9 pins them. No record says who authorises the new pin on the vault. ADR-014 point 5 makes the owner confirm "a seal key" directly with the edge, and nothing else.
2. The first way to confirm is "over SSH from the owner's computer, with the edge's host key confirmed when the edge was first provisioned". After a hardware replacement that host key no longer exists. The step cannot be followed in the one case it is most needed.
3. The loss is "handled like an edge compromise". Clients distrust a compromised epoch's results (spec B5.1). Spooled records delivered after a hardware swap carry the old epoch's seal. Whether the old epoch ends as "retired" or "compromised" is not said, so whether those messages show as trusted is not determined.

An impostor that gets its EVP key pinned cannot read mail or make clients accept its seal. It does receive the whole routing table with addresses in clear (ADR-013 point 2) and can hold or drop every submission.

**Breaks.** INV-9 in substance during a re-key. Directive: "Verify the edge fingerprint through an independently authenticated channel" covers the seal key only.

**Smallest fix.** ADR-014 point 5: "The owner confirms, in the same step and the same way, the edge's seal key, its EVP certificate key and its WireGuard key; all three are listed in the owner-signed configuration, and the vault pins the edge from there only. After a hardware replacement the SSH host key is confirmed again from the console before it is used." ADR-001 point 7: "An epoch ends as *retired* (hardware lost) or *compromised*; the configuration says which."

**Confidence.** Medium. The EVP pin may be meant to live in the signed configuration already; the records do not say.

### RS-12 · Medium · ADR-014 points 4 and 7; ADR-015 point 6; ADR-016 points 1 and 4; ADR-007 point 8

**Problem.** The 72-hour delay meets two other clocks, and the records state neither meeting.

1. **Against the senders' five days.** A household has one owner (ADR-014 Consequences). The owner's device and the edge's hardware are lost in the same week, or the owner device is simply dead when the edge's host fails. A re-key needs "a new seal epoch signed by an owner" and an owner-signed list (ADR-001 point 7). Only the sheet is left. Its roster "takes effect 72 hours after it is published". The edge answers `451` to every address for at least those 72 hours plus the work after them. Senders give up after about 5 days (ADR-002 Context). Three of the five are spent waiting by rule.
2. **Against the 16 days.** The vault is restored on day 12 of an outage. It starts restricted and needs an owner to lift it (ADR-007 point 8). With only the sheet, that is day 15 at the earliest. No record says whether a restricted vault may renew the routing snapshot. If it may not, the snapshot expires on day 16 and every account's horizon (ADR-016 point 4) reaches zero with the vault up. If it may, it renews from the backup's state, which is RS-04.
3. A roster is "published" through the vault (ADR-014 point 6). With the vault down, the 72 hours cannot even start.

**Breaks.** Directive, AF-01 row: "Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials". The owner's availability is such a dependency during a restore or a re-key and is not in the horizon.

**Smallest fix.** ADR-014 point 7, second bullet, add: "During those 72 hours no seal epoch can be signed and no restore can be lifted. An edge re-key or a vault restore that falls in them waits." ADR-007 point 8, add: "A restricted vault renews the snapshot only for routes on which its table and the edge's agree." The operator guide says to keep a second owner device.

**Confidence.** Medium. Each case needs two losses close together; the records are silent, not wrong.

### RS-13 · Medium · ADR-016 point 8; ADR-013 point 10

**Problem.** The reconciliation order cannot be tested as written.

1. "The edge delivers its spool … only then does the edge accept a reassignment of any address." Demonstration 1 drains "while new traffic continues", so the spool is never empty. "Delivered" needs a cut-off, and none is given.
2. The condition is install-wide ("any address"). One account that cannot drain (mailbox full, suspended, deleted and awaiting its notices) blocks every reassignment for everyone, for as long as it lasts.
3. Step 1 installs every "newer grant the vault holds". A reassignment is a newer grant. Step 3 says it comes last.
4. Nothing says when the edge is in this mode: after how long without contact, and how the vault is told that a reassignment is being held.

The promise itself is safe without the ordering: a spooled record is sealed to one account's keys and "is never delivered to a different account".

**Breaks.** Directive: "Reconcile before reassigning any address" has no test that can fail.

**Smallest fix.** Point 8: "After any loss of contact longer than [N] hours: (1) the edge installs every stop, revocation and grant that does not move an address to another account; (2) for an address that a grant moves, the edge installs the move once no record committed before reconnection remains spooled for that address's previous account, or once those records have failed for good; (3) the edge reports held moves to the vault."

**Confidence.** High.

### RS-14 · Medium · ADR-007 point 8; ADR-006 points 2 and 8 and Consequences

**Problem.** A restored database brings back its submission queue. A message held for undo or scheduled send at backup time, and cancelled by the member afterwards, is `held` again. Its hold time has passed, so the vault relays it. ADR-006 point 8 drops a repeat of a *finished* submission; a cancelled one never reached the edge, so the edge sends it. ADR-006 names this as something only a hostile vault does. An honest restore does it too.

Point 8's "no submission" does not say whether it covers relaying the restored queue or only accepting new calls. With RS-01, the vault is often not restricted at all.

**Breaks.** A member's cancelled message is delivered.

**Smallest fix.** ADR-007 point 8, add: "A restored vault relays no submission from the restored queue. Each is marked `failed` with the reason `restored`, and the sender's client offers to send again."

**Confidence.** High on the mechanism. Medium on severity: the window is the hold cap, 7 days.

### RS-15 · Medium · ADR-013 point 1; ADR-007 point 2

**Problem.** A restored vault's counters are behind the edge's, and no record says how they catch up. A grant's `serial` "rises with every change to the same address"; the edge "keeps the highest and rejects a lower one". The vault restored to serial 5 for address X, with the edge at 7, offers 6 to the next signer. The edge rejects the new, legitimate grant. The receipt gives the count and hash of an account's routes, not their serials, so the signer cannot learn the right number. The same applies to the snapshot version (RS-04) and to `backup_seq` (RS-06).

**Breaks.** ADR-013 point 1 after any restore: valid changes are refused with no defined recovery.

**Smallest fix.** ADR-013 point 1: "A rejected grant's refusal carries the highest serial the edge holds for that address, and the signer signs again above it." With RS-04 (b) the vault learns the serials before anyone signs.

**Confidence.** Medium. Who assigns a serial is not stated; if the signer's client asks the edge first, the problem does not arise.

### RS-16 · Medium · ADR-001 point 7 and its withdrawn test; ADR-015 points 4 and 6; ADR-006 point 3

**Problem.** Two edge cases are folded into one, and a third is not treated.

1. ADR-001 point 7 is "Loss of the volume". ADR-015 point 6 is loss of the TPM with the volume kept, and it orders the same rebuild. The spool survives one and not the other; the pin store is still on disk in one and not the other. No record says whether a pin store that outlived its TPM is trusted or discarded, or what authenticates it at rest.
2. The edge's volume restored from a host snapshot. ADR-015 point 4 keeps the TPM's state out of a snapshot, so the old key file still unseals. The edge then runs with an old pin store, old stops, old outbound ids (the replay guard of ADR-006 point 8) and submission keys that had been destroyed (ADR-006 point 3). ADR-001 says only that the edge "cannot tell". The vault can: the edge ships its audit head every 5 minutes (spec B5.9) and a lower sequence is a rollback. No record uses that, and nothing is restricted when it happens.

**Breaks.** "How old state is detected" has no answer for the edge's own volume beyond a client warning.

**Smallest fix.** ADR-001 point 7: "The rebuild applies when the volume or the TPM is lost; a pin store without its TPM is discarded. If the vault sees the edge's audit head go backwards, or a receipt's `store_head` behind the vault's copy, it alerts every owner and the edge is treated as re-keyed."

**Confidence.** Medium. Item 2 needs the edge's host or an operator's mistake.

### RS-17 · Low · wording

- ADR-001 point 7: "Two checks catch that", followed by three bullets, of which the second and third are one rule.
- "Re-key" means two things. ADR-013 point 2: the edge changes its lookup key "whenever it likes … Nobody signs anything again." ADR-013 point 9 and ADR-001 point 7: after a re-key an owner signs the table and a newer grant "waits for its signer to confirm it". Name the first "lookup-key rotation".
- ADR-013 point 5 keeps holder records "for the life of the install". After a volume loss they exist only as far as the vault's grants and the owner's list reach (RS-03). Say "for the life of the install, rebuilt after a loss as point 9 describes".
- ADR-014 point 4 says the sheet holds "a different key with one narrow use". It holds two: one signs a roster after 72 hours, the other opens the identity key's backup at once and silently (ADR-007 point 7). ADR-015 rejects a third use because it "widens what one piece of paper can do"; the second use deserves the same sentence.

## Directive coverage

| Directive sentence (shortened) | Record and point | Covered? | Note |
|---|---|---|---|
| Demo 4: "Restore an old backup after revoking a device and retiring an address." | 007 point 8 | Partly | Named, but the walk stops at the restart (see below). |
| Demo 4: "Detect the older state using an independent trusted record." | 007 point 6 | Partly | Detects an older *backup*, not older *state* (RS-01). The record's holder and path are open (RS-06). |
| Demo 4: "If freshness cannot be established, restrict sensitive actions" | 007 point 8 | Partly | Three actions only; the revoked device still reads (RS-02); the restored queue still sends (RS-14). |
| Demo 4: "and defer uncertain routes until trust is restored." | 007 point 8 | Not determinable | No trigger on the edge, no definition of "cannot confirm", no proof that ends it (RS-04, RS-05). |
| AF-06 row: "Test operator recovery after hardware replacement." | 015 point 6, point 7, Consequences | Partly | A test is named. Spool key, return path, EVP re-pin and the owner's confirmation step are open (RS-09, RS-11). A stolen device can release an old pin (RS-03). |
| AF-06 row: "A disk copy alone must be unable to unlock it." | 015 points 1 and 4 | Yes, for keys | A snapshot of the volume can still roll the edge's state back (RS-16). |
| R-04 row: "Establish a separate, offline owner recovery procedure." | 014 points 4 and 7 | Partly | The 72-hour rule is not replayable (RS-08) and its cost in a re-key or restore is unstated (RS-12). |
| R-04 row: "Verify the edge fingerprint through an independently authenticated channel." | 014 point 5 | Partly | Seal key only; the SSH path fails after a hardware swap (RS-11). |
| R-04 row: "Owner succession must confer no access to member mailbox keys." | 014 point 8 | Yes | Sound. |
| Outage: "Apply known revocations immediately." | 016 point 6 | Yes while connected | A restored vault un-applies unsigned ones (RS-04). |
| Outage: "it may continue accepting mail for the old route until its receiving authority expires" | 016 point 7 | Yes | Sound. |
| Outage: "Defer mail for expired or uncertain routes and alert the operator independently of the vault." | 016 points 5 and 6 | Partly | Expiry is covered. "Uncertain" after a restore is not (RS-04), and a restore is not among the alert's triggers in point 5. |
| Outage: "Reconcile before reassigning any address." | 016 point 8; 013 point 10 | Partly | The order is not testable (RS-13) and runs one way only (RS-04). |
| Outage: "Never redirect queued mail to a new owner." | 016 point 8; 013 point 10 | Yes | Sound: a spooled record is bound to one account. |
| Delivery: "Retain accepted messages through recovery and backlog clearance." | 019 point 7; 015 point 7 | Partly | Mail acknowledged after the backup is lost unstated; a stale vault can fail live mail (RS-07). |
| Delivery: "Preserve protected return-path data for required failure notifications" | 019 point 8 | Partly | Lost on every re-key, by 015 point 7's own words (RS-09). |
| Identity: "preserve submission deduplication and per-recipient progress across restarts" | 018 point 6 | Yes for restarts | Lost on a re-key; a restored vault resends its old queue (RS-14). |
| Durability: "For primary mail, require storage that survives loss of the edge volume … Persist the encrypted payload and recoverable delivery state in independent storage" | 019 point 9 | Partly | Stated as a rule; nothing designed (RS-09). |
| Primary mail: "prove recovery after loss of the edge volume" | 020 point 4; 019 point 9; 001 point 7; 013 point 9; 015 point 6 | Partly | The pin and route rebuild is designed; the mail's recovery is not. |
| Demo 1: "Reconnect, drain while new traffic continues, and account for every accepted message." | 016 point 8; 019 points 4 to 7 | Partly | No cut-off for "delivered its spool" (RS-13); no ledger to count against (RS-09). |

## Demonstration walk-through

### Demonstration 4

1. *Steady state.* Account A has devices D1 and D2 and alias X. Backup *n* runs; the vault publishes `(n, hash)` (007 point 6). **Determined**, except who holds the record (RS-06).
2. *Revoke D2.* Three routes, with different results later: an admin's unsigned stop, relayed to the edge (003 point 4, 018 point 7); a new device list and KeyBundle signed on D1 (002 point 6); or, for a stolen device, a pin reset by the recovery key (001 point 8). **Determined.**
3. *Retire X.* Three routes again: a signed `address` grant with state killed (013 point 4); the vault's unsigned stop (013 point 5); or deleting the account. **Determined.**
4. *Lose the vault; restore backup n.* Signatures are checked against the pinned identity key (007 point 5) and, from nothing, the sheet opens the identity key (007 point 7). **Determined**, apart from how the pinned key reaches the new host (RS-06).
5. *Detect.* If a backup *n+1* was recorded, the restore "names the gap". If *n* is the newest, it finds nothing and starts unrestricted. **The records stop giving the directive's outcome here** (RS-01).
6. *Restrict.* The vault refuses route changes, enrolment and submissions. D2 logs in and reads (RS-02). What the edge does is **not determined**: no trigger, no rule for which routes are deferred, no rule for the vault's first snapshot (RS-04). Result by route of step 3: a killed grant stays killed on the edge; a stopped address and a suspended account come back if the edge accepts the snapshot; the vault's own table shows X active in every case.
7. *Restore trust.* "An owner has compared the two states." Which states, with what tool, signed how, checked by whom: **not determined** (RS-05).

So: a device revoked after the backup regains the mailbox at the vault in every variant, and regains submission where its revocation was an unsigned stop. An address retired after the backup stays dead only if it was retired by a signed grant and the edge's volume survived.

### Recovery after loss of the edge volume

1. *Loss.* Gone: the pin store, route table and holder records, the snapshot, the spool, the key file, outbound state and counters, the edge's audit chain, and the edge's copy of the backup record. Pilot: undelivered accepted mail is lost, by decision (019 point 9). **Determined.**
2. *New keys.* `edge-keyd` generates them and seals them to the TPM (015 point 1). **Determined.**
3. *Owner confirms the seal key* over SSH or by console (014 point 5) and signs a configuration with the new epoch. The SSH host key "confirmed when the edge was first provisioned" is gone; the EVP and WireGuard keys are not mentioned. **Partly determined** (RS-11). With only the sheet left, add 72 hours (RS-12).
4. *DNS.* A new DKIM selector (015 point 6). **Determined**; a human step under G5.
5. *Replay.* The vault sends the roster chain, pin chains and grants; the edge verifies each link (001 point 7, 013 points 7 and 9). Every address answers `451`. **Determined.** KeyBundles, device lists and stops arrive unchecked (RS-10).
6. *Owner signs the list.* Matching records are served. **Determined**, but only as good as the list is recent (RS-03, RS-06).
7. *The rest.* "One of the account's own devices confirms." How, and which device counts, is **not determined**, and a superseded device qualifies (RS-03).
8. *Mail.* For primary mail the records and commit record are in "a second, independent store". How the new edge reaches it and resumes: **not determined** (RS-09). The records stop here for the directive's "prove recovery after loss of the edge volume".
9. *If the vault is also old.* The chains the vault replays are short; the newest links exist nowhere. Outcome per account depends on the owner's list and on RS-03. **Not determined** as a case; no record names it.

### Operator recovery after the edge's hardware is replaced

1. *New machine, new TPM, old volume attached.* The key file does not unseal; `edge-keyd` does not start; the edge is silent on port 25 and alerts the operator (015 point 3). **Determined**, though the alert is sent by an edge that has no keys and no working mail path (016 point 5 lists "when key unsealing fails"; how it is sent then is not said).
2. *Is the old pin store used or discarded?* 015 point 6 says rebuilt; nothing says what happens to the copy on disk. **Not determined** (RS-16).
3. *Re-key, confirm, DNS, replay, owner's list:* as steps 2 to 7 above.
4. *The spool.* "A spooled record can be delivered to the vault without any key from the lost TPM" (015 point 7). True only if the spool's encryption key is not in the TPM's key file, which no record says. **Not determined** (RS-09).
5. *Delivery.* Records carry the old epoch's seal and their stored ids, so the vault stores each once (019 point 6). **Determined.** Whether clients trust the old epoch: **not determined** (RS-11).
6. *Failures.* A record that can no longer be delivered cannot be bounced; the return path is lost (015 point 7). **Determined, and against the directive** (RS-09).
7. *Outbound.* Queued submissions fail with `key-expired` and clients offer to resend (006 point 4 and Consequences). Per-recipient outcomes are lost with the outbound state, so a resend may repeat a recipient. **Determined**; a stated cost in ADR-006, not restated in ADR-015.
8. *"Every accepted message is accounted for."* No count to check against. **Not testable as written** (RS-09).

## Not checked

- The cryptography itself: the TPM policy of ADR-015 point 2, label separation, HPKE use, and whether the pin chain's signatures compose. That is the B6.9 review.
- The deferred records (ADR-004, 005, 010, 012) beyond a full read; ADR-012's single-host shape makes most of the above moot and is out of V1.
- `spec/facts.md`, `spec/review/d20-edge-hosting-report.md` and the merge decisions were not read.
- The change requests the records cite (`scr/001` to `scr/010`) are not in the tree; `scr/` holds only a README. Whether each record's change to the spec is declared there could not be checked.
- Client behaviour after a restore beyond what the records state (for example how a client reacts to a vault that serves an older device list than the one it has seen; spec B5.7 says clients "reject rollback", and no record says what the member then sees).
- Token and session state in `auth.db` across a restore, beyond the one remark in RS-02.
- Timing claims (5-day sender retry, 24-hour client checks) were taken from the records, not measured.
