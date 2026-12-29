# Second review: what was done with each finding

**What this review was.** Five reviewers on Fable 5.2, each with a fresh context, read all 20 decision
records against the CEO's architecture decision of 2026-12-28. Each took one area: routing, recovery,
signing, storage, restore. Their reports are in this folder, unchanged. They reviewed the records as
they stood at commit `e65bb6f`, before any fix below.

**What it was not.** The CEO's decision asks the CTO for an independent second review of all the records
together at the protocol freeze. That review is still owed. This one was run early by the architect, so
that the spec change requests are not written from records with known holes.

**Counts.** 91 findings: 5 critical, 25 high, 51 medium and 10 low. The five critical rows are four
problems: RC-01 and SG-01 are the same one, which the routing reviewer also found and rated high
(RT-01). The other three are in restore (RS-01 to RS-03).

**Found while fixing.** Applying the fixes turned up 60 more problems: 1 critical, 15 high, 28
medium and 16 low (FX-01 to FX-60). The critical one was that the fix for RC-01 could not be
enforced as first ruled. They are listed after the five tables, and rulings X-17 to X-29 answer
them. Not all of those answers held. The review of the fixes reopened eight findings, and three
mechanisms are being designed again: the edge rebuild, how owner-signed material reaches the edge
and comes into force, and the restricted vault (see "Review of the fixes", below).

**How to read the table.** Each finding has one of five outcomes.

- **Fixed**: the record now carries the fix. "As proposed" means the reviewer's smallest fix was applied
  as written. "Ruling X-n" means the fix follows a ruling below, because reviewers overlapped or
  proposed different fixes.
- **CTO decision**: the answer changes what the product promises. On 2026-12-28 the CEO asked the CTO
  to take the best decision on every review finding. Each such decision is made here, with its reason,
  logged in `docs/company/decisions.md`, and listed in `adr/000-decisions.md` (H32 onward) so that the
  CEO can review it after the fact and overturn it.
- **Later document**: the finding is about a format, a label or a measured number that a later design
  document fixes. The record names that document.
- **Not accepted**: with the reason.
- **Reopened**: the review of the fixes found that the fix does not hold. The finding is open.

## Rulings

These settle the points where findings overlap. They are the CTO's decisions, taken under the CEO's
instruction of 2026-12-28 that the CTO decide every review finding. The CEO reviews them after the fact.
What that instruction does not cover stays with the CEO: money, accounts, DNS and hosts, and live
signing keys.

### X-1. Moving an address, and sending from it (RC-01, RT-01, SG-01, RT-02, RT-08, SG-08)

Three reviewers found the same hole independently. It is the critical finding on moved addresses
(RC-01, SG-01).

1. Only an owner key may give an address to an account other than the last one that held it. A
   delegation cannot cover it. ADR-017 point 8 stands; ADR-013 points 4 and 6 and the last line of
   ADR-002's Consequences give way.
2. Such a grant carries `may_send` false. The edge refuses it otherwise. *Amended after the fixes
   (FX-60):* unless the grant carries a release, or returns the address to its `send_holder` (X-29
   point 17).
3. **CTO decision (H32).** In V1 the edge accepts `may_send` true on an address
   whose last holder was another account only if that last holder's AIK also signed the grant. Without
   that signature the address stays receive-only in its new account. Rejected: letting an owner key
   allow sending from a moved address. In the two-account pilot the administrator is the owner, so that
   would let the administrator send as the other member, which demonstration 3 forbids. How the edge
   enforces this is ruling X-17: it adds one field to the holder record and one optional field to the
   grant. Relaxing the rule later removes a check and no field, so it is still a two-way door. What a
   member loses by it is decision H42 (X-17 point 6). *Amended after the fixes (FX-01).*
4. Who may set `may_send`. To true: an owner key; or the holder's AIK, only for an alias it claimed
   itself, only where the owner-signed configuration allows it, and never for an address resolved
   through a catch-all. When the configuration is silent, it is not allowed. To false: the holder's AIK
   or an owner key. The `account` grant gains `may_send`, for the account's first address. A delegation
   may set it to true only there, and only for an address that never had a holder (X-18 point 1).
5. "Sending as another member" means sending from an address whose holder is another account, or whose
   `send_holder` is another account (X-17, as corrected by X-29 point 2). *Amended after the fixes
   (FX-42):* this first said "last holder", which did not match what the edge can enforce.
6. Demonstration 3 is run with a receive-only alias, a catch-all, a revoked device, an administrator
   holding the widest delegation, and an owner key attempting to move an address and then send from it.
7. `routes_head` in the receipt is the count and hash of, for each address and catch-all whose holder
   is the asking account: its commitment, its highest serial, its state, its stop flag and `may_send`.
   A client warns when a serial is higher than it last saw and it did not sign the change. A move away
   and back raises the serial twice, so it shows. How the client gets the entries behind the hash, and
   what else it warns on, is X-19.

### X-2. A catch-all never takes mail for an address that has a holder (RT-03, RT-11, RT-07)

1. An address is routed when a grant names it. Mail delivered through a catch-all creates no holder
   record.
2. An address that has a holder record is never resolved through the catch-all, whatever its state.
   Killed or stopped gives `550 5.1.1`. Expired, unverified, or without a valid KeyBundle gives `451`.
3. After a catch-all is cleared or moved, a claim of an address in that domain needs an owner key.
   X-18 point 2 widens this to every domain that has, or ever had, a catch-all.
4. ADR-016 carries one table of the edge's answer for each kind of recipient in each state (snapshot
   fresh; vault away and snapshot valid; snapshot expired; rebuild). Every cell is filled from the
   rules in the records. With an expired snapshot the edge keeps listening and answers `451` for every
   recipient. Reception ends at the horizon, not at 14 days.

### X-3. "Current authority" has one definition (RT-06, SG-18)

In ADR-016: the edge has current authority for an account when it has installed and acknowledged a
snapshot issued in the last 36 hours (starting value, judgment), holds an unexpired KeyBundle for
the account, is not in a rebuild (ADR-013 point 9), and the vault has not declared itself restricted
(ADR-007 point 8). ADR-018 point 8 points to that sentence. While the vault holds no acknowledgement
younger than 36 hours, it refuses route changes, enrolment and device links, and holds submissions.

*Amended after the fixes (FX-30).* Read literally this stopped every enrolment, since a new account has
no KeyBundle, and it contradicted X-9 point 5. X-24 splits it into authority for the install and
authority for an account, and adds recovery to what the vault refuses.

### X-4. The reception horizon (RT-05, ST-02, RT-15)

ADR-016 point 4 is rewritten once, for both findings.

1. The horizon of an account is the earliest of: the snapshot's expiry; the expiry of the account's
   KeyBundle; the expiry of the edge's TLS certificate; the day the whole spool would fill; the day the
   account's own share of the spool would fill at that account's rate; and now, if the account is
   flagged full.
2. It is recomputed at least hourly. The spool terms are forecasts and are reported as forecasts.
3. The promise does not cover a sender network that has reached the cap of ADR-008 point 6. `doctor`
   reports the largest network's share over the last 7 days against that cap.
4. Wording: a snapshot is valid 16 days from its issue. That is at least 14 days after contact is lost,
   as long as the last refresh was no more than 48 hours old.
5. **Open, and listed in `adr/000-decisions.md`:** the "published load" of demonstration 1 is not set
   by any record. It must say the rate, the sizes and how many sender networks the load comes from. On
   the records' own figures, a load from one sender network is refused near day 5.

### X-5. Bounds and numbers (ST-01, ST-16, ST-18, ST-19, RT-10, SG-11)

1. Where the spec or a record already has a figure, the record quotes it: memory of
   `96 MB + 1.5 MB × sessions` with `sessions_max = min(300, 20 + accounts)` (B1.3); 50 MB per message
   and 100 recipients (B5.1); 512 MiB of sealed bytes per message, and 5% of the spool or 512 MiB per
   sender network (B5.1, ADR-008 point 6); 1 GiB of spool per account and at least 8 GiB (ADR-008);
   256 KiB per body chunk (ADR-019 point 10); 1 MiB per frame (AF-03); 4 records in flight (B5.3); a
   jump of at most 1,000 in a version (ADR-002 point 7), now applied to grant serials and configuration
   versions as well; 5,000 aliases (B0.3), which now counts deleted ones.
2. Where no figure exists, the record does not invent one. It names the limit, gives the reply when
   the limit is hit, and lists the number under "Numbers still to set" in ADR-019 with the measurement
   that will set it. A starting value may be given, marked as judgment, with how it was derived.
   - Staging budget. Starting value: one eighth of the spool limit, 1 GiB in the pilot. Derivation: five
     sessions from one sender network at the 50 MB size limit hold 250 MiB, a quarter of 1 GiB.
   - One sender network's part of staging. Starting value: a quarter of the staging budget.
   - Per-account share of the spool. Starting value: the spool limit divided by the number of accounts,
     so that the shares sum to the limit.
   - Signatures verified per message, DNS queries per message, outbound message size and queue depth,
     failure notices per return path, refusal entries per account per hour: open, each with its
     measurement.
3. Reply codes are decisions, not measurements, and are fixed now: staging used up gives `452 4.3.1`
   after the edge has read and discarded to the end of the data; an account over its share gives
   `452 4.2.2`; a recipient beyond what fits at the declared `SIZE` gives `452 4.5.3` at `RCPT`;
   `552 5.3.4` is given only when the sealed record for a single recipient exceeds a cap that does not
   change. (X-43 would withdraw the clause on `552 5.3.4`: a working reading, not in force.)

### X-6. What suspending an account does (RC-14)

**CTO decision (H33).** Suspension blocks the account's
sessions on the vault and its submissions on the edge. It does not change routing: mail for the
account's addresses is still accepted, sealed to the member's keys and stored. To refuse mail for an
address, the separate stop flag exists. Lifting a suspension restores the same state. The member's
devices show it. A device revoked by the server is never restored by the server: it returns only
through a device link or recovery.

Reason: a suspension can be undone, and bounced mail cannot. It also keeps suspension from being a way
to disturb or divert a member's incoming mail.

### X-7. The pin chain, the reset and the recovery keys (SG-06, RC-13, RC-05, RC-07, RC-03, RC-16)

1. Three kinds of link, each `label ‖ length-prefixed fields`:
   - binding, the first link: `{account_uuid, aik_pub, recovery_pub, created}`, signed by the invite
     key under `inkfoldmail/v1/sig/enrolment-binding`;
   - rotation: `{account_uuid, sha256(previous link), new_aik_pub}`, signed by the current AIK under
     `inkfoldmail/v1/sig/aik-rotation`;
   - reset: `{account_uuid, sha256(previous link), new_aik_pub, new_recovery_pub}`, signed under
     `inkfoldmail/v1/sig/pin-reset` by the recovery signing key named in the latest link that names
     one.
   The edge accepts one link per position. After a reset the device list starts again under the new
   AIK, and the old AIK's bundles and device lists are refused.
2. The recovery signing key (`recovery_pub`) is a key of its own. It is not the key that signs recovery
   calls to the vault. Labels for what is derived from the recovery words: `inkfoldmail/v1/recovery/wrap`
   (the key that wraps the account key), `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`
   (the recovery identity, ADR-009), and `inkfoldmail/v1/recovery/reset` (the recovery signing key).
3. A member's recovery secret is replaced only by a reset, which needs the old words. After a loss,
   recovery is followed by a reset while the words are in memory.
4. **CTO decision (H34).** V1 has no way to replace recovery words that are lost while devices remain.
   A member in that position, or one who believes the words were copied and cannot reset first, moves
   to a new account. The onboarding text says so. Every other device of the account shows a notice
   when a device is added through recovery or a reset is made. Rejected: a replacement signed by a
   device, which would let a stolen device take the reset key.
5. `PinReceipt` gains `chain_head` (the hash of the newest link), the hash of the roster and the hash
   of the configuration. The enrolling device checks that the first link is its own binding. A client
   warns when `chain_len` rises and it did not make the change, and when a seal epoch appears that it
   has not seen.
6. The edge refuses an `account` grant whose `account_uuid` has, or ever had, a pin chain, for the life
   of the install. Founding the install again is a new install, with a new `install_id` and an empty
   pin store, so this rule needs no exception. It uses a re-anchor invite: the invite names the
   existing account; the client signs a new binding with its existing `aik_pub` and `recovery_pub`,
   keeps every key, and tells the member that the install's root is changing.

### X-8. The owner roster (RC-04, SG-03, RC-09, RC-10, SG-11, SG-12, SG-07, RC-17, RC-08)

1. Roster n+1 carries exactly serial n+1 and the SHA-256 of roster n. With a cancelled roster in
   between, see X-21 point 1.
2. A roster signed by the owner recovery key, and a roster signed by owner keys that changes
   `recovery_pub` or `recovery_enc_pub`, take effect 72 hours (starting value, judgment) after the
   edge first receives them. The edge counts the 72 hours once, writes the moment to its audit
   chain, and reports it in every `PinReceipt` (`pending_roster`, `effective_at`). Clients and the
   vault take `effective_at` from the receipt. The roster's own `created` field is never used as a
   clock. A delayed roster that a receipt of the current edge shows as in force is accepted on
   replay with no delay, so a restored vault does not wait again (RS-08). *Amended after the fixes
   (FX-58):* this first said "that already has a successor in the chain", which a thief with the
   sheet could arrange (X-29 point 15). A rebuilt edge follows X-29 point 1.
3. A cancellation is `{label, sha256(roster), serial}` under `inkfoldmail/v1/sig/roster-cancel`, and it
   is a link in the roster chain, so a replay meets it. An owner key of the current roster may cancel a
   recovery-signed roster. The owner recovery key may cancel an owner-signed roster that changes the
   recovery keys.
4. When two valid successors of one roster exist, the edge and clients keep the first they verified
   and alert on the other.
5. **CTO decision (H35).** With a sole owner, a stolen and unlocked owner device cannot be removed by
   the sheet: the stolen key cancels the recovery roster. The record now says so, and says that the
   remedy is to found the install again. Rejected: letting the sheet prevail, which makes a stolen
   sheet the stronger threat, since paper has no lock. The pilot should keep the owner key where it
   asks for a PIN or a passphrase at every use, so that an unlocked theft is unlikely; which device is
   the CEO's choice (H21, and X-28 point 8). X-21 point 4 widens this decision to a stolen sheet.
6. A delegation ends when a roster removes the key that signed it. A grant is accepted if its signer is
   in the current roster or is the current pin; `signer_ref` is used only in a rebuild. A configuration
   signed by a key since removed stays in force until a remaining owner signs the next version, and no
   seal epoch it added is trusted until then.
7. The owner's sheet is entered only into the owner's tool on an owner device, never on the vault host
   or the edge. Setup is not complete until the owner has entered the words again and the tool has
   reproduced both public keys.
8. The roster pin and chain are part of the edge's pin store, written once and never replaced by
   provisioning. In the direct check of ADR-014 point 5 the owner types or scans the fingerprint shown
   on the edge's console into the signing tool, which compares; the tool also reads back the roster
   fingerprint the edge has pinned.
9. The claims about what an owner key cannot do are narrowed to "an owner key alone" and to "stored
   mail and mailbox keys". The records now state the residual: an owner key together with control of
   the vault can list a seal key of its own, and with it forge receipts and read outgoing mail that a
   member's device seals to a false submission key. `key_id` becomes the SHA-256 of the submission
   public key, and the edge checks that the signed `key_id` is the key that opened the blob, so such a
   message cannot be passed on to the real edge unnoticed.

### X-9. Rebuilding the edge after a loss (SG-05, RT-09, RC-18)

1. The owner-signed list is `{label, install_id, seal_epoch, roster_serial, count, hash}` under
   `inkfoldmail/v1/sig/rebuild-list`. The edge accepts it only for its current seal epoch. The owner's
   client keeps, with the list, the receipt whose `store_head` matched it, and the signing tool checks
   the list against that receipt before signing.
2. At a re-key the owner's tool gives the edge the current roster directly, over the channel of
   ADR-014 point 5. The edge accepts no older roster.
3. A chain shorter than the list cannot be confirmed by a device. It stays at `451` until the missing
   links arrive or the recovery signing key signs a reset. A chain longer than the list is confirmed by
   a signature of the AIK at its head over `{label, account_uuid, sha256(head link), seal_epoch}` under
   `inkfoldmail/v1/sig/rebuild-confirm`.
4. A confirmation of a grant must be signed by a key in the current roster or by the account's current
   AIK, never at the position `signer_ref` names.
5. After a rebuild the edge refuses member-signed claims until every account in the owner-signed list
   has completed a receipt check, or for 7 days (a starting value, judgment). An owner key may sign a
   claim meanwhile. An address that is in the list and has no replayed grant gets `451`.
6. A holder record is listed as `(addr_commit, salt, account_uuid, serial)`. `doctor` and the owner
   client warn when the newest matched list is older than 48 hours.
7. The residual is stated: a change made after the owner's last daily check can still be cut off.

### X-10. Where a linked or recovering device gets its trust anchor (SG-04, RC-11, RC-02, RC-12)

1. Device link. The new device signs its hand-over key and its device key with the link signing key.
   The trusted device verifies that signature against the link key it derived itself before it seals
   the account key or signs the device list, and refuses otherwise. The add call is refused unless the
   same connection has completed a password login. In the same sealed message as the account key, the
   trusted device hands over the roster chain it holds.
2. Recovery. The wrap of the account key under the recovery secret also carries, inside the
   authenticated plaintext, the roster fingerprint and the install identity key that the first device
   pinned. A recovering app pins those. The recovery sheet also carries the account id and the host.
3. The roster fingerprint in the install descriptor is information only. No client pins a roster from
   it.
4. The password in each flow. A device link needs a password login before the add call. Recovery needs
   the words only, and the recovered device then sets a new password. **CTO decision (H36):** a forgotten password is replaced only with the recovery secret, and
   an administrator cannot reset it. Passkey login and passkey unlock are out of V1
   (CTO decision, H18).

### X-11. The seven checks cover local mail too (SG-02)

`edge-out` makes the seven checks of ADR-018 point 3 on every submission, before it applies the domain
signature or hands the message to the inbound sealing path for a local recipient. ADR-011 point 3
refers to those checks and no longer has a rule of its own.

### X-12. Changes between snapshots, and stops (RT-12, SG-09, RC-15)

1. Changes between snapshots travel at once, as single grants and stop frames, and the edge
   acknowledges them. The route table is cumulative: leaving an address out of a snapshot changes
   nothing.
2. The edge rejects a snapshot whose expiry is more than 16 days ahead, or whose version is not higher
   than the one it holds. A snapshot is signed with the install identity key under
   `inkfoldmail/v1/sig/routing-snapshot`.
3. A stop on a route is lifted only by an explicit lift. A snapshot that omits a stop the edge holds
   does not lift it; the edge reports the difference in its receipt and to the operator.
4. A device stop travels in its own frame at once and in every snapshot. The edge clears it only when
   an AIK-signed device list of a higher version lists the device as active, never on the vault's word.
   A stop also ends that device's submissions still queued on the edge.
5. A restricted vault (ADR-007 point 8) accepts no enrolment, device link or recovery, and no session
   for a device that is absent from, or stopped in, the device list the edge holds for its account. It
   takes those lists and stops from the edge before it admits any device.

### X-13. Storage (ST-03 to ST-17)

The fixes are applied as the storage reviewer proposed them, with these rulings.

1. Delivery ids (ST-03). The vault keeps each delivery id with the stored message, and keeps the id
   after the message is deleted. Ids have no age limit; the 30 days of B5.3 goes, through `scr/004`. A
   recognised id is answered with `Ack`, before any quota check, and stores nothing. This store grows
   by one id per message. *Amended after the fixes (FX-26):* it is not bounded, see X-28 point 1.
2. What "encrypted spool" means (ST-11). Every message on the volume is sealed to its recipient. The
   volume itself is not encrypted under an edge key, so the inbound spool can be read after a TPM loss.
   A commit record holds delivery ids, account ids and hashes, and no address. `edge-out`'s record of
   submission ids and of each recipient's outcome holds addresses; it is encrypted under a key in the
   TPM-sealed key file. After a TPM loss it cannot be read: those submissions are "outcome unknown",
   and nothing is sent again without the sender asking. *Amended after the fixes (FX-22):* the vault
   marks them, not the edge, which can no longer read their ids (X-26 point 1).
3. Leaving the spool (ST-05). A record leaves when the vault acknowledges it, or when delivery fails
   for good. It fails for good only when the account no longer exists, or when the record is damaged on
   the edge's disk. Never because of age, never because a mailbox is full, and not because an account
   is suspended (X-6). A failure notice is then sent, unless the return path is null or can no longer
   be opened. Either way the removal is written to the edge audit chain. The name of the `Nack` code is
   fixed in `spec/evp.md`.
4. **CTO decision (H37), primary mail (ST-12).** The owner-signed configuration carries
   `durability`, either `pilot` or `primary`. Under `primary` the edge answers `250` only after a
   second store has confirmed that the sealed records and the commit record are synced; with no
   confirmation in time it answers `451`. The second store shares no disk, host or provider account
   with the edge volume. The time limit is a number still to set. The pilot runs as `pilot`; the
   second store is built before primary mail, not before the pilot.
5. **CTO decision (H38), mail acknowledged after the last backup (ST-13).** The record now states it:
   mail that the vault acknowledged after its last backup is lost if the vault is restored from that
   backup, and the restore reports the span of time affected. This is accepted for the non-sensitive
   pilot. Before primary mail, a rule is designed under which the edge keeps a record until a signed
   backup covers it.
6. The release key that signs boot measurements (SG-14). It is a long-lived key under gate G5,
   separate from the keyless signature of B10.5. Who holds the live key stays with the CEO (H39), as every
   live signing key does; the build uses disposable test keys. No release
   counter is added: ADR-015 point 5 now says that every signed release stays accepted, and why that
   is within the record's stated adversary, a disk alone.

### X-15. Restoring the vault from a backup (RS-01, RS-02, RS-04 to RS-07, RS-13 to RS-15)

1. A restored vault always starts restricted. A restore always loses what changed after the backup was
   taken, and a backup number cannot show that nothing changed. The record of ADR-007 point 6 stays,
   for what it can do: name an older backup put in place of the newest.
2. While restricted, the vault serves no account to any device and relays nothing to the edge except
   acknowledgements of deliveries and the three other things X-25 point 1 names. Owner devices may reach the reconciliation calls only. It
   acknowledges or defers a delivery and never refuses one for good, and the edge treats no refusal as
   final until the lift. This replaces the narrower rule of RC-15.
3. The restored vault says in its handshake frame that it was restored, and from which `backup_seq`
   (X-25 point 5 on the frame's name). From then
   until the lift the edge:
   (a) keeps its own table and accepts no snapshot content that lowers a serial or a version or removes
   a stop;
   (b) sends the vault every grant, pin-chain link, roster, configuration, KeyBundle, device list,
   stop and suspension it holds; the vault verifies the signed ones and adopts those newer than its
   own (X-25 point 4 for suspensions);
   (c) answers `451` for every address on which the two tables still differ.
   The vault sets its snapshot version above the edge's before it sends one.
4. The lift is a statement `{install_id, restored_backup_seq, store_head, roster_serial, issued}` signed
   by an owner key under `inkfoldmail/v1/sig/restore-lift`. The vault first takes the newest roster and
   configuration from the edge or an owner client, verified from roster 1, and refuses a lift made
   under an older roster. The edge verifies the same statement before it ends the deferral. The owner's
   tool shows the difference between the vault's table and the edge's and, for unsigned changes, the
   edge's stop set.
5. The independent record is the install manifest's `(backup_seq, sha256)` together with the manifest's
   signature. The edge holds it, sent in a frame from the vault whose name is fixed in `spec/evp.md`,
   and returns it in every `PinReceipt`. Every client of an owner's account holds it too, taken from
   the receipt. "Owner client" means the mail app of an owner's account, not the device that holds the
   owner key. The operator gives the restore tool the value and the install identity fingerprint shown
   by that app; the tool also asks the edge once the link is up, and uses the higher. After a lifted
   restore the vault numbers its next backup above the recorded value and writes `restored_from` in the
   manifest.
6. Mail acknowledged after the backup is lost (decision H38). So that a restore can list what is
   missing, the edge keeps the id, account and time of every record it handed over. For how long is a
   number still to set; the reviewer's starting value is 35 days.
7. A restored vault relays no submission from the restored queue. Each is marked `failed` with the
   reason `restored`, and the sender's client offers to send again.
8. A rejected grant's refusal carries the highest serial the edge holds for that address, and the
   signer signs again above it.
9. Reconciliation after any loss of contact longer than 36 hours, in this order (this is also the fix
   for RT-04): (1) the edge installs every stop, revocation and grant that does not move an address to
   another account; (2) for an address that a grant moves, the edge installs the move once no record
   committed before the reconnection remains spooled for that address's previous account, or once those
   records have failed for good; (3) the edge reports held moves to the vault. A move is: an `address`
   grant that names a new holder; setting, clearing or moving a catch-all; an `account` grant whose
   first address another account held; retiring a domain.

### X-16. Rebuilding the edge, continued (RS-03, RS-08 to RS-12, RS-16, RS-17)

This adds to ruling X-9.

1. Release after a rebuild, by case (RS-03, critical):
   - a record *newer* than the owner's list is released by the signature of ruling X-9 point 3, made
     with the AIK at its head;
   - a record *shorter* than the list is never released by a device. It stays at `451` until the
     missing links are supplied or the recovery signing key signs a new reset;
   - a record *missing* from the list is released by a device of the account only after 24 hours in
     which no other claim for it arrives (a starting value, judgment).
   Each client keeps its own account's chain and re-sends any link the edge lacks at every receipt
   check, so a chain that a stale vault cut short is repaired by the member's own device. If the list
   the owner signs is older than a limit still to set, a record that equals the list is treated as
   newer than the list. *Amended after the fixes (FX-06, FX-07):* these three cases are about pin
   chains, and a shorter chain is never released by a device however old the list; see X-20.
   The residual is stated: between a rebuild and the member's next check, a chain cut short behind a
   stale list can be served under its older key.
2. `store_head` also covers each account's `device_list_hash`. After a rebuild an account is served
   only when its KeyBundle version is at least the one in the owner's list, or one of its devices has
   published a bundle since the rebuild. Device stops are part of the list. Outbound counters start at
   the daily cap, not at zero, until the next day (RS-10).
3. In one step and one way, the owner confirms the edge's seal key, its EVP certificate key and its
   WireGuard key. All three are listed in the owner-signed configuration, and the vault pins the edge
   from there only. After a hardware replacement the SSH host key is confirmed again from the console
   before it is used. An epoch ends as *retired* (hardware lost) or *compromised*; the configuration
   says which (RS-11).
4. The rebuild applies when the volume or the TPM is lost. A pin store without its TPM is discarded.
   If the vault sees the edge's audit head go backwards, or a receipt's `store_head` behind the vault's
   copy, it alerts every owner and the edge is treated as re-keyed (RS-16).
5. During the 72 hours of a pending roster no seal epoch can be signed and no restore can be lifted. An
   edge re-key or a vault restore that falls in them waits. A restricted vault may renew the snapshot
   (X-25 point 2 says what that renewal does). The operator guide says to keep a second owner key on
   a second device (RS-12, X-28 point 5).
6. **CTO decision (H41), the return path after a TPM loss (RS-09).** The CEO's decision says to
   preserve protected return-path data for failure notices. The record seals the return path to an
   edge key, which is lost with the TPM, so a record still in the spool at that moment cannot be
   bounced if it later fails for good. This is accepted for the pilot and is now stated as an exception
   to the CEO's rule, not as a fact. Before primary mail, the design of the second store (H37) must
   also keep the return path. Rejected for now: sealing the return path to a vault key, which would
   survive the loss but changes the sealing format while it is being frozen.
7. "Accounted for" means delivered, still spooled, or bounced, counted against the edge's commit
   records. *Amended after the fixes (FX-23):* there is a fourth outcome, and the count uses other
   records; see X-28 point 2. The second store of ruling X-13 point 4 is not designed: where it is, how a re-keyed edge
   is admitted to it, and that delivery state is stored there too are open, and are settled before
   primary mail (RS-09).
8. Wording (RS-17): the change of the edge's lookup key is called "lookup-key rotation", never a
   re-key. Holder records are kept "for the life of the install, rebuilt after a loss as ADR-013 point
   9 describes". The owner's sheet holds two keys, not one, and the record says so.

### X-14. Every signature has a label and a field list (SG-16, SG-19)

One rule in ADR-003 point 2 covers every signature in these records, whichever key makes it: a label,
then length-prefixed fields, covering every field except the signature itself and including
`install_id`. A record keeps any label it already gives. Signatures that had none get these:
`inkfoldmail/v1/sig/owner-roster`, `…/sig/config`, `…/sig/roster-cancel`, `…/sig/enrolment-binding`,
`…/sig/pin-reset`, `…/sig/rebuild-list`, `…/sig/rebuild-confirm`, `…/sig/routing-snapshot`,
`…/sig/snapshot-ack`, `…/sig/submission-key`, `…/sig/install-descriptor`, `…/sig/delegation`,
`…/sig/restore-lift`. The
registry in `spec/crypto.md` is the final list. A delegated admin signs with the admin account's AIK,
which every device of that admin holds, a stolen one included; the record says so. X-27 says which
signatures this rule covers, adds three labels, and settles what a hash of a signed object covers.

## Rulings after the fixes

Five agents applied the rulings above to the records. Their reports are in `fix-reports/`. They found
places where two rulings could not both be followed, gaps that left a fix unenforceable, and problems
that no reviewer had raised. Each has an id (FX-01 onward) and a row in "Found while fixing" below. The
rulings here settle them. They are the CTO's decisions, as above.

### X-17. How the edge enforces the rule on moved addresses (FX-01, FX-02, FX-03, FX-38)

Ruling X-1 point 3 told the edge to ask for the last holder's signature, but the edge kept no record of
an earlier holder, and a grant had room for one signature. A second owner-signed grant would have
looked normal. That reopened the critical finding.

1. Each holder record on the edge gains `send_holder`: the account that holds the say over sending
   from the address. It is the first account the address was given to, whether or not that account
   may send. It changes only when the edge accepts a grant that carries a release, and it then becomes
   that grant's account. Moving the address, changing `may_send`, killing it and reviving it leave
   `send_holder` as it is.
2. The edge accepts `may_send` true for an account only if that account is `send_holder`, or the grant
   carries a release from the account that is `send_holder`. The grant that moves an address back to
   its `send_holder` may itself carry `may_send` true.
   *Points 1 and 2 were corrected by X-29 point 2 (FX-42).* They first tied `send_holder` to the last
   account that had sent, which let a new account send from an alias whose earlier holder had only
   received on it.
3. A release is `{label, install_id, addr_commit, from_account, to_account, serial}` under
   `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s pin chain as
   the edge holds it. `serial` is the serial of the grant the release travels in, so one release
   serves one grant. The grant gains one optional field for it.
4. The rule holds in the four cases that matter:
   - *A second owner-signed grant* that sets `may_send` to true after a move is refused, because
     `send_holder` is still the earlier account.
   - *A move away and back.* The address returns to the account that is `send_holder`, which may send
     again with nobody else's signature. The account in between never becomes `send_holder`.
   - *A vault restore.* `send_holder` lives on the edge, and the edge keeps its own table until the
     lift (X-15 point 3).
   - *An edge rebuild.* The owner's list carries `may_send` and `send_holder` for every holder record
     (X-20 point 4). The signing tool takes them from the receipt that matched.
5. Two residuals are stated in ADR-013 and ADR-018.
   - The list is owner-signed. An owner who alters the signing tool and forces a rebuild of the edge
     can write a false `send_holder`. That takes control of the edge host as well as an owner key.
   - An address that was made, or moved, after the owner's last list is not vouched for by it. If the
     edge is rebuilt before the next list, an owner key working with a compromised vault can withhold
     the earlier grant and so rewrite `send_holder` (FX-44). This is the residual X-9 point 7 already
     states, a change made after the owner's last daily check, and the daily list bounds it.
   - Whoever has root on the edge host can use the domain signing key directly and send as any
     address. No rule inside the edge software prevents that; it is the live edge compromise that the
     spec already lists among the risks it accepts. The rule binds an owner key, a delegation and the
     vault, and demonstration 3 tests those.
6. **CTO decision (H42).** When the account that is `send_holder` can no longer sign, because every
   device and the recovery words are lost, or because the member has left and will not sign, the
   address can still be given to another account to receive mail. It can never send again in V1. The
   onboarding text and the operator guide say so. They also say that an address meant to pass from one
   person to another is handed over with a release while the earlier holder can still sign. Rejected
   for V1: a release that takes effect after a delay unless the earlier holder objects. It would cover
   the member who lost everything, but it would let an owner key send as a member who is away for the
   length of the delay. This is a two-way door. Revisit before primary mail, or before the first
   install that is not one household.

### X-18. What a delegation can do (FX-04, FX-05, FX-10)

1. A delegation may sign an `account` grant with `may_send` true for a first address that has no
   holder record and never had one. Such an address was never another member's, so X-1 point 5 is not
   touched. Without this, an account made by an administrator could not send until an owner signed.
2. A claim of an address in a domain that has, or ever had, a catch-all needs an owner key, whoever
   asks. The claim takes mail that the catch-all's account was receiving. This answers RT-10 item 6.
3. A grant is judged when the edge first verifies it. If the delegation it was signed under later
   expires or ends, records already installed stay. After a rebuild the owner's list vouches for them.

### X-19. The entries behind `routes_head` (FX-09)

1. With the receipt the edge returns the entries behind `routes_head`: for each address and catch-all
   of the asking account, its commitment, highest serial, state, stop flag and `may_send`. The client
   recomputes the hash and compares the entries with its last copy. The per-account alias limit bounds
   the list.
2. The client warns on every difference it did not sign: a higher serial; a changed state, stop flag
   or `may_send`; and an address that is no longer in its list.

### X-20. After an edge rebuild: which rule covers which record (FX-06, FX-07, FX-08, FX-12)

1. X-16 point 1 is about pin chains, one per account. "No other claim" there means no other chain for
   the same account.
2. Holder records follow X-9 point 5, and the 24 hours of X-16 point 1 do not apply to them:
   - in the list, and the vault replays its grant: installed;
   - in the list, with no replayed grant: `451`;
   - not in the list, signed by an owner key: installed at once;
   - not in the list, signed by a member or under a delegation: held until every account in the list
     has completed a receipt check, or for 7 days (the starting value of X-9 point 5). It is then
     installed only if no other grant for the same address arrived meanwhile. If one did, both stay
     held until an owner key signs.
   So a new claim cannot pass as an old grant by waiting a day.
3. A chain shorter than the owner's list is never released by a device, however old the list. An old
   list means only this: a chain equal to the list is no longer accepted on the list's word, and needs
   the confirmation of X-9 point 3, as a chain longer than the list does.
4. In the owner's list a holder record is
   `(addr_commit, salt, account_uuid, serial, state, stop, may_send, send_holder)`. This widens X-9
   point 6. Stops on routes therefore survive a rebuild without the vault's help.
5. At a re-key, the roster that the owner's tool hands over directly (X-9 point 2) is in force at
   once. The edge has no earlier state to protect, and the direct check is the anchor. This holds for
   a roster signed by owner keys that leaves the recovery keys alone, and for a delayed roster that a
   receipt already showed as in force. Every other delayed roster waits again at the rebuilt edge:
   X-29 point 1, which replaced a sentence here that counted from the lost edge's `effective_at`.
   Senders' servers defer mail while the edge is down, as in any outage.

### X-21. The roster chain (FX-13)

1. Every link in the roster chain, a roster or a cancellation, names the SHA-256 of the link before
   it. A cancelled roster keeps its serial, and the next roster takes the next serial.
2. One roster waits at a time. While one waits, the edge refuses another successor. After a
   cancellation the next may follow.
3. X-8 point 4 (keep the first verified) is about two valid successors of the same link.
4. **CTO decision (H35, widened).** The two keys can veto each other: an owner key cancels a roster
   that the sheet signed, and the sheet cancels an owner-signed roster that changes the recovery keys.
   So when either is stolen and its holder keeps objecting, neither side can remove the other. While
   rosters keep waiting, no seal epoch can be signed and no restore lifted. Nothing is taken over, but
   the install can no longer change its owners, and the remedy is to found it again. This holds for a
   stolen sheet as it does for a stolen device of a sole owner. The record says so.

### X-22. A device whose keys were copied (FX-34)

1. Every device of an account holds the account's AIK. A stop or a revocation therefore holds against
   a device that is lost, locked or honest. It holds against any device while the vault is honest,
   because the vault relays no device list from a device it has revoked.
2. A device whose keys were copied, working with a compromised vault, can sign a device list that
   lists itself or a new device as active, and the edge accepts it (X-12 point 4). It can also sign a
   rotation. Only a reset ends that: the recovery signing key comes from the words, which no device
   holds, and after a reset the old AIK's bundles and device lists are refused (X-7 point 1).
3. **CTO decision (H43).** When a member revokes a device as stolen, the client asks for the recovery
   words and makes a reset in the same step. A member who has no words (H34) is told that the
   revocation then depends on the vault being honest, and that the sure remedy is a new account.
   Rejected for V1: a signing key for each device, certified by a key that no device holds. It would
   let one device be cut off without the words, but it changes the identity design while it is being
   frozen. Revisit after V1.
4. Demonstration 3's revoked-device case is run three ways: an honest vault refuses the revoked
   device; the edge refuses a submission from a stopped device that a vault relays; and after a reset
   the edge refuses a device list and a submission signed under the old AIK, even when the vault
   relays them.

### X-23. The first setup, in order (FX-18)

INV-8 lets no process start without a valid signed configuration. The configuration must list the
edge's keys, and only the edge can make them. The order written into ADR-014 had `edge-keyd` run
before any signed configuration existed. The first setup therefore uses two versions.

1. The owner makes the owner key and the sheet, and signs roster 1. `init` builds configuration
   version 1 and the owner signs it. It names the install, the domains and roster 1, and lists no edge
   keys.
2. The edge starts under version 1, with the fingerprint of roster 1 in its provisioning. `edge-keyd`
   makes the edge's keys and shows their fingerprints on the console. An edge whose keys the current
   configuration does not list accepts no mail and no link from the vault, and the vault pins an edge
   only from the configuration.
3. The owner makes the direct check of ADR-014 point 5 and signs version 2, which lists the three
   keys. From then on the edge and the vault serve.

No process starts without a signed configuration at any step. INV-8 holds as written and needs no
change request.

### X-24. Authority for the install and for an account (FX-30, FX-32)

1. X-3 is split in two. The edge has *authority for the install* when it has installed and
   acknowledged a snapshot issued in the last 36 hours (starting value, judgment), is not in a
   rebuild, and the vault has not
   declared itself restricted. It has *authority for an account* when it has that and also holds an
   unexpired KeyBundle for the account. During a rebuild, "is not in a rebuild" is read for each
   account as "this account has been released" (X-29 point 16). Sending needs authority for the account. Enrolling a new
   account, a device link and recovery need authority for the install only.
2. During a rebuild there is one exception, X-9 point 5: a grant signed by an owner key is accepted.
   *Widened by X-29 point 11 (FX-54):* the edge also accepts what the rebuild itself consists of.
3. While the vault holds no acknowledgement younger than 36 hours, it refuses route changes,
   enrolment, device links and recovery, and holds submissions. Recovery is included because it adds a
   device and may be followed by a reset, and the edge must record both. ADR-009 says so. The cost is
   stated: a member cannot recover while the edge has been out of reach for 36 hours.
4. A route change is done when the edge has acknowledged it. Until then the vault reports it as
   pending and the client shows it so. An alias made while the edge is out of reach is not yet in use.
5. The 48 hours of X-4 point 4 are arithmetic for the reception promise: 16 days less 48 hours is 14
   days. The 36 hours here are when sending and changes stop. In ordinary running a snapshot is sent
   at most 24 hours after the last one.

### X-25. The restricted vault, suspensions and the handshake frame (FX-15, FX-21, FX-24)

1. A restricted vault sends the edge four things and nothing else: acknowledgements of deliveries; the
   reconciliation frames of X-15 point 3; a renewal of the snapshot's expiry; and the lift.
2. A renewal while the vault is restricted moves the snapshot's one expiry and changes no route.
   Addresses on which the two tables differ stay at `451` under X-15 point 3(c), so no expiry for each
   route is needed.
3. A suspension travels as a device stop does: in its own frame at once, and in every snapshot. It
   ends only by an explicit lift; a snapshot that omits it does not lift it. Submissions of the account
   still queued on the edge are held, neither sent nor failed, and go out when the suspension is
   lifted. If the outbound queue's ordinary time limit runs out first, they fail as any queued message
   does. A suspension is not signed: the vault's word sets one and lifts one, and the record says so.
4. Suspensions are among what the edge sends back after a vault restore (X-15 point 3(b)). Until the
   lift, an account stays suspended if either side holds it suspended, and the owner's tool shows the
   difference.
5. A restored vault says that it was restored in its own handshake frame. B5.3 calls the vault's frame
   `Welcome` and the edge's `Hello`. The records say "the vault's handshake frame", and `spec/evp.md`
   fixes the name.

### X-26. Submissions (FX-22, FX-33, FX-35)

1. *Outcome unknown.* When a seal epoch ends, as retired or as compromised, the vault marks as
   "outcome unknown" every submission that the edge of that epoch had accepted and for which the vault
   holds no final outcome. It does not send them again. The edge reports nothing about them, since it
   can no longer read their ids. The client shows that the message may or may not have gone out, and
   the sender chooses whether to send again. `key-expired` keeps its meaning: a submission that no
   edge had yet accepted, sealed to a submission key the edge no longer holds, fails with it, and the
   client seals it again to the new key. That is safe, because no edge ever accepted it. ADR-006 point
   7's runbook follows the same split.
2. A repeated `Submit` whose id the edge already holds is answered from the record before any other
   check, and sends nothing. So a message that went out before its device was stopped still shows as
   sent.
3. *Outbound limits.* A submission over the size limit is refused. When the outbound queue is full the
   edge defers, and the submission stays on the vault. The numbers stay open (X-5).
4. *Failure notices.* When the limit on notices for one return path is reached, further notices wait.
   None is dropped, because X-13 point 3 allows only two reasons for sending none.

### X-27. Signatures and hashes (FX-19, FX-29, FX-37, FX-40)

1. X-14 means what it says: `install_id` is a signed field of every signature these records define.
   The field lists in X-7 (the three links), X-8 (the cancellation), X-9 (the confirmation) and X-17
   (the release) include it, also where a list was written without it.
2. X-14 covers the signatures whose form this project defines. A signature whose form an outside
   standard fixes follows that standard: the domain signature on outgoing mail, TLS and WireGuard, the
   proofs shaped like DPoP, the signed boot measurement, and the update metadata.
3. A hash of a signed object that another object names (the link before, the roster, the
   configuration, `ck`) is taken over the signed bytes, the label and the fields, without the
   signatures. Signing again does not change it.
4. Each field has its own length prefix. The older form, one prefix over the whole payload, goes.
5. Three more labels. `inkfoldmail/v1/sig/send-release` (X-17). `inkfoldmail/v1/sig/link-handover`, for
   the new device's signature over its hand-over key and device key (X-10 point 1).
   `inkfoldmail/v1/sig/install-manifest`, so that the install manifest and an account manifest no
   longer share a label; the account manifest keeps the existing one.
6. The snapshot acknowledgement is signed with the edge's seal key of the current epoch, the key that
   signs its receipts.
7. `store_head` covers everything the owner's list states: the holder records with all their fields
   (X-20 point 4), the head of each pin chain, each account's KeyBundle version and
   `device_list_hash`, the device stops, and the hashes of the roster and the configuration.
8. The call that activates an account (RC-06) is signed with the recovery identity key,
   `inkfoldmail/v1/recovery/sig`. The recovery signing key of X-7 signs resets and nothing else.

### X-28. Smaller corrections (FX-14, FX-16, FX-17, FX-20, FX-23, FX-26, FX-28, FX-31)

1. *Delivery ids.* X-13 point 1 called the store of ids bounded. It is not: an id outlives its message,
   so the store grows by one id for every message ever received, 50,000 a day at the size B0.3 is
   tested to. How long an id must be kept joins the numbers still to set, and is settled before
   primary mail. The measurement is the longest time a record can wait on the edge before it is
   delivered again.
2. *"Accounted for"* has four outcomes: delivered, still spooled, bounced, or removed with an audit
   entry and no notice (the two cases of X-13 point 3). The count is made against the list of what the
   edge handed over (X-15 point 6) and the audit chain, because a commit record is removed once its
   records have left.
3. *No declared `SIZE`.* The edge then reckons with the size limit it advertises, 50 MB, padded as
   B5.2 step 5 pads it, so that the sealed records of one message stay within 512 MiB. The first
   recipient that would not fit gets `452 4.5.3` at `RCPT`, and the sender delivers to the rest in
   another transaction. No message is left that no retry can deliver. A message of that size pads to
   64 MiB, so eight recipients fit, the figure of AF-19. *Corrected:* this point first said ten, which
   ignored the padding; the agent applying it caught the error.
4. A full mailbox has its own notice, to the member and the operator. It does not raise the "horizon
   is short" notice and does not count against that notice's daily limit.
5. "Keep a second owner device" means a second owner key, made on a second device and listed in the
   roster. An owner key is never copied.
6. *Founding again, and the recovery sheet.* The wrap under the recovery secret holds the old root
   (X-10 point 2), and a vault can always serve an old wrap. So the re-anchor of X-7 point 6 is
   followed by a reset: the client asks for the words and makes new ones, and the member destroys the
   old sheet. A member without the words has no working recovery afterwards, is told so, and must not
   use an old sheet if it turns up.
7. A member who has lost the words and forgets the password, but still has a device: under H34 and H36
   nothing replaces the password. The device keeps working, and no new device can be added. The
   onboarding text names this case. The remedy is a new account.
8. *The owner key's device* (X-8 point 5, H21). What matters is that the key asks for a PIN or a
   passphrase at every use, so that a stolen device is not an unlocked one. A hardware security key
   does that and has to be bought, which is the CEO's decision under the money rules. A spare computer
   that keeps the key file under a passphrase does it at no cost. H21 stays with the CEO; its
   recommendation now says a spare computer with a passphrase at every signing.
9. *Confirmed as the fixers wrote them:* the client state "edge unreachable" (SG-18); the column "What
   will set it" in ADR-019's table of numbers; plain `451` where no ruling gives an enhanced code,
   since the spec has one only for `451 4.7.0`.

### X-29. After the second and third passes (FX-41 to FX-60)

The second and third passes of the fixing agents found twenty more problems. These rulings settle
them. The agents also listed design gaps that no ruling answers yet; those are in their reports under
`fix-reports/` and go to the review of the fixes.

1. *A delayed roster always waits somewhere (FX-41).* X-20 point 5 covers a roster signed by owner
   keys that leaves the recovery keys alone, and a delayed roster that a receipt already showed as in
   force. A delayed roster that no receipt shows as in force waits 72 hours at the rebuilt edge,
   counted from the hand-over, and the edge serves only after that. This is one rule for three cases:
   the edge was lost while the roster waited; its time ran out after the last receipt; or it was
   signed after the edge was lost. The lost edge's `effective_at` is not used, so the first two cases
   wait again. A cancellation signed meanwhile is part of the chain. An honest vault
   passes the waiting roster to clients meanwhile, so that an owner key can cancel it. So a stolen
   sheet with access to the edge's console gains no shortcut, and a sole owner who lost every device
   and the edge waits the 72 hours that ADR-014 point 7 states.
2. *`send_holder` (FX-42).* Points 1 and 2 of X-17 are corrected in place: `send_holder` is the first
   account the address was given to, and it passes on only with a release. An alias that one member
   held receive-only therefore cannot be sent from by the next holder without the first one's release.
3. *The owner's list after a rebuild (FX-43, FX-53).* The list covers every kind of record an owner
   key can sign, each with its serial and its state, ended ones included. Besides the holder records
   that is, for each domain: whether it is served or retired, the catch-all's account and serial if it
   has one, and whether it ever had one; and each delegation, in force or ended. A replayed grant
   whose serial is below the list's serial for the same record is refused; one with the same serial
   is the grant the list describes, and is installed; one above it is newer (X-9 point 4). So an old catch-all
   grant or an ended delegation cannot be brought back, and a domain's catch-all history cannot be
   hidden. "Not in the list" then means made after the list. `store_head` covers these too. Suspensions are not in the list: the vault's word sets and lifts
   one (X-25 point 3), so the vault sends them again after a rebuild.
   Confirmed as the agent read them: a grant "signed by an owner key" means a key in the current
   roster; an address that is in the list but has a newer grant stays at `451` until a current key
   signs or confirms (X-9 point 4); the limit on the list's age concerns pin chains and is stated in
   ADR-001 only.
4. *A reset (FX-45, FX-46).* A reset is complete when the edge has acknowledged it. If the edge is out
   of reach when a member revokes a device as stolen (H43), the vault's stop applies at once and the
   reset waits; the client shows it as pending and keeps what it needs to sign it again over a newer
   link. After any reset, every other device of the account is linked again from the device that made
   the reset, because the device list starts again under the new AIK. The records and the onboarding
   text state that cost.
5. *H35, more exactly (FX-47).* With only the sheet stolen, the owners can still change owner keys.
   What they cannot do is replace the sheet, and every roster the thief signs must be cancelled within
   its 72 hours. So the remedy is still to found the install again, and the records say "cannot
   remove the stolen key or sheet", not "cannot change its owners".
6. *Submissions (FX-48, FX-49).* The marking of X-26 point 1 also applies when the edge reports that
   it has lost its outbound record while the seal epoch goes on. And after a vault restore the edge
   sends the vault the outcome of every submission id it holds, as part of X-15 point 3(b); only a
   restored submission that the edge does not know is marked `failed` with the reason `restored`. So
   a message that went out after the backup is not offered for sending a second time.
7. *The full-mailbox notice (FX-50).* It goes to the operator by the edge's ordinary alerts, and to
   the member through the vault, whose devices show the flag. It is sent once when the flag is set
   and not again until the flag has cleared.
8. **CTO decision (H44), aliases in a domain with a catch-all (FX-51).** X-18 point 2 means that in a
   domain that has, or ever had, a catch-all, a member cannot make an alias alone: each needs an owner
   key. That limits FR-8's hide-my-email aliases to domains without a catch-all. Rejected for V1:
   letting members claim under a catch-all, which lets a member take any address whose mail the
   catch-all's account was receiving; and a reserved prefix for member aliases, which adds a rule to
   the routing format while it is being frozen. A two-way door. The CPO is told.
9. Confirmed as the agents wrote them: in ADR-018 check 7 tests the `submission_id` inside the signed
   body, while a repeat is recognised by the id in the frame; and "the roster counts keys, not people"
   in ADR-014 point 1.
10. *Founding again and `send_holder` (FX-52).* A founded-again install is a new install with an
    empty store, so nothing carries `send_holder` over and the owner assigns every address anew. That
    is the power the owner of a domain always has. It is stated as a third residual beside the two of
    X-17 point 5. At the re-anchor the client shows the member which addresses the account holds in
    the new install, and which it held before and no longer holds.
11. *What the edge accepts during a rebuild (FX-54).* X-24 point 2 named one exception and the rebuild
    needs more. During a rebuild the edge accepts what the rebuild itself consists of: the owner's
    list, replayed grants and chain links, confirmations (X-9 point 3), resets, KeyBundles and device
    lists, and grants signed by an owner key in the current roster. It refuses new claims signed by a
    member or under a delegation (X-9 point 5), and it relays no submission for an account until that
    account is released.
12. *Who can sign a release (FX-55).* A release is signed with the AIK, so that a member who has lost
    the words but still has a device can hand an address to a new account of their own (H34). Every
    device holds the AIK, so an unlocked device in the wrong hands, together with an owner key, can
    release and move that member's address, and a later reset does not undo it. Two things limit
    this. The client asks for the password before it signs a release, and the vault relays a release
    only on a connection that has completed a password login, as for a device link (X-10 point 1); a
    compromised vault can skip that check. And the member's other devices warn at their next receipt
    check (X-19). The residual is stated.
13. *A `Submit` with no answer (FX-56).* For X-26 point 1, a `Submit` that the vault sent and got no
    answer to counts as accepted by the edge. Treating it as never accepted could send a message
    twice.
14. *KeyBundle and device list (FX-57).* X-27 point 1 gives both an `install_id` field that the spec's
    field lists do not have. The change request for the wire formats carries it.
15. *No shortcut through a successor (FX-58).* X-8 point 2 accepted a delayed roster without waiting
    if it already had a successor. A thief with the sheet could sign roster n+1 and then n+2 with the
    owner key that n+1 lists, and so skip the wait. The exception goes. A delayed roster is in force
    when a receipt of an edge the verifier already trusts shows it in force, and in no other way.
16. *When a rebuild ends (FX-59).* The install is in a rebuild from the re-key until the window of X-9
    point 5 ends: every account in the owner's list has completed a receipt check, or 7 days have
    passed. During it, authority is judged for each account: an account that has been released (its
    chain confirmed, and its KeyBundle served under X-16 point 2) can send and be served, and the
    others cannot yet. New claims by members wait for the end of the rebuild.
17. *A move and a release in one grant (FX-60).* The grant that moves an address may carry `may_send`
    true if it carries the release, or if it returns the address to its `send_holder`. Otherwise it
    carries `may_send` false, and the edge refuses it if it does not.

## Review of the fixes: identity and routing (VA-01 to VA-25)

An independent Fable 5.2 review of the fixed records (`fix-review-identity.md`) found 25 points: 6 high,
14 medium, 5 low. Its verdict: the records are not yet fit to be the basis for spec change requests and
wire formats. Sending in normal running holds. The rules for an edge rebuild, for a delayed roster and
for first setup do not.

**CTO decision, 2026-12-28.** No point ruling is given on VA-01 to VA-06. Four rounds of point fixes to
these rules each broke the round before. The two mechanisms behind the six high findings are designed
again, each as one state table with a column for what each attacker can do, and each is attacked by an
independent reviewer before any record changes:

1. the edge rebuild (VA-01, VA-02, VA-03, VA-06);
2. how owner-signed material reaches the edge and comes into force (VA-04, VA-05).

Until then: the eight findings marked "Reopened" in the table below are open; rulings X-8, X-9, X-16,
X-20, X-23 and X-29 are not a basis for a requirement, a spec change request, a wire type or a task
card where they deal with a rebuild, a delayed roster or first setup; and VA-07 to VA-25 are ruled
after the two designs, because most of them depend on them.

## Review of the fixes: storage, outage and restore (VB-01 to VB-37)

An independent Fable 5.2 review of the fixed records (`fix-review-storage.md`) found 37 points: 8 high,
17 medium, 12 low. Its verdict: receiving mail in ordinary running, its arithmetic and its crash
behaviour are sound. Three rules lose or duplicate mail as written (VB-01, VB-02, VB-07), and the
restore path cannot be walked to its end (VB-03 to VB-06, VB-08).

**CTO decision, 2026-12-28.**

- **X-30 (VB-01).** Accepted as the review proposes. At `RCPT` the edge refuses, with `452 4.2.2`, a
  recipient whose remaining share cannot hold this message, padded, at its declared `SIZE`, or at the
  advertised size limit when no `SIZE` is declared. The space counts as being written from that
  moment. "Refused whole" remains only for a message larger than it declared, and the record states
  that residual. Reason: the check uses the reckoning the "Fit" rule already makes; no new mechanism.
- **X-31 (VB-02).** Accepted as the review proposes. The edge keeps an accepted submission id and its
  final outcome until the vault has acknowledged that outcome, even after the submission key is
  destroyed. The vault applies `key-expired` only to a submission it has never put in a `Submit`. For
  one it has relayed, `key-expired` or no answer means "outcome unknown", in ordinary running as well
  as when an epoch ends. Reason: the edge cannot both forget and vouch; "unknown" is the honest state.
- **X-32 (VB-07).** Accepted as the review proposes. A commit record under a temporary name does not
  exist. One under its final name that fails its hash is damage, and nothing is removed because of
  it: the edge keeps every sealed record that no valid commit record lists, writes the damage to the
  audit chain, alerts the operator, and delivers those records. Reason: a duplicate at worst, against
  silent loss of accepted mail.
- **The restricted vault (VB-03 to VB-06, VB-08 to VB-11)** gets no point ruling. Like the edge
  rebuild, it was ruled point by point (X-15, X-25, X-29) and each fix broke another. It is designed
  again as one state table (`redesign/C-restricted-vault.md`), attacked by an independent reviewer
  before any record changes. Until then, rulings X-15, X-25 and X-29 are not a basis for a
  requirement, a spec change request, a wire type or a task card where they deal with a restored
  vault before the lift.
- VB-12 to VB-37 are ruled after that design, with VA-07 to VA-25.

## Rulings of 2026-12-28 on the open findings

`open-findings.md`, in this folder, lists 67 rows that no ruling settled and proposes an answer for each.
Its class "CTO" is wider than the CTO's own test, which is used here: anything that changes what a party
accepts, refuses or sends, or a part that B0.9 of the spec protects, needs the CEO's yes. So each row is in
one of five groups:

- **Ruled** (X-33 to X-50, without X-43, X-44 and the two sentences of X-42): wording, consistency and marking.
  Applied to the records.
- **Working reading** (X-51 to X-70, with X-43, X-44 and the two sentences of X-42): the CTO's reading, recorded
  so that work can go on. Each needs the CEO's yes through the change request (SCR) that its record owes. None is
  in force as a decision. X-66 is withdrawn and gives no reading: its question is open for SCR-003.
  The numbered points that carry the text of one mark it "not in force" there: ADR-008
  points 3 and 6 and ADR-019 point 3 (X-43); ADR-018 point 6 (X-42); ADR-016 point 4 (X-44) and point 5 (X-44 and
  X-63); ADR-001 point 1, ADR-009 point 9 and ADR-014 points 2 and 4 (X-70, which stops text of design B). No
  other numbered point was rewritten for one.
- **Put to the CEO** with a recommendation (list C), **left unruled** (list D), and **the CEO's** (list E).

The rows that the table marks `waits` stay as they are: they wait for WA-10, WB-09, WC-11 or the unsettled
reset. Of the change requests named here only a first part of SCR-007 is written, as a draft, and it carries none
of these readings. A number that a ruling needs and does not have is a "number to set".

### Ruled

- **X-33 (VA-09).** Ruled. Check 4 of ADR-018 point 3 reads "this account has permission to send from that
  address". A negative test is added, and the case joins demonstration 3. ADR-018 point 9 already stated
  the intent.
- **X-34 (VA-10).** Ruled. A move is visible to the member "unless an owner key and the vault forge the
  receipt, and that pair then also reads new incoming mail". "Only a reset ends that" gains "and in ordinary
  running the reset reaches the edge through that vault". The reviewer's table, of what each party and each
  pair of parties can do to a member, goes into SCR-002.
- **X-35 (VA-11, first part).** Ruled. Each record that names the password as a limit on a release says that a
  compromised vault can skip the check. The member's warning comes "at the next receipt check, within a day",
  in every record.
- **X-36 (VA-21).** Ruled. H32 and H42 in `adr/000-decisions.md` name the `send_holder`: the first account the
  address was given to, unless a release has passed the say on. H35 loses "while they contest the install
  cannot change its owners", which is too broad. The open question on H42 below follows.
- **X-37 (VA-22, fourth part).** Ruled. ADR-013 point 3 repeats that no grant can give `mailer-daemon`
  `may_send`.
- **X-38 (VA-23, VB-26).** Ruled. Every figure with no measurement and no spec text behind it is marked
  "starting value, judgment" and is listed in its record with the measurement that sets it. None is written
  into a wire type before it is set. The order of the notices of ADR-016 point 5 stays as it was: "An unsealing
  failure and an expiry come first within the 4." The rest of the order is not ruled.
- **X-39 (VA-25; VB-37, first and fifth items).** Ruled. `spec/evp.md` names two frames: the vault's
  declaration on suspensions, and the edge's report that it lost its outbound record. The rules themselves
  are settled.
- **X-40 (gap e).** Ruled. WA-02 and XA-05 are "Not settled (step 4)", as design A, section 9, says. The two
  rows in design A's status tables that call them closed are to be read so. Design A itself is not changed
  here. Nothing is proposed for step 4.
- **X-41 (VB-01, opened by X-30).** Ruled. Space counted at `RCPT` is freed when the transaction ends without
  a commit: `RSET`, a new `MAIL`, `QUIT`, a dropped connection, or a session time limit of B5.1.
- **X-42 (VB-14, second part), the table.** Ruled as marking. ADR-018 point 6 has one table of a submission's
  states, made from what the records already say. The two sentences that went with it are a working reading, below.
- **X-45 (VB-29).** Ruled. "Time" in the hand-over list is the hour, as in `received_hour`. SCR-002 names the
  list as a record at rest on the edge and says whether it is encrypted.
- **X-46 (VB-31).** Ruled. ADR-020 point 4 points to ADR-019's table for everything marked "before primary
  mail", and names the two items that the table lacks: ADR-018 point 6, "Primary mail", and what ADR-019 point 9
  lists as not designed yet.
- **X-47 (VB-32).** Ruled. In ADR-020 the relay field "keeps its fixed size and carries padding only", as
  INV-14 demands.
- **X-48 (VB-34, first, second and fifth items).** Ruled. Lifting a suspension restores the same state "except
  for submissions that failed at the queue's time limit meanwhile". `not_before` is the start of a key's
  validity only. The hold time in the signed body is called `hold_until`: a change of name only, with the same
  value in the same position. In the spec `hold_until` is the vault's column and not a signed field. ADR-008 says
  that the test of `init` waits for two numbers.
- **X-49 (VB-36).** Ruled. The 45% headroom of ADR-008 point 1 is for the install as a whole. One account's
  cover is its share (ADR-016 point 4).
- **X-50 (VB-37, second item; FX-25), narrowed.** Ruled. At the cap on signatures verified or on DNS queries
  the edge stops verifying and records the result as stopped, never as a pass. Which reply the message then
  gets is not ruled here. Card T10, open point OP-10, recommends that card T12 settles the replies. Card T12 is not
  written yet and is not on this branch.

### Working readings

- **X-42 (VB-14, second part), the two sentences.** Working reading; needs the CEO's yes through SCR-005. "The
  vault holds the submissions of a suspended account and relays none." "The edge goes on trying a submission it
  has accepted while it has no authority." Both change what a party sends. Until then the records have only the
  edge's side of a suspension (ADR-018 point 7), and design C says the second for an edge that is HOLDING and for
  no other case.
- **X-43 (VB-15, first part).** Working reading; needs the CEO's yes through SCR-003. The rule for a message
  "that can never fit" would go. `init` and the configuration check would refuse a spool limit under which one
  account's share is smaller than one record of the largest padding bucket. The check reckons the share with the
  account limit of ADR-008 point 1, not with the number of accounts at that moment: otherwise each new account
  shrinks every share and nothing checks again. It would withdraw the last clause of X-5 point 3. Until then that
  clause and the rule in ADR-008 point 6 stand. The reply for a message over the size limit is VB-15, second part,
  in list E.
- **X-44 (VB-25).** Working reading; needs the CEO's yes through SCR-003. ADR-016 point 5 would gain a trigger, with
  a count: a sender network has reached its cap while the vault is unreachable. The promise of point 4 would say
  "from each sender network that stays under its cap".
- **X-51 (VA-12, second part).** Working reading; needs the CEO's yes through SCR-009. The vault accepts a
  re-anchor binding only when its AIK and recovery key equal those it holds for that account and the step
  adds no device. Otherwise it refuses. Only an owner may issue the invite.
- **X-52 (VA-22, first part).** Working reading; needs the CEO's yes through SCR-004. ADR-013 point 5 loses the
  words "in its receipt", because the receipt has no field for an omitted stop. The same point already keeps
  the stop in force until an explicit lift, and the notice to the operator stays (ADR-016 point 5).
- **X-53 (VA-22, second part; VB-27; VB-37, third item; FX-36).** Working reading; needs the CEO's yes through
  SCR-003.
  1. ADR-016 point 11 is to become the only place where a reply at `RCPT` is stated, and the other records then
     cite it. It still lacks three rows: `452 4.5.3` (a recipient beyond the number that fits, or beyond the
     limit), `452 4.3.1` (a full spool, or a sender network at its cap), and a full session table.
  2. Where two rows apply, there are two tiers.
     - *Where the edge cannot rely on its table,* `451` wins over every row, a stop and a kill included. That is
       so when the snapshot and the list that stands in for it have ended; while HOLDING, for an address on
       which the tables differ; for an address of a held account; and for an address not in the list while the
       install is *rebuilding*.
     - *Otherwise* a `550 5.1.1` row whose fact the edge holds under the table in force (unknown with no
       catch-all, a kill, a stop, an account end) wins over the account's temporary rows, and a temporary row wins
       over accept.
  3. The two `[OPEN]` cells, a holder record in a retired domain, are a temporary reply and not `550 5.1.1`: a
     refusal that nobody has verified must not be permanent. This replaces the CTO's earlier leaning.
  4. Codes come from the spec where it has one: `451 4.7.0` for no valid key, `452 4.3.1` for a full spool or a
     sender network at its cap. Elsewhere the bare code stands until the SMTP reply table is written.
     `4.3.0` is not used. Replies that the spec lacks (a message over the size limit, no free session) are
     new replies in B5.1.
- **X-54 (VA-22, third part; gap h).** Working reading; needs the CEO's yes through SCR-009. The sentence of
  ADR-014 point 3 is corrected and no field is added. A roster, a configuration, a list and a lift are bound
  to their roster by what they carry. The rebuild list, which exists only on a "yes" to WA-10, carries the
  roster's hash, not its serial (ADR-001 point 7). An account end and a cancellation are judged by the roster in
  force at the verifier when they
  arrive, and the verifier tries each key of that roster. The cost: an end signed earlier is taken later if
  its signers still meet the threshold. A delegation ends with the key that verified it, which the edge
  records when it accepts it. The label of the account end is set with the contracts (ADR-003 point 2).
- **X-55 (VA-24, first part).** Working reading; needs the CEO's yes through SCR-003. The release is a field of
  the grant (ADR-013 point 1), so the grant's signature covers it. The holder signs the release first. A
  grant whose release was removed fails its signature.
- **X-56 (VA-24, third part; VB-34, sixth item).** Working reading; needs the CEO's yes through SCR-004 for the
  `Submit` frame and SCR-005 for the outbound record. The edge refuses a `Submit` whose frame id differs
  from the signed `submission_id`, and the outbound record is keyed on the signed id.
- **X-57 (VB-02, first point opened by X-31).** Working reading; needs the CEO's yes through SCR-005. An
  explicit `key-expired` to the first relay of an id is final and means "not accepted". "Outcome unknown"
  stays for no answer, and for any answer to a repeat after no answer. It would narrow X-31, which stands
  until then. It rests on the edge keeping every accepted id until the vault acknowledges it; if the
  outbound record can be lost unseen (VB-21, second part), the letter of X-31 is the safer one. It does not
  cover a queue that came from a backup: there the vault's record of what it had relayed is as old as the backup
  (ADR-006 points 4 and 9).
- **X-58 (VB-02, second point opened by X-31).** Working reading; needs the CEO's yes through SCR-005. Each
  account has a limit on the outcomes the edge keeps, number to set. At the limit the edge defers that
  account's new submissions until the vault acknowledges. Nothing is dropped.
- **X-59 (VB-07, second part, opened by X-32).** Working reading; needs the CEO's yes through SCR-004, and
  follows the CEO's answer on X-32. The gate on moving an address waits for the kept records too. The damaged
  commit record is removed when every record kept because of it has left the spool. The alert is the direct
  notice of ADR-016 point 5. On a "no" to X-32 the kept records never leave by delivery, and the gate then
  needs an operator's act.
- **X-60 (VB-12, gap k).** Working reading; needs the CEO's yes through SCR-004. The hand-over list lives beside
  the commit records on the spool filesystem and is kept when the pin store is discarded. The departure mark
  is the list entry, in one synced write. The audit chain takes one entry for each commit when it becomes
  durable. The text of `250` does not change: the test harness matches its messages by its own message ids.
  This is necessary for the restore drill and not sufficient (requests 1 to 5, list E).
- **X-61 (VB-16).** Working reading; needs the CEO's yes through SCR-003. The unit stays sealed bytes (B5.1). At
  `RCPT` each recipient is reckoned at its padding bucket plus the sealing overhead (number to set, from
  `spec/crypto.md`), and a declared `SIZE` within a slack of a bucket's edge (number to set) is reckoned in
  the next bucket. "Eight recipients fit" is corrected to what that arithmetic gives.
- **X-62 (VB-17).** Working reading; needs the CEO's yes through SCR-003. While the vault is unreachable or
  restricted the "mailbox full" flag is not applied, and the account's share of the spool alone bounds it. The
  flag is cleared by a snapshot, or by an `Ack` that stored a record.
- **X-63 (VB-18, gap a).** Working reading; needs the CEO's yes through SCR-003. No new field. The vault sets a
  snapshot's expiry exactly 16 days after issue. The edge accepts an expiry up to 16 days and 5 minutes
  ahead, and takes the moment of issue as the expiry less 16 days. The 5 minutes come from B3.3, "tokens are
  rejected past 5 minutes of skew"; using them for snapshots is the reading.
  - *Whose clock counts.* The edge's, for the expiry and for the age of a snapshot.
  - *There are two 36-hour rules.* The edge's: it has authority only under a snapshot issued in the last 36 hours,
    counted from the moment derived above (ADR-016 point 10). The vault's: it refuses changes and holds submissions
    while it has no acknowledgement younger than 36 hours. That one counts the age of the acknowledgement, by the
    vault's clock, and not the moment of issue.
  - *Two notices join ADR-016 point 5:* no snapshot received for 36 hours, which point 3 already promises; and a
    snapshot whose derived moment of issue is already more than 36 hours old when it arrives.
  - *The loss.* An edge whose clock is ahead receives for that much less than 14 days, and its authority to send
    ends that much sooner. An edge whose clock is behind by more than the 5 minutes and the time of the transfer
    refuses each fresh snapshot.
  - Until this or another answer is accepted, the 14 days are not safe in the ordinary case.
- **X-64 (VB-20).** Working reading; needs the CEO's yes through SCR-004. One table lists every refusal that the
  vault can give at the header frame and at the end frame. A refusal that is neither "over quota" nor "no
  such account" never holds the account's other records, keeps the refused record and alerts the operator at
  once.
- **X-65 (VB-21, first part).** Working reading; needs the CEO's yes through SCR-005. No submission key is
  destroyed automatically because the outbound record is absent. `init` writes the empty record on a host that
  holds no keys. If `edge-out` starts and finds none, it does not run and alerts the operator. It runs again only
  after an operator's command that destroys the keys, and on a host that holds keys that command alone writes the
  empty record. Otherwise an empty record made by hand would let a vault that kept the sealed messages have them
  all sent again (ADR-006 point 7). Reception is not touched.
- **X-66 (VB-24).** No reading is given for "10 minutes for DATA" (B5.1). The reading as a total is withdrawn: a
  50 MB message would then need about 83 kB/s, and on a slower line no retry could deliver it. The spec's sentence
  stays as it is. *Open,* for SCR-003: whether it is a total or a limit for each block. The load of demonstration
  5 (how many sender networks, how slow, how large) is a number to set, and ADR-019 point 3 is to state for how
  many slow networks the separation holds at the starting values.
- **X-67 (gap c).** Working reading; needs the CEO's yes through SCR-004. Design A's rule: the vault's "no such
  account" is final only with an account end. In every other case it is a deferral and an alert, and the
  record is kept. It binds from the moment the end record is in the contracts; until then ADR-019 point 7
  stays as it is in ordinary running. *Open:* no record gives a way out for mail of an account for which the edge
  holds neither a pin nor a line. Under this reading that mail stays in the spool with no rule that ends it.
- **X-68 (gap g).** Working reading; needs the CEO's yes through SCR-009. The owner device never connects to
  anything. Another computer fetches the host's request file, and that channel proves nothing. The tool lists
  a key only after the owner has compared its fingerprint with the host's console.
- **X-69 (gap j).** Working reading; needs the CEO's yes through SCR-002. `edge-spool` stays the only writer of
  the pin store while the edge runs. The command that places a file only asks it to read the fixed path, and
  it verifies and writes. On a blank host the edge is not running and the provisioning command writes. Falls
  away on a "no" to WB-09.
- **X-70 (gap f).** Working reading; needs the CEO's yes through SCR-009. X-21 point 2 stands, for every verifier
  (the edge, the vault and each app) and not only for the edge: a link signed under a waiting roster is refused and
  nothing of it is stored. This contradicts design B as merged, so it is the CEO's to accept. Two sentences of
  design B, section 3.2, are not in force: "Stored behind it. It takes force when it does, never before", and "One
  wait for a chain received whole". They are marked so in ADR-001, ADR-009 and ADR-014.
  - *The case.* A sole owner loses the device and signs roster 2 with the sheet, and keeps the same sheet. A thief
    has a copy of the sheet and a carrier: the vault, a login on a host, or a file handed to an app. The thief signs
    roster 3 under roster 2 with the sheet and delivers it with roster 2. Under design B it is stored, and its 72
    hours start at once. While roster 2 waits, the roster in force is roster 1, whose only key is lost, and only an
    owner key of the roster in force can cancel a link signed with the sheet. So nobody can cancel roster 3. At 72
    hours both take force together. The new owner key never had a window, and the notice was the one that the
    members expected.
  - *Under this reading* roster 3 is refused until roster 2 is in force. It then waits its own 72 hours in the open,
    and the new owner key can cancel it. That is the stalemate of H35, in which nothing is taken over.
  - *Beside the case:* the receipt has one `pending_roster`, no design says that a stored link is reported, and
    nothing bounds how many links a verifier stores.
  - *The cost.* A device that was away waits 72 hours for each delayed link, one after another, and the carrier
    offers each link again. For an app, setting the roster by hand is the way out.
  - *Confidence:* medium. The case is the reviewer's analysis; the attack reports on design B did not replay it.

### C. Put to the CEO: accept for the pilot, loss stated

Not in force. The CTO recommends "accept for the pilot, with the loss stated" for each.

- **VA-11, second part, with VA-24, second part.** A release has no delay and cannot be withdrawn, so one made
  with a copied device, an owner key and the vault cannot be undone. *Alternative:* a waiting time with a
  signed withdrawal, which is a new signed record and a new state at the edge.
- **VA-13.** The first holder keeps the say over sending for good. The operator guide tells owners to give role
  addresses to a role account first; an account that the edge has pinned is removed only by an account end;
  the onboarding text covers a device with neither words nor password. *Alternative:* reserved names in the
  owner-signed configuration.
- **VA-17.** Facts that only the lost edge made (`send_holder`, `assigned_by`, stops, whether a domain ever had
  a catch-all) return through the owners' list with no key behind them. The tool shows each one, and the
  owner confirms every one if the lost epoch is marked compromised. Falls away on a "no" to WA-10, part 1.
- **VB-21, second part.** The loss, or an older state, of the spool filesystem alone is not detected. After a
  restore the tool shows "unknown" and not zero. *Alternative:* a header with a counter, reported in the
  handshake.

### D. Left unruled by the CTO

- **VA-19, first part.** What a device keeps while a reset waits for the edge in ordinary running. *Either* the
  device keeps nothing and the member makes the reset again with the same words, which would withdraw
  "keeps what it needs to sign it again" (X-29 point 4). *Or* a derived key stays in the platform's key store
  for a limited time, number to set. The question sits beside the unsettled reset of design A, section 9.

### E. The CEO's

VB-06 (the part left), VB-07 first, VB-14 first part, VB-15 second part, VB-19, VB-22, VB-23, VB-28, VB-30, and
requests 1 to 5 of design C. Each is in the CEO's list under "Open questions carried forward", with the
recommendation where the table gives one.

## Every finding

Severity is the reviewer's. C is critical, H high, M medium, L low.

### Routing (15: 5 high, 8 medium, 2 low)

| # | Sev | Finding, in one line | Outcome | Records |
|---|---|---|---|---|
| RT-01 | H | A delegated admin can move an address with permission to send | Fixed, ruling X-1; CTO decision H32 | 013, 017, 018, 002 |
| RT-02 | H | A move away and back does not show in the receipt | Fixed, ruling X-1 | 001, 013 |
| RT-03 | H | A stopped or suspended address can fall through to the catch-all | Fixed, ruling X-2 | 013 |
| RT-04 | H | "Reconcile before reassigning" cannot be built as written | Fixed, ruling X-15 point 9: the gate is per address and its previous account, so one full mailbox does not block every reassignment | 016, 013, 019 |
| RT-05 | H | The reception horizon leaves out three storage limits | Fixed, ruling X-4 | 016 |
| RT-06 | M | "Current authority" is never defined | Fixed, ruling X-3 | 016, 018 |
| RT-07 | M | The edge's answer is not stated for several states | Fixed, ruling X-2 | 016 |
| RT-08 | M | Nobody is named as the signer of `may_send` | Fixed, ruling X-1 | 013 |
| RT-09 | M | After a rebuild, a recent claim can be dropped and re-claimed | Fixed, ruling X-9 | 013, 001 |
| RT-10 | M | Grant serials have no jump limit; other acceptance rules missing | Fixed as proposed; numbers per ruling X-5 | 013 |
| RT-11 | M | Whether catch-all mail creates a holder record | Fixed, ruling X-2 | 013 |
| RT-12 | M | Snapshot is whole or delta; how a stop is lifted | Fixed, ruling X-12 | 016, 013 |
| RT-13 | M | The operator notice cannot be signed when unsealing fails | Fixed as proposed: sent unsigned in that one case, and the operator guide says to allow it | 016, 018 |
| RT-14 | L | `KeyLookup` does not prove the grant is current | Fixed: the claim "without breaking them" is struck; no new protocol is added | 011 |
| RT-15 | L | Wording: Directory, 14 and 16 days, "once a day" | Fixed as proposed | 013, 016, 001, 011, 018 |

### Recovery (21: 1 critical, 5 high, 13 medium, 2 low)

| # | Sev | Finding, in one line | Outcome | Records |
|---|---|---|---|---|
| RC-01 | C | An administrator can take a member's address and send as it | Fixed, ruling X-1; CTO decision H32 | 013, 017, 018, 002 |
| RC-02 | H | The trusted device does not check whose key it seals to | Fixed, ruling X-10 | 009, 017 |
| RC-03 | H | A second account grant can re-pin an existing account | Fixed, ruling X-7 | 001 |
| RC-04 | H | With one owner, a stolen owner key cannot be removed | Stated honestly, ruling X-8; CTO decision H35 | 014 |
| RC-05 | H | A member's recovery secret can never be replaced | Stated, ruling X-7; CTO decision H34 | 017, 001 |
| RC-06 | H | "Verify recovery during onboarding" has no order, state or test | Fixed as proposed | 017, 001, 009 |
| RC-07 | M | The receipt does not cover the reset key | Fixed, ruling X-7 | 001 |
| RC-08 | M | The owner's sheet has no stated place of use and is never checked | Fixed, ruling X-8 | 014, 007 |
| RC-09 | M | The 72 hours cannot be tested as written | Fixed, ruling X-8 | 014, 016 |
| RC-10 | M | The edge gets its root of trust from the vault's host | Fixed, ruling X-8 | 001, 014 |
| RC-11 | M | A linked or recovering device has no source for its trust anchor | Fixed, ruling X-10 | 009, 017 |
| RC-12 | M | The password's place in three flows is not stated | Fixed, ruling X-10; CTO decision H36 | 017, 009 |
| RC-13 | M | The reset and its key are named in five records and defined in none | Fixed, ruling X-7; the full procedure stays with `spec/crypto.md` | 001, 017, 009, 003 |
| RC-14 | M | "Suspend" and "revoke" are not defined | Fixed, ruling X-6; CTO decision H33 | 017, 013, 018 |
| RC-15 | M | Restoring an old backup lets a revoked device back in | Fixed, ruling X-15 point 2, which is wider | 007 |
| RC-16 | M | Founding the install again contradicts the invite rule | Fixed, ruling X-7 | 014, 009 |
| RC-17 | M | What an owner key cannot do is stated too widely | Fixed, ruling X-8 | 001, 014, 017 |
| RC-18 | M | A replaced key can sign again during a rebuild | Fixed, ruling X-9 | 013 |
| RC-19 | M | Who serves the web client's code | CTO decision H40: the web client is not in V1; the pilot uses the command-line client | 017, 020 |
| RC-20 | L | The list of spec text that ADR-017 changes is incomplete | Fixed as proposed; SCR-001 and SCR-007 carry the list | 017 |
| RC-21 | L | Wording: recovery endpoints in tailnet mode; two "recovery keys" | Fixed as proposed: "member recovery key" and "owner recovery key" throughout | 009, 001, 014, 017 |

### Signing (19: 1 critical, 6 high, 9 medium, 3 low)

| # | Sev | Finding, in one line | Outcome | Records |
|---|---|---|---|---|
| SG-01 | C | A delegated admin, or an owner, sends as another member | Fixed, ruling X-1; CTO decision H32 | 013, 017, 018, 001 |
| SG-02 | H | The seven checks do not cover local mail | Fixed, ruling X-11 | 018, 011 |
| SG-03 | H | One stolen owner key defeats the paper recovery | Ruling X-8; CTO decision H35 | 014, 016 |
| SG-04 | H | A linked or recovering device takes the roster from the vault | Fixed, ruling X-10 | 009, 017 |
| SG-05 | H | After a rebuild, an old list and a shortened roster can be replayed | Fixed, ruling X-9 | 001, 013, 015 |
| SG-06 | H | The pin reset has no defined signed body | Fixed, ruling X-7 | 001, 017 |
| SG-07 | H | An owner who also runs the vault can vouch for a seal key of their own | Fixed and residual stated, ruling X-8 | 014, 017, 001, 018 |
| SG-08 | M | The signer of `may_send` is not named | Fixed, ruling X-1 | 013, 018 |
| SG-09 | M | How a device stop travels, and who may lift it | Fixed, ruling X-12 | 018, 003 |
| SG-10 | M | Three gaps in the replay record | Fixed as proposed | 006, 018 |
| SG-11 | M | Only one counter has a jump limit | Fixed, rulings X-5 and X-8 | 013, 014, 001 |
| SG-12 | M | What happens to a signature when its key is replaced | Fixed, ruling X-8 | 016, 013, 014 |
| SG-13 | M | Three lifetimes do not fit the receiving window | Fixed as proposed: KeyBundle lifetime at least 60 days, refreshed after a third of it; a submission that meets a destroyed key fails with `key-expired` and the client offers to send again | 002, 006, 016 |
| SG-14 | M | The release signing key is defined nowhere | Fixed, ruling X-13 point 6; who holds the live key stays with the CEO (H39) | 015 |
| SG-15 | M | System notices have no key, label or From address | Fixed as proposed; the limit per return path is a number still to set | 018, 016, 019 |
| SG-16 | M | Newer signatures have no label or field list | Fixed, ruling X-14 | 003 and each record that signs |
| SG-17 | L | Wording of checks 4 and 5; tagged addresses | Fixed as proposed | 018 |
| SG-18 | L | Three statements that cannot be tested | Fixed as proposed; "current authority" per ruling X-3 | 020, 018, 001 |
| SG-19 | L | Small inconsistencies | Fixed, ruling X-14; the clause about a delegated move of an owner's address goes, since no delegated move remains | 003, 013, 007, 001, 014 |

### Storage (19: 3 high, 14 medium, 2 low)

| # | Sev | Finding, in one line | Outcome | Records |
|---|---|---|---|---|
| ST-01 | H | The storage bounds are names without numbers | Fixed where a figure exists; the rest listed as numbers still to set, ruling X-5 | 019, 008, 018, 006 |
| ST-02 | H | The 14-day promise ignores limits that fill during an outage | Fixed, ruling X-4 | 016 |
| ST-03 | H | A lost acknowledgement and a long outage store a message twice | Fixed, ruling X-13 point 1 | 019 |
| ST-04 | M | A half-written commit record is not defined | Fixed as proposed | 019 |
| ST-05 | M | A record that fails for good may have no way out | Fixed, ruling X-13 point 3 | 019, 015 |
| ST-06 | M | The per-account checks at `RCPT` do not know two things | Fixed as proposed | 019, 016, 013 |
| ST-07 | M | INV-1 rests on a staging key the record does not pin down | Fixed as proposed | 019 |
| ST-08 | M | What happens to staged bytes outside a crash | Fixed as proposed | 019 |
| ST-09 | M | No record says what the edge's disks are | Fixed as proposed | 008 |
| ST-10 | M | Two rules for a repeated submission; a lost `OutStatus` | Fixed as proposed | 018, 006 |
| ST-11 | M | What "encrypted spool" covers, and under which key | Fixed, ruling X-13 point 2 | 019, 018, 015 |
| ST-12 | M | The rule for primary mail cannot be built from two sentences | CTO decision H37, ruling X-13 point 4 | 019, 020 |
| ST-13 | M | Mail acknowledged after the last backup is lost on restore | Stated; CTO decision H38, ruling X-13 point 5 | 019, 007 |
| ST-14 | M | A snapshot is written without sync or atomic replace | Fixed as proposed | 016 |
| ST-15 | M | Undeliverable records can slow delivery for everyone | Fixed as proposed | 019 |
| ST-16 | M | "Can never fit" is not defined | Fixed as proposed | 008 |
| ST-17 | M | The TPM-sealed key file is rewritten with no stated method | Fixed as proposed; what "destroys" guarantees on disk is stated | 015, 006 |
| ST-18 | L | Two stores on the edge have no cap | Fixed: deleted aliases count toward the 5,000; refusal entries are capped, the number still to set | 013, 018 |
| ST-19 | L | A reply with no enhanced code; no cap on the header frame | Fixed as proposed | 019 |

### Restore (17: 3 critical, 6 high, 7 medium, 1 low)

| # | Sev | Finding, in one line | Outcome | Records |
|---|---|---|---|---|
| RS-01 | C | The record compares backup numbers, not state | Fixed, ruling X-15 point 1 | 007 |
| RS-02 | C | A device revoked after the backup can read mail in the restricted state | Fixed, ruling X-15 point 2 | 007, 003, 009, 017 |
| RS-03 | C | In a rebuild, the device with the superseded key can release a pin | **Reopened** by VA-02 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-16 point 1; residual stated | 001, 013 |
| RS-04 | H | Nothing moves state from the edge back to a restored vault | Fixed, ruling X-15 point 3 | 007, 016, 013, 001 |
| RS-05 | H | What lifts the restriction, and who checks it | Fixed, ruling X-15 point 4 | 007, 014 |
| RS-06 | H | The independent record is named but not built | Fixed, ruling X-15 point 5 | 007, 001, 014 |
| RS-07 | H | Two losses of accepted mail around a restore | Stated and bounded, ruling X-15 points 2 and 6; CTO decision H38 | 019, 007 |
| RS-08 | H | The 72 hours cannot be replayed | Fixed, ruling X-8 points 2 and 3 | 014, 001 |
| RS-09 | H | "Accepted mail survives a re-key" rests on three unsettled things | Fixed in part, rulings X-13 point 2 and X-16 points 6 and 7; CTO decisions H37 and H41 | 015, 019, 018, 020 |
| RS-10 | M | The rebuild checks cover less than the pin store holds | Fixed, ruling X-16 point 2 | 001, 018 |
| RS-11 | M | The vault cannot tell a re-keyed edge from an impostor | Fixed, ruling X-16 point 3 | 014, 015, 001 |
| RS-12 | M | The 72 hours meet two other clocks | Fixed, ruling X-16 point 5 | 014, 007 |
| RS-13 | M | The reconciliation order cannot be tested | Fixed, ruling X-15 point 9 | 016, 013 |
| RS-14 | M | A restored database brings back its submission queue | Fixed, ruling X-15 point 7 | 007, 006 |
| RS-15 | M | A restored vault's counters are behind the edge's | Fixed, ruling X-15 point 8 | 013 |
| RS-16 | M | Loss of the volume and loss of the TPM are folded into one | Fixed, ruling X-16 point 4 | 001, 015 |
| RS-17 | L | Wording: "two checks", two meanings of re-key, the sheet's two keys | Fixed, ruling X-16 point 8 | 001, 013, 014 |

### Found while fixing (60: 1 critical, 15 high, 28 medium, 16 low)

These came from the five agents that applied the fixes, and one (FX-38) from the CTO. No reviewer
raised them. The severities are the CTO's. FX-01 to FX-40 came from the first pass, FX-41 to FX-60
from the second and third.

| Id | Severity | What | Outcome |
|---|---|---|---|
| FX-01 | critical | The edge keeps no record of who may release a moved address, and a grant has one signature. The fix for RC-01 could not be enforced: a second owner-signed grant looked normal | **Fixed**, ruling X-17. ADR-013, ADR-001, ADR-018 |
| FX-02 | high | An address moved away and back needs the other account's signature before its first holder can send again | **Fixed**, ruling X-17 point 4 |
| FX-03 | high | A member who loses every device and the words can never send from the old address again | **CTO decision H42**, X-17 point 6. Stated in ADR-013, ADR-017 and the onboarding text |
| FX-04 | medium | An account made under a delegation could not send until an owner signed | **Fixed**, ruling X-18 point 1 |
| FX-05 | medium | No rule for a first address under a catch-all claimed under a delegation (RT-10 item 6) | **Fixed**, ruling X-18 point 2 |
| FX-06 | high | After a rebuild, a fresh member claim could pass as a replayed grant after 24 hours, although new claims are refused for up to 7 days (X-9 point 5 against X-16 point 1) | **Reopened** by VA-06 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-20 points 1 and 2 |
| FX-07 | medium | A stale list made every record "newer", which a device can release, although a shorter chain is never released by a device | **Reopened** by VA-03 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-20 point 3 |
| FX-08 | medium | Stops on routes are not in the owner's list, so after a rebuild they depend on the vault sending them again | **Fixed**, ruling X-20 point 4 |
| FX-09 | medium | `routes_head` is a hash. No record says how a client gets the entries behind it, and no warning is defined for a stop | **Fixed**, ruling X-19 |
| FX-10 | low | Nothing says whether a grant stays valid after its delegation expires | **Fixed**, ruling X-18 point 3 |
| FX-11 | medium | The ceiling of 5,000 aliases counts deleted ones, so it can be used up for good | **Later document**: the per-account alias limit is a number still to set (ADR-013) |
| FX-12 | high | A roster that was delayed and is in force waits 72 hours again on a rebuilt edge; the key it removed is current there meanwhile and can cancel it | **Reopened** by VA-04 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-20 point 5 |
| FX-13 | high | How a waiting or cancelled roster counts is not said. A stolen sheet can keep a roster waiting and so block seal epochs and restore lifts | **CTO decision H35, widened**, ruling X-21 |
| FX-14 | medium | Founding the install again leaves the recovery wrap holding the old root | **Fixed**, ruling X-28 point 6 |
| FX-15 | medium | A suspension is unsigned and is not among what the edge sends back after a restore, so a lift could undo it. How it reaches the edge is not said | **Fixed**, ruling X-25 points 3 and 4 |
| FX-16 | low | A member with a device but without words or password cannot set a new password; the onboarding text is silent | **Fixed**, ruling X-28 point 7 |
| FX-17 | low | "Keep a second owner device" reads as copying an owner key | **Fixed**, ruling X-28 point 5 |
| FX-18 | high | The first-setup order had `edge-keyd` run before a signed configuration exists, which INV-8 forbids | **Reopened** by VA-05 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-23 |
| FX-19 | medium | X-14 puts `install_id` in every signature, but five field lists omit it; standard signatures cannot take the form; what a hash of a signed object covers is not said | **Fixed**, ruling X-27 points 1 to 4 |
| FX-20 | low | X-8 point 5 favours a hardware key, H21 recommends a spare computer | **Fixed**, ruling X-28 point 8. H21 stays the CEO's |
| FX-21 | medium | A restricted vault "relays nothing" yet renews the snapshot and sends the lift; renewing some routes implies an expiry for each route | **Fixed**, ruling X-25 points 1 and 2 |
| FX-22 | high | After a TPM loss the edge must report submissions as "outcome unknown" but cannot read their ids, while ADR-006 fails the same submissions as `key-expired` and offers to resend | **Fixed**, ruling X-26 point 1 |
| FX-23 | medium | "Accounted for" has no case for a record removed without a notice, and is counted against commit records that are removed | **Fixed**, ruling X-28 point 2 |
| FX-24 | low | The ruling has the vault speak in `Hello`, which is the edge's frame in B5.3 | **Fixed**, ruling X-25 point 5. **Later document** for the name: `spec/evp.md` |
| FX-25 | medium | No reply is given for the caps on signatures verified and on DNS queries | **Fixed in part**, ruling X-50: the edge stops verifying and records the result as stopped. **Later document** for the reply (card T12, not written yet) and the two numbers |
| FX-26 | medium | The store of delivery ids was called bounded and is not | **Fixed**, ruling X-28 point 1. The retention is a number still to set |
| FX-27 | high | If the vault and the edge are both lost, each recovery needs the other's state, and no record gives the order | **Open**. Carried forward; the records say the case is not covered |
| FX-28 | high | With no declared `SIZE`, a message to many recipients that passes 512 MiB is deferred and no retry can succeed | **Fixed**, ruling X-28 point 3 |
| FX-29 | low | One label for two manifests; no label for the link hand-over signature; no key named for the snapshot acknowledgement | **Fixed**, ruling X-27 points 5 and 6 |
| FX-30 | medium | X-3 read literally stops every enrolment and contradicts X-9 point 5; recovery is not covered; ADR-009 is silent | **Fixed**, ruling X-24 |
| FX-31 | low | A full mailbox raises the "horizon is short" notice and uses up its daily limit | **Fixed**, ruling X-28 point 4 |
| FX-32 | medium | An alias made while the edge is out of reach is accepted by the vault and unknown to the edge | **Fixed**, ruling X-24 point 4 |
| FX-33 | medium | A repeated `Submit` from a device stopped after the message went out is refused before the record is read, so a sent message shows as failed | **Fixed**, ruling X-26 point 2 |
| FX-34 | high | A device whose keys were copied holds the AIK and, with a compromised vault, can list itself as active again. This is demonstration 3's revoked-device case | **CTO decision H43**, ruling X-22 |
| FX-35 | low | No ruling says what happens at the outbound limits or at the limit on failure notices | **Fixed**, ruling X-26 points 3 and 4 |
| FX-36 | low | Two cells of ADR-016's answer table are open (an address with a holder in a retired domain), and two `451` answers have no enhanced code | Working reading X-53 for the cells, not in force. **Later document** for the codes |
| FX-37 | low | What `store_head` covers was said in pieces | **Fixed**, ruling X-27 point 7 |
| FX-38 | medium | No record says that root on the edge host can send as any address with the domain signing key | **Fixed**: stated as a residual, ruling X-17 point 5 |
| FX-39 | low | Seams between records: a wrong pointer in ADR-013 point 1; ADR-013 point 8 lists "quota state" where ADR-016 says "mailbox full" flag | **Fixed** in ADR-013 |
| FX-40 | low | RC-06 has a call signed by "the recovery signing key", which X-7 reserves for resets | **Fixed**, ruling X-27 point 8 |
| FX-41 | high | A roster signed with the sheet after the edge was lost skips its 72 hours: the roster handed over at a re-key was in force at once | **Reopened** by VA-04 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-29 point 1 |
| FX-42 | high | `send_holder` was the last account that sent. An alias its first holder only received on could be sent from by the next holder with no release, and X-1 point 5 said otherwise | **Fixed**, ruling X-29 point 2; X-1 and X-17 corrected in place |
| FX-43 | high | Catch-all and domain records are not in the owner's list. After a rebuild an old catch-all grant could be replayed, or a domain's catch-all history hidden | **Fixed**, ruling X-29 point 3 |
| FX-44 | high | An address made and moved after the owner's last list loses its `send_holder` in a rebuild if the vault withholds the first grant | **Fixed**: stated as a residual, X-17 point 5, under X-9 point 7 |
| FX-45 | medium | Nothing says what happens to the reset of H43 when the edge is out of reach | **Fixed**, ruling X-29 point 4 |
| FX-46 | medium | After a reset the member's other devices are out, and no record says how they return | **Fixed**, ruling X-29 point 4 |
| FX-47 | low | "The install can no longer change its owners" is too broad for a stolen sheet | **Fixed**, ruling X-29 point 5 |
| FX-48 | medium | If the edge loses its outbound record while the seal epoch goes on, `key-expired` wrongly says the edge never accepted the message | **Fixed**, ruling X-29 point 6 |
| FX-49 | medium | A submission that went out after the backup returns from a restore as unsent and is offered again | **Fixed**, ruling X-29 point 6 |
| FX-50 | low | The full-mailbox notice has no path to the member and no limit | **Fixed**, ruling X-29 point 7 |
| FX-51 | medium | In a domain with a catch-all, hide-my-email aliases (FR-8) now need an owner key | **CTO decision H44**, ruling X-29 point 8 |
| FX-52 | medium | Founding the install again empties the store, so `send_holder` is gone and the owner can assign a member's address to another account that may send | **Fixed**: stated as a residual, ruling X-29 point 10 |
| FX-53 | medium | Delegations are not in the owner's list either, so an ended delegation could be replayed after a rebuild | **Fixed**, ruling X-29 point 3 |
| FX-54 | medium | X-24 allowed one exception during a rebuild, but the rebuild needs resets, confirmations, chain links and KeyBundles | **Fixed**, ruling X-29 point 11 |
| FX-55 | medium | A release is signed with the AIK, which a stolen device holds; with an owner key it moves a member's address for good | **Fixed**: a password login is required and the residual is stated, ruling X-29 point 12 |
| FX-56 | medium | The vault cannot tell whether the edge accepted a `Submit` it got no answer to | **Fixed**, ruling X-29 point 13 |
| FX-57 | low | KeyBundle and device list gain `install_id`, which the spec's field lists lack | **Later document**: the change request for the wire formats, ruling X-29 point 14 |
| FX-58 | high | A delayed roster that already has a successor was accepted without waiting, so a thief with the sheet could sign two rosters and skip the 72 hours | **Reopened** by VA-04 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-29 point 15; X-8 point 2 corrected in place |
| FX-59 | medium | No record says when a rebuild ends, and authority for the install needs "not in a rebuild", so a released account could not send | **Reopened** by VA-06 (review of the fixes, `fix-review-identity.md`); not fixed. Earlier entry: fixed, ruling X-29 point 16 |
| FX-60 | low | It was not said whether the grant that moves an address may carry a release and `may_send` true | **Fixed**, ruling X-29 point 17 |

## Open questions carried forward

### For the CEO

One list. A recommendation is the CTO's, and is given where there is one. Nothing here is in force.

*Already asked:*

- **WA-10, WB-09 and WC-11,** the questions of designs A, B and C: whether the owners' list may name every
  member's key at an edge rebuild; whether a file that an owner signed, placed on a host, may change that
  host; whether a restarted vault may serve members while the edge is out of reach.
- **H41.** No bounce for mail that waits on the edge when its TPM is lost.
- **X-32, delivery (VB-07, first part).** ADR-019 quotes the CEO's rule "delivery workers consume only
  committed work". Delivering records kept after a damaged commit record is an exception to it.
  Recommendation: yes, as X-32 says.

*Accept a loss for the pilot* (list C above; recommendation for each: accept, with the loss stated):

- **VA-11 and VA-24.** No delay and no withdrawal of a release.
- **VA-13.** The first holder of an address keeps the say over sending from it, role addresses included.
- **VA-17.** Facts that only the lost edge made have no key behind them after a rebuild.
- **VB-21.** The loss or rollback of the spool filesystem alone is not detected.

*Working readings that changed text already in a record, or that go against a design.* Each is marked "not in
force" where it stands. The reading is the recommendation.

- **X-42, the two sentences** (SCR-005). The vault holds the submissions of a suspended account, and the edge goes on
  trying a submission it has accepted while it has no authority.
- **X-43** (SCR-003). The permanent refusal of a message that can never fit goes. `init` and the configuration check
  refuse a spool limit that would make it possible.
- **X-44** (SCR-003). The promise of 14 days holds for each sender network under its cap, and the edge tells the
  operator when a network reaches its cap in an outage.
- **X-70** (SCR-009). A roster link signed under a waiting roster is refused by every verifier, where design B
  stores it. The cost is one wait of 72 hours for each delayed link at a device that was away.

*New answers needed* (list E above):

- **VB-06, the part left.** A member cannot get into an account that was created empty after the backup. The way in
  is request 3 of design C, below. Until it is accepted: the account cannot be entered, the owner ends it and
  makes a new one, and the loss is stated.
- **VB-14, first part.** "Outcome unknown" is not a state in B5.5. Recommendation: add it in the change request
  that already carries `key-expired`, which also says whether the sealed message is kept.
- **VB-15, second part.** The spec gives no reply for a message over the size limit. Recommendation: `552 5.3.4`
  for that case and in no other.
- **VB-19.** After a restart the edge cannot know how much each sender network holds. Recommendation: the
  commit record carries the sender's network prefix, which is new data at rest and a line in the threat model.
  *Alternative:* the count starts at zero after a restart, which weakens a cap of B5.1.
- **VB-22.** INV-2 says the edge's own keys live only in `edge-keyd`. Recommendation: SCR-001 states the reading for
  a key made for one message and held only in locked memory, and the outbound record's key stays in
  `edge-keyd`.
- **VB-23.** A second edge is in the spec's V1 table, and every record assumes one. Recommendation: V1 has one
  edge, in one row of ADR-020, and SCR-008 takes the second out of the spec's V1 table.
- **VB-28.** A record lost on disk takes its return path with it, so no notice can go out. Recommendation: handle
  it as a damaged record and add it to H41. *Alternative:* the sealed return path in the commit record.
- **VB-30.** No process exists that can send the notice when unsealing fails. *Either* one starts before
  `edge-keyd`, which changes the start order of B3.2, *or* such an edge sends nothing and the vault's alert for
  a lost link is the only signal. The table recommends neither.
- **Requests 1 to 5 of design C, section 9.** They block the restore drill, with the cryptographer's review:
  1. whether a reset replaces the account key and the reading keys. The records lean to "replaced";
  2. how long the device that made a reset keeps the earlier reading keys. Design C asks for 35 days;
  3. the call in two halves by which a listed device gets into an account with no password record;
  4. how a device hands the vault again the wrapped keys that a restore lost;
  5. what ties a wrap and a recovery identity to the reset they are registered for.

### Not the CEO's

- **Left unruled by the CTO:** VA-19, first part (list D above).
- **The other working readings, X-51 to X-69,** go to the CEO through their change requests. None of those is
  written. X-66 gives no reading: whether "10 minutes for DATA" is a total or a limit for each block is open.
- **"Ordinary alerts" in ADR-016 point 5** (VB-30, second half) is not defined. Not ruled here.
- **The published load of demonstration 1.** No record sets it. The CTO sets it in the test plan,
  from a measurement: the rate, the sizes and how many sender networks it comes from (ruling X-4).
- **The second store for primary mail.** Decided in outline (H37), not designed (ruling X-16 point 7).
- **`ServerSetup`.** Spec B5.7 seals the login service's secret under a key "unlocked by the owner key
  or a TPM". The owner key is no longer on the vault (ADR-014). What unlocks it is not decided. With
  login separate from decryption, a stolen copy lets an attacker guess passwords offline, which yields
  logins and no mail keys. Owner: SCR-007.
- **The vault and the edge both lost at once (FX-27).** The order of repair is in the redesigns (the edge first,
  from the list and the cards) and rests on WA-10 and WB-09. Its reset parts are not settled (design A,
  section 9). Owner: ADR-007 and ADR-013, before the pilot's restore drill.
- **The reply when a message reaches the cap on signatures verified or on DNS queries (FX-25).** What the edge
  records is ruled (X-50). Card T10, open point OP-10, recommends that card T12 settles the replies. That card is
  not written yet and is not on this branch. The two numbers are still to set.
- **The enhanced codes for the plain `451` answers (FX-36)** are fixed with the SMTP reply table. The two open
  cells have a working reading (X-53).
- **Frame names (FX-24, X-39):** the vault's handshake frame, the suspension frame and its lift, the declaration on
  suspensions, and the report of a lost outbound record. Owner: `spec/evp.md`.
- **A signing key for each device (X-22),** so that a copied device can be cut off without the
  recovery words. After V1.
- **A delayed release for an address whose `send_holder` can no longer sign (H42).** Before primary mail.
