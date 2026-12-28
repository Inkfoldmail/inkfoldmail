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

**How to read the table.** Each finding has one of four outcomes.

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

## Rulings

These settle the points where findings overlap. They are the CTO's decisions, taken under the CEO's
instruction of 2026-12-28 that the CTO decide every review finding. The CEO reviews them after the fact.
What that instruction does not cover stays with the CEO: money, accounts, DNS and hosts, and live
signing keys.

### X-1. Moving an address, and sending from it (RC-01, RT-01, SG-01, RT-02, RT-08, SG-08)

Three reviewers found the same hole independently. It is the one critical finding.

1. Only an owner key may give an address to an account other than the last one that held it. A
   delegation cannot cover it. ADR-017 point 8 stands; ADR-013 points 4 and 6 and the last line of
   ADR-002's Consequences give way.
2. Such a grant carries `may_send` false. The edge refuses it otherwise.
3. **CTO decision (H32).** In V1 the edge accepts `may_send` true on an address
   whose last holder was another account only if that last holder's AIK also signed the grant. Without
   that signature the address stays receive-only in its new account. Rejected: letting an owner key
   allow sending from a moved address. In the two-account pilot the administrator is the owner, so that
   would let the administrator send as the other member, which demonstration 3 forbids. This is a
   two-way door: it can be relaxed later without changing a format.
4. Who may set `may_send`. To true: an owner key; or the holder's AIK, only for an alias it claimed
   itself, only where the owner-signed configuration allows it, and never for an address resolved
   through a catch-all. When the configuration is silent, it is not allowed. To false: the holder's AIK
   or an owner key. The `account` grant gains `may_send`, for the account's first address.
5. "Sending as another member" means sending from an address whose holder is another account, or whose
   last holder was another account that has not signed a release.
6. Demonstration 3 is run with a receive-only alias, a catch-all, a revoked device, an administrator
   holding the widest delegation, and an owner key attempting to move an address and then send from it.
7. `routes_head` in the receipt is the count and hash of, for each address and catch-all whose holder
   is the asking account: its commitment, its highest serial, its state, its stop flag and `may_send`.
   A client warns when a serial is higher than it last saw and it did not sign the change. A move away
   and back raises the serial twice, so it shows.

### X-2. A catch-all never takes mail for an address that has a holder (RT-03, RT-11, RT-07)

1. An address is routed when a grant names it. Mail delivered through a catch-all creates no holder
   record.
2. An address that has a holder record is never resolved through the catch-all, whatever its state.
   Killed or stopped gives `550 5.1.1`. Expired, unverified, or without a valid KeyBundle gives `451`.
3. After a catch-all is cleared or moved, a claim of an address in that domain needs an owner key.
4. ADR-016 carries one table of the edge's answer for each kind of recipient in each state (snapshot
   fresh; vault away and snapshot valid; snapshot expired; rebuild). Every cell is filled from the
   rules in the records. With an expired snapshot the edge keeps listening and answers `451` for every
   recipient. Reception ends at the horizon, not at 14 days.

### X-3. "Current authority" has one definition (RT-06, SG-18)

In ADR-016: the edge has current authority for an account when it has installed and acknowledged a
snapshot issued in the last 36 hours, holds an unexpired KeyBundle for the account, is not in a rebuild
(ADR-013 point 9), and the vault has not declared itself restricted (ADR-007 point 8). ADR-018 point 8
points to that sentence. While the vault holds no acknowledgement younger than 36 hours, it refuses
route changes, enrolment and device links, and holds submissions.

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
   change.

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

1. Roster n+1 carries exactly serial n+1 and the SHA-256 of roster n.
2. A roster signed by the owner recovery key, and a roster signed by owner keys that changes
   `recovery_pub` or `recovery_enc_pub`, take effect 72 hours after the edge first receives them. The
   edge counts the 72 hours once, writes the moment to its audit chain, and reports it in every
   `PinReceipt` (`pending_roster`, `effective_at`). Clients and the vault take `effective_at` from the
   receipt. The roster's own `created` field is never used as a clock. A delayed roster that already
   has a successor in the chain is accepted on replay with no delay, so a rebuilt edge or a restored
   vault does not wait again (RS-08).
3. A cancellation is `{label, sha256(roster), serial}` under `inkfoldmail/v1/sig/roster-cancel`, and it
   is a link in the roster chain, so a replay meets it. An owner key of the current roster may cancel a
   recovery-signed roster. The owner recovery key may cancel an owner-signed roster that changes the
   recovery keys.
4. When two valid successors of one roster exist, the edge and clients keep the first they verified
   and alert on the other.
5. **CTO decision (H35).** With a sole owner, a stolen and unlocked owner device cannot be removed by
   the sheet: the stolen key cancels the recovery roster. The record now says so, and says that the
   remedy is to found the install again. Rejected: letting the sheet prevail, which makes a stolen
   sheet the stronger threat, since paper has no lock. The pilot should keep the owner key on a
   hardware key that needs a PIN, so that an unlocked theft is unlikely; which device is the CEO's
   choice (H21).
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
   by one id per message, inside the message ceiling of B0.3, so it is bounded.
2. What "encrypted spool" means (ST-11). Every message on the volume is sealed to its recipient. The
   volume itself is not encrypted under an edge key, so the inbound spool can be read after a TPM loss.
   A commit record holds delivery ids, account ids and hashes, and no address. `edge-out`'s record of
   submission ids and of each recipient's outcome holds addresses; it is encrypted under a key in the
   TPM-sealed key file. After a TPM loss it cannot be read: the edge reports those submissions to the
   vault as "outcome unknown", and nothing is sent again without the sender asking.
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
   acknowledgements of deliveries. Owner devices may reach the reconciliation calls only. It
   acknowledges or defers a delivery and never refuses one for good, and the edge treats no refusal as
   final until the lift. This replaces the narrower rule of RC-15.
3. The restored vault says in `Hello` that it was restored, and from which `backup_seq`. From then
   until the lift the edge:
   (a) keeps its own table and accepts no snapshot content that lowers a serial or a version or removes
   a stop;
   (b) sends the vault every grant, pin-chain link, roster, configuration, KeyBundle, device list and
   stop it holds; the vault verifies the signed ones and adopts those newer than its own;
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
   the owner signs is older than a limit still to set, every record is treated as newer than the list.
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
   edge re-key or a vault restore that falls in them waits. A restricted vault renews the snapshot only
   for routes on which its table and the edge's agree. The operator guide says to keep a second owner
   device (RS-12).
6. **CTO decision (H41), the return path after a TPM loss (RS-09).** The CEO's decision says to
   preserve protected return-path data for failure notices. The record seals the return path to an
   edge key, which is lost with the TPM, so a record still in the spool at that moment cannot be
   bounced if it later fails for good. This is accepted for the pilot and is now stated as an exception
   to the CEO's rule, not as a fact. Before primary mail, the design of the second store (H37) must
   also keep the return path. Rejected for now: sealing the return path to a vault key, which would
   survive the loss but changes the sealing format while it is being frozen.
7. "Accounted for" means delivered, still spooled, or bounced, counted against the edge's commit
   records. The second store of ruling X-13 point 4 is not designed: where it is, how a re-keyed edge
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
which every device of that admin holds, a stolen one included; the record says so.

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
| RS-03 | C | In a rebuild, the device with the superseded key can release a pin | Fixed, ruling X-16 point 1; residual stated | 001, 013 |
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

## Open questions carried forward

- **The published load of demonstration 1.** No record sets it. The CTO sets it in the test plan,
  from a measurement: the rate, the sizes and how many sender networks it comes from (ruling X-4).
- **The second store for primary mail.** Decided in outline (H37), not designed (ruling X-16 point 7).

- **`ServerSetup`.** Spec B5.7 seals the login service's secret under a key "unlocked by the owner key
  or a TPM". The owner key is no longer on the vault (ADR-014). What unlocks it is not decided. With
  login separate from decryption, a stolen copy lets an attacker guess passwords offline, which yields
  logins and no mail keys. Owner: SCR-007.
