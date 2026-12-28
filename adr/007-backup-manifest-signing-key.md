# ADR-007: Signing key for backup manifests

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-7. Related: findings AF-08 and AF-17 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-29). Revised the same day for the CEO's architecture decision.
  Amended on 2026-12-28 after the second review: RC-08, RC-15, SG-16, SG-19, ST-13, RS-01, RS-02, RS-04,
  RS-05, RS-06, RS-07, RS-12, RS-14, FX-15, FX-19, FX-21, FX-24, FX-27, FX-29, FX-49.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

## Context

Each account's backup carries a manifest `{db_sha256, blob_ids, created}`, signed and checked in the
restore drill (B5.5). The review said to sign it with "the audit key". No such key exists: the audit log
is a hash chain with no signature.

The signature has to be made unattended, every night, on the vault. It must be checkable after the vault
host is gone, on a new machine. Its purpose is to detect a backup that was altered or swapped by someone
who can write to the backup repository but does not control the vault.

## Decision

1. **Sign with the install identity key** (Ed25519), as the merge author proposed, under its own label,
   so the signature can never be mistaken for a Directory or an install descriptor signed by the same
   key. An account manifest is signed under `inkfoldmail/v1/sig/backup-manifest` and the install manifest
   under `inkfoldmail/v1/sig/install-manifest`, so neither can pass for the other. As ADR-003 point 2
   requires of every signature, it covers the label and then every field of the manifest except the
   signature itself, `install_id` included, each with its own length prefix. A hash of a manifest is
   taken over those signed bytes, without the signature.
2. **Account manifest:**
   `{v, install_id, account_uuid, backup_seq, created, schema_version, db_sha256, db_bytes, blobs: [(blob_id, bytes)], prev_manifest_sha256}`.
   `backup_seq` rises by one per backup, and `prev_manifest_sha256` chains each manifest to the last.
3. **Install manifest:** one per backup run, signed with the same key under its own label. It carries
   `install_id`, `backup_seq` and `created`. It lists every account manifest's hash, the hashes of
   `system.db` and `auth.db`, and the audit chain head `(seq, hash)` at snapshot time.
4. **Blob content.** A stored message that carries an edge seal is not hashed again: the seal covers its
   body, and the seal is in the database that `db_sha256` covers. The restore drill runs `fsck`, which
   checks it. A blob with no such signature (a sent copy, a draft, imported mail) is listed in the
   manifest with its SHA-256, until the client signature of finding AF-08 exists.
5. **Restore** verifies the signatures against the install identity public key that owner devices have
   pinned, not against a key read from the backup itself. The operator gives the restore tool that key's
   fingerprint, as shown by the mail app of an owner's account (point 6).
6. **The newest backup is known outside the backup.** The independent record is the install manifest's
   `(backup_seq, sha256)` together with the manifest's signature.
   - *Who holds it.* After each run the vault sends it to the edge, in a frame whose name is fixed in
     `spec/evp.md`. The edge stores it beside the pins and returns it in every `PinReceipt` (ADR-001
     point 4). Every client of an owner's account holds it too: it takes the record from the receipt and
     keeps the highest it has seen. "Owner client" means the mail app of an owner's account, not the
     device that holds the owner key.
   - *How a restore uses it.* The operator gives the restore tool the value shown by that app. The tool
     also asks the edge once the link is up, and uses the higher of the two. It names the gap if the
     backup it was given is older.
   - *What it can do.* It names an older backup put in place of the newest. It cannot show that nothing
     changed after the newest backup was taken, so it never decides whether the vault starts restricted
     (point 8).
   - *After a lifted restore* the vault numbers its next backup above the recorded value and writes
     `restored_from` in the install manifest.
7. **The identity key's own backup** is not readable by someone who holds only the repository password.
   The vault seals it (HPKE, `info = "inkfoldmail/v1/identity-backup"`) to the recovery encryption key
   in the owner roster (ADR-014, point 4) and stores the result in the repository. The vault holds only
   the public half, so the nightly run needs nobody present. Restoring a vault from nothing therefore
   needs the printed recovery sheet. The words on the sheet are entered only into the owner's tool on an
   owner device, never on the vault host or the edge (ADR-014, point 4). That device opens the identity
   backup and hands the identity key to the new host.
8. **A restored vault always starts restricted.** A restore always loses what changed after the backup was
   taken, and a backup number cannot show that nothing changed. The restriction ends only with the lift
   below. This is demonstration 4 of the CEO's five.
   - *What the vault does while restricted.* It serves no account to any device. It sends the edge four
     things and nothing else: acknowledgements of deliveries; the reconciliation frames described below;
     a renewal of the snapshot's expiry; and the lift. Owner devices may reach the reconciliation calls
     only. It accepts no route change, enrolment, device link, recovery or submission, and no session
     for a device that is absent from, or stopped in, the device list the edge holds for its account. It
     takes those lists and stops from the edge before it admits any device.
   - *Deliveries.* It acknowledges or defers a delivery and never refuses one for good. The edge treats no
     refusal as final until the lift.
   - *What the edge does.* The restored vault says in the vault's handshake frame that it was
     restored, and from which `backup_seq`. `spec/evp.md` fixes the frame's name. From then until the lift
     the edge:
     (a) keeps its own table and accepts no snapshot content that lowers a serial or a version or removes
     a stop;
     (b) sends the vault every grant, pin-chain link, roster, configuration, KeyBundle, device list, stop
     and suspension it holds, and the outcome of every submission id it holds. The vault verifies the
     signed ones and adopts those newer than its own;
     (c) answers `451` for every address on which the two tables still differ.
   - *Suspensions.* They are not signed. Until the lift, an account stays suspended if either side holds
     it suspended.
   - *The snapshot.* The vault sets its snapshot version above the edge's before it sends one. A renewal
     while the vault is restricted moves the snapshot's one expiry and changes no route. Addresses on
     which the two tables differ stay at `451` under (c).
   - *The lift* is a statement `{install_id, restored_backup_seq, store_head, roster_serial, issued}`,
     signed by an owner key under `inkfoldmail/v1/sig/restore-lift`. The vault first takes the newest
     roster and configuration from the edge or an owner client, verified from roster 1, and refuses a
     lift made under an older roster. The edge verifies the same statement before it ends the deferral.
     Before the owner signs, the owner's tool shows the difference between the vault's table and the
     edge's and, for unsigned changes, the edge's stop set and the difference in suspensions.
   - *The 72 hours of a pending roster* (ADR-014, point 4). No restore can be lifted during them. A
     restore that falls in them waits.
   - *The restored submission queue.* The vault relays no submission from it. A submission whose id the
     edge holds takes the outcome the edge sends under (b), so a message that went out after the backup is
     not offered for sending a second time. Only a submission that the edge does not know is marked
     `failed` with the reason `restored`, and the sender's client offers to send it again.
   - *Mail acknowledged after the backup is lost.* The restore reports the span of time affected, and
     lists what is missing from the edge's record of what it handed over (ADR-019, point 7).
   - *Not covered yet: the vault and the edge both lost at once.* A restored vault takes the edge's lists
     before it admits a device, and a rebuilt edge takes the vault's replay. No record gives the order of
     the two recoveries. The question is carried forward in
     `spec/review/second-review/resolutions.md`, to be settled before the pilot's restore drill.

## Alternatives

- **The owners' config-signing key.** It lives on owner devices and needs a person, so it cannot sign a
  nightly backup.
- **A separate backup-signing key on the vault.** It would sit beside the identity key, exposed to the
  same attacker, and add one more key to manage. The label gives the separation that matters.
- **Rely on the backup tool's own integrity.** restic authenticates data with the repository password, so
  anyone who holds that password can forge a backup. A signature from a key outside the repository
  catches that.
- **Restrict a restored vault only when the backup number shows a gap,** as this record first said. A
  device revoked after the newest backup would then be let back in, because the number shows no gap.

## Consequences

- An attacker who controls the vault can sign any manifest. This protects against tampering in the backup
  store, not against the vault.
- A valid older backup can still be substituted for the newest. The sequence number, the chain and the
  audit head are all inside the backup, so on their own they show nothing once the vault host is gone:
  a truncated repository looks complete. Point 6 is what makes a substitution visible. It still does not
  prevent one.
- The install identity private key must itself be recoverable after the vault host is lost, or every
  client pin breaks. Point 7 says how; the wider question of where each key lives is finding AF-17.
- The manifest format joins the M0 contracts as a fixture under `vectors/`.
- Every restore needs an owner to lift the restriction. Until then members cannot read mail or send.
- Tests:
  - revoke a device and stop an address after the newest backup, then restore that backup: the vault
    starts restricted, the device gets no session, and the address stays stopped;
  - restore an older backup: the restore names the gap from the edge's copy, and from the value an owner's
    app shows;
  - while the vault is restricted, the edge refuses snapshot content that lowers a serial or a version or
    removes a stop, and answers `451` for an address on which the tables differ;
  - a renewal from a restricted vault moves the snapshot's expiry and changes no route;
  - an account suspended after the backup stays suspended until the lift, and so does one that only the
    restored vault holds suspended;
  - an account manifest's signature is refused on an install manifest, and the reverse;
  - a delivery for an account created after the backup is deferred, not refused, and its mail stays in the
    spool;
  - a lift signed by an owner key that was removed after the backup is refused, and so is a lift during
    the 72 hours of a pending roster;
  - a message that was held at backup time and cancelled afterwards is not sent, and is marked `failed`
    with the reason `restored`;
  - a message that was queued at backup time and went out afterwards shows the edge's outcome after the
    restore, and is not offered for sending again;
  - the first backup after a lifted restore has a number above the recorded one and carries
    `restored_from`;
  - a vault is restored from nothing with the sheet, and its words are never entered on the vault host.

## Revisit trigger

An object-store blob backend (the manifest would then need blob hashes); a decision to keep the identity
key on hardware.
