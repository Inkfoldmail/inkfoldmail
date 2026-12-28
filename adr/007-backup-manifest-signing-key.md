# ADR-007: Signing key for backup manifests

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-7. Related: findings AF-08 and AF-17 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-29). Revised the same day for the CEO's architecture decision.

## Context

Each account's backup carries a manifest `{db_sha256, blob_ids, created}`, signed and checked in the
restore drill (B5.5). The review said to sign it with "the audit key". No such key exists: the audit log
is a hash chain with no signature.

The signature has to be made unattended, every night, on the vault. It must be checkable after the vault
host is gone, on a new machine. Its purpose is to detect a backup that was altered or swapped by someone
who can write to the backup repository but does not control the vault.

## Decision

1. **Sign with the install identity key** (Ed25519), as the merge author proposed, under its own label,
   `inkfoldmail/v1/sig/backup-manifest`, so the signature can never be mistaken for a Directory or an
   install descriptor signed by the same key.
2. **Account manifest:**
   `{v, install_id, account_uuid, backup_seq, created, schema_version, db_sha256, db_bytes, blobs: [(blob_id, bytes)], prev_manifest_sha256}`.
   `backup_seq` rises by one per backup, and `prev_manifest_sha256` chains each manifest to the last.
3. **Install manifest:** one per backup run, signed the same way. It lists every account manifest's hash,
   the hashes of `system.db` and `auth.db`, and the audit chain head `(seq, hash)` at snapshot time.
4. **Blob content.** A stored message that carries an edge seal is not hashed again: the seal covers its
   body, and the seal is in the database that `db_sha256` covers. The restore drill runs `fsck`, which
   checks it. A blob with no such signature (a sent copy, a draft, imported mail) is listed in the
   manifest with its SHA-256, until the client signature of finding AF-08 exists.
5. **Restore** verifies the signatures against the install identity public key that owner devices have
   pinned, not against a key read from the backup itself.
6. **The newest backup is known outside the backup.** After each run the vault publishes the install
   manifest's `(backup_seq, sha256)`. Every owner client fetches it daily and keeps the highest it has
   seen, and the vault sends it to the edge as an event (finding AF-15), which stores it beside the pins.
   A restore compares the backup it was given with those values and names the gap if it is older.
7. **The identity key's own backup** is not readable by someone who holds only the repository password.
   The vault seals it (HPKE, `info = "inkfoldmail/v1/identity-backup"`) to the recovery encryption key
   in the owner roster (ADR-014, point 4) and stores the result in the repository. The vault holds only
   the public half, so the nightly run needs nobody present. Restoring a vault from nothing therefore
   needs the printed recovery sheet.
8. **When freshness cannot be established,** the restored vault starts restricted. If the record of
   point 6 cannot be reached, or shows that the backup is older than the newest one, the vault accepts
   no route change, no enrolment and no submission, and the edge defers mail for any route it cannot
   confirm, until an owner has compared the two states and confirmed which revocations and retired
   addresses must be applied again. This is demonstration 4 of the CEO's five.

## Alternatives

- **The owners' config-signing key.** It lives on owner devices and needs a person, so it cannot sign a
  nightly backup.
- **A separate backup-signing key on the vault.** It would sit beside the identity key, exposed to the
  same attacker, and add one more key to manage. The label gives the separation that matters.
- **Rely on the backup tool's own integrity.** restic authenticates data with the repository password, so
  anyone who holds that password can forge a backup. A signature from a key outside the repository
  catches that.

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

## Revisit trigger

An object-store blob backend (the manifest would then need blob hashes); a decision to keep the identity
key on hardware.
