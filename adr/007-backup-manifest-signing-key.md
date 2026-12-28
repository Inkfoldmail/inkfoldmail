# ADR-007: Signing key for backup manifests

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-7. Related: findings S-08 and S-17 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28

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
4. **Blob content** is not hashed again in the manifest. Each stored message carries a signature over its
   body (the edge seal, or the client signature that finding S-08 asks for), and those signatures are in
   the database that `db_sha256` covers. The restore drill runs `fsck`, which checks them.
5. **Restore** verifies the signatures against the install identity public key that owner devices have
   pinned, not against a key read from the backup itself.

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
  audit head make that visible at restore; they do not prevent it.
- The install identity private key must itself be recoverable after the vault host is lost, or every
  client pin breaks. Where it is stored and how it is backed up is not specified today (finding S-17).
- The manifest format joins the M0 contracts as a fixture under `vectors/`.

## Revisit trigger

An object-store blob backend (the manifest would then need blob hashes); a decision to keep the identity
key on hardware.
