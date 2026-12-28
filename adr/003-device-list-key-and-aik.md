# ADR-003: Device-list key and AIK

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-3. Related: ADR-001.
- Date: 2026-12-28. Amended the same day after the independent review (R-15, R-19). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RC-13, SG-09, SG-16, SG-19, RS-02. Then for what was found while fixing: FX-01, FX-19, FX-29, FX-34, FX-45, FX-46, FX-55.

> **Not sound yet (2026-12-28).** An independent review after the fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

## Context

Spec B6.1 lists two signing keys wrapped under the account root key (ARK): the *device-list key*, which
signs `{version, devices, revoked}`, and the *account identity key* (AIK), which signs the KeyBundle and
its own rotations. The KeyBundle already contains `device_list_hash`. The question is whether these are
one key or two.

Both keys are held on the same devices, wrapped under the same ARK, and unlocked together. Splitting
them therefore isolates nothing: whoever has one has the other.

## Decision

1. **One key: the AIK.** It signs the KeyBundle, the device list, AIK rotations, route grants (ADR-013),
   the confirmation after a rebuild (ADR-001 point 7) and the release of an address (ADR-013 point 4).
   The client asks for the password before it signs a release (ADR-001 point 6). The AIK does not sign
   the enrolment binding, which the invite key signs (ADR-001 point 3), or a pin reset, which the
   member recovery key signs (ADR-001 point 8). "The device-list key" is removed from the wrap list in
   B6.1.
2. **A distinct label per use.** One rule covers every signature whose form these records define,
   whichever key makes it: a label, then length-prefixed fields, `label ‖ LP(field) ‖ LP(field) ‖ …`,
   where `LP(x)` is the length of `x` as a big-endian u64 followed by `x`. Each field has its own
   length prefix. The signature covers every field except the signature itself.

   `install_id` is a signed field of every one of these signatures, and it is in every field list. The
   KeyBundle and the device list, whose fields the spec lists, gain it too.

   *What the rule does not cover.* A signature whose form an outside standard fixes follows that
   standard: the domain signature on outgoing mail, TLS and WireGuard, the proofs shaped like DPoP
   (ADR-009 point 3), the signed boot measurement (ADR-015), and the update metadata.

   *Hashes of signed objects.* When one object names another by its hash (the link before, the roster,
   the configuration, `ck`), the hash is taken over the signed bytes, the label and the fields, without
   the signatures. Signing again does not change it.

   The spec's edge seal uses a u64 length prefix and does not state its byte order (B5.2);
   `spec/crypto.md` fixes one order for every use. The labels join the registry in `inkfold-crypto`.
   The AIK signs under these:
   - `inkfoldmail/v1/sig/keybundle`
   - `inkfoldmail/v1/sig/device-list`
   - `inkfoldmail/v1/sig/aik-rotation`
   - `inkfoldmail/v1/sig/route-grant` (ADR-013)
   - `inkfoldmail/v1/sig/rebuild-confirm` (ADR-001 point 7)
   - `inkfoldmail/v1/sig/send-release` (ADR-013 point 4)

   A record keeps any label it already gives. Signatures by other keys that had no label get these:

   | Label | What it signs | Record |
   |---|---|---|
   | `inkfoldmail/v1/sig/owner-roster` | The owner roster | ADR-014 |
   | `inkfoldmail/v1/sig/roster-cancel` | The cancellation of a waiting roster | ADR-014 |
   | `inkfoldmail/v1/sig/config` | The owner-signed configuration | ADR-014 |
   | `inkfoldmail/v1/sig/delegation` | A delegation to an admin | ADR-013 |
   | `inkfoldmail/v1/sig/enrolment-binding` | The first link of a pin chain | ADR-001 |
   | `inkfoldmail/v1/sig/pin-reset` | A reset link in a pin chain | ADR-001 |
   | `inkfoldmail/v1/sig/rebuild-list` | The owner's list after an edge rebuild | ADR-001 |
   | `inkfoldmail/v1/sig/routing-snapshot` | The routing snapshot | ADR-016 |
   | `inkfoldmail/v1/sig/snapshot-ack` | The edge's acknowledgement of a snapshot, with the seal key of the current epoch | ADR-016 |
   | `inkfoldmail/v1/sig/submission-key` | The submission-key record | ADR-006 |
   | `inkfoldmail/v1/sig/install-descriptor` | The install descriptor | ADR-009 |
   | `inkfoldmail/v1/sig/restore-lift` | The lift of a restored vault's restriction | ADR-007 |
   | `inkfoldmail/v1/sig/install-manifest` | The install manifest of a backup; an account manifest keeps `inkfoldmail/v1/sig/backup-manifest` | ADR-007 |
   | `inkfoldmail/v1/sig/link-handover` | The new device's signature over its hand-over key and device key | ADR-009 |

   The registry in `spec/crypto.md` is the final list. An admin under a delegation signs grants with the
   admin account's AIK. Every device of that admin holds that key, a stolen one included.

   A signature made for one purpose can then never be accepted for another.
3. **The KeyBundle keeps `device_list_hash`,** so the edge's pinned view covers the device list too.
4. **Adding needs a signature; denying does not.** The vault verifies the device list against
   `account.aik_pub` before it adds a device to `device_index` or changes a device's keys. It may mark
   any device revoked at once, with no signature: an admin revoking a member's device, offboarding,
   automatic revocation when a refresh token is reused, and a member reporting a stolen phone before
   they have recovered their keys. The signed list catches up the next time a device of the account
   signs it. Until then clients show the device as "revoked by the server". This is the same rule as for
   routes in ADR-013: the vault may always stop access, and may never grant it. The vault relays each
   stop to the edge, which then refuses that device's submissions (ADR-018).

   A device stop travels to the edge at once in a frame of its own, and again in every routing snapshot.
   The edge clears it only when an AIK-signed device list of a higher version lists the device as
   active, never on the vault's word. A stop also ends that device's submissions still queued on the
   edge.

   *What a stop holds against, and what it does not.* Every device of an account holds the AIK. A stop
   or a revocation therefore holds against a device that is lost, locked or honest. It holds against
   any device while the vault is honest, because the vault relays no device list from a device it has
   revoked. It does not hold against a device whose keys were copied and which works with a compromised
   vault. That device can sign a device list that lists itself or a new device as active, and the edge
   accepts it. It can also sign a rotation. Only a reset ends that. The member recovery key comes from
   the words, which no device holds, and after a reset the old AIK's bundles and device lists are
   refused (ADR-001 point 8).

   When a member revokes a device as stolen, the client asks for the recovery words and makes a reset
   in the same step (decision H43). A member who has no words is told that the revocation then depends
   on the vault being honest, and that the sure remedy is a new account.

   *When a reset is complete.* A reset is complete when the edge has acknowledged it. If the edge is
   out of reach when a member revokes a device as stolen, the vault's stop applies at once and the
   reset waits. The client shows it as pending, and keeps what it needs to sign it again over a newer
   link.

   *The cost of a reset.* The device list starts again under the new AIK. So after any reset every
   other device of the account is linked again from the device that made the reset (ADR-009 point 8).
   The onboarding text says so.

   A vault restored from a backup may have forgotten stops made since that backup. It serves no account
   to any device until its restriction is lifted, and it takes the device lists and stops the edge holds
   before it admits any device (ADR-007 point 8).

## Alternatives

- **Two keys.** The only real gain would be to rotate one without the other. Rotating the device-list
  key alone has no use case, and a second key means a second pin, a second rotation path and a second
  migration to hybrid signatures (B6.5).
- **A per-device hardware key signs the device list.** Attractive on Apple hardware, but the Secure
  Enclave offers only P-256, and each device would then need its own certificate chain. Out of scope for
  v1.
- **A signing key for each device, certified by a key that no device holds.** Rejected for V1 (decision
  H43). It would let one device be cut off without the words, but it changes the identity design while
  it is being frozen. Revisit after V1.

## Consequences

- The AIK is used whenever a device is added or removed, so it is in memory more often than a key used
  only for key changes. It is unlocked with the ARK in any case.
- When the device list moves to ML-DSA-65 with Ed25519 (B6.5), the AIK moves with it. The existing
  rotation rule, old key signs new key, carries the migration.
- Known-answer vectors are needed for each label, and a negative test that swaps labels.
- The edge seal key follows the same rule (point 2). It signs sealed records, submission keys, pin
  receipts, snapshot acknowledgements and previews. Findings AF-14 and R-19 leave the rest to
  `spec/crypto.md`: one label per object type, the seal on a stored message included, and `edge-keyd`
  builds the signed bytes itself from typed fields, one type per calling process.
- A residual: a stop alone does not end a device whose keys were copied, if the vault is compromised as
  well. A reset does (point 4). A member who has lost the words cannot make one, and depends on the
  vault being honest until they move to a new account.
- A second residual: an unlocked device in the wrong hands, together with an owner key, can release and
  move the member's address, and a later reset does not undo that (ADR-001).
- Demonstration 3's revoked-device case is run three ways: an honest vault refuses the revoked device;
  the edge refuses a submission from a stopped device that a vault relays; and after a reset the edge
  refuses a device list and a submission signed under the old AIK, even when the vault relays them.
- Tests for a reset: with the edge out of reach, a device revoked as stolen is stopped on the vault at
  once and the reset shows as pending until the edge acknowledges it; after a reset another device is
  refused until it is linked again.
- Tests: a signature whose `install_id` is another install's is refused; a change to any signed field of
  a grant, its type and serial included, breaks the signature; a device stop reaches the edge without
  waiting for a snapshot; a snapshot that omits the stop does not lift it, and an AIK-signed device list
  of a higher version does; a stop ends the device's queued submissions; a device revoked after the
  backup gets no session on a restored vault; signing an object again does not change its hash; revoking
  a device as stolen asks for the words and ends with a reset, and a member without the words is told what
  the revocation depends on.

## Revisit trigger

The cryptographer's review finding a reason to separate them; a decision to bind device-list signatures
to hardware keys.
