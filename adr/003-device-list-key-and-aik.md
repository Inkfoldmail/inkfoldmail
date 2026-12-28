# ADR-003: Device-list key and AIK

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-3. Related: ADR-001.
- Date: 2026-12-28. Amended the same day after the independent review (R-15, R-19). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RC-13, SG-09, SG-16, SG-19, RS-02.

## Context

Spec B6.1 lists two signing keys wrapped under the account root key (ARK): the *device-list key*, which
signs `{version, devices, revoked}`, and the *account identity key* (AIK), which signs the KeyBundle and
its own rotations. The KeyBundle already contains `device_list_hash`. The question is whether these are
one key or two.

Both keys are held on the same devices, wrapped under the same ARK, and unlocked together. Splitting
them therefore isolates nothing: whoever has one has the other.

## Decision

1. **One key: the AIK.** It signs the KeyBundle, the device list, AIK rotations, route grants (ADR-013)
   and the confirmation after a rebuild (ADR-001 point 7). It does not sign the enrolment binding, which
   the invite key signs (ADR-001 point 3), or a pin reset, which the member recovery key signs (ADR-001
   point 8). "The device-list key" is removed from the wrap list in B6.1.
2. **A distinct label per use.** One rule covers every signature in these records, whichever key makes
   it: a label, then length-prefixed fields, `label ‖ LP(field) ‖ LP(field) ‖ …`, where `LP(x)` is the
   length of `x` as a big-endian u64 followed by `x`. The signature covers every field except the
   signature itself, and the fields include `install_id`, also where a record's field list does not
   repeat it. The spec's edge seal uses a u64 length prefix and does not state its byte order (B5.2);
   `spec/crypto.md` fixes one order for every use. The labels join the registry in `inkfold-crypto`. The
   AIK signs under these:
   - `inkfoldmail/v1/sig/keybundle`
   - `inkfoldmail/v1/sig/device-list`
   - `inkfoldmail/v1/sig/aik-rotation`
   - `inkfoldmail/v1/sig/route-grant` (ADR-013)
   - `inkfoldmail/v1/sig/rebuild-confirm` (ADR-001 point 7)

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
   | `inkfoldmail/v1/sig/snapshot-ack` | The edge's acknowledgement of a snapshot | ADR-016 |
   | `inkfoldmail/v1/sig/submission-key` | The submission-key record | ADR-006 |
   | `inkfoldmail/v1/sig/install-descriptor` | The install descriptor | ADR-009 |
   | `inkfoldmail/v1/sig/restore-lift` | The lift of a restored vault's restriction | ADR-007 |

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

## Consequences

- The AIK is used whenever a device is added or removed, so it is in memory more often than a key used
  only for key changes. It is unlocked with the ARK in any case.
- When the device list moves to ML-DSA-65 with Ed25519 (B6.5), the AIK moves with it. The existing
  rotation rule, old key signs new key, carries the migration.
- Known-answer vectors are needed for each label, and a negative test that swaps labels.
- The edge seal key follows the same rule (point 2). It signs sealed records, submission keys, pin
  receipts and previews. Findings AF-14 and R-19 leave the rest to `spec/crypto.md`: one label per
  object type, the seal on a stored message included, and `edge-keyd` builds the signed bytes itself
  from typed fields, one type per calling process.
- Tests: a signature whose `install_id` is another install's is refused; a change to any signed field of
  a grant, its type and serial included, breaks the signature; a device stop reaches the edge without
  waiting for a snapshot; a snapshot that omits the stop does not lift it, and an AIK-signed device list
  of a higher version does; a stop ends the device's queued submissions; a device revoked after the
  backup gets no session on a restored vault.

## Revisit trigger

The cryptographer's review finding a reason to separate them; a decision to bind device-list signatures
to hardware keys.
