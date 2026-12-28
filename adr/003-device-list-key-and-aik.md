# ADR-003: Device-list key and AIK

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-3. Related: ADR-001.
- Date: 2026-12-28. Amended the same day after the independent review (R-15, R-19). Revised the same day for the CEO's architecture decision.

## Context

Spec B6.1 lists two signing keys wrapped under the account root key (ARK): the *device-list key*, which
signs `{version, devices, revoked}`, and the *account identity key* (AIK), which signs the KeyBundle and
its own rotations. The KeyBundle already contains `device_list_hash`. The question is whether these are
one key or two.

Both keys are held on the same devices, wrapped under the same ARK, and unlocked together. Splitting them
therefore isolates nothing: whoever has one has the other.

## Decision

1. **One key: the AIK.** It signs the KeyBundle, the device list, AIK rotations and the enrolment
   attestations of ADR-001. "The device-list key" is removed from the wrap list in B6.1.
2. **A distinct label per use.** Every AIK signature is over `label ‖ LP(payload)`, where `LP(x)` is the
   length of `x` as a big-endian u64 followed by `x`. The spec's edge seal uses a u64 length prefix and
   does not state its byte order (B5.2); `spec/crypto.md` fixes one order for every use. The labels join
   the registry in `inkfold-crypto`:
   - `inkfoldmail/v1/sig/keybundle`
   - `inkfoldmail/v1/sig/device-list`
   - `inkfoldmail/v1/sig/aik-rotation`
   - `inkfoldmail/v1/sig/route-grant` (ADR-013)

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
- The edge seal key needs the same discipline and does not have it yet. It signs sealed records,
  submission keys, pin receipts and previews, and only some of those have a label. Findings AF-14 and
  R-19 record this for `spec/crypto.md`: one label per object type, and `edge-keyd` builds the signed
  bytes itself from typed fields, one type per calling process.

## Revisit trigger

The cryptographer's review finding a reason to separate them; a decision to bind device-list signatures
to hardware keys.
