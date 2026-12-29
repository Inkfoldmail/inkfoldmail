# ADR-003: Device-list key and AIK

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-3. Related: ADR-001.
- Date: 2026-12-28. Amended the same day after the independent review (R-15, R-19). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RC-13, SG-09, SG-16, SG-19, RS-02. Then for what was found while fixing: FX-01, FX-19, FX-29, FX-34, FX-45, FX-46, FX-55.
  Points 1, 2 and 4 amended on 2026-12-28 from designs A, B and C in `spec/review/second-review/redesign/`.

> **Still open (2026-12-28).** Points 1 to 3, and point 4 for normal running, can be read as they stand. Not to be built on
> yet:
> - a reset made with no vault in reach, and a device that is in no adopted list after a restore (YC-01, XA-06, ZA-01 to
>   ZA-03, ZC-01). Not settled; point 4 leaves it out;
> - what a device holds while a reset waits for the edge, and for how long (VA-19);
> - what ties a wrap and a recovery identity to a reset (design C, request 5; WC-02);
> - three labels that have no name yet (point 2);
> - WA-10 awaits the CEO, and so does WB-09: the owners' list of a rebuilt edge (point 3, point 4 and the third
>   residual) and the lift of a restored vault (point 4) reach a host as placed files.

## Context

Spec B6.1 lists two signing keys wrapped under the account root key (ARK): the *device-list key*, which
signs `{version, devices, revoked}`, and the *account identity key* (AIK), which signs the KeyBundle and
its own rotations. The KeyBundle already contains `device_list_hash`. The question is whether these are
one key or two.

Both keys are held on the same devices, wrapped under the same ARK, and unlocked together. Splitting
them therefore isolates nothing: whoever has one has the other.

## Decision

1. **One key: the AIK.** It signs the KeyBundle, the device list, AIK rotations, route grants (ADR-013)
   and the release of an address (ADR-013 point 4). It signs no confirmation after an edge rebuild: there
   an account goes live when its chain ends in exactly the head that the owners' list names (design A,
   section 3, event 4).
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
   - `inkfoldmail/v1/sig/send-release` (ADR-013 point 4)

   `inkfoldmail/v1/sig/rebuild-confirm` is withdrawn and is not used again for anything else.

   Each grant, each release and each delegation also has `seal_epoch` as a signed field (design A, section 6), so the
   edge can tell a new claim from an old one that is replayed after a rebuild.

   A record keeps any label it already gives. Signatures by other keys that had no label get these:

   | Label | What it signs | Record |
   |---|---|---|
   | `inkfoldmail/v1/sig/owner-roster` | The owner roster | ADR-014 |
   | `inkfoldmail/v1/sig/roster-cancel` | The cancellation of a waiting roster | ADR-014 |
   | `inkfoldmail/v1/sig/config` | The owner-signed configuration | ADR-014 |
   | `inkfoldmail/v1/sig/delegation` | A delegation to an admin, if V1 has delegations, which the CEO decides (design A, section 1) | ADR-013 |
   | `inkfoldmail/v1/sig/enrolment-binding` | The first link of a pin chain | ADR-001 |
   | `inkfoldmail/v1/sig/pin-reset` | A reset link in a pin chain | ADR-001 |
   | `inkfoldmail/v1/sig/rebuild-list` | The owners' list for a rebuilt edge, by the threshold of owner keys | Design A, section 2; ADR-001 |
   | `inkfoldmail/v1/sig/routing-snapshot` | The routing snapshot | ADR-016 |
   | `inkfoldmail/v1/sig/snapshot-ack` | The edge's acknowledgement of a snapshot, with the seal key of the current epoch | ADR-016 |
   | `inkfoldmail/v1/sig/submission-key` | The submission-key record | ADR-006 |
   | `inkfoldmail/v1/sig/install-descriptor` | The install descriptor | ADR-009 |
   | `inkfoldmail/v1/sig/restore-lift` | The lift of a restored vault's restriction, by the threshold of owner keys | ADR-007 point 8 (h) |
   | `inkfoldmail/v1/sig/restore-report` | The restricted vault's table, by the install identity key | ADR-007 point 8 (f) |
   | `inkfoldmail/v1/sig/install-manifest` | The install manifest of a backup; an account manifest keeps `inkfoldmail/v1/sig/backup-manifest` | ADR-007 |
   | `inkfoldmail/v1/sig/link-handover` | The new device's signature over its hand-over key and device key | ADR-009 |

   *Labels to set,* by the cryptographer and the contracts. Each of these signatures needs a label of its own, and the
   designs name none:
   - the account end, `{install_id, account_uuid, chain_head, serial}`, by the threshold of owner keys (design A,
     section 3). Whether it also has a `roster_serial` is open there;
   - the report that a host signs for the owner's tool, by the edge's seal key or the install identity key (design B,
     section 9, open 1);
   - the owners' approval for recovery on a closed account, if it becomes a record of its own (design C, "Open after
     round 2", item 1).

   A member's card and the hand-over file have no signature of their own. They carry objects that are each signed.

   The registry in `spec/crypto.md` is the final list. An admin under a delegation signs grants with the
   admin account's AIK. Every device of that admin holds that key, a stolen one included.

   A signature made for one purpose can then never be accepted for another.
3. **The KeyBundle keeps `device_list_hash`,** so the edge's pinned view covers the device list too. After an
   edge rebuild the owners' list names the lowest KeyBundle version that may be served, and through this hash that floor
   covers the device list as well.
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
   accepts it. It can also sign a rotation. Only a reset ends that, and in ordinary running the
   reset reaches the edge through that vault. The member recovery key comes from
   the words, which no device holds, and after a reset the old AIK's bundles and device lists are
   refused (ADR-001 point 8).

   When a member revokes a device as stolen, the client asks for the recovery words and makes a reset
   in the same step (decision H43). A member who has no words is told that the revocation then depends
   on the vault being honest, and that the sure remedy is a new account.

   *When a reset is complete.* A reset is complete when the edge has acknowledged it. Until then the client shows it as
   pending. If the edge is out of reach when a member revokes a device as stolen, the vault's stop applies at once.

   *A reset made with no vault in reach, and what a device holds while a reset waits.* Not settled; see design A,
   section 9. This point is not rewritten.

   *The cost of a reset.* The device list starts again under the new AIK. So after any reset every
   other device of the account is linked again from the device that made the reset (ADR-009 point 8).
   The onboarding text says so.

   *When the edge is rebuilt.* The account's line in the owners' list carries its device stops, taken from the daily list. The
   vault sends later ones again as stop frames, and the edge applies them whether the account is held or live. A stop never
   makes an account live (design A, section 3, event 15).

   *When the vault was restored or rolled back* (ADR-007 point 8). It serves no account to any device until the lift and the
   check after it. At the lift:
   - a newer signed device list on the edge is adopted;
   - a device stop on either side holds on both, and only an AIK-signed list of a higher version clears it. The
     owner has no choice
     here, because a choice would let an owner key admit a device;
   - the vault builds the device index from the adopted list, less the stopped devices. A list that the AIK at
     the head of the
     adopted chain did not sign counts as none (ADR-007 point 8 (i), step 2);
   - after it, only a listed device that is not stopped gets a session.

   What becomes of a member whose device is then in no list: Not settled; see design A, section 9. This point is not rewritten.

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
- A third residual: at an edge rebuild the owners' list names the head of every member's chain. *Awaits the CEO (WA-10),
  part 1.* On a "yes", whoever holds the threshold of owner keys and can place a file on the edge can name a key of their own
  for a member, and the edge then takes KeyBundles and device lists under that key. The member's app shows a foreign head at its
  next receipt, unless the receipts are forged too. On a "no", an edge that loses its volume cannot be rebuilt for existing
  accounts, and every member starts again.
- Demonstration 3's revoked-device case is run three ways: an honest vault refuses the revoked device;
  the edge refuses a submission from a stopped device that a vault relays; and after a reset the edge
  refuses a device list and a submission signed under the old AIK, even when the vault relays them.
- Tests for a reset: with the edge out of reach, a device revoked as stolen is stopped on the vault at
  once and the reset shows as pending until the edge acknowledges it; after a reset another device is
  refused until it is linked again.
- Tests for a restore: a device stop that only one side holds is on both after the lift; a device in the
  backup's index that is not in
  the adopted list, or that is stopped, gets no session.
- Tests: a signature whose `install_id` is another install's is refused; a change to any signed field of
  a grant, its type and serial included, breaks the signature; a device stop reaches the edge without
  waiting for a snapshot; a snapshot that omits the stop does not lift it, and an AIK-signed device list
  of a higher version does; a stop ends the device's queued submissions; a device revoked after the
  backup gets no session on a restored vault; signing an object again does not change its hash; revoking
  a device as stolen asks for the words and ends with a reset, and a member without the words is told what
  the revocation depends on.

## Open

- **A reset with no vault in reach, and a device in no adopted list** (XA-06, YC-01, ZA-01 to ZA-03, ZC-01). Design A, section 9,
  "Not settled". It includes whether a member's card carries the device list.
- **VA-19.** How long a device may hold the key or the words of a reset that waits. The answer belongs in ADR-017 point 6.
  In ordinary running: left unruled by the CTO (`resolutions.md`, list D).
- **Request 5 of design C.** Whether the AIK at the head of the chain signs the registration of a wrap and a recovery identity. If
  it does, that signature needs a label here. The request: put to the CEO (`resolutions.md`, list E).
- **WA-10,** in the Consequences. **The labels to set,** in point 2.

## Numbers to set

None.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-19 | Left unruled by the CTO. Point 4 leaves the old text out |
| VB-03 to VB-06 and VB-08 to VB-11 (named in the earlier banner) | Answered in ADR-007 point 8 and design C, as its table says; the devices here, point 4 |
| VB-33 | Answered here, point 4, and ADR-007 point 8 |
| WA-10 | Awaits the CEO. Consequences |
| WA-12 | Answered in design A, section 2, "The card". Not restated here: its condition is a lost vault, and what counts as lost is ZA-01 |
| WC-14 | Answered in ADR-007 point 6: the edge keeps the whole install manifest. Point 2's rule for signed bytes stands |
| WC-02 | **Open:** request 5. Point 4 answers the rest that concerns devices |
| WC-07 | Answered here, point 2: `restore-report` |
| WB-05 | Applied here, point 2: the lift takes the threshold |
| XA-06, YC-01 | **Not settled.** Design A, section 9 |
| XA-08 | **Open:** the approval's form, and its label in point 2 |
| ZA-01 to ZA-03, ZC-01 | **Not settled.** Design A, section 9 |
| X-7 point 1 | Applied, points 1 and 4 |
| X-12 point 4 | Applied, point 4 |
| X-12 point 5 | Replaced by point 4, "When the vault was restored", and ADR-007 point 8 |
| X-14 | Applied, point 2, except `rebuild-confirm`, which design A withdrew |
| X-22 (H43) | Applied, point 4 |
| X-27 points 1 to 6 | Applied, point 2, except the confirmation of X-9 |
| X-29 point 4 | Applied, point 4, except what the client keeps to sign a waiting reset again (VA-19) |
| X-29 point 14 | Applied, point 2; listed below |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B5.1, KeyBundle | "`KeyBundle { account_uuid, version, cert, mek_pub, push_pubs, device_list_hash, expires }`" | Add `install_id` as a signed field |
| B5.1, Rules | "accepts a new AIK only when the old AIK signs the rotation (E-1)" | "accepts a new AIK when the old AIK signs a rotation, or when the member recovery key signs a reset" |
| B5.2, step 7 | "where `LP` is a u64 length prefix" | "where `LP` is a big-endian u64 length prefix", unless `spec/crypto.md` fixes the other order |
| B5.2, step 7 | "Its fingerprint is pinned through the signed device list." | "It is pinned through the owner-signed configuration." (ADR-014) |
| B5.7, Devices and tokens | "The device list is an Ed25519-signed `{version, devices, revoked}`." | "The device list is `{install_id, version, devices, revoked}`, signed by the account's AIK under its own label (ADR-003)." |
| B6.1 | "It wraps the OpenPGP secret key, the MEK, the index key, the device-list key, the thread-HMAC key and the AIK (E-3)." | "It wraps the OpenPGP secret key, the MEK, the index key, the thread-HMAC key and the AIK." |
| B6.2 | "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`, `inkfoldmail/v1/thread-hmac`," and the rest of the list | Add the signature labels of point 2. The wrap labels are ADR-017's |
| Appendix E, E-3 | "One key, unless review finds a reason to separate them." | Resolved: one key, the AIK |

## History

- 2026-12-28: the confirmation after a rebuild and its label `rebuild-confirm` are withdrawn (design A).
- 2026-12-28: point 4 no longer has the client keep "what it needs to sign it again over a newer link". Left out until VA-19 and the
  reset with no vault in reach are settled.
- 2026-12-28: the lift was signed by one owner key. It takes the threshold (designs B and C).

## Revisit trigger

The cryptographer's review finding a reason to separate them; a decision to bind device-list signatures
to hardware keys.
