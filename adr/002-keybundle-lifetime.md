# ADR-002: KeyBundle lifetime

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-2. Related: ADR-001, ADR-018.
- Date: 2026-12-28. Amended the same day after the independent review (R-16). Revised the same day for the CEO's architecture decision. Amended
  on 2026-12-28 after the second review: RT-01, RC-01, SG-13, FX-01, FX-42. Point 7 amended the same day from
  the redesigns (see "History"); the other points are unchanged.

> **Still open (2026-12-28).** Point 7, wherever it speaks of a rebuilt edge or the floor, rests on two questions that
> await the CEO: WA-10 (may the owners' list name every member's key?) and WB-09 (the list reaches the edge as a placed
> file). Do not build on it yet. Points 1 to 6 and the rest of point 7 stand.

## Context

A KeyBundle has an `expires` field, and the spec leaves the lifetime to an ADR. The two pressures:

- **Short lifetimes lose mail.** When a bundle expires the edge answers `451 4.7.0`. Senders retry for
  about 5 days and then bounce. An account whose devices are all offline for longer than the lifetime
  stops receiving mail.
- **Long lifetimes help a vault that withholds updates.** The vault relays KeyBundles. It cannot forge
  one, and the edge rejects a lower version, but the vault can simply not deliver a newer one. The edge
  then keeps sealing to keys the account has already replaced, for example after a device was revoked
  and the subkey rotated. Expiry is the only bound on that freeze.

## Decision

1. **Lifetime: 90 days** from signing. An install may set it between 60 and 400 days in the signed
   configuration.
2. **Refresh.** A client re-signs the bundle, with the version increased and the keys unchanged, whenever
   it is online and the bundle is older than one third of the configured lifetime. At 90 days that is
   after 30 days. A phone that is online once in two months keeps its account alive.
3. **Acknowledgement.** The edge reports the version it holds in the `PinReceipt` of ADR-001. A client
   that published version *n* and still sees an older version acknowledged after 24 hours warns the user
   that a key update has not reached the edge. This turns a silent freeze into a visible one, without
   shortening the lifetime.
4. **Warnings.** At 14 and at 3 days before expiry the vault notifies the member's devices and shows the
   account as "keys expiring" to admins. It can do this because `expires` is public.
5. **At expiry:** `451 4.7.0` for that recipient at `RCPT`, plus a vault alert, as INV-6 and INV-16
   require. Never plaintext, never a fallback to an older bundle.
6. **Revocation** of a device the member still controls (sold, replaced, retired) is a higher version
   signed by the AIK, as the merge author proposed. Expiry is the backstop, not the mechanism.

   A *lost or stolen* device is different. Every device unwraps the same account key and so holds the
   AIK. The thief can sign a higher version, or a rotation, as well as the member can. Revoking such a
   device must therefore end with new account keys and a pin reset signed by the member's recovery key
   (ADR-001 point 8, ADR-017 point 6).
   The procedure for replacing the keys, and for re-wrapping what was sealed to the old ones, is not in
   the spec; it is recorded for `spec/crypto.md` and the B6.9 review (finding R-16).
7. **Rules the edge enforces,** so that the bounds above do not depend on honest clients:
   - it rejects a bundle whose `expires` is further ahead than the configured lifetime;
   - it rejects a version more than 1,000 above the one it holds, so that nobody can jump the counter to
     its maximum and lock the account;
   - it keeps the version counter per pinned AIK and starts it again when the pin changes. So a version
     is only ever compared with another version under the same AIK;
   - on a rebuilt edge, "the version it holds" is the *floor*: the `keybundle_floor` that the owners'
     list gives for the account (ADR-001 point 7). For a live account the edge serves a bundle only if
     the current AIK signed it and its version is at least the floor. Otherwise it answers
     `451 4.7.0`. The rules above, the jump of at most 1,000 included, count from the floor until the
     edge holds a bundle.

   *What the floor is.* It belongs to the AIK at the head that the list names, because the counter
   starts again when the pin changes. It is the higher of two versions: that of the KeyBundle in the
   member's card, if that AIK signed it, and that in the newest receipt, if the receipt names this same
   head. If neither applies it is zero. The device list is checked against a hash in the KeyBundle
   (ADR-018), so the floor covers it too.

   *There is no second way past the floor.* The rule "or a device has published a bundle since the
   rebuild" is gone, because nothing in a KeyBundle says when it was made. A bundle that a device
   publishes after the rebuild has a higher version and passes by the floor alone.

## Alternatives

- **30 days.** Bounds a freeze more tightly, but a member on a five-week trip with a dead phone loses
  mail. The acknowledgement in point 3 gives most of the benefit without that cost.
- **One year or no expiry.** The best availability. A freeze then lasts until someone notices.
- **Expiry enforced by the vault-signed Directory instead.** That puts freshness in the hands of the one
  party the mechanism is meant to check.

## Consequences

- An account with no device online for 90 days stops receiving mail until a device returns or an owner
  key moves the address to another account. An administrator under a delegation cannot move it. The
  address is receive-only in its new account unless the account that is its `send_holder` signs a
  release (ADR-013 point 4). The operator guide and the client must say so.
- The acknowledgement adds one field to the receipt and one client check.
- A fixture is needed for each of: an expired bundle (`451`), a bundle within the refresh window, a
  version that the edge never acknowledges, a configuration with a lifetime under 60 days (refused), and
  a refresh at one third of a configured lifetime other than 90 days; and, on a rebuilt edge, a bundle
  below the floor (`451 4.7.0`), one at the floor (served), one above it (served), one more than 1,000
  above it (refused), and one at or above it that an earlier AIK signed (refused).

## Numbers to set

Starting values, judgment (ruling X-38). None goes into a wire type before it is set.

- *A jump of at most 1,000 in a version* (point 7): set by the most versions one account signs in the pilot
  between two contacts with the edge.
- *The range of 60 to 400 days* (point 1): set by how long members' devices stay offline in the pilot, for the
  lower end, and by how long an old key may stay in use, for the upper one.
- *24 hours before the warning on a version* (point 3): set by the longest ordinary time to an acknowledgement
  in the pilot.

## Open

- *The list itself.* The floor reaches the edge in the owners' rebuild list. Whether that list may name
  the key of every member awaits the CEO (WA-10), and so does the way it reaches the edge, a placed file
  (WB-09). *On a "yes"* the floor works as point 7 says. *On a
  "no"* an edge that loses its volume cannot be rebuilt for existing accounts, every member starts again
  with a new account, and the floor has no use.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-18 ("published since the rebuild" cannot be checked) | Answered here in point 7: only the floor remains (design A section 2 step 8, and section 5) |
| VA-20, VB-35 (the hold was longer than the 5 days of this record's Context) | Answered in design A section 5, VB-35: no hold by time is left. This record's figure is unchanged |
| VA-23 (numbers that are judgments and not marked so) | Answered here: listed under "Numbers to set" (ruling X-38) |
| WC-02, requests 1, 2 and 4 of design C, which cite points 2 and 6 | Put to the CEO (`resolutions.md`, list E), for `spec/crypto.md` and ADR-017: whether a reset replaces the reading keys, how long a device keeps the old ones, and how wrapped private keys return after a restore. Point 6 is left as it is |
| X-1 (a delegation cannot move an address) | Answered here, in the first Consequence |
| X-5 point 1 (a jump of at most 1,000) | Answered here in point 7 |
| X-16 point 2 (the version after a rebuild) | Replaced by design A; answered here in point 7 |
| X-29 point 14 (`install_id` in the KeyBundle) | Answered in ADR-003 point 2; the spec's field list is the change request's |

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B5.1 | "The edge persists the highest Directory version and the highest KeyBundle version per account. It rejects lower versions, and it rejects a Directory whose expiry is more than 7 days ahead." | For the KeyBundle: "The edge persists the highest KeyBundle version for each account under its pinned AIK, and rejects a lower one and one more than 1,000 above it. The counter starts again when the pin changes. On a rebuilt edge it starts at the floor that the owners' list gives." The words on the Directory belong to ADR-016 |

## History

- 2026-12-28: point 7 takes the KeyBundle floor from design A
  (`spec/review/second-review/redesign/A-edge-rebuild.md`, section 2 step 8 and the table of section 3).
- The designs name nothing else in this record. Design B says "No change from this design". Points 1 to
  6 are left as they were.

## Revisit trigger

Field data showing accounts expiring by accident; support for role or shared mailboxes with no device
that is regularly online.
