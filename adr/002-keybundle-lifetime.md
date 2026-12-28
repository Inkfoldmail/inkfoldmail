# ADR-002: KeyBundle lifetime

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-2. Related: ADR-001.
- Date: 2026-12-28. Amended the same day after the independent review (R-16). Revised the same day for the CEO's architecture decision. Amended
  on 2026-12-28 after the second review: RT-01, RC-01, SG-13, FX-01.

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
   - it keeps the version counter per pinned AIK and starts it again when the pin changes.

## Alternatives

- **30 days.** Bounds a freeze more tightly, but a member on a five-week trip with a dead phone loses
  mail. The acknowledgement in point 3 gives most of the benefit without that cost.
- **One year or no expiry.** The best availability. A freeze then lasts until someone notices.
- **Expiry enforced by the vault-signed Directory instead.** That puts freshness in the hands of the one
  party the mechanism is meant to check.

## Consequences

- An account with no device online for 90 days stops receiving mail until a device returns or an owner
  key moves the address to another account. An administrator under a delegation cannot move it. The
  address is receive-only in its new account unless the account that last had permission to send from it
  signs a release (ADR-013 point 4). The operator guide and the client must say so.
- The acknowledgement adds one field to the receipt and one client check.
- A fixture is needed for each of: an expired bundle (`451`), a bundle within the refresh window, a
  version that the edge never acknowledges, a configuration with a lifetime under 60 days (refused), and
  a refresh at one third of a configured lifetime other than 90 days.

## Revisit trigger

Field data showing accounts expiring by accident; support for role or shared mailboxes with no device
that is regularly online.
