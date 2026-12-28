# ADR-002: KeyBundle lifetime

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-2. Related: ADR-001.
- Date: 2026-12-28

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

1. **Lifetime: 90 days** from signing. An install may set it between 30 and 400 days in the signed
   configuration.
2. **Refresh.** A client re-signs the bundle, with the version increased and the keys unchanged, whenever
   it is online and the bundle is more than 30 days old. A phone that is online once in two months keeps
   its account alive.
3. **Acknowledgement.** The edge reports the version it holds in the `PinReceipt` of ADR-001. A client
   that published version *n* and still sees an older version acknowledged after 24 hours warns the user
   that a key update has not reached the edge. This turns a silent freeze into a visible one, without
   shortening the lifetime.
4. **Warnings.** At 14 and at 3 days before expiry the vault notifies the member's devices and shows the
   account as "keys expiring" to admins. It can do this because `expires` is public.
5. **At expiry:** `451 4.7.0` for that recipient at `RCPT`, plus a vault alert, as INV-6 and INV-16
   require. Never plaintext, never a fallback to an older bundle.
6. **Revocation** is a higher version signed by the AIK, as the merge author proposed. Expiry is the
   backstop, not the mechanism.

## Alternatives

- **30 days.** Bounds a freeze more tightly, but a member on a five-week trip with a dead phone loses
  mail. The acknowledgement in point 3 gives most of the benefit without that cost.
- **One year or no expiry.** The best availability. A freeze then lasts until someone notices.
- **Expiry enforced by the vault-signed Directory instead.** That puts freshness in the hands of the one
  party the mechanism is meant to check.

## Consequences

- An account with no device online for 90 days stops receiving mail until a device returns or an admin
  reassigns the address. The operator guide and the client must say so.
- The acknowledgement adds one field to the receipt and one client check.
- A fixture is needed for each of: an expired bundle (`451`), a bundle within the refresh window, and a
  version that the edge never acknowledges.

## Revisit trigger

Field data showing accounts expiring by accident; support for role or shared mailboxes with no device
that is regularly online.
