# ADR-018: Permission to send, and what the edge checks

- Status: Proposed. It writes down the CEO's "Identity" rules of 2026-12-28. The text here has not been
  accepted. Needs the B6.9 cryptographer review.
- Resolves: findings AF-05, R-01 (critical), R-11, R-23, AF-28. Related: ADR-003, ADR-006, ADR-011,
  ADR-013.
- Date: 2026-12-28

## Context

In the spec a client seals an outgoing message to the edge, and the vault relays it in a `Submit` frame
that names no account. Nothing tells the edge who is sending, so any member, or a compromised vault, can
send as anyone, signed by the organisation's DKIM key. The outbound limits sit on the vault, which cannot
see what they count. This is the one critical finding of step 0.

The CEO decided: explicit permission to send from each address, aliases included; the edge verifies the
device, the account, the envelope sender, the visible author, the recipients including blind copies, the
content and the submission identity before it applies the domain signature; a catch-all grants reception
only; outbound quotas are enforced at the edge; deduplication and per-recipient progress survive
restarts.

## Decision

1. **Every submission is signed by the sending device.** The device signs, with its key from the
   account's AIK-signed device list and under the label `inkfoldmail/v1/sig/submission`:
   `{account_uuid, device_id, submission_id, key_id, not_before, envelope_from, recipients, sha256(message)}`.
   `recipients` is every envelope recipient, blind copies included. The signed body and the message are
   then sealed to the edge's submission key (ADR-006).
2. **`Submit` names the account** so the edge knows which pin to check against. The name is a hint. The
   signature is the authority.
3. **What `edge-out` checks before it applies the DKIM signature,** all of them, in this order:
   1. the signature verifies under a device that is in the account's current device list, the list
      matches the pinned `device_list_hash`, and the device is not stopped;
   2. the account in the signed body is the account in the frame;
   3. `envelope_from` is an address this account has permission to send from (point 4);
   4. the message has exactly one visible author in `From`, it has permission to send, and a `Sender`
      header is absent or equal to it;
   5. the recipients the edge will deliver to are exactly the signed list, within the size limit;
   6. the message's hash is the signed hash;
   7. `submission_id` has not been seen (point 6), and `not_before` has passed.

   A failure is refused with a code that says which check failed, and written to the edge audit chain.
4. **Permission to send is explicit, per address.** An `address` grant (ADR-013) says whether its account
   may send from that address. Receiving does not imply sending. A catch-all grants reception only: to
   send from an address under a catch-all, that address needs its own grant. The signer rules are those
   of ADR-013. The owner-signed configuration may forbid members from giving themselves send permission
   on aliases they claim.
5. **Limits are enforced at the edge,** per authenticated account, with the install-wide cap also held
   there. The counters live on the edge's persistent volume. The vault keeps no outbound counter,
   because it cannot see recipients.
6. **Durable outbound state.** `edge-out` writes to its encrypted spool, before acting on them: the ids
   of submissions it has accepted, kept for the life of their submission key; and, for each submission,
   the outcome for each recipient. After a restart it resumes from that record and does not send again
   to a recipient already served.
7. **A stopped device cannot send.** The vault may deny a device at once, with no signature (ADR-003).
   It relays the stop to the edge, which then refuses that device's submissions.
8. **When the edge cannot establish current authority,** for example its routing snapshot has expired
   (ADR-016), it sends nothing and answers the vault with a deferral. The submission stays queued on the
   vault.
9. **Nobody sends as a member but that member's device.** No admin or owner signature is accepted for a
   submission. Notices the system itself originates (a failure notice, the operator alert) use a fixed
   template and are signed as the install, never as a member.

## Alternatives

- **The account's AIK signs,** not a device key. One less list for the edge to hold, but the edge could
  not tell devices apart or stop one.
- **The vault vouches for the sender.** That is the flaw.
- **Limits on the vault, with the client declaring the recipient count.** The declared number cannot be
  checked.

## Consequences

- The edge holds each account's device list, relayed with the KeyBundle and checked against its hash.
- The sender's device must be online to sign. A scheduled message is signed when it is submitted.
- The outcome for each recipient is returned sealed to the sender's account, so the vault still does not
  see recipients (ADR-006).
- The spec text changes through `scr/004` (the `Submit` frame) and `scr/005` (outbound).
- Demonstration 3 of the CEO's five tests this: with two accounts and a catch-all, a receive-only alias,
  a revoked device and an administrator all fail to send as another member. Demonstration 5 tests point
  6: a restart during partial outbound delivery keeps the recorded successes.

## Revisit trigger

The cryptographer's review; a need for shared or role mailboxes that several members send from.
