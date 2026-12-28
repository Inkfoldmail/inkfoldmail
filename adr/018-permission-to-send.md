# ADR-018: Permission to send, and what the edge checks

- Status: Proposed. It writes down the CEO's "Identity" rules of 2026-12-28. The text here has not been
  accepted. Needs the B6.9 cryptographer review.
- Resolves: findings AF-05, R-01 (critical), R-11, R-23, AF-28. Related: ADR-003, ADR-006, ADR-011,
  ADR-013.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review (RT-01, RT-06, RT-13, RT-15, RC-01, RC-14,
  SG-01, SG-02, SG-07, SG-08, SG-09, SG-10, SG-15, SG-16, SG-17, SG-18, ST-01, ST-10, ST-11, ST-18, RS-09,
  RS-10).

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
   `recipients` is every envelope recipient, blind copies included. `key_id` is the SHA-256 of the
   submission public key. The signature follows the rule of ADR-003 point 2, so it covers `install_id` as
   well. The signed body and the message are then sealed to the edge's submission key (ADR-006).
2. **`Submit` names the account** so the edge knows which pin to check against. The name is a hint. The
   signature is the authority.
3. **What `edge-out` checks on every submission, before it applies the DKIM signature or hands the message
   to the inbound sealing path for a local recipient,** all of them, in this order:
   1. the signature verifies under a device that is in the account's current device list, the list
      matches the pinned `device_list_hash`, the device is not stopped, and the account is not suspended
      (point 7);
   2. the account in the signed body is the account in the frame;
   3. `envelope_from` is an address this account has permission to send from (point 4);
   4. the message has exactly one `From` field with exactly one address, that address has permission to
      send, and a `Sender` header is absent or equal to it;
   5. the recipients the edge will deliver to are exactly the signed list, within the limit of 100
      recipients (B5.4), and the message carries no `Bcc` field;
   6. the message's hash is the signed hash, and the signed `key_id` is the key that opened the blob;
   7. `submission_id` is new, or is answered from the record (point 6), and `not_before` has passed.

   A failure is refused with a code that says which check failed, and written to the edge audit chain. The
   chain takes a limited number of refusal entries per account per hour. Further refusals in that hour are
   counted in one entry.
4. **Permission to send is explicit, per address.** An `address` grant (ADR-013) says whether its account
   may send from that address, in its field `may_send`. An `account` grant says the same for the account's
   first address. Receiving does not imply sending. A catch-all grants reception only: to send from an
   address under a catch-all, that address needs its own grant. The permission check uses the address after
   the `+tag` is stripped.
   - *Who may set `may_send` to true:* an owner key; or the holder's AIK, only for an alias it claimed
     itself, only where the owner-signed configuration allows it, and never for an address resolved
     through a catch-all. When the configuration is silent, it is not allowed.
   - *Who may set it to false:* the holder's AIK or an owner key.
   - *A moved address.* A grant that gives an address to an account other than the last one that held it
     carries `may_send` false. The edge refuses it otherwise. In V1 the edge accepts `may_send` true on an
     address whose last holder was another account only if that last holder's AIK also signed the grant.
     That signature is the holder's release. Without it the address stays receive-only in its new account
     (CTO decision H32).

   The other signer rules are those of ADR-013 point 4.
5. **Limits are enforced at the edge,** per authenticated account, with the install-wide cap also held
   there. The counters live on the edge's persistent volume. The vault keeps no outbound counter,
   because it cannot see recipients. After a rebuild of the edge the counters start at the daily cap, not at
   zero, until the next day.

   Two more limits bound what `edge-out` stores. A submission over the *outbound message size* is refused,
   like a failed check of point 3. When the *outbound queue depth* is reached, the edge answers the vault
   with a deferral, as in point 8, and the submission stays queued on the vault.
6. **Durable outbound state.** `edge-out` writes and syncs the id of each submission it accepts before it
   sends anything, and each recipient's outcome as soon as the remote server gives it and before the next
   recipient. After a restart it resumes from that record and does not send again to a recipient whose
   success is recorded. A crash between the remote server's answer and the sync can send to that one
   recipient again.
   - *A repeated `Submit`.* A `Submit` for a recorded id is not a failure. The edge sends nothing and
     answers with the recorded `OutStatus`, or with "in progress". It repeats `OutStatus` until the vault
     acknowledges it. It keeps the outcomes as long as the id: for the life of the submission key (ADR-006
     point 8).
   - *What encrypts the record.* It holds addresses, so it is encrypted under a key in the TPM-sealed key
     file (ADR-015). After a TPM loss it cannot be read. The edge then reports those submissions to the
     vault as "outcome unknown", and nothing is sent again without the sender asking.
   - *If the record is lost and the key file is not,* the edge destroys every submission key and issues a
     new one (ADR-006 point 7).
   - *Primary mail.* Whether and how this record is also kept in the second store of ADR-019 point 9 is
     open, and is settled before primary mail.
7. **A stopped device cannot send, and neither can a suspended account.** The vault may deny a device at
   once, with no signature (ADR-003). The stop travels to the edge in its own frame at once and in every
   snapshot, and the edge acknowledges it. The edge then refuses that device's submissions, and ends those
   of its submissions still queued on the edge. The edge clears a device stop only when an AIK-signed
   device list of a higher version lists the device as active, never on the vault's word.

   While an account is suspended the edge refuses all its submissions. Lifting the suspension restores the
   same state. A suspension does not change where the account's incoming mail goes (ADR-017 point 8, CTO
   decision H33).
8. **When the edge does not have current authority for the account,** as ADR-016 point 10 defines it, it
   sends no submission and answers the vault with a deferral. The submission stays queued on the vault.
   The operator notice of ADR-016 point 5 is not a submission and still goes out.
9. **Nobody sends as a member but that member's device.** No admin or owner signature is accepted for a
   submission. "Sending as another member" means sending from an address whose holder is another account,
   or whose last holder was another account that has not signed a release (point 4).

   Notices the system itself originates (a failure notice, the operator alert) use a fixed template and are
   signed as the install, never as a member. They are the only mail `edge-out` DKIM-signs without the seven
   checks. Their From is `mailer-daemon@<domain>`, and no grant can give that address `may_send`. The
   template is fixed in `spec/`. Failure notices are limited per return path (ADR-019 point 8). One notice
   goes out with no signature: the operator notice sent when key unsealing fails (ADR-016 point 5).

### Numbers still to set

| Limit | When it is hit | The measurement that sets it |
|---|---|---|
| Outbound message size (point 5) | The submission is refused | Sizes of the messages members send in the pilot |
| Outbound queue depth (point 5) | Deferral; the submission stays queued on the vault | The queue's depth in a test with slow and unreachable remote servers |
| Refusal entries per account per hour (point 3) | Further refusals are counted in one entry | Refused submissions per account per hour in the pilot, and the growth of the edge audit chain |
| Failure notices per return path (point 9) | As ADR-019 point 8 says | Notices per return path in the pilot, and in a test with a forged return path |

ADR-019 lists the same four.

## Alternatives

- **The account's AIK signs,** not a device key. One less list for the edge to hold, but the edge could
  not tell devices apart or stop one.
- **The vault vouches for the sender.** That is the flaw.
- **Limits on the vault, with the client declaring the recipient count.** The declared number cannot be
  checked.
- **Letting an owner key allow sending from a moved address** (CTO decision H32). Rejected. In the
  two-account pilot the administrator is the owner, so that would let the administrator send as the other
  member, which demonstration 3 forbids. This is a two-way door: it can be relaxed later without changing
  a format.

## Consequences

- The edge holds each account's device list, relayed with the KeyBundle and checked against its hash.
- The sender's device must be online to sign. A scheduled message is signed when it is submitted.
- The outcome for each recipient is returned sealed to the sender's account, so the vault still does not
  see recipients (ADR-006).
- **A false submission key is noticed at the edge, not prevented.** An owner key together with control of
  the vault can list a seal key of its own (ADR-014 point 8). It can then serve a false submission key and
  read the outgoing mail that a member's device seals to it. Because `key_id` is the hash of the key and
  check 6 compares it with the key that opened the blob, such a message cannot be passed on to the real
  edge unnoticed.
- The spec text changes through `scr/004` (the `Submit` frame, the stop frame, and the vault's
  acknowledgement of `OutStatus`) and `scr/005` (outbound).
- Demonstration 3 of the CEO's five tests this. It is run with two accounts and: a receive-only alias; a
  catch-all; a revoked device; an administrator who holds the widest delegation; and an owner key that
  attempts to move an address and then send from it. All of them fail to send as another member, as point 9
  defines it. Demonstration 5 tests point 6: a restart during partial outbound delivery keeps the recorded
  successes.
- Tests, each refused, for an outside recipient and for a local one: a submission from a receive-only
  alias; from an address under a catch-all with no grant of its own; from a moved address with no release;
  from a stopped device; from a suspended account; a message with two `From` fields, with two addresses in
  `From`, or with a `Bcc` field; a signed `key_id` that is not the key that opened the blob. Grants that are
  refused: a move with `may_send` true; `may_send` true signed by the holder's AIK when the configuration is
  silent, on an alias it did not claim, or on an address under a catch-all; any grant of `may_send` for
  `mailer-daemon`.
- More tests: `name+tag@` may send when `name@` may; a snapshot that omits a device stop does not clear it,
  and a higher AIK-signed list does; a stop ends that device's queued submissions; a lost `OutStatus` is
  answered from the record and nobody gets a second copy; a kill at each step of point 6 repeats at most
  the one recipient whose outcome was not yet synced; after a TPM loss an accepted submission is reported
  as "outcome unknown" and is not sent; after a rebuild the counters start at the daily cap; a flood of
  refused submissions leaves a bounded number of audit entries.

## Revisit trigger

The cryptographer's review; a need for shared or role mailboxes that several members send from.
