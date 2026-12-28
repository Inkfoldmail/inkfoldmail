# ADR-018: Permission to send, and what the edge checks

- Status: Proposed. It writes down the CEO's "Identity" rules of 2026-12-28. The text here has not been
  accepted. Needs the B6.9 cryptographer review.
- Resolves: findings AF-05, R-01 (critical), R-11, R-23, AF-28. Related: ADR-003, ADR-006, ADR-011,
  ADR-013.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review (RT-01, RT-06, RT-13, RT-15, RC-01, RC-14,
  SG-01, SG-02, SG-07, SG-08, SG-09, SG-10, SG-15, SG-16, SG-17, SG-18, ST-01, ST-10, ST-11, ST-18, RS-09,
  RS-10), and after the fixes (FX-01, FX-02, FX-03, FX-04, FX-15, FX-22, FX-30, FX-33, FX-34, FX-35, FX-38,
  FX-42, FX-44, FX-48, FX-49, FX-52, FX-55, FX-60), and after the review of the fixes (VB-02).

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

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
   account's AIK-signed device list and under the label `inkfoldmail/v1/sig/submission`: `{account_uuid,
   device_id, submission_id, key_id, not_before, envelope_from, recipients, sha256(message)}`.
   `recipients` is every envelope recipient, blind copies included. `key_id` is the SHA-256 of the
   submission public key. The signature follows the rule of ADR-003 point 2, so it covers `install_id` as
   well. The signed body and the message are then sealed to the edge's submission key (ADR-006).
2. **`Submit` names the account** so the edge knows which pin to check against. The name is a hint. The
   signature is the authority.
3. **What `edge-out` checks on every submission, before it applies the DKIM signature or hands the message
   to the inbound sealing path for a local recipient.** A repeated `Submit` comes first: if the edge
   already holds its id, it answers from the record before any other check and sends nothing (point 6). So
   a message that went out before its device was stopped still shows as sent. For every other submission
   it makes all of these checks, in this order:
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
   7. the `submission_id` in the signed body is new, and `not_before` has passed.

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
     through a catch-all. When the configuration is silent, it is not allowed. An admin under a delegation
     may set it only in an `account` grant, and only for a first address that has no holder record and
     never had one. Such an address was never another member's.
   - *Who may set it to false:* the holder's AIK or an owner key.
   - *A moved address.* A grant that gives an address to an account other than the last one that held it
     carries `may_send` false. The edge refuses it otherwise, with two exceptions: a grant that moves an
     address back to its `send_holder` may carry `may_send` true, and so may a grant that carries the
     release. To send from a moved address, any other
     account needs a release from the account that is `send_holder`. Without it the address stays
     receive-only in its new account (CTO decision H32).
   - *How the edge knows whose release it needs.* Each holder record on the edge has a field `send_holder`:
     the account that holds the say over sending from the address. It is the first account the address was
     given to, whether or not that account may send. It changes only when the edge accepts a grant that
     carries a release, and it then becomes that grant's account. Moving the address, changing `may_send`,
     killing it and reviving it leave it as it is. The edge accepts `may_send` true for an account only if
     that account is `send_holder`, or the grant carries a release from the account that is `send_holder`.
     So a second owner-signed grant after a move is refused, an alias that one member held receive-only
     cannot be sent from by the next holder without the first one's release, and an address that moves away
     and back can send again with nobody else's signature.
   - *The release* is `{label, install_id, addr_commit, from_account, to_account, serial}` under
     `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s pin chain as
     the edge holds it. `serial` is the serial of the grant the release travels in, so one release serves
     one grant.
   - *Before a release is signed* the client asks for the password, and the vault relays a release only on a
     connection that has completed a password login. The member's other devices warn at once.
   - *When nobody can sign the release* (CTO decision H42). The account that is `send_holder` may have lost
     every device and the recovery words, or its member may have left and will not sign. The address can
     then still be given to another account to receive mail. It can never send again in V1. The onboarding
     text and the operator guide say so. They also say that an address meant to pass from one person to
     another is handed over with a release while the earlier holder can still sign.

   The other signer rules are those of ADR-013 point 4.
5. **Limits are enforced at the edge,** per authenticated account, with the install-wide cap also held
   there. The counters live on the edge's persistent volume. The vault keeps no outbound counter,
   because it cannot see recipients. After a rebuild of the edge the counters start at the daily cap, not at
   zero, until the next day.

   Two more limits bound what `edge-out` stores (ruling X-26 point 3 of the second review). A submission
   over the *outbound message size* is refused, like a failed check of point 3. When the *outbound queue
   depth* is reached, the edge answers the vault with a deferral, as in point 8, and the submission stays
   queued on the vault.
6. **Durable outbound state.** `edge-out` writes and syncs the id of each submission it accepts before it
   sends anything, and each recipient's outcome as soon as the remote server gives it and before the next
   recipient. After a restart it resumes from that record and does not send again to a recipient whose
   success is recorded. A crash between the remote server's answer and the sync can send to that one
   recipient again.
   - *A repeated `Submit`.* A `Submit` for a recorded id is not a failure. Before any other check, the
     edge answers with the recorded `OutStatus`, or with "in progress". It sends nothing. It repeats
     `OutStatus` until the vault acknowledges it. It keeps an accepted id and its outcomes for the
     life of the submission key. It also keeps them until the vault has acknowledged the final
     outcome, even after the submission key is destroyed (ADR-006 point 8).
   - *When the vault has no outcome.* The vault applies `key-expired` only to a submission it has
     never put in a `Submit`. For one it has relayed, `key-expired`, or no answer, means "outcome
     unknown", in ordinary running as well as when a seal epoch ends (ADR-006 point 4). Such a
     message may or may not have gone out, and sending it again can duplicate it.
   - *What encrypts the record.* It holds addresses, so it is encrypted under a key in the TPM-sealed key
     file (ADR-015). After a TPM loss it cannot be read, and the edge reports nothing about those
     submissions. The seal epoch ends, and the vault marks as "outcome unknown" every submission
     that it had relayed and for which it holds no final outcome. It sends none of them again, and
     the sender chooses. A submission that the vault has never put in a `Submit` fails with
     `key-expired`, and its client seals it again to the new key (ADR-006 point 4).
   - *If the record is lost and the key file is not,* the edge destroys every submission key, issues a new
     one and reports to the vault that it has lost the record. The vault then marks the submissions as it
     does when an epoch ends (ADR-006 point 7).
   - *After a vault restore* the edge sends the vault the outcome of every submission id it holds, with the
     other state it sends back (ADR-007 point 8). Only a restored submission that the edge does not know is
     marked `failed` with the reason `restored` (ADR-006 point 9).
   - *Primary mail.* Whether and how this record is also kept in the second store of ADR-019 point 9 is
     open, and is settled before primary mail.
7. **A stopped device cannot send, and neither can a suspended account.** The vault may deny a device at
   once, with no signature (ADR-003). The stop travels to the edge in its own frame at once and in every
   snapshot, and the edge acknowledges it. The edge then refuses that device's submissions, and ends those
   of its submissions still queued on the edge. The edge clears a device stop only when an AIK-signed
   device list of a higher version lists the device as active, never on the vault's word.

   *What a device stop holds against.* Every device of an account holds the account's AIK. A stop therefore
   holds against a device that is lost, locked or honest. It holds against any device while the vault is
   honest, because the vault relays no device list from a device it has revoked. A device whose keys were
   copied, working with a compromised vault, can sign a device list that lists itself or a new device as
   active, and the edge accepts it. It can also sign a rotation. Only a reset ends that: the recovery
   signing key comes from the words, which no device holds, and after a reset the edge refuses the old
   AIK's bundles and device lists (ADR-001 point 8).

   *Revoking a device as stolen* (CTO decision H43). The client asks for the recovery words and makes a
   reset in the same step. A member who has no words is told that the revocation then depends on the vault
   being honest, and that the sure remedy is a new account.

   *A suspended account.* While an account is suspended the edge refuses its new submissions. Those still
   queued on the edge are held, neither sent nor failed, and go out when the suspension is lifted. If the
   outbound queue's ordinary time limit runs out first, they fail as any queued message does. A suspension
   travels as a device stop does: in its own frame at once, and in every snapshot. It ends only by an
   explicit lift, and a snapshot that omits it does not lift it. It is not signed: the vault's word sets
   one and lifts one. After a vault restore ADR-007 point 8 applies. Lifting a suspension restores the same
   state. A suspension does not change where the account's incoming mail goes (ADR-017 point 8, CTO decision
   H33).
8. **When the edge does not have authority for the account,** as ADR-016 point 10 defines it, it
   sends no submission and answers the vault with a deferral. The submission stays queued on the vault.
   The operator notice of ADR-016 point 5 is not a submission and still goes out.
9. **Nobody sends as a member but that member's device.** No admin or owner signature is accepted for a
   submission. "Sending as another member" means sending from an address whose holder is another account,
   or whose `send_holder` is another account (point 4). A release makes the new account the `send_holder`.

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
| Failure notices per return path (point 9) | Further notices to that return path wait, and none is dropped (ADR-019 point 8) | Notices per return path in the pilot, and in a test with a forged return path |

ADR-019 lists the same four.

## Alternatives

- **The account's AIK signs,** not a device key. One less list for the edge to hold, but the edge could
  not tell devices apart or stop one.
- **The vault vouches for the sender.** That is the flaw.
- **Limits on the vault, with the client declaring the recipient count.** The declared number cannot be
  checked.
- **Letting an owner key allow sending from a moved address** (CTO decision H32). Rejected. In the
  two-account pilot the administrator is the owner, so that would let the administrator send as the other
  member, which demonstration 3 forbids. Relaxing the rule later removes a check and no field, so it is a
  two-way door.
- **A release that takes effect after a delay unless the earlier holder objects** (CTO decision H42).
  Rejected for V1. It would cover the member who lost everything, but it would let an owner key send as a
  member who is away for the length of the delay. This is a two-way door. Revisit before primary mail, or
  before the first install that is not one household.
- **A signing key for each device, certified by a key that no device holds** (CTO decision H43). Rejected
  for V1. It would let one device be cut off without the words, but it changes the identity design while it
  is being frozen. Revisit after V1.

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
- **Residuals of the rule on moved addresses.** The rule binds an owner key, a delegation and the
  vault, and demonstration 3 tests those.
  - Whoever has root on the edge host can use the domain signing key directly and send as any address. No
    rule inside the edge software prevents that. It is the live edge compromise that the spec already
    lists among the risks it accepts.
  - After a rebuild `send_holder` comes from the owner-signed list (ADR-013 point 9). An owner who alters
    the signing tool and forces a rebuild of the edge can write a false one. That takes control of the edge
    host as well as an owner key.
  - An address that was made, or moved, after the owner's last list is not vouched for by it. If the edge is
    rebuilt before the next list, an owner key working with a compromised vault can withhold the earlier
    grant and so rewrite `send_holder`. The daily list bounds this.
  - An install that is founded again is a new install with an empty store. Nothing carries `send_holder`
    over, and the owner assigns every address anew. That is the power the owner of a domain always has. At
    the re-anchor the client shows the member which addresses the account holds in the new install, and
    which it held before and no longer holds.
  - A release is signed with the AIK, which every device of the account holds. An unlocked device in the
    wrong hands, together with an owner key, can release and move that member's address, and a later reset
    does not undo it. The password login and the warning of point 4 limit this.
- The spec text changes through `scr/004` (the `Submit` frame, the stop frame, and the vault's
  acknowledgement of `OutStatus`) and `scr/005` (outbound).
- Demonstration 3 of the CEO's five tests this. It is run with two accounts and: a receive-only alias; a
  catch-all; a revoked device; an administrator who holds the widest delegation; and an owner key that
  attempts to move an address and then send from it, with a second owner-signed grant that sets
  `may_send` to true. The owner key also tries this with an alias that the other member held receive-only.
  All of them fail to send as another member, as point 9 defines it. The
  revoked-device case is run three ways: an honest vault refuses the revoked device; the edge refuses a
  submission from a stopped device that a vault relays; and after a reset the edge refuses a device list
  and a submission signed under the old AIK, even when the vault relays them. Demonstration 5 tests point
  6: a restart during partial outbound delivery keeps the recorded successes.
- Tests, each refused, for an outside recipient and for a local one: a submission from a receive-only
  alias; from an address under a catch-all with no grant of its own; from a moved address with no
  release; from a stopped device; from a suspended account; a message with two `From` fields, with two
  addresses in `From`, or with a `Bcc` field; a signed `key_id` that is not the key that opened the blob.
  Grants that are refused: a move with `may_send` true to an account that is not `send_holder`;
  `may_send` true for an account that is not `send_holder`, with no release, with a release for another
  serial or account, or with one signed by another key; `may_send` true for the next holder of an alias
  that one member held receive-only, with no release from that member; `may_send` true under a delegation
  for an address that has or had a holder; `may_send` true signed by the holder's AIK when the
  configuration is silent, on an alias it did not claim, or on an address under a catch-all; any grant of
  `may_send` for `mailer-daemon`. The vault refuses to relay a release sent on a connection with no
  password login.
- More tests: `name+tag@` may send when `name@` may; a snapshot that omits a device stop does not clear
  it, and a higher AIK-signed list does; a stop ends that device's queued submissions; a suspension holds
  the account's queued submissions, a snapshot that omits it does not lift it, and an explicit lift sends
  them; an address moved away and back sends again with no release; an account created under a delegation
  sends from a first address that never had a holder; a repeated `Submit` from a device stopped after the
  message went out is answered as sent; a lost `OutStatus` is answered from the record and nobody gets a
  second copy; a final outcome that the vault has not acknowledged is still held, and is repeated,
  after a 14-day outage in which the submission key was destroyed; a relayed submission that gets
  `key-expired`, or no answer, is "outcome unknown" and is not offered as safe to send again; a kill
  at each step of point 6 repeats at most the one recipient whose outcome was not yet synced; after
  a TPM loss the vault marks a submission it had relayed as "outcome unknown" and does not send it,
  and one it had never put in a `Submit` fails with `key-expired`; after a vault restore a message
  that went out after the backup shows the outcome the edge holds; after a rebuild the counters
  start at the daily cap; a flood of refused submissions leaves a bounded number of audit entries.

## Revisit trigger

The cryptographer's review; a need for shared or role mailboxes that several members send from.
