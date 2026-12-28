# ADR-018: Permission to send, and what the edge checks

- Status: Proposed. It writes down the CEO's "Identity" rules of 2026-12-28. The text here has not been
  accepted. Needs the B6.9 cryptographer review.
- Resolves: findings AF-05, R-01 (critical), R-11, R-23, AF-28. Related: ADR-003, ADR-006, ADR-011,
  ADR-013.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review (RT-01, RT-06, RT-13, RT-15, RC-01, RC-14,
  SG-01, SG-02, SG-07, SG-08, SG-09, SG-10, SG-15, SG-16, SG-17, SG-18, ST-01, ST-10, ST-11, ST-18, RS-09,
  RS-10), and after the fixes (FX-01, FX-02, FX-03, FX-04, FX-15, FX-22, FX-30, FX-33, FX-34, FX-35, FX-38,
  FX-42, FX-44, FX-48, FX-49, FX-52, FX-55, FX-60), and after the review of the fixes (VB-02), and
  by rulings X-33 to X-35, X-37, X-39, X-42 and X-48.
  Rewritten on 2026-12-28 from the redesigns (see "History"). "Design A", "design B" and "design C" are
  `A-edge-rebuild.md`, `B-owner-material.md` and `C-restricted-vault.md` in
  `spec/review/second-review/redesign/`. Parts marked **[CEO decides]** are kept or cut from V1 by the
  CEO, as the tables in section 1 of designs A and B say.

> **Open in this record (2026-12-28).** Do not build on these parts before they are settled:
>
> - *Point 3, check 4:* settled by ruling X-33. It tests the permission of the account that signs.
> - *Point 3 and point 6:* which id a repeated `Submit` is known by, and whether the id in the frame must
>   be the signed one (VA-24, VB-34).
> - *Point 4:* a release takes effect at once and a later reset does not undo it (VA-11); the first holder
>   keeps the say over sending for good (VA-13); which `send_holder` an owner's choice at a rebuild writes
>   (design A, section 9, open point 9).
> - *Point 6:* "outcome unknown" is not a state in the schema (VB-14, first part), how a lost record is noticed (VB-21),
>   and which process holds its key (VB-22).
> - *Point 7:* a reset with no vault in reach is not settled (design A, section 9), and how long a device
>   may hold the recovery key or the new words is open (VA-19).
> - *Point 9 and the residuals* rest on WA-10, which awaits the CEO.
> - *What points 4, 7 and 8 say about a rebuilt edge* rests on the owners' list, so on WA-10, and on WB-09, since the
>   list is a placed file. *What points 6, 7 and 8 say about a restored vault or a lift* rests on WB-09 and WC-11.
>   All three await the CEO.
>
> The rest of the rules for normal running stand.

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
   device_id, submission_id, key_id, hold_until, envelope_from, recipients, sha256(message)}`.
   `hold_until` is the hold time (ADR-006 point 2). `recipients` is every envelope recipient, blind copies included. `key_id` is the SHA-256 of the
   submission public key. The signature follows the rule of ADR-003 point 2, so it covers `install_id` as
   well. The signed body and the message are then sealed to the edge's submission key (ADR-006).
2. **`Submit` names the account** so the edge knows which pin to check against. The name is a hint. The
   signature is the authority.
3. **What `edge-out` checks on every submission, before it applies the DKIM signature or hands the message
   to the inbound sealing path for a local recipient.** A repeated `Submit` comes first: if the edge
   already holds its id, it answers from the record before any other check and sends nothing (point 6). So
   a message that went out before its device was stopped still shows as sent. For every other submission
   of an account it has authority for (point 8) it makes all of these checks, in this order:
   1. the signature verifies under a device that is in the account's current device list, the list
      matches the pinned `device_list_hash`, the device is not stopped, and the account is not suspended
      (point 7);
   2. the account in the signed body is the account in the frame;
   3. `envelope_from` is an address this account has permission to send from (point 4);
   4. the message has exactly one `From` field with exactly one address, this account has permission
      to send from that address (point 4), and a `Sender` header is absent or equal to it;
   5. the recipients the edge will deliver to are exactly the signed list, within the limit of 100
      recipients (B5.4), and the message carries no `Bcc` field;
   6. the message's hash is the signed hash, and the signed `key_id` is the key that opened the blob;
   7. the `submission_id` in the signed body is new, and `hold_until` has passed.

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
     through a catch-all. When the configuration is silent, it is not allowed. The edge reads "an alias it
     claimed itself" from two fields of the address entry: `kind` is `alias`, and `assigned_by` is
     `holder` (design A, section 6). A move by an owner sets `assigned_by` to `owner`, and so does an
     owner's choice between claims at a rebuild. The member can then no longer set it alone.
     **[CEO decides]** An admin under a delegation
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
     The address entry in the owners' list carries `send_holder`, so a rebuild of the edge keeps it. An
     address of an *ended* account can be moved, and is receive-only for good, since nobody can sign for
     that account (design A, section 3, "The account end").
   - *The release* is `{label, install_id, addr_commit, from_account, to_account, serial, seal_epoch}`
     under `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s live pin
     chain as the edge holds it. `serial` is the serial of the grant the release travels in, so one release
     serves one grant. The edge refuses a release that names an epoch older than its rebuild epoch or newer
     than its current one, so an unused release from before a loss fits no new grant (design A, section 3,
     event 12). The encoding of the epoch field is for the contracts (design A, section 9, open point 7).
   - *Before a release is signed* the client asks for the password, and the vault relays a release only on a
     connection that has completed a password login. A compromised vault can skip that check (ruling X-29
     point 12). The member's other devices warn at the next receipt check, within a day (ADR-001 point
     4). The receipt lists every address whose holder or `send_holder` is the asking account, with
     `send_holder` in the entry, so a release shows as a release (design A, section 5, VA-11).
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
   - *The vault keeps the id* of each submission it has put in a `Submit`, also after the member deletes
     the submission. It needs it to notice a rollback (design C, section 3.5, rule 8). No id is removed for
     now.
   - *While the edge is HOLDING* (ADR-016 point 8) it goes on trying the submissions it had accepted, keeps
     every id and outcome, and repeats them after the lift. A vault that is CHECKING or RESTRICTED
     acknowledges no outcome, so the edge forgets none.
   - *After a vault restore or rollback* no submission from the restored queue is sent again. At the lift
     every one with no final outcome becomes "outcome unknown", in state `held`, `queued` or `sending`, and
     whether or not the edge knows its id. That the edge does not know an id proves nothing, and no rule
     uses it. A final `OutStatus` that the edge repeats later replaces "outcome unknown". An id on the
     edge's list that the vault lacks is stored in the account's database, as "outcome unknown" until its
     outcome comes. The cost: a message that was only held also shows as unknown. The rule above for a
     submission "never put in a `Submit`" does not apply to a restored queue. If the restriction turns out
     to be one in which nothing was lost, the queue goes on under the ordinary rules (design C, section
     3.6).
   - *The states of a submission* (ruling X-42: marking of what the records already say). The vault sets every
     one. The records do not say at which moment `queued` becomes `sending`.

     | State | When | The sealed message | What the client shows or offers |
     |---|---|---|---|
     | `held` | The hold time has not come | Kept | The member can cancel |
     | `queued`, `sending` | On its way. A deferral by the edge leaves it `queued` (point 8) | Kept | That it is on its way |
     | `held` or `queued`, while the account is suspended | Point 7 gives the edge's side only. What the vault does with it is not in force anywhere: below | Not stated | Not stated |
     | "outcome unknown" | Relayed, with `key-expired` or no answer; or marked when a seal epoch ends, when the edge has lost its record, or at a lift. A final `OutStatus` replaces it | Not settled, nor its place in the schema (VB-14, first part: the CEO's) | That it may or may not have gone out. The sender chooses whether to send again |
     | `delivered` | The edge reports the final outcome | Emptied (ADR-006 point 6) | The outcome |
     | `failed`, a check | The edge refused it under point 3 | Emptied | The code, which names the check |
     | `failed`, in delivery | A remote server refused it for good, or the queue's time limit ran out | Emptied | The outcome for each recipient, so that the sender can choose |
     | `failed`, `key-expired` | Its key is gone, and the vault never put it in a `Submit` | Emptied | The client offers to send it again, sealed to the new key from its own copy |
     | `canceled` | The member cancelled it before it was relayed | Emptied | That it was cancelled |

     *Not in force: two sentences.* Working reading (X-42); needs the CEO's yes through SCR-005. "The vault holds
     the submissions of a suspended account and relays none." "The edge goes on trying a submission it has accepted
     while it has no authority." The designs say the second only for an edge that is HOLDING (above). A stop and a
     suspension go on applying as point 7 says.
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
   active, and the edge accepts it. It can also sign a rotation. Only a reset ends that, and in ordinary
   running the reset reaches the edge through that vault. The recovery signing key comes from the words, which no device holds, and after a reset the edge refuses the old
   AIK's bundles and device lists (ADR-001 point 8).

   *Revoking a device as stolen* (CTO decision H43). The client asks for the recovery words and makes a
   reset in the same step. A member who has no words is told that the revocation then depends on the vault
   being honest, and that the sure remedy is a new account.

   *A suspended account.* While an account is suspended the edge refuses its new submissions. Those still
   queued on the edge are held, neither sent nor failed, and go out when the suspension is lifted. If the
   outbound queue's ordinary time limit runs out first, they fail as any queued message does. A suspension
   travels as a device stop does: in its own frame at once, and in every snapshot. It ends only by an
   explicit lift, and a snapshot that omits it does not lift it. It is not signed: the vault's word sets
   one and lifts one. Lifting a suspension restores the same
   state, except for submissions that failed at the queue's time limit meanwhile. A suspension does not change where the account's incoming mail goes (ADR-017 point 8, CTO decision
   H33).
   *After a rebuild of the edge.* Device stops come back with the owners' list, and the vault sends later
   ones as stop frames. Suspensions are not in the list. The vault sends them again, and the edge relays no
   submission before the vault has declared that it has sent them all (point 8).

   *After a vault restore.* A device stop on one side holds on both. An account that is suspended on one
   side only is a difference that the owner decides, `suspended` or `released`, in the signed lift. Until
   the lift the edge applies no stop and no suspension from the vault (design C, section 3.4).

   *A reset with no vault in reach.* Not settled; see design A, section 9. This point is not rewritten.
8. **When the edge does not have authority for the account,** as ADR-016 point 10 defines it, it
   relays no submission and answers the vault with a deferral. The submission stays queued on the vault.
   The operator notice of ADR-016 point 5 is not a submission and still goes out. The cases, from the
   tables of design A, section 3, and design C, section 3.1:

   | Case | A new submission |
   |---|---|
   | The account is *live*, and the edge has authority for it | The seven checks of point 3 |
   | The account is *live* on a rebuilt edge, and the vault has not yet declared that it has sent every suspension it holds | Deferral. Only a vault that is serving can give that word |
   | The account is *held*: its chain has not matched the line in the owners' list | Deferral |
   | The account is *ended* by the owners | Refused |
   | The edge is HOLDING, because the vault is restored, rolled back or on a new host | None is relayed. After the lift, sending waits for the vault's next snapshot |

   The owners' list never stands in for a snapshot here. It does so for reception only (ADR-016 point 2).
9. **Nobody sends as a member but that member's device.** No admin or owner signature is accepted for a
   submission. "Sending as another member" means sending from an address whose holder is another account,
   or whose `send_holder` is another account (point 4). A release makes the new account the `send_holder`.

   Awaits the CEO (WA-10): may the list that the owners sign at an edge rebuild name the key of every
   member? On a "yes" the first sentence of this point holds "except through the list that the owners sign
   at an edge rebuild". Whoever holds the threshold of owner keys and can place a file on the edge can then
   put a key of their own in a member's place, and send as that member. On a "no" the sentence holds with
   no exception, and an edge that loses its volume cannot be rebuilt for existing accounts.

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
- **The household, said plainly.** In a household, and in the two-account pilot, one person holds the owner
  key, is the threshold and runs both hosts. With root on the edge that person can send as the other
  member, and that leaves no trace. Demonstration 3 shows that the edge's software refuses. It does not
  show that this person is unable (design A, section 4).
- **Residuals of the rule on moved addresses.** The rule binds an owner key, a delegation and the
  vault, and demonstration 3 tests those.
  - Whoever has root on the edge host can use the domain signing key directly and send as any address. No
    rule inside the edge software prevents that. It is the live edge compromise that the spec already
    lists among the risks it accepts.
  - After a rebuild `send_holder` comes from the owners' list (design A, section 6). Whoever holds the
    threshold and can place a file on the edge can write a false one. Awaits the CEO (WA-10), as point 9
    says. In a household this is one person, so the need for both is no extra bar.
  - `send_holder` is a fact that only the edge makes. No member or owner key signs it. The owner's tool
    takes it from a receipt and shows the owner each one that rests on a receipt alone. A compromise of the
    old edge that nobody noticed can leave a false one behind (design A, section 9, open point 1).
  - An address made or moved after the owner's last daily list comes back from the members' cards and from
    the grants the owner device keeps, so the vault cannot hide it by withholding a grant. What remains is
    an address that nobody reports: once the install is *open*, an owner key can give it to another account
    (design A, section 4, row 11). A claim that no owner signed, and that two members dispute or an absent
    member might hold, is put before the owner, who can believe the wrong member (row 14).
  - An install that is founded again. Awaits the CEO (WA-10, part 2). On a "yes" the owners sign one list
    with a line for every member and an entry, with its `send_holder`, for every old address. So no old
    address is ever unheld (design A, section 5, VA-12), and the residual is that of the list. On a "no"
    every member starts again with a new account.
  - A release is signed with the AIK, which every device of the account holds. An unlocked device in the
    wrong hands, together with an owner key, can release and move that member's address, and a later reset
    does not undo it. The password login and the warning of point 4 limit this. A compromised vault can
    skip the first, and the second comes at the next receipt check, within a day.
- The spec text changes through `scr/004` (the `Submit` frame, the stop frame, and the vault's
  acknowledgement of `OutStatus`) and `scr/005` (outbound).
- Demonstration 3 of the CEO's five tests this. It is run with two accounts and: a receive-only alias; a
  catch-all; a revoked device; an administrator who holds the widest delegation **[CEO decides]**; and an
  owner key that
  attempts to move an address and then send from it, with a second owner-signed grant that sets
  `may_send` to true. The owner key also tries this with an alias that the other member held receive-only. One member also
  submits, from their own device and envelope address, a message with the other member's sending address in
  `From` (X-33).
  All of them fail to send as another member, as point 9 defines it. The
  revoked-device case is run three ways: an honest vault refuses the revoked device; the edge refuses a
  submission from a stopped device that a vault relays; and after a reset the edge refuses a device list
  and a submission signed under the old AIK, even when the vault relays them. Demonstration 5 tests point
  6: a restart during partial outbound delivery keeps the recorded successes.
- Tests, each refused, for an outside recipient and for a local one: a submission from a receive-only
  alias; with another member's sending address in `From`, also when the envelope sender is the
  account's own; from an address under a catch-all with no grant of its own; from a moved address with no
  release; from a stopped device; from a suspended account; a message with two `From` fields, with two
  addresses in `From`, or with a `Bcc` field; a signed `key_id` that is not the key that opened the blob.
  Grants that are refused: `may_send` true signed by the holder's AIK on an alias whose `assigned_by` is
  `owner`, also after a rebuild; a grant with a release that names an epoch from before the rebuild; a
  move with `may_send` true to an account that is not `send_holder`;
  `may_send` true for an account that is not `send_holder`, with no release, with a release for another
  serial or account, or with one signed by another key; `may_send` true for the next holder of an alias
  that one member held receive-only, with no release from that member; `may_send` true under a delegation
  for an address that has or had a holder; `may_send` true signed by the holder's AIK when the
  configuration is silent, on an alias it did not claim, or on an address under a catch-all; any grant of
  `may_send` for `mailer-daemon`. The vault refuses to relay a release sent on a connection with no
  password login.
- More tests: `name+tag@` may send when `name@` may; a snapshot that omits a device stop does not clear
  it, and a higher AIK-signed list does; a stop ends that device's queued submissions; a suspension holds
  the account's submissions queued on the edge, a snapshot that omits it does not lift it, and an explicit lift sends
  them; an address moved away and back sends again with no release; an account created under a delegation
  sends from a first address that never had a holder; a repeated `Submit` from a device stopped after the
  message went out is answered as sent; a lost `OutStatus` is answered from the record and nobody gets a
  second copy; a final outcome that the vault has not acknowledged is still held, and is repeated,
  after a 14-day outage in which the submission key was destroyed; a relayed submission that gets
  `key-expired`, or no answer, is "outcome unknown" and is not offered as safe to send again; a kill
  at each step of point 6 repeats at most the one recipient whose outcome was not yet synced; after
  a TPM loss the vault marks a submission it had relayed as "outcome unknown" and does not send it,
  and one it had never put in a `Submit` fails with `key-expired`; after a vault restore every
  submission with no final outcome is "outcome unknown", none is sent again unasked, and one that went out
  after the backup shows the outcome once the edge repeats it; a restored submission that the edge has
  forgotten is "outcome unknown" and is not offered as safe to send again; an edge that is HOLDING relays
  no new submission, goes on with those it had accepted and repeats their outcomes after the lift; on a
  rebuilt edge a submission of a held account is deferred, one of an ended account is refused, and one of a
  live account waits until the vault has declared its suspensions; after a rebuild the counters
  start at the daily cap; a flood of refused submissions leaves a bounded number of audit entries.

## Revisit trigger

The cryptographer's review; a need for shared or role mailboxes that several members send from.

## Open

1. *Check 4* (point 3). Closed by ruling X-33 (VA-09).
2. *A first `Submit` that the edge answers with `key-expired`* has been relayed, so by the letter of X-31
   it is "outcome unknown". Working reading (X-57); needs the CEO's yes through SCR-005; not in force: such an answer to the first relay of an id
   is final and means "not accepted". Not for a queue that came from a backup.
3. *No limit on the outcomes the edge keeps* while the vault never acknowledges them.
   Working reading (X-58); needs the CEO's yes through SCR-005; not in force: a limit for each account, number to set.
4. *An alias that the owner chose for a member at a rebuild* (point 4). No text says which `send_holder`
   the choice writes when there is no receipt. A member whose honest claim went before the owner also loses
   the right to set `may_send` alone (design A, section 9, open point 9).
5. *The frames* that carry the declaration of point 8 and the edge's report of a lost record (point 6).
   `spec/evp.md` names them (ruling X-39). The rules are settled.
6. *A place for the kept ids* of deleted submissions, and for "outcome unknown", in the schema (design C,
   section 6, "Needed").

## Numbers left to set

Those of the table under "Numbers still to set" above. The designs add none for this record.

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B5.4 | "The client seals `{mail_from, rcpt[], mime}` to the current submission key with `info = "inkfoldmail/v1/submission"`." | "The sending device signs `{account_uuid, device_id, submission_id, key_id, hold_until, envelope_from, recipients, sha256(message)}`, with `install_id`, under `inkfoldmail/v1/sig/submission`. The client seals the signed body and the message to the current submission key." |
| B5.3 | "Submit { submission_id: [u8; 16], sealed_to_edge: Vec<u8> }," | "Submit { submission_id: [u8; 16], account: Uuid, sealed_to_edge: Vec<u8> }," and new frames for a stop, a suspension and its lift, the vault's acknowledgement of `OutStatus`, and the declaration that every suspension was sent |
| B5.4 | "After a reboot, `edge-out` drops its local state and pulls again. The vault is authoritative until `OutStatus` arrives." | "`edge-out` keeps a durable record of each accepted submission and of each recipient's outcome, and resumes from it after a restart. It keeps an outcome until the vault has acknowledged it." |
| B5.4 | "**Submission states:** `held → queued → sending → delivered \| failed \| canceled`." | The same, with "outcome unknown": a relayed submission for which no final outcome is known. A final `OutStatus` replaces it. The table is in point 6; the new state is the CEO's (VB-14, first part) |
| B5.5 | "state TEXT NOT NULL CHECK(state IN('held','queued','sending','delivered','failed','canceled'))" | The list gains a value for "outcome unknown", and the account database gains a place for the ids of relayed submissions that outlives the row |
| B5.5 | "CREATE TABLE outbound_counter" | Removed from `system.db`. The counters live on the edge (point 5) |
| B5.4 | "Per account \| 300 per day, 30 per minute, 100 recipients per message" | The same figures, with "counted and enforced at the edge" |
| B1.2, INV-11 | "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata" | Only on a "yes" to WA-10: a written exception for the list that the owners sign at an edge rebuild, or when an install is founded again, and for nothing else |

## Findings against this record

| Finding | State |
|---|---|
| VA-01 | Answered in design A, section 5. The residual is stated in point 9 and awaits the CEO (WA-10) |
| VA-03 | Answered in design A, section 5: only the listed head makes an account live |
| VA-07 | Answered here in point 4 (`kind`, `assigned_by`); design A, section 6 |
| VA-09 | Answered here in point 3, check 4 (ruling X-33) |
| VA-10 | Answered here (ruling X-34): the household in Consequences, and in point 7 that a reset reaches the edge through that vault. The table of what each party can do goes into SCR-002 |
| VA-11 | First part: answered here in point 4 (ruling X-35). Second part, no delay before a release takes effect: put to the CEO (`resolutions.md`, list C) |
| VA-12 | Answered in part by design A, section 5: no old address is unheld. The vault's own check on a re-anchor: working reading X-51, not in force. The list awaits the CEO (WA-10, part 2) |
| VA-13 | Put to the CEO (`resolutions.md`, list C). Point 4: `send_holder` stays with the first holder |
| VA-19 | Left unruled by the CTO (`resolutions.md`, list D). Point 7, and design A, section 9, open point 8 |
| VA-22 | Its item on `mailer-daemon` is answered in ADR-013 point 3 too (ruling X-37). Its other items are in ADR-013, ADR-014 and ADR-016 |
| VA-24 | The id a repeat is known by: Working reading (X-56); needs the CEO's yes through SCR-004 and SCR-005; not in force. Whether a grant's signature covers the release: Working reading (X-55); needs the CEO's yes through SCR-003; not in force. A release cannot be withdrawn: put to the CEO (`resolutions.md`, list C). A release does end with a rebuild now |
| VA-25 | Suspensions: answered here in points 7 and 8 (design A, event 16). Old backups and a `Submit` with no answer: answered here in point 6. The frames: `spec/evp.md` (ruling X-39) |
| VB-02 | Answered here in point 6 (ruling X-31). Two consequences have working readings, not in force (X-57, X-58; "Open", items 2 and 3) |
| VB-13 | Answered here in point 6, "After a vault restore or rollback"; design C, section 5 |
| VB-14 | Second part: the table is here in point 6 (ruling X-42, marking). Its two sentences: Working reading (X-42); needs the CEO's yes through SCR-005; not in force. First part, the state "outcome unknown" and whether its message is kept: put to the CEO (`resolutions.md`, list E) |
| VB-21 | First part, how "no record" is told from a filesystem that is not mounted yet: Working reading (X-65); needs the CEO's yes through SCR-005; not in force. Second part: put to the CEO (`resolutions.md`, list C) |
| VB-22 | Put to the CEO (`resolutions.md`, list E). Point 6 does not say which process holds the key of the outbound record |
| VB-23 | Put to the CEO (`resolutions.md`, list E). One edge is assumed |
| VB-31 | Answered in ADR-020 point 4 (ruling X-46), which names point 6, "Primary mail", since ADR-019's table lacks it |
| VB-34 | Answered here in points 1, 3 and 7: the hold time is called `hold_until`, a change of name only with the same value and position, and what a lifted suspension restores (ruling X-48). The check of the frame's id: Working reading (X-56); needs the CEO's yes through SCR-004 and SCR-005; not in force |
| VB-37, first item | Answered here in points 7 and 8 (design A, event 16; design C after both hosts are lost) |
| WA-03 | Answered in design A, sections 2 and 5. Residual: `send_holder` has no signature (Consequences) |
| WA-09, WC-05 | Answered here in points 4 and 8 for an ended account; design A, section 3 |
| WA-10 | Awaits the CEO. Point 9 and Consequences |
| WC-04 | Point 6 has this record's part: the vault keeps relayed ids, and they are stored after a restore. WC-04 stays open where VB-12 is |
| XA-01, YA-01 | Answered in design A, section 2, step 7. Residual in Consequences |
| XA-04, YA-02 | Awaits the CEO (WA-10 and WB-09): the exception for one absent member. On a "yes" to both, an alias that owners add by file on a rebuilding edge makes its new account the `send_holder` (design A, section 3, the box). On a "no" to either, the edge refuses every such grant until the install is *open* |
| XC-01 | Answered here in point 6, last rule of "After a vault restore or rollback"; design C, section 3.6 |
| XA-06, YC-01, ZA-01, ZA-02, ZA-03, ZC-01 | Not settled or open: a reset with no vault in reach (design A, section 9). Point 7 is not rewritten for it |
| X-1, X-17, X-29 (points 2 and 17) | Applied in point 4 |
| X-3, X-24 (points 1 and 2) | Point 8 cites ADR-016 point 10. Design A replaces what they say about a rebuild |
| X-5 (points 2 and 3), X-26 (point 3) | Applied in point 5 |
| X-6, X-25 (point 3) | Applied in point 7 |
| X-11 | Applied in point 3 |
| X-12 (point 4), X-22 | Applied in point 7 |
| X-13 (point 2), X-26 (points 1 and 2), X-29 (points 6, 9 and 13) | Applied in points 3 and 6, except for a restored vault, where design C replaces them |
| X-15 (point 7), X-25 (point 4) | Replaced by design C (points 6 and 7) |
| X-16 (point 2) | The start of the counters at the daily cap is kept (point 5). The rest is replaced by design A |
| X-18 (point 1) | Applied in point 4. **[CEO decides]** whether V1 has delegations |
| X-20 (point 4) | Replaced by the address entry of design A, section 6 |
| X-26 (point 4) | Applied in point 9 |
| X-27 (points 1 and 3) | Applied in points 1 and 4 |
| X-29 (point 10) | Replaced by design A, section 5, VA-12 (Consequences) |
| X-29 (point 12) | Applied in point 4 and Consequences |
| X-31 | Applied in point 6 |

## History

*2026-12-28, from the redesigns.* Where the record and a design differed, the design won. Removed:

- the rule that a restored submission the edge does not know is marked `failed` with the reason `restored`
  and offered for sending again (point 6). Design C counts it as "outcome unknown";
- the residuals that rested on the owner's last daily list and on an empty store after founding again
  (Consequences). Design A builds the list from members' cards and lists every old address;
- from the designs' own drafts, cut from V1: a second list in one epoch (*supplements*), the *`finished`*
  mark, the *words-only path* and `recovery_hash`, `allowlist_hash`, *configurations behind a waiting
  roster link*, and the *routing snapshot by file*. This record names none of them as a mechanism.
