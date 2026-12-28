# ADR-016: Receiving while the vault is away

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-01 and R-08, and the
  directive's rules "During an outage". The text here has not been accepted.
- Resolves: findings AF-01, R-08. Related: ADR-002, ADR-008, ADR-013, ADR-015, ADR-019.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review (RT-04, RT-05, RT-06, RT-07, RT-12, RT-13,
  RT-15, RC-09, RC-14, SG-03, SG-12, SG-13, SG-15, SG-16, ST-02, ST-06, ST-14, RS-04, RS-12, RS-13), and
  after the fixes (FX-08, FX-15, FX-21, FX-29, FX-30, FX-31, FX-32, FX-36, FX-43,
  FX-50, FX-54, FX-59), and after the review of the fixes (VB-01).

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

> **Not sound yet (2026-12-28).** An independent review after the fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

## Context

FR-3 promises that the edge receives mail for at least 14 days while the vault is unreachable. The spec's
routing data expires after at most 7 days and only the vault can renew it, so the promise could not be
kept. The CEO decided to keep the 14 days, with a signed, receive-only routing snapshot installed and
acknowledged daily and valid for 16 days, and to state the guarantee against the shortest remaining
lifetime of everything reception depends on.

## Decision

1. **The routing snapshot.** Once a day, and at most 24 hours after the last one, the vault sends the
   edge a snapshot: the grants for every address (ADR-013), each account's pin and KeyBundle (ADR-001),
   stop flags, suspensions, each account's "mailbox full" flag (ADR-019 point 3), the minimum client
   version, a version and an expiry 16 days after issue. The vault signs it as the carrier, with the
   install identity key under the label `inkfoldmail/v1/sig/routing-snapshot` and by the rule of ADR-003
   point 2. Authority stays in the grants and pins inside it, which the vault cannot forge.

   Changes between snapshots travel at once, as single grants and stop frames, and the edge acknowledges
   them. The route table is cumulative: leaving an address out of a snapshot changes nothing. A snapshot
   that omits a stop or a suspension the edge holds does not lift it (ADR-013 point 5 for a route, ADR-018
   point 7 for a device or an account).

   A route change is done when the edge has acknowledged it. Until then the vault reports it as pending
   and the client shows it so. An alias made while the edge is out of reach is not yet in use.

   Two limits on the age of a snapshot do different work. The 48 hours of point 4 are arithmetic for the
   reception promise: 16 days less 48 hours is 14 days. The 36 hours of point 10 are when sending and
   changes stop.
2. **Receive-only.** A snapshot lets the edge accept mail for the destinations in it. It carries no
   authority to send mail, to enrol a device or to change a route.
3. **Installed and acknowledged.** The edge verifies a snapshot. It rejects one whose expiry is more than
   16 days ahead, or whose version is not higher than the one it holds. It writes the snapshot to its
   persistent volume under a new name, syncs it, makes it current by an atomic rename and syncs the
   directory. Only then does it answer with an acknowledgement of the version, signed under the label
   `inkfoldmail/v1/sig/snapshot-ack` by the rule of ADR-003 point 2. It signs with the edge's seal key of
   the current epoch, the key that signs its receipts. The previous snapshot is removed after that.

   A grant the edge already holds (same address, serial and hash) is not verified again. A new item that
   fails verification is left out and named in the acknowledgement, and the rest is installed. So a key
   that was replaced since yesterday, or one bad item, never costs the whole snapshot.

   If the vault sees no acknowledgement within 36 hours it alerts the admins. If the edge receives no
   snapshot for 36 hours it alerts the operator directly (point 5).
4. **The reception horizon.** For each account the edge computes the earliest of:
   - the snapshot's expiry;
   - the expiry of that account's KeyBundle (ADR-002);
   - the expiry of the edge's TLS certificate;
   - the day the whole spool would fill, at the measured rate of the last 7 days (ADR-008);
   - the day the account's own share of the spool (ADR-019 point 3) would fill, at that account's measured
     rate;
   - now, if the account is flagged full.

   That date is the account's reception horizon. The edge recomputes it at least hourly. The two spool
   terms are forecasts and are reported as forecasts.

   A snapshot is valid for 16 days from its issue. That is at least 14 days after contact is lost, as long
   as the last refresh was no more than 48 hours old. The promise is stated as: *the edge receives for an
   account until its reception horizon, which is at least 14 days after contact is lost when the last
   refresh was no more than 48 hours old and nothing else in the list comes sooner.* Reception ends at the
   horizon, not at 14 days. The 14-day rule of B3.3 and B5.3 is removed.

   The promise does not cover a sender network that has reached the cap of ADR-008 point 6. Its mail is
   deferred whatever the horizon. `doctor` reports the largest network's share over the last 7 days against
   that cap.

   `doctor` and the edge's metrics report the horizon, and the edge alerts when any account's horizon is
   under 14 days. An account whose horizon is short only because its mailbox is full does not raise this
   alert. It has a notice of its own (point 5).
5. **An alert that does not pass through the vault.** The owner-signed configuration names an operator
   address outside the install's own domains. The edge itself sends a fixed-text notice there, with no
   message content, when:
   - the vault has been unreachable for 6 hours;
   - a horizon is short;
   - the snapshot has expired;
   - the spool passes 70% and 90%;
   - key unsealing fails;
   - a rebuild is in progress (ADR-013 point 9);
   - the vault is restricted after a restore (ADR-007 point 8);
   - a roster is waiting out its 72 hours (ADR-014 point 4);
   - a snapshot omits a stop that the edge holds (ADR-013 point 5).

   At most 4 notices a day. An unsealing failure and an expiry come first within the 4. A notice names no
   account and gives a count.

   A full mailbox has its own notice. It goes to the operator by the edge's ordinary alerts, and to the
   member through the vault, whose devices show the flag. It is sent once when the flag is set, and not
   again until the flag has cleared. It does not raise the "horizon is short" notice and does not count
   against the daily limit.

   When unsealing fails the edge has no key to sign with. In that one case the notice is sent unsigned, by
   a process that needs no key, and the operator guide says to allow it at the receiving end.
6. **While the vault is away, the edge:**
   - accepts mail only for destinations that were authorised before contact was lost;
   - answers `451` for a destination whose KeyBundle has expired, or whose grant or pin cannot be verified,
     and for every destination once the snapshot has expired. It never answers `550` because it is unsure.
     Point 11 gives the answer for every case;
   - accepts no submissions, no enrolment, no device link, no recovery and no route change. Each needs
     current authority (point 10);
   - goes on applying every revocation and stop flag it holds, through a restart as well.
7. **A revocation that did not reach the edge** leaves the old route working until its authority
   expires, at most 16 days. This is stated in the threat model as the cost of receiving without the
   vault.
8. **On reconnection, reconcile first.** After any loss of contact longer than 36 hours, in this order:
   1. the edge installs every stop, revocation and grant that does not move an address to another account;
   2. for an address that a grant moves, the edge installs the move once no record committed before the
      reconnection remains spooled for that address's previous account, or once those records have failed
      for good (ADR-019 point 7);
   3. the edge reports held moves to the vault.

   A *move* is: an `address` grant that names a new holder; setting, clearing or moving a catch-all; an
   `account` grant whose first address another account held; retiring a domain. The gate is per address and
   its previous account, so one mailbox that cannot drain does not hold up the moves of other accounts.

   The edge delivers its spool meanwhile, each message to the account it was accepted for. Mail in the
   spool is never delivered to a different account than the one it was accepted for.

   After a vault has been restored from a backup, the edge may be the side with the newer state. ADR-007
   point 8 says what the edge then keeps, what it sends back to the vault, and which addresses it defers.
   While it is restricted, the vault sends the edge four things and nothing else: acknowledgements of
   deliveries; the reconciliation frames of ADR-007 point 8; a renewal of the snapshot's expiry; and the
   lift. A renewal moves the snapshot's one expiry and changes no route. Addresses on which the two tables
   differ stay at `451`, so no expiry for each route is needed.
9. **The edge survives its own restart during an outage.** It unseals its keys from the TPM (ADR-015) and
   resumes from the snapshot on its volume.
10. **Current authority, defined once.** It has two levels.

    The edge has *authority for the install* when all of these are true:
    - it has installed and acknowledged a snapshot issued in the last 36 hours;
    - it is not in a rebuild (ADR-013 point 9);
    - the vault has not declared itself restricted (ADR-007 point 8).

    It has *authority for an account* when it has authority for the install and also holds an unexpired
    KeyBundle for the account.

    Sending needs authority for the account (ADR-018 point 8). Enrolling a new account, a device link and
    recovery need authority for the install only. A new account has no KeyBundle yet.

    *During a rebuild* the edge accepts what the rebuild itself consists of: the owner's list; replayed
    grants and chain links; confirmations; resets; KeyBundles and device lists; and grants signed by an
    owner key in the current roster (ADR-001 point 7, ADR-013 point 9). It refuses new claims signed by a
    member or under a delegation. It relays no submission for an account until that account is released.

    *When a rebuild ends.* The install is in a rebuild from the re-key until every account in the
    owner's list has completed a receipt check, or 7 days have passed (a starting value, judgment; ADR-013
    point 9). During it, "not in a rebuild" is read for each account as "this account has been
    released": its chain is confirmed and its KeyBundle is served (ADR-001 point 7). A released account
    can send and be served; the others cannot yet. New claims by members wait for the end of the rebuild.

    While the vault holds no acknowledgement younger than 36 hours, it refuses route changes, enrolment,
    device links and recovery, and holds submissions. Recovery is included because it adds a device and may
    be followed by a reset, and the edge must record both. The cost: a member cannot recover while the edge
    has been out of reach for 36 hours.
11. **What the edge answers at `RCPT`,** for each kind of recipient in each state. The `+tag` is stripped
    first (ADR-013 point 3). "Rebuild" lasts until the edge has accepted the owner-signed list and, where
    the recipient has a record, that record matches the list or has been released as ADR-001 point 7 and
    ADR-013 point 9 say. After that the first three columns apply again. The list carries the stops on
    routes, so a stopped address is still stopped after a rebuild without the vault's help. It also covers
    each domain, its catch-all and each delegation, so an old catch-all grant cannot be brought back.
    Suspensions are not in the list: the vault sends them again.

    | Recipient | Snapshot fresh | Vault away, snapshot valid | Snapshot expired | Rebuild |
    |---|---|---|---|---|
    | Exact match, active, with a valid pin and KeyBundle | accept | accept | `451` | `451 4.3.0` |
    | No holder record, resolved through a catch-all | accept | accept | `451` | `451 4.3.0` |
    | No holder record, and no catch-all | `550 5.1.1` | `550 5.1.1` | `451` | `451 4.3.0` |
    | Killed by its member | `550 5.1.1` | `550 5.1.1` | `451` | `451 4.3.0` |
    | Stopped by the vault | `550 5.1.1` | `550 5.1.1` | `451` | `451 4.3.0` |
    | Account suspended (this does not change routing, ADR-018 point 7) | accept | accept | `451` | `451 4.3.0` |
    | No pin, or no valid KeyBundle | `451 4.7.0` | `451 4.7.0` | `451` | `451` |
    | Holder record whose grant cannot be verified | `451` | `451` | `451` | `451 4.3.0` |
    | Mailbox flagged full, or the account's remaining share of the spool cannot hold this message (ADR-019 point 3) | `452 4.2.2` | `452 4.2.2` | `451` | `451 4.3.0` |
    | Holder record in a domain that has been retired | `[OPEN]` | `[OPEN]` | `451` | `451 4.3.0` |

    - An address that has a holder record is never resolved through the catch-all, whatever its state
      (ADR-013 point 3). After a rebuild, an address that is in the owner-signed list and has no replayed
      grant stays at `451`.
    - The two `[OPEN]` cells are carried forward as FX-36 in `spec/review/second-review/resolutions.md`.
    - With an expired snapshot the edge keeps listening and answers `451` for every recipient, after a
      restart as well. This replaces the rule of B3.2 that the edge does not listen without an unexpired
      Directory.
    - While the vault is restricted after a restore, an address on which its table and the edge's differ
      gets `451`, whatever its row says (ADR-007 point 8).
    - "Accept" is still subject to the limits on the sender and the message (ADR-008 point 6, ADR-019
      point 3).

### Numbers still to set

- **The published load of demonstration 1:** the rate, the sizes and how many sender networks it comes
  from. No record sets it. It is listed as open in `adr/000-decisions.md`, and the CTO sets it in the test
  plan from a measurement. On the records' own figures, a load from one sender network reaches the cap of
  ADR-008 point 6 and is refused near day 5.

## Alternatives

- **A 7-day Directory, as the spec has it,** and a lower promise in FR-3. Rejected by the CEO.
- **No expiry on routing at all,** since grants carry the authority (the reviewer's option in R-08). A
  route revoked during an outage would then live without limit.
- **A longer snapshot,** for example 30 days. A longer promise, and a longer life for a stale route.

## Consequences

- A stale route can live for up to 16 days during an outage. Reception is traded for that.
- The edge gains one narrow way to send mail on its own: the operator notice. It is a fixed template,
  rate-limited, signed as the install and never as a member. It comes from `mailer-daemon@<domain>` and
  carries the domain's DKIM signature (ADR-018 point 9), except when unsealing fails (point 5).
- The spec text changes through `scr/001` (FR-3), `scr/003` (the receive path) and `scr/004` (EVP). They
  include the listening rule of B3.2 (point 11) and the 14-day rule of B3.3 and B5.3 (point 4).
- Demonstration 1 of the CEO's five tests this record: disconnect the vault just before the daily
  refresh, reboot the edge on day three, receive through hour 336 at the published load, reconnect, drain
  while new mail arrives, and account for every accepted message. It cannot be run until the published
  load is set (see "Numbers still to set").
- Tests:
  - a snapshot that expires more than 16 days ahead, or whose version is not higher, is refused;
  - a power cut at every step of point 3 leaves one whole snapshot in force, and no acknowledgement leaves
    before the sync;
  - the day after an AIK rotation, a snapshot with grants signed by the old key installs; a snapshot with
    one bad new grant installs the rest and names that one in the acknowledgement;
  - a snapshot that omits an address, or a stop, changes neither, and the omitted stop is reported;
  - every cell of the table in point 11, with a restart while the snapshot is expired;
  - with the vault away, a message to two accounts, one of whose remaining shares cannot hold it,
    gets `452 4.2.2` at `RCPT` for that one and is accepted for the other;
  - the horizon of an account flagged full is now, and an account whose own share fills first has that day
    as its horizon; a sender network at its cap is deferred while the horizon is still ahead;
  - with an acknowledgement older than 36 hours, the vault refuses a route change, an enrolment, a device
    link and a recovery, and holds a submission;
  - a new account with no KeyBundle can enrol when the edge has authority for the install; during a rebuild
    the edge accepts a reset, a KeyBundle and a grant signed by an owner key, refuses a new claim signed by
    a member or under a delegation, and relays no submission for an account that is not yet released;
  - an alias made while the edge is out of reach shows as pending until the edge acknowledges it;
  - a restricted vault renews the snapshot's expiry, no route changes, and an address on which the tables
    differ stays at `451`; a snapshot that omits a suspension does not lift it;
  - a stop on a route is still in force after a rebuild in which the vault does not send it;
  - after a loss of contact longer than 36 hours, each kind of move waits for the previous account's older
    records, a move for another account goes through meanwhile, and the held move is reported;
  - each trigger of point 5 sends a notice that names no account; an unsealing failure sends one unsigned;
    an unsealing failure or an expiry is not crowded out by the 4 a day; a full mailbox sends its own
    notice once, not again until the flag has cleared, and no "horizon is short" notice.

## Revisit trigger

Measured outages in the pilot; a request for a longer promise; any change to KeyBundle lifetime.
