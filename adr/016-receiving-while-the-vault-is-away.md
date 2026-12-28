# ADR-016: Receiving while the vault is away

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-01 and R-08, and the
  directive's rules "During an outage". The text here has not been accepted.
- Resolves: findings AF-01, R-08. Related: ADR-002, ADR-008, ADR-013, ADR-015, ADR-019.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review (RT-04, RT-05, RT-06, RT-07, RT-12, RT-13,
  RT-15, RC-09, RC-14, SG-03, SG-12, SG-13, SG-15, SG-16, ST-02, ST-06, ST-14, RS-04, RS-12, RS-13), and
  after the fixes (FX-08, FX-15, FX-21, FX-29, FX-30, FX-31, FX-32, FX-36, FX-43,
  FX-50, FX-54, FX-59), and after the review of the fixes (VB-01), and by ruling
  X-38.
  Rewritten on 2026-12-28 from the redesigns (see "History"). "Design A", "design B" and "design C" are
  `A-edge-rebuild.md`, `B-owner-material.md` and `C-restricted-vault.md` in
  `spec/review/second-review/redesign/`. Parts marked **[CEO decides]** are kept or cut from V1 by the
  CEO, as the table in section 1 of design A says.

> **Open in this record (2026-12-28).** Do not build on these parts before they are settled:
>
> - *Points 1, 3 and 10, the clock (VB-18).* The rule by which the edge accepts a snapshot leaves no room
>   for an edge clock that is a fraction of a second behind. Read by its letter it can refuse every
>   snapshot, and so break the 14 days in the ordinary case.
> - *Point 2* (a rebuilt edge) rests on WA-10 and WB-09, *point 8* (files placed on a host, and the check
>   at every start) on WB-09 and WC-11. All three await the CEO. So does every other sentence that speaks of a
>   rebuilt edge, the owners' list or a lift: in *points 3 to 6, 9, 10 and 11*.
> - *Point 4 and point 11:* a mailbox flagged full when contact is lost is refused for the whole outage
>   (VB-17).
> - *Point 5:* the sender of two notices (VB-30), and the order of the notices after the first two. Three more
>   triggers, and the words of *point 4* on a sender network at its cap, are working readings and not in force
>   (X-44, X-63).
> - *Point 8:* a refusal that is neither final nor "over quota" can hold a move for ever (VB-20), and so
>   may mail kept after damage to a commit record (X-32).
> - *Point 10:* recovery while the edge is lost or rebuilding is not in force (WB-09 and WC-11), and nothing tells
>   the vault that the edge is lost; recovery on a closed account (XA-08); and a
>   reset with no vault in reach (design A, section 9).
> - *Demonstration 1:* its load is not set, and an edge that restarts cannot count what each sender network
>   holds (VB-19).
> - *Point 11:* the enhanced reply code of plain `451` (VA-22), the order of the rows (VB-27), the two
>   `[OPEN]` cells, and the three replies the table lacks (X-53, not in force).
> - *Everywhere:* one edge is assumed (VB-23). What a vault has forgotten is known only as far as the
>   hand-over list goes, and that list is not settled (VB-12, VB-21, WC-04).
>
> "Open" and "Findings against this record" at the end have the whole list. The rest stands.

## Context

FR-3 promises that the edge receives mail for at least 14 days while the vault is unreachable. The spec's
routing data expires after at most 7 days and only the vault can renew it, so the promise could not be
kept. The CEO decided to keep the 14 days, with a signed, receive-only routing snapshot installed and
acknowledged daily and valid for 16 days, and to state the guarantee against the shortest remaining
lifetime of everything reception depends on.

## Decision

1. **The routing snapshot.** Once a day, and at most 24 hours after the last one while the link is up,
   the vault sends the edge a snapshot: the grants for every address (ADR-013), each account's pin and
   KeyBundle (ADR-001), stop flags, suspensions, each account's "mailbox full" flag (ADR-019 point 3),
   the minimum client version, a version and an expiry 16 days after issue. The vault signs it as the
   carrier, with the install identity key under the label `inkfoldmail/v1/sig/routing-snapshot` and by
   the rule of ADR-003 point 2. Authority stays in the grants and pins inside it, which the vault cannot
   forge.

   *When one is issued* (design C, section 3.5, rule 2). Besides the daily one, the vault issues a snapshot
   when it begins to serve, and after any stop, suspension, device change, account change or route change.
   - It signs one only while the link is up and the edge has acknowledged the last one. Changes made
     meanwhile go into the next.
   - After a break it first sends the unacknowledged one again. If that has expired, it signs the next.
   - A refusal is an answer. The vault alerts, and signs the next once, at its daily time and not at each
     change.
   - It writes the number and the hash to its own log, synced, before the snapshot leaves.
   - A vault that is CHECKING or RESTRICTED (point 8) issues none.
   - No snapshot travels by file.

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

   *On a rebuilt edge the owners' list stands in for the snapshot, for reception only* (design A, section
   3). An edge that was lost has no snapshot. It has the list that the owners signed for this epoch, which
   names every account and address that comes back.
   - From the moment the edge accepts the list it takes mail for every *live* account, with or without a
     vault. An account is live when its pin chain ends in exactly the hash its line gives. Until then it is
     *held*, and its mail is deferred.
   - The list stands in until the edge installs the first snapshot of this epoch, and for at most 16 days
     from the moment it accepted the list. That is the life of a snapshot, counted from there.
   - That first snapshot does not shorten the time. The vault may have issued it before the edge was lost.
     So for reception the edge keeps the later of the two ends.
   - The list never stands in for sending, for a device link, a recovery or an enrolment, or for a route
     change by a member. Those need a snapshot issued in the last 36 hours (point 10).
   - The cost: the edge does not know a stop that the vault made after the owner's last daily list, until
     the vault sends it. Until then it accepts mail for that address, for the account that holds it.

   Awaits the CEO (WA-10): may the list that the owners sign at an edge rebuild name the key of every
   member? On a "yes" this holds as written. On a "no" an edge that loses its volume cannot be rebuilt for
   existing accounts, so there is no list to stand in, and every member starts again with a new account.
3. **Installed and acknowledged.** The edge verifies a snapshot. It rejects one whose expiry is more than
   16 days ahead, whose version is not higher than the one it holds, or whose version is more than 1,000
   above it (design C, section 3.5, rule 7). One exception: it acknowledges a repeat of the very snapshot
   it holds, so a lost acknowledgement does not stop the next one. While it is HOLDING (point 8) it
   installs none. It writes the snapshot to its persistent volume under a new name, syncs it, makes it
   current by an atomic rename and syncs the directory. Only then does it answer with an acknowledgement
   of the version, signed under the label `inkfoldmail/v1/sig/snapshot-ack` by the rule of ADR-003 point
   2. It signs with the edge's seal key of the current epoch, the key that signs its receipts. The
   previous snapshot is removed after that.

   A grant the edge already holds (same address, serial and hash) is not verified again. A new item that
   fails verification is left out and named in the acknowledgement, and the rest is installed. So a key
   that was replaced since yesterday, or one bad item, never costs the whole snapshot. On a rebuilt edge a
   grant that names an epoch older than the rebuild is ignored and named in the acknowledgement. The edge
   already holds the entry from the owners' list, which is the authority there.

   If the vault sees no acknowledgement within 36 hours it alerts the admins. If the edge receives no
   snapshot for 36 hours it alerts the operator directly (point 5).
4. **The reception horizon.** For each account the edge computes the earliest of:
   - the snapshot's expiry. On a rebuilt edge: the later of that and the end of the 16 days in which the
     list stands in (point 2);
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

   *How this keeps the CEO's decision of 2026-12-28.* The decision: reception goes on for 14 days after
   contact with the vault is lost, by a signed, receive-only routing snapshot. In the ordinary case, where
   neither host was lost, restored or put back, it is kept so:
   - the edge holds a signed snapshot that it installed and acknowledged while the link was up. The vault
     issues one at least every 24 hours, and the promise allows for 48. It is valid for 16 days from its
     issue, so at least 14 days remain;
   - in that time the edge needs nothing from the vault, also not after a restart of its own (point 9);
   - nothing in the redesigns shortens it. The vault issues more snapshots than before, never fewer than
     one a day while the link is up and the edge accepts them. If the edge refuses two in a row, the last
     refresh can be older than 48 hours, and the alerts of point 3 and of a short horizon say so.

   Outside the ordinary case:
   - *A restored or rolled back vault counts as away.* It no longer extends the snapshot. The 14 days still
     hold, because they are counted from the last refresh. One exception: once the vault has reported its
     table, an address on which the two hosts differ is deferred until the lift (point 8). The CEO's
     directive asks for that: "defer uncertain routes until trust is restored" (demonstration 4).
   - *A lost edge* receives nothing until it is rebuilt, and then under the owners' list and not under a
     snapshot. The CEO's decision does not name that case. It rests on WA-10 (point 2).
   - *VB-18 is open* and touches the ordinary case itself: see "Open", item 1.

   The promise does not cover a sender network that has reached the cap of ADR-008 point 6. Its mail is
   deferred whatever the horizon. `doctor` reports the largest network's share over the last 7 days against
   that cap. *Not in force.* Working reading (X-44); needs the CEO's yes through SCR-003: the promise itself says
   "for an account, from each sender network that stays under its cap", and the operator is told (point 5).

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
   - the install is *rebuilding* (point 10);
   - a second list is offered to an edge that already holds one (design A, section 3, event 2);
   - the edge goes to HOLDING, because the vault is restored, rolled back or on a new host (point 8);
   - a roster is waiting at this edge. The edge counts its 72 hours by its own clock, from the moment it
     first verified the roster (design B, section 3.2). A roster that is shown to apps only never reaches
     the edge, so this notice does not fire for it;
   - a snapshot omits a stop that the edge holds (ADR-013 point 5).

   *Not in force: three more triggers.* Working readings; each needs the CEO's yes through SCR-003.
   - A sender network has reached its cap (ADR-008 point 6) while the vault is unreachable. The notice gives the
     count of such networks (X-44).
   - The edge has received no snapshot for 36 hours (X-63). The alert itself stands: point 3 asks for it.
     Not in force is only its place among these notices, which the list above lacks.
   - A snapshot arrives whose moment of issue, taken as its expiry less 16 days, is already more than 36 hours old
     by the edge's clock (X-63).

   At most 4 notices a day. An unsealing failure and an expiry come first within the 4. The order of the others
   is not ruled. A notice names no account and gives a count.

   A full mailbox has its own notice. It goes to the operator by the edge's ordinary alerts, and to the
   member through the vault, whose devices show the flag. It is sent once when the flag is set, and not
   again until the flag has cleared. It does not raise the "horizon is short" notice and does not count
   against the daily limit.

   When unsealing fails the edge has no key to sign with. In that one case the notice is sent unsigned, by
   a process that needs no key, and the operator guide says to allow it at the receiving end.
6. **While the vault is away, the edge:**
   - accepts mail only for destinations that were authorised before contact was lost. On a rebuilt edge
     those are the addresses of live accounts in the owners' list (point 2);
   - answers `451` for a destination whose KeyBundle has expired, or whose grant or pin cannot be verified,
     and for every destination once the snapshot has expired, and with it the time in which a list stands
     in. It never answers `550` because it is unsure.
     Point 11 gives the answer for every case;
   - accepts no submissions, no enrolment, no device link, no recovery and no route change. Each needs
     current authority (point 10);
   - goes on applying every revocation and stop flag it holds, through a restart as well.
7. **A revocation that did not reach the edge** leaves the old route working until its authority
   expires, at most 16 days. This is stated in the threat model as the cost of receiving without the
   vault.
8. **On reconnection, reconcile first.** At every handshake the edge shows the vault what the vault signed,
   stored or sent: the snapshot and the newest install manifest, and for each account that has not ended
   the newest delivery id and submission id. If the vault knows all of it and the edge is NORMAL, the
   ordinary order below follows. If not, the vault is RESTRICTED (below).

   After any loss of contact longer than 36 hours, in this order:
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

   *A vault that is restored, rolled back or on a new host.* The edge may then be the side with the newer
   state. ADR-007 point 8 makes the state tables and events of design C, sections 3.1 to 3.6, part of the
   records. The edge's side of them:
   - *Two states toward the vault,* NORMAL and HOLDING, stored in the pin store. The edge goes to HOLDING
     when the vault's handshake says that it is restricted, unless the edge has already applied a lift over
     the report it names. It also goes to HOLDING when a configuration comes into force that lists other
     link keys for the vault, or that names a vault after one that named none. It stays HOLDING when the
     vault says that it is serving.
   - *While HOLDING* the edge hands over no mail and keeps the whole spool. It installs no snapshot. It
     applies no stop, suspension or grant from the vault. It relays no new submission, and goes on with
     those it had accepted (ADR-018 point 6). The order above does not start before the lift.
   - *It goes on receiving.* The snapshot in force, or the list that stands in for it, runs to its end, and
     then every address is `451`. Before the vault's report arrives every address keeps its ordinary row.
     After it, an address on which the two tables differ is `451`. Point 11 has the table.
   - *What a restricted vault sends:* its handshake, which names the hash of its report, and the report
     itself. It sends no snapshot and no renewal of one, no stop, no roster, no configuration and no
     lift. It acknowledges no delivery and refuses none for good: it defers every one.
   - *The way out is the lift,* signed by the threshold of owner keys over both tables and over a choice for
     each difference that no signature settles. The operator places it on the edge first and then on the
     vault. The edge refuses a lift whose hashes do not fit its own table as it stands, or that leaves a
     difference out. It applies the lift in one durable write and is NORMAL. The vault then passes the same
     check as after any start, serves, and issues a snapshot. Only then is the spool handed over, and only
     then can anyone send.
   - *A roster that waits stops nothing.* The lift is judged under the roster in force at each host.

   Awaits the CEO (WB-09): may a file that an owner signed, placed on a host by its operator, change that
   host's state? On a "yes" the lift, the roster, the configuration and the owners' list of point 2 reach
   the edge as written. On a "no" the owner device must become an identity that the hosts accept, which
   must still be designed for the edge as well as the vault.

   Awaits the CEO (WC-11): after a restart, may the vault serve members while the edge is out of reach? On
   a "no", which design C recommends, the vault serves nobody after any start or lift until it has reached
   the edge and passed the check. On a "yes" it serves without the check, a device revoked since an unseen
   rollback could get in, and design C needs a rule for that which it does not have. Reception by the edge
   is the same with either answer.
9. **The edge survives its own restart during an outage.** It unseals its keys from the TPM (ADR-015) and
   resumes from the snapshot on its volume. On a rebuilt edge the pin store also holds the moment the
   list was accepted, the state of each account, and whether the edge is HOLDING. So a restart neither
   extends the 16 days nor ends them, and does not end HOLDING.
10. **Current authority, defined once.** It has two levels.

    The edge has *authority for the install* when both of these are true:
    - it has installed and acknowledged a snapshot issued in the last 36 hours;
    - it is NORMAL toward the vault, not HOLDING (point 8).

    It has *authority for an account* when it has authority for the install, the account is *live*, and the
    edge holds an unexpired KeyBundle for the account. On an edge that was never rebuilt every pinned
    account that has not ended is live.

    | Act | Needs |
    |---|---|
    | Sending (ADR-018 point 8) | Authority for the account. After a rebuild also the vault's word that it has sent every suspension it holds, which only a serving vault can give (design A, section 3, event 16) |
    | A device link | Authority for the install, and the account is live |
    | Enrolling a new account | Authority for the install, and the install is *open*. A new account has no KeyBundle yet |
    | A route change by a member | Authority for the install, the account is live, and the install is *open* if the address is not in the table yet |
    | Recovery | Authority for the install. The one exception, below, is not in force |

    *Rebuilding and open.* A rebuilt install is *rebuilding* while at least one line of the owners' list is
    held. When every line is live or ended it is *open*. The edge works this out from the lines it has
    stored. Nobody declares it, no clock runs, and the vault cannot bring it about. An empty list, at first
    setup, is open at once.

    *What the edge takes while rebuilding* is the table of events of design A, section 3, which is part
    of this record. In short: it refuses a chain, link, reset or KeyBundle for a held account that does
    not lead to the listed head; a grant for an account or an address that is not in the table, whoever
    signed it; and a grant that adds a domain or, **[CEO decides]**, sets a catch-all. Everything else
    follows its ordinary rule. A stop or a suspension is taken whether the install is *rebuilding* or *open*,
    but not while the edge is HOLDING, when it applies none from the vault before the lift (point 8). So one
    member who gives no
    card stops every new alias and account until the owners end that account or rebuild again.

    > **Conditional, not in force: one absent member.** Awaits the CEO (WA-10, part 3, and WB-09). On a
    > "yes" to both, the edge takes, while *rebuilding,* an `account` or `address` grant for an account or
    > an address outside the table, if the threshold of owner keys signed it and it came in a file placed
    > on the edge. Enrolment then needs "the install is *open*, or the account's grant came by file". The
    > rules are in the box of design A, section 3. On a "no" to either, the edge refuses every such grant
    > until the install is *open*, by file too. Open on a "yes": a serving vault does not learn of an
    > alias added so, and its next snapshot lacks it (design C, "Open after round 2", item 3). At the edge
    > the omission changes nothing (point 1).

    *Recovery while the edge is lost or rebuilding: not in force.* It waits for the CEO's answers on WB-09 and
    WC-11, since the only fact that could tell the vault that the edge is lost reaches it by file, and a vault that
    restarted serves nobody without the edge. Until both are answered the refusal after 36 hours, below, holds here
    too. What design A asks for: a member with the words and no device needs a fresh app
    to make the card that the owners' list is built from. So a vault that is serving would allow recovery while
    the edge is lost or rebuilding, although it holds no fresh acknowledgement. The card and the list would then
    record what the edge would have (design A, section 9, open point 5). A vault that is CHECKING or
    RESTRICTED runs none. On an account that is closed after a lift the path stays shut until the form of
    the owners' approval is settled (XA-08). *A reset with no vault in reach:* Not settled; see design A,
    section 9. This point is not rewritten.

    While the vault holds no acknowledgement younger than 36 hours, it refuses route changes, enrolment,
    device links and recovery, and holds submissions. Recovery is included because it adds a device and may
    be followed by a reset, and the edge must record both. The cost: a member cannot recover while the edge
    has been out of reach for 36 hours, whether or not it is lost.
11. **What the edge answers at `RCPT`,** for each kind of recipient in each state. The `+tag` is stripped
    first (ADR-013 point 3). On an edge that is NORMAL and was not rebuilt:

    | Recipient | Snapshot fresh | Vault away, snapshot valid | Snapshot expired |
    |---|---|---|---|
    | Exact match, active, with a valid pin and KeyBundle | accept | accept | `451` |
    | No holder record, resolved through a catch-all **[CEO decides]** | accept | accept | `451` |
    | No holder record, and no catch-all | `550 5.1.1` | `550 5.1.1` | `451` |
    | Killed by its member | `550 5.1.1` | `550 5.1.1` | `451` |
    | Stopped by the vault | `550 5.1.1` | `550 5.1.1` | `451` |
    | Its account was ended by the owners, and the address was not moved | `550 5.1.1` | `550 5.1.1` | `451` |
    | Account suspended (this does not change routing, ADR-018 point 7) | accept | accept | `451` |
    | No pin, or no valid KeyBundle | `451 4.7.0` | `451 4.7.0` | `451` |
    | Holder record whose grant cannot be verified | `451` | `451` | `451` |
    | Mailbox flagged full, or the account's remaining share of the spool cannot hold this message (ADR-019 point 3) | `452 4.2.2` | `452 4.2.2` | `451` |
    | Holder record in a domain that has been retired | `[OPEN]` | `[OPEN]` | `451` |

    *On a rebuilt edge* (design A, section 3). This replaces the earlier column "Rebuild". Before the edge
    has accepted the list it has no listener, and senders try again.

    | Recipient | While the list or a snapshot is valid | After both have ended |
    |---|---|---|
    | Address of a *live* account | The table above. A KeyBundle is served only if the account's current AIK signed it and its version is at least the floor in the list; otherwise `451 4.7.0` | `451` |
    | Address of a *held* account | `451`, never `550`, never the catch-all. No time limit | `451` |
    | Address of an *ended* account | `550 5.1.1`, until an owner moves it to a live account | `451` |
    | Address not in the list, install *rebuilding* | `451`, never `550`, never the catch-all | `451` |
    | Address not in the list, install *open* | The table above: `550 5.1.1`, or the catch-all where V1 has one | `451` |

    *While the edge is HOLDING* (design C, section 3.1):

    | Case | Answer |
    |---|---|
    | The vault's report has not arrived | The ordinary row, as with the vault away |
    | The report is there, and the two tables agree on the address: the same holder, serial, state and stop flag, and the account live in both. An address that neither side holds agrees if the catch-all of its domain agrees | The ordinary row |
    | The account is live on the edge and absent from the report | The ordinary row. The route is not in doubt, and the mail stays in the spool until the lift |
    | Any other address on which the tables differ. A newer pin, KeyBundle or device list on the edge is not a difference | `451` until the lift |
    | The snapshot, and the time in which a list stands in for it, have ended | `451` for every address |

    - An address that has a holder record is never resolved through the catch-all, whatever its state
      (ADR-013 point 3).
    - An address whose text a rebuilt edge does not have yet is found by its commitment (design A, section
      6), so it is not taken for an unknown one.
    - The two `[OPEN]` cells are carried forward as FX-36 in `spec/review/second-review/resolutions.md`.
    - A plain `451` has no enhanced code here. The records had `451 4.3.0` for a rebuild. The spec has no
      such code, so it is not used until one is chosen ("Open", item 2).
    - With an expired snapshot the edge keeps listening and answers `451` for every recipient, after a
      restart as well. This replaces the rule of B3.2 that the edge does not listen without an unexpired
      Directory.
    - "Accept" is still subject to the limits on the sender and the message (ADR-008 point 6, ADR-019
      point 3). They go on applying while a list stands in and while the edge is HOLDING.

### Numbers still to set

- **The published load of demonstration 1:** the rate, the sizes and how many sender networks it comes
  from. No record sets it. It is listed as open in `adr/000-decisions.md`, and the CTO sets it in the test
  plan from a measurement. On the records' own figures, a load from one sender network reaches the cap of
  ADR-008 point 6 and is refused near day 5.
- **How long the vault waits in CHECKING** before it alerts the operator (design C, section 7).
- **The shortest pause between two snapshots** that follow a change (design C, section 7). None is needed
  for safety. At 250 accounts and 5,000 aliases the cost of a snapshot after each change must be measured.
- **The largest report, edge report and lift** that a host will parse (INV-5; design C, section 7).
- **Values in use with no source.** Each is a starting value, judgment, and none goes into a wire type
  before it is set (ruling X-38):

  | Value | Where | What will set it |
  |---|---|---|
  | A jump of at most 1,000 in the version | Point 3 | The most snapshots the vault issues in a day in the pilot, against the longest break after which it must still be accepted |
  | 6 hours before the notice that the vault is unreachable | Point 5 | How long ordinary breaks and restarts last in the pilot |
  | 70% and 90% of the spool | Point 5 | How fast the spool fills in the M5 load test, against the time an operator takes to act |
  | 4 notices a day | Point 5 | Notices per day in the outage and restore demonstrations |
  | 36 hours for the age of an acknowledgement | Points 3 and 10 | The gaps between acknowledged snapshots in the pilot |
  | "At least hourly" for the horizon | Point 4 | The cost of the calculation at 250 accounts, and how far a horizon moves in an hour |
  | 7 days for the measured rate | Point 4 | How much the rate varies from day to day in the pilot's mail |

## Alternatives

- **A 7-day Directory, as the spec has it,** and a lower promise in FR-3. Rejected by the CEO.
- **No expiry on routing at all,** since grants carry the authority (the reviewer's option in R-08). A
  route revoked during an outage would then live without limit.
- **A longer snapshot,** for example 30 days. A longer promise, and a longer life for a stale route.
- **A restricted vault that extends the snapshot** (ruling X-25). Dropped by design C. The promise of 14
  days does not need it, since it is counted from the last refresh. Bringing it back takes one frame and
  one rule.
- **A snapshot carried to a rebuilt edge by file.** Dropped by designs A, B and C. The owners' list
  stands in for it, and is newer.

## Consequences

- A stale route can live for up to 16 days during an outage. Reception is traded for that.
- **A long restriction loses mail.** An address that differs is deferred from the report to the lift, and
  senders give up after about 5 days. For all addresses reception ends 16 days after the last snapshot was
  issued, or on a rebuilt edge 16 days after it accepted the list. The return of a restricted vault does not
  reset that clock (design C, section 4, row 12).
- **A lost edge loses mail** if more than about 5 days pass before the new one accepts the list. The mail of
  a held account is deferred with no time limit, and bounces in the same way.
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
    link and a recovery, and holds a submission. On a "yes" to WB-09 and WC-11, and once "Open", item 4, is
    settled, a serving vault allows the recovery for an edge that is lost or rebuilding;
  - a new account with no KeyBundle can enrol when the edge has authority for the install and the install is
    open; while *rebuilding* a grant for an address or an account outside the table is refused, whoever
    signed it, through the vault and by file;
  - with the list and no snapshot a live account receives, a held one gets `451`, and every submission,
    link, recovery and enrolment at the edge is refused or deferred; after 16 days with no snapshot every
    address gets `451`, after a restart too; a first snapshot that ends before those 16 days does not end
    reception;
  - a snapshot in a hand-over file is refused; a grant older than the rebuild epoch is ignored and named in
    the acknowledgement;
  - the vault signs no second snapshot before the first is acknowledged; a repeat of the snapshot in force
    is acknowledged; after a refusal the next one is signed at the daily time; a version more than 1,000
    above the one held is refused;
  - an alias made while the edge is out of reach shows as pending until the edge acknowledges it;
  - an edge that is HOLDING hands over nothing, installs no snapshot, and receives as before until the
    report arrives; after it an address on which the tables differ gets `451`, and one whose account the
    report lacks is accepted; HOLDING survives a restart, and ends only with a valid lift; when the snapshot
    expires during a restriction every address gets `451`;
  - a snapshot that omits a suspension does not lift it;
  - a stop on a route is still in force after a rebuild in which the vault does not send it;
  - after a loss of contact longer than 36 hours, each kind of move waits for the previous account's older
    records, a move for another account goes through meanwhile, and the held move is reported;
  - each trigger of point 5 sends a notice that names no account; an unsealing failure sends one unsigned;
    with more triggers than 4 in a day an unsealing failure or an expiry is not crowded out; a full mailbox sends its own
    notice once, not again until the flag has cleared, and no "horizon is short" notice.

## Revisit trigger

Measured outages in the pilot; a request for a longer promise; any change to KeyBundle lifetime.

## Open

1. *The clock and the moment of issue (VB-18).* The expiry is 16 days after issue, and the edge refuses one
   that is more than 16 days ahead. An edge whose clock is behind by more than the time of the transfer
   refuses every snapshot. The snapshot also has no field for its moment of issue, although points 2 and
   10 count from it. Working reading (X-63); needs the CEO's yes through SCR-003; not in force: no new field; the
   edge allows the 5 minutes of skew of B3.3 and takes the moment of issue as the expiry less 16 days; the edge's
   clock counts, so an edge whose clock is ahead receives for that much less than 14 days. Point 10 has two rules
   of 36 hours: the edge's counts from the moment of issue, and the vault's from the acknowledgement it holds.
   Until an answer is accepted, the 14 days are not safe in the ordinary case.
2. *The enhanced code of plain `451` (VA-22).* Design A leaves it to the table of point 11, and no ruling
   gives one. It is to be fixed with the SMTP reply table. Working reading (X-53); needs the CEO's yes through SCR-003; not in force: the bare
   code stands until then.
3. *The two `[OPEN]` cells* for a retired domain (FX-36). Working reading (X-53); needs the CEO's yes through SCR-003; not in force: a
   temporary reply, and not `550 5.1.1`, which was the CTO's earlier leaning.
4. *How a vault knows that the edge is lost,* and not only out of reach (point 10). Past 36 hours it refuses
   recovery in the one case, and design A would have it allowed in the other. Design A gives the rule and no fact
   behind it. Until WB-09 and WC-11 are answered the vault refuses in both.
5. *The horizon of an address that is held, or deferred while HOLDING.* Point 4 has no term for either, and
   no design gives one.
6. *Which notice carries three alerts:* a damaged commit record (ruling X-32); a snapshot or manifest that
   the edge discards as faulty (design C, section 3.2, V5); a sender network at its cap (VB-25). The first:
   Working reading (X-59); needs the CEO's yes through SCR-004; not in force. The second is open. The third:
   Working reading (X-44); needs the CEO's yes through SCR-003; not in force.
7. *The gate of point 8 and records kept after damage.* The gate waits for "no record committed before the
   reconnection". X-32 keeps records whose commit record is damaged, and no rule says whether the gate
   waits for them. Working reading (X-59); needs the CEO's yes through SCR-004; not in force: it waits for them too. It
   follows the CEO's answer on X-32.
8. *The first snapshot at an edge that holds none* (point 3). The bound of 1,000 has nothing to compare
   with at first setup or after a rebuild. No design says which first number the edge takes.

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B0.5 | "**Directory:** the vault-signed routing table pushed to the edge. It holds no keys." | "**Routing snapshot:** the routing table, pins, KeyBundles and flags that the vault signs as carrier and sends to the edge. It holds no private key. Authority lies in the grants and pins inside it." |
| B1.1, FR-3 | "spool ciphertext for at least 14 days while the vault is down." | "receive and spool ciphertext for at least 14 days after contact with the vault is lost, when the last refresh was no more than 48 hours old and no key, certificate or storage limit ends sooner. Accepted mail is never deleted because of its age." |
| B3.2 | "`edge-smtpd` will not listen without a Directory whose `expires_at` is in the future." | "`edge-smtpd` listens once the edge holds a configuration that lists its own keys and, on a new or rebuilt edge, the owners' list. With no valid snapshot, and no list that stands in for one, it answers `451` for every recipient." |
| B3.2 | "No account is served until it has been migrated." | Added after it: "and until the vault has compared notes with the edge and found nothing that it signed, stored or sent and does not remember." Awaits the CEO (WC-11). ADR-007 owns the vault's side |
| B3.3 | "keep spooling up to the spool limit or 14 days, then reply `452 4.3.1`, and raise a canary alert." | "keep receiving until each account's reception horizon. Reply `452 4.3.1` when the spool is full and `451` when the snapshot has expired. The edge alerts the operator directly." |
| B3.3 | "**Directory expired or KeyBundle invalid:** `451` for the affected mail, never a plaintext fallback." | "**Snapshot expired:** `451` for every recipient. **KeyBundle invalid:** `451 4.7.0` for that account. Never a plaintext fallback." |
| B5.1 | "version, expires_at (≤ 7 days ahead)," | "version, expires_at (16 days after issue)," with the contents of point 1. Whether it needs a field for the moment of issue is open (VB-18; working reading X-63, not in force) |
| B5.1 | "it rejects a Directory whose expiry is more than 7 days ahead." | "it rejects a snapshot whose expiry is more than 16 days ahead, or whose version is more than 1,000 above the one it holds, and acknowledges a repeat of the one it holds." How a clock offset is allowed for is open (VB-18; working reading X-63, not in force) |
| B5.1 | "An unknown or killed alias → `550 5.1.1` at `RCPT`, never after `DATA`, which avoids backscatter." | The same, with "Point 11 of ADR-016 has the answer for every state. While an install is rebuilding, or the snapshot has expired, an unknown address gets `451`." |
| B5.3 | "Directory { signed: Vec<u8> }," | "Snapshot { signed: Vec<u8> }," and new frames: its acknowledgement; the vault's handshake that names its state and its report; what the edge shows at each handshake; the report and the edge report. Names in `spec/evp.md` |

The words "or 14 days" in B5.3 are owed by ADR-008. The exceptions to INV-4 (WB-09) and INV-11 (WA-10) are
owed by ADR-015, only on a "yes".

## Findings against this record

| Finding | State |
|---|---|
| VA-06 | Answered here in point 10, "Rebuilding and open"; design A, section 5 |
| VA-15 | Answered here in point 10; design A, section 3, events |
| VA-16 | Closed as an attack in design A, section 5. A needless rebuild still costs an outage of reception |
| VA-18 | Answered here in point 11: only the floor in the list decides which KeyBundle is served |
| VA-20 | Answered: the window of 7 days is gone (point 10). A held account's mail still bounces after about 5 days (Consequences) |
| VA-22 | The enhanced code (point 11; "Open", item 2): Working reading (X-53); needs the CEO's yes through SCR-003; not in force |
| VA-23 | Answered here: the values are marked and listed under "Numbers still to set" (ruling X-38) |
| VA-25 | Answered for suspensions here in point 10; design A, event 16. `spec/evp.md` names the frame (ruling X-39) |
| VB-01 | Answered here in point 11 (ruling X-30) |
| VB-03, VB-04, VB-05, VB-09, VB-10, VB-11 | Answered in design C, section 5; the edge's part is point 8 here |
| VB-06 | Answered in design C, section 5; point 11, "While the edge is HOLDING" |
| VB-08 | Answered in designs A, B and C, section 5; point 2 here |
| VB-12, VB-21, WC-04 | VB-12: working reading X-60, not in force. VB-21, a lost spool: put to the CEO (`resolutions.md`, list C). WC-04 is open where VB-12 is. The comparison of point 8 rests on the edge's hand-over list, which a lost spool takes with it |
| VB-14 | Second part: the table is in ADR-018 point 6 (ruling X-42). That the edge goes on trying what it had accepted is settled while HOLDING (point 8). For an ordinary outage: Working reading (X-42); needs the CEO's yes through SCR-005; not in force. First part: put to the CEO (`resolutions.md`, list E) |
| VB-17 | Working reading (X-62); needs the CEO's yes through SCR-003; not in force. Until then points 4 and 11 give an account flagged full the horizon "now" for the whole outage |
| VB-18 | Working reading (X-63); needs the CEO's yes through SCR-003; not in force. Points 1, 3 and 10 ("Open", item 1). Design C needs no answer for its report, which has a field of its own |
| VB-19 | Put to the CEO (`resolutions.md`, list E). After a restart the edge cannot count what each sender network holds, so demonstration 1 can pass in one build and fail in another |
| VB-20 | In part. A restricted vault gives one answer, defer (point 8). Refusals in ordinary running: Working reading (X-64); needs the CEO's yes through SCR-004; not in force. One can hold a move at the gate until then |
| VB-23 | Put to the CEO (`resolutions.md`, list E). One edge is assumed |
| VB-25 | Working reading (X-44); needs the CEO's yes through SCR-003; not in force. Points 4 and 5 carry it so marked |
| VB-26 | Answered here: the values are marked and listed under "Numbers still to set" (ruling X-38). The order of the triggers of point 5 after the first two is not ruled |
| VB-27 | Working reading (X-53); needs the CEO's yes through SCR-003; not in force. It gives the order of the rows of point 11 in two tiers, names the three rows that the table lacks, and says where the missing replies come from |
| VB-30 | Put to the CEO (`resolutions.md`, list E). No process is named that sends the unsigned notice. "Ordinary alerts" is not defined (point 5) and is not ruled |
| VB-35 | Answered in design A, section 5; Consequences |
| VB-36 | Answered in ADR-008 point 1 (ruling X-49). Point 4 has the term for one account |
| VB-37 | First item: answered in point 10. Third item, the `[OPEN]` cells: working reading X-53, not in force |
| WA-09 | Answered in design A, section 5; point 11, the row for an *ended* account |
| WA-10 | Awaits the CEO. Points 2 and 10 |
| WA-13 | Answered here in points 8 and 10; design A, section 3, "While the edge is holding" |
| WB-06, XA-03, YA-05, YA-06 | Answered here in points 2, 4 and 11; design A, section 3, "The list stands in for the snapshot" |
| WB-09, YB-01 | Awaits the CEO. Point 8 |
| ZB-01 | Open. The wording of the sentence for INV-4 (ADR-015) |
| WC-01, XC-06 | Answered here in point 8: a lift that is applied is remembered with its report; design C, section 3.3 |
| WC-03 | Answered here in point 11: ordinary rows until the report arrives |
| WC-05 | Answered in design C, section 3.7, and design A. "Fails for good" in point 8 follows ADR-019 point 7 |
| WC-07, WC-18 | Answered in design C, section 3.4: the report is a record of its own and not a snapshot |
| WC-08 | Answered in design C, section 3.4: which host checks which field of a lift |
| WC-11, YC-03 | Awaits the CEO. Point 8. The cost is stated in design C, section 9 |
| WC-13, XC-04 | Answered here in point 1, "When one is issued" |
| WC-15 | Answered here in point 11, third row of the last table |
| WC-19, XC-05 | Answered here in point 3 for the bound of 1,000; design C, section 3.5. Residual: an edge host can force a restriction |
| WC-20 | Answered here in point 8 (a configuration that names a vault after none); design C, E2 |
| XA-04, YA-02, YA-03 | Awaits the CEO (WA-10 and WB-09). Point 10, the marked paragraph |
| XA-06, YC-01, ZA-01, ZA-02, ZA-03, ZC-01 | Not settled or open (design A, section 9). Point 10 is not rewritten for them |
| ZC-02 | Open (design C, "Open after round 2", item 5; ADR-007) |
| XA-08 | Open. The form of the owners' approval (point 10) |
| X-2 (point 4) | Applied in point 11. The column for a rebuild is replaced by design A |
| X-3, X-24 | Applied in point 10, except what they say about a rebuild and a restricted vault, which designs A and C replace |
| X-4 | Applied in point 4. Its point 5, the published load, is open |
| X-9 (point 5), X-20 (points 1 to 4), X-29 (points 3, 11 and 16) | Replaced by design A (points 10 and 11) |
| X-12 (points 1 to 3) | Applied in points 1 and 3 |
| X-12 (point 5), X-15 (points 1 to 5 and 7), X-25 (points 1, 2, 4 and 5) | Replaced by design C (point 8) |
| X-15 (point 9) | Applied in point 8 |
| X-16 (points 1 and 2) | Replaced by design A, section 3 (points 10 and 11) |
| X-16 (point 5), X-29 (point 1) | Replaced by design B: a waiting roster blocks nothing, and each host counts alone (points 5 and 8) |
| X-25 (point 3) | Applied in point 1 |
| X-27 (point 6) | Applied in point 3 |
| X-28 (point 4), X-29 (point 7) | Applied in point 5 |
| X-28 (point 9) | Applied in point 11: plain `451` where no ruling gives a code |
| X-30 | Applied in point 11 |
| X-31 | Applied in point 8 through ADR-018 point 6 |
| X-32 | Its exception to the directive awaits the CEO (X-32), in ADR-019. On a "yes" the edge delivers records kept after damage. On a "no" it does not, and ADR-019 has to say what becomes of them. Two seams are open here ("Open", items 6 and 7) |

## History

*2026-12-28, from the redesigns.* Where the record and a design differed, the design won. Removed:

- the "four things" that a restricted vault sent, with its acknowledgements and its *renewal of the
  snapshot's expiry* (point 8), and the condition "has not declared itself restricted" (point 10);
- the *rebuild of up to 7 days* that ended by receipt checks, with confirmations and replayed grants (point
  10), and the column "Rebuild" with `451 4.3.0` (point 11).

Cut from V1. This record never carried them, and does not take them up:

- supplements (a second owners' list in one epoch);
- the `finished` mark;
- the words-only path and `recovery_hash`;
- `allowlist_hash`;
- configurations behind a waiting roster link;
- the routing snapshot by file;
- organisation recovery.
