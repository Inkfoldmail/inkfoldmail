# ADR-016: Receiving while the vault is away

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-01 and R-08, and the
  directive's rules "During an outage". The text here has not been accepted.
- Resolves: findings AF-01, R-08. Related: ADR-002, ADR-008, ADR-013, ADR-015, ADR-019.
- Date: 2026-12-28

## Context

FR-3 promises that the edge receives mail for at least 14 days while the vault is unreachable. The spec's
routing data expires after at most 7 days and only the vault can renew it, so the promise could not be
kept. The CEO decided to keep the 14 days, with a signed, receive-only routing snapshot installed and
acknowledged daily and valid for 16 days, and to state the guarantee against the shortest remaining
lifetime of everything reception depends on.

## Decision

1. **The routing snapshot.** Once a day the vault sends the edge a snapshot: the grants for every
   address (ADR-013), each account's pin and KeyBundle (ADR-001), stop flags, each account's quota state,
   a version and an expiry 16 days after issue. The vault signs it as the carrier. Authority stays in the
   grants and pins inside it, which the vault cannot forge.
2. **Receive-only.** A snapshot lets the edge accept mail for the destinations in it. It carries no
   authority to send mail, to enrol a device or to change a route.
3. **Installed and acknowledged.** The edge verifies a snapshot, writes it to its persistent volume and
   answers with a signed acknowledgement of the version. If the vault sees no acknowledgement within 36
   hours it alerts the admins. If the edge receives no snapshot for 36 hours it alerts the operator
   directly (point 5).
4. **The reception horizon.** For each account the edge computes the earliest of: the snapshot's expiry;
   the expiry of that account's KeyBundle (ADR-002); the expiry of its own TLS certificate; and the day
   the spool would fill at the measured rate of the last 7 days (ADR-008). That date is the account's
   reception horizon. The promise is stated as: *the edge receives for an account until its reception
   horizon, which is at least 14 days after the last daily refresh when nothing else expires sooner.*
   `doctor` and the edge's metrics report the horizon, and the edge alerts when any account's horizon is
   under 14 days.
5. **An alert that does not pass through the vault.** The owner-signed configuration names an operator
   address outside the install's own domains. The edge itself sends a fixed-text notice there, with no
   message content, when the vault has been unreachable for 6 hours, when a horizon is short, when the
   spool passes 70% and 90%, and when key unsealing fails. At most 4 notices a day.
6. **While the vault is away, the edge:**
   - accepts mail only for destinations that were authorised before contact was lost;
   - answers `451` for a destination whose grant, pin or KeyBundle has expired or cannot be verified. It
     never answers `550` because it is unsure;
   - accepts no submissions, no enrolment and no route change. All three need current authority;
   - applies at once every revocation and stop flag it already holds.
7. **A revocation that did not reach the edge** leaves the old route working until its authority
   expires, at most 16 days. This is stated in the threat model as the cost of receiving without the
   vault.
8. **On reconnection, reconcile first.** In this order: the edge installs every revocation, stop flag
   and newer grant the vault holds; the edge delivers its spool, each message to the account it was
   accepted for; only then does the edge accept a reassignment of any address. Mail in the spool is
   never delivered to a different account than the one it was accepted for.
9. **The edge survives its own restart during an outage.** It unseals its keys from the TPM (ADR-015) and
   resumes from the snapshot on its volume.

## Alternatives

- **A 7-day Directory, as the spec has it,** and a lower promise in FR-3. Rejected by the CEO.
- **No expiry on routing at all,** since grants carry the authority (the reviewer's option in R-08). A
  route revoked during an outage would then live without limit.
- **A longer snapshot,** for example 30 days. A longer promise, and a longer life for a stale route.

## Consequences

- A stale route can live for up to 16 days during an outage. Reception is traded for that.
- The edge gains one narrow way to send mail on its own: the operator notice. It is a fixed template,
  rate-limited, signed as the install and never as a member.
- The spec text changes through `scr/001` (FR-3), `scr/003` (the receive path) and `scr/004` (EVP).
- Demonstration 1 of the CEO's five tests this record: disconnect the vault just before the daily
  refresh, reboot the edge on day three, receive through hour 336 at the published load, reconnect, drain
  while new mail arrives, and account for every accepted message.

## Revisit trigger

Measured outages in the pilot; a request for a longer promise; any change to KeyBundle lifetime.
