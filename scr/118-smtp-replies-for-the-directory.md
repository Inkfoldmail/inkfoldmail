# SCR-118: The replies of `RCPT` that the Directory needs

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-31**, as written, after the CTO's whole read and a Fable 5.2 check of the whole text. Card T12c3a (pull request 357) builds rows 42 to 45. Nothing in it is cryptographic
  read it whole and a Fable 5.2 check of it is back. Not reviewed by a human cryptographer
- Date: 2026-12-30
- Author: agent for the CTO (Sonnet 5.6)
- Spec sections changed: B5.1 (the SMTP replies at `RCPT`)
- Protected parts touched (B0.9): "the SMTP state machine, extensions and smuggling rules (B5.1)"
- Cards: T12c3a; T12c5b1 and T12c5b2
- **Overlap:** this is the first point that SCR-003's appendix gives to a part f; that part keeps the rest.

It amends two accepted requests, SCR-029 and SCR-088. Their files are not edited by this one: the two parts below are the text
that they gain once this request is accepted.

## Part 1: `scr/029-smtp-session-replies.md`

In the header, at the end of the "Status" bullet, add:

> Amendment 2, at the end (2026-12-30), adds rows 42 to 45. **Its status: proposed; working reading of the CTO, 2026-12-30.** Not reviewed by a human cryptographer

In "Replies of later cards, not in this table", the line "An expired Directory. B3.3 has `451` for "Directory expired or KeyBundle invalid", without an enhanced code." gets at its end: "Amendment 2, row 42."

At the end of the file, add:

### Amendment 2 (proposed; working reading of the CTO, 2026-12-30)

Status: **proposed; working reading of the CTO, 2026-12-30.** Cards may be drafted and built on it; nothing of it is accepted until it has been read whole and checked. Four rows are added to the table "`MAIL` and `RCPT`", for card T12c3a, which answers `RCPT` from the file of the Directory (SCR-088). Each gets the bytes of row 21, `451 4.7.0`, so no new reply text comes in. None of them applies to bare `<Postmaster>`, which stays `250 2.1.5` (rule 11). The checks of rule 17 that come before the lookup still apply to rows 42 to 45.

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 42 | The Directory has expired: every `RCPT` except bare `<Postmaster>`, without a lookup, bad syntax and a path that is not ASCII included. A transaction whose `RCPT` was accepted is finished | `451 4.7.0` | goes on | The code `451`: B3.3, "Directory expired or KeyBundle invalid: `451`" (`spec/SPEC.md:331`). `4.7.0`: the row of INV-6, "`SealError::NoKey` → `451 4.7.0`", verified by "an expired-Directory fixture" (`spec/SPEC.md:199`); SCR-088, test 8, "expiry while running gives `451 4.7.0`" (`scr/088-directory-bytes.md:221`); SCR-088, decision 8 (`:164`) |
| 43 | The edge cannot read its clock at `RCPT` | `451 4.7.0` | goes on | No text names the reply. `plan/status/T03f.md:22`: do not call `decide` or `find` then. T33c answers `NoClock` with `451 4.7.0` (`plan/tasks/T33.md`, T33c, deliverables 2 and 3). One reply text for one class of fault: the CTO's *judgment*, medium confidence (`4.3.0` would be truer to RFC 3463's words, at the cost of a new reply) |
| 44 | The lookup at `RCPT` is not done within the deadline, 5 s ("the CTO's judgment, a starting value for test installs") | `451 4.7.0` | goes on | OP-23 of card T12: what is answered when it passes "needs an SCR". The client waits 5 minutes for `RCPT` (RFC 5321, 4.5.3.2.3, `vectors/third-party/smtp/rfc5321.txt:3633`). T33c counts a passed deadline as `NoKey` (`plan/tasks/T33.md`, T33c, deliverable 4). Never `550`, and never "unknown" |
| 45 | `postmaster@` one of our domains, `postmaster+tag@` too, without a row of its own, while `edge.postmaster` has no row | `451 4.7.0` | goes on | *Judgment*, medium confidence. **Departs from the letter of SCR-088, decision 2** (`scr/088-directory-bytes.md:81`: it goes to `edge.postmaster`, "which is then looked up like any address", which would say `550`), because RFC 5321, 4.5.1 (`rfc5321.txt:3398-3402`) has such a `RCPT` "MUST be supported", and a fault of the operator's must not refuse postmaster mail for good |

**What each temporary answer costs.** A `451` loses nothing while the sender keeps trying. When the sender gives up, the message bounces, and nothing tells the edge. RFC 5321, 4.5.4.1 (`rfc5321.txt:3703-3714`): the retry interval "SHOULD be at least 30 minutes", "the give-up time generally needs to be at least 4-5 days", and the parameters "MUST be configurable", so no time is promised. Row by row:

- **42:** from the expiry until a new Directory arrives, every sender of mail for every address of the install is turned away for now; after its give-up time it bounces. SCR-088, decision 4, has an error line and a metric for a refused Directory; the metric is not built yet, and no alert reaches the vault (part c of SCR-004).
- **43:** the same, for as long as the clock cannot be read.
- **44:** one recipient waits for the sender's next attempt; a fault that stays turns into row 42's cost for every recipient it hits.
- **45:** mail to `postmaster` of a domain without a row waits, and bounces after the sender's give-up time, as long as `edge.postmaster` has no row. The start does not check for the row (card T12c5b1 checks the domain only).

**Not reviewed by a human cryptographer.** Rows 42 and 43 rest on the Directory's signature check and on its `expires_at` (SCR-088): that check has not been reviewed by a human cryptographer (B6.9 stays owed before real mail). Test installs only (SCR-088, P3 and P8).

**Not decided here:** the reply at the end of a message to a transaction whose only account is missing behind `<Postmaster>` (rule 11 says `451`; the cards T12c4d and T12c4e build it); a planned stop; a null MX; the allowlist.

## Part 2: `scr/088-directory-bytes.md`

In the header, after the "Status" bullet, add:

> - **Amended on 2026-12-30** (proposed; working reading of the CTO, 2026-12-30): in decision 8, the parenthesis on `4.7.0` now names SCR-029, Amendment 2, row 42. Before, it said that the code was not ruled, while test 8 of this request already asked for `451 4.7.0`; in decision 2, the case of an `edge.postmaster` without a row

In decision 8, the table, the row "Expires while it runs" (line 164 on `main`), replace

> (T12's recommendation in OP-24, not ruled; SCR-029 leaves the code open)

with

> (SCR-029, Amendment 2, row 42; the CTO's working reading of 2026-12-30)

In decision 2, the bullet on `<Postmaster>` (line 81 on `main`) gets at its end: 'If `edge.postmaster` has no row, `postmaster@` one of our domains, with or without a `+tag`, gets `451 4.7.0` and not `550` (SCR-029, Amendment 2, row 45; the CTO's working reading of 2026-12-30).'

No other sentence of SCR-088 changes; test 8 (line 221) stands.
