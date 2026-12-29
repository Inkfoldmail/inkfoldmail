# SCR-040: `doctor`, checks that could not be made

- Status: accepted by the CTO under the CEO's delegation on 2026-12-28, after one Fable 5.2 check of the first draft and the CTO's read of the whole corrected text. The corrected text had no second check at acceptance (no protected part is touched); it was read independently in the review of pull request 28. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: drafted for the CTO by a subagent (Opus 5.6)
- Spec sections changed: B5.12, the paragraph and list on `inkfoldmail doctor`. Affected, its text not changed: B5.10, what "once `doctor` passes" means
- Protected parts touched: none. `doctor`, B5.10 and B5.12 are not in the list of B0.9 (`spec/SPEC.md`, lines 152 to 161), and no invariant changes
- Human review needed: none beyond the CTO, who accepts under the CEO's delegation (`CLAUDE.md`, the SCR rule). No protected part is touched, so the Fable 5.2 check of this draft was extra and not a condition
- Sources: the task card T44 at commit `e084e61` (branch `38-card-t44`, not on `main`), part T44a, its rulings and its open points OP-7, OP-8, OP-13 and OP-31; RFC 5782; the Fable 5.2 check of the first draft and the CTO's rulings on it, 2026-12-28

"Card, l." is a line of `plan/tasks/T44.md` at that commit. "Spec, l." is a line of `spec/SPEC.md` on
`main`. "RFC 5782, l." is a line of the RFC Editor's text file.

## Summary

B5.12 lists what `doctor` checks and says when it fails. It has no word for a check that could not be made.
This request adds two outcomes beside PASS and FAIL: `NOT CHECKED`, when the operator gave nothing to check,
and `NOT CHECKED YET`, when this version cannot make the check. It says what each does to the exit code.

## The gap

- *Observed:* the only rule on the result is "exits non-zero on any FAIL" (spec, l. 866). By that letter a
  check that nobody made does not stop a success.
- *Observed:* B5.12 asks for "forward-confirmed reverse DNS on IPv4 and IPv6" (spec, l. 867) and for "Spamhaus
  ZEN, Barracuda and SpamCop listings" (spec, l. 872), with no exception for either.
- *Observed:* card T44a is built on a working reading that is "softer than the spec" and waits for this
  request (card, l. 104).

## The cases

All *observed* in the card. The last column is what this request proposes.

| Case | In the card | Outcome |
|---|---|---|
| No `--edge-ipv6`: the reverse DNS check on IPv6 has no address | l. 104, 263, 294 | NOT CHECKED |
| No zone for one of the three block lists | l. 104, 238, 266, 295 | NOT CHECKED, for that list only |
| The eleven checks T44a does not build | l. 90, 102, 296 | NOT CHECKED YET |
| A question got no answer: the resolver cannot be reached, a DNS error, the time is over | l. 101, 138, 203, 288 | FAIL |
| A limit of the card is reached, for example an eleventh MX host | l. 248, 249 | FAIL |
| A block list with a zone does not pass its test addresses | l. 232 to 237 | FAIL |
| A block list that passed them answers for the edge with an address outside `127.0.0.0/8` | l. 229 to 231 | FAIL, as listed (see "Effects elsewhere") |
| The resolver or the checker cannot be made at all | l. 305 to 307 | no report, one line on standard error, exit code 1 |

Only one of the checks is about IPv6 alone. There is no separate AAAA check: the MX check reads the A and AAAA
records of each MX host. An MX host with an IPv6 address is a FAIL when no IPv6 address of the edge was given
(card, l. 269 to 270). That stays, and it catches one way of forgetting the address.

## Changes

### Change 1: B5.12, the result of a run

- **Now** (spec, l. 866):

  > **`inkfoldmail doctor`** exits non-zero on any FAIL. It checks:

- **Proposed:**

  > **`inkfoldmail doctor`** prints one line for each check: the outcome, two spaces, the name of the check, a
  > colon, a space and a text. The outcome is PASS, FAIL, NOT CHECKED or NOT CHECKED YET. It exits with 0 only
  > when it printed a line for every check and every line is PASS or NOT CHECKED, and non-zero otherwise.
  > "`doctor` passes" (B5.10) is true only of a run that exits with 0. It checks:

- **Why:**
  - A run that printed no report, or only a part of it, must not exit with 0.
  - The last rule ties B5.10 ("go from `pending` to `active` once `doctor` passes", spec, l. 826) to the exit
    code.
  - `NOT CHECKED` is the beginning of `NOT CHECKED YET`, and the two have different exit codes. A script tells
    them apart by the two spaces after the outcome, so the form of the line is in the spec text. It is the
    card's form (l. 99), where the name of the MX check includes the domain.
- **Invariants and tests:** FR-17 (`doctor`). No invariant. Tests 1 to 3 and 9 below.

### Change 2: B5.12, a new paragraph after the list

- **Now:** nothing. The list ends with "an end-to-end test mail that passes DKIM, SPF and DMARC." (spec,
  l. 876), and the next paragraph begins "Provider port-25 and reverse-DNS policies" (spec, l. 878).
- **Proposed**, between the two:

  > **Checks that could not be made.** Each such line gives the reason.
  > - **NOT CHECKED:** the operator gave nothing to check. Only two cases exist: reverse DNS on IPv6 when no
  >   IPv6 address of the edge was given, and a block list for which no zone was given. Nothing is asked for that
  >   check. It does not make the exit code non-zero.
  > - **NOT CHECKED YET:** this version cannot make the check. It makes the exit code non-zero, until the
  >   version that makes the check.
  > - **A check that was tried and got no usable answer is a FAIL**, with a text that says so. This includes a
  >   resolver that does not answer, a limit that was reached, and a block list that does not answer for its test
  >   addresses as RFC 5782, section 5, requires. A reached limit on a count (for example the number of MX hosts) has a
  >   text of its own; time that ran out has the common text.
  > - The outcome of a check that this section makes conditional (TLSA, the probe) is not settled here.
  > - No text says that all checks passed while a line is NOT CHECKED or NOT CHECKED YET.

- **Why:** see "The choices". The list of cases is closed so that a later card cannot use NOT CHECKED to get
  past a check that is hard to make.
- **Invariants and tests:** INV-7 speaks of logs, not of this report. The card already keeps addresses and
  zones out of every line (card, l. 298 to 301), and the reasons here need neither. INV-5 is not changed. Tests
  1 to 9 below.

The lines, as the card has them (l. 294 to 296; the CPO has not read the texts, card OP-3):

```text
NOT CHECKED  reverse DNS, IPv6: no IPv6 address was given
NOT CHECKED  Spamhaus ZEN: no zone was given for this list
NOT CHECKED YET  DKIM: this version cannot make this check
```

## What RFC 5782 says about a block list

- *Observed:* "IPv4-based DNSxLs MUST contain an entry for 127.0.0.2 for testing purposes. IPv4-based DNSxLs
  MUST NOT contain an entry for 127.0.0.1." (section 5, l. 357 to 358)
- *Observed:* "systems that use DNSxLs" (section 7, l. 497 to 498) "SHOULD NOT use any DNSxL domain that does not
  have correct test entries." (l. 500 to 501). *Judgment:* so a list that fails this test gives no result, and it
  cannot be a PASS.
- *Observed:* "A client MUST interpret any returned A record as meaning that an address or domain is listed in a
  DNSxL." (section 6, l. 420 to 421)
- *Observed:* the RFC does not speak of lists that refuse some resolvers or ask for a key. The card says that
  Barracuda asks users to register and that Spamhaus answers some resolvers with an error code. It marks both
  *recalled* (card, l. 503 to 504). Nobody has checked them for this request.
- *Observed:* the zones are optional because "each provider sets terms for its list, and some may ask for an
  account", and accepting terms is the owner's decision (card, l. 239 to 241).

## The choices

The CTO ruled on all four on 2026-12-28: A1, and the first option of B, C and D. The request is accepted with
them. The two texts the drafter added after the check (a reached limit on a number has its own text; test 9) are
taken.

### Choice A: does NOT CHECKED make the exit code non-zero?

In T44a this changes no run: eleven lines are NOT CHECKED YET, so every report exits with 1 (card, l. 90). The
choice counts once all the checks are built.

| Option | No IPv6 address | No zone for a list | For | Against |
|---|---|---|---|---|
| A1 (the card) | 0 | 0 | An install without IPv6 can pass. No one must accept a provider's terms to run a mail server | A program that reads only the exit code does not learn that a list was skipped |
| A2 | non-zero | non-zero | The letter of B5.12 | An install without IPv6 can never pass |
| A3 | 0 | non-zero | A skipped list can never look like success | No domain becomes `active` until the owner has a zone for all three lists, on their terms |
| A4, a middle way | 0 | non-zero, unless the operator declines the list in so many words | It tells "forgot" from "declined" | One more option, and the card forbids "an option that skips a check or turns a FAIL into a success" (card, l. 468) |

**Ruled: A1.** A2, A3 and A4 are not taken.

- For IPv6, *judgment*, high confidence. An edge without IPv6 is a legitimate install and has no such name to
  confirm.
- For the block lists, *judgment*, medium confidence. With a non-zero exit code, no domain becomes `active` until
  the owner has accepted the terms of three outside parties. Also, an exit code that the operator cannot make 0
  teaches them to ignore it. "Ignored warnings" is already the residual risk of the inexpert operator (spec,
  l. 244, A16).
- What would change it: a check that each of the three lists can be asked without an account. Then A3 costs
  little and is better.

The case against A1, and what it costs (*judgment*, except where a line is cited):

- The shortest command gives no zone. So the default run skips all three lists and still exits with 0.
  Forgetting and declining look the same, and a program that reads the exit code learns nothing.
- The spec answers the risk "Deliverability of new installs" with `doctor` (spec, l. 1394) and makes a domain
  `active` on its pass (l. 826). A1 weakens that answer.
- A listed edge gives FAIL when the zone is given and NOT CHECKED when it is left out. An operator can leave the
  zone out and get exit code 0. The same holds for a list that does not answer. The line stays in the report,
  and that is the only trace.
- `doctor` cannot tell "the edge has no IPv6 address" from "the operator forgot to give it". Take an edge that
  sends over IPv6, MX hosts without an IPv6 address, and a forgotten `--edge-ipv6`. The MX check does not catch
  it. SPF and the block lists read only the addresses given (card, l. 264 and 266), so their lines can say PASS
  for IPv4 alone. Nothing is checked for the IPv6 address that sends, and the run can exit with 0.

### Choice B: does NOT CHECKED YET always make the exit code non-zero?

1. **Always, until the card that builds the check (recommended, *judgment*, high confidence).** The operator can
   do nothing about it, and the spec asks for the check. A success would claim what nobody looked at. The cost:
   `doctor` cannot exit with 0, and no domain can become `active` by it, before the last check is built.
2. Zero when all built checks pass. An early version would then report success with most of the list unmade.

What would change it: a decision that a check leaves the version. Then the spec's list changes by its own SCR,
and the line goes.

### Choice C: one new word or two?

1. **Two (recommended, *judgment*, high confidence).** They have different causes and different exit codes.
   With one word, the reader could not tell from the line why one run exits with 0 and another with 1. The
   cost: one is the beginning of the other, so a search for `NOT CHECKED` finds both. Change 1 answers that with
   the form of the line.
2. One word, with the difference in the reason only.

### Choice D: a check that was tried and got no answer

1. **FAIL (recommended, *judgment*, high confidence; the CTO's ruling in the card, l. 101).** The operator gave
   something to check, and trying again or repairing the resolver can settle it. As NOT CHECKED with exit code
   0, a broken resolver would turn every DNS check into a success.
2. NOT CHECKED with a non-zero exit code. True to the word, but then one word has two exit codes.

## Tests the card should have

Tests 1 to 3 and 6 are in the card already (deliverable 8, l. 311 to 347). Of tests 4, 5 and 7 the card has a
part. New to the card are, in test 4, everything but the case "not given" (card, l. 324) and the MX case (card,
l. 321); in test 5, that nothing is asked; in test 7, that a list which fails its test addresses has a text of
its own; and tests 8 and 9.

1. All PASS gives exit code 0. One FAIL at the first, a middle and the last place gives 1.
2. PASS with NOT CHECKED for IPv6 and for all three lists gives 0.
3. One NOT CHECKED YET at the first, a middle and the last place gives 1, also when all others are PASS.
4. No IPv6 address, in two cases. No reverse name for IPv6 is asked in either.
   - No MX host has an IPv6 address: only the line of reverse DNS on IPv6 changes, to NOT CHECKED.
   - An MX host has an IPv6 address: that line changes to NOT CHECKED, and the MX line changes to FAIL.
5. No zone, each zone alone, all three: only the line of that list changes, and nothing is asked for a list
   without a zone.
6. Each question that gets no answer makes its check a FAIL, never a PASS and never a NOT CHECKED.
7. A block list that lacks `127.0.0.2`, or has an entry for `127.0.0.1`, is a FAIL with the text for a list that
   fails its test addresses. A test address that gets no reply at all is a FAIL with the common *no answer* text.
8. New: the only lines that can be NOT CHECKED are the four that the two cases of Change 2
   give: reverse DNS on IPv6 and the three block lists. For any facts, no other check gives it.
9. New: a report without a line for every check never gives 0, and one without any line does not either.

## What this does not change

- The list of what `doctor` checks (spec, l. 867 to 876).
- "`doctor` blocks start on a failed check" (spec, l. 103) and "`doctor` blocks start on FAIL" (spec, l. 244).
- The acceptance of T44, "a pass and a fail fixture per check" (spec, l. 1266).
- Exit code 2 for a wrong command line (card, l. 99). It is non-zero, and no report is made.
- The form of a line beyond Change 1, the order of the lines, the exit values 1 and 2 and the output stream.
  They stay in the card on purpose (card, l. 99, 200 and 278).

## Effects elsewhere

- **T44, part T44a.** With A1 the exit code keeps the card's rule. To change in the card:
  - **An answer outside `127.0.0.0/8`.** The card says: "That is a SHOULD, so the RFC does not say that such an
    answer is no listing. *Reading:* if any address in the answer is outside the range, the fact is *no answer*."
    (l. 229 to 231). The first sentence agrees with the RFC. The reading does not: by section 6 any returned A
    record means listed. Section 6 governs. Once a list has passed its two test addresses, any A record for an
    address of the edge means that it is listed, and the line has the "listed" text (card, l. 287). The outcome
    is FAIL either way. The rule for "listed" (l. 224 to 226) and the test of such an answer (l. 332) change with
    it. A wildcard that points to a web server (RFC 5782, section 7, l. 496 to 497) is caught by the test
    addresses before the edge is asked about.
  - **The text of a FAIL without an answer** begins `not checked:` (l. 288). Beside the new outcome NOT CHECKED
    that misleads. Proposed: `no usable answer; check the resolver and try again`, and for a block list that
    fails its test addresses `no usable answer from this list; check its zone and the resolver`.
  - **A reached limit on a number**, for example an eleventh MX host (l. 248), gets a text of its own, because
    trying again changes nothing. Proposed: `there is more to look up than this check allows`. So the facts must
    tell this case from *no answer* (the sketch at l. 148 has one value for both). Time that ran out keeps the
    common text.
  - The product lead decides the wording of all these texts (OP-3).
  - The tests above that are new.
  - It says that the CEO accepts this request (l. 510 to 511). Since 2026-12-28 the CTO does.
- **T44c and T44d.** Each check they build loses its NOT CHECKED YET. They may not use NOT CHECKED for a new case
  without an SCR.
- **T34.** A domain becomes `active` only after a run that exits with 0. Who writes `active` stays open (OP-22).
- **SCR-001 and SCR-009** are reserved for `doctor` in `scr/README.md` and not written. They must build on this
  text and not replace it.

## Open questions

None of these holds T44a. This request does not decide them.

- **IPv6 on a block list (OP-31).** A list that holds only IPv4 addresses says "not listed" for every IPv6
  address (card, l. 276 to 277). So a PASS for a list may cover IPv4 only, and the report does not say so. RFC
  5782 has test addresses for IPv6 lists (section 5, l. 365 to 368), and the card does not ask for them. What the
  line should say is left open. The card's recommendation is to decide it when the pilot's edge has IPv6.
- **What "blocks start" means, and whether a block list may block a restart (OP-7, OP-8).** This request does not
  decide whether NOT CHECKED YET, or exit code 0 with a NOT CHECKED, blocks or allows a start. Recommendation: as
  in the card, a separate SCR.
- **TLSA when the zone is not signed.** The spec asks for TLSA "if the zone is signed" (spec, l. 870). For an
  unsigned zone there is nothing to check, and the operator gave nothing wrong. Recommendation (*judgment*): T44c
  settles the word together with OP-12. If the word is to be NOT CHECKED, that needs an SCR (see "Effects elsewhere"); a
  card alone can settle only PASS, FAIL or NOT CHECKED YET.
- **The port 25 probe when the operator did not opt in.** The spec calls it "opt-in" (spec, l. 871).
  Recommendation (*judgment*): T44d settles it together with OP-15. If the word is to be NOT CHECKED,
  that needs an SCR (see "Effects elsewhere"); a card alone can settle only PASS, FAIL or NOT CHECKED YET.
