# Factory log

Kept by the leaders, newest at the bottom. Record what went wrong too: it's how the briefs get better,
and the raw material for anything written about the project.

- **CTO, per PR:** agent · review rounds and why each was rejected · escalations · spend (API $,
  tokens) · wall-clock time · what went wrong · whether the brief caused it.
- **CPO, per acceptance:** issue · passed or sent back · which criterion and why.
- **CMO, per draft:** what, for which channel, the proof it cites.

## 2026-12-28 · Step-0 review (branch `01-step-0-review`) · setup session, Fable 5.2

The spec's review step (B11.3 step 0), run before any design artefact. No code.

- **Agents.** Six Opus 5.6 agents checked the spec's unverified facts in parallel (subagent tokens as
  reported: 141k, 142k, 107k, 167k, 163k, 137k). One Opus 5.6 agent confirmed the `opus` alias (40k). One
  Fable 5.2 agent ran the adversarial review (304k, 22 tool calls, 38 minutes). The session itself wrote
  the 14 decision records, the facts file and the findings.
- **Spend.** No paid API. External cost: 0 dollars. Claude usage as above; the session's own usage was
  not measured.
- **Review rounds.** One. The reviewer returned 45 findings (1 critical, 13 high) and judged 7 of the 13
  records unsound as first written. All 13 were amended and ADR-014 was added.
- **Escalations.** The pull request is labelled `ceo-decision`. Nothing was merged.
- **What went wrong.**
  1. Two first drafts were unsound at the root. ADR-013's reroute protection could be bypassed by
     removing a route and then claiming the address. ADR-001 made the owner key the root of trust
     without saying where the key is born. Cause: the author, not a brief. The records were written in
     one pass, and the chain of trust was not followed back to its origin.
  2. The finding ids clashed with lists the spec already has (S-nn, then F-nn) and were renamed twice,
     to AF-nn. Cause: the spec's own id prefixes were not checked first.
  3. The reviewer's advisor tool timed out twice, so its report had no second read.
  4. The amendments made after the review were not reviewed again.
  5. The reviewer ran as one agent for 38 minutes while everything else waited. The spec asks for one
     reviewer. For the design-phase review, split the work by lens across several reviewers.
  6. A fact-check agent met Stalwart source excerpts inside an audit report (finding AF-26), and one
     agent saved fetched pages in its scratch folder before deleting them. Nothing was copied into the
     repository.
- **For the next brief.** Tell every agent the id prefixes already in use. Give a reviewer the records
  and their dependencies together. Ask each record's author to trace every key back to where it is
  generated.

## 2026-12-28 · Design foundation (branch `02-design-foundation`) · setup session as CTO, Fable 5.2

The CEO's architecture decision written down as decision records, a second review of all 20 records,
and the fixes. No product code on this branch; card T01 is built on its own branch.

- **Agents.**
  - One Opus 5.6 agent checked edge hosting facts (fact D20).
  - Five Fable 5.2 reviewers in parallel, one area each (routing, recovery, signing, storage, restore):
    about 230k to 296k tokens each, 17 to 34 minutes each. 91 findings: 5 critical, 25 high.
  - One Opus 5.6 agent drafted `adr/000-decisions.md` (260k tokens).
  - Five Opus 5.6 agents applied the rulings to 16 records, first pass: 230k, 172k, 230k, 266k and 217k
    tokens, 4 to 6 minutes each. A second pass by the same five agents applied rulings X-17 to X-28.
- **Spend.** No paid API. External cost: 0 dollars. Claude usage as above; the session's own usage was
  not measured.
- **Review rounds.** One round by five reviewers on the records as first written. The fixes themselves
  are reviewed on Fable 5.2 before the change requests are written.
- **Escalations.** On 2026-12-28 the CEO asked the CTO to decide every review finding. Fourteen
  decisions that change what the product promises are listed for the CEO (H14, H18, H32 to H38, H40
  to H44). Money, hosts, DNS, live keys and `CLAUDE.md` stay with the CEO.
- **What went wrong.**
  1. The first ruling on the critical finding on moved addresses (RC-01, SG-01) could not be
     enforced. It told the edge to ask for the last holder's signature, but the edge kept no record
     of an earlier holder. The agent that applied it found this. Cause: the ruling was written from
     the finding and never walked through the data the edge holds.
  2. About twenty rulings contradicted each other or a record, and the fixing agents found 60 new
     problems over three passes (1 critical, 15 high). Cause: 16 rulings were written in one pass across five reviews,
     and nobody read them against each other before they went to the agents.
  3. A status message said "no critical findings" before all five reviews were in. It was corrected in
     the next message.
  4. One review report was committed while its agent was still writing; the final file went in with
     the next commit.
  5. A ruling called the store of delivery ids bounded when it is not, and another gave "ten
     recipients" where padding makes it eight. Both broke the rule against writing numbers that were
     not derived. A fixing agent caught the second.
  6. One fixing agent ran two read-only git commands against its brief. Nothing changed.
- **For the next brief.** Walk every ruling through the state each side holds, in four cases: normal
  running, a vault restore, an edge rebuild, and the change made and then undone. Have one agent read
  all rulings together for contradictions before any agent applies them. Never report a count of
  findings while a reviewer is still running.

## 2026-12-28 · Reviews and library checks with recorded figures · CTO

The Fable 5.2 and Opus 5.6 runs of the day that have figures and are not in the entries above.
Tokens are as reported.

| Run | Tokens | Time |
|---|---|---|
| Review of T01's pull request | 275k | 23 min |
| HPKE library check | 159k | 10 min |
| Review of the fixes: identity (resumed part) | 224k | 9 min |
| Review of the fixes: storage | 314k | 18 min |
| Review of T27a's pull request | 112k | 11 min |
| OPAQUE library check | 162k | 9 min |
| OpenPGP library check | 151k | 14 min |
| Requirements draft | 337k | 9 min |
| Review of the whole design pull request | 181k | 16 min |

The other runs have no recorded figure.

## 2026-12-29 · Pull requests merged · CTO

Twenty-six pull requests merged on 2026-12-29, from GitHub's merge times in the time zone of the commits
(UTC-5), in the order of their merge. The verdicts are those of the reviews posted as comments on each
pull request.

| Pull request | What | First review | Later review |
|---|---|---|---|
| 24 | T12a | approve after fixes | approve |
| 28 | SCR-040, SCR-041 | approve | none |
| 25 | T14a | approve after fixes | approve after fixes (the merged head and one sentence of the card) |
| 31 | SCR-029, the text B5.1 gains | approve | none |
| 30 | T44a | approve after fixes | approve |
| 12 | T01b | request changes | four more rounds; the last: approve |
| 32 | SCR-044 and card T14b | approve after fixes | approve |
| 33 | plan table | approve after fixes | none posted |
| 34 | SCR-043 | approve after fixes | none posted; a CTO note says that the fixes are in |
| 36 | T33a | approve after fixes | approve |
| 37 | T23a | approve after fixes | approve |
| 22 | T15a | approve after fixes; held by the CTO | approve |
| 38 | T20a | approve after fixes | none posted |
| 35 | T12c1 | approve after fixes | approve |
| 43 | issue 39 | approve after fixes (the body only) | none posted |
| 44 | SCR-045 | approve; then held by the CTO | accept (the amendment) |
| 41 | T14b | approve after fixes | none posted; CTO merge note |
| 45 | T02e, SCR-048 | approve | none |
| 40 | T05a, SCR-046 | approve | none |
| 47 | RFC texts | approve | none |
| 42 | T22a | approve after fixes | approve |
| 49 | T27b | approve | none |
| 48 | T12b2 | approve after fixes | approve |
| 51 | T15c | approve | none |
| 50 | T03b | approve | none |
| 53 | T11a | approve | approve |

- **Agents, tokens and wall-clock time.** Not recorded.
- **Spend.** Not recorded.
- **Escalations.** Not recorded here; the decisions of the day are in `docs/company/decisions.md`.
- **What went wrong.**
  1. T15a followed its card, and the card's rule was at fault: one bad record could stop the mail behind it. The
     review of pull request 22 found it; the pull request was held until SCR-043 was accepted.
  2. SCR-045 was approved and then held: the review of pull request 42 found two gaps in it. It was amended
     before pull request 44 merged.
  3. The review of pull request 48 (T12b2) found a test gap that had to be closed before the merge, and a
     ruling of the CTO whose code did nothing. The ruling was withdrawn.
  4. Issue 39: the header fuzz target found a forged `Authentication-Results` field that the merged
     `inkfold-authcheck` did not count as ours. Pull request 43 fixed it; three follow-ups are in issue 46.

## 2026-12-29 · The rest of the day's merges, and the reads that are owed · CTO

- **Merged.** 71 pull requests on 2026-12-29 up to 18:59 UTC (13:59 in the time zone of the commits, UTC-5, in which the
  day is counted), from GitHub's merge times. 26 are in the table above. The other 45 are 29, 52, 54 to 95 and 97. The day was not over, and
  five were open at that time: 96 and 98 to 101.
- **Reviews.** Of these 45, pull request 52 was reviewed by Fable 5.2, and 29 by Fable 5.2 but for its last commit.
  That commit and the other 43 were reviewed by Opus 5.6 agents that had not written the work, under the CEO's interim rule until Fable 5.2
  is available (the row of 2026-12-29 in `decisions.md`). Where the verdict was "approve after fixes", the fixes were read by the reviewer
  again or by the CTO alone; the comments say which.
- **A Fable 5.2 read is still owed** for these security-critical parts, all merged. The list is the CTO's:

  | Area | Parts (pull request) |
  |---|---|
  | Keys and signatures | T03c (71), T13a (63), T13b1 (75), T13e (89), T33b (62), the ARK contract (60), SCR-057 and SCR-058 (73) |
  | Mail on the edge, and its link to the vault | T10c (72), T14c1 (67), T14d (76), T15d2a (80), T15d3 (81), T15d4 (68 and 74), T15e1 (65), T15e2 (77), T15f (82), SCR-059 (73) |
  | The vault's store and its HTTP server | T16b1 (69), T16b2 (84), T20c1 (85), T32c1 (93), SCR-038 (59) |
  | Login, tokens and the API's contracts | T22b1 (86), T22b2 (97), T22b3 (91), T22d1 (90), SCR-060 to SCR-064 (88, corrected in 94) |

- **Review spend.** Not measured. Tokens and wall-clock time were not recorded either.
- **What went wrong.** The reviews of T22b3 and T22d1 found four texts in the accepted SCR-060, 062, 063 and 064 that were wrong or said too
  little. One of them could get an honest device revoked. Pull request 94 corrected them on the same day.

## 2026-12-29 · Fable 5.2 reviews again · CTO

- **The interval is over.** The CEO wrote "fable is back so use it for CTO reviews" (the row in `decisions.md`). Every review subagent is
  started on Fable 5.2 again, and the interim paragraph in `CLAUDE.md` is gone.
- **Merged on Opus 5.6 reviews since the entry above.** 14 pull requests from 18:59 to 20:58 UTC, from GitHub's merge times: 96, 98 to
  109 and 111. Each has a review by an Opus 5.6 agent on it. They add to the Fable 5.2 reads that are owed.
- **Reads started.** Four Fable 5.2 agents read merged work again, one for each area of the table above: keys and signatures; the mail
  path on the edge and its link; the vault's store; login and tokens. What they find, and which parts they
  cover in full, is not known when this is written.
- **Spend.** Not measured: neither tokens nor wall-clock time of the reviews in the interval or of the four reads.
