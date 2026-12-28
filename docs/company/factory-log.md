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
