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

## 2026-12-30 · Pull requests merged and the reviews on them · CTO

81 pull requests merged on 2026-12-30 up to 18:58 UTC, from GitHub's merge times, in the order of their merge. The day is counted in
the time zone of the commits (UTC-5), as above, and was not over. The last column counts the Fable 5.2 reviews, checks and delta
checks posted as comments on the pull request.

| Pull request | Title | Fable 5.2 reviews posted |
|---|---|---|
| 175 | docs(scr): SCR-098 one SMTP dialogue as a client, and card T24b (accepted) | 2 |
| 180 | docs(plan): T18b2 written out | 2 |
| 128 | docs(plan): T37 enrolment, links and recovery, with SCR-069 to SCR-071 | 7 |
| 178 | feat(tenancy): T32c2 version 2 of system.db, intents and the audit chain | 2 |
| 182 | docs(scr): SCR-099 the Landlock floor where a view renames across directories (proposed) | 2 |
| 181 | feat(xtask): T01h the guard on the feature test-install | 2 |
| 191 | docs(scr): SCR-101 the wire forms of enrolment, links and recovery (accepted) | 2 |
| 185 | feat(signed): T03f the Directory: writer, reader, normal form, lookup | 2 |
| 183 | feat(edge-spool): T28a the sandbox | 2 |
| 189 | feat(edge-out): T24b one SMTP dialogue as a client | 2 |
| 187 | feat(ingest): T17b4 the start of a link, and the newest link | 2 |
| 126 | docs(plan): T16c1, T16c2 and T16c4 the cards, with SCR-081 | 5 |
| 192 | feat(tenancy): T32c3 the administrator's functions on system.db | 2 |
| 190 | feat(keybundle): T22c1 the bytes of the device list | 1 |
| 186 | feat(vault-core): T18b2a room for the values before the JSON is read | 2 |
| 184 | feat(edge-keyd): T13b2a locked memory, and three sockets with one role each | 2 |
| 195 | docs(spec): system.sql gains the tables of version 3 (SCR-070) | 1 |
| 188 | feat(mta): T23d the store of edge-out on disk | 2 |
| 193 | feat(crypto): T37a the cryptography of invite and link | 2 |
| 198 | feat(evp): T22d5 five frames for enrolment, links and recovery | 1 |
| 197 | docs(plan): T28a2, T28b to T28f the cards for the other sandboxes | 2 |
| 196 | feat(xtask): T01h2 the release build refuses a test build | 2 |
| 194 | feat(wire): T02h the texts and bodies of enrolment, links and recovery | 2 |
| 202 | docs(spec): auth.sql gains the recovery key of version 1 (SCR-070) | 1 |
| 203 | docs(spec): account.sql gains the lines of T16c1, SCR-081 and T16c5 | 1 |
| 199 | feat(tenancy): T32c5 install, invites and new devices in system.db | 2 |
| 200 | feat(edge-spool): T28a2 the mode of open, a panic hook, one entry | 2 |
| 201 | docs(scr): SCR-102 the corrections of SCR-075 (proposed) | 2 |
| 204 | feat(config): T27c1 the check of the signed configuration | 2 |
| 209 | docs(spec): system.sql gains outbound_store, version 4 (SCR-096) | 1 |
| 205 | feat(vault-core): T37c the link in memory | 2 |
| 207 | feat(vault-core): T18b2b the API call and the Session over HTTP | 2 |
| 206 | feat(edge-keyd): T13c1 the edge seal | 1 |
| 208 | feat(authsvc): T22f the first record with its device, a further device, a recovery | 1 |
| 210 | feat(store): T16c1 mailboxes, and how a /set runs | 1 |
| 217 | fix(vault-core): #215 the test waits until its reader has begun | 1 |
| 212 | feat(tenancy): T32c4 the member's functions on system.db | 2 |
| 214 | feat(config): T27c2 the fields and the files | 2 |
| 211 | docs(plan): the records after SCR-102 and today's merges | 2 |
| 216 | feat(edge-keyd): T28b the sandbox | 2 |
| 218 | feat(vault-auth): T22d6 the five answers for enrolment, links and recovery | 1 |
| 220 | docs(plan): the cards T15g3a and T15g3b | 2 |
| 213 | feat(store): T16c5 uploads and submissions, and a sweep that keeps them | 2 |
| 221 | feat(authsvc): T37d callers without a device | 2 |
| 219 | feat(store): T16c2 reading, listing and changing mail | 2 |
| 222 | feat(edge-smtpd): T12c5a the start up to the missing Directory | 2 |
| 229 | feat(edge-keyd): T13d1 the keys of a test install, on standard input | 1 |
| 125 | docs(plan): the cards for operating an install, and SCR-078, 079 and 086 (accepted) | 10 |
| 230 | docs(company): the CEO's answers of 2026-12-30, and rows after today's merges | 0 |
| 223 | feat(edge-gate): T39b the gate starts from a verified configuration | 2 |
| 225 | docs(scr): SCR-105 amendments from the store and member cards (B to F accepted) | 2 |
| 227 | feat(testkit): T31a1 the harness of a test install | 2 |
| 231 | feat(edge-spool): T15g3a the link in the service | 1 |
| 232 | docs(plan): the cards T19a and T19b | 2 |
| 238 | feat(store): T16c4 keys, devices and alias labels | 1 |
| 233 | docs(product): idea, calendar and contacts the server cannot read | 2 |
| 224 | docs(scr): SCR-103 guess limits of the login service, and the card T22d7 | 2 |
| 235 | docs(product): idea, the member's side beyond plain mail | 2 |
| 234 | docs(product): idea, the admin console and several domains | 2 |
| 226 | docs(scr): SCR-104 the login records leave /data (accepted) | 2 |
| 236 | docs(scr): SCR-106 the end of a used invite (proposed) | 2 |
| 228 | docs(plan): three cards (the fourth migration of system.db, the end of a used invite, T15b3) | 2 |
| 242 | feat(vault-core): T19b3 an upload reaches the store | 1 |
| 245 | feat(vault-auth): T22d7 a budget of password tries for each account | 1 |
| 240 | docs(scr): SCR-004 part a (accepted) | 2 |
| 244 | docs(scr): SCR-107 staging a received message on the edge (proposed) | 2 |
| 239 | feat(edge-keyd): T13b2b main, the start of a test install | 1 |
| 243 | docs(plan): the card T12d, the address parser | 1 |
| 241 | docs(scr): SCR-003 domains and addresses, part a (accepted) | 2 |
| 247 | feat(tenancy): T32c6 version 4 of system.db, the table outbound_store | 1 |
| 237 | feat(edge-smtpd): T28c the sandbox | 1 |
| 249 | feat(edge-spool): T15b3 the client's signature from edge-keyd | 1 |
| 251 | docs(scr): SCR-106 follows SCR-003 part a (proposed) | 1 |
| 248 | docs(plan): the card T05d, the envelope's plaintext | 2 |
| 250 | docs(plan): two cards for staging on the edge (SCR-107) | 2 |
| 246 | fix(testkit): T31a1 a program that ended alone is always noticed | 1 |
| 253 | docs(scr): SCR-004 part b, an account's keys at the edge (accepted) | 2 |
| 254 | docs(plan): two cards for domains and addresses (SCR-003, part a) | 2 |
| 252 | feat(smtp-codec): T12d the address parser | 1 |
| 257 | docs(vectors): pin RFC 9580, RFC 6698, RFC 7671 and RFC 7672 | 1 |
| 255 | docs(plan): T15g3b ready for release | 2 |

- **Reviews.** 151 on 80 of the 81; the CTO's own notes and reads, and the Opus 5.6 reviews on 252 and 257, are not counted. 91 of them begin with the words "Fable 5.2", letter for letter; the others name it after a heading mark or further on.
  **Pull request 230 has none posted,** only a CTO note: it brought rows of `decisions.md` and `docs/plan.md`.
- **Not in this log.** The 55 pull requests merged between the last entry of 2026-12-29 (20:58 UTC) and the start of this day (05:00 UTC).
- **Released by the CTO on 2026-12-30, and being built or in review:** T15g3b (by the merge of pull request 255), T17c,
  T20d1a (the operator's group is 47205), T32b2, T34b, T51e, and T22d3b, released for test installs only (O-33 is the CEO's).
- **Spend.** No paid API was used. The reviews are Claude usage, which is outside the money cap (`CLAUDE.md`, "Money"). Tokens and
  wall-clock time: not measured.
- **Escalations.** Open with the CEO: a sentence for INV-11 (SCR-106), the reading of INV-2 (SCR-107), and what the sweep may delete
  (SCR-105, item A). The rows are in `docs/company/decisions.md`.
- **What went wrong.**
  1. Pull request 230 merged without a Fable 5.2 review posted on it, against the rule in `CLAUDE.md`.
  2. SCR-106 merged as proposed while SCR-003, part a, was in review. With an address made for every invited account, its decision 6
     would have let no invite be withdrawn (the CTO's note on pull request 236). Pull request 251 amended it.
  3. The step that makes a test install (T31a1) failed in the CI of pull request 241 (the arm build) and again on `main` after
     that merge (x86-64); 241 had not caused it. Other runs of the day were not searched. The fix is pull request 246, merged on the same day.
  4. T15b3's card names `cargo mutants`, and it ran nowhere (the CTO's note on pull request 249). Faults planted by the reviewer stood
     in for it.

2026-12-30: Fable 5.2 checks of the drafts of SCR-126 and SCR-127, off the repository; cost not recorded separately.

2026-12-30: Fable 5.2 check of the draft of SCR-138 (accept after fixes; the fixes are in the text), off the repository; cost not recorded separately.
