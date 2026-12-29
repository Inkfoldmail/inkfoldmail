# Technical plan

Kept by the CTO. One row per task card or card part, in the order of the card numbers, and one pull
request per card or part. Each row links its card in `plan/tasks/` (spec B11.6) if the card is on
`main`; the parts of one card share its file. The status follows GitHub and the branches on 2026-12-29, not
the status line inside the card on `main`. It is one of:

- `merged`, with the pull request's number;
- `open`: a pull request with the part's code is open;
- `held`: such a pull request is open and waits for something its body or comments name;
- `released, being built`: the CTO has released the part and it has no pull request yet;
- `card on main, not started`;
- `card drafted on branch`, with the branch's name.

A pull request that carries only documents and no card has no row. The task graph will be
`plan/task-graph.yaml`, which is not written yet. Each card's handoff goes to `plan/status/` on the
card's own branch and arrives here when that card merges.

| Card | Title | Branch | Pull request | Status |
|---|---|---|---|---|
| [T01](../plan/tasks/T01.md) | workspace skeleton, CI and xtask | `03-t01-skeleton` | 2 | merged (2) |
| [T01b](../plan/tasks/T01b.md) | three pending gates, and the follow-ups from the review of T01 | `06-t01b-gates` | 12 | merged (12) |
| [T02a](../plan/tasks/T02.md) | the strict JSON reader and the seven error names | `23-t02a-strict-json` | 19 | merged (19) |
| [T02b](../plan/tasks/T02.md) | ids and their text forms; the rest of the error registry (outline) | none | none | card on `main`, not started |
| [T02c](../plan/tasks/T02.md) | JMAP wire structs for mail, submission, keys and devices (outline) | none | none | card on `main`, not started |
| [T02d](../plan/tasks/T02.md) | JMAP wire structs for administration (outline) | none | none | card on `main`, not started |
| [T03a](../plan/tasks/T03.md) | the label registry | `55-t03a-labels` | 27 | merged (27) |
| [T03b](../plan/tasks/T03.md) | length prefixes and field encodings | none | none | card on `main`, not started |
| [T03c](../plan/tasks/T03.md) | derivations and wraps | none | none | card on `main`, not started |
| [T04](../plan/tasks/T04.md) | HPKE suites 1 and 2 | `08-t04-hpke` | 6 | merged (6) |
| T05 | envelope, routing record, padding | `25-card-t05` (local, not pushed) | none | card drafted on branch `25-card-t05`, not on `main` |
| [T06](../plan/tasks/T06.md) | OpenPGP facade and the PKESK split | `11-t06-pgp` | 10 | merged (10) |
| T07 | fakes and the contract suite | `46-card-t07` (local, not pushed) | none | card drafted on branch `46-card-t07`, not on `main` |
| [T08](../plan/tasks/T08.md) | SMTP framer and bounded proofs | `04-t08-smtp-codec` | 9 | merged (9) |
| [T09](../plan/tasks/T09.md) | MIME guard | `05-t09-mime-guard` | 7 | merged (7) |
| [T10](../plan/tasks/T10.md) | sender authentication and the RFC 9989 tree walk | `16-t10-authcheck` | 17 | merged (17) |
| T11 | classifier core | `21-card-t11` (local, not pushed) | none | card drafted on branch `21-card-t11`, not on `main` |
| [T12a](../plan/tasks/T12.md) | the SMTP session over any byte stream | `39-t12a-smtp-session` | 24 | merged (24) |
| T12b1 | sender authentication | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12b2 | the MIME guard as a function over one slice | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12b3 | the classifier as a function over values | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12c1 | the listener, over a socket that is handed in | `62-t12c1-listener` | none | released, being built |
| T12c2 | `STARTTLS` with the key in `edge-keyd` | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12c3 | recipients from the Directory; the KeyBundle check | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12c4 | staging, the guard, sealing, one commit, then `250` | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T12c5 | `main`: the signed configuration, locked memory, the start and the end of the process | `61-card-t12bc` | none | card drafted on branch `61-card-t12bc`, not on `main` |
| T13 | key daemon | `31-card-t13` (local, not pushed) | none | card drafted on branch `31-card-t13`, not on `main` |
| [T14a](../plan/tasks/T14.md) | write order, recovery at a start and byte limit | `34-t14a-spool` | 25 | merged (25) |
| [T14b](../plan/tasks/T14.md) | the format of a spool file (outline) | `60-card-t14b` | 32 (open; the full card and SCR-044, no code) | card on `main`, not started; the full card is drafted on branch `60-card-t14b` |
| [T14c](../plan/tasks/T14.md) | messages and shares (outline) | none | none | card on `main`, not started |
| T15a | the sending rules of EVP | `44-t15a-evp-sending` | 22 | held until it is changed to SCR-043 (accepted; open as pull request 34), which the CTO's comment on the pull request asks for |
| T15b | the SPKI-pin verifier and the two TLS configurations | `44-t15a-evp-sending` | 22 (the card only) | card drafted on branch `44-t15a-evp-sending`, not on `main` |
| T15c | the frame header and seven frames | `44-t15a-evp-sending` | 22 (the card only) | card drafted on branch `44-t15a-evp-sending`, not on `main` |
| T15d | the running link in `edge-spool`, and the frames T15c leaves out | `44-t15a-evp-sending` | 22 (the card only) | card drafted on branch `44-t15a-evp-sending`, not on `main` |
| T15e | the IPC frames of B4 | `44-t15a-evp-sending` | 22 (the card only) | card drafted on branch `44-t15a-evp-sending`, not on `main` |
| [T16a](../plan/tasks/T16.md) | blob files, their write order and the sweep | `35-t16a-blobs` | 21 | merged (21) |
| [T16b](../plan/tasks/T16.md) | the account database for mail from the edge (outline) | none | none | card on `main`, not started |
| [T16c](../plan/tasks/T16.md) | everything else in `account.db` (outline) | none | none | card on `main`, not started |
| T17 | ingest | `37-card-t17` (local, not pushed) | none | card drafted on branch `37-card-t17`, not on `main` |
| T18 | JMAP core, authorisation, changes | `32-card-t18` (local, not pushed) | none | card drafted on branch `32-card-t18`, not on `main` |
| T20a | refusing to start, and the order of an upload | `68-t20a-vault-core-uploads` | none | released, being built (a record of the release: not found) |
| T20b | the WebSocket conversation (outline) | `68-t20a-vault-core-uploads` | none | card drafted on branch `68-t20a-vault-core-uploads`, not on `main` |
| T20c | the HTTP server (outline) | `68-t20a-vault-core-uploads` | none | card drafted on branch `68-t20a-vault-core-uploads`, not on `main` |
| T20d | the process (outline) | `68-t20a-vault-core-uploads` | none | card drafted on branch `68-t20a-vault-core-uploads`, not on `main` |
| [T21](../plan/tasks/T21.md) | OPAQUE, the server side | `10-t21-opaque` | 8 | merged (8) |
| T22 | device proofs, tokens and the device list | `48-card-t22` (local, not pushed) | none | card drafted on branch `48-card-t22`, not on `main` |
| T23a | the TLS decision and the retry schedule | `64-t23a-tls-schedule` | none | released, being built |
| T23b | the queue, the lookups, the MTA-STS policy and the TLS client | `64-t23a-tls-schedule` | none | card drafted on branch `64-t23a-tls-schedule`, not on `main` |
| [T27a](../plan/tasks/T27a.md) | logs and metrics that cannot carry mail data | `07-t27a-obs` | 4 | merged (4) |
| T27b | the audit hash chain | `33-card-t27b` (local, not pushed) | none | card drafted on branch `33-card-t27b`, not on `main` |
| T32a | open, pool, migrate and copy account databases | `40-t32a-tenancy` | 29 | held, on the CTO's decision on who may reach an account, with SCR-038 (a draft on branch `43-scr-account-db`) and the owner's answer (the pull request's body) |
| T32b | migrations across all databases at start-up | `40-t32a-tenancy` | 29 (the card only) | card drafted on branch `40-t32a-tenancy`, not on `main` |
| T32c | `system/001.sql`, the typed interface to the system database, intents | `40-t32a-tenancy` | 29 (the card only) | card drafted on branch `40-t32a-tenancy`, not on `main` |
| T33a | the edge's check of a KeyBundle, over a fake reader | `65-t33a-keybundle-check` (local, not pushed) | none | released, being built |
| T33b | the format of the KeyBundle, its signature and the AIK | `65-t33a-keybundle-check` (local, not pushed) | none | card drafted on branch `65-t33a-keybundle-check`, not on `main` |
| T33c | the check at work in `edge-smtpd` | `65-t33a-keybundle-check` (local, not pushed) | none | card drafted on branch `65-t33a-keybundle-check`, not on `main` |
| [T39](../plan/tasks/T39.md) | TCP gate | none | none | card on `main`, not started |
| [T44a](../plan/tasks/T44.md) | `doctor`, the DNS checks | `58-t44a-doctor` | 30 | merged (30) |
| [T44c](../plan/tasks/T44.md) | the DNS records whose right value only the edge knows (outline) | none | none | card on `main`, not started |
| [T44d](../plan/tasks/T44.md) | the facts of running hosts (outline) | none | none | card on `main`, not started |
| [T44e](../plan/tasks/T44.md) | `init` (outline) | none | none | card on `main`, not started |

## Departures from the spec's card list, each owed an SCR

The spec's list is in B11.6, and no SCR changes that list for a split yet. Three accepted SCRs each
record one split in a section of their own, and each changes a section of B5 and not B11.6: SCR-027
(T02), SCR-030 (T14) and SCR-032 (T16). The splits of T01, T03, T12, T15, T20, T23, T27, T32, T33
and T44 are in no SCR. Whether those three sections are the SCR that their splits owe is not decided
here, so the heading stands for every split.

- **T01** is split into T01 and T01b. T01b holds three gates and the follow-ups from the review of
  T01.
- **T02** is split into T02a (the strict JSON reader and the seven error names, merged) and T02b, T02c and
  T02d, which wait for contract files.
- **T03** is split into T03a (the label registry, merged), T03b (length prefixes and field encodings) and
  T03c (derivations and wraps).
- **T12** is split into T12a (the session, merged), T12b (the checks on a message) and T12c (real mail); the
  draft on `61-card-t12bc` splits T12b into three parts and T12c into five.
- **T14** is split into T14a (the store, merged), T14b (the format of a spool file) and T14c (messages and
  shares).
- **T15** is split into T15a to T15e by its card, which is on `44-t15a-evp-sending` (pull request 22) and
  not on `main`.
- **T16** is split into T16a (blob files, merged), T16b (the account database for mail from the edge) and
  T16c (the rest of `account.db`).
- **T20** is split into T20a to T20d, **T23** into T23a and T23b, and **T33** into T33a, T33b and T33c, each by
  its card, which is on a branch and not on `main`. T20a, T23a and T33a are being built.
- **T27** is split. T27a (logs and metrics) is merged (pull request 4). The rest of T27 (configuration
  and audit) has no card on `main`; T27b, the audit hash chain, is a draft on the branch `33-card-t27b`.
- **T32** is split into T32a, T32b and T32c by its card, which is on `40-t32a-tenancy` (pull request 29) and
  not on `main`.
- **T44** is split into T44a (`doctor` with the DNS checks, merged), T44c, T44d and T44e (`init`); there is
  no T44b.
- The drafts of **T05**, **T07**, **T13**, **T17**, **T18** and **T22**, each on its own branch, propose splits
  of their own. Each has one row here until its card is on `main`, or a part of it is released or has a
  pull request. SCR-037, accepted in part 1, says that T05's card must be split.
- **T04** does not carry the Wycheproof vectors, which the spec has in its acceptance. The CTO first
  checks that they exist.
- **T09** gives the guard the whole message as one byte slice. ADR-019 says that the edge never
  holds a whole message in memory, and the CEO's directive says to bound memory (finding AF-02). So
  card T12 may not use the guard that way. T12a is merged without the guard, so the decision that the CTO
  owes is now due before T12b (OP-7 in `plan/tasks/T12.md`).
- SCR-014 changes limits of B5.1 for the guard (one header block, all blocks, the cap on a name). It is
  on `main` with T09 (pull request 7), and the CEO accepted it on 2026-12-28 (its status line).
- SCR-017: `rand` as a direct dependency of `inkfold-pgp`. It is on `main` with T06 (pull request 10), and
  the CEO accepted it on 2026-12-28 (its status line).
- The cross-check with Sequoia's `sq` moved out of T06 (the library check ran it with `sqop`).
- SCR-014 changes limits of B5.1 (its header says that no protected part is touched by the letter of
  B0.9), and T09 was not to merge before the CEO accepted it. The CEO did on 2026-12-28, and T09 merged
  after that.

## Change requests on a branch that the work above waits for or may meet

- SCR-043 (the EVP sending rules, T15a) is accepted and open as pull request 34; `main` still has its draft.
- SCR-046 (the two integers of the sealed envelope's header) is a draft on `67-scr046-envelope-header`.
