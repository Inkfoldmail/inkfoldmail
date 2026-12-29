# Technical plan

Kept by the CTO. One row per task card or card part, in the order of the card numbers, and one pull
request per card or part. Each row links its card in `plan/tasks/` (spec B11.6) if the card is on
`main`; the parts of one card share its file. The status follows GitHub and the branches on 2026-12-29, not
the status line inside the card on `main`. It is one of:

- `merged`, with the pull request's number;
- `open`: a pull request with the part's code is open;
- `held`: such a pull request is open and waits for something its body or comments name;
- `waits for`, with the card part that has to be merged first;
- `released, being built`: the CTO has released the part and it has no pull request yet;
- `released, not started`;
- `card on main, not started`;
- `card drafted on branch`, with the branch's name.

A pull request that carries only documents and no card has no row in the first table. The second table has two
merged pull requests that belong to no card: the fix for issue 39 and the RFC texts of pull request 47. The task graph will be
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
| [T02e](../plan/tasks/T02e.md) | an array in place of an object is refused | `74-t02e-objects` | 45 | merged (45) |
| [T03a](../plan/tasks/T03.md) | the label registry | `55-t03a-labels` | 27 | merged (27) |
| [T03b](../plan/tasks/T03.md) | length prefixes and field encodings | `78-t03b-fields` | 50 | merged (50) |
| [T03c](../plan/tasks/T03.md) | derivations and wraps | none | none | card on `main`, not started |
| [T04](../plan/tasks/T04.md) | HPKE suites 1 and 2 | `08-t04-hpke` | 6 | merged (6) |
| [T05a](../plan/tasks/T05.md) | the sealed envelope as a container | `69-t05a-envelope` | 40 | merged (40) |
| [T05b](../plan/tasks/T05.md) | the routing record | `82-t05b-routing-record` | 54 | open |
| [T05c](../plan/tasks/T05.md) | the Padding packet; the choice of a bucket (outline) | none | none | card on `main`, not started |
| T05d | the envelope's plaintext (outline) | `82-t05b-routing-record` | 54 (the card only) | card drafted on branch `82-t05b-routing-record`; on `main` this content is still part of T05b |
| [T06](../plan/tasks/T06.md) | OpenPGP facade and the PKESK split | `11-t06-pgp` | 10 | merged (10) |
| T07a1 | a clock and a DNS fake | `87-t07a1-fakes` | 57 | open |
| T07 (the rest) | `FakeFs`, the EVP and relay fakes, the contract suite (T07a2 to T07d) | `87-t07a1-fakes` | 57 (the card only) | card drafted on branch `87-t07a1-fakes`, not on `main` |
| [T08](../plan/tasks/T08.md) | SMTP framer and bounded proofs | `04-t08-smtp-codec` | 9 | merged (9) |
| [T09](../plan/tasks/T09.md) | MIME guard | `05-t09-mime-guard` | 7 | merged (7) |
| [T10](../plan/tasks/T10.md) | sender authentication and the RFC 9989 tree walk | `16-t10-authcheck` | 17 | merged (17) |
| [T10b](../plan/tasks/T10.md) | header counts | `88-t10b-header-counts` | 58 | open |
| [T11a](../plan/tasks/T11.md) | the rules, the score and the verdict | `79-t11a-classify-rules` | 53 | merged (53) |
| [T11b](../plan/tasks/T11.md) | tokens, the naive Bayes, the corpus and the precision test | none | none | card on `main`, not started |
| [T11c](../plan/tasks/T11.md) | header counts that are not known | `89-t11c-unknown-headers` | 56 | open |
| [T12a](../plan/tasks/T12.md) | the SMTP session over any byte stream | `39-t12a-smtp-session` | 24 | merged (24) |
| [T12b1](../plan/tasks/T12.md) | sender authentication | `83-t12b1-authcheck` | 55 | open |
| [T12b2](../plan/tasks/T12.md) | the MIME guard as a function over one slice | `76-t12b2-mime` | 48 | merged (48) |
| [T12b3](../plan/tasks/T12.md) | the classifier as a function over values | none | none | card on `main`, not started |
| [T12c1](../plan/tasks/T12.md) | the listener, over a socket that is handed in | `62-t12c1-listener` | 35 | merged (35) |
| [T12c2](../plan/tasks/T12.md) | `STARTTLS` with the key in `edge-keyd` | none | none | card on `main`, not started |
| [T12c3](../plan/tasks/T12.md) | recipients from the Directory; the KeyBundle check | none | none | card on `main`, not started |
| [T12c4](../plan/tasks/T12.md) | staging, the guard, sealing, one commit, then `250` | none | none | card on `main`, not started |
| [T12c5](../plan/tasks/T12.md) | `main`: the signed configuration, locked memory, the start and the end of the process | none | none | card on `main`, not started |
| T13 | key daemon | `31-card-t13` (local, not pushed) | none | card drafted on branch `31-card-t13`, not on `main` |
| [T14a](../plan/tasks/T14.md) | write order, recovery at a start and byte limit | `34-t14a-spool` | 25 | merged (25) |
| [T14b](../plan/tasks/T14.md) | the format of a spool file | `70-t14b-spool-format` | 41 | merged (41) |
| [T14c1](../plan/tasks/T14.md) | one commit for all recipients of a message | `86-t14c1-message-commit` | none | released, being built (with SCR-050; the part is not in the card on `main`) |
| [T14c2](../plan/tasks/T14.md) | shares (outline) | `86-t14c1-message-commit` | none | card drafted on branch `86-t14c1-message-commit`; on `main` this content is still part of T14c |
| [T15a](../plan/tasks/T15.md) | the sending rules of EVP | `44-t15a-evp-sending` | 22 | merged (22) |
| [T15b](../plan/tasks/T15.md) | the SPKI-pin verifier and the two TLS configurations | none | none | card on `main`, not started |
| [T15c](../plan/tasks/T15.md) | the frame header and seven frames | `75-t15c-frames` | 51 | merged (51) |
| [T15d1](../plan/tasks/T15.md) | one connection of the vault link, from bytes to the window | `90-t15d1-link` | 61 | open |
| [T15d](../plan/tasks/T15.md) (the rest) | the running link in `edge-spool`, and the frames T15c leaves out (outline) | none | none | card on `main`, not started |
| [T15e](../plan/tasks/T15.md) | the IPC frames of B4 (outline) | none | none | card on `main`, not started |
| [T16a](../plan/tasks/T16.md) | blob files, their write order and the sweep | `35-t16a-blobs` | 21 | merged (21) |
| [T16b1](../plan/tasks/T16.md) | the account's file: opening, tables, version, the trait to the pool | none | none | released, not started |
| [T16b2](../plan/tasks/T16.md) | insert a delivery | none | none | waits for T16b1 |
| [T16b3](../plan/tasks/T16.md) | create, sweep, set the limit | none | none | waits for T16b2 |
| [T16b4](../plan/tasks/T16.md) | the name check in `check-layers` | none | none | released, not started |
| [T16b5](../plan/tasks/T16.md) | `AuthContext`, `MessageStore::account` and the four calls | none | none | waits for T16b2 to T16b4 |
| [T16c](../plan/tasks/T16.md) | everything else in `account.db` (outline) | none | none | card on `main`, not started |
| T17 | ingest | `37-card-t17` (local, not pushed) | none | card drafted on branch `37-card-t17`, not on `main` |
| [T18a1](../plan/tasks/T18.md) | the method list, the authorisation table and the door's checks | `81-t18a1-jmap-door` | 52 | merged (52) |
| [T18a2](../plan/tasks/T18.md) | the request envelope, the limits, `#` arguments and `/changes` | none | none | card on `main`, not started |
| [T18b](../plan/tasks/T18.md) | HTTP, the Session object, error names on the wire, the real store (outline) | none | none | card on `main`, not started |
| [T20a](../plan/tasks/T20.md) | refusing to start, and the order of an upload | `68-t20a-vault-core-uploads` | 38 | merged (38) |
| [T20b](../plan/tasks/T20.md) | the WebSocket conversation (outline) | none | none | card on `main`, not started |
| [T20c](../plan/tasks/T20.md) | the HTTP server (outline) | none | none | card on `main`, not started |
| [T20d](../plan/tasks/T20.md) | the process (outline) | none | none | card on `main`, not started |
| [T21](../plan/tasks/T21.md) | OPAQUE, the server side | `10-t21-opaque` | 8 | merged (8) |
| [T22a](../plan/tasks/T22.md) | the check of a DPoP proof, and the replay cache | `72-t22a-dpop` | 42 | merged (42) |
| [T22b](../plan/tasks/T22.md) | tokens and nonces (outline) | none | none | card on `main`, not started |
| [T22c](../plan/tasks/T22.md) | the device list (outline) | none | none | card on `main`, not started |
| [T22d](../plan/tasks/T22.md) | the process `vault-auth` (outline) | none | none | card on `main`, not started |
| [T23a](../plan/tasks/T23.md) | the TLS decision and the retry schedule | `64-t23a-tls-schedule` | 37 | merged (37) |
| [T23b](../plan/tasks/T23.md) | the queue, the lookups, the MTA-STS policy and the TLS client | none | none | card on `main`, not started |
| [T27a](../plan/tasks/T27a.md) | logs and metrics that cannot carry mail data | `07-t27a-obs` | 4 | merged (4) |
| [T27b](../plan/tasks/T27b.md) | the audit hash chain | `77-t27b-audit-chain` | 49 | merged (49) |
| [T32a](../plan/tasks/T32.md) | open, pool, migrate and copy account databases | `40-t32a-tenancy` | 29 | merged (29) |
| [T32b](../plan/tasks/T32.md) | migrations across all databases at start-up | none | none | card on `main`, not started |
| [T32c](../plan/tasks/T32.md) | `system/001.sql`, the typed interface to the system database, intents | none | none | card on `main`, not started |
| [T33a](../plan/tasks/T33.md) | the edge's check of a KeyBundle, over a fake reader | `65-t33a-keybundle-check` | 36 | merged (36) |
| [T33b](../plan/tasks/T33.md) | the format of the KeyBundle, its signature and the AIK | `84-t33b-keybundle` | none | released, being built (the release is not in the card on `main`) |
| [T33c](../plan/tasks/T33.md) | the check at work in `edge-smtpd` | none | none | card on `main`, not started |
| [T39](../plan/tasks/T39.md) | TCP gate | none | none | card on `main`, not started |
| [T44a](../plan/tasks/T44.md) | `doctor`, the DNS checks | `58-t44a-doctor` | 30 | merged (30) |
| [T44c](../plan/tasks/T44.md) | the DNS records whose right value only the edge knows (outline) | none | none | card on `main`, not started |
| [T44d](../plan/tasks/T44.md) | the facts of running hosts (outline) | none | none | card on `main`, not started |
| [T44e](../plan/tasks/T44.md) | `init` (outline) | none | none | card on `main`, not started |

| No card | Title | Branch | Pull request | Status |
|---|---|---|---|---|
| Issue 39 | fix in `inkfold-authcheck`: our identifier is found behind several final dots | `73-bug39-own-headers` | 43 | merged (43); its follow-ups are issue 46, open |
| RFC texts | RFC 1035, 5322, 8620 and 8887 under `vectors/third-party/`, for T11, T12b1, T18 and T20 | `80-rfc-texts` | 47 | merged (47) |

## Owed measurements

- **The size of a certificate of our own, against the 16,384-byte limit of a KeyBundle.** SCR-049 gives this to
  the first card that makes a certificate of our own, and it is owed before real mail. Owner: **no card yet**.
  SCR-049 is on `84-t33b-keybundle`, not on `main`; it travels with T33b.

## Departures from the spec's card list, each owed an SCR

The spec's list is in B11.6, and no SCR changes that list for a split yet. Three accepted SCRs each
record one split in a section of their own, and each changes a section of B5 and not B11.6: SCR-027
(T02), SCR-030 (T14) and SCR-032 (T16). The splits of T01, T03, T07, T10, T11, T12, T15, T18, T20, T22, T23,
T27, T32, T33 and T44 are in no SCR. SCR-037 (part 1, accepted) says that T05 must be split, and SCR-047, which is
not on `main` (pull request 54), gives the text of that split. Whether those three sections are the SCR that their
splits owe is not decided
here, so the heading stands for every split.

- **T01** is split into T01 and T01b. T01b holds three gates and the follow-ups from the review of
  T01.
- **T02** is split into T02a (the strict JSON reader and the seven error names, merged), T02b, T02c and
  T02d, which wait for contract files, and T02e (an array in place of an object is refused, merged), a card of its
  own that rests on SCR-048.
- **T03** is split into T03a (the label registry, merged), T03b (length prefixes and field encodings,
  merged) and T03c (derivations and wraps).
- **T05** is split into T05a (the container, merged), T05b (the routing record, open as pull request 54), T05c
  (padding) and, by the card on that branch, T05d (the envelope's plaintext).
- **T07** is split into T07a1 (a clock and a DNS fake, open as pull request 57), T07a2, T07b, T07c and T07d by its card,
  which is on `87-t07a1-fakes` and not on `main`.
- **T10** is merged, and T10b (header counts, open as pull request 58) is added to it.
- **T11** is split into T11a (the rules, the score and the verdict, merged), T11b (the text part and the
  precision test) and T11c (header counts that are not known, open as pull request 56).
- **T12** is split into T12a (the session, merged), T12b (the checks on a message) and T12c (real mail). The
  card splits T12b into three parts and T12c into five; T12b2 and T12c1 are merged, and T12b1 is open.
- **T14** is split into T14a (the store, merged), T14b (the format of a spool file, merged), T14c1 (one
  commit for a message, being built) and T14c2 (shares).
- **T15** is split into T15a to T15e by its card; T15a and T15c are merged. T15d1, the first part of
  T15d, is open as pull request 61.
- **T16** is split into T16a (blob files, merged), T16b1 to T16b5 (the account database for mail from the edge) and
  T16c (the rest of `account.db`).
- **T20** is split into T20a to T20d, **T23** into T23a and T23b, and **T33** into T33a, T33b and T33c, each by
  its card. T20a, T23a and T33a are merged, and T33b is being built.
- **T22** is split into T22a to T22d by its card; T22a is merged.
- **T27** is split. T27a (logs and metrics) is merged (pull request 4). T27b (the audit
  hash chain) is merged (pull request 49). T27c (the signed configuration) and T27d (the audit record) are
  named in T27b's card and have no card yet.
- **T32** is split into T32a, T32b and T32c by its card; T32a is merged (pull request 29).
- **T44** is split into T44a (`doctor` with the DNS checks, merged), T44c, T44d and T44e (`init`); there is
  no T44b.
- **T18** is split into T18a1, T18a2 and T18b by its card; T18a1 is merged (pull request 52).
- The drafts of **T13** and **T17**, each on its own branch, propose splits of their own.
  Each has one row here until its card is on `main`, or a part of it is released or has a pull request.
- **T04** does not carry the Wycheproof vectors, which the spec has in its acceptance. The CTO first
  checks that they exist.
- **T09** gives the guard the whole message as one byte slice. ADR-019 says that the edge never
  holds a whole message in memory, and the CEO's directive says to bound memory (finding AF-02). So
  card T12 may not use the guard that way. T12a is merged without the guard, and T12b2 is merged as
  a function that no session calls. The decision that the CTO owes is due before T12c4, which calls it (OP-7 in
  `plan/tasks/T12.md`).
- SCR-014 changes limits of B5.1 for the guard (one header block, all blocks, the cap on a name). It is
  on `main` with T09 (pull request 7), and the CEO accepted it on 2026-12-28 (its status line).
- SCR-017: `rand` as a direct dependency of `inkfold-pgp`. It is on `main` with T06 (pull request 10), and
  the CEO accepted it on 2026-12-28 (its status line).
- The cross-check with Sequoia's `sq` moved out of T06 (the library check ran it with `sqop`).
- SCR-014 changes limits of B5.1 (its header says that no protected part is touched by the letter of
  B0.9), and T09 was not to merge before the CEO accepted it. The CEO did on 2026-12-28, and T09 merged
  after that.

## Change requests on a branch that the work above waits for or may meet

- SCR-047 (the bytes of the routing record, T05b) is accepted by its status line and open in pull request 54.
- SCR-049 (the bytes of a KeyBundle, T33b) is accepted by its status line, on `84-t33b-keybundle`; see "Owed measurements".
- SCR-050 (a message with several records, T14c1) is accepted by its status line, on `86-t14c1-message-commit`.
