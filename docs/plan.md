# Technical plan

Kept by the CTO. One row per task card or card part, in the order of the card numbers, and one pull
request per card or part. Each row links its card in `plan/tasks/` (spec B11.6) if the card is on
`main`, and the parts of one card share its file. Each row records the last verified status. The CTO
updates rows for open pull requests and changes them to merged when the work reaches `main`. Statuses include:

- `merged`, with the pull request's number;
- `open`: a pull request with the part's code is open;
- `held`: such a pull request is open and waits for something its body or comments name;
- `waits for`, with the card part that has to be merged first;
- `released, being built`, or `being built`: a branch has code of the part and it has no pull request yet;
- `released, not started`;
- `not released`, with what the part waits for;
- `card on main, not started`;
- `card drafted on branch`, with the branch's name;
- `no card yet` or `` no card on `main` ``: the part is named in another card, a handoff or SCR-064 only.

A pull request that carries only documents and no card has no row in the first table. The second table has
four merged pull requests that belong to no card. The task graph will be
`plan/task-graph.yaml`, which is not written yet. Each card's handoff goes to `plan/status/` on the
card's own branch and arrives here when that card merges.

Finish server development first. The vault client listener (T20d3) merged in train 25.
Complete the remaining server cards, including the SMTP listener (T12c5b1) and confined
Directory intake (T15n). Merge all server delivery pull requests and pass the full local
server end-to-end suite before starting work in the separate client repository. After
developing the client, run the full local end-to-end suite with both in a test install.

Astra 6.3 leads as CTO, with separate Astra 6.3 reviewers and Sol 6.2 engineers at medium effort.
Run 20 agents in parallel when independent work permits. See the [CEO's decision](company/decisions.md)
for the scope of the delegation.

[Train 25 (#431)](https://github.com/Inkfoldmail/inkfoldmail/pull/431) merged as `b1e6bce4`
with #413, #417, #419, #422, #424, #425 and #427 after all four required checks passed. The
post-merge run on `main` was still in progress at the last check.

[Train 26 (#435)](https://github.com/Inkfoldmail/inkfoldmail/pull/435) merged as `2ed9d035`
with #429, #430, #432, #433 and #434 after all four hosted checks passed. The hosted workspace
run passed 6,023 tests with 120 configured skips. Mutation checks reported 393 caught,
two timeouts and six missed out of 401 mutations. The six missed in `key_get` and
`key_bytes_or_null` need follow-up regression coverage.

The first six changes in Train 27 are #426 (kept submission keys), #436 (T24e decisions), #437
(push subscription transaction), #438 (private test-install endpoint documentation), #439
(founding preflight) and #440 (pinned DSN references). Train 27 (#469) reached local
`origin/main` at `de27dc9c`, with the actual Train 26 merge in its ancestry.

Train 27 continues from its six-member review head `6c2455db` with #441 (DKIM parser split),
#442 (disposable founder fixture), #443 (private `Invite/set`), #444 (private `Device/get`)
and #445 (five additional pinned DSN references). See [the integration status](../plan/status/train-27-extension.md)
for combined verification.

Train 28 stages #446, #447, #448 and #450 through #454. It includes #449 provisionally.
The candidate is held until the disposable login, Session and Inbox witness succeeds
against the running vault daemons in both Linux musl jobs.

Train 29 stages #455 and #456 for the SCR-192 tenancy work, plus #457 for live-edge
enrolment on a disposable private install. The #449 login witness hold still applies.
Train 29 is also held until #457's first-enrolment witness passes with real daemons
in both Linux musl jobs. Train 29 also stages #458, #459, #460, #461 and #462.

Train 30 replays #463 through #468, #470 and #472 through #475 on `f6503e97`,
with the reviewed #474 correction as a separate join. The corrected #449 fixture is
already in the base. See the [integration record](../plan/status/train-30.md).
The #449 and #457 Linux musl witnesses and the final integrated gates remain pending.

| Card | Title | Branch | Pull request | Status |
|---|---|---|---|---|
| [T01](../plan/tasks/T01.md) | workspace skeleton, CI and xtask | `03-t01-skeleton` | 2 | merged (2) |
| [T01b](../plan/tasks/T01b.md) | three pending gates, and the follow-ups from the review of T01 | `06-t01b-gates` | 12 | merged (12) |
| [T01c](../plan/tasks/T01.md) | the fuzz gate in a job of its own | `108-t01c-fuzz-job` | 78 | merged (78) |
| [T01g](../plan/tasks/T01.md) | four programs that start nothing say so and fail | `224-t01g` | 179 | merged (179) |
| [T01h](../plan/tasks/T01.md) | the guard on the feature `test-install`: the compile error, the marker, a gate | `225-t01h` | 181 | merged (181) |
| [T01h2](../plan/tasks/T01.md) | the release build refuses a test build and searches every program for the marker | `254-t01h2` | 196 | merged (196) |
| [T01h3](../plan/tasks/T01.md) | every shipped image is searched layer by layer for the test marker and for foreign programs; a test holds that nothing leaves CI | `493-t01h3` | 359 | merged (359, in train 18) |
| [T01j](../plan/status/T01j.md) | the fuzz crates build with their committed locks | `559-t01j` | 407 | merged (407, in train 23) |
| [T02a](../plan/tasks/T02.md) | the strict JSON reader and the seven error names | `23-t02a-strict-json` | 19 | merged (19) |
| [T02b](../plan/tasks/T02.md) | the text forms of ids, states and bytes, and the integers of the API | `97-t02b-text-forms` | 70 | merged (70) |
| [T02c1](../plan/tasks/T02.md) | the envelope, the common forms and the errors | `115-t02c1-envelope` | 87 | merged (87) |
| [T02c2](../plan/tasks/T02.md) | the objects of mailboxes, messages, threads, submissions and the submission key | `122-t02c2-objects` | 100 | merged (100) |
| [T02d1](../plan/tasks/T02.md) | the other objects of the API | `134-t02d1-objects` | 106 | merged (106) |
| [T02d2](../plan/tasks/T02.md) | the Session object and the problem details object | `125-t02d2-session` | 95 | merged (95) |
| [T02d3](../plan/tasks/T02.md) | the bodies of `/auth` | `471-t02d3` | 338 | merged (338, in train 11); released by the CTO on 2026-12-31 ([status](../plan/status/T02d3.md)) |
| [T02e](../plan/tasks/T02e.md) | an array in place of an object is refused | `74-t02e-objects` | 45 | merged (45) |
| [T02f](../plan/tasks/T02.md) | the rest of the error registry | none | none | closed: the names came with the cards that use them |
| [T02g](../plan/tasks/T02.md) | the administration objects | `177-t02g-admin-objects` | 146 | merged (146) |
| [T02h](../plan/tasks/T37.md) | the texts and bodies of enrolment, links and recovery | `244-t02h` | 194 | merged (194) |
| [T02i](../plan/tasks/T02.md) | `Domain/set`, an entry of the log about a domain, the check of a domain's name, 20 domains in the configuration (SCR-003, part a) | `479-t02i` | 346 | merged (346, in train 13, joined as one commit); released by the CTO on 2026-12-31 ([status](../plan/status/T02i.md)) |
| [T03a](../plan/tasks/T03.md) | the label registry | `55-t03a-labels` | 27 | merged (27) |
| [T03b](../plan/tasks/T03.md) | length prefixes and field encodings | `78-t03b-fields` | 50 | merged (50) |
| [T03c](../plan/tasks/T03.md) | the recovery wrap of the account root key, and the keys under it | `94-t03c-ark-wrap` | 71 | merged (71) |
| [T03d](../plan/tasks/T03.md) | the crate `inkfold-signed`: labels, field codec and signatures move there | `181-t03d-signed` | 149 | merged (149) |
| [T03e](../plan/tasks/T03.md) | the edge seal: its hash, its signed bytes, the check | `210-t03e-edge-seal` | 173 | merged (173) |
| [T03f](../plan/tasks/T03.md) | the Directory: writer, reader, normal form, lookup | `231-t03f` | 185 | merged (185) |
| [T03g](../plan/tasks/T03.md) | the table of addresses as `vectors/address/mailbox.txt`, its line of `contracts.lock`, and T03f's table test reading it | `472-t03g-address-vectors` | 334 | merged (334, in train 10); released by the CTO on 2026-12-31 ([status](../plan/status/T03g.md)) |
| [T04](../plan/tasks/T04.md) | HPKE suites 1 and 2 | `08-t04-hpke` | 6 | merged (6) |
| [T05a](../plan/tasks/T05.md) | the sealed envelope as a container | `69-t05a-envelope` | 40 | merged (40) |
| [T05b](../plan/tasks/T05.md) | the routing record | `82-t05b-routing-record` | 54 | merged (54) |
| [T05c](../plan/tasks/T05.md) | the padding and the two-step sealer | `497-t05c` | 372 | merged (372, in train 18) |
| [T05d](../plan/tasks/T05.md) | the envelope's plaintext | `371-t05d` | 269 | merged (269) |
| [T06](../plan/tasks/T06.md) | OpenPGP facade and the PKESK split | `11-t06-pgp` | 10 | merged (10) |
| [T06b](../plan/tasks/T06.md) | the writer and the reader for staging, in `inkfold-pgp` (SCR-107) | `407-t06b` | 288 | merged (288) |
| [T07a1](../plan/tasks/T07.md) | a clock and a DNS fake | `87-t07a1-fakes` | 57 | merged (57) |
| [T07](../plan/tasks/T07.md) (the rest) | `FakeFs`, the EVP fakes, the contract suite (T07a2, T07b, T07d) | none | none | not released. T07a2's card is written and not before the first install: waits for the CTO's read and rulings F-1 to F-6; nothing waits for it. T07b and T07d are outlines, not to be built: T07b waits for `spec/evp.md`, T07d for the files of B11.4 |
| [T07c](../plan/tasks/T40.md) | `FakeRelay` | none | none | waits for T40a |
| [T08](../plan/tasks/T08.md) | SMTP framer and bounded proofs | `04-t08-smtp-codec` | 9 | merged (9) |
| [T08b](../plan/tasks/T08.md) | the reader of SMTP replies | `196-t08b-reply-reader` | 162 | merged (162) |
| [T09](../plan/tasks/T09.md) | MIME guard | `05-t09-mime-guard` | 7 | merged (7) |
| [T10](../plan/tasks/T10.md) | sender authentication and the RFC 9989 tree walk | `16-t10-authcheck` | 17 | merged (17) |
| [T10b](../plan/tasks/T10.md) | header counts | `88-t10b-header-counts` | 58 | merged (58) |
| [T10c](../plan/tasks/T10.md) | one bound for all DNS answers of a message | `100-t10c-answer-bound` | 72 | merged (72) |
| [T11a](../plan/tasks/T11.md) | the rules, the score and the verdict | `79-t11a-classify-rules` | 53 | merged (53) |
| [T11b1](../plan/tasks/T11.md) | tokens and the naive Bayes | none | none | written, not released; behind the first install; waits for the CTO's read and SCR-114 (plain tokens) |
| [T11b2](../plan/tasks/T11.md) | the corpus and the precision test | none | none | not ready: T11b1; the corpus format, one pass rule, who adds the corpus (T11, OP-10); SCR-114 |
| [T11c](../plan/tasks/T11.md) | header counts that are not known | `89-t11c-unknown-headers` | 56 | merged (56) |
| [T12a](../plan/tasks/T12.md) | the SMTP session over any byte stream | `39-t12a-smtp-session` | 24 | merged (24) |
| [T12b1](../plan/tasks/T12.md) | sender authentication | `83-t12b1-authcheck` | 55 | merged (55) |
| [T12b2](../plan/tasks/T12.md) | the MIME guard as a function over one slice | `76-t12b2-mime` | 48 | merged (48) |
| [T12b3](../plan/tasks/T12.md) | the classifier as a function over values | `144-t12b3-classifier` | 114 | merged (114) |
| [T12c1](../plan/tasks/T12.md) | the listener, over a socket that is handed in | `62-t12c1-listener` | 35 | merged (35) |
| [T12c2a](../plan/tasks/T12.md) | `STARTTLS`: TLS and the signer, the key in `edge-keyd`; the certificate is handed in | `408-t12c2a` | 287 | merged (287, squashed into train 5) |
| [T12c2b](../plan/tasks/T12.md) | the certificate file of port 25 | `527-t12c2b` | 393 | merged (393, in train 22) ([status](../plan/status/T12c2b.md)); SCR-111 is accepted (2026-12-31); T31a2, which the harness lines waited for, is merged (385, in train 20); T12c2a is merged (287, in train 5) |
| [T12c3](../plan/tasks/T12.md) | recipients from the Directory: what is left is the alert to the vault (deliverable 15, outline); the deadline on a lookup is T12c3a's. The KeyBundle check is T33c's | none | none | no card to build; 15 waits for part c of SCR-004 (not written) |
| [T12c3a](../plan/tasks/T12.md) | recipients from the file of the Directory: `550`, `451`, reload, the account handed on; the deadline on a lookup | `488-t12c3a` | 357 | merged (357, in train 17); SCR-118 is accepted (2026-12-31); test installs only |
| [T12c4](../plan/tasks/T12.md) | staging, the guard, sealing, one commit, then `250` | `150-t12c4a-handover` | 135 | its first part, the hand-over to the spool (T12c4a), is merged (135); the rest not started |
| [T12c4b](../plan/tasks/T12.md) | encrypted staging, the session's half; the reply to a message of 0 bytes (SCR-107) | `473-t12c4b` | 340 | merged (340, in train 14); released by the CTO on 2026-12-31 ([status](../plan/status/T12c4b.md)) |
| [T12c4c](../plan/tasks/T12.md) | the check on a staged message: one slot, the guard, the classifier (SCR-107) | `487-t12c4c` | 351 | merged (351, in train 17) |
| [T12c4d](../plan/tasks/T12.md) | the record, the sealing stream, the edge's signature, to the hand-over | `538-t12c4d` | 396 | merged (396, in train 22) ([status](../plan/status/T12c4d.md)); T33c is merged (384, in train 19); T05c (372, in train 18), T12c4c (351, in train 17), T12c3a (357, in train 17), T12c4b (340, in train 14) and T13c3 (314, in train 6) are merged; T13c2 for a real run (merged, 358, in train 17) |
| [T12c4e](../plan/tasks/T12.md) | the times, the replies, the joining in `ports::Messages` | `563-t12c4e` | 414 | merged (414, in train 24), without the 5% cap of one network: test installs only ([status](../plan/status/T12c4e.md)); on `560-train-22` (409) |
| [T12c5a](../plan/tasks/T12.md) | the start of `edge-smtpd` up to the missing Directory | `309-t12c5a` | 222 | merged (222) |
| [T12c5b1](../plan/tasks/T12.md) | `edge-smtpd` listens: from SMTP to a committed record | `574-t12c5b1` | 423 | held for deterministic SCR-107 R5 evidence with both real daemons; the checks on `dbc73e6d` were queued at the last check |
| [T12c5b2](../plan/tasks/T12.md) | the proof: the binary's refusals, the swaks list, memory and stacks on Linux | none | none | card written, not released: waits for T12c5b1 and the CTO's read |
| [T12c5c](../plan/tasks/T12.md) | a planned stop (deliverable 32) | none | none | nothing to build for test installs (a stop is a crash); the handler waits for SCR-139 (proposed) and G3; waits for T12c5b1 |
| [T12d](../plan/tasks/T12.md) | the address parser: the path of `RCPT TO` in two halves | `364-t12d-mailbox` | 252 | merged (252). Owed beside it (the table "Owed elsewhere" in the card): no odd dots in a new address (SCR-003, part a); `501 5.1.3` in row 19 of SCR-029; the comparison with `smtp-proto`, before real mail; a cap on unknown recipients, before port 25 is open to the Internet |
| [T13a](../plan/tasks/T13.md) | the key daemon's core: TLS 1.3 signatures over a Unix socket | `95-t13a-keyd` | 63 | merged (63) |
| [T13b1](../plan/tasks/T13.md) | the frames of SCR-051 and an audit that holds nobody up | `105-t13b1-keyd-frames` | 75 | merged (75) |
| [T13b2](../plan/tasks/T13.md) | `main`: locked memory, configuration, sockets, keys, the real audit (outline) | none | none | both its parts are merged: T13b2a (184) and T13b2b (239) |
| [T13b2a](../plan/tasks/T13.md) | `edge-keyd`: locked memory, and three sockets with one role each | `226-t13b2a` | 184 | merged (184) |
| [T13b2b](../plan/tasks/T13.md) | `main` of `edge-keyd` | `341-t13b2b` | 239 | merged (239); it starts in a test install only |
| [T13c](../plan/tasks/T13.md) | the edge seal signature and the submission key | none | none | split into T13c1, T13c2, T13c3 and T13g; nothing is left in it |
| [T13c1](../plan/tasks/T13.md) | the edge seal signature | `277-t13c1` | 206 | merged (206) |
| [T13c2](../plan/tasks/T13.md) | the seal key's way in, in a test install | `498-t13c2` | 358 | merged (358, in train 17); SCR-074 is amended for it (2026-12-31) |
| [T13c3](../plan/tasks/T13.md) | `edge-smtpd` asks `edge-keyd` for a seal | `444-t13c3-ask-for-a-seal` | 314 | merged (314, in train 6) |
| [T13d1](../plan/tasks/T13.md) | the keys of a test install, on standard input | `322-t13d1` | 229 | merged (229); a configuration with `edge.seal_keys` cannot start before T13c2 |
| [T13d2a](../plan/tasks/T13.md) | `edge-keyd` makes the DKIM keys, and the link's key with its certificate | `489-t13d2a` | 356 | merged (356, in train 17) |
| [T13d2b](../plan/tasks/T13.md) | the sealed key file of `edge-keyd` | none | none | not released; waits for the request on the key file (owed, with the cryptographer) and the CEO (H15, H39) |
| [T13e](../plan/tasks/T13.md) | DKIM signatures for `edge-out` | `117-t13e-dkim` | 89 | merged (89) |
| [T13f](../plan/tasks/T13.md) | the client's signature for the link, in `edge-keyd` (SCR-084, accepted) | `404-t13f-sign-link` | 281 | merged (281, squashed into train 5) |
| [T13g](../plan/tasks/T13.md) | the submission key | none | none | what is certain is written, not released: waits for the request on opening a submission (O-23) |
| [T13h](../plan/tasks/T13.md) | the test daemons of `edge-keyd`: a directory for each test; no limit window and no client wait of 10 s | `456-t13h` | 325 | merged (325, in train 9); released by the CTO on 2026-12-30 ([status](../plan/status/T13h.md)) |
| [T14a](../plan/tasks/T14.md) | write order, recovery at a start and byte limit | `34-t14a-spool` | 25 | merged (25) |
| [T14b](../plan/tasks/T14.md) | the format of a spool file | `70-t14b-spool-format` | 41 | merged (41) |
| [T14c1](../plan/tasks/T14.md) | one commit for all recipients of a message | `86-t14c1-message-commit` | 67 | merged (67) |
| [T14c2](../plan/tasks/T14.md) | the share of a sender network (outline) | none | none | not ready: SCR-113 (proposed), the floor's figure, who counts and the frame for the network; VB-19 is open with the CEO |
| [T14d](../plan/tasks/T14.md) | the order inside a spool file | `102-t14d-file-order` | 76 | merged (76) |
| [T15a](../plan/tasks/T15.md) | the sending rules of EVP | `44-t15a-evp-sending` | 22 | merged (22) |
| [T15b1](../plan/tasks/T15.md) | the pins of both sides and the two TLS configurations (SCR-083, accepted) | `154-t15b1-pins` | 129 | merged (129) |
| [T15b2](../plan/tasks/T15.md) | the connector in `edge-spool`: TCP, the send buffer, TLS | none | none | is T15g3b, no separate card (ruled by the CTO on 2026-12-30) |
| [T15b3](../plan/tasks/T15.md) | the frames of the client's signature, and the signer in `edge-spool` (SCR-084, accepted) | `359-t15b3` | 249 | merged (249) |
| [T15c](../plan/tasks/T15.md) | the frame header and seven frames | `75-t15c-frames` | 51 | merged (51) |
| [T15d1](../plan/tasks/T15.md) | one connection of the vault link, from bytes to the window | `90-t15d1-link` | 61 | merged (61) |
| [T15d2a](../plan/tasks/T15.md) | the spool behind the link, first half: the loop | `106-t15d2a-link-steps` | 80 | merged (80) |
| [T15d2b](../plan/tasks/T15.md) | second half: the port over the spool | `137-t15d2b-spool-port` | 134 | merged (134) |
| [T15d3](../plan/tasks/T15.md) | the codec of a record on the link | `107-t15d3-deliver-codec` | 81 | merged (81) |
| [T15d4](../plan/tasks/T15.md), first half | the first frames, the times and the version | `96-t15d4-first-frames` | 68 | merged (68) |
| [T15d4](../plan/tasks/T15.md), second half | the start and the life of a link at the edge | `103-t15d4b-link-life` | 74 | merged (74) |
| [T15d](../plan/tasks/T15.md) (the rest) | the link over the real spool port on a simulated network: partitions, a three-day outage, duplicates, reconnects | none | none | not to be built as written: `turmoil` is not granted (the CTO, 2026-12-31); its tests are T15d5 |
| [T15d5](../plan/tasks/T15.md) | the rest of T15d without a simulator: `keep_up` over the real spool port on a fake network that a seed draws | `554-t15d5` | 404 | merged (404, in train 22) ([status](../plan/status/T15d5.md)) |
| [T15e](../plan/tasks/T15.md), first part | the frames between `edge-smtpd` and `edge-keyd` | `92-t15e1-ipc-frames` | 65 | merged (65) |
| [T15e](../plan/tasks/T15.md), second part | the frames between `edge-smtpd` and `edge-spool` | `101-t15e2-spool-frames` | 77 | merged (77) |
| [T15f](../plan/tasks/T15.md) | the listener in `edge-spool` | `111-t15f-spool-listener` | 82 | merged (82) |
| [T15g1](../plan/tasks/T15.md) | the service `edge-spool`: `run`, the life of the process | `126-t15g1-spool-service` | 96 | merged (96) |
| [T15g2](../plan/tasks/T15.md) | its socket | `138-t15g2-spool-socket` | 107 | merged (107) |
| [T15g3a](../plan/tasks/T15.md) | the link in the service: beside the listener, the seed, the notices | `323-t15g3a` | 231 | merged (231) |
| [T15g3b](../plan/tasks/T15.md) | the connector: TCP, the send buffer, TLS, its calls in the sandbox | `400-t15g3b` | 284 | merged (284, squashed into train 5); SCR-055 amended with it |
| [T15g4](../plan/tasks/T15.md) | its `main`: the start, the sandbox, the log, the service | `463-t15g4` | 329 | merged (329, in train 11, as one commit); released by the CTO on 2026-12-30; test installs only ([status](../plan/status/T15g4.md)) |
| [T15h](../plan/tasks/T15.md) | the frames of outgoing mail | `211-t15h-out-frames` | 174 | merged (174) |
| [T15j](../plan/tasks/T15.md) | the frame of the Directory | `410-t15j` | 286 | merged (286) |
| [T15k](../plan/tasks/T15.md) | `edge-spool` checks and stores the Directory | `476-t15k` | 344 | merged (344, in train 14); released by the CTO on 2026-12-31; T15j (merged, 286) and T15g3b (merged, 284, in train 5) are done; merges before T17d2; T15g4 (merged, 329, in train 11) only for a real start; test installs only ([status](../plan/status/T15k.md)) |
| [T15i](../plan/tasks/T15.md) | their way through `edge-spool` | `568-t15i` | 417 | merged (417, in train 25) ([status](../plan/status/T15i.md)) |
| [T15l1](../plan/tasks/T15.md) | the frames and their order for staging, in `inkfold-evp` (card T15l; SCR-107) | `409-t15l1` | 285 | merged (285) |
| [T15l2](../plan/tasks/T15.md) | the file, the budget and the listener for staging, in `edge-spool` (card T15l; SCR-107) | `417-t15l2` | 303 | merged (303); T15l1 and T15g3b, which it waited for, are merged; [status](../plan/status/T15l2.md) |
| [T15m](../plan/tasks/T15.md) | `edge-spool` checks and stores an account's KeyBundle (SCR-004, part b) | `485-t15m` | 352 | merged (352, in train 17) ([status](../plan/status/T15m.md)); test installs only |
| [T15n](../plan/tasks/T15.md#t15n-a-directory-through-the-real-main-of-edge-spool-2027-01-01) | A Directory through the real `main` of `edge-spool` | `582-t15n` | 428 | Held. The original `c78513fd` passed both real-UID musl profiles on x86-64 and aarch64 and its local `ci-local` run exited zero. On exact replay `70e59c44`, both Linux AArch64 musl profiles passed, all four detection controls failed as expected, and the rebuilt unmodified test-install passed. Hosted final-head checks and local V3 remain pending. This fixture precedes the joint vault/spool start. [Evidence](../plan/status/T15n.md) |
| [T16a](../plan/tasks/T16.md) | blob files, their write order and the sweep | `35-t16a-blobs` | 21 | merged (21) |
| [T16b1](../plan/tasks/T16.md) | the account's file: opening, tables, version, the trait to the pool | `99-t16b1-account-file` | 69 | merged (69) |
| [T16b2](../plan/tasks/T16.md) | insert a delivery | `109-t16b2-insert` | 84 | merged (84) |
| [T16b3](../plan/tasks/T16.md) | create, sweep, set the limit | `127-t16b3-create-sweep-limit` | 103 | merged (103) |
| [T16b4](../plan/tasks/T16.md) | the name check in `check-layers` | `93-t16b4-names` | 66 | merged (66) |
| [T16b5](../plan/tasks/T16.md) | `AuthContext`, `MessageStore::account` and the four calls | `141-t16b5-doors` | 115 | merged (115) |
| [T16b6](../plan/tasks/T16.md) | the insert bounds `pkesk` and `envelope` together | `542-t16b6` | 398 | merged (398, in train 23) |
| [T16c5](../plan/tasks/T16.md) | the tables of uploads and submissions | `268-t16c5` | 213 | merged (213). Its contract lines are on `main` (203, 209). The migration `004.sql` for `outbound_store` is not in its pull request: T32c6. The module that writes the table is a card of its own, owed by the CTO |
| [T16c6](../plan/tasks/T16.md) | open a message's blob by its id | `414-t16c6` | 291 | merged (291) |
| [T16c](../plan/tasks/T16.md) | everything else in `account.db` | none | none | cut to the end: T16c1 to T16c6, and T26c1 for the push handles. T16c3 is written and not released; mail that a client sealed has no contract (T16, C6-1) |
| [T16c1](../plan/tasks/T16.md) | mailboxes, and how a `/set` runs in the store | `286-t16c1` | 210 | merged (210) |
| [T16c2](../plan/tasks/T16.md) | reading, listing and changing mail | `302-t16c2` | 219 | merged (219) ([status](../plan/status/T16c2.md)) |
| [T16c3](../plan/tasks/T16.md) | destroying mail | `495-t16c3` | 363 | merged (363, in train 17) ([status](../plan/status/T16c3.md)); SCR-006's part on shredding is accepted with amendments (2026-12-31); test installs only until the CEO approves real mail |
| [T16c4](../plan/tasks/T16.md) | keys, devices and alias labels | `338-t16c4` | 238 | merged (238) |
| [T17b1](../plan/tasks/T17.md) | the bounded reader of the edge's frames | `153-t17b1-reader` | 142 | merged (142) |
| [T17b2](../plan/tasks/T17.md) | one record in work: the check, the body, the places | `173-t17b2-record` | 148 | merged (148) |
| [T17a](../plan/tasks/T17.md) | the call into the store, and the answer | `194-t17a-store-call` | 166 | merged (166) |
| [T17b3](../plan/tasks/T17.md) | the loop of one link | `195-t17b3-link-loop` | 171 | merged (171) |
| [T17b3c](../plan/tasks/T17.md) | the link tests wait until the outcome is told | `561-t17b3c` | 408 | merged (408, in train 23) |
| [T17b4](../plan/tasks/T17.md) | the start of a link, and the newest link | `236-t17b4` | 187 | merged (187) |
| [T17d1](../plan/tasks/T15.md) | the loop of a link sends a `Directory` of the vault's own | `482-t17d1` | 355 | merged (355, in train 17) ([status](../plan/status/T17d1.md)) |
| [T17d2](../plan/tasks/T15.md) | `vault-core` issues the Directory | `537-t17d2` | 395 | merged (395, in train 23); released by the CTO on 2026-12-31; on T32c8 (with `signer`; merged, 373, in train 20); T20d2 (343, in train 15), T17d1 (355, in train 17) and T15k (344, in train 14) are merged; SCR-122 is accepted; test installs only ([status](../plan/status/T17d2.md)) |
| [T17c](../plan/tasks/T17.md) | the acceptance: real store, kills, a full disk | `401-t17c` | 280 | merged (280); T17a (166) and T17b4 (187), which it waited for, are merged |
| [T17e1](../plan/tasks/T17.md) | the way for the vault's own frames in the loop of a link (SCR-004, part b) | `415-t17e1` | 302 | merged (302, in train 6) |
| [T17e2](../plan/tasks/T17.md) | `vault-core` sends a KeyBundle while its member has a live session (SCR-004, part b) | none | none | card written, not released: waits for T47b and T20d3; T20d2 (merged, 343, in train 15), T22d4c (merged, 367, in train 19), T22d4d (merged, 386, in train 21), T17e1 (merged, 302, in train 6), T22d4b (merged, 318, in train 6), T18b2c (merged, 293) and T22d4a (merged, 300) are done |
| [T17e2a](../plan/tasks/T17.md#t17e2a-carry-the-checked-caller-through-publication-completion) | checked caller and confirmed KeyBundle completion proof | `645-t17e2-completion` | 468 | reviewed and staged at `5bb97cd6` in Train 30 for test-only completion under SCR-207 ([status](../plan/status/T17e2a.md)). Actual publication remains held |
| [T17e2b](../plan/tasks/T17.md#t17e2b-read-an-unsent-bundle-during-the-members-first-access-request) | witness first-access bundle reads and matching frame completion | `653-t17e2-read` | 475 | reviewed and staged in Train 30 as test-only proof under SCR-213 ([status](../plan/status/T17e2b.md)). Passwords are eligibility-only. Live activation remains held |
| [T18a1](../plan/tasks/T18.md) | the method list, the authorisation table and the door's checks | `81-t18a1-jmap-door` | 52 | merged (52) |
| [T18a2](../plan/tasks/T18.md) | the envelope through the door: the limits, `#` arguments, the fuzz target | `123-t18a2-envelope-door` | 98 | merged (98) |
| [T18a3](../plan/tasks/T18.md) | the `/changes` calculation | `120-t18a3-changes` | 92 | merged (92) |
| [T18b1](../plan/tasks/T18.md) | the Session object | `139-t18b1-session` | 109 | merged (109) |
| [T18b2a](../plan/tasks/T18.md) | the memory of one API request: SCR-092 in the ceiling and the order | `235-t18b2a` | 186 | merged (186) |
| [T18b2b](../plan/tasks/T18.md) | the API call and the Session over HTTP, error names on the wire | `278-t18b2b` | 207 | merged (207) |
| [T18b2c](../plan/tasks/T18.md) | the real store behind the door, and the table of handlers | `413-t18b2c` | 293 | merged (293); released by the CTO (condition met on 2026-12-30) |
| [T18b2d](../plan/tasks/T18.md) | `a_method_that_is_not_built_is_unknown` fails with a sentence when every method has a handler | `584-t18b2d` | 425 | merged (425, in train 25) ([status](../plan/status/T18b2d.md)); SCR-177 accepted |
| [T18a4](../plan/tasks/T18.md) | the door keeps room for a full answer (SCR-143) | `532-t18a4` | 391 | merged (391, in train 21) ([status](../plan/status/T18a4.md)); it is merged before T20d3, as SCR-143 asks |
| [T19a1](../plan/tasks/T19.md) | `Mailbox/get`, both `/changes`, `EncryptedEmail/query`, `Thread/get`: the first real handlers | `490-t19a1` | 362 | merged (362, in train 18) ([status](../plan/status/T19a1.md)); measurement-only draft #353 closed unmerged and retains the `into_type` figure |
| [T19a2](../plan/tasks/T19.md) | `EncryptedEmail/get` | `512-t19a2` | 383 | merged (383, in train 20) ([status](../plan/status/T19a2.md)); the change to SCR-060 that its merge waited for is accepted (SCR-143), and T18a4 is merged (391, in train 21), before T20d3; measurement-only draft #379 closed unmerged and retains the measuring program and its recorded results |
| [T19b1](../plan/tasks/T19.md) | `Mailbox/set` and `EncryptedEmail/set` | `513-t19b1` | 382 | merged (382, in train 20) ([status](../plan/status/T19b1.md)); measurement-only draft #374 closed unmerged and retains the `into_type` figure |
| [T19b3](../plan/tasks/T19.md) | an upload reaches the real store | `351-t19b3` | 242 | merged (242) ([status](../plan/status/T19b3.md)) |
| [T20a](../plan/tasks/T20.md) | refusing to start, and the order of an upload | `68-t20a-vault-core-uploads` | 38 | merged (38) |
| [T20b](../plan/tasks/T20.md) | the WebSocket conversation | `185-t20b-websocket-conversation` | 157 | merged (157) |
| [T20c1](../plan/tasks/T20.md) | the HTTP connection, the paths and the refusals without a body | `114-t20c1-http-refusals` | 85 | merged (85) |
| [T20c2](../plan/tasks/T20.md) | a body in memory, and the second step of the proof | `124-t20c2-bodies` | 99 | merged (99) |
| [T20c3](../plan/tasks/T20.md) | upload and download over HTTP | `140-t20c3-transfers` | 110 | merged (110) |
| [T20c4](../plan/tasks/T20.md) | the WebSocket over HTTP | none | none | waits for `tokio-tungstenite` at G3; its piece for the web page also for SCR-066 and SCR-082 |
| [T20c5](../plan/tasks/T20.md) | TLS in front of the API | `480-t20c5` | 348 | merged (348, in train 16); not wired: the program starts no listener and takes one item until the joining card does ([status](../plan/status/T20c5.md)). SCR-112 is accepted (2026-12-30). Released by the CTO on 2026-12-31; T27c4 is merged (342, in train 12) |
| [T20c6](../plan/tasks/T20.md#t20c6-a-body-that-is-dropped-is-wiped-2026-12-31) | wipe partial HTTP request bodies when gathering ends | `586-t20c6` | 427 | merged (427, in train 25) ([status](../plan/status/T20c6.md)) |
| [T20d1a](../plan/tasks/T20.md) | `vault-core` starts: databases, health, the idle call; serves no account | `392-t20d1a` | 278 | merged (278); the operator's group is 47205 (T20, OP-33) |
| [T20d1b](../plan/tasks/T20.md) | the sweep and the reserve file in `vault-core` | `461-t20d1b` | 330 | merged (330, in train 10); released by the CTO on 2026-12-30 ([status](../plan/status/T20d1b.md)) |
| [T20d2](../plan/tasks/T20.md) | the link in `vault-core` | `474-t20d2` | 343 | merged (343, in train 15); T20d1b is merged (330, in train 10); T32b2 (merged, 273) and T32f (merged, 297) are done; SCR-110 is accepted (T20, OP-34) |
| [T20d3](../plan/tasks/T20.md) | the clients joined in `vault-core` | `562-t20d3` | 413 | merged (413, in train 25) ([status](../plan/status/T20d3.md)); it calls `with_push` only after the store call of SCR-159, point 2, has merged (SCR-159, point 3); T26c2f owns the later push route join |
| [T20d3a](../plan/tasks/T20.md) | the real store behind an upload and a download, and the login name | `470-t20d3a` | 336 | merged (336, in train 11); released by the CTO on 2026-12-31 ([status](../plan/status/T20d3a.md)) |
| [T20d3c](../plan/tasks/T20.md#t20d3c-measure-the-idle-vault-at-250-accounts) | server-side startup, RSS and idle CPU at 250 accounts (B1.3, T20d3 test 12) | `598-t20d3c` | 434 | merged (434, in train 26) ([status](../plan/status/T20d3c.md)); 250-account hosted Linux fixture passed on x86-64 and arm64 |
| [T21](../plan/tasks/T21.md) | OPAQUE, the server side | `10-t21-opaque` | 8 | merged (8) |
| [T22a](../plan/tasks/T22.md) | the check of a DPoP proof, and the replay cache | `72-t22a-dpop` | 42 | merged (42) |
| [T22b1](../plan/tasks/T22.md) | a proof without a token | `113-t22b1-proof-without-token` | 86 | merged (86) |
| [T22b2](../plan/tasks/T22.md) | nonces, and the proof state of one account | `129-t22b2-nonces` | 97 | merged (97) |
| [T22b3](../plan/tasks/T22.md) | the rules of the tokens | `118-t22b3-token-rules` | 91 | merged (91) |
| [T22b4](../plan/tasks/T22.md) | the gate: the one order in which a request is let in | `133-t22b4-gate` | 104 | merged (104) |
| [T22b5](../plan/tasks/T22.md) | `auth.db` | `130-t22b5-auth-db` | 105 | merged (105) |
| [T22b6](../plan/tasks/T22.md) | a logout keeps the spent tokens, and a `jti` cache for each device | `536-t22b6` | 392 | merged (392, in train 23) |
| [T22b7](../plan/tasks/T22.md) | the memory of the nonce and `jti` caches, measured | `491-t22b7` | 361 | merged (361, in train 17) |
| [T22c](../plan/tasks/T22.md) | the device list, rest | none | none | closed: nothing left to build (SCR-069, ruling 1; T22c1 merged; the rest is in T37 and T47) |
| [T22c1](../plan/tasks/T22.md) | the bytes of the device list | `242-t22c1` | 190 | merged (190) |
| [T22d1](../plan/tasks/T22.md) | the open login, the password change and the backoff | `119-t22d1-open-login` | 90 | merged (90) |
| [T22d2](../plan/tasks/T22.md) | the frames between `vault-core` and `vault-auth` | `131-t22d2-auth-frames` | 102 | merged (102) |
| [T22d3](../plan/tasks/T22.md) | the process `vault-auth`, part one | `143-t22d3-vault-auth` | 140 | merged (140) |
| [T22d3b](../plan/tasks/T22.md) | `vault-auth` starts | `394-t22d3b` | 271 | merged (271). A test install only: a release refuses until the CEO answers O-33. Its database is `/auth/auth.db` (SCR-104) |
| [T22d4a](../plan/tasks/T22.md) | the client of `vault-auth` in `vault-core` | `412-t22d4a` | 300 | merged (300) ([status](../plan/status/T22d4a.md)). Never run against a real `vault-auth` |
| [T22d4b](../plan/tasks/T22.md) | a device out of two stores, and the revocation after a reuse | `451-t22d4b` | 318 | merged (318, in train 6) ([status](../plan/status/T22d4b.md)) |
| [T22d4c](../plan/tasks/T22.md) | the check of a caller over the gate; logout and the new password | `483-t22d4c` | 367 | merged (367, in train 19) ([status](../plan/status/T22d4c.md)). Never run against a real `vault-auth`; owed by D4-9: the restore card (T30) says how a device added after the restored copy is repaired, and the card that brings web tokens says what they are compared with |
| [T22d4d](../plan/tasks/T22.md) | login and refresh over HTTP | `510-t22d4d` | 386 | merged (386, in train 21) ([status](../plan/status/T22d4d.md)). Never run against a real `vault-auth` |
| [T22d4e](../plan/tasks/T22.md) | a revoked device's cache is forgotten | `566-t22d4e` | 410 | merged (410, in train 23), built on 392 ([status](../plan/status/T22d4e.md)) |
| [T22d5](../plan/tasks/T22.md) | five frames for enrolment, links and recovery | `255-t22d5` | 198 | merged (198) |
| [T22d6](../plan/tasks/T22.md) | `vault-auth` answers them | `301-t22d6` | 218 | merged (218) |
| [T22d7](../plan/tasks/T22.md) | a budget of password tries for each account (SCR-103) | `350-t22d7` | 245 | merged (245) |
| [T22e](../plan/tasks/T22.md) | the fuzz target `opaque_messages` | `112-t22e-opaque-fuzz` | 83 | merged (83) |
| [T22f](../plan/tasks/T22.md) | `auth.db`: the first record with its device, a further device, a recovery | `269-t22f` | 208 | merged (208) |
| [T23a](../plan/tasks/T23.md) | the TLS decision and the retry schedule | `64-t23a-tls-schedule` | 37 | merged (37) |
| [T23b1](../plan/tasks/T23.md) | the MTA-STS reader: TXT record, policy file, MX match | `430-t23b1` | 308 | merged (308) |
| [T23b2](../plan/tasks/T23.md) | the TLSA reader and DANE checks | none | none | card written, not released; SCR-109 is accepted (2026-12-31) and leaves DANE out of version 1, so the card is not on the way of the first install; waits for G3; T23b3 is merged (390, in train 21); pull request 257 is merged |
| [T23b3](../plan/tasks/T23.md) | the lookups and the choice of host | `531-t23b3` | 390 | merged (390, in train 21) ([status](../plan/status/T23b3.md)) |
| [T23b4](../plan/tasks/T23.md) | the policy fetch and cache, the TLS client and the sockets of `edge-out` | none | none | split on 2026-12-31 into T23b4b and T23b4a; nothing is left in it |
| [T23b4b](../plan/tasks/T23.md) | the TCP connect to a checked address, the TLS client of `edge-out`, the file of roots; `tls12` of `rustls` and its four conditions | `551-t23b4b` | 402 | merged (402, in train 22) ([status](../plan/status/T23b4b.md)); G3 is ruled (2026-12-31) |
| [T23b4a](../plan/tasks/T23.md) | the MTA-STS cache and the fetch of a policy (`hyper` as a client; `want` and `try-lock` enter the lock) | `565-t23b4a-fetch` | 411 | the cache half is merged (399, in train 20); the fetch half is merged (411, in train 23) ([status](../plan/status/T23b4a.md)) |
| [T23c](../plan/tasks/T23.md) | the queue of one message, pure | `180-t23c-outbound-queue` | 151 | merged (151) |
| [T23d](../plan/tasks/T23.md) | the store of `edge-out` on disk | `232-t23d` | 188 | merged (188) |
| [T24a](../plan/tasks/T24.md) | DKIM, the client half | `174-t24a-dkim-client` | 152 | merged (152) |
| [T24b](../plan/tasks/T24.md) | one SMTP dialogue as a client | `238-t24b` | 189 | merged (189) |
| [T24c1](../plan/tasks/T24.md) | what `edge-out` answers to a submission | `569-t24c1` | 416 | merged (416, in train 23) |
| [T24c2](../plan/tasks/T24.md) | the service: one connection to `edge-spool`, answers in the order read | `572-t24c2` | 419 | merged (419, in train 25) ([status](../plan/status/T24c2.md)); T24c1 is merged |
| [T24d](../plan/tasks/T24.md) | bounces, notices and mail inside the install (ruling sheet) | none | none | not ready: the seal and spool authority are proposed in [SCR-198](../scr/198-t24d-report-reservation-and-handoff.md); B3 is accepted under [SCR-194](../scr/194-t24d-report-format.md) (T24d1 covers fixtures) and the store caller is staged under SCR-198 §3 (T24d3); T12c4d (396, train 22), T13c2 (358, train 17), and T13c3 (314, train 6) are merged; RFC 3464 and 6522 are pinned under [SCR-188](../scr/188-t24d-pin-dsn-texts.md), with five more references under [SCR-197](../scr/197-t24d-pin-more-dsn-texts.md); not on the first-delivery path |
| [T24d1](../plan/tasks/T24.md#t24d1-the-ascii-report-writer) | pure ASCII delay and terminal report writer | `620-t24d-report` | 446 | staged locally in train 28 for fixture use under SCR-194 ([status](../plan/status/T24d1.md)). The product caller comes with B1/T24f2b |
| [T24d2](../plan/tasks/T24.md#t24d2-durable-report-reservation-and-settlement) | report reservation and durable settlement | `630-t24d-b1` | 451 | reviewed and staged locally in train 28 for fixtures under SCR-198 §1 ([status](../plan/status/T24d2.md)). B1 transport and startup remain separate |
| [T24d3](../plan/tasks/T24.md#t24d3-outgoing-store-report-caller) | outgoing-store report caller | `651-t24d3` | 464 | reviewed and staged in Train 30 at `b652a213` under accepted SCR-198 §3 ([status](../plan/status/T24d3.md)). B1 transport and activation remain separate |
| [T24d4](../plan/tasks/T24.md#t24d4-disposable-report-handover-with-current-roles) | disposable report handover using current roles | `656-t24d4` | 472 | reviewed and staged in Train 30 for disposable fixtures under SCR-198 §4 ([status](../plan/status/T24d4.md)). Any installed report path remains gated |
| [T24e](../plan/tasks/T24.md#t24e-opening-a-submission-and-its-checks) | opening a submission and its checks (ruling sheet) | none | none | four owner decisions recorded by #436. T24e1 released under the scoped contract in #458 (`f2ddd833`). T24e4a is scoped library work. The full T24e remains held for the remaining protected proposals, delivery of the device list and T13g. A future opening requires whole-memory locking, startup refusal if unavailable and a measured limit |
| [T24e1](../plan/tasks/T24.md#t24e1-signed-submission-statement) | signed submission statement reader and writer | `641-t24e1` | 460 | reviewed and staged at `3a855a74` for disposable test keys ([status](../plan/status/T24e1.md)). Runtime opening remains held |
| [T24e3a](../plan/tasks/T24.md#t24e3a-the-devicelist-link-flight) | DeviceList codec and bounded adjacent link flight | `655-t24e3` | 474 | reviewed and staged in Train 30 under [SCR-215](../scr/215-t24e-device-list-flight.md) for disposable fixture transport ([status](../plan/status/T24e3a.md)); runtime sender waits for T24e4/T24e5. [SCR-247](../scr/247-t24e3a-independent-frame-inventory.md) records the independent frame-inventory correction at `39a0f6fd`. Corrected `95db425d` is staged locally. Source default, no-default and TLS suites passed. Integrated rerun remains pending |
| [T24e4a](../plan/tasks/T24.md#t24e4a-verify-one-supplied-device-list-pair) | verify one supplied KeyBundle and signed DeviceList | `649-t24e-next` | 463 | reviewed and staged in Train 30 at `1ea86039` for disposable pair verification only under [SCR-210](../scr/210-t24e-verified-device-pair.md) ([status](../plan/status/T24e4a.md)); transport and storage remain separate |
| [T24e6a](../plan/tasks/T24.md#t24e6a-split-dkim-header-reading-from-body-feeding) | internal DKIM header and body split | `616-t24e6a` | 441 | staged locally in train 27 at `142c00bd` ([status](../plan/status/T24e6a.md)). T24e6 still owes the SMTP piece source |
| [T24e6b](../plan/tasks/T24.md#t24e6b-bounded-message-pieces-in-the-smtp-writer) | bounded pieces in the existing SMTP writer | `627-t24e6b` | 448 | staged locally in train 28 ([status](../plan/status/T24e6b.md)). The production reader and joining remain T24e7 and T24f2b work |
| [T24e6d](../plan/tasks/T24.md#t24e6d-signed-pieces-for-one-smtp-dialogue) | checked summary and signed piece source | `648-t24e6d` | 465 | reviewed and staged in Train 30 at `ee717c3e` ([status](../plan/status/T24e6d.md)). Live dialogue joining remains with T24f2b |
| [T24e7a](../plan/tasks/T24.md#t24e7a-dkim-and-smtp-message-checks-on-one-cleartext-traversal) | DKIM and SMTP message checks on one cleartext traversal | `631-t24e7-brief` | 450 | reviewed and staged locally in train 28 ([status](../plan/status/T24e7a.md)). The full first pass remains T24e7 work |
| [T24f1](../plan/tasks/T24.md) | from the client's results to the queue's outcomes, pure | `458-t24f1` | 323 | merged (323, in train 8) |
| [T24f2a](../plan/tasks/T24.md) | one attempt for the places of one domain | `570-t24f2a` | 418 | merged (418, in train 23) |
| [T24f2b](../plan/tasks/T24.md) | the steps of the queue, the signer and the process (outline) | none | none | outline; waits for T24f2a, T24c2, T24d and T24e |
| [T25a](../plan/tasks/T19.md) | `EmailSubmission/get` and `/set` | `514-t25a` | 380 | merged (380, in train 19), built on 362. Its text is in T19's card |
| [T25b1](../plan/tasks/T25.md) | the row of a submission, pure | `186-t25b1-submission-row` | 158 | merged (158) |
| [T25b2](../plan/tasks/T25.md) | the four calls without a user | `460-t25b2` | 327 | merged (327, in train 9); released by the CTO on 2026-12-30 ([status](../plan/status/T25b2.md)) |
| [T25b3](../plan/tasks/T25.md) | the row follows SCR-096 | `450-t25b3` | 317 | merged (317, in train 6) ([status](../plan/status/T25b3.md)) |
| [T25c0](../plan/tasks/T25.md) | the vault's record of the edge's store | `464-t25c0` | 333 | merged (333, in train 10); released by the CTO on 2026-12-31 ([status](../plan/status/T25c0.md)) |
| [T25c0b](../plan/tasks/T25.md) | the state of one account by its id | `465-t25c0b` | 331 | merged (331, in train 9); released by the CTO on 2026-12-31 ([status](../plan/status/T25c0b.md)) |
| [T25c1](../plan/tasks/T25.md) | the frames of outgoing mail through a link | `467-t25c1` | 335 | merged (335, in train 12); released by the CTO on 2026-12-31 ([status](../plan/status/T25c1.md)) |
| [T25c2](../plan/tasks/T25.md) | the sender's conversation, pure | `469-t25c2` | 339 | merged (339, in train 12); released by the CTO on 2026-12-31 ([status](../plan/status/T25c2.md)) |
| [T25c3](../plan/tasks/T25.md) | the sender's loop over the stores | `523-t25c3` | 389 | merged (389, in train 23); T25b2 (merged, 327, in train 9), T25c0 (merged, 333, in train 10), T25c1 (merged, 335, in train 12), T25c2 (merged, 339, in train 12), T25c0b (merged, 331, in train 9), T25e (merged, 324, in train 8), T32e (merged, 290) and T20d2 (merged, 343, in train 15) are done; T25a, for its wake, is merged (380, in train 19) |
| [T25c4](../plan/tasks/T25.md) | the sender is switched on | none | none | card written, not released: waits for T25c3 (in review, 389), T25f (being built), T28e (in review, 370) and T26c2a's port; T25a (380, in train 19) and T30g (364, in train 18) are merged |
| [T25d](../plan/tasks/T25.md) | a restored vault does not send until the operator confirms (ruling sheet) | none | none | needed before real mail; needs a request; D4 |
| [T25e](../plan/tasks/T25.md) | the number in `Submit` and `Send` (wire) | `457-t25e` | 324 | merged (324, in train 8) |
| [T25f](../plan/tasks/T25.md) | the reader of submission keys | `546-t25f` | 397 | merged (397, in train 23); SCR-149 accepted on 2026-12-31; T25c3 (389) is in the same train |
| [T25g](../plan/tasks/T25.md#t25g-the-kept-submission-keys-only-checked-ones-a-bound-and-the-removal-of-ended-ones) | check, bound and sweep kept submission keys | `583-t25g` | 426 | staged in train 27 at `19aebea2`; four hosted checks passed; remaining review and integration evidence is pending; gates T25c4 ([status](../plan/status/T25g.md)) |
| [T26a](../plan/tasks/T26.md) | push: the queue, as a machine without clock or network | `184-t26a-push-queue` | 154 | merged (154) |
| [T26b](../plan/tasks/T26.md) | push: the relay client | none | none | waits for T40a and T07c |
| [T26c1](../plan/tasks/T26.md) | push: the handles in the store | `500-t26c1` | 366 | merged (366, in train 17); the contract lines of `spec/account.sql` (SCR-077, decision 4) came with 369 (train 15) |
| [T26c2a](../plan/tasks/T26.md) | push: the handles past ingest to a sink | `509-t26c2a` | 375 | merged (375, in train 19) |
| [T26c2b](../plan/tasks/T26.md) | push: `PushSubscription/get` and `/set` | `552-t26c2b` | 401 | merged (401, in train 22) ([status](../plan/status/T26c2b.md)); SCR-159 is accepted (2027-01-01); not reachable before T20d3 and the store call of SCR-159, point 2 |
| [T26c2c](../plan/tasks/T26.md) | push: the sink, the loop and the registration (outline) | none | none | waits for T26b, T26c2a, T20d2 (merged, 343, in train 15); O-31 for a real install; T27c for the relay's address |
| [T26c2d](../plan/tasks/T26.md#t26c2d-the-create-and-the-destroy-of-a-push-subscription-in-one-transaction-store) | push: create and destroy in one store transaction | `581-t26c2d` | 422 | merged (422, in train 25) ([status](../plan/status/T26c2d.md)); SCR-159 and SCR-179 accepted and T26c2b merged |
| [T26c2e](../plan/tasks/T26.md#t26c2e-pushsubscriptionset-uses-the-one-call-jmap) | push: serialize the reply within the transaction and notify the queue after commit | `601-t26c2e` | 437 | open at `3106d194` and staged in train 27; SCR-183 accepted; startup follows in T26c2f ([status](../plan/status/T26c2e.md)) |
| [T27a](../plan/tasks/T27a.md) | logs and metrics that cannot carry mail data | `07-t27a-obs` | 4 | merged (4) |
| [T27b](../plan/tasks/T27b.md) | the audit hash chain | `77-t27b-audit-chain` | 49 | merged (49) |
| [T27c1](../plan/tasks/T27c.md) | the check of the signed configuration | `267-t27c1` | 204 | merged (204) |
| [T27c4](../plan/tasks/T27c.md) | the field `client.certificate` | `477-t27c4` | 342 | merged (342, in train 12); released by the CTO on 2026-12-31 ([status](../plan/status/T27c4.md)) |
| [T27c2](../plan/tasks/T27c.md) | the fields of the configuration, the reader of its files, and the raising of the mark | `293-t27c2` | 214 | merged (214) |
| [T27c3](../plan/tasks/T27c.md) | the pins in the configuration, and 2,048 items for 512 (SCR-004, part b) | `418-t27c3` | 295 | merged (295) |
| [T27e](../plan/tasks/T27e.md) | a log on standard error that holds up nobody | `136-t27e-log-sink` | 112 | merged (112) |
| [T28a](../plan/tasks/T28.md) | the sandbox of `edge-spool`, the pattern for the others | `227-t28a` | 183 | merged (183) |
| [T28a2](../plan/tasks/T28.md) | the sandbox of `edge-spool`: no special bit at the making of a file, a panic without a backtrace, one entry | `264-t28a2` | 200 | merged (200) |
| [T28b](../plan/tasks/T28.md) | the sandbox of `edge-keyd` | `298-t28b` | 216 | merged (216) |
| [T28c2](../plan/tasks/T28.md) | tests that hold the whole sandbox of `edge-keyd` and `edge-smtpd`: the list of calls, a later thread, the flags of `sendto`, the view | none | none | card written; released by the CTO when its pull request merges. T28f, whose sandbox tests of `edge-gate` it takes over, is merged (305); it waits for nothing else |
| [T28c](../plan/tasks/T28.md) | the sandbox of `edge-smtpd` | `339-t28c` | 237 | merged (237) |
| [T28d](../plan/tasks/T28.md) | the sandbox of `vault-auth` | `492-t28d` | 368 | merged (368, in train 21) ([status](../plan/status/T28d.md)). Its view is `/auth` (SCR-104). |
| [T28e1](../plan/tasks/T28.md) | the sandbox of `vault-core`: the data and the health socket | `504-t28e1` | 370 | merged (370, in train 20) ([status](../plan/status/T28e1.md)); built with T28e2 |
| [T28e2](../plan/tasks/T28.md) | the same for the link and the migration (outline) | `504-t28e1` | 370 | merged (370, in train 20) ([status](../plan/status/T28e1.md)), built with T28e1 |
| [T28e3](../plan/tasks/T28.md) | the sandbox of `vault-core`: the clients | `562-t20d3` | 413 | merged (413, in train 25) ([status](../plan/status/T28e3.md)) |
| [T28f](../plan/tasks/T28.md) | the sandbox of `edge-gate` | `431-t28f` | 305 | merged (305); [status](../plan/status/T28f.md) |
| [T30a](../plan/tasks/T30.md) | make a backup set, and check one | none | none | card written, not released; waits for the CTO's release, T45f (SCR-104) and the amendment of SCR-033's list of commands without `load()`, owed by the CTO; also for the text change to SCR-078 and SCR-086 that SCR-104, change 7, promises (owed by the CTO) |
| [T30b](../plan/tasks/T30.md) | restore and rollback | none | none | card written, not released; waits for the CTO's release, T30a, T45f and the same amendment; also for the text change to SCR-078 and SCR-086 that SCR-104, change 7, promises (owed by the CTO) |
| [T30c](../plan/tasks/T30.md) | closing `system.db` and `auth.db` after a restore | `478-t30c` | 345 | merged (345, in train 13); released by the CTO on 2026-12-31 ([status](../plan/status/T30c.md)) |
| [T30d](../plan/tasks/T30.md) | the edge remembers how far the vault had come (outline) | none | none | written, not released; waits for SCR-087 (proposed), T15g3b (merged, 284) and T20d2 (merged, 343, in train 15) |
| [T30e](../plan/tasks/T30.md) | the restore drill, `support-bundle`, `fsck` (outline) | none | none | written, not released; the drill waits for T30a, T30b (T30c is merged, 345), T30g, T20d3, T37g and a client; `support-bundle` for no other card; `fsck` for its own request (not numbered) and the CEO's INV-11 sentence |
| [T30f](../plan/tasks/T30.md) | the admin socket of `vault-core` (outline) | none | none | written, not released; waits for SCR-093 (reserved, not written) |
| [T30g](../plan/tasks/T30.md) | the closing at the start of `vault-core` and `vault-auth` | `503-t30g` | 364 | merged (364, in train 18); T30c is merged (345, in train 13). On `main` before T30b reaches an operator, the drill and the first install, and before T17d2 and T25c3 (ruled by the CTO, 2026-12-31: T20d2 merged first, in train 15; until T30g is merged `vault-core` refuses to start beside the marks `restoring` and `closing`) |
| [T31a1](../plan/tasks/T31.md) | a test install that starts every daemon, stage 1: the harness, with stand-ins | `316-t31a1`, `360-t31a1-race` | 227, 246 | merged (227), and a program that ended alone is always noticed (246); no real daemon started: `edge-smtpd` (T12c5a, merged) is owed next |
| [T31a1, follow-up](../plan/tasks/T31.md) (T31a1c) | the harness of a test install makes `/auth` and not `/data/auth` (SCR-104), and the folder `keys` (SCR-004, part b, K5) | `459-t31a1c` | 322 | merged (322, in train 8) |
| [T31a1b](../plan/tasks/T31.md) | the harness of a test install starts `edge-keyd` and `edge-smtpd`; the way down when daemons depend on each other | `405-t31a1b` | 283 | merged (283) |
| [T31a2](../plan/tasks/T31.md) | stage 2: a sealed record from the spool to a row in the vault | `515-t31a2` | 385 | merged (385, in train 20) |
| [T31a3](../plan/tasks/T31.md) | stage 3: a message with TLS from SMTP to the stored mail, opened with the member's test key | none | none | outline, not yet a card; rulings S-1 to S-6 made on 2026-12-30; waits for T31a2, T13c2, T12c2b (being built; SCR-111 is accepted), T12c3a, T33c, T12c4b to T12c4e and T12c5b1; T15g4 (merged (329, in train 11)), T13c3 (merged (314, in train 6)), T12c2a (merged (287, in train 5)) and T31a1c (merged (322, in train 8)) are done |
| [T31a4](../plan/tasks/T31.md#t31a4-a-disposable-member-logs-in-and-reads-its-inbox) | a disposable member logs in through real vault daemons and reads its Inbox | `623-server-login` | 449 | provisionally staged in Train 28 under SCR-196. Train 29 joins the account fixture correction after the hosted Session 500 and [SCR-237](../scr/237-t31a4-fixture-and-repository-checks.md) ([status](../plan/status/T31a4.md)). Both Linux musl witnesses remain required on the joined head |
| [T32a](../plan/tasks/T32.md) | open, pool, migrate and copy account databases | `40-t32a-tenancy` | 29 | merged (29) |
| [T32b1](../plan/tasks/T32.md) | migrate one account file by its own version | `175-t32b1-migrate-account` | 147 | merged (147) |
| [T32b2](../plan/tasks/T32.md) | check, copy and migrate all databases at the start | `395-t32b2` | 273 | merged (273). Released by the CTO on 2026-12-30; ruled: `cargo mutants` over the files the card owns only, locally. T32b1 (147), T32c2 (178) and pull request 155, which it waited for, are merged |
| [T32c1](../plan/tasks/T32.md) | `system.db`: who a device belongs to, and revoking it | `121-t32c1-system-db`, `142-system-db-open` | 93, 111 | merged (93), and the log settled at the opening (111) |
| [T32c2](../plan/tasks/T32.md) | version 2 of `system.db`, intents, the audit chain | `213-t32c2-system-db-v2` | 178 | merged (178) |
| [T32c3](../plan/tasks/T32.md) | the administrator's functions on `system.db` | `241-t32c3` | 192 | merged (192) |
| [T32c4](../plan/tasks/T32.md) | the member's functions on `system.db` | `288-t32c4` | 212 | merged (212) |
| [T32c5](../plan/tasks/T37.md) | install, invites and new devices in `system.db` | `256-t32c5` | 199 | merged (199) |
| [T32c6](../plan/tasks/T32.md) | version 4 of `system.db`: the table `outbound_store` | `358-t32c6` | 247 | merged (247) |
| [T32c7](../plan/tasks/T32.md) | ending an account whose invite was used and that was never activated | none | none | card written, not released; waits for SCR-106 (proposed, pull request 236) and for the CEO's answer on its sentence for INV-11 |
| [T32c8](../plan/tasks/T32.md) | version 5 of `system.db`, domains, and the address of every account (SCR-003, part a) | `499-t32c8` | 373 | merged (373, in train 20), with the column `signer` of SCR-122 (accepted 2026-12-31) and its contract commit in the same train |
| [T32c9](../plan/tasks/T32.md#t32c9-read-the-committed-install-on-restart) | read the committed install for a restart (SCR-003, part a, decision 3) | `594-t32c9` | 430 | merged (430, in train 26) ([status](../plan/status/T32c9.md)) |
| [T32c10](../plan/tasks/T32.md#t32c10-check-whether-ordinary-founding-can-proceed) | check whether ordinary founding can proceed before writing setup files | `604-t32c10` | 439 | open at `fda1881a` and staged in train 27 on top of T32c9 (#430); complete init restart remains unverified ([status](../plan/status/T32c10.md)) |
| [T32d](../plan/tasks/T32.md) | no crate but the owner of a file can open one | `187-t32d` | 156 | merged (156) |
| [T32e](../plan/tasks/T32.md) | the ids of all accounts, and one login, out of `system.db` | `411-t32e` | 290 | merged (290) |
| [T32f](../plan/tasks/T32.md) | the pool closes a connection that the store would refuse | `425-t32f` | 297 | merged (297); released by the CTO on 2026-12-30 ([status](../plan/status/T32f.md)) |
| [T32g](../plan/tasks/T32.md) | the busy timeout of a pooled connection, the failed roll-back, `login` on the reader | `455-t32g` | 328 | merged (328, in train 9); released by the CTO on 2026-12-30 ([status](../plan/status/T32g.md)) |
| [T33a](../plan/tasks/T33.md) | the edge's check of a KeyBundle, over a fake reader | `65-t33a-keybundle-check` | 36 | merged (36) |
| [T33b](../plan/tasks/T33.md) | the bytes of a KeyBundle, its signature and its reader | `84-t33b-keybundle` | 62 | merged (62) |
| [T33c](../plan/tasks/T33.md) | the check at work in `edge-smtpd`, at `RCPT` and before sealing (SCR-004, part b) | `516-t33c` | 384 | merged (384, in train 19), branch `516-t33c`; built on T12c3a (357) |
| [T33d](../plan/tasks/T33.md) | what a held KeyBundle still says: its expiry, and its version when it has expired (SCR-004, part b) | `416-t33d` | 292 | merged (292) |
| [T34a](../plan/tasks/T34.md) | the authorisation table of administration | `178-t34a-admin-table` | 145 | merged (145) |
| [T34b](../plan/tasks/T34.md) | the handlers of administration | `402-t34b` | 289 | merged (289); T34a (145), T02g (146) and T32c3 (192), which it waited for, are merged |
| [T34c](../plan/tasks/T34.md) | the door for `"install"` | `179-t34c-install-door` | 144 | merged (144) |
| [T34d](../plan/tasks/T34.md#t34d-accountquery-on-the-private-test-install-listener) | Serve `Account/query` on the private test listener | `633-t37e-next` | 453 | review approved and staged locally in train 28 under [SCR-201](../scr/201-account-query-test-install.md) ([status](../plan/status/T34d.md)). Joined private-client checks passed locally |
| [T35a](../plan/tasks/T35.md) | revoking another's devices, beginning an offboarding | `420-t35a` | 299 | merged (299); T34b, which it waited for, is merged (289) |
| [T35b](../plan/tasks/T35.md) | deleting an account (outline) | none | none | not built now; whether V1 may be without it is open with the CEO (FR-20) |
| [T35c](../plan/tasks/T35.md) | an invite counts only while its maker may still make it (outline) | none | none | outline, not released: waits for SCR-115 to be accepted, which waits for the CEO's answer (the account-data rule) |
| [T37a](../plan/tasks/T37.md) | the cryptography of invite and link | `243-t37a` | 193 | merged (193); the bytes of `sealed` are not in it and wait for a sentence in an SCR ([status](../plan/status/T37a.md)) |
| [T37c](../plan/tasks/T37.md) | the link in memory | `279-t37c` | 205 | merged (205) |
| [T37d](../plan/tasks/T37.md) | callers without a device | `304-t37d` | 221 | merged (221): the library part; its wiring waits for T22d4 and T20c5 ([status](../plan/status/T37d.md)) |
| [T37e](../plan/tasks/T37.md) | the enrolment calls | `518-t37e` | 387 | part A (the writes) is merged (387, in train 22); parts B (T37e2) and C (T37e3) are rows of their own |
| [T37e2](../plan/tasks/T37.md) | the enrolment calls over HTTP (part B of T37e): the three paths, the order of refusals, the `Keys` of the joining check, the two files under `/.well-known/` | `564-t37e2` | 412 | merged (412, in train 24); built on `560-train-22` (409); nothing on this branch starts a listener (pull request 413, T20d3, starts one) |
| [T37e3](../plan/tasks/T37.md) | `Invite/set` (part C of T37e) | `550-t37e3` | 400 | portable handler merged in #400 (Train 22) ([status](../plan/status/T37e3.md)). Private listener wiring from #443 merged via #469 in T37e4 |
| [T37e4](../plan/tasks/T37.md#t37e4-serve-inviteset-over-jmap-in-private-test-installs) | Serve `Invite/set` over JMAP | `622-t37e4` | 443 | merged on `main` via Train 27 (#469, `de27dc9c`), including the reviewed `d569031b` default-test fixture correction. Native private test installs only ([status](../plan/status/T37e4.md)) |
| [T37e5](../plan/tasks/T37e5.md) | enrolment on a connected private disposable single-edge test install | `621-enrol-edge` | 457 | staged at `35f81422` in Train 29 after SCR-195 acceptance. Held for positive root-only disposable enrolment with real daemons in both Linux musl jobs ([status](../plan/status/T37e5.md)) |
| [T37f0](../plan/tasks/T37.md#t37f0-shared-http-statemismatch-response) | Shared HTTP `stateMismatch` response | `642-t37f` | 461 | staged at `c2a3c741` under [SCR-205](../scr/205-joining-state-mismatch-response.md); [status](../plan/status/T37f0.md) |
| [T37f1](../plan/tasks/T37.md#t37f1-link-a-second-device-on-the-private-test-server) | Complete second-device linking on the private test server | `650-t37f1` | — | held pending the remaining [SCR-211](../scr/211-private-device-linking.md) decisions and activation prerequisites. #470 covers only T37f1a admission |
| [T37f1a](../plan/tasks/T37.md#t37f1a-bound-existing-joining-first-step-work) | Bound existing joining first-step work | `650-t37f1` | 470 | reviewed and staged in Train 30 under SCR-211 OP-11; [status](../plan/status/T37f1a.md) |
| [T37f](../plan/tasks/T37.md) | the link calls | none | none | waits for T37e and the linking prerequisites under T37f0 |
| [T37g1](../plan/tasks/T37.md#t37g1-durable-recovery-completion-in-systemdb) | durable recovery completion in the existing system transaction | `618-t37g` | 455 | staged at `2488dc67` in Train 29 for the SCR-192 flag, version 6 migration and own-account completion predicate ([status](../plan/status/T37g1.md)) |
| [T37g2](../plan/tasks/T37.md#t37g2-committed-revocation-positions) | confirm revoked candidate positions in the recovery transaction | `639-t37g2` | 456 | staged at `432417dc` in Train 29 for the tenancy portion of SCR-192 OP-4 ([status](../plan/status/T37g2.md)) |
| [T37g](../plan/tasks/T37.md#t37g-the-recovery-calls) | the recovery calls | none | none | waits for T37g1, T37g2 and remaining SCR-192 review. T37e2 and T22b6 are recorded as merged. No real account before T37g merges |
| [T38a](../plan/tasks/T38.md) | certificates of devices, with a test CA (outline) | none | none | waits for a request that is not written (public mode's way in, the profile), `rcgen` at G3 and T20c5; for a live CA key also O-31 (the CEO's); last |
| [T39](../plan/tasks/T39.md) | TCP gate | `147-t39-gate` | 131 | merged (131) |
| [T39b](../plan/tasks/T39.md) | `edge-gate` starts | `310-t39b` | 223 | merged (223) ([status](../plan/status/T39b.md)) |
| [T40a](../plan/tasks/T40.md) | the relay's types, signed bytes and puzzle | none | none | not released: it comes after sending and receiving mail; its puzzle waits for H11 (the CEO) |
| [T40b](../plan/tasks/T40.md) | the relay's rules and its table | none | none | waits for T40a |
| [T40c](../plan/tasks/T40.md) | the relay's HTTP server | none | none | waits for T40b |
| [T40d](../plan/tasks/T40.md) | the relay's Apple adapter, against a mock | none | none | waits for T40b and HTTP/2 at G3 |
| [T40e](../plan/tasks/T40.md) | the relay's Google adapter, against a mock | none | none | waits for T40d and a ruling on RS256; not in the pilot |
| [T40f](../plan/tasks/T40.md) | the relay's Windows adapter (outline) | none | none | waits for the CEO |
| [T40g](../plan/tasks/T40.md) | the relay's process (outline) | none | none | waits for T40c, T28 and G5 |
| [T44a](../plan/tasks/T44.md) | `doctor`, the DNS checks | `58-t44a-doctor` | 30 | merged (30) |
| [T44c1](../plan/tasks/T44.md) | the web address and the CAA records in DNS | `432-t44c1` | 309 | merged (309, in train 6) |
| [T44c2](../plan/tasks/T44.md) | the web certificate and port 443 (outline) | none | none | waits for T48a1, T48a2 and T44d4a; T44c1 is merged (309, in train 6); the roots with SCR-109; the CA account is the CEO's |
| [T44c3](../plan/tasks/T44.md) | the DKIM records against the edge's keys (outline) | none | none | waits for an SCR on the public halves (T13, D-9), T13d2a and T44d4b; T13e is merged (pull request 89) |
| [T44c4](../plan/tasks/T44.md) | MTA-STS, TLS-RPT and TLSA (outline) | none | none | waits for T48b; T23b1 is merged (308, in train 5); after the first install |
| [T44c5](../plan/tasks/T44.md) | `doctor`: the advice line `CAA wildcard` (outline) | none | none | outline, not released: waits for SCR-116 to be accepted |
| [T44d1](../plan/tasks/T44.md) | `doctor` on the vault's files | `156-t44d1-doctor-vault` | 132 | merged (132); the lines on space and backups are a follow-up part |
| [T44d1a](../plan/tasks/T44.md) | `doctor --vault` in place of `--data`, the ids, and the checks of the three folders (SCR-104) | `494-t44d1a` | 365 | merged (365, in train 17) |
| [T44d1c](../plan/tasks/T44.md) | `doctor`: the free space and the backup sets | `507-t44d1c` | 381 | merged (381, in train 19) |
| [T44d1d](../plan/tasks/T44.md) | `doctor` reports whether the vault's ancestors meet `init vault`'s rules | `587-t44d1d` | 424 | merged (424, in train 25) ([status](../plan/status/T44d1d.md)); SCR-178 accepted |
| [T44d2](../plan/tasks/T44.md) | clock and WireGuard (outline) | none | none | waits for the CEO (G5): real output of the two tools from a host |
| [T44d3](../plan/tasks/T44.md) | the EVP round trip and port 25 out (outline) | none | none | waits for T20d2 (merged, 343, in train 15) (T15g3b is merged (284, in train 5)), and for the CEO (G5): a real host |
| [T44d4a](../plan/tasks/T44.md) | `doctor`: the four command lines, the sets and `WARN` | none | none | written, not released; waits for the CTO's release, T44d1a, T44d1c and SCR-086's status edit (it comes with this text); T44c1 is merged (309, in train 6) |
| [T44d4b](../plan/tasks/T44.md) | `doctor`: the signed configuration and the version marks | none | none | written, not released; waits for the CTO's release, T44d4a and SCR-086's status edit (it comes with this text) |
| [T44d4c](../plan/tasks/T44.md) | `doctor`: the edge's directories and the spool | none | none | written, not released; waits for the CTO's release, T44d4a and the dated line of SCR-059 (it comes with this text); T15l2 is merged (303) |
| [T44d4d](../plan/tasks/T44.md) | `doctor`: the Landlock floor and the port report (outline) | none | none | waits for SCR-130 (proposed) and T44d4a |
| [T44d4e](../plan/tasks/T44.md) | `doctor`: the certificate of port 25 (outline) | none | none | waits for SCR-111 (proposed) and a reader of a certificate's end |
| [T44e1](../plan/tasks/T44.md) | `init`: the install and its first owner | none | none | not released; second, after T44e3 (merged, 378, in train 21): it fills the databases. SCR-070 is accepted; T32c5 and T22f are merged (199, 208). Restart requires T32c9 and T32c10. T44e1a covers disposable founding only. The operator command and SCR-070 test 8 remain open. |
| [T44e1a](../plan/tasks/T44.md#t44e1a--disposable-first-foundation) | Disposable first-owner foundation fixture | `610-t44e1a` | 442 | staged locally in train 27 at `b12a45de` under SCR-184, after T32c9 and T32c10 ([status](../plan/status/T44e1a.md)) |
| [T44e1a2](../plan/tasks/T44.md#t44e1a2--shared-bootstrap-descriptor-fixture) | Share the existing signed descriptor fixture between restart and HTTP tests | `628-descriptor-test` | 447 | staged locally in train 28 under SCR-193, stacked on #442 ([status](../plan/status/T44e1a2.md)) |
| [T44e1a3](../plan/tasks/T44.md#t44e1a3--offline-founding-input-handoff) | Join offline domain answers and a reserved ID to disposable first foundation | `634-t44e-next` | 452 | reviewed and staged locally in train 28 under SCR-202, after #447 and T44e2a ([status](../plan/status/T44e1a3.md)) |
| [T44e1a4](../plan/tasks/T44.md#t44e1a4--rootless-adoption-of-disposable-store-directories) | Verify rootless inode-preserving adoption and rollback | `640-t44e-adopt` | 459 | staged at `2e446552` for rootless fixture verification only under SCR-204 ([status](../plan/status/T44e1a4.md)) |
| [T44e2a](../plan/tasks/T44.md) | `init`, round 1: the questions and the first DNS records | `596-t44e2a` | 433 | merged (433, in train 26) ([status](../plan/status/T44e2a.md)); offline DNS planning |
| [T44e2b](../plan/tasks/T44.md) | `init`, the rest (outline) | none | none | waits for T44e2a, T44e1, T13d2a, T13d2b, T48a2, T45b, the request of T13, D-9, and the CEO (H6, WB-09); T44e3 is merged (378, in train 21) |
| [T44e3](../plan/tasks/T44.md) | `init vault`: the folders `data`, `auth`, `backup` and the two databases | `508-t44e3` | 378 | merged (378, in train 21) ([status](../plan/status/T44e3.md)) |
| [T45a](../plan/tasks/T45.md) | the release build, checked | `155-t45a-release-build` | 120 | merged (120) |
| [T45b](../plan/tasks/T45.md) | the edge under systemd | none | none | card written, not released; its files are under `deploy/`: a pull request the CTO opens |
| [T45c](../plan/tasks/T45.md) | the vault's image and its Compose file | none | none | not released; held for a request on INV-15 and FR-18 (owed, no number); waits also for the base-image digest (G3) and T45f, for T30a, T30b and T28e1 for parts of the tests (T44e3 is merged, 378, in train 21), and for the real start for the mains and the move of `/data/auth` (SCR-104, accepted, not built); also for the text change to SCR-078 and SCR-086 that SCR-104, change 7, promises (owed by the CTO); also T01h3 (T45c, point C-1) |
| [T45d](../plan/tasks/T45.md) | the real start of both hosts, joined (outline) | none | none | waits for T15g4 (merged, 329, in train 11), T12c5b (split; see the parts in this file), T20d2 (merged, 343, in train 15), T20d3, T22d3b (merged, 271) and the move of `/data/auth` (SCR-104, accepted, not built); T13b2b (239) and T39b (223) are merged; on real hosts also for the CEO (G5) |
| [T45e](../plan/tasks/T45.md) | update metadata and client (outline) | none | none | after the first install; a TUF crate at G3; the root keys (G5) |
| [T45f](../plan/tasks/T45.md) | measured: subfolders of one folder as mounts, and a lock seen through two of them (SCR-104) | `501-t45f` | 354 | merged (354, in train 16); released by the CTO on 2026-12-31; the answers come from the CI run ([status](../plan/status/T45f.md)) |
| [T47a](../plan/tasks/T47.md) | `Quota/get` | `511-t47a` | 376 | merged (376, in train 19) ([status](../plan/status/T47a.md)) |
| [T47b1](../plan/tasks/T47.md#t47b1-keyget) | Read-only `Key/get` | `592-t47b1` | 429 | merged (429, in train 26) ([status](../plan/status/T47b1.md)); disposable data only |
| [T47b1a](../plan/tasks/T47.md#t47b1a-keyget-at-private-test-install-startup) | Read-only `Key/get` at private test-install startup | `597-t47b1a` | 432 | merged (432, in train 26) ([status](../plan/status/T47b1a.md)); private test installs only; hosted Linux startup tests passed on x86-64 and arm64, including the TLS API call |
| [T47b1b](../plan/tasks/T47.md#t47b1b-focused-keyget-regression-witnesses) | `Key/get` regression and mutation coverage | `658-key-get-tests` | 473 | staged in Train 30 ([status](../plan/status/T47b1b.md)); additive fixtures only |
| [T47b4a](../plan/tasks/T47.md#t47b4a-read-only-deviceget-on-the-private-test-install-listener) | Read-only `Device/get` on the private test-install TLS listener | `611-device-get` | 444 | merged through Train 27 [#469](https://github.com/Inkfoldmail/inkfoldmail/pull/469) at `de27dc9c` for disposable data. Hosted checks passed ([status](../plan/status/T47b4a.md)) |
| [T47b4b](../plan/tasks/T47.md#t47b4b-deviceset-on-the-private-test-install-listener) | `Device/set` on the private test-install TLS listener | `632-t47b-next` | 454 | reviewed and staged locally in train 28 for disposable data under SCR-200 ([status](../plan/status/T47b4b.md)). Joined private-client checks passed locally |
| [T47b5](../plan/tasks/T47.md#t47b5-write-the-enrolled-members-key-row) | write the enrolled member's key row in test-only dispatch | `638-t47b5-key` | 462 | staged at `50fd5903` for test-only dispatch under SCR-203 ([status](../plan/status/T47b5.md)). Private startup waits for T17e2 |
| [T47b6](../plan/tasks/T47.md#t47b6-devicerevoke-checked-write-and-eviction) | Test-only `Device/revoke` commit and eviction path | `644-device-revoke` | 467 | reviewed and staged in Train 30 at `960e7126` with disposable fixtures under SCR-206 ([status](../plan/status/T47b6.md)); live activation and hosted checks pending |
| [T47b](../plan/tasks/T47.md#t47b-remaining-key-and-device) | Live `Key/set` and `Device/revoke`, and doctor diagnostics | none | none | unreleased; live joins wait for the appropriate caller and cleanup ports |
| [T47c](../plan/tasks/T47.md) | `Alias` | none | none | waits for T47b; T16c4 is merged (238) |
| [T48a1](../plan/tasks/T48.md) | the web certificate: decisions and files, without a network | none | none | waits for G3 |
| [T48a2](../plan/tasks/T48.md) | the order at a certificate authority (outline) | none | none | waits for T48a1, T20c5 and T30f; T39b is merged (223); the account at an authority is the CEO's (G5) |
| [T48b, T48c, T29a](../plan/tasks/T48.md) | ACME for `edge-public`, WKD, the MTA-STS policy file (outline) | none | none | after the first install; T48b waits for T48a2, T29a for T48b and a rule on its certificate key (INV-2), T48c for an address a member wants to publish |
| [T51a](../plan/tasks/T51.md) | the crate `inkfold-client`, its traits and the signed request | `176-t51a-client-request` | 150 | merged (150) |
| [T51b](../plan/tasks/T51.md) | the client half of OPAQUE, measured in WebAssembly | `502-t51b` | 360 | merged (360, in train 17); the browser measurement is owed |
| [T51c](../plan/tasks/T51.md) | the keeper of the tokens: refresh | none | none | T51a, which it waited for, is merged (150) |
| [T51d](../plan/tasks/T51.md) | login, logout, a new password, a revoked device | none | none | waits for T51b and T51c |
| [T51e](../plan/tasks/T51.md) | calls, the tolerant reader, lost answers | `391-t51e` | 272 | merged (272) |
| [T51f](../plan/tasks/T51.md) | mailboxes, the message list, `/changes` | none | none | written, not released; T51e, which it waited for, is merged (272) |
| [T51g](../plan/tasks/T51.md) | upload and download | none | none | T51a (150) and T20c3 (110), which it waited for, are merged |
| [T51h](../plan/tasks/T51.md) | reading a message in three stages | none | none | T51a, which the first half waited for, is merged (150); the rest waits for O-24; T05d, which it also waited to see built, is merged (269); O-13 and O-15 are answered (SCR-004, part a) |
| [T51i](../plan/tasks/T51.md) | the outbox | none | none | waits for T51g; T51e is merged (272) and SCR-005 is accepted; sealing for O-23 |
| [T51j](../plan/tasks/T51.md) | the command-line client: TLS with the pin, the file, the session | none | none | waits for T51d and G3; keys that last for O-08 |
| [T51k](../plan/tasks/T51.md) | its mail commands | none | none | waits for T51j and T51e (merged, 272), then T51f to T51i |
| [T51l](../plan/tasks/T51.md) | the library against the vault's own listener | none | none | waits for T51d and T51e (merged, 272); login over HTTP for T22d4 |
| [T51m](../plan/tasks/T51.md) | the shared crates on the other platforms | none | none | T51a, which it waited for, is merged (150) |
| [T51n](../plan/tasks/T37.md) | the app's side of enrolment | none | none | waits for T51b; SCR-070 is accepted |
| [T51o](../plan/tasks/T37.md) | the app's side of a device link | none | none | waits for T51d and T51n; SCR-071 is accepted |
| [T51p](../plan/tasks/T37.md) | the app's side of a recovery | none | none | waits for T51n; SCR-071 is accepted |
| [T51q](../plan/tasks/T37.md) | the app confirms a web login | none | none | not released; SCR-069, which it waited for, is accepted (2026-12-29); waits for T51b and "the bytes of the web keys (082, 1.8)" (card T37); T37a (193) and T22c1 (190) are merged |
| [T51r](../plan/tasks/T51.md) | the command-line client shows the member's account id and AIK (SCR-004, part b, K-O1) | none | none | card written, not released: waits for T51j, T51n, and the CTO's word on its point 3. No program can show them today |
| [T51s](../plan/tasks/T51.md) | the client signs a KeyBundle, for 83 days (SCR-004, part b, K7) | none | none | card written, not released: waits for T33d (merged, 292) and the CTO's word on its points 1 and 2 |

| No card | Title | Branch | Pull request | Status |
|---|---|---|---|---|
| Issue 39 | fix in `inkfold-authcheck`: our identifier is found behind several final dots | `73-bug39-own-headers` | 43 | merged (43); its follow-ups are issue 46, open |
| RFC texts | RFC 1035, 5322, 8620 and 8887 under `vectors/third-party/`, for T11, T12b1, T18 and T20 | `80-rfc-texts` | 47 | merged (47) |
| ARK contract | the vectors and the contract of the account root key, for T03c | `91-crypto-contract-ark` | 60 | merged (60) |
| Branch names | fix in `xtask`: a name such as `93-t16b4-names` is that of a card's branch | `98-card-branch-ids` | 64 | merged (64) |

## Measurements

- **250-account vault startup and idle CPU (T20d3c).** The optimized `test-install` fixture
  on hosted Linux reached `serving` after 82.186 ms on x86-64 and 142.853 ms on arm64.
  Over 15 seconds it used 0.600% and 0.267% of one logical CPU, respectively.
  Resident memory over the window was 13,488 to 13,484 KiB on x86-64 and 13,600 to 13,588 KiB
  on arm64. [Hosted Linux run](https://github.com/Inkfoldmail/inkfoldmail/actions/runs/53158380358)

## Owed measurements

- **The size of a certificate of our own, against the 16,384-byte limit of a KeyBundle.** SCR-049 gives this to
  the first card that makes a certificate of our own, and it is owed before real mail. Owner: **no card yet**.
  SCR-049 and T33b are on `main`.

## Departures from the spec's card list, each owed an SCR

The spec's list is in B11.6, and no SCR changes that list for a split yet. Three accepted SCRs each
record one split in a section of their own, and each changes a section of B5 and not B11.6: SCR-027
(T02), SCR-030 (T14) and SCR-032 (T16). The splits of T01, T03, T07, T10, T11, T12, T13, T15, T18, T20, T22, T23,
T26, T27, T32, T33, T40 and T44 are in no SCR. SCR-037 (part 1, accepted) says that T05 must be split, and SCR-047
(accepted) gives the text of that split. SCR-050 (accepted) gives that of T14c. Whether those three sections are the SCR that their
splits owe is not decided
here, so the heading stands for every split.

- **T01** is split into T01, T01b (three gates and the follow-ups from the review of T01) and T01c (the fuzz
  gate in a job of its own), all merged. T01g (empty programs) and T01h to T01h3 (the guard on `test-install`) were added on
  2026-12-29.
- **T02** is split into T02a to T02g and T02i by its card, T02c into T02c1 and T02c2, and T02d into T02d1 to T02d3. T02e (an
  array in place of an object is refused) is a card of its own that rests on SCR-048.
- **T02f** is closed without a card of its own: the names of the registry came with the cards that use them. The artefact
  `spec/wire/*.rs` of B11.3 is not built for the registry.
- **T03** is split into T03a (the label registry), T03b (length prefixes and field encodings) and T03c (derivations
  and wraps). T03d to T03f (the crate `inkfold-signed`), T12c3a, T13c1, T15j, T15k, T17d1 and T17d2 come from SCR-088 and
  SCR-089, both accepted. T03d (149), T03e (173), T03f (185) and T13c1 (206) are merged; T15j is merged (286), and none of the others is released.
- **T05** is split into T05a (the container), T05b (the routing record), T05c (padding) and T05d (the envelope's
  plaintext).
- **T07** is split into T07a1 (a clock and a DNS fake), T07a2, T07b, T07c and T07d by its card.
- **T10** has two parts added to it: T10b (header counts) and T10c (one bound for all DNS answers of a message).
- **T11** is split into T11a (the rules, the score and the verdict), T11b1 (tokens and the naive Bayes), T11b2 (the corpus and the
  precision test) and T11c (header counts that are not known).
- **T12** is split into T12a (the session), T12b (the checks on a message) and T12c (real mail). The card splits T12b
  into three parts and T12c into five, and T12c5 into T12c5a and T12c5b (T12c5b since into T12c5b1, T12c5b2 and T12c5c). T12c2 was cut into T12c2a and T12c2b on 2026-12-30. T12d, the address parser, was added on
  2026-12-30.
- **T13** is split into T13a to T13g by its card, and T13b into T13b1 and T13b2. T13b2 is split into T13b2a and
  T13b2b, T13c into T13c1 to T13c3 and T13g, and T13d into T13d1, T13d2a and T13d2b.
- **T14** is split into T14a (the store), T14b (the format of a spool file), T14c1 (one commit for a message), T14c2
  (shares) and T14d (the order inside a spool file, SCR-056).
- **T15** is split into T15a to T15g by its card. T15b has three parts, T15d has four parts, two of them in halves, and T15d5 for the rest of it, T15e has two and T15g
  has four, the third in two (T15g3a, T15g3b). T15h and T15i came with SCR-005, and T15m with SCR-004, part b. T17d, in T15's card, is split into T17d1 and T17d2.
- **T16** is split into T16a (blob files), T16b1 to T16b6 (the account database for mail from the edge) and T16c1 to
  T16c6 (the rest of `account.db`).
- **T19** is split into T19a1, T19a2 (reading), T19b1 (changing) and T19b3 (uploads) by its card, which also has the text of T25a (submissions).
  A row that waits for T19 or T19a waits for T19a1.
- **T20** is split into T20a to T20d, **T23** into T23a to T23d (T23b since into T23b1 to T23b4, and T23b4 into T23b4a and T23b4b), and **T33** into T33a to T33d, each by
  its card. T20c is split into T20c1 to T20c5, and T20d into T20d1a, T20d1b, T20d2, T20d3 and T20d3a.
- **T24** is split into T24a to T24e, T24f1 and T24f2 and **T25** into T25a, T25b1, T25b2, T25b3, T25c0, T25c0b, T25c1, T25c2, T25c3, T25c4, T25d, T25e and T25f, each by its card. T08b, T15h, T15i and
  T16c5 are the parts of T08, T15 and T16 for outgoing mail. T26 (push) has none.
- **T22** is split into T22a to T22e, T22b into T22b1 to T22b7 and T22d into T22d1 to T22d4, T22d4 into T22d4a to T22d4d. The card on `main` still
  has T22b and T22d as one row each. T22c was closed after T22c1: nothing was left for it.
- **T26** is split into T26a, T26b, T26c1, T26c2a, T26c2b, T26c2c, T26c2d and T26c2e by its card, and **T40** into T40a to T40g by its own, which also holds T07c.
- **T27** is split. T27a (logs and metrics) is merged (pull request 4). T27b (the audit
  hash chain) is merged (pull request 49). T27c (the signed configuration) is
  split into T27c1 to T27c3 by its card. T27d (the audit record) is named in T27b's card and has no card yet. T27e (a log on
  standard error that holds up nobody) is merged (pull request 112).
- **T28** is split into T28a to T28f, one for each process, T28a into T28a and T28a2, and T28e into T28e1 to T28e3; and **T31** begins with T31a1 to T31a3, each by its card. **T39**
  has a second part, T39b, for its `main`.
- **T32** is split into T32a, T32b1, T32b2, T32c1 to T32c4, T32c6 to T32c9 and T32d by its card. **T34** is split into T34a to T34c, **T35** into T35a,
  T35b and T35c, and **T47** into T47a to T47c. T47b1 is the read-only first deliverable of T47b (2027-01-01).
- **T37** is split into T37a and T37c to T37g by its card, and T37e into T37e, T37e2 and T37e3 (2026-12-31). Parts of it are in the cards of T22 (T22c1, T22d5, T22d6, T22f), T16 (T16c4) and T44
  (T44e1). T02h, T32c5 and T51n to T51q stand in T37's card and have not moved to the cards of T02, T32 and T51, which are on `main`. There is no T37b.
  SCR-069 to SCR-071 are accepted (2026-12-29), and that releases no card: a row that waits for one of them waits until it is on `main` and the CTO releases the card.
- **T44** is split into T44a (`doctor` with the DNS checks, merged), T44c1 to T44c5, T44d1 to T44d4 (with T44d1a and T44d1c beside T44d1, and T44d4 as T44d4a to T44d4e),
  and T44e1 to T44e3 (`init`; T44e2 is T44e2a and T44e2b); there is no T44b. T44e3 (`init vault`) was called T44e1 in pull request 125 until 2026-12-30; that id is on `main`
  for the install and its first owner.
- **T30** is split into T30a to T30g by its card. **T45** is split into T45a to T45e, and has the images and `deploy/`,
  for which B11.6 has no card (the CTO, 2026-12-29). **T48** is split into T48a1, T48a2, T48b and T48c, and its file has
  T29 too.
- **T51** (the client library and the command-line client) is not in the spec's list, which ends at T50. The CTO numbered it on
  2026-12-29. Its card splits it into T51a to T51m. T51n to T51q (enrol, link, recover, confirm a web login) are written in the card of T37,
  which has their rows. T51r and T51s (SCR-004, part b) are in its own card. Its crate and binary are in SCR-067 (accepted).
- **T18b** is split into T18b1 (the Session object) and T18b2 (the API call) by its card, and T18b2 into T18b2a (memory), T18b2b (HTTP) and
  T18b2c (the store). A row that waits for T18b2 waits for all three.
- **T18** is split into T18a1, T18a2, T18a3 (the `/changes` calculation, which T18's card on `main` still lists under
  T18a2 too) and T18b.
- **T17** is split into T17b1, T17b2, T17a, T17b3, T17b4 and T17c by its card, in the order in which they are built. T17e1 and T17e2
  came with SCR-004, part b.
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

## Change requests that the work above waits for or may meet

- SCR-082 (login on the web) and SCR-066 as amended are accepted and on `main` (pull requests 139 and 153). SCR-082 names the page's own login
  as a card beside T51d. Section 5 of `plan/tasks/T51.md` says what T51 leaves to them.
- SCR-078 (backup and restore), SCR-079 (the web address) and SCR-086 (the sets of `doctor`, the first DNS records) are
  accepted (2026-12-29) and on `main` (pull request 125); the CTO accepted the changes of 2026-12-30 in SCR-078 and SCR-086 in his
  note on that pull request; the status line of SCR-086 says so, that of SCR-078 does not yet. SCR-087 (the edge's memory of the vault) is
  written and proposed; SCR-093 (the admin socket) is not written.
- SCR-033 (the signed configuration), SCR-074 (the order of a start) and SCR-075 (the sandbox) are accepted (2026-12-29), for disposable
  test keys only and not reviewed by a cryptographer.
- SCR-005, Part 1 (outgoing mail) is accepted. The CEO answered its two questions on 2026-12-29. No real mail before T24e (the checks on who may send), T25d (a restored vault does not send) and the cryptographer's review (B6.9).
- SCR-110 (the source of the random bytes of `vault-core`: blob names and the reserve file, never keys; OP-28 of T20) is accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a human cryptographer. In effect when the pull request that carries this merges.
