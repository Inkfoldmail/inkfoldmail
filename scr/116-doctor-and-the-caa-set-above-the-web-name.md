# SCR-116: `doctor` and the CAA set that governs a wildcard above the web name

- Status: **proposed**, 2026-12-30. Nothing here is in force. Ruled by the CTO, 2026-12-30: option (b), its line texts and its card; the request as a whole is still proposed
- Author: drafted by an agent for the CTO
- Amends: SCR-079, changes 4 and 6 (and a clause of change 5); SCR-086, decisions 1 and 2 and test 4 (test 4 is a change of 2026-12-30, which is itself proposed, `086:6`)
- Spec sections changed: B5.12 (`init` and `doctor`), through those requests
- Protected parts touched: none in B0.9
- Sources: RFC 8659, 8657 and 8555, **read** in `vectors/third-party/web-certificate/`; SCR-079, 082, 086; card T44c1; `crates/inkfoldmail/src/web.rs` at `69dc01e5` (`origin/432-t44c1`, pull request 309, open, **not merged**); other lines are `main` at `59e41196`
- Who decides what: the request and `doctor` are the CTO's. **The records of the real domain are the owner's** (DNS, G5)

*Read*, *worked out*, *judgment*, and *from memory, not verified* are what they say. Nothing was run.

## The gap

`doctor` climbs from the web name and judges the first non-empty CAA set (*read*: `rfc8659.txt`, section 3; `T44.md:707`). With the records of SCR-079, change 4, that set is at the web name, so nothing above it is read.

A wildcard certificate `*.example.org` also covers `mail.example.org` (a wildcard stands for one label only; *from memory, not pinned*: no file under `vectors/` says it, and the whole line rests on it). Which records govern it (*read*):

- For `*.X` the relevant set is that of `X` (`rfc8659.txt:225-226`): the climb starts at `example.org`, not at the web name.
- In that set, if there is any `issuewild`, only `issuewild` counts for a wildcard; else `issue` counts (section 4.3).
- `accounturi` and `validationmethods` bind `issue` and `issuewild` alike (`rfc8657.txt:101-102`, `:149-150`).
- So `mail.example.org. CAA 0 issuewild ";"` forbids `*.mail.example.org` and says nothing on `*.example.org`.

Two accepted texts read as more than that: `082:82` ("forbids certificates for `*`") and `docs/company/decisions.md:137` ("the record `issuewild ";"` forbids wildcard certificates"). Both hold for wildcards **below** the web name only.

**The threat, in our design.** A wildcard above the web name is valid for the web name and is not limited by the records of change 4. Whoever holds such a certificate and also stands on the path to the web name, which a taken-over edge does, can end the members' TLS there (INV-13, SCR-079, change 5). To get one, the authority has to authorize the parent name itself, not the web name (*read*: `rfc8555.txt:1520-1524`). The nearer cases are another service of the same domain that already holds a wildcard or may answer for the parent name (*worked out*). No CAA check finds a certificate that exists already.

## The remedy in DNS

One record: `example.org.  CAA  0 issuewild ";"`. `issuewild` is ignored for a name that is no wildcard (section 4.3, *read*), so ordinary certificates of other names keep their rules. That keeps what SCR-079 says on purpose (`079:65`): "The CAA records stand at the web name, so other names of the domain keep their rules (RFC 8659, 3: the search climbs from the name)."

Two things the operator must be told:

- **The record alone can loosen ordinary issuance.** A set of `issuewild` alone "permits any Issuer" for ordinary names (`rfc8659.txt:451-456`; `issuewild` is ignored for them, `:421-422`; a set without a restricting tag does not restrict, `:212-215`), and the climb stops at the first set (`:235-240`). So if the parent has no CAA set yet and a higher name has `issue` records, the new set at the parent **lifts that restriction** for the parent and the names below it, unless the higher `issue` records are copied down.
- It forbids every wildcard of the parent and of names below it that have no set of their own. A compliant authority would refuse the renewal of a wildcard that a site there uses.

## Options

| | What `doctor` does | Cost |
|---|---|---|
| **a** | The `CAA` line FAILs if the parent's wildcard may be issued | An install with its own wildcard elsewhere on the domain can never pass: no `active` (`086:29`), no first web certificate (`079:45`). `doctor` cannot know the accounts of those other services. It overturns `079:65` |
| **b** | **A line of its own, WARN only, in the advice set** | A new row in SCR-086; a line that some operators will keep seeing |
| **c** | Nothing; a sentence in the operator's guide | A missing record is never noticed; `doctor`'s PASS on `CAA` is read as more than it says |

**Ruled by the CTO, 2026-12-30: (b), the WARN-only advice line `CAA wildcard`, card T44c5 after T44c1 and T44d4, with the PASS and WARN texts below.** Drafted on *judgment*, medium confidence. What would change it: the owner's domain serves nothing else that needs a wildcard and the CTO wants it enforced (then (a)); or a way to know that no authority the install cares about gives a wildcard on any proof the edge can make (then (c)).

The **active** web lines stay four (`086`, decision 1; `086:69`); the new one is a fifth and advice. As every advice check, it prints `WARN` where its part is missing or gets no answer (`086:87`).

**Before real mail:** the port report is advice and becomes a FAIL before real mail (`086:72`, one of the changes of 2026-12-30 that are proposed until the CTO has read them, `086:6`). This line should **not** follow that pattern: as a FAIL it carries the cost of (a). Before real mail the owner reads it once and decides (*judgment*).

A WARN cannot be a second outcome of the `CAA` line: that line is in the active set (`086:59`) and `WARN` is "for the advice set only" (`086:85`; test `086:182`, proposed, `086:6`). Hence a line of its own.

### (b): the line

Name `CAA wildcard`, vault host, advice set. `P` is the web name without its first label; it comes from the command line, so a line may show it, as T44c1's "at {owner}:" does. Nothing from DNS is written. Texts are provisional until the CPO reads them. The set that is judged is the first non-empty one climbing from `P`; `{owner}` is the name it was found at.

**PASS** asks: there is a set; if it has an `issuewild`, every `issuewild` value is empty or `";"`; if it has none, it has an `issue` and every `issue` value is empty or `";"`. Any other value is WARN. That is on purpose stricter than the grammar, by which `"; x=y"` or a value with spaces around the `";"` also names no issuer (`rfc8659.txt:357-358`), and a malformed value counts as empty: here only an empty value or `";"` passes, after the trimming that T44c1 does. A critical flag on an unknown tag, which forbids all issuance (`rfc8659.txt:287-290`), is not looked at; that errs to WARN. Other tags are not looked at.

| Outcome | Text |
|---|---|
| PASS | `the CAA set that governs a wildcard above the web name asks every authority to issue none; DNSSEC was not checked` |
| WARN, no set | `no CAA record above the web name, so CAA does not restrict who may issue a wildcard certificate that covers it; DNSSEC was not checked` |
| WARN | `at {owner}: a wildcard certificate that covers the web name may be issued; DNSSEC was not checked` |
| WARN, lookup | the text of `NO_ANSWER` or `LIMIT` as it stands, then `; DNSSEC was not checked` |
| NOT CHECKED | `no web name was given` |

No special case for a web name of two labels (`P` is then a top-level name): the line stays WARN there. `init` proposes `mail.<domain>` (`079`, change 1), so it is not the usual case.

**What PASS may claim** (*worked out* from `rfc8659.txt:207-215`): that the set which a compliant authority must read for `*.P`, as this resolver showed it at this moment, names nobody. Not that no authority will issue (the text binds "a compliant CA" and allows "an exception specified in the relevant CP or CPS"), not that no such certificate exists already, not DNSSEC (SCR-021), and not that an authority sees the same answer. T44c1's own line for no record says "so any authority may issue" too; the CPO reads the two texts together. The text of the `CAA` line stays as it is and claims what it claims today, "for this name".

### (a): the line, if ruled

No new line. The `CAA` line, after its own conditions hold, judges the set of `P` by the same rule. FAIL: `at {owner}: a wildcard certificate that covers the web name may be issued`, or for no set `no CAA record above the web name, so a wildcard certificate that covers it may be issued`. PASS: `the CAA set that counts for this name names this vault's account and method alone, and no wildcard above it may be issued`.

### (c): the sentence, if ruled

In the card's status file under "For the operator's guide" (no guide file exists yet): "The CAA records at the web name do not limit a wildcard certificate for the domain above it. If you use none, add `issuewild ";"` at that domain." PASS claims what it claims today.

## Changes to accepted text under (b)

| Where | Proposed |
|---|---|
| SCR-079, change 4, after "other names of the domain keep their rules ..." (`079:65`) | "A wildcard certificate for the name above covers the web name and is governed by the records that count for that name (RFC 8659, 3), not by these. `init` also prints, as advised and not required, `<parent>. CAA 0 issuewild ";"`, and with it: this record alone can loosen ordinary certificate issuance for the parent and the names below it, unless the `issue` records of a higher name are copied down to the parent; and it forbids every wildcard there." |
| SCR-079, change 5, "The CAA record with `accounturi` forbids it to an authority that honours RFC 8657." | add: "for a certificate of the web name itself; for a wildcard above it, see change 4." |
| SCR-079, change 6 ("`doctor` gains four checks", `079:78`) | five, with the row "CAA wildcard: nobody may issue a wildcard above the web name; advice" |
| SCR-086, decision 1, table (`086:59`) | new row: "CAA wildcard (SCR-116) / edge – / vault yes / advice / T44c5" |
| SCR-086, decision 2 (`086:89`: "for the four web checks") | "for the five web checks" |
| SCR-086, test 4 (`086:182`, itself proposed) | add: "the line `CAA wildcard` is an advice check, so it can say WARN, and without a web name it says NOT CHECKED, as the third case" |
| `082:82`, "forbids certificates for `*`" (not edited; a reading beside it) | "`*` means here the wildcards below the web name. A wildcard above it, which covers the web name, is governed by the records that count for the name above (SCR-116)." |

`079:45` (the first order needs the two lines to PASS) and the sentence "**`doctor` fails without them**" of `082:82` stay: they speak of the records at the web name. `docs/company/decisions.md:137` is not edited; at acceptance the log gets a new row that says which wildcards the record of the web name forbids.

## Tests (b)

| Test | The fault it must notice |
|---|---|
| set at the web name right, none above: `CAA` PASS, `CAA wildcard` WARN, exit code unchanged | the climb starting at the web name; WARN counted |
| `issuewild ";"` at the parent: PASS; only at the web name: WARN | the wrong set |
| parent with `issue` for somebody and `issuewild ";"`: PASS; with `issue ";"` alone: PASS; with `issue` for somebody alone: WARN; `issue ";"` and `issuewild` for somebody: WARN | the precedence of section 4.3, both ways |
| no set at the parent, one higher up, right and wrong | no climb |
| a set of `iodef` alone at the parent | "a set exists" taken as PASS |
| no answer at the parent; 101 records | a failed lookup read as empty; no limit |
| no web name: NOT CHECKED, nothing asked | a fifth web line missing from the closed list |

## The card

**T44c5** (ruled by the CTO; T44c4 is taken), a follow-up of T44c1. S, 🟡.

- **Depends on:** this request accepted; T44c1 merged; T44d4, which brings `WARN` and the sets (`086:172`; the three rows that the same line names are changes of 2026-12-30 and proposed, `086:6`, and this card needs none of them).
- **Owns:** `crates/inkfoldmail/src/web.rs`, `facts.rs` (a second climb; `caa`, line 195, takes `&DomainName` today and must take `&str`, because the parent of a two-label web name is one label, which `DomainName::parse` refuses), `tests/web.rs`, and the report's list of checks as T44d4 leaves it; `plan/status/T44c5.md`. No new crate, no change to `inkfold-authcheck`.
- **Elsewhere:** T44e2 (`init`) prints the record and, with it, that it can loosen ordinary issuance unless the higher `issue` records are copied down.
- **The owner's, not this card's:** whether the real domain gets the record. Looking at that domain's records first is part of it (G5).
