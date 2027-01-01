# SCR-162: A Directory with no row, and what the edge does with one

- Status: proposed
- Date: 2027-01-01
- Author: drafter for the CTO (Fable 5.2), from the open design point of card T17d2's status file
- Amends: [SCR-088](088-directory-bytes.md) (accepted, for test installs only), decision 1 (two counts and the bullet "Not empty"), decision 3, decision 8, the order of refusals, tests 1, 8 and 9, and **reverses its point P7**. Through SCR-088 it touches the row 42 of SCR-029, Amendment 2 ([SCR-118](118-smtp-replies-for-the-directory.md), accepted): one more state gets that reply; no reply text changes
- Spec sections changed: B5.1 ("Directory", and when `RCPT` gets `451`), B5.3 (the content of the frame `Directory`)
- Protected parts touched (B0.9): "EVP semantics (B5.3)"; "the cryptographic design in B6.1–B6.8", by the bounds of a signed object (no primitive, label, field, width or order changes); "the SMTP state machine, extensions and smuggling rules (B5.1)", by one more state that answers with an existing reply
- Invariants: none changed
- Human review needed: **signed bytes: not reviewed by a human cryptographer.** B6.9's review stays owed before real mail. Test installs and disposable keys only, as SCR-088
- Sources: SCR-088 whole; SCR-118 whole; SCR-111 whole (see "Checked against SCR-111"); SCR-122; SCR-003, part a, decision 5 (through card T17d2); `crates/inkfold-signed/src/directory.rs`, `crates/edge-smtpd/src/routes.rs` and `crates/edge-spool/src/routes.rs` on `main` at `1db34ce2`; `crates/vault-core/src/directory.rs` and `crates/inkfold-tenancy/src/system/routes.rs` on the branch `537-t17d2` (pull request 395); `plan/status/T17d2.md` on that branch

*Quoted*, *read*, *worked out* and *judgment* mark what each sentence stands on. Nothing was built or run for this request.

## The gap

When the last address of an install is killed, or its last domain is no longer active, the vault has nothing that it may issue, and the edge goes on accepting mail for the addresses of the last Directory until that one expires.

- *Read* (branch `537-t17d2`): `Routes::read` gives `Routed::Nothing` when no active address is left in an active domain (`crates/inkfold-tenancy/src/system/routes.rs:44`, `:118`: "No domain is `active`, or none of those has an address"), and the issuing step of `vault-core` then does nothing and looks again (`crates/vault-core/src/directory.rs:92`).
- *Read* (`main`): the writer and the reader both refuse a Directory without a domain or without a row as `Malformed` (`crates/inkfold-signed/src/directory.rs:202`, `:206`; `write` runs the reader's own check).
- *Read* (`main`): a Directory is valid for 1,382,400 seconds, 16 days (`directory.rs:44`, `VALID_SECONDS`; SCR-088, decision 3: "`expires_at` is 16 days after the issue").

So an alias that its owner killed keeps receiving for up to 16 days, if it was the last one. With one address more in the install, the same kill takes effect in about 21 seconds (card T17d2, deliverable 3, *worked out* there).

## SCR-088 chose this, and says so

The status file of T17d2 says of this gap: "SCR-088 does not speak of it". **That is not so.** SCR-088 decided it, with its price:

- Decision 1 (*quoted*, `scr/088-directory-bytes.md:46`): "*Not empty.* A Directory without a row would answer every sender with a permanent `550`. One mistake in the vault would do that, so it is refused. The price: a vault whose last address is switched off cannot say so, and the edge keeps the old Directory until it expires."
- Point P7 (*quoted*, `:293`), ruled "as recommended" by the CTO on 2026-12-29: "Is an empty Directory refused? | Yes | medium | An install with no address must be able to say so at once".

This request therefore **reopens a ruled point of an accepted request**. It does so on the ground that P7 itself names as what would change it, and it has to answer the reason that decision 1 gives: one mistake in the vault must not refuse every sender for good.

## The decisions asked

### 1. The bytes: `entries` may have no row, and then `domains` has no name

In the table of SCR-088, decision 1, two rules change. Nothing else of the container changes: the label, the six fields, their order and their widths stay.

| # | Field | Rule of SCR-088 | Rule asked |
|---|---|---|---|
| 3 | `domains` | 1 to 20 names | 1 to 20 names if `entries` has a row; **no name if it has none** |
| 4 | `entries` | 1 to 8,192 rows | **0** to 8,192 rows |

- **"A Directory with no row"** is the name of this request for such a container. SCR-088, decision 6, uses "an empty `signed`" for a frame of zero bytes, which the reader still refuses; that is another thing and does not change.
- *One form.* A Directory with no row has exactly one content for a given `version`, `expires_at`, `dir_key` and `install_id`. Names without rows would say nothing that the edge uses: it relays for nobody, and it looks no address up while there is no row (decision 3).
- *The label stays* `inkfoldmail/v1/sig/directory`. SCR-088 (`:48`): "Any change to the fields, a width or the order takes a new label." None of the three changes (*judgment*; open question 2).
- *Size (worked out* from the table of decision 1; the same sum gives SCR-088's 261 and 398,640): the label 28; `LP(version)` 16; `LP(expires_at)` 16; `LP(domains)` with no name 8; `LP(entries)` with no row 8; `LP(dir_key)` 40; `LP(install_id)` 24; the signature 64: **204 bytes**, which becomes the smallest container. The largest does not change, so neither does the frame's bound nor any budget.
- *The order of refusals* (SCR-088, `:170`): in step 6, "`domains`: count" follows the rule above; in step 7, "none" is no longer a refusal. A container with rows and no domain, and one with a domain and no row, stay `Malformed`.
- **An edge that does not have this change yet** refuses a Directory with no row as `Malformed`, raises its alert, and keeps the one it has (SCR-088, decision 4). That is what happens today, so a vault may have the change before its edge without harm, and the new behaviour begins when the edge has it too.

### 2. The vault: it issues one where it issues nothing today

SCR-088, decision 3, gains: "**If no address is active in an active domain, the vault issues a Directory with no row,** by the same rules as any other: after each `Welcome`, after a change, at least every 24 hours, with `expires_at` 16 days after the issue, and under the version rule of decision 4."

What stays: an active address that is a catch-all or has a sender filter still means that nothing is issued and an error is reported (decision 3); after a restore nothing is issued until an owner has confirmed the addresses (SCR-078, R3); `dir_key` is in it as in any other.

### 3. The edge: it takes it, and answers as it does when the Directory has expired

- **`edge-spool`** checks and stores it like any other (SCR-088, decisions 4 and 7). Nothing of it changes but what the reader accepts.
- **`edge-smtpd`, while the Directory it uses has no row, answers every `RCPT` as SCR-088, decision 8, row "Expires while it runs", says:** `451 4.7.0` for every address except bare `<Postmaster>`, without a lookup (SCR-029, Amendment 2, row 42). It goes on listening, and a transaction whose `RCPT` was accepted is finished.
- **At its start** with such a file, `edge-smtpd` listens and answers so. The row "None, or none that passes, at the start" is not meant: the file passes every check.
- **For the versions it counts in full:** a Directory with no row is the highest version that the edge has, a lower one is `Older`, and a later one with rows is used from the next `RCPT` on.
- **It is said.** `edge-smtpd` writes one line of constant words when the Directory that it begins to use has no row, and the vault writes one when it issues one. A vault that empties its Directory by mistake is the risk that SCR-088 named, and these lines are what an operator sees of it.

**Why `451` and not `550`.** This is the answer to SCR-088's reason. With `550 5.1.1`, which a plain lookup in a Directory with no row would give, one mistake in the vault bounces every message at once. With `451`, a mistake costs delay for as long as the senders keep trying ("the give-up time generally needs to be at least 4-5 days", RFC 5321, 4.5.4.1, as SCR-118 quotes it), and nothing is lost if it is put right in that time. For an install that truly has no address left, the sender's own queue gives up in the end; nobody is there to receive. And a killed address stops receiving at once in both cases, which is what the gap is about.

**It adds no state to the edge.** An edge whose Directory has expired answers exactly this already. The new Directory lets the vault bring that state about at once, and on purpose.

## What an attacker gains

Nothing that SCR-088 does not list already.

- **A taken-over vault** can already make the edge answer `451` to everything within seconds: it issues a Directory whose `expires_at` lies one second ahead (decision 4 asks only `expires_at` > `now`). It can already refuse mail for good "by leaving rows out" (`:184`). A Directory with no row gives it the first of these by another way and not the second.
- **A taken-over `edge-spool`, or a restored copy of the edge's disk,** can still put back an older Directory that has not expired before `edge-smtpd` starts again, so a killed address can still receive again for up to 16 days (SCR-088, "What an attacker gains"). This request does not close that, and does not widen it.
- **A taken-over edge** learns from such a Directory that the install has no address, and `dir_key` as before.

## Checked against SCR-111

The CTO asked for a check of whether the rule "an empty later block refuses" conflicts with this request. **It does not, and it is not about the Directory.** SCR-111 is the certificate file of port 25, a PEM file of 1 to 5 certificate blocks. The ruling that a later block with no content refuses that file is recorded in the status file of card T12c2b (on its branch), under SCR-111, sentence 2 ("a block that is cut or does not decode refuse the whole file"). The one place where SCR-111 meets the Directory is its sentence 4, the order of two refusals at the start of `edge-smtpd`: the refusal for the certificate file "comes before the one for a missing Directory". A Directory with no row is not a missing one, so that order is not touched.

## Text the spec gains

**B5.1, "Directory",** after the block that SCR-088 gives it: "`entries` may have no row; `domains` then has no name. Such a Directory is issued when the install has no active address, and while it is the one in use every `RCPT` is answered as for an expired Directory."

**B5.3:** nothing; the bound of the frame is unchanged.

`spec/SPEC.md` is not edited by this request.

## Text that SCR-088 gains, once this is accepted

Its file is not edited by this request. Under its status line:

> - **Amended by SCR-162** (date of acceptance): a Directory may have no row, and then has no domain (decision 1); the vault issues one when no address is active (decision 3); the edge answers `451 4.7.0` while it uses one (decision 8). P7 is reversed.

In decision 8, the table gains the row: "The one in use has no row | It listens. `RCPT` as in the row 'Expires while it runs'. A later one with rows is used from the next `RCPT` on".

Tests 1, 8 and 9 gain: the smallest container is the one with no row (204 bytes); a file with no row gives `451 4.7.0` at a start and while running, and a new file with rows gives `250` again without a restart; the vault issues one when the last address is killed and when the last domain is no longer active.

## What this does not decide

- Bare `<Postmaster>` while the Directory has no row: as in the expired state. At `RCPT` it "stays `250 2.1.5` (rule 11)" (SCR-118, Amendment 2); what the end of such a message gets is the business of the cards T12c4d and T12c4e (SCR-118, "Not decided here").
- How an operator is alerted beyond the two lines (T33, as SCR-088, decision 4, says of every alert).
- A worked example with bytes: **owed.** No script was run for this request. The card of `inkfold-signed` computes the container with no row for the keys of SCR-088's example, and the Fable 5.2 check of this request computes it again with code that shares nothing with it, as SCR-088's check did.
- The acknowledgement of a Directory, catch-all, sender filters: SCR-004, as before.

## Open questions, with recommendations

All *judgment*. The text above is written as recommended.

| # | Question | Options | Recommended | What would change it |
|---|---|---|---|---|
| 1 | What does `edge-smtpd` answer while its Directory has no row? | a) `451 4.7.0`, as for an expired one. b) `550 5.1.1`, by the plain lookup. c) It stops listening | a | A wish that senders to an install without addresses learn it at once: then b, and the mistake in the vault that SCR-088 feared is back |
| 2 | The same label? | a) Yes. b) A new label for every Directory. c) A second signed object that says "no address" | a. b costs one release of edge and vault together and makes the order of upgrade matter; c is a second reader | A reading of SCR-088, `:48`, that takes a changed count for a changed field |
| 3 | `domains` in a Directory with no row | a) No name: one form. b) The active domains, 0 to 20 | a | A reader on the edge that needs the domains while there is no address. None is known: `edge-out` does not read this folder (SCR-088, "What stays with SCR-004") |
| 4 | Does a new install issue one before its first address? | a) Yes, the one rule of decision 2: `edge-smtpd` then listens and answers `451`, where today it logs "no Directory, not listening" and ends. b) Only after a first Directory with rows was issued under this key | a. One rule; and an edge that answers `451` says the truth. It changes what an operator sees on the first day, so the operator's guide gets the sentence. *Read* (branch `537-t17d2`, `crates/inkfold-tenancy/src/system/joining.rs:948`): the row of `directory` is written when the install is founded, with its domains. Before that, `read` gives `NoDirectory` and nothing is issued, with or without this request; so the question is about the time between the founding and the first active address | `doctor` or the first-install flow relying on "not listening" to mean "no address yet" |
| 5 | Does `edge-smtpd` listen at its start with such a file? | a) Yes. b) No, as with none | a. A restart loop tells a sender nothing, and `451` tells it to come back | B3.2's "will not listen without a Directory" read as "without an address" |
| 6 | The two lines (decision 3, "It is said") | a) As written. b) None: the version line of `edge-spool` is enough. c) A metric too | a | T33's alerts being there first |
| 7 | A blank vault started by mistake against the edge of a running install (the same install id and Directory key, a new `system.db`) | With decision 2 it issues a Directory with no row at the first `Welcome`, and the edge answers `451` until the right vault is back. Today the edge would keep its addresses for up to 16 days and deliver into a vault that has no account. a) Accept it. b) The vault issues none until an owner confirms, as after a restore | a. The mail waits at the senders; today's behaviour takes mail for accounts that are not there | A decision that a new `system.db` counts as a restore (SCR-078) |

## Cards

One card, **T17f**, in four parts of one crate each, in `plan/tasks/T17.md`. It is built only after this request is accepted. The reader comes first: `inkfold-signed`, then `edge-smtpd`, then `inkfold-tenancy`, then `vault-core`.

## Effects elsewhere

| Text or code | Effect |
|---|---|
| SCR-088 | The amendment above; P7 reversed |
| SCR-118 (SCR-029, Amendment 2), row 42 | One more state with the same reply. Its text gains "or has no row" when this is accepted |
| `crates/inkfold-signed/src/directory.rs` (T03f) | The two counts; what `find` says of a Directory with no row; the fuzz seeds |
| `crates/inkfold-tenancy/src/system/routes.rs` (T32c8) | `Routed::Nothing` no longer stands for "no address": the writer needs `dir_key`, the last version and the signer then too |
| `crates/vault-core/src/directory.rs` (T17d2) | Issues where it returns today |
| `crates/edge-smtpd/src/routes.rs` (T12c3a) | The line; tests. With T17f's OP-1 ruled a, the reply and the start need no product line (*read*: `open`, `look_up_now` and `postmaster_in` take what `decide` takes and map `Answer::Expired`) |
| `crates/edge-spool` (T15k) | None: it stores what the reader and `decide` take |
| The operator's guide | What `451` for every address means; the first day of an install (question 4) |

## Not checked

- Nothing was compiled or run. The sizes are sums.
- `crates/vault-core/src/directory.rs` and `system/routes.rs` were read on the branch `537-t17d2`, which is not merged; their lines may move.
- SCR-122 has the status "proposed; working reading of the CTO" in its file on `main`, and card T17d2 calls it accepted (2026-12-31). This request relies on nothing of it but the name of the signer's column.
- Whether a sender's software treats a long run of `451 4.7.0` in another way than RFC 5321 describes was not looked into.
- SCR-003, part a, and SCR-078 were read only through the cards that quote them.

## Draft row for `docs/company/decisions.md`

| | SCR-162 accepted, for test installs only: a Directory may have no row; the vault issues one when no address is active, and the edge then answers `451 4.7.0` to every `RCPT`, as for an expired Directory. This reverses P7 of SCR-088. Not reviewed by a human cryptographer. |
