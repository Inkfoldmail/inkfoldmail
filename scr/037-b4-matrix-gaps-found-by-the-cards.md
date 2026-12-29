# SCR-037: The gaps in the B4 matrix that the task cards found

- Status: part 1 accepted by the CTO under the CEO's delegation on 2026-12-28, after one Fable 5.2 check and the CTO's read of the whole text: groups A, C, E and K (the twelve lines), and the no-line outcomes of B (`Budget`), G and J. Part 2 is open and nothing in it is accepted. Each line enters `xtask/layers.txt` with the pull request of the first card that uses it. The check did not see the line of group K and advised against it; the CTO takes it because `inkfold-authcheck` uses no first-party crate, and the gate runs on it in card T44a's pull request. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed by part 1: B4 (the table and the list of binaries; no layering rule), and B11.6 (the row of T05). Part 2 would
  touch B4, B6.2, B10.1 and the reading of INV-8 and INV-11
- Protected parts touched: none by part 1. In part 2, group F touches the coding rules (B0.9: B10), and group H may touch B6.2
- Human review needed: none beyond the CTO for part 1 (it touches no protected part). In part 2 the `inkfoldmail-admin` line and group I are readings of B5.10 and INV-8 that the CTO decides with their own requests. The cryptographer too, if group H is answered with a change to where labels live
- Sources: the draft cards T02, T05, T11, T12, T13, T14, T15, T16, T18, T23, T27b, T32, T33, T39 and T44, each on its own
  branch; card T17 (branch `37-card-t17`); SCR-011, SCR-033 (branch `36-scr-config`), SCR-036 (branch `41-scr-evp-frames`) and
  SCR-038 (branch `43-scr-account-db`), all drafts; `spec/crypto.md`, O-37; one check of this draft, 2026-12-28

## Summary

B4 says which crate may depend on which, and `cargo xtask check-layers` enforces it from `xtask/layers.txt`. The
cards found 23 places where another part of the spec asks for something that B4 does not allow. This request puts them side by side.

- **Part 1 is proposed for acceptance now.** It adds twelve lines, for ten libraries and one binary, and says for seven gaps that no line is
  needed or none is given yet. It touches no invariant and no protected part.
- **Part 2 stays open.** Each point there touches an invariant or a protected part, or asks for something that the gate cannot hold.
  It proposes nothing for acceptance.

**Marks.** Every recommendation is *judgment*. *Recalled* marks a statement from memory that was not checked. OP-n
is an open point of the named card. "The check" is the check of this draft on 2026-12-28.

## The problem

B4's own words: "`xtask check-layers` enforces layering with an allow-matrix over `cargo metadata`." A crate with no
line may depend on nothing. The table was written before the cards, and each gap below stops a card or makes its
author work around the table.

Two invariants lean on the gate, so not every gap may be closed by adding a line:

- **INV-3.** Its enforcement is "only `WrappedArk` types; unwrap code is not linked into vault binaries". The file
  has `never vault-core inkfold-crypto` and `never vault-auth inkfold-crypto`.
- **INV-11.** Its enforcement is "per-account databases opened only via `MessageStore::account(auth)`; admin handlers
  have no account-database type in scope". The file has `never inkfold-admin-api inkfold-store`.

INV-13 leans on it too: "`edge-gate` links no TLS server (`check-layers`)". A `never` line can name only crates of this
workspace, so `never edge-gate rustls` cannot be written. The check ran it, and the gate refuses the file.

### What the gate checks, and what it does not

The check read the gate's code and ran it.

- An `allow` line covers direct dependencies: normal, build, dev, optional and target-specific ones. It covers names only, and
  never features.
- **A `never` line reads the manifests, not the `allow` lines.** It follows every chain of first-party crates that the manifests
  declare, without dev-dependencies. So a dangerous `allow` line passes on the day it is written. It fails only when manifests
  use it.
- **Today the stubs hide such chains.** `inkfold-envelope` and `inkfold-keybundle` declare no dependency yet, although B4 lets both use
  `inkfold-crypto`. The check wrote `vault-core -> inkfold-ingest -> inkfold-envelope` into the manifests, and the gate
  passed. With `inkfold-envelope -> inkfold-crypto` declared as well, it failed. Until T05 and T33 declare that dependency, only
  review stops such a line.
- **A misspelt name on the right of an `allow` line is accepted silently.** The check ran `allow inkfold-evp rustlss`, and the gate
  passed. Names on the left are checked against the workspace.

*Judgment:* the gate should also follow the `allow` lines for each `never` rule, and refuse a dangerous line when it is
written. That is a card for `xtask` and not part of this request.

## The gaps

"Blocks" gives the parts that the cards name. "Settled for now" means that a CTO ruling lets the card go on. "Part" says where this
request answers the gap.

| # | What the spec requires | What B4 allows | Found by | Blocks | Part |
|---|---|---|---|---|---|
| 1 | B5.6: "Strict `serde_json`: `deny_unknown_fields`, duplicate keys rejected, integers range-checked." and "The full error registry lives in `inkfold-wire`." | `inkfold-jmap`: "inkfold-store, inkfold-tenancy, axum" | T02 OP-3, T18 OP-1 | T18, from its first part | 1, A |
| 2 | The same words, for the capability `urn:x-inkfoldmail:admin` of B5.6. B5.7: "a JWS signed with `EdDSA` by the device key", which is JSON (the card's reading). B5.8: "HTTPS JSON, Ed25519-signed requests" | `inkfold-admin-api`: "inkfold-tenancy". `inkfold-authsvc`: "opaque-ke 4.0.1, webauthn-rs". `inkfold-pushsvc`: "hyper, p256" | T02 OP-3, T18 OP-11 | T22, T26, T34 | 1, A |
| 3 | B5.5, table `email`: "received_hour INTEGER NOT NULL, size_bucket INTEGER NOT NULL". In B5.2 both stand only in the routing record, so ingest must read it (the cards' reading) | `inkfold-ingest`: "inkfold-store, inkfold-evp". The record is in `inkfold-envelope`, which uses `inkfold-crypto` | T05 OP-4, T17 OP-4 | T17a, T05b | 1, A |
| 4 | B4 itself: `inkfold-wire` holds "ids, wire structs, error registry, strict JSON". B5.5 uses `AccountUuid` and `BlobId` | `inkfold-store` and `inkfold-tenancy`: "rusqlite (bundled)" | T16 OP-4, T32 OP-2 | T16b, T32c. Settled for now: types of their own | 1, A |
| 5 | B5.3: `Deliver { record: SealedRecord }` | `inkfold-evp`: "postcard". It may use neither `inkfold-wire` nor `inkfold-envelope` | T02 OP-9, T15 OP-10 | T15d | 1, A |
| 6 | B10.1: "Every parser takes a `Budget`." | No crate for a shared type. `edge-gate`: "`rustix` and `tokio` only" | T16 OP-4, T39 point 2 | Nothing. Settled for now: a type in each crate | 1, B |
| 7 | B5.5: `fn account(&self, id: AccountUuid, auth: &AuthContext)` | No crate that the store, tenancy, sign-in and JMAP may all use | T18 OP-13, T16 OP-4 | T18b, T16b | 2, B and J |
| 8 | B5.2: "The postcard plaintext is" the envelope's | `inkfold-envelope`: "inkfold-crypto, inkfold-wire" | T05 OP-4, T02 OP-9 | T05b | 1, C |
| 9 | B5.3: "Postcard frames" | `inkfold-evp`: "postcard". The library needs `serde` for our types (SCR-036) | T15 OP-4 | T15c | 1, C |
| 10 | INV-9: "EVP peers are pinned both ways", by "a rustls SPKI-pin verifier" | `inkfold-evp`: "postcard". `inkfold-ingest`: "inkfold-store, inkfold-evp" | T15 OP-2 | T15b, and with it T15d and the listener of T17 and T20 | 2, D |
| 11 | B11.6, T13: "rustls signer over IPC" | `inkfold-evp` has "edge↔vault and IPC frames (`no_std`)". No crate for the caller's half | T13 OP-7 | T13b | 2, D |
| 12 | B3.2: "Every process verifies the signed configuration." | No crate and no binary may use `inkfold-config`. Its own row, "ed25519-dalek", has no TOML reader | T27b points 5 and 11, T12 OP-5 | T27c, and every real `main` | 1, G |
| 13 | FR-12: "a tamper-evident audit log". B5.5, in `system.db`: "CREATE TABLE audit(seq INTEGER PRIMARY KEY, prev_hash BLOB NOT NULL" | `inkfold-tenancy`: "rusqlite (bundled)" | T27b point 11 | T32c, T34, T35 | 1, E |
| 14 | B10.1: "Typed errors (`thiserror`)." | No row has it | T02, T05, T12, T14, T15, T16, T18, T23, T27b, T32, T33, T39 | Nothing: enums are written by hand | 2, F |
| 15 | B5.3: the spool file ends in `blake3` | `inkfold-spool`: "rustix" | T14 OP-9 | T14b | 1, E |
| 16 | B5.5: `inkfoldmail-admin fsck` checks "edge signatures", on the vault. ADR-003 point 4, a proposal and not the spec, also wants the vault to check the AIK's signature on the device list | `inkfold-keybundle`: "inkfold-crypto, inkfold-wire", so `vault-core` and `vault-auth` may not link it. `inkfoldmail-admin` has no line, and no `never` line either | T33 OP-5, T16 OP-19, T27b point 12 | T22 and the signature part of `fsck` (T30). Not T33b | 2, H |
| 17 | INV-8: "An unsigned or invalid configuration prevents start-up". B5.9: "`tracing` with `Redacted<T>` fields only" and "`/healthz` on a Unix socket" | "`edge-gate` depends on `rustix` and `tokio` only." | T39 points 6 and 9, T27b point 14 | The real `main` of T39 | 2, I |
| 18 | B5.1: "Naive Bayes over `HMAC(model_key, token)`." | `inkfold-classify`: "—" | T11 OP-2 | T11 | 1, J |
| 19 | B5.4: "MTA-STS policy in `enforce` mode" needs the policy, fetched over HTTPS (*recalled*, T23). The queue needs a store and a runtime | `inkfold-mta`: "hickory, rustls" | T23 points 7, 8 and 10, T14 OP-17 | T23b | 1, J |
| 20 | B5.5: "`AccountDbPool` is an LRU of at most 128 open accounts". The store needs its connections. `push_outbox` is drained by the push crate | The pool is in `inkfold-tenancy`, the schema in `inkfold-store`, and neither may use the other. `inkfold-pushsvc`: "hyper, p256" | T16 OP-7 and OP-18, T32 OP-5, T17 OP-5 | T16b, T22, T26, T34 | 2, B and J |
| 21 | B5.2: the "RFC 9580 Padding packet" that "brings the content up to one of the buckets". B4 gives "envelope, routing record, padding" to `inkfold-envelope` | `inkfold-envelope`: "inkfold-crypto, inkfold-wire". Only `inkfold-pgp` may use `pgp` | T05 OP-10 | T05c | 1, J |
| 22 | B5.5: "Start-up checks `RLIMIT_NOFILE ≥ 8192`." | `inkfold-tenancy`: "rusqlite (bundled)", so no `rustix` to read the limit | T32 OP-3 | Nothing. Settled for now: `vault-core` passes the number in | 1, J |
| 23 | B5.12: `inkfoldmail doctor` checks that "MX points at the edge; forward-confirmed reverse DNS on IPv4 and IPv6", "SPF (at most 10 lookups)" and "Spamhaus ZEN, Barracuda and SpamCop listings" | The binaries: nothing | T44, "Dependencies" | T44a | 1, K |

# Part 1: proposed for acceptance now

## Group A: who may use `inkfold-wire` (gaps 1 to 5)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Allow it to the seven vault libraries that need it:** JMAP, admin, sign-in, push, ingest, store, tenancy. The routing record moves there from `inkfold-envelope`. `SealedRecord` stays with its frame in `inkfold-evp` | `serde` and `serde_json` come into the storage crates. The words of two rows change | None. `inkfold-wire` reaches only `serde` and `serde_json` |
| **2. Only to the four that read JSON, and to ingest.** Store and tenancy keep their own 16-byte types | `vault-core` converts between three types with the same bytes. A mix-up of two ids of one shape is easier | None |
| **3. Let ingest use `inkfold-envelope`** for the routing record | One line | **INV-3.** `vault-core` would reach `inkfold-crypto`. The check will refuse it once `inkfold-envelope` declares `inkfold-crypto`. Until then only review refuses it |

**Recommendation: option 1.** *Judgment*, high confidence for JMAP, admin, sign-in and push: the spec puts the only JSON door there. Medium
for ingest, store and tenancy. What would change it: a decision to put strict JSON in another crate, or O-37
answered in a way that lets the vault read `inkfold-envelope`.

Notes:

- *The routing record's bytes are not decided here.* B5.2 is protected. T05 OP-6 asks for a fixed layout in a request of its
  own. This request says only in which crate the type lives. B2.3 already lists it as readable by the vault: "Routing record, flags,
  JMAP state", "vault database", readable by "vault, A4". So the vault reads nothing new. The envelope's plaintext stays in
  `inkfold-envelope`, which `vault-core` and `vault-auth` may not link.
- *The ingest line is not enough by itself.* It gives `inkfold-ingest` the type and no reader. It unblocks T17 only together with the
  decision on the routing record's bytes. A fixed layout, written by hand in `inkfold-wire`, needs nothing more. If the routing
  record's bytes are postcard, one more line is needed (`allow inkfold-wire postcard`, which reaches every client and the relay), and
  it is decided with T05 OP-6. SCR-038, decision 7, has a way to start T17a earlier: the card takes the decoder from its caller.
- *`inkfold-wire` becomes a hub.* The clients, the relay and the admin crate all link it. Any later line for it reaches all of them.
- *The same change is in SCR-038* (draft, branch `43-scr-account-db`). Its decision 7 proposes to move the routing record to `inkfold-wire`
  and to allow that crate to `inkfold-ingest`. **This request carries the words for B4.** SCR-038 should point here.
- *`SealedRecord`.* `inkfold-ingest` may use `inkfold-evp` already, and an edge binary can ask for it. The type then needs no
  line. Its parts stay bytes. Putting it in `inkfold-wire` instead would need `allow inkfold-evp inkfold-wire`, and
  would bring `serde_json` into a `no_std` crate. *Judgment*, medium confidence.
- *Admin.* `inkfold-admin-api` may not use `inkfold-jmap`, since that leads to `inkfold-store` and breaks layering
  rule 1. T18 OP-11 has `vault-core` join the two, with the shared types of the door in `inkfold-wire`.

## Group B, first half: `Budget` (gap 6)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Each crate has its own** | The same small idea several times. Three crates on `main` do this, and they count different things | None |
| **2. One type in `inkfold-wire`** | `inkfold-smtp-codec` loses "core only", and layering rule 2 must open for `edge-gate` | **INV-13**, for the gate: its list gets longer |

**Recommendation: option 1, no line.** *Judgment*, high confidence. What would change it: one budget that must be charged across two crates.

`AuthContext`, the other half, is in part 2.

## Group C: `postcard` and `serde` (gaps 8 and 9)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `postcard` and `serde` for `inkfold-envelope`, `serde` for `inkfold-evp`** | `postcard` enters a ★ crate, so it must build for wasm and iOS. SCR-036 reports a `wasm32` build of `postcard`. iOS was not tried | None |
| **2. Write both encodings by hand** | No crate. "Postcard" in B5.2 and B5.3 is then written twice by us or goes, and both sections are protected | None by itself. A parser by hand puts more weight on INV-5's tests |
| **3. Encode in `inkfold-wire`** | One more crate in its row, and it reaches every user of group A | None |

**Recommendation: option 1. Both lines are asked for as names only.** `postcard` 1.2.0 was allowed at gate G3 on 2026-12-28 (recorded in
SCR-036, a draft on the branch `41-scr-evp-frames`). *Judgment*, high confidence for `inkfold-evp`, medium for `inkfold-envelope`. What
would change it: `postcard` fails a ★ build, or the request for the envelope's fields picks a fixed layout.

`inkfold-keybundle` gets no `postcard`: T33 says "Not needed if SCR-007 Change 2 is accepted".

## Group E: small needs of the storage crates (gaps 13 and 15)

**The audit chain:**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `inkfold-tenancy` may use `inkfold-audit`** | One first-party line. It brings `sha2` | None |
| **2. `vault-core` computes the hash and passes it in** | No line. The last hash must be read and the new row written in one transaction, which the caller cannot see | None. FR-12 gets easier to break |

**Recommendation: option 1.** *Judgment*, high confidence. What would change it: another crate becomes the writer of the table `audit`.

**The spool's trailer:**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `inkfold-spool` may use `blake3`** | One crate that B4 already names for `inkfold-crypto` | None |
| **2. Through `inkfold-crypto`** | A line all the same, and the whole crate comes into the spool | None: the spool is on the edge |
| **3. Another hash** | Changes B5.3, which is protected | None |

**Recommendation: option 1.** *Judgment*, high confidence. What would change it: O-38 makes the hash a keyed one with a label from the
registry.

## Group G: who may use `inkfold-config` (gap 12)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Binaries only,** each by the line of its own card. Libraries get their settings as values | A line for each binary, later | None |
| **2. Libraries too** | Every library can read all settings of the install | None, but a wider reach than any card asks for |

**Recommendation: option 1, no line now.** *Judgment*, high confidence. What would change it: a library that must read a setting by itself.

- *What is new here.* SCR-011, Change 3, says that "a binary may depend on nothing until its task card adds a line to the matrix". That
  covers the binaries. It says nothing about libraries. The rule that libraries get their settings as values is this request's own.
- *The crate's own row* is left to SCR-033, which proposes `toml`, `serde` and `sha2` beside `ed25519-dalek`. The row must never gain
  `inkfold-crypto`: every vault binary will link this crate, so that would break INV-3.
- *The label.* SCR-033, item 3, recommends to keep the configuration's label as a constant in `inkfold-config`. That is option 1 of group H, for one label,
  with the cost that group H names: B6.2 allows only one registry. **This group does not accept it.** It belongs to
  the decision on O-37, in part 2.

`inkfold-obs` gets the same answer: libraries return their errors and counts, and binaries log them. One point is open. `Redacted<T>`
lives in `inkfold-obs`, so a library that hands a sensitive value to its caller cannot mark it.

## Group J: gaps that get no line (gaps 18, 19, 21 and 22)

**The classifier's keyed hash (18).**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. V1 uses plain tokens** (T11 OP-2) | Departs from B5.1 and B2.3, so it needs its own request | None |
| **2. `hmac` and `sha2` for `inkfold-classify`** | Two crates and a key that nobody has defined | None |
| **3. The caller passes a function that turns a token into its key** | No line. The caller holds the key | None |

**Recommendation: no line until T11 OP-2 is answered.** *Judgment*, medium confidence. If the keyed form stays, option 2 is the plain way.

**Outbound (19).**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Wait for the request on outbound mail** (SCR-005, not written) | T23b waits. T23a does not | None |
| **2. Give `inkfold-mta` an HTTP client, `tokio` and a store now** | The lines are guesses. B3.1 gives `edge-out` "25 out, DNS, `wg0`", so the fetch would still fail | None |

**Recommendation: option 1.** *Judgment*, high confidence. A line in B4 alone does not settle it: a process must be named and a port opened.
What would change it: SCR-005 is accepted.

**Padding (21).**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Build it in `inkfold-pgp`** (T05 OP-10) | No line. The word "padding" moves to another row of B4 | None |
| **2. `inkfold-envelope` may use `pgp` or `inkfold-pgp`** | One line, and a second crate that writes OpenPGP packets | None |

**Recommendation: option 1.** *Judgment*, medium confidence, as in T05. The request on B5.2 that T05 asks for carries the change of words. What would
change it: padding turns out to be measured over the envelope too.

**The limit on open files (22).**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `vault-core` reads it and passes the number in,** as the CTO ruled | No line. The binary's card must do it | None |
| **2. `rustix` for `inkfold-tenancy`** | One crate for one number | None |

**Recommendation: option 1.** *Judgment*, high confidence. What would change it: the pool must read the limit again while it runs.

## Group K: the DNS checks of `doctor` (gap 23)

Card T44a builds the checks of B5.12 that need only DNS. `inkfold-authcheck` has the resolver and the SPF and DMARC code, and
the resolver needs a Tokio runtime around it.

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `inkfoldmail` may use `inkfold-authcheck` and `tokio`** | One line. No crate is new to the lock file on `main` | None. `inkfold-authcheck` uses no first-party crate |
| **2. A resolver of its own in `inkfoldmail`** | The same DNS code twice, and `hickory-resolver` directly in a binary | None |

**Recommendation: option 1.** *Judgment*, high confidence. The CTO allowed both crates in card T44. What would change it: `inkfold-authcheck` gains a
first-party dependency.

*A caution from the check.* It advises to accept no line for `inkfoldmail` or `inkfoldmail-admin` before SCR-011 says whether they are vault
binaries. The lead's ruling takes this one line all the same: neither name leads to `inkfold-crypto` or
`inkfold-store`. It gives no answer for any later line, for example `inkfold-crypto` for `init`.

## Proposed text for B4 and B11.6

New contents of the column "Allowed dependencies". Rows that are not here stay as they are.

| Crate | Now | Proposed |
|---|---|---|
| `inkfold-envelope` | "inkfold-crypto, inkfold-wire" | inkfold-crypto, inkfold-wire, postcard, serde |
| `inkfold-evp` | "postcard" | postcard, serde |
| `inkfold-spool` | "rustix" | rustix, blake3 |
| `inkfold-ingest` | "inkfold-store, inkfold-evp" | inkfold-store, inkfold-evp, inkfold-wire |
| `inkfold-store` | "rusqlite (bundled)" | rusqlite (bundled), inkfold-wire |
| `inkfold-tenancy` | "rusqlite (bundled)" | rusqlite (bundled), inkfold-wire, inkfold-audit |
| `inkfold-jmap` | "inkfold-store, inkfold-tenancy, axum" | inkfold-store, inkfold-tenancy, inkfold-wire, axum |
| `inkfold-admin-api` | "inkfold-tenancy" | inkfold-tenancy, inkfold-wire |
| `inkfold-authsvc` | "opaque-ke 4.0.1, webauthn-rs" | opaque-ke 4.0.1, webauthn-rs, inkfold-wire |
| `inkfold-pushsvc` | "hyper, p256" | hyper, p256, inkfold-wire |

`xtask/layers.txt` also allows `rand_core`, `sha2` and `zeroize` to `inkfold-authsvc`, by card T21. B4 does not list them, and this request does not
change that.

New contents of the column "Purpose":

| Crate | Now | Proposed |
|---|---|---|
| `inkfold-wire` ★ | "ids, wire structs, error registry, strict JSON" | ids, wire structs, the routing record, error registry, strict JSON |
| `inkfold-envelope` ★ | "envelope, routing record, padding" | envelope, padding |

The word "padding" stays until the request of gap 21.

One sentence after the list of binaries:

> `inkfoldmail` may depend on `inkfold-authcheck` and `tokio`.

**B11.6, the row of T05.** Its objective stays "envelope, routing record, padding". The column "Owns", now "`inkfold-envelope`", becomes:

> `inkfold-envelope`, and the routing record in `inkfold-wire`

## The lines of `xtask/layers.txt`

All are added. No line is changed or removed. Each comes with the pull request of the first card that uses it.

```text
# SCR-037, group A: the ids, the routing record and the strict JSON reader.
allow inkfold-jmap inkfold-wire
allow inkfold-admin-api inkfold-wire
allow inkfold-authsvc inkfold-wire
allow inkfold-pushsvc inkfold-wire
allow inkfold-ingest inkfold-wire
allow inkfold-store inkfold-wire
allow inkfold-tenancy inkfold-wire
# SCR-037, group C: the envelope's plaintext and the EVP frames are postcard.
allow inkfold-envelope postcard serde
allow inkfold-evp serde
# SCR-037, group E: the chain of the table audit, and the trailer of a spool file.
allow inkfold-tenancy inkfold-audit
allow inkfold-spool blake3
# SCR-037, group K: doctor asks DNS through the resolver of card T10, which needs a Tokio runtime.
allow inkfoldmail inkfold-authcheck tokio
```

**What was run on them:**

| Check | What it reads | Result |
|---|---|---|
| The draft's own, a script | The `allow` lines of `xtask/layers.txt` on this branch and the twelve above. It is not the gate | No chain from a library that a vault binary may come to link to `inkfold-crypto`. None from `inkfold-admin-api` to `inkfold-store`. None from `inkfoldmail` to either |
| The gate, by the check, on `main` at `7fd349c`, unchanged | The manifests | `PASS: 38 crates, 22 dependencies` |
| The gate, with the lines | The same manifests | `PASS: 38 crates, 22 dependencies`. The lines parse and the crates on the left exist. No line is in use yet, so it proves no more |
| The gate, with the first-party lines in use, written into the stub manifests for the largest set that `vault-core` and `vault-auth` may link | Those manifests | `PASS: 38 crates, 53 dependencies` |

The gate runs had the first eleven lines above and `allow inkfold-evp rustls`, which is now in part 2. **They did not have the line for
`inkfoldmail`:** the gate has not seen it. They also could not include `postcard`, `blake3` and `rustls`, which are not in the lock file.

# Part 2: left open

Nothing here is proposed for acceptance. No line of this part goes into `xtask/layers.txt`.

## Group D: the TLS pins and the IPC client (gaps 10 and 11)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. The verifier in `inkfold-evp`, behind the feature `tls`; the row gains `rustls`** | The crate is `no_std` only without the feature. `check-layers` does not see features | None |
| **2. The verifier in each binary,** `edge-spool` and `vault-core` | The same security code twice. The two can drift apart | None in the matrix. **INV-9** then rests on two copies |
| **3. A new library crate** | A 27th crate. B4's list and a test in `xtask/src/repository.rs` change | None |

**Open.** Options 1 and 3 both work. *Judgment* of the check: option 3 is cleaner, and option 1 is acceptable with three additions. T15
proposes option 1.

What stands against option 1 as it was drafted:

- The gate treats an optional dependency like a plain one. A line `allow inkfold-evp rustls` cannot say "behind the feature `tls`".
- No gate that the check read builds the crate without the feature, so nobody would notice when `no_std` breaks.
- It contradicts SCR-011 on the branch `06-t01b-gates`, Change 7: "`#![no_std]` in the crate says so. No test checks that the line stays."

The three additions:

1. One text for both requests: "`#![cfg_attr(not(feature = "tls"), no_std)]` in `inkfold-evp` says so, and a CI step builds the crate
   with no features."
2. That CI step, with `--no-default-features`.
3. Only `edge-spool` and `vault-core` may turn `tls` on. In one build of the whole workspace a feature that one binary turns on is on for
   all (*recalled*), so release builds must build each binary by itself.

The TLS provider is not chosen either (T15 OP-1).

For gap 11, T13 recommends the frame types in `inkfold-evp` and a small client in each calling binary. That needs no line.
*Judgment*, medium confidence. It is decided with the rest of the group, because the client also needs `rustls`.

## Group F: `thiserror` (gap 14)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Reword B10.1:** typed errors always, `thiserror` only where a crate's row has it | One sentence in a protected part | None |
| **2. Allow it to every crate** | A line for each crate, since the file has no wildcard. "core only" and layering rule 2 must open | **INV-13**, for the gate: its list gets longer |
| **3. Allow it to every crate but `edge-gate` and `inkfold-smtp-codec`** | Many lines, and B10.1 still disagrees with B4 for two crates | None |

**Open: B10 is protected, so this needs a yes of its own.** The recommendation is option 1. *Judgment*, high confidence. What would change it: a
crate whose errors are too many to write by hand. Its card then asks for the line, as T13 does for `edge-keyd`.

B10.1 has now: "Typed errors (`thiserror`). `let _ =` on a `Result` is banned." The whole bullet would become:

> Typed errors: each crate has its own error types, and they implement `core::error::Error`. They are written by
> hand, or with `thiserror` where the matrix of B4 allows it to that crate. `let _ =` on a `Result` is banned.

The clause on `core::error::Error` is a new rule. The check found that every error type on `main` already follows it. It can be dropped.

## Group H: checking Ed25519 without `inkfold-crypto` (gap 16)

The edge and the clients may link `inkfold-crypto`. So T33b can sign and check there, as B4 has it, with no new line. The gap is
on the vault.

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. `ed25519-dalek` directly in each crate that checks a signature** | No new crate. Not enough for `fsck`: the edge signature is "Ed25519 over a BLAKE3 hash keyed with `derive_key("inkfoldmail/v1/edge-seal")`" (B5.2), so it needs `blake3` and that label too. B6.2 says "`inkfold-crypto` holds the only registry of labels.", so each label is copied, and B6.2 is protected. Each copy also chooses how strict it is (T33 OP-6) | None |
| **2. A small crate for labels and signature checks that everyone may link** (O-37 b) | A 27th crate, and B6.2 changes. `inkfold-keybundle` must drop `inkfold-crypto` | None. Both `never` lines stay as they are |
| **3. Move wrap and unwrap to a client-only crate and lift the ban on the rest** (O-37 a) | A 27th crate. The code must move before the `never` lines change | **INV-3, in part.** The vault would link the HPKE opening code. The check then holds only as long as no unwrap code comes back into `inkfold-crypto`, and nothing checks that |

**Open: the decision is O-37.** The drafter leans to option 2 (*judgment*, low to medium confidence), because it needs no copy of a label and leaves
both `never` lines untouched. `spec/crypto.md` and T33 recommend option 3. What would change the lean: the vault needs more of
`inkfold-crypto` than signatures and labels. Neither new crate has a name, and this request does not invent one.

- *The configuration's label* (group G; SCR-033, item 3) is option 1 for one label. It is decided here too.
- *One part may not have to wait.* T22 OP-3 asks for `ed25519-dalek` in `inkfold-authsvc` for the DPoP proof of B5.7, "signed with `EdDSA`
  by the device key", and says that such a proof has no label of ours. B5.8 has the same need in `inkfold-pushsvc`: "Ed25519-signed requests". Neither line is
  proposed here.

## Group I: how `edge-gate` meets INV-8 (gap 17)

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Layering rule 2 stays. A launcher in the gate's unit checks the file, then becomes the gate** (SCR-033, item 9, option A) | One more program or command. As a new program it breaks B4's list of 11 binaries. Whoever starts the bare binary goes around the check | **INV-8:** it holds for the unit, not for the binary. The gate never calls "`inkfold-config::load()`" |
| **2. The gate may use `inkfold-config`** (SCR-033, item 9, option B) | A TOML reader and signature code in the process that faces the Internet. Layering rule 2 changes | INV-8 holds as written. **INV-13:** stays true with today's row, since no TLS library comes in. Its check gets weaker: the gate would no longer see one that came in later |
| **3. Option 2, and `inkfold-obs` as well** | The same, with `tracing`. The gate can then log and count | As option 2, and wider |

**Open, and not decided by either request.** The two disagreed:

- An earlier text of this request recommended option 1 and said that option 2 weakens INV-13. That recommendation is withdrawn.
- SCR-033, item 9, now says "Not decided here." Of option 2 it says "INV-13 stays true. INV-8 holds as written". Its check leans to option 2.

The row for option 2 above joins the two statements on INV-13. SCR-033 should take the same words.

B3.2 says "Every process verifies the signed configuration." Option 1 is a reading of that sentence and of INV-8, so the choice needs its own request, which the CTO decides under the delegation of 2026-12-28.
Until then the gate's `main` refuses to start. It also writes no logs or metrics, as T39 point 9 recommends, so an operator cannot see its limits at work.

## Groups B and J: who can open an account (gaps 7 and 20)

This is one decision on INV-11. If the pool stays in `inkfold-tenancy`, the code that opens an account's file cannot ask for an
`AuthContext`, because tenancy may not use the store.

**Where `AuthContext` lives:**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. In `inkfold-store`, beside `MessageStore`** | No line for JMAP, which may use the store. Sign-in runs in another process and passes data, not the type. Admin cannot use it | None by the place alone. Who may make one is a separate question |
| **2. In `inkfold-wire`** | Every crate can name it, clients too (★) | **INV-11**: more crates could make the value that opens an account |

**Where the pool lives:**

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. The pool stays in `inkfold-tenancy`. The store defines a small trait, and `vault-core` joins them** (T16 OP-7, T32 OP-5) | No line. Admin code can still name the pool | **INV-11 is already weaker than its words:** the pool is an account-database type in admin's reach. Only review sees it, until the check that T32 proposes exists |
| **2. Move the pool into `inkfold-store`** | B4's words for two rows change, and T32a's code moves | None. It makes the `never` line of rule 1 cover the pool |
| **3. Let `inkfold-tenancy` use `inkfold-store`** | One line | **INV-11.** `inkfold-admin-api` would reach the store. The check will refuse it once `inkfold-admin-api` declares `inkfold-tenancy`. Until then only review refuses it |

**Open.** The drafter leans to `AuthContext` in `inkfold-store` (*judgment*, medium confidence). For the pool, the CTO's ruling for T32a stands
as a working reading: it is built in `inkfold-tenancy` with no caller. *Judgment* of the check: the pool in `inkfold-store` is the only form that the gate can
hold. Decide both before T16b or T34 is released.

- *Who may make an `AuthContext`.* Every crate that may use the store could: `inkfold-jmap`, `inkfold-ingest` and later `vault-core`.
  Ingest reads bytes from the edge and must not. The gate cannot see this. SCR-038, decision 6, has separate capabilities for it.
- *Sign-in, push and ingest.* The first two need data from account tables, and ingest has no user to show. T16 OP-18 has `vault-core` pass the
  data. A line that gives them the store would put more crates at the door of INV-11.

## `inkfoldmail-admin` has no `never` line

B4: "ARK unwrap code is never linked into a vault binary." `fsck` runs in `inkfoldmail-admin` on the vault (B5.5). B5.10 has "an owner runs
`inkfoldmail-admin recover --account` on an owner device", which handles an ARK. Only `vault-core` and `vault-auth` have a `never` line.

**The chain that passes today:** `inkfoldmail-admin -> inkfold-keybundle -> inkfold-crypto`. The check declared it in the manifests, and the gate passed:
no `never` rule names this binary. The stubs do not matter here. It would still pass when every crate is built. What stands in the way
today is only that `inkfoldmail-admin` has no `allow` line.

| Option | Cost | Invariant weakened |
|---|---|---|
| **1. Add `never inkfoldmail-admin inkfold-crypto`** | `recover --account` can then not be built in this binary, so it conflicts with step 4 of "Offboarding" in B5.10. SCR-033 says that organisation recovery "is not in V1" | None. INV-3's check gets stronger |
| **2. Two binaries,** one for the vault and one for an owner device | B4's list of 11 binaries changes. The new one has no name | None |
| **3. No line, and review** | Nothing changes | **INV-3** rests on review for this binary |

**Open.** The drafter leans to option 1 while recovery is out of V1 (*judgment*, medium confidence). It needs a word on B5.10, so it needs its own request, which the CTO decides under the delegation of 2026-12-28.
Open question 2 of SCR-011 on `06-t01b-gates` asks the same for `inkfoldmail-admin` and `inkfoldmail`, and one answer should serve both requests.
INV-11 has the same hole: the binary has no `never` line for `inkfold-store`, and the "quota recount" of `fsck` needs account data. Until this is
answered, no `allow` line for `inkfoldmail-admin` should be accepted.

# For both parts

## What each decision unblocks

"Unblocks" means one thing fewer to wait for.

| Part | Group | Cards |
|---|---|---|
| 1 | A | T18a, T05b, T22, T26, T34; T16b and T32c for the id types. T17a only with the decision on the routing record's bytes |
| 1 | B, `Budget` | Nothing waits for it |
| 1 | C | T05b, T15c. T15c also waits for SCR-036 |
| 1 | E | T14b; T32c, then T34 and T35 |
| 1 | G | Nothing by itself. T27c waits for SCR-033 |
| 1 | J | Nothing by itself. T11 waits for its OP-2, T23b for SCR-005, T05c for its OP-10 |
| 1 | K | T44a |
| 2 | D | T15b, then T15d, T17b and T20; T13b |
| 2 | F | No card. It ends a contradiction that twelve cards report |
| 2 | H | The signature part of T22 and of T30 |
| 2 | I | The real `main` of T39 |
| 2 | B and J | T16b, T18b, T34 |
| 2 | `inkfoldmail-admin` | T30 |

## What stays out

- **Adding a crate to the lock file.** That is gate G3 and the CTO's. `postcard` and `blake3` are not in `Cargo.lock` on `main`. `postcard` 1.2.0 has
  its ruling, and its pull request still owes the `cargo vet` exemptions and the owners. `blake3` has had no G3 check. Accepting part 1 allows names in the
  matrix and nothing more.
- **The lines of the other binaries.** SCR-011, Change 3, has the rule, and each card has its line: T12 for `edge-smtpd`, T13 for
  `edge-keyd`, T15 for `edge-spool`.
- **Dev-dependencies.** Many cards ask for `proptest`, and T18 for `serde` in its tests. SCR-011 on the branch
  `06-t01b-gates` has this as its Change 8, with the word `dev-allow`. It is not repeated here.
- **Protocol, cryptography and schema.** No byte is decided here.

## Effects elsewhere

- SCR-011 also changes B4. Part 1 does not touch the cells that it touches. Group D would: see there.
- SCR-033 changes the row of `inkfold-config`. This request leaves that row to it.
- SCR-038, decision 7, proposes the same change as group A. It should point here for the words of B4. It does not yet.
- T05's card must be split if group A is accepted, so that T17 need not wait for the envelope's plaintext (T17 OP-4).

## Noted while writing, not decided

- *Deleting an account.* T16 OP-17 and T32 OP-17 give "delete the account directory" to `inkfold-tenancy`. Admin code may use that
  crate, so B4 needs no change. The deletion itself touches account data outside `MessageStore::account(auth)`, which is for T35.
- *From T17:* `tokio` for `inkfold-ingest` (its OP-8) and a random source for the `blob_id` (its OP-6).
- *From T22 OP-3:* `serde` directly for `inkfold-authsvc`, for the types it reads.
- *From T20 OP-5:* `axum` and `tokio` for `vault-core`.
- *No spec sentence names them, so they are no gap in the table:* `uuid`, and `rsa` and `rand` for `edge-keyd`.
  They are G3 questions.

## What was not checked

- The drafter did not run `cargo xtask check-layers` and built nothing. The gate results are those of the check.
- The gate with the line for `inkfoldmail`, and with any third-party crate that is not in the lock file.
- An iOS build of `postcard`, and a musl build of `rustls` with a provider. The drafter did not repeat the measurements that SCR-036 reports.
- The licences and trees of `rustls` and `blake3`.
- How cargo joins features across a workspace (group D) is *recalled*.
- What the pool makes public (gap 20): when the check was made, no pool code was committed on `40-t32a-tenancy`.
- The cards were read in their open points, dependencies and splits, not whole. T03, T07, T20 and T22 were drafted after this request and were only searched for B4.
- T24 to T26, T34 and T38 were not drafted when this was written. They may find more gaps.
