# SCR-033: The signed configuration: bytes, signature, trusted key and version rule

- Status: draft, checked once; not accepted
- Date: 2026-12-28
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, B3.2, B4 (the row of `inkfold-config`), B5.9 "Configuration",
  B6.2, B6.9
- Protected parts touched: the cryptographic design (B0.9: B6.1 to B6.8), by the label and the signed bytes. The words of INV-8
  do not change, but item 8 is a reading of what it covers, and item 9 leaves a second reading open. INV-8 is absolute, so both
  are the CEO's
- Human review needed: CEO, and the human cryptographer of B6.9 for items 2, 3 and 4 and the hash in item 6. **Not reviewed by a cryptographer**
- Sources: draft card T27b, open points 4, 5 and 11 to 15 (branch `33-card-t27b`); card T39, open point 6; `spec/crypto.md`
  O-01, O-02, O-29, O-37, O-40; one check of this draft and a G3 check of TOML readers, both 2026-12-28; findings AF-14, AF-15, R-04, R-17, VA-05; ADR-003, ADR-014 and SCR-007 (all proposals)

## Summary

INV-8 stops every program that has no valid signed configuration, and no program can check one yet: the spec does not
say which bytes are signed, where the signature is, which key counts, or what an older version means. This request
lists what is missing and gives options for each. Each item then has a ruling of the technical lead, a recommendation, or stays
open. Nothing is in force until the CEO accepts it.

It asks for a small first step: a function that checks a file against a key, an install and a version mark that its caller
hands in. How owner keys reach a host stays with the CEO's open questions.

**Marks.** *Spec* is quoted from `spec/SPEC.md`. *CEO* is a decision in the log. *Proposed* is a record, ruling or draft
request that nobody has accepted: quoting it here does not accept it. *New* is the drafter's own proposal. *Judgment*
marks a recommendation. *Recalled* marks a statement from memory that was not checked.

**Place among the requests.** `scr/README.md` gives B5.9 to B5.13 to SCR-009, B3 to SCR-002, the invariants to SCR-001 and
the labels to SCR-007, and says that no two requests rewrite the same paragraph. ADR-014 also proposes texts for FR-11,
B3.2, B5.7, B5.9 and B5.12. If the CEO accepts this request, SCR-009, SCR-002 and SCR-007 must take its sentences over
and not write them again. The owner key, the roster and `init` stay in SCR-009.

## What the spec fixes today

| Section | Words |
|---|---|
| B0.6 | "configuration is signed and schema-validated, binaries refuse unsafe settings, and `doctor` blocks start on a failed check" |
| B0.3, B5.3 | Two values are "configurable", the number of accounts and the spool limit. Neither has a field name |
| B1.1, FR-11 | "configuration signed by the owners' config-signing key" |
| B1.2, INV-8 | "An unsigned or invalid configuration prevents start-up"; enforced by "`inkfold-config::load()` returns `Err`"; verified by "a CI test" |
| B2, adversary A16 | "unsafe configuration is unrepresentable" |
| B3.2 | "Every process verifies the signed configuration." |
| B4 | `inkfold-config`: "signed configuration", allowed dependency `ed25519-dalek`. "`edge-gate` depends on `rustix` and `tokio` only." |
| B5.7 | "`inkfoldmail-admin unlock` must be signed by an owner's config-signing key." |
| B5.9 | "TOML signed with Ed25519 by the owners' config-signing key, with an increasing `version`. The key is hardware-backed on owner devices, with a printed recovery sheet." |
| B5.12 | `init` "generates keys and signed configuration" |
| B6.2 | "`inkfold-crypto` holds the only registry of labels." The list has no label for the configuration |
| B10.2 | The fuzz target `config_toml` |
| Appendix E, E-13 | Suggests "an owner-device signature, from the config-signing key, on new accounts and address reassignments" |

Fixed by the CEO on 2026-12-28 (decision H28): the owner signing key is under the owner's control and is generated on a
dedicated device that the owner controls.

## What is missing

1. A TOML reader, a size limit and the fields beyond `version`.
2. The exact bytes under the signature.
3. The label that separates this signature from others by the same key.
4. The place and form of the signature.
5. Which public key a host trusts, and how that key gets there.
6. What a lower, equal or higher `version` means, and where the last one is kept.
7. What a process does when the check fails.
8. Which programs "every process" covers. B3.1 lists 8 processes and B4 lists 11 binaries.
9. How `edge-gate` meets INV-8. Also how the others reach the file: B3.1 gives no process a path to it, and
   `xtask/layers.txt` gives no binary a line for `inkfold-config`.
10. The first start, before a configuration exists.

## The items

**Rulings.** After the check, the technical lead ruled on items 1 to 6 and 8 and left item 9 open. Where an item says *ruled*,
it is that ruling. The CEO still accepts or refuses this request as a whole. Items 2, 3 and 4 and the hash in item 6 are **not reviewed by a
cryptographer**.

### 1. File format, reader and fields

B5.9 says TOML. Appendix B names no TOML crate, and `Cargo.lock` holds none.

| Option | Cost |
|---|---|
| **A. TOML, read by a crate** | Five new crates (below). The B4 row changes |
| **B. Strict JSON, read by `serde_json`** | No new crate. Changes B5.9 and the fuzz target `config_toml` in B10.2, which B0.9 protects. No comments in the file |
| **C. A hand-written reader for a small part of TOML** | No crate. Goes against B9: "reuse audited crates; hand-write only the SMTP framer", which B0.9 protects |

***Ruled:* A, with `toml` pinned at `=1.2.3`,** default features off, features `parse` and `serde` only. From the G3 check:

- It brings `toml_parser`, `toml_datetime`, `serde_spanned` and `winnow`. All are MIT, or MIT OR Apache-2.0. `cargo deny` passed on a
  copy of the workspace.
- `basic-toml` is out: it is unmaintained (RUSTSEC-2026-0374), has no nesting limit, and took 9 seconds for one 1 MB file.
- G3 is not complete: `cargo vet` was not run, the crates' owners were not checked (B11.8), and the 44 lines with `unsafe` in
  `winnow` were counted and not reviewed.

Conditions on its use:

- *Features.* `unbounded` (of `toml`) and `unsafe` (of `toml_parser`) stay off. Another crate could switch a feature on for the whole
  workspace (*recalled*), so the card adds a guard. A feature ban in `deny.toml` was proposed and not tried.
- *Strict structs only.* No map, no `flatten`, no `toml::Value` or `Table`. Every struct has `deny_unknown_fields`, the inner ones
  too, because the attribute does not reach inward.
- *One schema,* in `inkfold-config`. No process has its own, and `load()` never hands out the raw table.
- *Our own size check comes first.* The file is at most 65,536 bytes, signature included. The program reads at most one byte
  more than that into one buffer and refuses if it got it. The same buffer is verified and then parsed. The file is not opened twice.
- *No numbers of our own for keys or depth.* The strict schema refuses every key it does not name. While it reads, the crate stops at 80 levels
  of each kind.
- *The two limits of 80 multiply.* A file of 12,994 bytes reaches about 6,400 levels. With strict structs it needed a stack of
  1,391 KiB in a release build and 4,606 KiB in a dev build (measured on macOS, not on musl). A smaller stack aborts the process. So
  a test reads this file on the stack that `load()` really has.
- *The reader's error never leaves `load()`.* Its text quotes the file, and its `Debug` holds all of it. No error carries bytes of the file.

*Known limit, accepted.* The crate takes an array for a struct and drops surplus values without an error:
`limits = [5, 6, 7]` passes for a struct with two fields. Only an owner can sign such a file. One test pins the behaviour, so that a
change in the crate is noticed. The crate also reads TOML 1.1 and accepts a byte-order mark.

*Cost of strictness: lock-out.* A new file with a field that an older program does not know stops that program. If the mark
has risen, the old file cannot come back (item 6). The only way out is a newer signed file or a newer program. So programs are updated
before the file is.

**The fields.** T27c has two: `version`, and `install_id` by the ruling on item 2. O-40 says to freeze no field list before the
redesigns merge, so the rest stays open, with the "unsafe" settings (B0.6) and how the schema makes them "unrepresentable" (A16).
The drafter reads one file for the install, as ADR-014 does. Cost: whoever takes the edge can read the vault's settings. So the
file never holds a secret (*new*).

### 2. The bytes that are signed

*Not reviewed by a cryptographer.* The spec says nothing. O-01 (the byte order of `LP`) and O-02 are open.

| Option | Cost |
|---|---|
| **A. The label, then the TOML bytes as one field:** `label ‖ LP(TOML bytes)` | The rule of ADR-003 point 2 and SCR-007, Changes 1 and 2, all *proposed*. The bytes must be kept as they are: a changed line ending breaks the signature |
| **B. The TOML bytes alone** | The same key also signs an unlock (B5.7), and new accounts and moved addresses if E-13 is followed. Nothing tells them apart (AF-14) |
| **C. The fields, encoded again** | Two encoders must agree for ever, and the file is parsed before it is checked |

***Ruled:* A,** with these points fixed:

- *`LP` is the length as an unsigned 64-bit big-endian number,* 8 bytes, then the bytes. The order is load-bearing. With it, the byte
  after the label is always zero, and no label contains a zero byte, so a label with its field can never be read as a longer label.
  With little-endian that byte could be a printable character, and a later label that starts with this one could collide.
- *Plain Ed25519* (RFC 8032): not prehashed, and with no context.
- *`install_id` is inside the signed bytes.* The drafter puts it in the TOML as a field, so the value stands in one place. `load()` gets the
  expected value from its caller and refuses another. Without this, a file of one install passes on another install with the same
  owner key.

*Open.* The spec gives no form for this `install_id`. B5.5 and B5.8 use the name for the id that the relay hands out, and no text says that it
is the same one. T27c treats it as a string that is not empty and compares it byte for byte (*new*). Where a host keeps the
expected value is open too (item 5). ADR-014 also wants each signature to name the roster: that waits with the roster.

### 3. The scheme and the label

*Not reviewed by a cryptographer.* The scheme is fixed: Ed25519 (B5.9). O-29 asks whether P-256 suits owner devices better, and
recommends Ed25519 for the pilot.

*Strictness, ruled.* The check is the strict one of `ed25519-dalek` (`verify_strict` in 3.0.0). A public key of small order is refused
when it is read.

*The name.* The spec has none. `inkfoldmail/v1/sig/config` is *proposed* in ADR-003 and ADR-014 and listed as L-38 in
`spec/crypto.md`. This request proposes that name and no other.

*The unlock.* B5.7 has the same key sign `inkfoldmail-admin unlock`, and no source gives that a label. Today nothing
separates the two. The unlock needs a label of its own before both exist: no card that signs or checks an unlock is released
before that. This request does not invent the name.

*No signing.* `inkfold-config` has no signing function and holds no private key.

*Where the label lives in code.* `inkfold-config` cannot take it from `inkfold-crypto`. B4 does not allow it, and
`xtask/layers.txt` says "never vault-core inkfold-crypto" and "never vault-auth inkfold-crypto", through any chain. If the
configuration crate linked the crypto crate, no vault program could link the configuration crate.

| Option | Cost |
|---|---|
| **A. A constant in `inkfold-config`, listed in B6.2** | The registry is then not the only place. `inkfold-authsvc` already does this with `inkfoldmail/opaque/v1` |
| **B. Move the unwrap code to a client-only crate and lift the ban** (O-37 a, which `spec/crypto.md` recommends) | A new crate, a change to B4 and its own request. The configuration crate then brings HPKE and the rest into every process |
| **C. A small crate for labels and signature checks** (O-37 b) | A new crate and a change to B4. One place, and small enough for every process |

**Recommendation: A now.** O-37 is settled on its own and may move the constant later without changing a byte. *Judgment*,
medium confidence. What would change it: O-37 is answered first with C.

### 4. Where the signature is kept

*Not reviewed by a cryptographer.*

| Option | Cost |
|---|---|
| **A. One file: the 64 signature bytes, then the TOML bytes** | The file is not plain text: an operator or an editor must skip 64 bytes |
| **B. Two files side by side** | No single step replaces two files. A crash between them, or a process that starts between them, finds a pair that does not fit and exits |
| **C. Inside the TOML** | The signature must be cut out before the check, by a parser on unchecked bytes |

***Ruled:* A.** Everything after byte 64 is the TOML. Nothing is parsed before the check. The file is replaced in one step:
write a temporary file in the same directory, sync it, rename it over the old one, and sync the directory.

There is exactly one signature. More than one needs a count, an order and a rule against counting a key twice. That is a later
card, if the CEO wants thresholds above 1.

### 5. Which key a host trusts, and how it gets there

*The CEO's alone,* for where the key is made and kept and for how it reaches a real host. The spec gives no way at all.

| Option | Cost |
|---|---|
| **A. A file with the owner's public key,** placed by root when the host is set up | Small. One key: a second owner key does not fit, and replacing the key means setting the host up again |
| **B. The owner roster** of ADR-014 points 2 to 6 (*proposed*) | Replacement, removal and recovery are designed. It waits for the CEO on WB-09, WA-10 in part, thresholds and X-70, and for the cryptographer |
| **C. Trust the key that signed the first file** | Nothing to place. Whoever places the first file owns the host, and nobody notices |

In A and B root on a new host is believed about the first key. Root there can already run other software.

**Recommendation: B for a real install; A only for test hosts, with disposable keys.** *Judgment*, medium confidence. T27c gets the key
from its caller, so it can be built before this is answered. What would change it: the CEO wants the first real install before the
roster exists.

*Ruled* for A:

- The key file is 32 raw bytes: the public key and nothing else. Any other length is an error.
- The key file, the configuration and the mark are not writable by any service user. Otherwise a taken process could change the signer or
  lower the mark.
- A host that is not blank refuses to be provisioned (also ADR-014 point 5). *Blank* means no key file, no configuration and no mark
  (*new*; ADR-014 says only "no configuration").
  Replacing the key needs a wipe, which also destroys the host's own keys.

No key ever comes from the configuration it checks, from the vault or over EVP. The same holds for the expected `install_id` (*new*): root
gives it when a blank host is provisioned, and the host keeps it beside the key file, under the same protection. The key file cannot hold it,
since that is 32 bytes exactly. The form of that fourth file is open.

### 6. The rule for versions

The spec says "increasing" and no more. A signature alone does not stop an old file from being put back.

| Option | Cost |
|---|---|
| **A. No memory:** any correctly signed file starts | An old file, with an old key or an old setting, starts again |
| **B. One mark for each host,** written by the command that places a file and read by every process | One more file. A copy of the whole disk put back brings the old mark with it |
| **C. A mark for each process** | B3.1 gives most processes nothing they may write, so B3.1 changes for each |

***Ruled:* B.** The mark is the version and the SHA-256 of the whole file, the 64 signature bytes included.

*Its bytes:* 40 exactly. The version as an unsigned 64-bit big-endian number, 8 bytes, then the 32 bytes of the hash. `version` is 1 to
2^63 − 1. `load()` enforces that range itself: the reader accepts every unsigned 64-bit value (G3 check).

| The file, against the mark | At a start |
|---|---|
| Lower version | Refused |
| Equal version, same hash | Accepted. A restart must work |
| Equal version, another hash | Refused. Two signed files can carry one version, and a number alone cannot tell them apart |
| Higher version | Accepted. The mark does not move |
| No mark, or a mark of another length or with a version out of range | An error. Never read as a first start |

*Who raises it.* Only the placing command. It writes the file first and the mark second, so a crash between the two leaves a host that
starts. Until the command is run again, the versions between the old mark and the file could still come back, so `doctor`
reports FAIL when the file is above the mark.

*Who else writes it.* Provisioning a blank host writes the first mark. It needs no way around the check (*new*): root gives the expected
version, the command makes a mark from that version and the hash of the file, and calls the same `load()`. Another version in the file is then an error. No command lowers one. A lost mark is repaired
only by a wipe and a new set-up. Cost: on an edge that means new keys.

*Where it lies.* Outside every database and every backup that a command puts back. `inkfoldmail-admin rollback` restores a snapshot (B5.5),
and a mark in `system.db` would go back with it. Design B keeps the vault's configuration facts there.

*Difference from the records.* ADR-003 takes the hash of a signed object without its signatures, so that "Signing again does not
change it". Here the signature counts. The same text signed by another key is then another file, and is refused at an equal version. That is
the safe side.

*What waits.* The comparison with a mark that is handed in belongs to T27c. The command that writes it waits for WB-09, because it changes
a host's state (INV-4). Also open: the largest step upwards (ADR-014 proposes 1,000; without one, a file at the top of the
range can never be replaced), and the volume. Images have a "read-only root filesystem" (B1.3), and B3.1 names no place for these files.

*What this does not solve.* A copy of the whole disk brings the old mark back: a residual risk for the CEO to accept. And a newer
file that never arrives: R-17, the configuration "has a version but no expiry".

### 7. When the check fails

| Option | Cost |
|---|---|
| **A. The process exits with a failure code** before it opens a socket, a key or a database | One bad file stops the host. Senders keep trying: "about 5 days" (B3.3) |
| **B. It goes on with the last good file** | The operator believes the new settings are in force, and INV-8's "prevents start-up" is no longer true |
| **C. It starts with less, for example with no listener** | Each process needs a second mode |

**Recommendation: A, the same for every process.** *Judgment*, high confidence: it is INV-8 as written. What would change it:
nothing short of a change to INV-8.

Rules (*new*):

- **The error type carries no bytes of the file, of the reader's message, or of a path** (INV-7). The process prints one constant
  line that names the kind of failure. `inkfoldmail doctor` explains the rest.
- A process reads the configuration once, at its start. A change takes effect by a restart.
- The placing command runs the same check first and leaves the old file in place if the new one fails. It checks with its own
  program version, so an older service may still refuse the file.
- Processes of one host may run under two versions for a short time. Each was at or above the mark when it started.

### 8. Which programs "every process" covers

| Option | Cost |
|---|---|
| **A. All 11 binaries** | `init` cannot run, because it runs before any configuration exists |
| **B. The 8 processes of B3.1** | `inkfoldmail-admin` can act on a host with a bad configuration |
| **C. B, and `inkfoldmail-admin`, except for a closed list of commands** | A list to keep |

**Recommendation: C.** *Judgment*, medium confidence. What would change it: the CEO reads INV-8 as covering every command.

**The exempt commands. The list is closed.** The spec has no name for four of them and does not
say which program they belong to. This request leaves both open. The four wait for WB-09.

| Command | Why it cannot call `load()` first | What it may change |
|---|---|---|
| `inkfoldmail init` | No configuration exists | Runs only on a blank host |
| `inkfoldmail doctor` | It reports a bad configuration as a FAIL | Nothing |
| Provision a host (no name yet) | No configuration exists | Runs only on a blank host. Writes the key file, the configuration and the first mark |
| Place a configuration (no name yet) | The file in place may be the bad one | Checks the *new* file with `load()`. Raises the mark, never lowers it. Never writes the key file |
| Restore a vault from a backup (no name yet) | A restored vault starts blank (ADR-014, *proposed*) | Writes no key file, configuration or mark |
| Wipe a host (no name yet) | It must work when everything else is broken | Removes the key file, the configuration, the mark and the host's own keys |

Every other command of `inkfoldmail-admin` calls `load()` first. Of those the spec names, that is `rollback`, `fsck`, `unlock` and
`support-bundle`. `recover --account` runs "on an owner device" (B5.10), which is no host, and organisation recovery is not in V1.
A test walks every command and fails if one neither calls `load()` nor is in the table.

*The relay.* `inkfold-relay` has settings of its own. They are out of scope here: it serves many installs and has no owner whose key it could
trust. INV-8 makes no exception in its words, so the text of B3.2 must say this.

### 9. `edge-gate`

**Not decided here.** `edge-gate`'s `main` keeps refusing to start (card T39). Public mode is
opt-in by the spec's default (B12, H6; the CEO has not confirmed it), so nothing else waits for this.

`edge-gate` may link only `rustix` and `tokio`, so it cannot link `inkfold-config`, and B3.1 gives it no file. A common parent for all processes does not
fit: "Each process runs under its own UID" (B3.1), and images are "non-root" with "`cap_drop: ALL`" (B1.3).

| Option | Cost |
|---|---|
| **A. A launcher in the gate's unit** checks the file, then replaces itself with `edge-gate` and hands over the settings as arguments | One more program. The gate cannot tell who started it, so INV-8 holds for the unit and not for the bare binary |
| **B. Let `edge-gate` link `inkfold-config`** | Rule 2 of B4 changes. The signature check and a TOML reader enter the process that faces the Internet, and run once before any socket is open. INV-13 stays true. INV-8 holds as written |
| **C. Another process checks and passes the settings over a socket** | The gate trusts a local socket and needs a small protocol |

*What is open.* Option A rests on a reading of INV-8 that nobody has accepted. Card T39, open point 6, says of settings as arguments:
"Alternative B breaks INV-8 as written." INV-8 is enforced by "`inkfold-config::load()` returns `Err`", and under A the gate never calls it. The
check of this draft leans to B, with low to medium confidence. The CEO decides, with the first real `main` of the gate.

*The other processes* check for themselves, as B3.2 says. Each binary's card asks for its line in `xtask/layers.txt`. Each process reads the
key file, the expected `install_id`, the configuration and the mark before it applies its Landlock view, so the view does not grow. That reading of B3.1 is *new*.

### 10. The first start

INV-8 lets nothing start without a configuration. Under ADR-014 the configuration lists keys that only `edge-keyd` can
make. VA-05 found that the first answer (ruling X-23) could not finish: the second file had no way to reach the edge.

| Option | Cost |
|---|---|
| **A. Two configurations:** the first lists no edge keys, and the edge makes and shows its keys under it; the second lists them (design B, *proposed*) | INV-8 holds as written. Two visits to the edge, and WB-09 must be a yes |
| **B. A command that makes the keys and ends,** run before any configuration | One configuration. The key daemon's work is done outside the daemon, and INV-2 says that the edge's keys "live only in `edge-keyd`" |
| **C. An unsigned first start** | Breaks INV-8 |

**Recommendation: A.** *Judgment*, medium confidence. What would change it: a "no" to WB-09, or a set-up test in which people fail at the
second visit. The choice can wait.

One rule cannot wait (*new*): **`load()` has no mode for a first start.** There is no flag, default key or absent mark with which it returns
a configuration.

## Rules for card T27c

`load(file, key, install_id, mark) -> Result<Verified, Error>`. It is pure: no file access, clock, network or log. `file` is the whole file, `key`
the bytes of the key file, `install_id` the expected value, `mark` the bytes of the mark. Every test key is disposable. In every test of
rules 9 to 12 the file is correctly signed.

1. **Size.** The file is 65 to 65,536 bytes: 64 of signature and at least one of TOML. Otherwise an error, before anything else.
   *Test:* 0, 64, 65, 65,536 and 65,537 bytes.
2. **One signature.** It is the first 64 bytes. Everything after them is the TOML. *Test:* the split is pinned at bytes 63, 64 and 65; a file
   with two signatures in front is refused.
3. **The key** is exactly 32 bytes, a valid public key and not of small order. *Test:* 0, 31, 33 and 64 bytes; a known small-order key.
4. **Signed bytes** are the ASCII of `inkfoldmail/v1/sig/config`, the 8-byte big-endian length of the TOML, and the TOML. One
   function builds them. *Test:* a known answer made by a second program; the label pinned byte for byte.
5. **Plain Ed25519, strict check,** no prehash and no context. *Test:* a good file passes; a signature made by a second program passes.
6. **Refused:** another key; one bit changed in the signature, the TOML or the key; one byte cut from the end; one byte added; a signature
   over the TOML with no label; with another label; with a little-endian length. *Test:* one each, with `inv_8` in the name.
7. **The signature comes before the reader.** *Test:* invalid TOML with a bad signature gives the signature error.
8. **One buffer** is verified and parsed. `load()` takes bytes and never a path. *Test:* by the signature of the function.
9. **The schema is strict.** The fields are `version` and `install_id`. An unknown key, a missing field, a wrong type, a duplicate key,
   invalid UTF-8 and another `install_id` are each an error. No map, `flatten` or raw value; `deny_unknown_fields` on every struct. *Test:*
   one for each case; and one that pins that an array is taken for a struct and its surplus dropped. T27c's own schema has no inner table,
   so that test uses a struct in test code.
10. **No crash on deep nesting.** *Test:* the signed file of 80 inline tables, each under a key of 80 parts, gives an error on the stack
    that `load()` really has, on the musl targets too. A dev build needs more than 4,606 KiB. The card names that stack. A signed file of `[` at the size limit gives an error.
11. **`version`** is 1 to 2^63 − 1. *Test:* 0, −1, 2^63, `1.0` and `"1"` are errors; both ends of the range pass.
12. **The mark** is 40 bytes: the version, 8 bytes big-endian, then the SHA-256 of the whole file. Lower version: error. Equal version, another
    hash: error. Equal version, same hash: accepted. Higher version: accepted. *Test:* the four cases; two signed files of one version;
    marks of 0, 39 and 41 bytes; a mark with version 0.
13. **No first-start mode.** No flag, no default key, no optional mark. Provisioning calls the same function (item 6). *Test:* by the signature of the function.
14. **Only `load()` makes a `Verified`.** It gives typed fields and never the raw table. *Test:* a compile-fail or visibility test.
15. **The error is an enum of kinds.** It carries no bytes of the file, no text of the reader and no path. Nor does any `Debug` or `Display` of the crate.
    *Test:* a planted marker, as a value and as a key, is absent from every output.
16. **The crate cannot sign.** Test keys come from fixed seeds in test code. *Test:* a search in CI finds no signing key outside tests.
17. **The parse step is private.** The target `config_toml` reaches it only under the feature `fuzzing` of B4, which no binary turns on. *Test:*
    a check in CI. The fuzzer feeds unsigned bytes, so it can reach the file of rule 10 and needs the same stack.
18. **No panic on any input.** *Test:* proptest over arbitrary bytes for all four inputs.

*Lines the card needs.* B4 and `xtask/layers.txt` for `inkfold-config`: `toml`, `serde` and `sha2` beside `ed25519-dalek`. For `sha2` the drafter
recommends the 0.11 line (*judgment*); `Cargo.lock` holds 0.10.9 and 0.11.3. `proptest`, for rule 18, needs a line in `xtask/layers.txt` as a dev-dependency. The fuzz list on `main` holds 8 targets. With a ninth, its
600 seconds no longer divide evenly, and a test there wants them to: the CTO decides.

## Proposed text

The parts for items 2 to 4 and the hash of item 6 hold only after the cryptographer's review.

**B5.9, "Configuration", added after the first sentence:**

> The file is the 64 bytes of the signature, then the TOML, at most 65,536 bytes in all. The signature is plain Ed25519 over
> `inkfoldmail/v1/sig/config`, the length of the TOML as 8 bytes big-endian, and the TOML. A verifier checks the size, then the
> signature, and only then parses. The file names its install, and a file of another install is refused. An unknown field is an error. Each host keeps a mark: the version and the SHA-256 of
> the last file placed. A lower version is refused, and so is an equal version with another hash. A missing mark is an error. The file holds
> no secret.

ADR-014 proposes another text for the first sentence of B5.9 (owner keys "of the roster in force"). This text leaves that
sentence alone.

**B3.2, item 1, becomes:**

> 1. Every process of B3.1 verifies the signed configuration before it opens a socket, a key or a database, and exits with a
>    failure code if the check fails. So does every command of `inkfoldmail-admin`, except these: provision a blank host, place a configuration,
>    restore a vault, wipe a host. `inkfoldmail init` runs only on a blank host, and `inkfoldmail doctor` changes nothing: both run without a
>    valid configuration. A host that is not blank refuses to be provisioned. `inkfold-relay` has settings of its own, which this rule and INV-8 do not cover.

How `edge-gate` meets this sentence is open (item 9). Until then it does not start.

ADR-014 proposes to keep the sentence of B3.2 and to add what a host does when it is blank or when its keys are not listed.
The two texts do not conflict, and that addition is not taken over here.

**The clauses on provisioning, placing, restoring and wiping hold only on a "yes" to WB-09.** Accepting this request does not answer WB-09. Until
the CEO does, none of these commands is built, and T27c needs none of them. Which program they belong to is open:
no source says that it is `inkfoldmail-admin`.

**B3.1, one line under the table:**

> The configuration, the owner's public key, the expected install and the version mark are read before the filesystem view is applied. No service user can write them.

**B4:** the row of `inkfold-config` becomes `ed25519-dalek`, `toml`, `serde`, `sha2`. Layering rule 2 stays as it is.

**B6.2:** the list gains `inkfoldmail/v1/sig/config`.

**B6.9:** the list gains "the configuration's signature: its bytes, label and trusted key, and the hash in the version mark".

## What is the CEO's alone

- On which device the owner key is made and kept (H21), and where its recovery sheet lies. Gate G5.
- Every live signing key, and the choice to put a real one on any host. Until then only disposable keys.
- Whether a file that an owner signed may change a host (WB-09).
- Whether V1 has thresholds above 1, and what the owners' list may do (WA-10).
- How a trusted key reaches a real host (item 5).
- Accepting this request, and with it the reading of INV-8 in item 8. The reading for `edge-gate` (item 9) is a separate question.
- Accepting that a copy of the whole disk brings an old mark back (item 6).

## What needs the cryptographer

- Item 2, with O-01 and O-02: the bytes, the big-endian length, and `install_id` as a field of the TOML and not a signed field beside it.
- Item 3, with O-29: the label, the key type, and the strict check.
- Item 4: the signature in front of the signed bytes, in one file.
- Item 6: the SHA-256 of the whole file as the tie-break, and whether the mark itself needs protection.
- One owner key under several labels, and a label for the unlock of B5.7, in SCR-009.

B6.9 does not list the configuration's signature among the parts it makes the cryptographer review. ADR-003 and ADR-014 send it there.
The drafter recommends adding it (*judgment*, high confidence).

## Contradictions found

1. B5.9 calls the key "hardware-backed" and gives it "a printed recovery sheet". A key that can be printed is not held by
   hardware (R-04). ADR-000, H21, recommends a spare computer for the pilot, which is not hardware-backed either.
2. B5.12 has `init` make "keys and signed configuration". The CEO decided that the owner key is made on a dedicated device.
3. B5.9 speaks of one key, "the owners' config-signing key". B5.7 speaks of "an owner's config-signing key".
4. B3.2 says "every process". B4 keeps `edge-gate` from any crate that could check, and B3.1 gives no process the file.
5. B6.2 allows one registry of labels, in `inkfold-crypto`. B4 keeps `inkfold-config` from it, and the layer rules would
   keep both vault programs from `inkfold-config` if it were allowed.
6. B5.7 has the owner key unlock `ServerSetup` on the vault. Under the CEO's decision that key is not there. This
   request does not settle it (O-33).
7. B10.1 asks for `thiserror`. The B4 row of `inkfold-config` does not allow it.
8. Between proposals: ruling X-23 says that the first setup works and INV-8 holds, and VA-05 shows that it cannot finish. AF-15 asks for a
   `Config` frame from vault to edge, and ADR-014 point 6 removes it.
9. SCR-007 says "The signature labels wait for the records (O-40)". This request adds one to B6.2 now.
10. ADR-014 recommends a second owner key on a second device. A key file of 32 bytes holds one. This is one more reason why option A of
    item 5 is for test hosts.
11. INV-5 wants every parser bounded in items too. By the ruling there is no number for keys: the size bounds them, and the
    schema refuses the unknown ones.

## The smallest set of decisions for card T27c

1. The CEO accepts this request, or at least items 1 to 4, item 6 as far as the comparison, and the rule of item 10.
2. **A question for the CEO:** may T27c be built before the cryptographer's review, with disposable keys only? B6.9 asks for the review
   "before production use", but `scr/README.md` says that a change to cryptography "also needs the human review of B6.9". The two
   can be read differently. If the review changes an answer, rules 4 to 6 and 12 change with their tests.
3. The CTO completes G3 for `toml`: `cargo vet`, the owners, and the guard on features.
4. The CTO settles the seconds of the fuzz gate and the stack of rule 10.

**What T27c alone does not give.** No program gets a real `main` from it. Each also needs its own fields, a place on the host for the key
file, the configuration, the mark and the expected `install_id`, and an answer to items 5, 7 and 8. `edge-gate` needs item 9 too.

**What can wait:** the full list of fields; the roster, thresholds and the largest step of a version; the commands that provision and place files
and write the mark (WB-09); the two configurations of item 10; the owner's device (H21); the unlock's label, until a card needs it; an expiry (R-17); O-37.

## What was not checked

- The statements about `toml` come from the G3 check. The drafter did not repeat them. Its open parts: `cargo vet`, the owners of the
  crates, `winnow`'s `unsafe`, stack use on musl, fuzzing, and a guard on features.
- No code was written or run. The strict check of `ed25519-dalek` was seen in its source by the reviewer and not exercised.
- Whether a rename is atomic, and a directory sync works, on every platform of B5.12.
- How file ownership works in the images, and how a non-root gate with no capabilities binds port 443.
- The cards on other branches, beyond T27b and parts of T12 and T13.
- `spec/crypto.md`, SCR-007, ADR-014 and design B were read in the parts on the configuration, the roster and the first setup, not whole.
- The check was one reader's, and it read the draft before these changes. Nobody has checked this version.
