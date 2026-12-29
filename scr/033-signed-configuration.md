# SCR-033: The signed configuration: bytes, signature, trusted key and version rule

- Status: draft by an agent for the CTO, 2026-12-28; not submitted
- Date: 2026-12-28
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, B3.2, B4 (the row of `inkfold-config`, and a place for the launcher), B5.9 "Configuration",
  B6.2, B6.9
- Protected parts touched: the cryptographic design (B0.9: B6.1 to B6.8), by the label and the signed bytes. The words of INV-8
  do not change, but items 8 and 9 are two readings of what it covers. INV-8 is absolute, so both are the CEO's to accept
- Human review needed: CEO, and the human cryptographer of B6.9 for items 2, 3 and 4
- Sources: draft card T27b, open points 4, 5 and 11 to 15 (branch `33-card-t27b`); card T39, open point 6; `spec/crypto.md`
  O-01, O-02, O-29, O-37, O-40; findings AF-14, AF-15, R-04, R-17, VA-05; ADR-003, ADR-014 and SCR-007 (all proposals)

## Summary

INV-8 stops every program that has no valid signed configuration, and no program can check one yet: the spec does not
say which bytes are signed, where the signature is, which key counts, or what an older version means. This request
lists what is missing, gives options for each, and recommends one. It decides nothing.

It asks for a small first step: a function that checks a file against keys and a version that its caller hands in.
How owner keys reach a host stays with the CEO's open questions.

**Marks.** *Spec* is quoted from `spec/SPEC.md`. *CEO* is a decision in the log. *Proposed* is a record, ruling or draft
request that nobody has accepted: quoting it here does not accept it. *New* is the drafter's own proposal. *Judgment*
marks a recommendation. *Recalled* marks a statement from memory that was not checked.

**Place among the requests.** `scr/README.md` gives B5.9 to B5.13 to SCR-009, B3 to SCR-002, the invariants to SCR-001 and
the labels to SCR-007, and says that no two requests rewrite the same paragraph. ADR-014 also proposes texts for FR-11,
B3.2, B5.7, B5.9 and B5.12. If the CEO accepts this request, SCR-009 and SCR-002 must take its sentences over and not
write them again. The owner key, the roster and `init` stay in SCR-009.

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

### 1. File format, reader and fields

B5.9 says TOML. Appendix B names no TOML crate, and `Cargo.lock` holds none. The lock file has `serde` 1.0.230 and
`serde_json` 1.0.157, and B4 allows neither to `inkfold-config`.

| Option | Cost |
|---|---|
| **A. TOML, read by a crate** | One new crate and what it brings. The B4 row changes. Candidates, *recalled*: `toml`, `toml_edit`, `basic-toml` |
| **B. Strict JSON, read by `serde_json`** | No new crate. Changes B5.9 and the fuzz target `config_toml` in B10.2, which B0.9 protects. No comments in the file, so it is harder for an operator to read |
| **C. A hand-written reader for a small part of TOML** | No crate. Goes against B9: "reuse audited crates; hand-write only the SMTP framer", which B0.9 protects |

**Recommendation: A.** *Judgment*, high confidence that it should be a crate, and no view on which one. The CTO checks the
crate at gate G3: age, owner, licences, its whole tree, and its limit on nesting. What would change it: no candidate
passes G3. Then B.

Three rules go with it (*new*):

- The size is checked before anything else, and the signature before the TOML is read. INV-5 wants a `Budget` "charged on
  every growth", and a foreign crate does not charge ours. The size limit is therefore the first bound. Its number is open.
- An unknown field, a missing field or a wrong type is an error. Cost: an older program refuses a file made for a newer one,
  so programs are updated before the file is.
- `load()` never passes on the reader's own error text, which can quote the file (*recalled*). It gives the kind of error.

**The fields stay open.** The spec names only `version`. O-40 says to freeze no field list for the configuration before the
redesigns merge. Records name others (`install_id`, each host's keys, `spool.max_bytes`): all *proposed*. Also open: which
settings are "unsafe" (B0.6) and how the schema makes them "unrepresentable" (A16), and whether one file serves both hosts. The drafter reads one file for the install, as
ADR-014 does. Cost: whoever takes the edge can read the vault's settings. So the file must never hold a secret (*new*).

### 2. The bytes that are signed

*Needs the cryptographer.* The spec says nothing. O-02 blocks this item, and O-01 (the byte order of `LP`) with it.

| Option | Cost |
|---|---|
| **A. The label, then the file's bytes as one field:** `label ‖ LP(bytes of the file)` | The rule of ADR-003 point 2 and SCR-007, Change 2, both *proposed*. The file must be kept byte for byte: a changed line ending breaks it |
| **B. The file's bytes alone** | Nothing to encode. The same key also signs an unlock (B5.7), and new accounts and moved addresses if E-13 is followed. Nothing tells them apart (AF-14) |
| **C. The fields, encoded again** | Survives a change of layout. Two encoders must agree for ever, and the file is parsed before it is checked |

**Recommendation: A.** The verifier checks the bytes it received, then reads the fields from those same bytes. *Judgment*,
medium confidence. What would change it: the cryptographer's answer, or another answer to O-02.

*For the cryptographer.* ADR-003 wants `install_id` as a signed field of every signature. In option A it can stand inside
the TOML, where the signature covers it, or beside the file as a second field. The drafter leans to the first, because one
value then stands in one place. Without it in either place, a file of one install would pass on another install of the same
owner. The same question holds for the roster that ADR-014 wants each signature to name.

### 3. The scheme and the label

*Needs the cryptographer.* The scheme is fixed: Ed25519 (B5.9). O-29 asks whether P-256 suits owner devices better and
recommends Ed25519 for the pilot. How strict the check is about unusual keys and signatures is not stated anywhere.

*The name.* The spec has none. `inkfoldmail/v1/sig/config` is *proposed* in ADR-003 and ADR-014 and listed as L-38 in
`spec/crypto.md`. This request proposes that name and no other. The unlock of B5.7 has no label in any source.
It needs its own before any code signs one. This request does not invent it.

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

| Option | Cost |
|---|---|
| **A. A second file beside the TOML,** holding only the raw signature or signatures | Two files must change together, or a crash between them stops the next start |
| **B. Inside the TOML** | The verifier must cut the signature out before it checks. That is a parser on unchecked bytes, and the rule for the cut can be read in two ways |
| **C. One container file** with the TOML and its signatures | One file, replaced in one step. A new format with its own small parser, and an operator needs a tool to read it |

**Recommendation: A.** The end of the file is the end of the signed bytes, so nothing is parsed before the check. An Ed25519
signature has a fixed length, so the second file needs no format. The placing command writes both under new names, syncs
them and switches in one step. *Judgment*, medium confidence. What would change it: the hand-over file of ADR-014 point 6
is accepted with a format that a host can keep as it is.

How many signatures there may be depends on the threshold, which ADR-014 leaves to the CEO. With one, the second file holds
one signature. The encoding goes to the cryptographer with item 2.

### 5. Which key a host trusts, and how it gets there

*The CEO's alone,* for where the key is made and kept and for how it reaches a real host. The spec gives no way at all.

| Option | Cost |
|---|---|
| **A. A file with the owners' public keys,** placed by root when the host is set up | Small. Nothing says how a key is replaced or removed |
| **B. The owner roster** of ADR-014 points 2 to 6 (*proposed*) | Replacement, removal and recovery are designed. It waits for the CEO on WB-09, WA-10 in part, thresholds and X-70, and for the cryptographer |
| **C. Trust the key that signed the first file** | Nothing to place. Whoever places the first file owns the host, and nobody notices |

In A and B root on a new host is believed about the first key. Root there can already run other software.

**Recommendation: B for a real install; A only for test hosts, with disposable keys.** *Judgment*, medium confidence. The
check itself is the same for both: it gets a set of public keys, and how many of them must have signed, from its caller. So it can
be built before this is answered. What would change it: the CEO wants the first real install before the roster exists. Then
A needs its own rule for a lost key.

No key ever comes from the configuration it checks, from the vault or over EVP.

### 6. The rule for versions

The spec says "increasing" and no more. A signature alone does not stop an old file from being put back.

| Option | Cost |
|---|---|
| **A. No memory:** any correctly signed file starts | Nothing to store. An old file, with an old key or an old setting, starts again |
| **B. One mark for each host:** the highest version accepted, written by the command that places a file, read by every process | One more file. A copy of the whole disk put back brings the old mark with it |
| **C. A mark for each process** | No shared file. B3.1 gives most processes nothing they may write, so B3.1 changes for each |

**Recommendation: B,** with these rules (*new* where no record is named). *Judgment*, medium confidence:

- *Lower than the mark:* refused. Also ADR-014 point 3.
- *Equal to the mark:* accepted at a start. A restart must work.
- *Higher than the mark:* accepted at a start. The command writes the file first and the mark second, so a crash between the two
  leaves a host that starts.
- *Equal, with other bytes:* the command refuses it, by comparing with the file in place. ADR-014 has the same rule with a
  hash. A comparison of bytes needs no `sha2`, which B4 does not allow this crate.
- *No mark, or a mark that cannot be read:* refused. Only setting up a new host makes the first one.

*Two halves.* The comparison with a mark that is handed in belongs to T27c. Who writes the mark waits for WB-09, because the
placing command changes a host's state (INV-4).

What would change it: a record that gives the host a signed store for such facts, as ADR-014 has with its pin store.

*Open.* The integer's width: the drafter proposes the positive range of a TOML integer, 64 bits with a sign (*recalled*).
The largest step upwards: ADR-014 proposes 1,000. It limits what a stolen key can do, and can wait with the
roster.

Also open: where the files lie. Images have a "read-only root filesystem" (B1.3), so the file, the signatures, the trusted keys and
the mark need a volume, and B3.1 names none.

*What this does not solve.* A newer file that never arrives. R-17: the configuration "has a version but no expiry", so
whoever carries it can hold it back.

### 7. When the check fails

| Option | Cost |
|---|---|
| **A. The process exits with a failure code** before it opens a socket, a key or a database | One bad file stops the host. Senders keep trying: "about 5 days" (B3.3) |
| **B. It goes on with the last good file** | The host keeps running. The operator believes the new settings are in force, and INV-8's "prevents start-up" is no longer true |
| **C. It starts with less, for example with no listener** | Someone can ask it what is wrong. Each process needs a second mode |

**Recommendation: A, the same for every process.** *Judgment*, high confidence: it is INV-8 as written. It prints one constant
line that names the kind of failure, and no content of the file (INV-7). `inkfoldmail doctor` explains the rest. What
would change it: nothing short of a change to INV-8.

Two rules go with it (*new*):

- A process reads the configuration once, at its start. A change takes effect by a restart. Cost: a short pause for each
  change. Nothing re-reads a file in a running process.
- The placing command runs the same check first, and leaves the old file in place if the new one fails.

*Open.* Processes of one host restarted at different moments run under two versions for a short time. B3.2's order does
not say whether that is allowed.

### 8. Which programs "every process" covers

| Option | Cost |
|---|---|
| **A. All 11 binaries** | `init` cannot run, because it runs before any configuration exists. `inkfold-relay` serves many installs and has no owner whose key it could trust |
| **B. The 8 processes of B3.1** | `inkfoldmail-admin` can act on a host with a bad configuration unless its own card forbids it |
| **C. B, and `inkfoldmail-admin` for every command except those that set up or repair a host** | A list of exceptions to keep |

**Recommendation: C.** `doctor` runs without a valid configuration and reports a bad one as a FAIL, since that is its job.
`init` runs without one and ends. The relay has settings of its own, outside INV-8. *Judgment*, medium confidence: design B
reads INV-8 the same way for `init`, as "a command that ends, not a service". What would change it: the CEO reads INV-8 as
covering every binary.

### 9. `edge-gate` and the other minimal processes

`edge-gate` may link only `rustix` and `tokio`, so it cannot link `inkfold-config`. It has no file in its view (B3.1:
"none").

A common parent for all processes does not fit. "Each process runs under its own UID" (B3.1), images are "non-root" with
"`cap_drop: ALL`" (B1.3), and B10.5 deploys by compose files and systemd units. Such a parent would need the
right to change users, and it would stay in memory above every process. What is left is a small program inside the gate's own
unit, under the gate's own UID.

| Option | Cost |
|---|---|
| **A. A launcher in the gate's unit.** It checks the file, then replaces itself with `edge-gate` and hands over the few settings as arguments | One more program, or one more command of an existing one. The gate cannot tell who started it: INV-8 then holds for the unit and not for the bare binary, so whoever starts it by hand goes around the check. The arguments must hold no secret, since others on the host may see them |
| **B. Let `edge-gate` link `inkfold-config`** | Rule 2 of B4 changes. The signature code and a TOML reader enter the process that faces the Internet. INV-13 stays true, because no TLS library comes in. INV-8 holds for the binary itself |
| **C. Another process, such as `edge-public`, checks and passes the settings over a socket** | No new program. The gate trusts a local socket, starts only after the other process, and needs a small protocol of its own |

**Recommendation: A.** *Judgment*, medium to low confidence. It keeps the rule that makes the gate easy to audit, and the gate
runs only in public mode, which is off by default (H6). The unit files must start the launcher and never the
gate, and a test checks that. What would change it: the CEO wants INV-8 to hold for every binary by itself. Then B.
Until this is answered, card T39's `main` keeps refusing to start.

*The other processes* check for themselves, as B3.2 says. `edge-keyd` is "minimal" in B3.1, but B4 has no rule against the
crate there. Each binary's card asks for its line in `xtask/layers.txt`. Each process reads the file, the signature, the
trusted keys and the mark before it applies its Landlock view, so the view does not grow. That reading of B3.1 is *new*.

### 10. The first start

INV-8 lets nothing start without a configuration. Under ADR-014 the configuration lists keys that only `edge-keyd` can
make. VA-05 found that the first answer (ruling X-23) could not finish: the second file had no way to reach the edge.

| Option | Cost |
|---|---|
| **A. Two configurations:** the first lists no edge keys, and the edge makes and shows its keys under it; the second lists them (design B, *proposed*) | INV-8 holds as written. Two visits to the edge, and WB-09 must be a yes |
| **B. A command that makes the keys and ends,** run before any configuration, as design B has it for the vault | One configuration and fewer steps. The key daemon's work is done outside the daemon, and INV-2 says that the edge's keys "live only in `edge-keyd`" |
| **C. An unsigned first start** | Breaks INV-8 |

**Recommendation: A.** *Judgment*, medium confidence. It is the only one that changes no invariant's reading. What would
change it: a "no" to WB-09, or a set-up test in which people fail at the second visit. This item can wait: the check does
not depend on it.

## Proposed text

These sentences follow the recommendations. The parts for items 2 to 4 hold only after the cryptographer's review.

**B5.9, "Configuration", added after the first sentence:**

> The file is read as bytes. Its signatures stand in a second file beside it. A signature covers
> `inkfoldmail/v1/sig/config`, followed by the length-prefixed bytes of the file. A verifier checks the size, then
> the signatures, then the version, and only then uses any other field. An unknown field is an error. A host refuses a version lower than
> the highest it has accepted. The file holds no secret.

The version stands inside the TOML, so the reader runs before the version is compared, and after the signature is checked.
The length prefix is the one of B6.12 in SCR-007, Change 1, if that is accepted.

ADR-014 proposes another text for the first sentence of B5.9 (owner keys "of the roster in force"). This text leaves that
sentence alone.

**B3.2, item 1, becomes:**

> 1. Every process of B3.1 verifies the signed configuration before it opens a socket, a key or a database, and exits with a
>    failure code if the check fails. For `edge-gate` a launcher in the same unit does this and then becomes the gate.
>    `inkfoldmail-admin` does the same for every command except those that set up or repair a host. `init` and `doctor` run
>    without a valid configuration. `inkfold-relay` has none.

ADR-014 proposes to keep the sentence of B3.2 and to add what a host does when it is blank or when its keys are not listed.
The two texts do not conflict. That addition waits for WB-09 and is not taken over here.

**B3.1, one line under the table:**

> The configuration, its signatures, the trusted keys and the version mark are read before the filesystem view is applied.

**B4:** the row of `inkfold-config` gains the TOML reader chosen at G3. The launcher gets a row of its own, or a place in
an existing binary: open. Layering rule 2 stays as it is.

**B6.2:** the list gains `inkfoldmail/v1/sig/config`.

**B6.9:** the list gains "the configuration's signature: its bytes, label and trusted keys".

## What is the CEO's alone

- On which device the owner key is made and kept (H21), and where its recovery sheet lies. Gate G5.
- Every live signing key, and the choice to put a real one on any host. Until then only disposable keys.
- Whether a file that an owner signed may change a host (WB-09).
- Whether V1 has thresholds above 1, and what the owners' list may do (WA-10).
- Item 5, for a real install.
- Accepting this request, and with it the readings of INV-8 in items 8 and 9.

## What needs the cryptographer

- Item 2, with O-01 and O-02: the bytes, and where `install_id` stands.
- Item 3, with O-29: the label, the key type, and how strict the check is.
- Item 4: the encoding of one or several signatures.
- A label for the unlock of B5.7, in SCR-009.

B6.9 does not list the configuration's signature among the parts it makes the cryptographer review. ADR-003 and ADR-014 send it there.
The drafter recommends adding it to B6.9 (*judgment*, high confidence).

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

## The smallest set of decisions for a card T27c

"T27c: signed configuration" can be the check alone: `load()` gets the bytes, the signatures, the trusted public keys, how
many must have signed, and the version mark. It returns the checked file or an error. Its tests use disposable keys. For the card
to be written:

1. The TOML reader (item 1): the CTO, at G3. The size limit: the CTO, in the card.
2. The signed bytes and the label (items 2 and 3): the CEO, after the cryptographer. **A question for the CEO:** may T27c be
   built before that review, with disposable keys only? B6.9 asks for the review "before production use", but `scr/README.md`
   says that a change to cryptography "also needs the human review of B6.9". The two can be read differently.
3. The second file for the signature (item 4): the CEO.
4. The version rule (item 6), only the comparison with a mark that is handed in: the CEO.
5. The fields for this card: only `version`, and the rule that an unknown field is an error. The CEO.

One answer comes with the first real `main`, and not before the card: items 7, 8 and 9.

**What T27c alone does not give.** No program gets a real `main` from it. Each also needs its own fields, a place on the host
for the four things it reads, and trusted keys: a key file on a test host (item 5, A), the roster on a real one.

**What can wait:** the full list of fields; the roster, thresholds and the largest step of a version; the command that places files
and writes the mark (WB-09); the first start (item 10); the owner's device (H21); the unlock's label; an expiry (R-17); O-37.

## What was not checked

- No TOML crate was assessed: not its licence, age, owner, tree or limits. That is gate G3.
- The width of a TOML integer and the crates' error texts are from memory.
- No code was written or run. The launcher was not tried in a container or a systemd unit. How a non-root gate with no
  capabilities binds port 443 is not stated in the spec, and a launcher does not change that.
- Whether an atomic switch of two files works on every platform of B5.12.
- The cards on other branches, beyond T27b and parts of T12 and T13.
- `spec/crypto.md`, SCR-007, ADR-014 and design B were read in the parts on the configuration, the roster and the first setup, not whole.
