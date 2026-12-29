# SCR-033: The signed configuration: bytes, signature, trusted key, version rule and fields

- Status: **Proposed.** The CTO ruled on 2026-12-29 that it is the working reading, for building with disposable keys only. It is accepted when he has read it whole and a Fable 5.2 check is back. **Second version:** it replaces the draft on the branch `36-scr-config` (eab94b8) whole. Only that draft's tables of refused options are not repeated here
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, B3.2, B4 (the row of `inkfold-config`, layering rule 2), B5.9 "Configuration", B6.2, B6.9
- Protected parts touched: the cryptographic design (B0.9), by the label and the signed bytes. INV-8's words do not change; decisions 8 and 9 read them
- Human review needed: the cryptographer of B6.9, before real mail, for decisions 2, 3, 4 and 6. **Not reviewed by a cryptographer.** Before the CTO accepts: his own whole read and a Fable 5.2 check (CLAUDE.md, "SCRs")
- Sources: the first version, one check of it and the G3 check of `toml`, all 2026-12-28; SCR-007 Changes 1 and 2, SCR-049, SCR-058, SCR-059 (accepted); ADR-014, ADR-015 (proposed); cards T12, T13, T15g, T20, T39

## Why it was parked, and what unparks it

| What held it | Today |
|---|---|
| Its own text: INV-8's readings "are the CEO's", and "Nothing is in force until the CEO accepts it" | The row of 2026-12-28 (`docs/company/decisions.md:57`) quotes the CEO: "Take your best decsion for T15 … and SCR-033 (signed configuration)". The CTO accepts it, protected parts included |
| "Does the cryptographer come first?" | The same delegation: spec primitives only, marked not reviewed, the review owed before real mail. SCR-007 (`:65`) and SCR-049 (`:94`) are the precedents: accepted for building with disposable keys |
| O-01, the byte order of `LP` | Accepted in SCR-007, Change 1: 64 bits, big-endian. Change 2 covers "A file, such as the TOML configuration" |
| `toml` at G3 | Accepted at 1.2.3 (`:66`). `cargo vet` and the feature guard are owed in the card's pull request |
| "Freeze no field list" (O-40), the roster (ADR-014), the commands (WB-09) | Not needed: below, the list is a **working list for test installs**, and no command is built |

No text gives "parked" a reason in one sentence (only SCR-055, line 14, uses the word); the table is *worked out* from the first version. **What unparks it is the CTO's acceptance. Nothing in it waits for the CEO as long as every key is disposable.**

## Decisions

Those marked *ruled* are the CTO's rulings recorded in the first version, unchanged. On 2026-12-29 he also ruled: the form of `install_id`, decision 9, the certificates in place of pins, and the two certificates outside the file.

1. **Reader** (*ruled*). `toml` at `=1.2.3`, default features off, `parse` and `serde` only. The file is 65 to 65,536 bytes. Strict structs, `deny_unknown_fields` on each, no map, `flatten`, `Value` or `Table`. One schema, in `inkfold-config`.
2. **Signed bytes** (*ruled*). `inkfoldmail/v1/sig/config` (25 bytes ASCII) ‖ the length of the TOML as 8 bytes big-endian ‖ the TOML.
3. **Scheme** (*ruled*). Plain Ed25519, `verify_strict`; a key of small order is refused. The label is a constant in `inkfold-config` and is listed in B6.2. The crate has no signing function. *Changes with:* O-37 answered with a crate for labels; the bytes stay.
4. **One file** (*ruled*). 64 bytes of signature, then the TOML. Exactly one signature. Replaced by a temporary file, a sync, a rename and a sync of the directory.
5. **The four files**, in the constant directory `/etc/inkfoldmail` (*new, judgment*):

   | File | Bytes |
   |---|---|
   | `config` | decision 4 |
   | `owner-key` | 32, the public key |
   | `install-id` | 16 raw bytes, the expected install |
   | `config-mark` | 40, decision 6 |

   The directory and the files belong to root, are not writable by group or others, and are regular files and not links. Each is opened once and read with a limit of one byte more than it may have. A deviation is an error.
   A key file is for test hosts. **How a trusted key reaches a real host stays open** (the first version recommends the roster of ADR-014).
6. **The mark** (*ruled*). The version as 8 bytes big-endian, then the SHA-256 of the whole file. `version` is 1 to 2^63 − 1. Lower: refused. Equal with the same hash: accepted. Equal with another hash: refused. Higher: accepted, and the mark does not move at a start. A missing or misshapen mark is an error, never a first start.
7. **A failure** ends the process with a failure code and one constant line that names the kind. The line is written with a time limit, so that a full pipe cannot hold up the end (SCR-074, part 1). No byte of the file, no path, no text of the reader.
8. **Who checks.** The 8 processes of B3.1, and every command of `inkfoldmail-admin`, except this closed list. `inkfold-relay` is outside: it serves many installs and has no owner whose key it could trust.

   | Exempt command | Why it cannot call `load()` first | What it may change |
   |---|---|---|
   | `inkfoldmail init` | no configuration exists | runs only on a blank host |
   | `inkfoldmail doctor` | it reports a bad configuration as a FAIL | nothing |
   | provision a host (no name yet) | no configuration exists | runs only on a blank host; writes the key file, the configuration and the first mark |
   | place a configuration (no name yet) | the file in place may be the bad one | checks the *new* file with `load()`; raises the mark, never lowers it; never writes the key file |
   | restore a vault (no name yet) | a restored vault starts blank (ADR-014, *proposed*) | writes no key file, configuration or mark |
   | wipe a host (no name yet) | it must work when everything else is broken | removes the four files and the host's own keys |

   *Blank* means none of the four files. The last four commands wait for WB-09 and no card here builds one. When the first command of `inkfoldmail-admin` is built, a test walks all of them and fails if one neither calls `load()` nor is in the table.
9. **`edge-gate` links `inkfold-config`** and calls `load()` itself. See below.
10. **No first-start mode.** No flag, default key or optional mark. How a real host gets its first configuration, whose edge keys only `edge-keyd` can make, stays open: two configurations one after the other are the recommendation of the first version, and wait for WB-09.

**`install_id`, corrected.** The first version has "a string that is not empty". SCR-049, accepted since, has a 16-byte `install_id` (`scr/049-keybundle-format.md:91`, field 8) that the edge compares with its own; "It is not the relay's" (`:100`). *Ruled, 2026-12-29:* the same 16 bytes, written in the TOML as exactly 32 lower-case hex digits. With two ids an operator could fix one and not the other.

### Decision 9: `edge-gate`

The first version left this open because "nothing else waits for this". That is no longer so: public access is a supported mode and T39's `main` refuses to start only for want of a configuration.

| Option | Cost |
|---|---|
| A. A launcher checks and passes arguments | The gate cannot tell who started it: "INV-8 as written" is broken (T39, point 6) |
| **B. The gate links `inkfold-config` (ruled, 2026-12-29)** | Layering rule 2 (`spec/SPEC.md`, B4) changes. A signature check and a TOML reader are in the process that faces the Internet, and run once, before any socket. INV-13 holds: neither is a TLS library |
| C. Another process checks and hands the settings over | A new protocol, and trust in a local socket |

*What would change it:* a wish to keep the gate's code smallest above INV-8's plain words. T39's test over the dependency tree must go on refusing every TLS library.

## Order of refusals

One order; the first that applies is the answer. Steps 1 to 3 are the reader's, 4 to 13 are `load()`'s.

| | Refused | Kind |
|---|---|---|
| 1 | the directory or a file: missing, a link, no regular file, wrong owner, writable by others | `Files` |
| 2 | a file cannot be read | `Files` |
| 3 | `install-id` not 16 bytes | `Files` |
| 4 | the file under 65 or over 65,536 bytes | `Size` |
| 5 | the key not 32 bytes, no point, or of small order | `Key` |
| 6 | the mark not 40 bytes, or its version out of range | `Mark` |
| 7 | the signature | `Signature` |
| 8 | not UTF-8, not TOML, an unknown, missing or repeated key, a wrong type | `Shape` |
| 9 | `version` outside 1 to 2^63 − 1 | `Version` |
| 10 | another `install_id`, or one not in the form above | `Install` |
| 11 | a version below the mark's | `Older` |
| 12 | the mark's version with another hash | `Replaced` |
| 13 | a value of the working list out of its range | `Value` |

`Older` comes before `Value`, so an old file with fields of its time is called old where the schema still reads it.

## Worked example

Computed on 2026-12-29 by [`033-signed-configuration.py`](033-signed-configuration.py) (Python `cryptography` 43.0.3), not by our code. **Disposable key:** the seed is 32 bytes of `07`.

| | |
|---|---|
| Public key | `ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c` |
| TOML, 60 bytes | `version = 7`, LF, `install_id = "000102030405060708090a0b0c0d0e0f"`, LF |
| Signed, 93 bytes | `696e6b666f6c646d61696c2f76312f7369672f636f6e666967` `000000000000003c` then the TOML |
| Signature | `8ace6e2e9a7bfc565d62b7da4173116b770bfd462e762a9c8d03aecfabec36d8415aa291f8601e00bccd5e4995831a2cba8a2f69946b745903fbd61876f63500` |
| File | 124 bytes: the signature, then the TOML |
| Mark, 40 bytes | `0000000000000007` `0c66f38481c93da4ed2b8a1a01ce4924b520e5b9a6c890c502ef32bf168df963` |

## The working list of fields

**Not frozen** (O-40): it may change until the first real install. The file holds no secret. A table that a process does not need may be absent; a process that needs an absent one refuses with `Value`.

| Field | Form | Who reads it | Why |
|---|---|---|---|
| `version`, `install_id` | above | all | INV-8 |
| `accounts` | 1 to 250 | `edge-smtpd`, `vault-core` | sessions `min(300, 20 + N)` (B5.1) |
| `access` | `"tailnet"` or `"public"` | `edge-gate`, `edge-public`, `vault-core` | M-9. In `tailnet` the gate refuses to run; the proposed SCR-082 lets it run when `client.web_name` is set |
| `edge.host_name` | lower-case host name | `edge-smtpd`, `edge-out` | T12, OP-11 |
| `edge.smtp_listen` | address and port | `edge-smtpd` | T12, OP-35: no flag, no environment variable |
| `edge.resolver` | address and port | `edge-smtpd`, `edge-out` | the local DNS of B3.1 |
| `edge.spool_bytes` | default 8 GB (B5.3) | `edge-spool` | T15g4 |
| `edge.postmaster` | an address of the install | `edge-smtpd` | T12, OP-30 |
| `edge.seal_epoch` | unsigned integer | `edge-keyd` | B5.2 |
| `dkim[]`: `domain`, `ed25519_selector`, `rsa_selector` | names | `edge-keyd` | the call of T13e |
| `link.vault` | address and port, `wg0:7443` | `edge-spool`, `vault-core` | SCR-055 |
| `link.vault_certificate` | DER in hex | both | own certificate and, by its key, the peer's pin |
| `link.edge_certificates` | 1 or 2, DER in hex | both | as above; the first is the edge's own |
| `client.listen` | address and port | `vault-core`, `edge-gate` | where the vault answers clients |
| `client.api_name` | `mail-api.<domain>` | `vault-core` (the base address of SCR-045), `edge-gate` | B5.11 |
| `client.web_name`, `client.web_listen` | host name; address and port. Both or neither | as above | the web app's own address |
| `public.gate_listen`, `public.pages_listen` | address and port | `edge-gate`, `edge-public` | M-9 |

Points in it:

- **Certificates in place of pins** (*ruled*, 2026-12-29). A pin is the certificate's public key (T15b1, `Pin::of`), so a separate pin field could only disagree with it. The limit of 2 is *judgment*: the old edge and the new one during a rebuild.
- **The web app's address. Open: SCR-082.** That request (proposed) gives the page a name of its own, `web_name`, and a port of its own on the vault; the draft SCR-079 has one name for page and API. The list has the fields of SCR-082, absent by default. Until SCR-082 is accepted, T39 refuses any name but `mail-api.<domain>`, so the gate does not start with a `web_name`. The gate's list of at most 4 names is made from `api_name` and `web_name`.
- **Two certificates are left out:** those of port 25 and of the vault's HTTPS, which a public authority renews. T12c2 has "certificate from the configuration": an owner would then have to sign at every renewal. *Ruled, 2026-12-29:* outside the signed file, in a file of its own beside the service's data. It is public, and without its key a swapped one only fails the handshake.
- **Never fields:** UIDs, GIDs, paths and deadlines are constants; "off" switches for the link, the pins, TLS or the sandbox do not exist (A16, "unsafe configuration is unrepresentable").

## Tests a build card must carry

Written out in the cards T27c1 and T27c2 ([`T27c.md`](../plan/tasks/T27c.md)): one test for each row of the order of refusals, each neighbouring pair of rows that can occur together, the worked example, every form of a wrong signature, the four cases of the mark, deep nesting on the real stack, and that no output carries a byte of the file.

## Text the spec gains

**B5.9, after the first sentence:**

> The file is the 64 bytes of the signature, then the TOML, at most 65,536 bytes in all. The signature is plain Ed25519 over `inkfoldmail/v1/sig/config`, the length of the TOML as 8 bytes big-endian, and the TOML. A verifier checks the size, then the signature, and only then parses. The file names its install by the 16 bytes of `install_id` in lower-case hex, and a file of another install is refused. An unknown field is an error. Each host keeps a mark: the version and the SHA-256 of the last file placed. A lower version is refused, and so is an equal version with another hash. A missing mark is an error. The file holds no secret.

**B3.2, item 1, becomes:**

> 1. Every process of B3.1, `edge-gate` included, verifies the signed configuration before it opens a key, a database or a socket that can receive, and exits with a failure code if the check fails. So does every command of `inkfoldmail-admin`, except these: provision a blank host, place a configuration, restore a vault, wipe a host. `inkfoldmail init` runs only on a blank host, and `inkfoldmail doctor` changes nothing: both run without a valid configuration. A host that is not blank refuses to be provisioned. `inkfold-relay` has settings of its own, which this rule and INV-8 do not cover.

The clauses on provisioning, placing, restoring and wiping take effect only with the CEO's answer to WB-09.

**B3.1, under the table:**

> The configuration, the owner's public key, the expected install and the version mark lie in `/etc/inkfoldmail`, belong to root, and are read before the filesystem view is applied.

**B4:** the row of `inkfold-config` becomes `ed25519-dalek`, `toml`, `serde`, `sha2`. Rule 2 becomes: "`edge-gate` depends on `rustix`, `tokio`, `inkfold-config` and `inkfold-obs` only, and on no TLS library through any chain." (SCR-075 adds the sandbox crates.) **B6.2** gains the label. **B6.9** gains "the configuration's signature: its bytes, label and trusted key, and the hash in the version mark".

## Open, and the CEO's

None of these stops a card with disposable keys. No text here answers them.

1. **The owner's signing key:** on which device it is made and kept, and its recovery (H21).
2. **How its public half reaches a real host,** and whether a file that an owner signed may change a host (WB-09). Until then no command places a file or raises a mark.
3. **A copy of the whole disk brings back an old configuration together with its mark.** Is that accepted before real mail?
4. Every live key, and the approval to carry real mail.

## What this does not decide

Thresholds, the roster, an expiry (R-17), the first setup of a real install, and the label of the unlock of B5.7 (**no card that signs or checks an unlock is released before it has one**, because the same key signs both).

## Effects elsewhere

- **T12c2** (`plan/tasks/T12.md:710`): "with the certificate from the configuration" changes: that certificate lies outside the signed file.
- **T39**: rule 2 of B4 and its line in `xtask/layers.txt`. **T15b1**: the pin is worked out from a configured certificate. **SCR-055** says "at least one edge"; the list allows 1 or 2.
- **SCR-074** (order of a start), **SCR-075** (sandbox crates in rule 2), and the drafts **SCR-079** and **SCR-082** (names).

## Draft decisions row

> | 2026-12-29 | SCR-033 accepted for building with disposable keys: the signed configuration. One file, 64 bytes of Ed25519 signature and then at most 65,472 bytes of TOML; `install_id` is the 16 bytes of SCR-049 in hex; a mark of version and SHA-256 refuses an older file; four files of root in `/etc/inkfoldmail`; `edge-gate` links `inkfold-config`. The fields are a working list. | CTO, under the CEO's delegation | The CTO's whole read and a Fable 5.2 check. Protected part: the cryptographic design. Not reviewed by a cryptographer; owed before real mail. | The options of the first version. | — |

## Not checked

The G3 facts on `toml` are the report's. No Rust was run: `verify_strict` and the stack need of a deeply nested file on musl are owed by T27c1. Nobody has checked this version.
