# SCR-089: The bytes under the edge seal, and who checks it

- Status: **proposed.** The CTO took every recommendation below as the working reading on 2026-12-29 ("The CTO's rulings"). It is accepted only after a Fable 5.2 check. For building with disposable test keys only. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.2 step 7, B4 (one library crate more), B6.2 (one label, and who holds the registry), B5.5 (`fsck`), B5.1 (one sentence)
- Protected parts touched: B0.9, "the sealing format (B5.2)" and "the cryptographic design in B6.1–B6.8"
- Human review needed: B6.9 lists "edge-seal signature semantics and epochs", so a cryptographer's review stays owed before real mail
- Sources: `spec/SPEC.md` B0.9, B2.4, B4, B5.1 to B5.5, B6.2, B6.5, B6.9, B6.11; `spec/crypto.md` L-13, K-37, K-50, O-01, O-13, O-14, O-24, O-37; SCR-007 Changes 1 and 2; SCR-047, SCR-049, SCR-051, SCR-054 (accepted); SCR-037 group H; SCR-033 and SCR-074 (proposed, pull request 127); SCR-085 (accepted, pull request 116, which merges before this one); ADR-003 (proposed, its points 1 and 2 accepted with SCR-007); cards T05, T13, T17; `crates/inkfold-crypto` and `xtask/layers.txt` on `main` at `783eb9e`

## Summary

B5.2 step 7 can be read in more than one way (O-13), so `edge-keyd` signs nothing today: SCR-051 has it answer every `SignSeal` with code 4. This request fixes the hash, the signed bytes, the public key's way to a checker, and who checks. SCR-051's frame does not change.

`vault-core` may not link `inkfold-crypto`, where the signature code lives. The answer is a small crate that holds labels, field codec and signature checks and no unwrap code. SCR-088 (the Directory) uses the same crate.

*Judgment* marks an opinion or a value that no text gives. *Computed* marks what the script gave.

**The CTO's rulings (2026-12-29, *judgment*):** P1 to P6 in the last table are taken as recommended, as the working reading. The crate is named `inkfold-signed`.

## The decisions

### 1. The hash

**BLAKE3 in key-derivation mode, with the 24 ASCII bytes `inkfoldmail/v1/edge-seal` as the context string and this as the key material; 32 bytes of output:**

`LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch`

- **This request fixes the `LP` of B5.2 step 7, a part that B0.9 protects:** the length of `x` as an unsigned 64-bit **big-endian** integer (8 bytes), then `x`. No accepted text did. B5.2 says "a u64 length prefix"; SCR-007 says of this `LP` that it "is not fixed here" and has the input of the edge seal in its list of what must "keep their own form". Big-endian, so that one name does not have two orders (*judgment*). `epoch` is `seal_epoch`, 4 bytes, big-endian, without a length.
- Each part is exactly the bytes that travel in `Deliver`. The order is B5.2's: `seipd` before `envelope`. **It is not the order of the pieces in the spool file or the frames (SCR-054: pkesk, envelope, seipd).**
- `LP(seipd)` needs its length before its first byte. The edge knows it when the sealed content is complete; `Deliver` carries it (`seipd_len`).
- Previews are not covered (B5.2; E-10). `account` and `delivery_id` are covered through `routing`, and whoever checks the seal compares them with the row it reads.

| Option | Cost |
|---|---|
| **(a) Key-derivation mode (recommended, high confidence)** | None found. It is O-13's recommendation; O-13 also says that the spec's words can mean either mode |
| (b) Keyed mode, with a key derived from the label | No text says from what material |
| (c) A plain hash | Drops the label that the spec gives |

### 2. What Ed25519 signs

**`edge-keyd` builds these 104 bytes itself and signs them (RFC 8032, 5.1.6; no context, no prehash):**

| Bytes | Content |
|---|---|
| 28 | the label `inkfoldmail/v1/sig/edge-seal` |
| 8 + 16 | `LP(install_id)`, from its signed configuration |
| 8 + 4 | `LP(seal_epoch)`, big-endian, from its signed configuration |
| 8 + 32 | `LP(digest)`, from `SignSeal` |

The answer is the 64 bytes of `edge_sig`. A checker uses the strict check (`verify_strict`), as in SCR-049, decision 3.

*Why a label.* The same key signs the weekly submission key (B5.4). `SignSeal` accepts any 32 bytes, so without a label a taken-over session could ask for a signature over something else. With it, an answer is good as an edge seal of this install and this epoch and as nothing else. The object that B5.4 signs needs its own label; that is O-23's.

| Option | Cost |
|---|---|
| (a) Sign the 32 bytes | A signature with no type (R-19's finding) |
| **(b) Label, install, epoch, digest (recommended, high)** | One label. The epoch is then in the hash and in the signed bytes; if they differ, the check fails |
| (c) `edge-keyd` hashes the parts itself | Up to 64 MiB of each message through the key daemon. It would still not know whether they are true |

### 3. The key and its epoch

- One Ed25519 key for each epoch; `seal_epoch` starts at 1 (*judgment*: 0 then always means a mistake, and the reader of the configuration and `edge-keyd` both refuse it); a new key always takes a higher epoch (B6.11: "each rotation starts a new epoch"). An epoch is never used again.
- The owner-signed configuration lists the public halves: **`edge.seal_keys[]: { epoch, key }`**, ascending by epoch, at most 32 (*judgment*), `key` as 64 lower-case hex digits. The last entry is the current one. *This replaces `edge.seal_epoch` in the working list of SCR-033* (draft; the list is not frozen). Old entries stay, because old mail stays.
- At its start `edge-keyd` compares its private key with the last entry and refuses to start if they do not belong together, or if only one of the two is there. With neither (an empty list and no key, as in T31a stages 1 and 2) it starts and answers `SignSeal` with code 4, as today. Without the comparison every record would carry a seal that nobody can check, and nobody would notice.
- Where the private half comes from: standard input in a test install (SCR-074, draft, already says "The seal key joins with T13c"); the sealed key file in a real one.
- *Open, and not answered here:* how a client learns the list, and how an epoch is marked as compromised (O-24).

### 4. Who checks

| Who | Checks | What a failure does |
|---|---|---|
| A client | every message, before it trusts the results of the spam and sender checks | It shows the message with "not confirmed by your mail server" and does not show those results. The words are the CPO's |
| `inkfoldmail-admin fsck` | every row that still has its `pkesk` | It reports the row. **It never deletes or changes one** |
| `inkfold-ingest` in the vault | **nothing** (as SCR-085, T17 and T31a stage 2 have it) | — |

A shredded message has no `pkesk` (`email.pkesk` may be NULL, B5.5), so its seal cannot be checked any more. `fsck` counts such rows and does not call them errors.

| Option for ingest | Cost |
|---|---|
| **(a) No check (recommended, high)** | A record with a false seal lies in the database until a client or `fsck` sees it. Only a holder of the link's key can bring one |
| (b) Check, and `Nack` | A wrong key in one configuration file keeps all mail at the edge until it runs out of time, and then it is lost |
| (c) Check, store, and mark the row | A new column, for a fact that each reader must check itself anyway: a taken-over vault can set the mark |

### 5. Where the code lives, since the vault may not link `inkfold-crypto`

`xtask/layers.txt` has `never vault-core inkfold-crypto` and `never vault-auth inkfold-crypto`: "ARK unwrap code is never linked into a vault binary". SCR-088 needs `vault-core` to **sign** the Directory, and `fsck` runs in `inkfoldmail-admin` on the vault host (B5.5; SCR-037, `:444`). Whether the `never` rule covers that program no line says (P4). Which program reads the rows for `fsck` is open too: admin code may not see account data (SCR-037, `:459`; T16, OP-19). The new crate serves either answer.

| Option | Cost |
|---|---|
| **(a) A new library crate, `inkfold-signed` ★ (recommended, high for the split, low for the name).** `labels.rs`, `fields.rs` and `ed25519.rs` move there from `inkfold-crypto`, which re-exports them, so no crate outside changes. They depend on nothing else in that crate. Three helpers of `fields.rs` that `wrap.rs` uses (`prefixed_len`, `write_prefixed`, `exactly`) are `pub(crate)` and must become public; `names` lines in `layers.txt` can keep them to `inkfold-crypto` | A 27th library crate and one 🔴 pull request that moves code. The `never` lines stay as they are and INV-3 is untouched |
| (b) `ed25519-dalek` and a copy of the label in each crate that needs it (as SCR-033, SCR-045) | Three to four copies of security code, and of the field codec |
| (c) The ARK wrap moves out into a client-only crate (SCR-037 group H, option 3) | The rule in `layers.txt` would name a new crate, and HPKE unseal code could reach the vault |
| (d) For now, new modules inside `inkfold-crypto` | Works for the edge alone, so for the first test of T31a stage 3. The move comes anyway, with more callers |

`inkfold-signed` gains two modules: `seal` (the hash as a stream, the 104 bytes, sign, check) and `directory` (SCR-088). Its crates: `ed25519-dalek`, `zeroize`, `blake3` (default features off, `pure`, as in `inkfold-spool`), `hmac` 0.13, `sha2` 0.11. All five are in `Cargo.lock` on `main`. They are all direct dependencies of a new crate, so **the CTO's G3 row names the five for `inkfold-signed`**: `ed25519-dalek` and `zeroize` with T03d, `blake3` with T03e, `hmac` and `sha2` with T03f.

New lines in `xtask/layers.txt`: `allow inkfold-signed ed25519-dalek zeroize blake3 hmac sha2`; `allow inkfold-crypto inkfold-signed`; and `inkfold-signed` for `edge-keyd`, `edge-smtpd`, `edge-spool` and `vault-core`, each with the card that first uses it.

This answers part of O-37: the crate split. The rest of O-37 stays open.

### 6. Re-wrapped envelopes (O-14)

The seal covers the envelope as the edge made it. After a client re-wraps an envelope, the stored seal no longer fits. **Nothing re-wraps an envelope before O-14 is ruled**, and a client checks the seal before it ever does. This request does not make O-14 harder: each of its options takes a new label or an additional signature.

## Order of refusals

`edge-keyd`, for `SignSeal`: SCR-051, section 8, unchanged. Line 6's code 4 is left for a failed audit and for a daemon without a seal key.

A checker takes the epoch from the row's stored `seal_epoch` and the `install_id` from its own configuration, never from the record. It computes the digest again from the stored bytes. Then: (1) the epoch is not in the list: `UnknownEpoch`; (2) `edge_sig` fails the strict check: `BadSignature`; (3) `routing` names another account or delivery id than the row: `OtherRecord`. It hashes with a budget, because the parts come from a disk or a server.

## Worked example

**Disposable key.** *Computed* by `scr/088-directory-bytes.py`, which has both examples. The script of the Fable 5.2 check, which shares no code with it, gave the same bytes. Both use the Ed25519 of Python `cryptography` 43.0.3.

| | |
|---|---|
| Seed; public key | 32 × `05`; `6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1` |
| `install_id`; epoch | `000102030405060708090a0b0c0d0e0f`; 16,909,060 (`01020304`) |
| `pkesk`, `seipd`, `envelope` | `0102030405`, `2122232425`, `313233` |
| `routing`, 39 bytes (record 1 of SCR-047) | `01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000078a2002000102030405060708090a0b0c0d0e0f` |
| Input of the hash, 88 bytes | `00000000000000050102030405` `00000000000000052122232425` `0000000000000003313233` `000000000000002701a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000078a2002000102030405060708090a0b0c0d0e0f` `01020304` |
| Digest | `c824c4822a05e80bce40730a5a9f86e3bb538e12381ed22f85376157b462a52b` |
| Signed, 104 bytes | `696e6b666f6c646d61696c2f76312f7369672f656467652d7365616c` `0000000000000010000102030405060708090a0b0c0d0e0f` `000000000000000401020304` `0000000000000020c824c4822a05e80bce40730a5a9f86e3bb538e12381ed22f85376157b462a52b` |
| `edge_sig` | `f5944b3e9651c148ace7a495e3d2fa74c6fc3ba4d6958811e7012a230dea94fe32debb09bc0bc3e3ef657a2e97f194989b6d90a60eadf9ae4faa7f7d6771bf08` |

Digests of wrong readings, to recognise a mistake:

| Reading | Digest |
|---|---|
| Keyed mode, key = `derive_key(label, "")` | `c37144c6b7d1b9667167d87edb9f1c4b9f0462cd88262e9ee4b714b2b6a8681b` |
| Little-endian epoch | `6d70e218f9026903195f982f6e178d2a71c3b3f912e4ff0410ac40f9ec7c92ab` |
| Plain BLAKE3 | `f07ca12315471b0f9851dc510fe6b129a56d6ea913eae31fb5f062c2b1373cf7` |
| Parts in the order of the file | `680679119b9e3e7626593a4826cd374ac1c7ac0f2b3b50775ea2f99852bf25f8` |

## What the seal says, and what it does not

- It says: a process that could call `SignSeal` on this install's edge in this epoch asked for exactly this record.
- A taken-over `edge-smtpd` can have any record sealed under the current epoch, with false results in it. It cannot get a seal for another epoch or install, or a signature on another kind of object.
- `edge-spool` and the vault can drop a record, hold it back or bring it twice. They cannot change one or make one.
- **A stolen key stays good for its epoch. Owed before real mail (O-24).** Old entries of `edge.seal_keys[]` stay, a checker accepts every epoch in the list, and nothing signed says when a record was sealed. So after a rotation for a suspected break-in, a seal made with the stolen old key still passes. Marking an epoch as compromised, and what then happens to its honest old mail, is not solved here.
- It is no proof of who sent the mail, or when it came: `received_hour` is the edge's word.

## Tests

1. The example, byte for byte, and each wrong reading gives another digest.
2. One bit flipped in each of the four parts, the epoch, the install, the digest and the signature: refused. A byte moved from the end of one part to the start of the next: refused.
3. Any cut of the parts into pieces gives the same digest (proptest); a `seipd` shorter or longer than its stated length is an error and gives no digest.
4. An `S` not reduced and a public key of small order: refused (the strict check).
5. `edge-keyd`: a right `SignSeal` gets `0x92` with a signature that verifies; another epoch gets code 3; `edge-out` gets code 1; a key that does not fit the last entry: no start.
6. A signature for a seal does not verify as a Directory, a KeyBundle or a configuration, and the reverse.
7. The moved code: every existing test and vector of `inkfold-crypto` passes unchanged, and `check-layers` still refuses `inkfold-crypto` in both vault programs.
8. `fsck`: a false seal is reported and the row is still there with the same bytes; a shredded row is counted and is no error.

**Tests that change, by name.** T13b1's tests in `crates/edge-keyd/src/serve/tests/` (`order.rs`, `limits.rs`, `log.rs`, `dkim.rs`) that expect code 4 for a right `SignSeal` expect a signature when a key is there; the case without a key keeps code 4. **The unit tests of `labels.rs`, `fields.rs` and `ed25519.rs` move with their files** (T03d), and the gate sees a moved test as lost. The CTO allows both by name in the cards, or the gate stops them.

## Text the spec gains

**B5.2, step 7, replaces the first two sentences:**

> 7. **Edge seal signature.** `digest` = BLAKE3 in key-derivation mode, context `inkfoldmail/v1/edge-seal`, over `LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch`; `LP` is a u64 big-endian length prefix and `epoch` is `seal_epoch` as a big-endian u32. `edge_sig` is Ed25519 over the label `inkfoldmail/v1/sig/edge-seal` followed by `LP(install_id) ‖ LP(epoch) ‖ LP(digest)`. `edge-keyd` builds these bytes; `edge-smtpd` sends only the digest and the epoch. The signing key lives in `edge-keyd`. Each epoch has its own key, and the signed configuration lists the public keys.

"Its fingerprint is pinned through the signed device list. Previews are not covered (E-10)." stays; O-24 decides on the first of the two.

**B5.1, after the results header:** "Clients check the edge seal before they trust these results. The vault does not check it when it stores a message."

**B5.5, `fsck`:** after "edge signatures": "(reported, never repaired; a shredded message has none to check)".

**B4, a row:** `inkfold-signed` ★ | labels, the field codec of signed objects, Ed25519 signing and strict checks, the edge seal, the Directory | ed25519-dalek, blake3, hmac, sha2, zeroize | WS1. *Rule:* it holds no key wrap, no HPKE and no unseal code.

**B6.2:** the label `inkfoldmail/v1/sig/edge-seal` joins the list. "`inkfold-crypto` holds the only registry of labels" becomes "`inkfold-signed` holds the only registry of labels, and `inkfold-crypto` re-exports it".

**SCR-051:** its rule that the seal key signs nothing before O-13 is ruled ends with this request.

## What this does not decide

O-14 (re-wrap), O-24 (how clients get the key; compromised epochs), O-23 (the signature on the submission key), O-15 to O-18 (envelope, padding), the sealed key file (O-25), bounces sealed by `edge-out`, the two-algorithm signature of B6.5.

## Cards (outlines)

| Card | What | Owns | Needs | Size |
|---|---|---|---|---|
| **T03d** 🔴 | The crate `inkfold-signed`: three files move, re-export, `layers.txt`, the list in `xtask/src/repository.rs`; no new behaviour | `inkfold-signed`, `inkfold-crypto` | this request; the G3 row | S |
| **T03e** 🔴 | Module `seal`: stream hash, signed bytes, sign, check; the vector as JSON; a fuzz target is not needed (no parser) | `inkfold-signed` | T03d | S |
| **T13c1** 🔴 | `edge-keyd` signs seals: the key in `Settings`, the check against the configuration, the named tests | `edge-keyd` | T03e; the field in SCR-033 for the start of the real program, not for the library half | S |
| T12c4d (exists) | The caller in `edge-smtpd` | `edge-smtpd` | T13c1, and all that its row names (O-14 to O-18, T05) | — |
| T16 `fsck`, client check | Later | — | O-24 for clients; P4 for `fsck` | — |

T13c's other half, the submission key, stays with O-23.

## Points for the CTO

| # | Question | Recommendation | Confidence | What would change it |
|---|---|---|---|---|
| P1 | Key-derivation mode, and a big-endian epoch? | Yes | high | The cryptographer |
| P2 | A signature label with install and epoch in front of the digest? | Yes (O-13's option (b), plus the install as ADR-003 point 2 asks) | high | The cryptographer |
| P3 | A 27th crate, or copies? | The crate, before stage 3 begins | high; the name: low | The move turns out to pull in more than three files |
| P4 | Does "never linked into a vault binary" cover `inkfoldmail-admin`? | Yes, as SCR-037 leans (`:444`, option 1). It needs a word on B5.10 in a request of its own; T03d does not wait for it | medium | The owner's ceremony (ORK) stays in the same program: it needs unwrap code, and then the program must be split first |
| P5 | No check at ingest? | None; `fsck` and clients | high | A way to set mail aside at the vault without losing it |
| P6 | `edge.seal_keys[]` in place of `edge.seal_epoch`? | Yes, at most 32 | medium | O-24 puts the key into the device list alone |

## Draft decisions row

> | 2026-12-29 | SCR-089 accepted, for test keys only: the edge seal is Ed25519 over a label, the install, the epoch and a BLAKE3 hash in key-derivation mode. `edge-keyd` builds the signed bytes. Clients and `fsck` check it; the vault does not when it stores. Labels, field codec and signatures move to a crate of their own, `inkfold-signed`, which the vault may link. | CTO, under the CEO's delegation | O-13 had no answer and `edge-keyd` signed no seal. | Signing the bare hash; a check at ingest that holds mail back; copies of the signature code. | Not reviewed by a cryptographer (B6.9). |

## Not checked

No Rust code computed the example. The time to hash 64 MiB with the `pure` feature was not measured. The move of the three files was judged from their `use` lines and not tried. Which program opens the account databases for `fsck` is not settled in any accepted text. SCR-033 and 074 are proposed and may change.
