# SCR-083: The home of the link's pins, and the dates of an EVP certificate

- Status: **proposed.** Nothing here is in force. An independent check (Fable 5.2, 2026-12-29) said "accept after changes"; its findings and the CTO's rulings on them are in this text. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B4 (the row of `inkfold-evp` and the line "Features"); B5.3, one paragraph after the text of SCR-055; B3.3, "Certificate expiry"; B5.12, one line of `doctor`
- Protected parts touched: **EVP semantics (B5.3, in B0.9), by Change 3.** SCR-055 counted the paragraph that this one follows as protected, so this request does too. B3.3, B4 and B5.12 are not in B0.9's list. The words of B10.4 do not change. INV-9 is applied and not changed
- Human review needed: the CTO under the CEO's delegation, after an independent check, because a protected part is touched. Decision 2 belongs to the cryptographer's review that SCR-055 owes before real mail (B6.9)
- Sources, **accepted**: INV-9; B4; SCR-037, part 1; SCR-055, sections 3 and 6; the CTO's rulings of 2026-12-29 on the link cards (Q1, Q2; no row in the decisions log yet)
- Sources, **no authority**: SCR-037, part 2, group D (open); SCR-011, Change 7 (a draft); card T15b (a draft)
- Sources, **outside**: RFC 9846 (it replaces RFC 8446, `spec/facts.md`, D10) and RFC 8410, read on rfc-editor.org; `rustls` 0.23.49 and `rustls-webpki` 0.103.17, the versions in `Cargo.lock`, read and not run

*Read* is from the source named. *Worked out*, *judgment* and *recalled* are what they say.

## Summary

INV-9 asks for "a rustls SPKI-pin verifier", and no accepted text says which crate holds it. This request puts it into `inkfold-evp`, behind a feature `tls` that is off by default. It also settles what SCR-055 left out by name, "a certificate past its end date": **the peer's certificate is judged by its key alone, and its dates are not looked at.** It unblocks the merge of card T15b1.

## Decision 1: the pins live in `inkfold-evp`, behind the feature `tls`

This is option 1 of SCR-037, group D, with the three additions named there.

| Option | Cost |
|---|---|
| **1. A module in `inkfold-evp`, behind `tls` (recommended)** | The crate is `no_std` only without the feature. `check-layers` does not see features, so addition 3 needs a test of its own |
| 2. A copy in `edge-spool` and one in `vault-core` | The same security code twice. INV-9 then rests on two copies that can drift apart |
| 3. A new library crate | A 27th crate, for one module. B4's list changes, and a test in `xtask/src/repository.rs` |

*Judgment*, high confidence. What would change it: a wish that B4's word "`no_std`" holds without a condition. Then option 3.

**The three additions:**

1. The crate says `#![cfg_attr(not(feature = "tls"), no_std)]`.
2. A CI step builds it without the feature: `cargo build --locked --package inkfold-evp --no-default-features`. The gates build with `--all-features` (`xtask/gates.txt`), so nobody would notice a break otherwise. It is a step of its own in the job `gates` of `.github/workflows/ci.yml`, beside `cargo xtask ci`. It is no new gate: `xtask/gates.txt` gets no line, and B10.4's list stays as it is.
3. **Only `edge-spool` and `vault-core` turn `tls` on.** A test in `xtask` reads the manifests and holds it. It lets the crate's own tests and `inkfold-testkit` turn the feature on too. In a build of the whole workspace a feature that one binary turns on is on for all (*recalled*, as in SCR-037). **So release builds must build each binary by itself.** Otherwise the other binaries that use this crate for their frames, `edge-keyd` with its keys among them, would get the TLS code too.

One line for `xtask/layers.txt`, with the pull request of T15b1: `allow inkfold-evp rustls`. No package is new: `rustls` and its provider are in the lock file since T13a.

## Decision 2: an EVP certificate is judged by its key alone

**The rule, for both sides:**

1. **The pin** is the whole SubjectPublicKeyInfo in DER, compared byte for byte. It is not a hash of it. A second encoding of the same key does not fit, and that only locks out.
2. **The certificate** is the first one that the peer shows. Further ones neither help nor harm.
3. **Beyond what the library needs to read it, nothing else in the certificate decides anything:** not its dates, names, issuer, serial number, extensions or its own signature. No authority is asked.
4. **The peer's handshake signature is checked with that key,** as SCR-055, condition 1, has it. A certificate is public, so without this step the pin proves nothing. **It is checked with the same bytes that were compared with the pin,** from one read of the certificate by one parser. The vault learns from that same read which pin fitted (the K of SCR-055, section 6).
5. **A side refuses a configuration in which its own key is among its peer's pins** (SCR-055, condition 3: "The pins of the two sides differ").
6. **Once SCR-084 is accepted,** a pin is always the 12 fixed bytes of an Ed25519 key and 32 more. A configuration with any other pin is refused when it is read, and each verifier offers the scheme `0x0807` only.

**The order of refusals:**

| # | Refused |
|---|---|
| 1 | Another version than TLS 1.3 |
| 2 | No certificate, or one that the library cannot read |
| 3 | A key that is not a pin of this side |
| 4 | A handshake signature that does not verify with that key |

Every one ends the handshake, and no byte of a frame reaches the caller. Line 2 is the library's: it reads the certificate to find the key. It refuses one that is not version 3, one whose two algorithm fields differ (`cert.rs:90`), and one with a critical extension that it does not know (`x509.rs`; all three *read* in `rustls-webpki`). It takes the dates as one piece and does not look into them there (*read*: `cert.rs:95`). They are looked at only in the check of a chain (`verify_cert.rs:391`), which this verifier never calls.

**Why no dates.**

- **A date stops no thief.** Whoever has the key can sign a new certificate with any dates, and the pin fits it (*worked out*).
- **A date can stop the mail.** Two hosts that know each other's key would stop talking on a day that nobody has in mind, or because one of them starts with a wrong clock.
- INV-9 asks for a pin and names no date.

| Option | Result |
|---|---|
| **(a) Dates are not looked at (recommended)** | The key is good until its pin leaves the configuration |
| (b) An expired certificate is refused | Mail waits on the edge, and is refused once the spool is full, until somebody makes a new certificate. No gain against a thief |
| (c) Accepted, with a warning for the operator | A line that asks for work without a use |

*Judgment*, high confidence. What would change it: certificates issued by somebody who does not also hold the key. Then a date would be that other party's word.

**The cost.** Nothing ends a key by itself. A stolen or old key stays good until its pin is taken out of the signed configuration of the *other* side; SCR-055, condition 4, then ends the link. RFC 9846, C.2, says that certificates "should always be verified to ensure proper signing by a trusted certificate authority (CA)", "Absent a specific indication from an application profile". For this link INV-9 is that indication (*reading*).

**It holds for this link only.** Port 25, `wg0:8443`, the device certificates and the outbound TLS table keep their own rules.

**Two sentences of the spec on dates leave EVP certificates out** (ruled by the CTO). B3.3 has "**Certificate expiry:** alert below 14 days, page below 3." B5.12 has `doctor` check "certificates valid for more than 14 days". Neither says which certificates it means. Without a word, an EVP certificate that the link accepts would page the operator and fail `doctor`. Changes 4 and 5 say it.

**A resumed session would be a way round the pin:** the server then calls no verifier. SCR-055, condition 2, closes it on both sides, and test 5 below holds it.

## Worked example

The key is the published test key of RFC 8032, 7.1, TEST 1. By script (Python `cryptography` 43.0.3). The first 12 bytes are the fixed ones of an Ed25519 key (RFC 8410).

| | Bytes, hexadecimal |
|---|---|
| The pin, 44 bytes | `302a300506032b6570032100` `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |

| The peer shows | Result |
|---|---|
| A certificate with this key, valid from 2020 to 2021, and a right handshake signature | Accepted |
| The same with dates that begin in 2099 | Accepted |
| A key that differs in one bit, with dates of today | Refused, line 3 |
| Another key first, and the certificate with this key second | Refused, line 3 |
| A certificate with this key, and a handshake signature by another key | Refused, line 4 |

## Proposed text

### Change 1: B4, the row of `inkfold-evp`

- **Now** (`spec/SPEC.md:349`, with SCR-037, part 1): "edge↔vault and IPC frames (`no_std`)" and "postcard, serde"
- **Proposed:** "edge↔vault and IPC frames (`no_std`); with the feature `tls`, which only the manifests of `edge-spool` and `vault-core` turn on, also the pins of both sides (INV-9). Release builds must build each binary by itself, so that no other one gets the feature. `#![cfg_attr(not(feature = "tls"), no_std)]` in the crate says so, and a CI step builds the crate with no features" and "postcard, serde; with `tls` also rustls"
- **Beside it:** `xtask/layers.txt` also has `allow inkfold-evp zeroize`, which came with the frames of SCR-064 and never reached this cell. So `rustls` is not the only addition since B4. This request leaves that line to its own request.
- **Why:** decision 1. SCR-011, Change 7 (a draft), has "`#![no_std]` in the crate says so. No test checks that the line stays." For `inkfold-evp` this text takes its place.

### Change 2: B4, "Features"

- **Now** (`:377`): "Features: `pqc` (default), `test-vectors`, `fuzzing`."
- **Proposed:** "Features: `pqc` (default), `test-vectors`, `fuzzing`; and `tls`, in `inkfold-evp` only."

### Change 3: B5.3, after the first paragraph that SCR-055, Change 2, adds on the connection

It follows "A connection ends when other pins come into force."

> A pin is the whole SubjectPublicKeyInfo of the peer's key in DER, compared byte for byte. The first certificate that the peer shows is judged by this key alone. Beyond what is needed to read it, nothing else in it decides anything, neither its dates, names, issuer and extensions nor its own signature, and further certificates are not looked at. A certificate that cannot be read is refused. The handshake signature is checked with the same bytes that were compared with the pin. A side refuses a configuration in which its own key is among its peer's pins. A key stays good until its pin leaves the configuration.

- **Invariants and tests:** INV-9; the tests below.

### Change 4: B3.3, "Certificate expiry"

- **Now** (`:330`): "**Certificate expiry:** alert below 14 days, page below 3."
- **Proposed:** the same, and: "The certificates of the edge-to-vault link are left out: their dates are not looked at (B5.3)."

### Change 5: B5.12, `doctor`

- **Now** (`:875`): "certificates valid for more than 14 days;"
- **Proposed:** "certificates valid for more than 14 days, those of the edge-to-vault link left out (B5.3);"

## The tests that card T15b1 must carry

1. The five rows of the example, once on each side, in two `rustls` connections in memory. `inv_9` in the names.
2. No certificate from the client: the server refuses. A peer that has only TLS 1.2: refused, without turning on the feature `tls12`.
3. In every refusal the side that refuses hands no byte to its caller.
4. The CI step of decision 1, and the test in `xtask` that a third crate with `tls` on is refused, and that the crate's own tests and `inkfold-testkit` are not.
5. **No resumption** (SCR-055, condition 2): a second connection with the same two configurations shows both certificates again and runs both verifiers again. It fails with the defaults of `rustls`.
6. **The pins of the two sides differ:** a configuration in which the own key is among the peer's pins is refused, on each side.
7. **The certificate with the filler** (SCR-084, decision 4), as a vector of literal bytes: this verifier reads it, on each side, and row 1 holds with it. **If the locked `rustls` cannot read it, the card stops and reports.** T13d holds that the certificate it makes has the same form.
8. Once SCR-084 is accepted: a pin that is not the 12 fixed bytes and 32 more is refused, and each verifier offers `0x0807` alone.
9. With two edges pinned, the vault learns the right one from the read that was checked.

**By hand:** a check of the dates put in must fail row 1 or row 2; the signature check replaced by "always good" must fail row 5.

## What this does not decide

How the configuration writes a pin (SCR-033). Who makes the certificates, and what stands in their signature field: SCR-084, decision 4. How the keys are stored and replaced (T13d; the vault's side has no card). The type of the keys and the client's signature (SCR-084, proposed with this one). `tokio-rustls` (G3, ruled with the link cards). The vault's list of pins is SCR-055's ("at least one edge").

## Effects elsewhere

- **T15b1** may start on the CTO's working reading and merges after this request is accepted. Its draft tests both key types; once SCR-084 is accepted, a P-256 pin is a refusal there (rule 6).
- **SCR-037, group D,** is answered for gap 10. For gap 11, the caller's half of the signature, see SCR-084.
- **T17b and T20** take the vault's TLS configuration from this module.
- **T44d** (`doctor`) and the card of the expiry alert leave EVP certificates out.
- **`contracts.lock`:** no line. No contract file changes.

## Points for the CTO

| # | Point | Recommended | Confidence |
|---|---|---|---|
| P1 | The home of the pins | `inkfold-evp`, feature `tls`, three additions (ruled: Q1) | High |
| P2 | Dates | Not looked at (ruled: Q2) | High |
| P3 | A pin is the whole DER, not its SHA-256 | Yes. It is 44 bytes for Ed25519, so a hash saves nothing | High |
| P4 | Is a protected part touched? The note that asked for this request found none | Treat B5.3 as touched, so an independent check comes first. It is done | High |
| P5 | The date sentences of B3.3 and B5.12 | They leave EVP certificates out (**ruled**) | – |

## What was not checked

No Rust code ran. That cargo joins features across a workspace is *recalled*. What the library refuses when it reads a certificate was read, not run; so was that it reads one with a filler as its signature.

## Row for `docs/company/decisions.md`, once accepted

> | DATE | SCR-083 accepted: the pins of the edge-to-vault link live in `inkfold-evp`, behind the feature `tls`, which only `edge-spool` and `vault-core` turn on; a CI step builds the crate without it. A pin is the whole SubjectPublicKeyInfo. An EVP certificate is judged by its key alone, and its dates are not looked at; the expiry alert of B3.3 and `doctor` leave it out. | CTO, under the CEO's delegation | One check in one place for both sides (INV-9). Whoever has the key can make a certificate with any dates, so a date stops no thief and can stop the mail. | A copy in each binary; a new crate; refusing an expired certificate. | A key stays good until its pin leaves the configuration. Not reviewed by a cryptographer. |
