# SCR-007, part 1: the ARK and what it wraps

- Status: part 1 (Changes 1 to 8, 10 and 11) accepted by the CTO under the CEO's delegation on 2026-12-28, for building with disposable test keys only, after two Fable 5.2 checks (the first text, then the corrections) and the CTO's read of the whole text. Not reviewed by a cryptographer: the review of B6.9 stays owed before any key that is not a test key, and it may change these bytes. Part 1b (Change 9) is not accepted. Where the text below says a choice is "for the CEO and the human cryptographer", the CEO's part is taken by the CTO under the delegation and the cryptographer's part is owed. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.7 (two sentences), B6.1, B6.2, B6.3, and a new B6.12
- Protected parts touched: the cryptographic design (B0.9). Every change below is a change to it
- Human review needed: the human cryptographer of B6.9 (a paid item, the CEO's). No cryptographer has reviewed any part of this
- Sources: `spec/crypto.md` section 8, rows O-01 to O-09 and O-11; CEO decisions H10 and H29; CTO decision H18; rulings
  X-7, X-14 and X-27; ADR-003, ADR-009 and ADR-017 as rewritten on `main` (commit `1e9b94b`, pull request 15);
  findings AF-14 and AF-24; the independent check of this request, 2026-12-28

## Summary

Card T03 cannot be built today, because two engineers would not get the same bytes from B6.1. This part fixes those bytes: how
fields are encoded, how the account root key (ARK) is wrapped under a member's recovery words, and how the ARK
wraps the account's other keys. The wrap under a device is not proposed now (Part 1b). It also brings B6.1 and B6.2 in line with the decisions that a password unlocks nothing and
that V1 has no organisation recovery.

**What each mark weighs.** "Decided" is a decision of the CEO, or of the CTO, which the CEO may overturn. "Proposed record" is an
ADR: none is accepted yet, so accepting the Change also accepts that point of the record. "New choice" is the
drafter's: no source decides it. "Ruling" is a ruling X-n in `spec/review/second-review/resolutions.md` on the proposed records. It has no row in
`adr/000-decisions.md`, so it weighs as much as the record it corrects.

| Row | Change | Mark |
|---|---|---|
| O-01 | 1 | Restates ADR-003 point 2 (proposed record) |
| O-02 | 2 | The prefix for each field restates X-27 point 4 (ruling). The table, the stored-as-signed rule and the refusal list are new choices |
| O-03 | 3 | New choice. The associated data has the form that finding AF-14 proposes; the HKDF `info` departs from it |
| O-04 | 4 and 5 | New choice |
| O-05 | 6 | Which factors go restates H29 and H10 (decided, CEO) and H18 (decided, CTO). Dropping `ark-wrap/recovery`, and the B5.7 sentence, follow ADR-017 (proposed record). The `ark-key` labels, the rule against reuse and the one-role rule are new choices |
| O-06 | 7 | Label and content restate X-7 point 2 (ruling) and ADR-017 point 3 (proposed record). The layout is a new choice, and three inputs are inferred |
| O-07 | 8 | New choice. The key for TLS is taken out: not built before a cryptographer |
| O-08 | 9 | Not proposed now: Part 1b |
| O-09 | 10 | New choice. The index key is not answered |
| O-11 | 11 | One key restates ADR-003 point 1 (proposed record) and the recommendation in E-3. Taking the index key out of the sentence is a new choice |

## Changes

No two Changes replace the same words. With all of them applied, B6.1 reads in this order: Change 11, 3, 4, 6, 7, 8, 10.
Change 9 keeps its number, because other files cite it, and proposes nothing.

In the proposed text `‖` is concatenation, and a quoted label is its ASCII bytes with no terminator and no length prefix.

### Change 1: new B6.12 "Encodings", first paragraph: the length prefix (O-01)
- **Now**: B6 has no such section. The only words are in B5.2 step 7: "where `LP` is a u64 length prefix".
- **Proposed**: "### B6.12 Encodings

  `LP(x)` is the number of bytes in `x`, as an unsigned 64-bit big-endian integer (8 bytes), followed by the bytes of `x`. This
  holds for every use of `LP` in B6.1 and B6.12. The `LP` of B5.2 step 7, which B6.11 refers to, is not fixed here. For an empty `x` it
  is eight zero bytes. A label is made of ASCII bytes `0x21` to `0x7E` only."
- **Why**: restates ADR-003 point 2 ("the length of `x` as a big-endian u64 followed by `x`"). B5.2 step 7 is part of
  the sealing format, which B0.9 protects by itself, so it keeps its own `LP` question for SCR-004. This Change also answers a question in `spec/crypto.md` 3.5: some labels are the start of
  others. After a label comes either the end of the input or an `LP`, whose first byte is zero for any field shorter than 2^56
  bytes. The last sentence of the text keeps a zero byte out of every label, so a label followed by fields can never be read as a longer label.
  Alternative: little-endian. It loses that property, and no source names it.
  **Not reviewed by a cryptographer.**
- **Invariants and tests**: known answers for a field of 0, 1 and 256 bytes. The registry test checks the bytes of every label. INV-3 and INV-16 rest on it.

### Change 2: B6.12, second part: how a field becomes bytes (O-02)
- **Now**: nothing. B6.2 says only: "`inkfold-crypto` holds the only registry of labels."
- **Proposed**: "Where this specification defines associated data or signed bytes as a label and fields, the bytes are
  `label ‖ LP(field 1) ‖ LP(field 2) ‖ …`, with the fields in the order that the object's definition lists them. Every field has its
  own prefix. Three things keep their own form: the envelope's associated data and the input of the edge seal (B5.2 steps 3 and
  7), and any signature whose form an outside standard fixes. A field becomes bytes like this:

  | Field | Bytes |
  |---|---|
  | Byte string, key, hash, signature, ciphertext | As it is |
  | UUID or 16-byte id | Its 16 bytes, in the order in which the text form shows them |
  | Unsigned integer | Big-endian, at the width that the object's definition states |
  | Boolean | One byte, `0x00` or `0x01` |
  | Text, and a name out of a fixed set | UTF-8, with no terminator. The encoder does not normalise it |
  | A file, such as the TOML configuration | The bytes of the file |
  | A field that may be absent | One byte `0x00` if absent. If present, `0x01` followed by the field's bytes |
  | List | `LP(item 1) ‖ LP(item 2) ‖ …`, in the order of the list. An empty list is zero bytes |
  | Nested structure | `LP(field 1) ‖ LP(field 2) ‖ …`, with no label |

  There is no signed integer: no object needs one. An object whose definition leaves open the width of an integer, or the order of a list that
  stands for a set, is not complete, and nothing may sign it.

  A signed object is stored and sent as the bytes that were signed, with the signature beside them. A verifier checks the signature
  over the bytes it received and then reads the fields from those same bytes. It never encodes the object again. How a
  signature travels beside the signed bytes is defined with each object, not here.

  An item of a list and a field of a nested structure become bytes by this same table. A reader takes a budget in bytes and in
  fields. It first compares the start of the input with the label it expects, byte for byte, and refuses any other. It compares each
  length, as a 64-bit number, with the bytes that are left and with its budget before it converts or allocates anything. It then refuses a
  length that runs past the end of the input, a field of the wrong width, a missing field, text that is not valid UTF-8, any other value
  where a table gives fixed ones, and bytes left over."
- **Why**: the prefix for each field restates X-27 point 4 ("Each field has its own length prefix. The older form, one prefix over the
  whole payload, goes."). The table, the rule that a signed object is stored as it was signed, and the list of refusals are
  each a **new choice, for the CEO and the human cryptographer**. The table and the stored-as-signed rule take the recommendation of row O-02. Alternative: each field is its postcard encoding, which makes signed bytes depend on a
  serialiser's format. The exception for outside standards restates X-27 point 2.
  The label is compared first because one key, the AIK, signs several kinds of object. The length stays a 64-bit number until it is checked, because the
  crate is also built for wasm32, where a `usize` has 32 bits (*judgment*, from the types and not from a test). The budget follows INV-5. **Not reviewed by a cryptographer.**
- **Invariants and tests**: a known answer for each line of the table, and a refusal test for each refusal. This Change gives
  no signed object its field list, and no container for a signature: those wait (O-40).

### Change 3: B6.1, second paragraph: the key and the associated data of a wrap (O-03)
- **Now**: "Each wrap uses XChaCha20-Poly1305 under `HKDF-SHA256(factor_secret, salt = account_uuid, info = label)`, with `aad = "inkfoldmail/v1/ark-wrap" ‖ account_uuid ‖ factor_kind ‖ factor_id ‖ ark_version`."
- **Proposed**: "Each wrap of the ARK uses XChaCha20-Poly1305 with a 16-byte tag, under the 32-byte key
  `HKDF-SHA256(ikm = factor_secret, salt = account_uuid, info = label)` (extract, then expand to 32 bytes), with
  `aad = "inkfoldmail/v1/ark-wrap" ‖ LP(layout) ‖ LP(account_uuid) ‖ LP(factor_kind) ‖ LP(factor_id) ‖ LP(ark_version)`, encoded as in B6.12.

  | Input | Recovery wrap |
  |---|---|
  | `factor_secret` | The 32 bytes of entropy behind the recovery words |
  | `label` | `inkfoldmail/v1/recovery/wrap` |
  | `layout` | The one byte `0x01`, the first byte of the stored wrap |
  | `account_uuid` | The 16 bytes of the account's UUID |
  | `factor_kind` | The 8 ASCII bytes `recovery` |
  | `factor_id` | The empty byte string, so its `LP` is eight zero bytes. It is not an absent field |
  | `ark_version` | u32, 4 bytes |

  `ark_version` is 1 for an account's first ARK. A reader refuses 0. The salt is the same 16 bytes, without a prefix.

  HKDF-SHA256 is that of RFC 5869. XChaCha20-Poly1305 is that of draft-irtf-cfrg-xchacha-03: a 32-byte key, a 24-byte nonce, a 16-byte
  tag. The known answers of both are pinned in `vectors/third-party/`."
- **Why**: AF-14: the fields are joined "with no length prefixes, and `factor_id` has no fixed length, so two different inputs can
  produce the same bytes". Every field that B6.1 binds stays bound. **New choice, for the CEO and the human cryptographer**. It
  takes the recommendation of row O-03, and AF-14 is a finding and not a decision. The parts:
  - `factor_kind` is the name that B6.2 already uses, not a number. Alternative: one byte with assigned values.
  - `factor_id` is empty for the recovery wrap, because the words give the account one recovery secret at a time. Alternative:
    `recovery_pub`, which would tie the wrap to the pin chain. That is part of an open question (design C, request 5),
    so it is not chosen here in passing.
  - `layout`, the first byte of the stored wrap, is bound too, so that no later layout can be passed off as this one. Alternative: leave it out, and promise
    that every later layout gets a new associated-data label.
  - The HKDF `info` stays the bare label, as B6.1 has it. That departs from AF-14, which asks for a label and length-prefixed fields in
    every KDF input. The account is bound by the salt, and the other fields by the associated data.
  - `ark_version` is a u32, like `seal_epoch`, the spec's one typed counter for a replaced key. No source gives its width
    or its first value. Alternative: u64.
  - The two references are there because B6.6 asks the same of HPKE: to "name the exact draft revision that its known-answer tests come
    from". XChaCha20-Poly1305 has no RFC, and its draft has expired (*recalled*). Neither file is pinned today: `vectors/third-party/` has no
    HKDF and no XChaCha20-Poly1305 file (*measured*, `main` at `7fd349c`). They are owed before the build.

  **Not reviewed by a cryptographer.** Three points for that review: the bare label as `info`, against AF-14; a cipher that does not commit to its key; a salt that
  the vault may choose (open question 5).
- **Invariants and tests**: INV-3. A known answer for the wrap. A changed byte in each field, a changed label and another
  account's UUID are each refused or fail to open. The associated data is 92 bytes.

### Change 4: B6.1, new paragraph after it: the bytes of a stored wrap (O-04)
- **Now**: nothing in B6. The only words are the column in B5.5: "`wrapped_arks BLOB NOT NULL`".
- **Proposed**: "A stored wrap, `WrappedArk`, is
  `0x01 ‖ LP(factor_kind) ‖ LP(factor_id) ‖ LP(ark_version) ‖ LP(nonce) ‖ LP(ct)`. The first byte is `layout`. `nonce` is
  24 bytes. `ct` is the ciphertext followed by its 16-byte tag: 136 bytes for a recovery wrap.

  The caller gives the reader the `account_uuid`, the `factor_kind`, the `factor_id` and the lowest `ark_version` that it accepts, which
  is 1 when it knows no better. None of the four may be left out. Before opening, the reader refuses, in this order: input longer than the largest layout; any other first
  byte; everything B6.12 refuses; a `factor_kind` or `factor_id` that is not the caller's; an `ark_version` of 0 or below the caller's lowest;
  a `nonce` that is not 24 bytes; a `ct` of another length. It then opens the wrap with associated data built from the caller's
  `account_uuid`, `factor_kind` and `factor_id` and from the `ark_version` in the stored bytes. The `account_uuid` is not in the stored bytes. The reader
  returns the ARK together with that `ark_version`, and applies no other rule to a version.

  A refusal before opening and a failure to open are two different errors, `Refused` and `Open`. A plaintext that opens and does not have the
  stated form counts as a failure to open. Neither error carries data, the second does not say why, and neither gives any plaintext. A sealer refuses, with `Refused`, any input that its
  reader would refuse. It has two more errors: `Randomness`, when the random source fails, and `Seal`, when the library fails."
- **Why**: **new choice, for the CEO and the human cryptographer**. It takes the recommendation of row O-04, one versioned structure.
  It is written out by hand, as the envelope's `"VE"` header is, so that the bytes do not depend on a serialiser. The caller
  states what it expects, because a field read from the blob proves only that the blob agrees with itself. The two errors follow the merged HPKE module, which
  tells a wrong length from a message that did not open; `Randomness`, `Seal` and `Open` are its names, and `Refused` is new. Without a required floor, a caller that forgets
  the version gets no error. The floor alone protects against nothing until a caller has a true one: see "No rollback protection in part 1". **Not reviewed by a cryptographer.**
  Alternative: one database row for each wrap, with a column for each field.
- **Invariants and tests**: INV-3 ("only `WrappedArk` types"). Known answers; each refusal; a fuzz target for the reader. INV-3's words name `WrappedArk` only, and the vault also holds the
  `WrappedKey` of Change 10: SCR-001 owes that wording. A stored recovery wrap is 213 bytes, the largest layout of a `WrappedArk`. `WrappedArk` and `WrappedKey` both start with
  `0x01`, so storage must tell them apart. This fixes one wrap, not the column: how the column holds none, or one
  that was set aside, is SCR-006's (see "Effects elsewhere").

### Change 5: B6.3: where the nonce comes from (O-04)
- **Now**: "Random 192-bit nonces for XChaCha20."
- **Proposed**: "Random 192-bit nonces for XChaCha20: 24 bytes drawn directly from the operating system's random source (in a browser, the browser's
  cryptographic one) and not through a library's generator, drawn again for every seal and never supplied by a caller. If that source fails, nothing is sealed.
  `inkfold-crypto` then returns an error. Where a library draws for itself and cannot return one, the caller draws once first and returns an
  error if that fails; if the source fails after that draw, the library panics and nothing is sealed. The ARK and every other random
  key come directly from the same source, with one exception: the HPKE module draws through its library's generator, which is seeded from that source."
- **Why**: the spec names neither the source nor the failure. **New choice, for the CEO and the human cryptographer**. **Not reviewed by a cryptographer.**
  The text describes what is built (*measured*, by reading `main` at `7fd349c` and the source of the `hpke-rs-libcrux` version that `Cargo.lock` pins; nothing was run):

  | Code | Source | When the source fails |
  |---|---|---|
  | `inkfold-crypto`, `hpke.rs` | The default generator of `hpke-rs-libcrux` 0.8.3: an HMAC-DRBG, seeded and reseeded from the system's source. Each call makes a new one | `HpkeError::Randomness`, or `HpkeError::Seal` if it fails on the way. Nothing is sealed |
  | `inkfold-pgp`, `seal_message` | The system's source, through `SysRng` | One draw first: `Error::RandomSource`. After it, `rand_core` panics and nothing is sealed (SCR-017) |
  | `inkfold-authsvc`, `opaque.rs` | The system's source, through `OsRng` | One draw first: `Error::Internal`. After it, the library panics |

  **The nonce does not go through that HMAC-DRBG** (the CTO's ruling, 2026-12-28). Both ways are safe, because a nonce must be unique and not secret (*judgment*). The direct source has
  a cost: `getrandom` on every target (see "Needed before the build that is not in this request"). The keys that the merged HPKE module makes stay as built. B6 names no such generator, so
  accepting this Change sanctions it knowingly, and it is on the cryptographer's list.
  Alternative: a nonce derived from the inputs, which reopens B6.3.
- **Invariants and tests**: a random source that fails gives an error and no output. Two seals of the same input differ. A known-answer test
  fixes the nonce through a function that only the crate's own tests can reach, as the HPKE tests do (`struct Fixed` in
  `crates/inkfold-crypto/src/hpke/tests.rs`). No feature and no public function takes a nonce.

### Change 6: B6.1, "Factors", the list in B6.2, and one sentence of B5.7 (O-05, and the labels of every Change)
- **Now**, B6.1: "Factors: the OPAQUE export key, a passkey PRF output, the recovery key, the device keychain, and optionally the ORK (an HPKE wrap, B5.10)."
- **Proposed**, B6.1: "Factors: the recovery key and the device keychain. No other factor wraps the ARK at rest in V1: not the password, not a
  passkey, and no key of an owner or an administrator. How the device keychain keeps the ARK is not defined yet, and nothing builds it until it is.
  The one seal of the ARK in transit is the hand-over to a new device over a device link. Its form is not defined yet, and nothing builds it until it is."
- **Now**, B6.2: "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`, `inkfoldmail/v1/thread-hmac`, `inkfoldmail/v1/envelope`, `inkfoldmail/v1/push-preview`, `inkfoldmail/v1/submission`, `inkfoldmail/v1/feedback`, `inkfoldmail/v1/dir-hmac`, `inkfoldmail/v1/edge-seal`, `inkfoldmail/v1/prf-salt`, `inkfoldmail/opaque/v1`."
- **Proposed**, B6.2: "`inkfoldmail/v1/ark-wrap`, `inkfoldmail/v1/ark-wrap/device`, `inkfoldmail/v1/recovery/{wrap,sig,reset}`,
  `inkfoldmail/v1/ark-key`, `inkfoldmail/v1/ark-key/{openpgp,mek,thread-hmac,aik}`, `inkfoldmail/v1/thread-hmac`, `inkfoldmail/v1/envelope`,
  `inkfoldmail/v1/push-preview`, `inkfoldmail/v1/submission`, `inkfoldmail/v1/feedback`, `inkfoldmail/v1/dir-hmac`, `inkfoldmail/v1/edge-seal`,
  `inkfoldmail/opaque/v1`.

  Withdrawn, and not to be used again for anything else: `inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,org}` and
  `inkfoldmail/v1/prf-salt`.

  `inkfoldmail/v1/recovery/tls` is reserved for the TLS half of the recovery identity. Nothing derives a key under it until its derivation is defined.

  Each label has one role: the start of associated data or signed bytes, an HKDF `info`, an HPKE `info`, or a hash context. As an `info` or a
  context it is the whole input. The registry records the role."
- **Now**, B5.7: "A password change is a re-registration plus an ARK re-wrap, done in one client transaction, because the OPAQUE export key changes."
- **Proposed**, B5.7: "A password change is a re-registration. No key is wrapped under the password."
- **Why**: that the password, passkey and organisation factors go **restates decisions**. H29 (CEO): "A password logs in and does nothing more." H10 (CEO): organisation recovery is "not in V1". H18
  (CTO): passkey login and unlock are "not in V1". The B6.1 sentence and the removed labels follow ADR-017's table of owed
  changes. ADR-017 on `main` drops `ark-wrap/recovery`. The B5.7 sentence is that table's text: without it the spec would still ask for a wrap under the
  password. The hand-over is ADR-017 point 5 and ADR-009 point 8; its bytes are O-28. **New choices, for the CEO and
  the human cryptographer:** the sentences in B6.1 after the first, the rule against reuse, the one-role rule and the five `ark-key` labels. **Not reviewed by a cryptographer.**
  The list keeps `ark-wrap/device`, which B6.2 has today and ADR-017 keeps, but nothing uses it before Part 1b. `recovery/tls`, which ADR-017 names, is reserved and
  not in the list: see "Not before a human cryptographer". The roles of `thread-hmac` and `dir-hmac` are not stated anywhere (O-27), and how `edge-seal` is fed is open (O-13), so the registry records all three as open. The labels added are
  those of Changes 3, 7, 8 and 10; `inkfoldmail/v1/ark-wrap` was in B6.1 and missing from the list. Alternative: build all five factors
  as written, against H29 and H10.
- **Invariants and tests**: INV-3, INV-12. The registry test pins every string that the code holds, that no two are equal, and that no withdrawn string is
  present. A withdrawn string may appear in test code only. If this part is accepted alone, two places still use a withdrawn label until later text removes them: B5.10 (`ark-wrap/org`)
  and the WebAuthn line of B5.7 (`prf-salt`). Nobody may build either.

### Change 7: B6.1, new paragraph: the recovery wrap (O-06)
- **Now**: B6.1 wraps the ARK alone, and B6.2 gives the label inside
  "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`".
- **Proposed**: "The recovery wrap is a wrap of the ARK as the second paragraph of this section defines it, with the label
  `inkfoldmail/v1/recovery/wrap` as the HKDF `info`. Its plaintext is
  `LP(ark) ‖ LP(roster_fingerprint) ‖ LP(identity_pub)`, three fields of 32 bytes, 120 bytes in all. `ark` is the ARK. `roster_fingerprint` is the SHA-256 of the
  owner roster that the wrapping device has pinned, taken over the roster's signed bytes without the signatures. `identity_pub` is
  the install's Ed25519 identity key that the device has pinned. Any other form counts as a failure to open. The reader returns the three
  together, so that a recovering app pins the last two and never a roster or an identity key that the vault names."
- **Why**: the label **restates** X-7 point 2: "`inkfoldmail/v1/recovery/wrap` (the key that wraps the account key)". ADR-017's owed row for B6.2
  keeps that label and drops `ark-wrap/recovery`, so there is one label and no second step. The
  content **restates** ADR-017 point 3. What the fingerprint covers restates ADR-014 point 2 and X-27 point 3 ("without the
  signatures").
  **Inferred, not restated:** the SHA-256. ADR-014 point 2 says that the invite's `ck=` is "the hash of the roster" in force and does not name the hash there; it names SHA-256 for the
  hash that links one roster to the next. Also inferred: the 32-byte Ed25519 `identity_pub`, which rests on ADR-007 point 1 (proposed
  record). The order and the prefixes are a **new choice, for the CEO and the human cryptographer**. Alternative: the
  two pinned values in the associated data, which a recovering app could not read, since it does not know them yet.
  **Not reviewed by a cryptographer.** For that review: whether one recovery secret makes one recovery wrap, so that a new ARK or new pinned values need new words.
  Nothing here says so.
- **Invariants and tests**: INV-3, INV-12. A known answer; a plaintext of another length gives `Open`; a wrap made under
  `inkfoldmail/v1/ark-wrap/recovery` does not open. The wrap code takes the last two fields as 32 opaque bytes each, so it does not wait for
  the roster's field list (O-40).

### Change 8: B5.7 "Recovery", first sentence, and a new paragraph in B6.1: from words to keys (O-07)
- **Now**, B5.7: "24 BIP-39 words (256 bits) unwrap the ARK."
- **Proposed**, B5.7: "24 BIP-39 words (256 bits) unwrap the ARK, as B6.1 says."
- **Now**, B6.1: nothing.
- **Proposed**, B6.1: "The recovery secret is the 32 bytes of entropy that the 24 words encode in BIP-39, with its English word list. It is not the
  64-byte BIP-39 seed, and there is no passphrase. An unknown word, a count other than 24 or a wrong checksum is refused before
  anything is derived. The member's first device draws the 32 bytes at random. Each use below has 32 bytes of its own,
  `HKDF-SHA256(ikm = the 32 bytes, salt = account_uuid, info = label)`, expanded to 32 bytes:

  | Label | The 32 bytes are |
  |---|---|
  | `inkfoldmail/v1/recovery/wrap` | The XChaCha20-Poly1305 key of the recovery wrap itself. This is the HKDF step of the wrap, done once; the output is not a `factor_secret` |
  | `inkfoldmail/v1/recovery/sig` | The Ed25519 private key (seed) that signs recovery calls and the call that activates the account |
  | `inkfoldmail/v1/recovery/reset` | The Ed25519 private key (seed) of the member recovery key. Its public key is `recovery_pub` |"
- **Why**: the uses and the labels **restate** X-7 point 2 and ADR-017 point 3. The entropy as input, the salt and the Ed25519 seeds are a
  **new choice, for the CEO and the human cryptographer**. It takes the recommendation of row O-07: the words already carry 256 bits, and B6.1
  treats every `factor_secret` this way. So there is no password hashing here and no cost to set. Ed25519 follows B6.5. Alternative: the
  BIP-39 seed into the same function.
  **Not reviewed by a cryptographer.**
  **Taken out of part 1:** the derivation for `recovery/tls`, the key that a recovering app presents in TLS. It would be a P-256 key made from a KDF output, which is a construction that the spec does not
  name. It is not built before a cryptographer has looked. Also open: how typed words are accepted, and where the first device gets `account_uuid`. See "Open questions".
- **Invariants and tests**: known answers for the three labels from one public test entropy; the three labels give different output; another
  `account_uuid` gives other keys. The vectors also give the Ed25519 public key of each of the two seeds, so that nobody reads the 32 bytes as a scalar.

### Change 9: the device wrap (O-08)
Not proposed now. It is in "Part 1b, not proposed now" below, and accepting this request does not accept it.

### Change 10: B6.1, new paragraphs: keys wrapped under the ARK (O-09)
- **Now**: only the sentence of Change 11. No derivation, label, associated data or layout is given.
- **Proposed**: "The ARK is never an encryption key itself. Each key it wraps is sealed with XChaCha20-Poly1305 with a 16-byte tag, under the
  32-byte key `HKDF-SHA256(ikm = ARK, salt = account_uuid, info = label)`, with the same HKDF step and the same salt bytes as a wrap of the ARK (extract, then expand to 32 bytes;
  the 16 bytes of the UUID, without a prefix), and with
  `aad = "inkfoldmail/v1/ark-key" ‖ LP(layout) ‖ LP(account_uuid) ‖ LP(key_type) ‖ LP(key_version) ‖ LP(ark_version)`.

  | `key_type` (ASCII) | `label` | Plaintext |
  |---|---|---|
  | `openpgp` | `inkfoldmail/v1/ark-key/openpgp` | One OpenPGP transferable secret key: binary, not armoured, with no passphrase, holding the primary key and every subkey, the retired ones included |
  | `mek` | `inkfoldmail/v1/ark-key/mek` | The HPKE suite number of B6.6 as a big-endian u16, then the 32-byte private key: 34 bytes |
  | `thread-hmac` | `inkfoldmail/v1/ark-key/thread-hmac` | The key: 32 bytes |
  | `aik` | `inkfoldmail/v1/ark-key/aik` | The 32-byte Ed25519 private key (seed) |

  `key_version` and `ark_version` are u32. `key_version` is 1 for an account's first key of a type and rises by one each time that type's
  plaintext changes. A reader refuses 0.

  A stored key, `WrappedKey`, is `0x01 ‖ LP(key_type) ‖ LP(key_version) ‖ LP(ark_version) ‖ LP(nonce) ‖ LP(ct)`, with the same rules as a
  `WrappedArk`. `layout` is its first byte. The caller gives the `account_uuid`, the
  `key_type`, the ARK with its `ark_version`, and the lowest `key_version` it accepts, which is 1 when it knows no better. None of them may be left
  out. Before opening, the reader refuses, with `Refused`, an `ark_version` that is not the ARK's and a `key_version` of 0 or below the caller's lowest. It returns the key
  together with its `key_version`, and applies no other rule to a version. `ct` is 50 bytes for `mek`, 48 for `aik` and 48 for `thread-hmac`, and the reader
  refuses any other length. For `openpgp` it is the plaintext and 16 bytes more; its largest length is a number that the card states, and the caller's budget applies. After opening a `mek`, a suite number
  that B6.6 does not list counts as a failure to open (`Open`), and no key is returned."
- **Why**: **new choice, for the CEO and the human cryptographer**, labels included. **Not reviewed by a cryptographer.** It takes the recommendation of row O-09: the B6.1 pattern with
  the ARK as input and one label for each type, so that one key has one use. The suite number is in the MEK's plaintext because both suites
  have 32-byte private keys, and a reader could not tell them apart. No source has a
  `key_version`, its width or its first value; it is a u32 for the reason in Change 3.
  Alternative: the ARK as the encryption key, with the type in the associated data only.
  The version of the ARK is compared for equality, because the caller holds the ARK and knows its version. The 32 bytes for `thread-hmac` are a new choice
  (*judgment*: a key as long as the hash's output is the usual advice for HMAC, *recalled* from RFC 2104). See open question 2.
  **Not answered:**
  - The index key. No source says what it is for (AF-24, O-10), so it gets no type and no label, and Change 11 takes it out of the sentence.
  - The public half of the MEK. The plaintext holds the private key only, and the HPKE module has no function that gives the public key from it. After a recovery a client can
    open envelopes but cannot check the opened key against `mek_pub` in the KeyBundle.
  - A replaced MEK has no place, and two devices can each write version *n* + 1. Both are storage questions (SCR-006).
  - Nothing can make the `openpgp` plaintext yet: no function in `inkfold-pgp` writes a secret key out. The plaintext must include each subkey's binding signature, because that crate checks them.
- **Invariants and tests**: INV-3. The associated data is 94 bytes for `openpgp`, 90 for `mek`, 98 for `thread-hmac` and 90 for `aik`. A stored
  `mek` is 126 bytes, a stored `aik` is 124 and a stored `thread-hmac` is 132. A known answer for each type; a `mek` with an unknown suite gives `Open` and no key; a key of one type does not open as another; a changed byte in each field fails.
  Where the vault keeps these is not stated anywhere: the schema has no column for them (SCR-006).

### Change 11: B6.1, first paragraph: no device-list key (O-11)
- **Now**: "It wraps the OpenPGP secret key, the MEK, the index key, the device-list key, the thread-HMAC key and the AIK (E-3)."
- **Proposed**: "It wraps the OpenPGP secret key, the MEK, the thread-HMAC key and the AIK. The AIK also signs the device list: there is no
  separate device-list key. An index key is not defined, and nothing wraps one until it is."
- **Why**: **restates** ADR-003 point 1 ("One key: the AIK"), and its owed row for B6.1 gives the first sentence, but with the index key still in it. Taking that
  key out is a **new choice**: Change 10 has no type for it. E-3 recommends the same: "One key, unless
  review finds a reason to separate them." Accepting this closes E-3. Alternative: two keys, which the same devices would hold under the same ARK.
  **Not reviewed by a cryptographer.**
- **Invariants and tests**: INV-16. `key_type` has no value for a device-list key or an index key. The labels of the objects that the AIK signs are not in
  this part, so nothing signs with it yet.

## No rollback protection in part 1

**An old wrap opens.** The vault can keep an old `WrappedArk` or an old `WrappedKey` and serve it again. It opens cleanly, with no error. The versions are authenticated, but
that shows only that a blob was once genuine.

- An old recovery wrap opens with the words it was made under. A recovering app then gets the old ARK, the old roster fingerprint and the old identity key.
- An old wrapped key of the same type, under the same ARK, opens too: an old AIK seed, or an OpenPGP key without its newest subkey. The device then works with stale keys.
- The floor in Changes 4 and 10 is a required input and nothing more. The reader compares a version with it and passes the version back. A caller that knows no better passes 1, and
  then every old blob is accepted.
- Nothing says where a caller learns the true floor. A fresh app with only the words cannot know it.
- It is not said either whether older versions are kept side by side.

Closing this is key replacement: row O-12 (design C, request 5). **O-12 is not designed.** This part does not design it, and no code may add a rule of its own. Until then, a claim that
these wraps resist an old copy is false.

## Part 1b, not proposed now

The device wrap (O-08), which was Change 9. **Accepting this request does not accept it, and T03 does not build it.** It is kept here so that the work is not lost. **Not reviewed by a cryptographer.**

- **Now** in the spec: the only words are "the device keychain" in B6.1's list of factors, and the label `inkfoldmail/v1/ark-wrap/device` in B6.2.
- **The draft**: "The factor secret of a device is 32 random bytes that the device makes for itself. It is an item of the platform's
  key store, bound to that device, and never leaves it. The plaintext of the device wrap is the 32 bytes of the ARK and nothing
  else. The wrap stays on the same device. It is never sent to the vault and is never in `wrapped_arks`. When the item is deleted, the wrap
  is useless."
- **Its inputs to Changes 3 and 4**: `factor_secret` is the device's 32-byte secret, `label` is `inkfoldmail/v1/ark-wrap/device`, `factor_kind` is the 6 ASCII bytes `device`, and `factor_id` is
  the 16 bytes of `device_id`. The associated data would be 106 bytes, `ct` 48 and the stored wrap 139.
- **What it rests on**: ADR-017's owed rows for B6.1 and B6.2 keep the factor and its label. ADR-017 point 1 says the ARK is "in the key store of each trusted device"; the draft reads that as
  a key store that holds the secret which opens the ARK. Row O-08 recommends neither option.
- **Its weakness**: an item that can be read out of the key store is protected by software only, and the ARK is in the app's memory either way. The wrap never leaves the device, so
  binding it to `device_id` stops nothing that an attacker can do (*judgment*).
- **The other option**: the ARK itself in the key store, with no device wrap. Then the label goes too.

Open questions, all to be answered before it is proposed:

1. **Who makes `device_id`, and when?** No source found says (*observed*: the check searched the spec and the records for the name). The first device must store the ARK before anything has left it
   (ADR-017 point 4), so it cannot wait for the vault to assign one. The check suggests that the device draws 16 random bytes itself, before it makes the wrap.
2. **Sync and backups.** "Never leaves it" does not say that the item is kept out of the platform's sync and out of backups. That is the property that matters. The check suggests saying it.
   Whether each platform can do it is not checked.
3. **Is there a device wrap at all**, or is the ARK kept in the key store directly? For the cryptographer and the client cards.

## What this does not change

- "32 random bytes" for the ARK, XChaCha20-Poly1305, HKDF-SHA256, the salt, a label for each factor, and random 192-bit nonces.
- The HPKE suites (B6.6) and the merged module, OpenPGP (B6.4), the signature scheme (B6.5).
- "ARK unwrap code is never linked into a vault binary" (B4).

## Effects elsewhere

- **SCR-004, B5.2 step 7**: the byte order of `LP` in the edge seal is not settled here. ADR-003's owed row proposes big-endian there too, and two orders for one name would be a
  trap (*judgment*). SCR-004 decides, with the rest of the edge seal (O-13) and the integers of the `"VE"` header (O-15).
- **SCR-004, B5.1 and B5.3**: the stored-as-signed rule of Change 2 says how those sections carry signed objects (`signed: Vec<u8>`), and they must agree with it.
- **SCR-001, INV-3**: "only `WrappedArk` types" must also name `WrappedKey`.
- **SCR-006, B5.5**: `wrapped_arks` holds a recovery `WrappedArk`. ADR-009 also needs the column to be able to be empty, and a
  place for a wrap that was set aside. `WrappedKey` needs a place too.
- **The rest of SCR-007, B5.7**: Change 6 replaces the sentence on a password change. The PRF salt of the WebAuthn line is still there. ADR-017 has the owed text.
- **SCR-009, B5.10**: still describes the organisation wrap and its label.
- **SCR-011, change 1**: puts the unwrap code in `inkfold-crypto` and bans the crate from the vault binaries. Where the code lands is not settled: O-37, under
  "Needed before the build that is not in this request".
- **`spec/crypto.md`**: sections 3, 4.1 to 4.3, 4.12, 5, 8 and 9 follow once this is accepted. Owed before that: K-10, K-38, O-17, O-18, O-37, O-40 and section 10 still speak of
  branches that are now on `main`, and sections 2, 3 and O-40 must be read again against the rewritten records. **`spec/wire/`** repeats the two layouts and does not define them again.
- **ADR-003 and ADR-017**: this follows their text on `main`. Both are proposed. If that text changes, read Changes 1, 6, 7 and 11 and Part 1b again.

## Open questions

1. **The TLS half of the recovery identity** (O-07). Not in part 1, and not built before a cryptographer. That it is P-256 is inferred: ADR-009 states it for invites. Recommendation: the cryptographer names a published method with
   vectors, the same one for invites and links (O-28). This request names none. It does not block T03.
2. **The length of the thread-HMAC key** (O-27). Change 10 proposes 32 bytes, and accepting it sets the number. For the CEO, on the cryptographer's advice. Recommendation: 32 bytes. How the key is used stays open.
3. **The largest `WrappedKey` of type `openpgp`**. This request sets no number. Card T03 states it, because every parser takes a `Budget` and an OpenPGP key grows with
   its retired subkeys. Recommendation: the CTO sets it when the card is released. Every other layout has a fixed length.
4. **How typed words are accepted** (Change 8). No source says whether case and extra spaces matter or whether four-letter abbreviations are accepted, which copy of the English word list counts (it is not pinned by a hash), or
   which card owns the step from words to entropy. It changes no derived byte, only what two clients accept. For the CEO and the cryptographer; it does not block T03.
5. **Where the first device gets `account_uuid`** (Change 8). It is the salt, so the device needs it before it derives anything, and ADR-017 point 4 says that nothing leaves the
   device before the words are entered again. The invite link of B5.10 carries no account id. For the CEO and the cryptographer. A vault that chooses the value does HKDF no harm, because the input
   has 256 bits (the reviewer's judgment). It does not block T03, which takes the value as an input.

## Not in this part

`scr/README.md` lists more under 007. This part proposes nothing for the first two, and only the label and the factor for the third:

- **Key replacement after a theft**: O-12, and with it all protection against an old copy. This includes when `ark_version` rises, which keys a reset replaces, how long old ones are kept, and what ties a wrap to its
  reset.
- **The TPM seal**: O-25, the edge's key file, and O-33, what unlocks `ServerSetup`.
- **Removal of organisation recovery**: O-39. Change 6 restates H10 for the wrap: the organisation key is no factor, and its label is withdrawn.
  Everything else stays for later: FR-19, INV-12, B5.10, the `org_recovery` table, the Shamir split in B6.7, and card T36.

The rest of B5.7 (WebAuthn, tokens: O-34 and O-35) and of B6 waits for the later parts too.

## What card T03 may build, in order

With test keys only. Part 1 is accepted for that (see the status line), so a pull request that builds it may merge on its evidence.
Changes 3 to 10 can be written before the vectors exist, but not accepted by the card, whose acceptance is vectors.

1. **Changes 1 and 2**: `LP`, the field encoders and the strict reader, under a budget. No cryptography. Card T33 needs the same two.
2. **Change 6**: the label strings and their roles. Part 1 uses 13 of them: `ark-wrap`, `recovery/{wrap,sig,reset}`, `ark-key`, `ark-key/{openpgp,mek,thread-hmac,aik}`, `thread-hmac`,
   `envelope`, `submission` and `edge-seal`, each after `inkfoldmail/v1/`. Not in the code yet: `ark-wrap/device` (Part 1b), `push-preview` and `feedback` (deferred), `dir-hmac` (in doubt, O-27), `recovery/tls` (reserved)
   and `inkfoldmail/opaque/v1` (in another crate for now, O-37). The signature labels wait for the records (O-40).
3. **Change 5**: the nonce rule, once `getrandom` is allowed on every target.
4. **Changes 3 and 4, with Change 7**: the wrap core and the recovery wrap. The 120 bytes are taken as given: the roster fingerprint and the identity key are 32 opaque bytes each.
5. **Change 8**: three HKDF outputs from the 32 bytes of entropy, for `recovery/wrap`, `recovery/sig` and `recovery/reset`.
6. **Change 10**: `mek`, `aik` and `thread-hmac`, with their lengths checked, and the suite number of `mek`; `openpgp` as opaque bytes under a budget, with the largest length that the card states.
7. **Change 11**: nothing to build. `key_type` has no value for a device-list key or an index key.

The wasm and iOS builds hold for every step. Wrap and unwrap stay in one module of their own, and the encodings and the registry in another, so that the answer to O-37 is two file moves.

Not in T03: the device wrap, signed objects, the edge seal, HMACs, the schema, and anything in a key store.

## Not before a human cryptographer

None of these is built or done until a human cryptographer has looked. Test keys do not change that:

- Any derivation of `recovery/tls`, or of any P-256 key from a KDF output.
- Any rule that accepts or refuses on a version, beyond passing a floor through: key replacement, O-12.
- The hand-over seal of the ARK to a new device (O-28).
- An index key.
- Turning words into entropy, with its word list (open question 4).
- Any public way to supply a nonce.
- Any use of these wraps with keys that are not test keys (B6.9).

Built already, and also for the cryptographer: the HMAC-DRBG of `hpke-rs-libcrux`, through which the merged HPKE module draws its keys and its encapsulations. B6 does not name it. Accepting Change 5 sanctions it
knowingly.

## Needed before the build that is not in this request

- **Three crates.** `inkfold-crypto` does not depend on any of them today. B4 lists them for this crate, but an engineer may not add one: the CTO decides at gate G3. What `Cargo.lock` holds
  (*measured*, `main` at `7fd349c`):

  | Crate | In `Cargo.lock`? |
  |---|---|
  | `chacha20poly1305` | **No.** `chacha20` and `libcrux-chacha20poly1305` are there, and they are other crates |
  | `hkdf` | Yes, twice: 0.12.4 (through `opaque-ke`) and 0.13.0 (through `pgp` and `elliptic-curve`) |
  | `sha2` | Yes, twice: 0.10.9 (through `inkfold-authsvc` and `voprf`) and 0.11.3 (through `pgp`, `mail-auth` and others) |

- **`getrandom` in `inkfold-crypto` on every target.** The nonce comes directly from the system's source (Change 5). B4's line for this crate does not list `getrandom`; `xtask/layers.txt` notes it as "for wasm32 only",
  and `Cargo.toml` has it for wasm32 only. B4's line must name it for every target, and the CTO decides the dependency at G3. This request does not change B4.
- **Who does it.** Part 1 is accepted, so the CTO's side (an agent that is not the T03 engineer) now rewrites sections 4.1 and 4.2 of `spec/crypto.md` from this text, pins the published vectors and makes
  `vectors/ark.json`. Card T03b is not released before those are on `main`.
- **`vectors/ark.json`**, and the published vectors in the table below. By `spec/crypto.md` section 6 no vector is made before its construction says "Exact: yes", so not before this is
  accepted and sections 4.1 and 4.2 of that file are rewritten from it.
- **O-37: where the code lands.** `xtask/layers.txt` says "never vault-core inkfold-crypto" and "never vault-auth inkfold-crypto". The vault must check AIK signatures (ADR-003 point 4) through
  `inkfold-keybundle`, which depends on `inkfold-crypto` (B4). So the vault needs the code of Changes 1 and 2 and the label registry, and may not link the crate that holds them. O-37 therefore decides
  where step 1 lands, not only where the unwrap goes.

**Vectors owed.** Engineers do not write in `vectors/`; the CTO's side makes them. How they are cross-checked is O-41.

| File | Content | State |
|---|---|---|
| `vectors/ark.json` | Encodings: a case for each line of Change 2. Derivation: the three recovery labels. The Ed25519 public key of each of the two seeds. Wraps: one recovery wrap and one key of each type, each with its inputs, wrap key, fixed nonce, associated data and stored bytes. Refusals and failures to open, each with the error it gives: a changed byte in each field, a wrong label, a wrong length, bytes left over, another first byte, an unexpected `factor_id` or `key_type`, a version of 0 or below the floor, an `ark_version` that is not the ARK's, an unknown suite in a `mek` | Named by B6.8. Not made |
| `vectors/third-party/hkdf/rfc5869.txt` | Published HKDF-SHA256 test cases | File name proposed here. Not pinned |
| `vectors/third-party/xchacha20poly1305/draft-irtf-cfrg-xchacha-03.txt` | The published XChaCha20-Poly1305 example | File name and draft proposed here. Not pinned |
| `vectors/third-party/bip39/` | Published BIP-39 cases with 24 English words, and the word list | Directory proposed here. Not pinned. Not needed for T03: owed to the card of open question 4 |

Every key in `vectors/ark.json` comes from a public seed listed in `vectors/` (ADR-020 point 6). The file lists every input in full, in
hexadecimal. Where an input is made from a seed, the file names the function. The `thread-hmac` case has a key of 32 bytes.

## Not checked

- No code was run and no vector was computed. The byte counts above were added up from the layouts by a script, and the check recomputed them by hand.
- No outside standard was opened: BIP-39, RFC 2104, RFC 5869, RFC 8032, RFC 9580 and the XChaCha20 draft are cited from memory. Pinning their vectors is the check.
- Whether `chacha20poly1305`, `hkdf` and `rPGP` offer exactly these operations.
- Whether the platforms' key stores can hold a device secret as Part 1b asks.
- Whether the wasm32 build of a reader would accept a length that wraps, as Change 2 fears.
- Whether the built code keeps a panic from a failed random source inside one request. Change 5 describes the panic and does not judge it.
- Of the rewritten records, ADR-003 and ADR-017 were read. ADR-001, ADR-002, ADR-007, ADR-009 and ADR-014 were read only where they
  concern the recovery keys, the wrap, the roster and the identity key. The redesigns were searched and not read through.
