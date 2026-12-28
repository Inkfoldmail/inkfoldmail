# SCR-007, part 1: the ARK and what it wraps

- Status: Draft
- Date: 2026-12-28
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.7 (one sentence), B6.1, B6.2, B6.3, and a new B6.12
- Protected parts touched: the cryptographic design (B0.9). Every change below is a change to it
- Human review needed: CEO, and the human cryptographer of B6.9
- Sources: `spec/crypto.md` section 8, rows O-01 to O-09 and O-11; CEO decisions H10 and H29; CTO decision H18; rulings
  X-7, X-14 and X-27; ADR-003 and ADR-017 as rewritten on the branch `14-adr-rewrite`; ADR-009 on the same branch;
  findings AF-14 and AF-24

## Summary

Card T03 cannot be built today, because two engineers would not get the same bytes from B6.1. This part fixes those bytes: how
fields are encoded, how the account root key (ARK) is wrapped under a member's recovery words and under a device, and how the ARK
wraps the account's other keys. It also brings B6.1 and B6.2 in line with the decisions that a password unlocks nothing and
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
| O-05 | 6 | Which factors go restates H29 and H10 (decided, CEO) and H18 (decided, CTO). Dropping `ark-wrap/recovery` follows ADR-017 (proposed record, on `14-adr-rewrite` only). The `ark-key` labels and the rule against reuse are new choices |
| O-06 | 7 | Label and content restate X-7 point 2 (ruling) and ADR-017 point 3 (proposed record). The layout is a new choice, and three inputs are inferred |
| O-07 | 8 | New choice. The key for TLS is not answered |
| O-08 | 9 | The factor restates ADR-017's owed text (proposed record). The construction is a new choice |
| O-09 | 10 | New choice. The index key is not answered |
| O-11 | 11 | Restates ADR-003 point 1 (proposed record) and the recommendation in E-3 |

## Changes

No two Changes replace the same words. With all of them applied, B6.1 reads in this order: Change 11, 3, 4, 6, 7, 8, 9, 10.

In the proposed text `‖` is concatenation, and a quoted label is its ASCII bytes with no terminator and no length prefix.

### Change 1: new B6.12 "Encodings", first paragraph: the length prefix (O-01)
- **Now**: B6 has no such section. The only words are in B5.2 step 7: "where `LP` is a u64 length prefix".
- **Proposed**: "### B6.12 Encodings

  `LP(x)` is the number of bytes in `x`, as an unsigned 64-bit big-endian integer (8 bytes), followed by the bytes of `x`. This
  holds for every use of `LP` in B6. For an empty `x` it is eight zero bytes."
- **Why**: restates ADR-003 point 2 on `14-adr-rewrite` ("the length of `x` as a big-endian u64 followed by `x`"). B5.2 step 7 is part of
  the sealing format, which B0.9 protects by itself, so it keeps its own `LP` question for SCR-004. This Change also answers a question in `spec/crypto.md` 3.5: some labels are the start of
  others. After a label comes either the end of the input or an `LP`, whose first byte is zero for any field shorter than 2^56
  bytes. No label contains a zero byte, so a label followed by fields can never be read as a longer label.
  Alternative: little-endian. It loses that property, and no source names it.
- **Invariants and tests**: known answers for a field of 0, 1 and 256 bytes. INV-3 and INV-16 rest on it.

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
  over the bytes it received and then reads the fields from those same bytes. It never encodes the object again. A
  reader refuses a length that runs past the end of the input, a field of the wrong width, a missing field, text that is not valid UTF-8, any other value
  where a table gives fixed ones, and bytes left over."
- **Why**: the prefix for each field restates X-27 point 4 ("Each field has its own length prefix. The older form, one prefix over the
  whole payload, goes."). The table, the rule that a signed object is stored as it was signed, and the list of refusals are
  each a **new choice, for the CEO and the human cryptographer**. The table and the stored-as-signed rule take the recommendation of row O-02. Alternative: each field is its postcard encoding, which makes signed bytes depend on a
  serialiser's format. The exception for outside standards restates X-27 point 2.
- **Invariants and tests**: a known answer for each line of the table, and a refusal test for each refusal. This Change gives
  no signed object its field list: those wait (O-40).

### Change 3: B6.1, second paragraph: the key and the associated data of a wrap (O-03)
- **Now**: "Each wrap uses XChaCha20-Poly1305 under `HKDF-SHA256(factor_secret, salt = account_uuid, info = label)`, with `aad = "inkfoldmail/v1/ark-wrap" ‖ account_uuid ‖ factor_kind ‖ factor_id ‖ ark_version`."
- **Proposed**: "Each wrap of the ARK uses XChaCha20-Poly1305 with a 16-byte tag, under the 32-byte key
  `HKDF-SHA256(ikm = factor_secret, salt = account_uuid, info = label)` (extract, then expand to 32 bytes), with
  `aad = "inkfoldmail/v1/ark-wrap" ‖ LP(layout) ‖ LP(account_uuid) ‖ LP(factor_kind) ‖ LP(factor_id) ‖ LP(ark_version)`, encoded as in B6.12.

  | Input | Recovery wrap | Device wrap |
  |---|---|---|
  | `factor_secret` | The 32 bytes of entropy behind the recovery words | The 32-byte secret of the device |
  | `label` | `inkfoldmail/v1/recovery/wrap` | `inkfoldmail/v1/ark-wrap/device` |
  | `layout` | The one byte `0x01`, the first byte of the stored wrap | The same |
  | `account_uuid` | The 16 bytes of the account's UUID | The same |
  | `factor_kind` | The 8 ASCII bytes `recovery` | The 6 ASCII bytes `device` |
  | `factor_id` | The empty byte string, so its `LP` is eight zero bytes. It is not an absent field | The 16 bytes of the device's `device_id` |
  | `ark_version` | u32 | u32 |

  `ark_version` is 1 for an account's first ARK. A reader refuses 0. The salt is the same 16 bytes, without a prefix."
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
- **Invariants and tests**: INV-3. A known answer for each wrap. A changed byte in each field, a changed label and another
  account's UUID are each refused or fail to open. The associated data is 92 bytes for the recovery wrap and 106 for the device wrap.

### Change 4: B6.1, new paragraph after it: the bytes of a stored wrap (O-04)
- **Now**: nothing in B6. The only words are the column in B5.5: "`wrapped_arks BLOB NOT NULL`".
- **Proposed**: "A stored wrap, `WrappedArk`, is
  `0x01 ‖ LP(factor_kind) ‖ LP(factor_id) ‖ LP(ark_version) ‖ LP(nonce) ‖ LP(ct)`. The first byte is `layout`. `nonce` is
  24 bytes. `ct` is the ciphertext followed by its 16-byte tag: 136 bytes for a recovery wrap and 48 for a device wrap.

  The caller gives the reader the `account_uuid`, the `factor_kind` and the `factor_id` that it expects: the empty one for a recovery wrap, its own
  `device_id` for a device wrap. It may also give the `ark_version` it expects, or the lowest it accepts. Before opening, the reader
  refuses any other first byte, a field that is not what the caller expects, a `ct` of another length, and everything B6.12 refuses. It then
  opens the wrap with associated data built from those values. The `account_uuid` is not in the stored bytes. A refusal before opening and a failure to
  open are two different errors. Neither carries data, the second does not say why, and neither gives any plaintext."
- **Why**: **new choice, for the CEO and the human cryptographer**. It takes the recommendation of row O-04, one versioned structure.
  It is written out by hand, as the envelope's `"VE"` header is, so that the bytes do not depend on a serialiser. The caller
  states what it expects, because a field read from the blob proves only that the blob agrees with itself. The two errors follow the merged HPKE module, which
  tells a wrong length from a message that did not open. Alternative: one database row for each wrap, with a column for each field.
- **Invariants and tests**: INV-3 ("only `WrappedArk` types"). Known answers; each refusal; a fuzz target for the reader. INV-3's words name `WrappedArk` only, and the vault also holds the
  `WrappedKey` of Change 10: SCR-001 owes that wording. A stored recovery wrap is 213 bytes and a device wrap is 139. This fixes one wrap, not the column: how the column holds none, or one
  that was set aside, is SCR-006's (see "Effects elsewhere").

### Change 5: B6.3: where the nonce comes from (O-04)
- **Now**: "Random 192-bit nonces for XChaCha20."
- **Proposed**: "Random 192-bit nonces for XChaCha20: 24 bytes from the operating system's random source (in a browser, the browser's
  cryptographic one), drawn again for every seal and never supplied by a caller. If that source fails, nothing is sealed
  and the caller gets an error. The ARK and every other random key come from the same source, with the same rule."
- **Why**: the spec names neither the source nor the failure. **New choice, for the CEO and the human cryptographer**. It is what the merged
  HPKE module does (card T04). Alternative: a nonce derived from the inputs, which reopens B6.3.
- **Invariants and tests**: a random source that fails gives an error and no output. Two seals of the same input differ. A nonce can be
  fixed only in a build with B4's `test-vectors` feature, which no product build turns on.

### Change 6: B6.1, "Factors", and the list in B6.2 (O-05, and the labels of every Change)
- **Now**, B6.1: "Factors: the OPAQUE export key, a passkey PRF output, the recovery key, the device keychain, and optionally the ORK (an HPKE wrap, B5.10)."
- **Proposed**, B6.1: "Factors: the recovery key and the device keychain. No other factor wraps the ARK at rest in V1: not the password, not a
  passkey, and no key of an owner or an administrator. The one seal of the ARK in transit is the hand-over to a new device over a device link, which is
  defined elsewhere."
- **Now**, B6.2: "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`, `inkfoldmail/v1/thread-hmac`, `inkfoldmail/v1/envelope`, `inkfoldmail/v1/push-preview`, `inkfoldmail/v1/submission`, `inkfoldmail/v1/feedback`, `inkfoldmail/v1/dir-hmac`, `inkfoldmail/v1/edge-seal`, `inkfoldmail/v1/prf-salt`, `inkfoldmail/opaque/v1`."
- **Proposed**, B6.2: "`inkfoldmail/v1/ark-wrap`, `inkfoldmail/v1/ark-wrap/device`, `inkfoldmail/v1/recovery/{wrap,tls,sig,reset}`,
  `inkfoldmail/v1/ark-key`, `inkfoldmail/v1/ark-key/{openpgp,mek,thread-hmac,aik}`, `inkfoldmail/v1/thread-hmac`, `inkfoldmail/v1/envelope`,
  `inkfoldmail/v1/push-preview`, `inkfoldmail/v1/submission`, `inkfoldmail/v1/feedback`, `inkfoldmail/v1/dir-hmac`, `inkfoldmail/v1/edge-seal`,
  `inkfoldmail/opaque/v1`.

  Withdrawn, and not to be used again for anything else: `inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,org}` and
  `inkfoldmail/v1/prf-salt`."
- **Why**: that the password, passkey and organisation factors go **restates decisions**. H29 (CEO): "A password logs in and does nothing more." H10 (CEO): organisation recovery is "not in V1". H18
  (CTO): passkey login and unlock are "not in V1". The B6.1 sentence and the removed labels follow ADR-017's table of owed
  changes on `14-adr-rewrite`. Dropping `ark-wrap/recovery` is in
  that branch's text only: ADR-017 on `main` does not drop it. The hand-over is ADR-017 point 5 and ADR-009 point 8; its bytes are O-28. **New choices, for the CEO and
  the human cryptographer:** the second sentence in B6.1, the rule against reuse and the five `ark-key` labels. The labels added are
  those of Changes 3, 7, 8 and 10; `inkfoldmail/v1/ark-wrap` was in B6.1 and missing from the list. Alternative: build all five factors
  as written, against H29 and H10.
- **Invariants and tests**: INV-3, INV-12. The registry test pins every string that the code holds, that no two are equal, and that no withdrawn string is
  present. If this part is accepted alone, two places still use a withdrawn label until later text removes them: B5.10 (`ark-wrap/org`)
  and the WebAuthn line of B5.7 (`prf-salt`). Nobody may build either.

### Change 7: B6.1, new paragraph: the recovery wrap (O-06)
- **Now**: B6.1 wraps the ARK alone, and B6.2 gives the label inside
  "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`".
- **Proposed**: "The recovery wrap has the label `inkfoldmail/v1/recovery/wrap`, in the one HKDF step of the paragraph above. Its plaintext is
  `LP(ark) ‖ LP(roster_fingerprint) ‖ LP(identity_pub)`, three fields of 32 bytes, 120 bytes in all. `ark` is the ARK. `roster_fingerprint` is the SHA-256 of the
  owner roster that the wrapping device has pinned, taken over the roster's signed bytes without the signatures. `identity_pub` is
  the install's Ed25519 identity key that the device has pinned. A reader refuses any other length and returns the three
  together, so that a recovering app pins the last two and never a roster or an identity key that the vault names."
- **Why**: the label **restates** X-7 point 2: "`inkfoldmail/v1/recovery/wrap` (the key that wraps the account key)". ADR-017's owed row for B6.2 on
  `14-adr-rewrite` keeps that label and drops `ark-wrap/recovery`, so there is one label and no second step. The
  content **restates** ADR-017 point 3. The fingerprint is a SHA-256 because the invite's `ck=` is
  both "the fingerprint of the roster" (ADR-001's owed row for B5.10) and "the SHA-256 of roster 1" (ADR-014 point 2 on `main`; the branch
  says "the hash of the roster in force"). What it covers restates X-27 point 3 ("without the signatures").
  **Inferred, not restated:** the SHA-256, since the branch does not name the hash; and the 32-byte Ed25519 `identity_pub`, which rests on ADR-007 point 1 (proposed
  record). The order and the prefixes are a **new choice, for the CEO and the human cryptographer**. Alternative: the
  two pinned values in the associated data, which a recovering app could not read, since it does not know them yet.
- **Invariants and tests**: INV-3, INV-12. A known answer; a plaintext of another length is refused; a wrap made under
  `inkfoldmail/v1/ark-wrap/recovery` does not open. The wrap code takes the last two fields as 32 opaque bytes each, so it does not wait for
  the roster's field list (O-40).

### Change 8: B5.7 "Recovery", first sentence, and a new paragraph in B6.1: from words to keys (O-07)
- **Now**, B5.7: "24 BIP-39 words (256 bits) unwrap the ARK."
- **Proposed**, B5.7: "24 BIP-39 words (256 bits) unwrap the ARK, as B6.1 says."
- **Now**, B6.1: nothing.
- **Proposed**, B6.1: "The recovery secret is the 32 bytes of entropy that the 24 words encode in BIP-39, with its English word list. It is not the
  64-byte BIP-39 seed, and there is no passphrase. An unknown word, a count other than 24 or a wrong checksum is refused before
  anything is derived. The member's first device draws the 32 bytes at random. Each use has 32 bytes of its own,
  `HKDF-SHA256(ikm = the 32 bytes, salt = account_uuid, info = label)`, expanded to 32 bytes:

  | Label | The 32 bytes are |
  |---|---|
  | `inkfoldmail/v1/recovery/wrap` | The XChaCha20-Poly1305 key of the recovery wrap itself. This is the HKDF step of the wrap, done once; the output is not a `factor_secret` |
  | `inkfoldmail/v1/recovery/sig` | The Ed25519 private key (seed) that signs recovery calls and the call that activates the account |
  | `inkfoldmail/v1/recovery/reset` | The Ed25519 private key (seed) of the member recovery key. Its public key is `recovery_pub` |

  `inkfoldmail/v1/recovery/tls` is reserved for the key that a recovering app presents in TLS. How that key is derived is not decided, and
  nothing derives it until it is."
- **Why**: the uses and the labels **restate** X-7 point 2 and ADR-017 point 3. The entropy as input, the salt and the Ed25519 seeds are a
  **new choice, for the CEO and the human cryptographer**. It takes the recommendation of row O-07: the words already carry 256 bits, and B6.1
  treats every `factor_secret` this way. So there is no password hashing here and no cost to set. Ed25519 follows B6.5. Alternative: the
  BIP-39 seed into the same function.
  **Not answered:** `recovery/tls`. ADR-009 states a P-256 key for invites. For recovery that is inferred, and no source says how one comes out of a KDF.
  Also open: how typed words are accepted, and where the first device gets `account_uuid`. See "Open questions".
- **Invariants and tests**: known answers for the three labels from one public test entropy; the four labels give different output; another
  `account_uuid` gives other keys.

### Change 9: B6.1, new paragraph: the device wrap (O-08)
- **Now**: the only words are "the device keychain" in B6.1's list of factors.
- **Proposed**: "The factor secret of a device is 32 random bytes that the device makes for itself. It is an item of the platform's
  key store, bound to that device, and never leaves it. The plaintext of the device wrap is the 32 bytes of the ARK and nothing
  else. The wrap stays on the same device. It is never sent to the vault and is never in `wrapped_arks`. When the item is deleted, the wrap
  is useless."
- **Why**: that the factor stays, with its label, **restates** ADR-017's owed rows for B6.1 and B6.2 on `14-adr-rewrite`. Its construction is a
  **new choice, for the CEO and the human cryptographer**: row O-08 recommends neither option, and this one keeps B6.1 as it is. It rests on a reading:
  ADR-017 point 1 says the ARK is "in the key store of each trusted device", and here the key store holds the secret that
  opens it. The vault still holds one wrap only, as that record's test asks. **The weakness, for the cryptographer:** an item that can be read out of the key
  store is protected by software only, and the ARK is in the app's memory either way, so this gains little over storing the ARK directly. Alternative: the ARK itself in the key store, with
  no device wrap and no label. Then Change 3 loses a column and Change 6 a label.
- **Invariants and tests**: INV-3. A known answer; a wrap for one `device_id` is refused before opening when the caller expects another,
  also with the same device secret. Whether each client platform
  can keep such an item is for the client cards.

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
  | `thread-hmac` | `inkfoldmail/v1/ark-key/thread-hmac` | The key. Its length is a number to set |
  | `aik` | `inkfoldmail/v1/ark-key/aik` | The 32-byte Ed25519 private key (seed) |

  `key_version` and `ark_version` are u32. `key_version` is 1 for an account's first key of a type and rises by one each time that type's
  plaintext changes. A reader refuses 0.

  A stored key, `WrappedKey`, is `0x01 ‖ LP(key_type) ‖ LP(key_version) ‖ LP(ark_version) ‖ LP(nonce) ‖ LP(ct)`, with the same rules as a
  `WrappedArk`. `layout` is its first byte. The caller gives the `account_uuid` and the `key_type` that it expects, and may give the `key_version` and the `ark_version` that it expects, or the
  lowest it accepts. `ct` is 50 bytes for `mek` and 48 for `aik`; for the other two it is the plaintext and 16 bytes more. After opening a `mek`, the reader refuses a suite
  number that B6.6 does not list, and returns no key."
- **Why**: **new choice, for the CEO and the human cryptographer**, labels included. It takes the recommendation of row O-09: the B6.1 pattern with
  the ARK as input and one label for each type, so that one key has one use. The suite number is in the MEK's plaintext because both suites
  have 32-byte private keys, and a reader could not tell them apart. No source has a
  `key_version`, its width or its first value; it is a u32 for the reason in Change 3.
  Alternative: the ARK as the encryption key, with the type in the associated data only.
  **Not answered:** the index key. It stays in the sentence of Change 11, but no source says what it is for (AF-24, O-10), so it gets no type and no label.
- **Invariants and tests**: INV-3. The associated data is 94 bytes for `openpgp`, 90 for `mek`, 98 for `thread-hmac` and 90 for `aik`. A stored
  `mek` is 126 bytes and a stored `aik` is 124. A known answer for each type; a `mek` with an unknown suite is refused; a key of one type does not open as another; a changed byte in each field fails.
  Where the vault keeps these is not stated anywhere: the schema has no column for them (SCR-006).

### Change 11: B6.1, first paragraph: no device-list key (O-11)
- **Now**: "It wraps the OpenPGP secret key, the MEK, the index key, the device-list key, the thread-HMAC key and the AIK (E-3)."
- **Proposed**: "It wraps the OpenPGP secret key, the MEK, the index key, the thread-HMAC key and the AIK. The AIK also signs the device list: there is no
  separate device-list key."
- **Why**: **restates** ADR-003 point 1 ("One key: the AIK"), and its owed row for B6.1 gives the first sentence. E-3 recommends the same: "One key, unless
  review finds a reason to separate them." Accepting this closes E-3. Alternative: two keys, which the same devices would hold under the same ARK.
- **Invariants and tests**: INV-16. `key_type` has no value for a device-list key.

## What this does not change

- "32 random bytes" for the ARK, XChaCha20-Poly1305, HKDF-SHA256, the salt, a label for each factor, and random 192-bit nonces.
- The HPKE suites (B6.6) and the merged module, OpenPGP (B6.4), the signature scheme (B6.5).
- "ARK unwrap code is never linked into a vault binary" (B4).

## Effects elsewhere

- **SCR-004, B5.2 step 7**: the byte order of `LP` in the edge seal is not settled here. ADR-003's owed row on `14-adr-rewrite` proposes big-endian there too, and
  SCR-004 decides, with the rest of the edge seal (O-13) and the integers of the `"VE"` header (O-15).
- **SCR-004, B5.1 and B5.3**: the stored-as-signed rule of Change 2 says how those sections carry signed objects (`signed: Vec<u8>`), and they must agree with it.
- **SCR-001, INV-3**: "only `WrappedArk` types" must also name `WrappedKey`.
- **SCR-006, B5.5**: `wrapped_arks` holds a recovery `WrappedArk`. ADR-009 on `14-adr-rewrite` also needs the column to be able to be empty, and a
  place for a wrap that was set aside. `WrappedKey` needs a place too.
- **The rest of SCR-007, B5.7**: a password change there is still "a re-registration plus an ARK re-wrap", and the PRF salt is still there. After Change 6
  there is nothing to wrap again. ADR-017 has the owed text.
- **SCR-009, B5.10**: still describes the organisation wrap and its label.
- **SCR-011, change 1**: puts the unwrap code in `inkfold-crypto` and bans the crate from the vault binaries. T03 can build there under that ban. Moving
  it to a client-only crate is O-37.
- **`spec/crypto.md`**: sections 3, 4.1 to 4.3, 4.12, 5, 8 and 9 follow once this is accepted. **`spec/wire/`** repeats the two layouts and does not define them again.
- **ADR-003 and ADR-017**: this follows the text on `14-adr-rewrite`, which is not merged. If that text changes, read Changes 1, 6, 7, 9 and 11 again.

## Open questions

1. **The TLS half of the recovery identity** (O-07). That it is P-256 is inferred: ADR-009 states it for invites. Recommendation: take a published method for deriving a P-256 key and pin its vectors, the
   same one for invites and links (O-28). One candidate is the key derivation of RFC 9180 for its P-256 KEM. It does not block T03.
2. **The length of the thread-HMAC key** (O-27): number to set, by the CEO on the cryptographer's advice. It does not change the layout of a `WrappedKey`.
3. **The largest `ct` a reader accepts**: number to set, by the CTO in `spec/wire/`, because every parser takes a `Budget` and an OpenPGP key grows with
   its retired subkeys.
4. **An old wrap or key served again.** `ark_version` and `key_version` are authenticated, but that shows only that a blob was once genuine. A fresh app with only the words
   does not know which `ark_version` to expect. In the same way the vault can serve an older `WrappedKey` of the same type under the same ARK, such as an old AIK seed or an OpenPGP key without its
   newest subkey, and it opens cleanly. Nor is it said whether older versions are kept side by side: a `mek` holds one key, so a replaced MEK has no place yet. Change 10 lets a
   caller state the version it expects, and nothing here says where the caller learns it. All of this belongs to key replacement (O-12; design C, request 5), which this part does not settle.
5. **How typed words are accepted** (Change 8). No source says whether case and extra spaces matter or whether four-letter abbreviations are accepted, which copy of the English word list counts (it is not pinned by a hash), or
   which card owns the step from words to entropy. It changes no derived byte, only what two clients accept. For the CEO and the cryptographer; it does not block T03.
6. **Where the first device gets `account_uuid`** (Change 8). It is the salt, so the device needs it before it derives anything, and ADR-017 point 4 says that nothing leaves the
   device before the words are entered again. The invite link of B5.10 carries no account id. For the CEO and the cryptographer. A vault that chooses the value does HKDF no harm, because the input
   has 256 bits (the reviewer's judgment). It does not block T03, which takes the value as an input.

## Not in this part

`scr/README.md` lists more under 007. This part proposes nothing for the first two, and only the wrap for the third:

- **Key replacement after a theft**: O-12. This includes when `ark_version` rises, which keys a reset replaces, how long old ones are kept, and what ties a wrap to its
  reset.
- **The TPM seal**: O-25, the edge's key file, and O-33, what unlocks `ServerSetup`.
- **Removal of organisation recovery**: O-39. Change 6 restates H10 for the wrap: the organisation key is no factor, and its label is withdrawn.
  Everything else stays for later: FR-19, INV-12, B5.10, the `org_recovery` table, the Shamir split in B6.7, and card T36.

The rest of B5.7 (the password change, WebAuthn, tokens: O-34 and O-35) and of B6 waits for the later parts too.

## What T03 can build once this is accepted

All in `inkfold-crypto`:

1. The label registry, with 14 of the strings of Change 6: `ark-wrap`, `ark-wrap/device`, `recovery/{wrap,sig,reset}`, `ark-key`, `ark-key/{openpgp,mek,thread-hmac,aik}`,
   `thread-hmac`, `envelope`, `submission` and `edge-seal`, each after `inkfoldmail/v1/`. A test pins each, that no two are equal and that no withdrawn one is present. The others are in the
   spec's list and not yet in the code: `push-preview` and `feedback` are deferred, `dir-hmac` is in doubt (O-27), `recovery/tls` has no derivation, and `inkfoldmail/opaque/v1` lives in another
   crate for now (O-37). The signature labels wait for the records (O-40).
2. `LP` and the field encodings of Change 2, with a strict reader.
3. Derivation from the 32 bytes of recovery entropy, for `recovery/wrap`, `recovery/sig` and `recovery/reset`. Not `recovery/tls`. Turning words into entropy
   needs a word list, which B4 gives this crate no dependency for, so it is not in T03, and no card owns it yet (open question 5).
4. Wrap and unwrap of the ARK: the recovery wrap and the device wrap.
5. Wrap and unwrap of a key under the ARK, for `openpgp`, `mek`, `thread-hmac` and `aik`, under a budget. It checks the length of `mek` and `aik` and the suite number of `mek`, and treats the other two as opaque bytes. Checking the length of a
   `thread-hmac` key waits for the number in open question 2. No index key.
6. The wasm and iOS builds.

Not in T03: signed objects, the edge seal, HMACs, the schema, and storing the device secret in a key store.

The crates are in B4's list for this crate (`chacha20poly1305`, `hkdf`, `sha2`, `zeroize`). Gate G3 still applies to each new one.
System randomness (Change 5) is needed on every target, but `xtask/layers.txt` notes `getrandom` as "for wasm32 only". The card must name the source and
carry that dependency decision, because an engineer may not add one.

**Vectors owed before the card is released.** Engineers do not write in `vectors/`; the CTO's side makes them. How they are cross-checked is O-41.

| File | Content | State |
|---|---|---|
| `vectors/ark.json` | Encodings: a case for each line of Change 2. Derivation: the three recovery labels. Wraps: one recovery wrap, one device wrap and one key of each type, each with its inputs, fixed nonce, associated data and stored bytes. Refusals: a changed byte in each field, a wrong label, a wrong length, bytes left over, another first byte, an unexpected `factor_id`, `key_type` or version, an unknown suite in a `mek` | Named by B6.8. Not made |
| `vectors/third-party/hkdf/rfc5869.txt` | Published HKDF-SHA256 test cases | File name proposed here. Not pinned |
| `vectors/third-party/xchacha20poly1305/draft-irtf-cfrg-xchacha-03.txt` | The published XChaCha20-Poly1305 example | File name and draft proposed here. Not pinned |
| `vectors/third-party/bip39/` | Published BIP-39 cases with 24 English words, and the word list | Directory proposed here. Not pinned. Not needed for T03: owed to the card of open question 5 |

Every key in `vectors/ark.json` comes from a public seed listed in `vectors/` (ADR-020 point 6). For the `thread-hmac` case any length will do until the number is set, and the file
says so.

## Not checked

- No code was run and no vector was computed. The byte counts above were added up from the layouts by a script.
- No outside standard was opened: BIP-39, RFC 5869, RFC 8032, RFC 9180, RFC 9580 and the XChaCha20 draft are cited from memory. Pinning their vectors is the check.
- Whether `chacha20poly1305`, `hkdf` and `rPGP` offer exactly these operations.
- Whether the platforms' key stores can hold a device secret as Change 9 asks.
- Of the records on `14-adr-rewrite`, ADR-003 and ADR-017 were read. ADR-001, ADR-002, ADR-007, ADR-009 and ADR-014 were read only where they
  concern the recovery keys, the wrap, the roster and the identity key. The redesigns were searched and not read through.
