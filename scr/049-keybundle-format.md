# SCR-049: The bytes of a KeyBundle and its signature

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, for building with disposable test keys only. One Fable 5.2 check
  ("Accept after the listed fixes"), a Fable 5.2 read of the corrected text ("accept", no must-fix; its two sentences are applied) and the CTO's
  read of the whole text came first. Not reviewed by a cryptographer (B6.9). `spec/SPEC.md` is not edited
  here: the text it gains stands under "Proposed text"
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.1 (one field added to the KeyBundle), B6.2 (one label), B6.10 (an added block)
- Protected parts touched: B0.9, "the cryptographic design in B6.1–B6.8": B6.2 gains a label, and B6.5 says nothing on how
  strict an Ed25519 check is, which decision 3 says for this one signature. Also "the spool write order and EVP semantics
  (B5.3)": decision 2 says what `signed` holds in the `KeyBundle` frame; the frame does not change. The KeyBundle block of
  B5.1 and all of B6.10 are not in the list of B0.9, but B11.4 names "the KeyBundle format" as a contract
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2 check
  and a read of the whole. B6.9 lists "AIK pinning, KeyBundle rotation and the trust-on-first-use step at enrolment", and
  this is signed data, so that review stays owed before real mail. **Not reviewed by a cryptographer**
- Sources: `spec/SPEC.md` B0.9, B1.2, B5.1 to B5.3, B5.5, B6.2, B6.5, B6.6, B6.9, B6.10, B10.2, B11.4; SCR-007 part 1,
  Changes 1, 2, 6, 10 and 11; SCR-036; SCR-037, group H; SCR-045; SCR-046 (accepted); SCR-019 (draft); cards T03 and T33;
  `plan/status/T33a.md` and `plan/status/T06.md`; `crates/inkfold-keybundle` and `crates/inkfold-crypto` on `main` at `34b1170`; ADR-002,
  ADR-003, ADR-005 (proposed); rulings X-27 and X-29 point 14; `docs/company/decisions.md`, line 65; finding AF-32;
  `vectors/third-party/dpop/rfc8032.txt`; the source of `ed25519-dalek` 3.0.0; the independent check of this request and the CTO's rulings on it, 2026-12-29

## Summary

B5.1 names seven fields of a KeyBundle and gives no width, no label, no place for the signature and no rule for a reader.
Two engineers would sign different bytes, so card T33b cannot be built. This request fixes the bytes, with the form that
SCR-007, Change 2, already has: a label, then one length-prefixed field after another. The signature is the last 64 bytes.
It adds no algorithm, no serialiser and no crate.

*Observed* marks what was read in a file; words in quotation marks are copied from it. *Measured* marks what a script gave.
*Worked out* marks a sum. *Judgment* marks an opinion. **"Proposed here"** marks a value that no accepted text gives; all of
them stand together under "Values this request proposes".

SCR-007 part 1 is accepted "for building with disposable test keys only". This request rests on it and so has the same limit.

## The problem

*Observed*, B5.1:

> `KeyBundle { account_uuid, version, cert, mek_pub, push_pubs, device_list_hash, expires }`

*Observed*, B5.3: `KeyBundle { signed: Vec<u8> }`, "AIK-signed, relayed unchanged (M-2)".

| Given by an accepted text | Where |
|---|---|
| The scheme: "Ed25519 now." | B6.5 |
| The form `label ‖ LP(field 1) ‖ LP(field 2) ‖ …`, "in the order that the object's definition lists them" | SCR-007, Change 2 |
| `LP`: the length "as an unsigned 64-bit big-endian integer (8 bytes)", then the bytes | SCR-007, Change 1 |
| "A signed object is stored and sent as the bytes that were signed, with the signature beside them." | SCR-007, Change 2 |
| What a strict reader refuses | SCR-007, Change 2 |
| `signed` holds at most 1,048,572 bytes. "The codec accepts an empty `signed`; whoever checks the signature refuses it." | SCR-036 |

| Missing | Decision |
|---|---|
| The label, the width of each field, and `install_id` | 1 |
| How the signature lies beside the signed bytes | 2 |
| How strict the check is | 3 |
| Which suite `mek_pub` belongs to | 4 |
| What `push_pubs` is while nothing defines a push key | 5 |
| The largest KeyBundle | 6 |
| The order of a reader's checks, and the name of each refusal | 7 |
| What the caller checks after the reader | 8 |
| Which crate calls Ed25519 | 9 |

## Two words

- **The container** is all that `signed` of the `KeyBundle` frame holds (B5.3), all that `keyset.key_bundle` holds (B5.5),
  and the `signed: &[u8]` that `ReadBundle::read` takes.
- **The signed part** is the container without its last 64 bytes.

The name `signed` in B5.3 stays, though it holds the signature too.

## The decisions

All wait for the acceptance of this request. The CTO has ruled on six of them ("Ruled by the CTO").

### 1. The fields

**The signed part is the label `inkfoldmail/v1/sig/keybundle` and then `LP(field)` for each of these eight fields, in this
order. Every field is always there.**

| # | Field | Bytes of the field | Allowed values | Width from | Who owns its meaning |
|---|---|---|---|---|---|
| 1 | `account_uuid` | 16: the UUID "in the order in which the text form shows them" | any; the caller compares it (decision 8) | SCR-007, Change 2 | B5.1 |
| 2 | `version` | 8: unsigned, big-endian | any; the caller compares it | proposed here | B5.1 |
| 3 | `cert` | at least 1; no limit of its own, only the one of the container (decision 6) | any bytes | proposed here | B6.4 and `inkfold-pgp`. This format does not look inside |
| 4 | `mek_pub` | `LP(suite) ‖ LP(key)`: the suite number of B6.6 as a big-endian `u16`, and the public key of *K* bytes. 18 + *K* in all | suite `0x0001` with *K* = 32, or suite `0x0002` with *K* = 1,216 | the form: SCR-007, Change 2, "Nested structure"; that the suite is in it: proposed here; the lengths: B6.6 and `hpke.rs` | B6.6 |
| 5 | `push_pubs` | 0 | none: the field is empty | proposed here | nobody, under this label (decision 5) |
| 6 | `device_list_hash` | 32 | any bytes | proposed here | the text that defines the device list (T22, O-38) |
| 7 | `expires` | 8: unsigned, big-endian, whole seconds since 1970-01-01 00:00:00 UTC, without leap seconds | any; the caller compares it | proposed here | B5.1; its largest distance is E-2's |
| 8 | `install_id` | 16 | any; the caller compares it | proposed here | the text that defines the id of an install |

- *The order.* Fields 1 to 7 are B5.1's, in B5.1's order. `install_id` is added behind them.
- *Why `install_id` at all.* ADR-003, point 2: "`install_id` is a signed field of every one of these signatures, and it is in every field list. The
  KeyBundle and the device list, whose fields the spec lists, gain it too." Ruling X-29 point 14: "X-27 point 1 gives both an `install_id` field that
  the spec's field lists do not have. The change request for the wire formats carries it."
  - *The sources do not agree on whether it is accepted.* The decisions log (line 65) says that accepting SCR-007 part 1 also accepted ADR-003, points 1
    and 2. SCR-007 itself says: "This Change gives no signed object its field list". And the same row of the log names X-27, points 2 to 4, and not
    point 1, which has the field. So the field is proposed here in so many words. Its width, its place and its refusal have no text at all.
  - *It is not the relay's.* `install_id` in B5.5 and B5.8 is given out by the push relay, and its width is not stated. No text
    says that the two are one value, and this request does not either.
  - *Nobody makes one yet.* No text says who makes the id of an install or how the edge learns its own. Neither is decided here.
- *The label.* ADR-003, point 2, proposes the string. SCR-007 has it wait: "The signature labels wait for the records (O-40)".
  The decisions log says that accepting SCR-007 part 1 also accepted ADR-003, points 1 and 2. The two do not agree on the label, so it is
  proposed here in so many words. It is 28 bytes. Its role in the registry is the start of signed bytes (SCR-007, Change 6). It has no length prefix and no terminator.
- *No byte for a version of the format.* The `v1` in the label is that version.
- **What may change under this label.** Nothing in the list of fields, a width, the order, or the form of an item. Any such change takes a new label, and
  so does a definition of what stands in `push_pubs`. An older reader refuses a new label as `Malformed` (line 2). Two things need no new label:
  - *a new suite number in `mek_pub`*, once B6.6 lists it with the length of its key. An edge that does not know the number refuses the bundle as `Malformed`
    (line 9);
  - *a higher limit on the size* (decision 6), which is not part of the signed bytes. An edge with the old limit refuses a longer bundle, as `OverBudget`
    or `Malformed` (lines 1 and 3).

  An edge that refuses such a bundle does not take it. What it then does with a bundle it accepted before is T33c's. The consequence for whoever rolls out a change: the edges are updated before a device signs such a bundle.
- *`device_list_hash`* is fixed in width only. A width of 32 fits SHA-256, which O-38 recommends. Which hash, over which bytes, and
  what stands there when an account has no device list belongs to the text on the device list. **Until `device_list_hash` has a defined content and
  somebody makes `install_id`, only tests sign a KeyBundle.**
- *No flag for `compat_x25519`.* B5.2 step 2 reads one ("If `compat_x25519` is set"), and no list of fields has it. This format carries no flag for it.
  What B5.2 step 2 does without one is not decided here, and neither is H8 ("**Open: the CEO decides**").

| Option for `install_id` | For an engineer | For a later version |
|---|---|---|
| **(a) Field 8, and `check` compares it (ruled)** | `Pinned` and `Contents` gain a field, `Refusal` gains a case | Nothing changes when the id of an install is defined with 16 bytes |
| (b) First, as the proposed records write their own lists | The same | The same. B5.1's list is then changed at its start |
| (c) Leave it out until something defines it | One field less | A new label, and every bundle is signed again. Against ADR-003 point 2 and X-29 point 14 |

*Judgment*, high confidence for the widths, medium for `install_id`. What would change it: a text that gives the id of an install
another width.

### 2. The signature is the last 64 bytes

**The container is the signed part followed by the 64 bytes of the signature, with nothing between them and nothing after. The
signature has no length prefix and is not a field. It is Ed25519 as RFC 8032, 5.1.6, makes it, over the whole signed part, the
label included: no context and no hash before it.**

- *64 bytes.* RFC 8032, 7: "signatures are 64 octets". They are *R* and then *S*, 32 bytes each (5.1.6, step 6).
- *Why at the end.* SCR-007, Change 2: a reader "first compares the start of the input with the label it expects". With the
  signature in front, the input would not start with the label.
- *The reader checks what it received.* The signature is checked over the received bytes, before any field is read. The fields are
  then read from those same bytes. Nothing is encoded again (SCR-007, Change 2).
- *One key, several valid signatures.* The signature of RFC 8032 has no random input, so a signer that follows it gives the same container for the same
  fields and the same key. That holds for such a signer only. Whoever has the key can make another signature over the same signed part, with another *R*,
  and the strict check accepts it (*measured*). Nobody else can. **So nothing may rest on a container being unique:** no store, no comparison of bytes, no
  rule on equal versions.
- *The vault* stores and relays the container as it is, whole.
- *This takes a second point from SCR-004.* SCR-007, "Effects elsewhere", leaves how B5.1 and B5.3 carry signed objects to SCR-004. This decision answers it
  for the KeyBundle only.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) A tail of 64 bytes (recommended)** | One cut, from the end | A signature of another length comes with a new label |
| (b) `LP(signed part) ‖ LP(signature)` | Two lengths more to check, and the input starts with a length | A signature may change its length under one label |
| (c) The signature in front | One cut | The label is no longer the start of the input |

*Judgment*, high confidence. What would change it: a move of the AIK to a hybrid signature (B6.5) that must be read under the
same label.

### 3. The signature of a KeyBundle is checked strictly, with the pinned key

**The signature of a KeyBundle is checked by `VerifyingKey::verify_strict` of `ed25519-dalek`, over the signed part as it was
received, with the 32 bytes that the edge has pinned as the account's AIK. No key comes from the container. The public half of an AIK is the
32 bytes of RFC 8032, 5.1.5: "the encoding of the point [s]B".**

In words that name no library, the check refuses:
1. an *S* that is not below the group order *L*;
2. a public key that is no point, or is a point of small order;
3. an *R* that is no point or is a point of small order;
4. everything for which `[S]B = R + [k]A` does not hold, with *k* from RFC 8032, 5.1.7. The equation with the factor 8 is not used.
   *R* is compared as 32 bytes with the encoding of `[S]B - [k]A`.

- *Why its own sentence.* SCR-045, decision 5, took the same check for the DPoP proof and says: "This decision is about the proof
  only. How strict the checks of the KeyBundle, the device list and the edge seal are stays open (T33, OP-6)". This request
  answers for the KeyBundle only.
- *Observed*, `src/verifying.rs`: `verify_strict` refuses when "`signature_R.is_small_order() || self.point.is_small_order()`" and
  compares the bytes of *R* with the encoding that it computes. Of a weak key the source says that it "can be used to generate a signature that's valid for almost
  every message". For a pin, such a key would let anyone write bundles for the account.
- *The feature `legacy_compatibility` of `ed25519-dalek` must stay off in the whole workspace*, as SCR-045 says: with it the check
  of *S* is weaker.
- *A pinned key that cannot be used*, because it is no point or has small order, gives `NotSigned`. `ReadError` has three cases and
  none for a bad pin, and the sentence of `NotSigned` is true of it: "The key it was given did not sign the bytes." SCR-045
  makes this case an error of the store. Here every refusal is the same `451 4.7.0`, so nothing is told to a sender
  (*judgment*). The alert then says that the key did not sign, though the store of the pins may be what is damaged. Card T33c is told so.
- *One difference from RFC 8032.* The RFC refuses a public key whose *y* is not below *p* (5.1.3), and `from_bytes` of `ed25519-dalek` follows ZIP-215
  there and takes some. **Until the text on the pin says which keys may be pinned, a reader follows `from_bytes`.** Two libraries could otherwise
  differ on one pin.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) `verify_strict` (recommended)** | One call, the same as for the DPoP proof | Loosening later refuses no bundle |
| (b) `verify` | One call. A weak pin accepts forged bundles | Tightening later could refuse a bundle that passed before |

*Judgment*, high confidence. What would change it: the cryptographer of B6.9.

### 4. `mek_pub` holds its suite and its key

**The field is a nested structure of two fields, `LP(suite) ‖ LP(key)`. `suite` is the number of B6.6 as a big-endian `u16`. `key` is the raw public key, as
`inkfold_crypto::hpke` takes it. A suite that B6.6 does not list is refused. So is a key whose length is not the suite's, and anything behind the key.**

- *The form* is that of SCR-007, Change 2: "Nested structure | `LP(field 1) ‖ LP(field 2) ‖ …`, with no label". O-15 recommends a suite field; this is one, without
  a ninth field in the list. The field has 8 + 2 + 8 = 18 bytes and the key: 50 for `0x0001` and 1,234 for `0x0002`.
- *Considered and not taken:* `suite ‖ key` as one byte string, as SCR-007, Change 10, stores the private half; it is 16 bytes shorter and as safe, and it lost because
  two values under one prefix are not a row of Change 2's table.
- *The lengths* are those of `Suite::public_key_len` (*observed*): 32 and 1,216. The code calls that function and does not write
  them out again.
- *This takes one point from SCR-004.* SCR-046, decision 3, leaves "how the edge learns which suite a `mek_pub` belongs to" with
  SCR-004. Once this is accepted, read that list without its first point. The other three stay there, "whether V1 allows suite
  `0x0002` only" among them. Until SCR-004 answers, a reader takes both suites.
- *The reader does not test the key itself.* A key of the right length that is not a valid one is found by `seal_once`, which answers
  `HpkeError::Seal`. The caller treats it as no valid key.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) A nested structure (ruled)** | Two prefixes to read inside the field | A suite whose key has a length already used is told apart |
| (b) The length decides | Nothing to write | Two suites with one length cannot be told apart. SCR-046 names that limit |
| (c) A field of its own, `mek_suite` | A ninth field, which B5.1 does not list | As (a) |

*Judgment*, high confidence. What would change it: a change of SCR-007, Change 2.

### 5. `push_pubs` is empty

**The field is there and has no bytes, so it is the eight zero bytes of its prefix. A reader refuses any other length, for as long as the label
is this one.**

- *Why it cannot be a list yet.* SCR-007, Change 2: an object that leaves open "the order of a list that stands for a set, is not
  complete, and nothing may sign it." No text says what an item is, which suite its key has, or in which order the items stand
  (O-22).
- *Why nothing is lost.* Push previews are deferred from V1 (CEO, H30).
- *Empty is the form a list has already:* "An empty list is zero bytes."
- *When push keys come*, the text that defines them takes a new label (decision 1).

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Zero bytes (ruled)** | One comparison | Push keys come with a new label, and every bundle is signed again |
| (b) A byte string of at most *N* that the reader hands on unread | A limit to choose | An edge of today takes it, and so accepts content that no text defines |
| (c) Drop the field | One field less | Changes B5.1's list. Push keys take a new label here too |

*Judgment*, high confidence. What would change it: nothing under this label. Previews that come into V1 bring a new one.

### 6. A container has at most 16,384 bytes

**A container longer than 16,384 bytes is refused by every reader, and no writer makes one. A caller gives the reader a budget of 16,384 bytes and 10
fields. The limit is not part of the signed bytes: raising it needs an update of the edges and no new signature and no new label.**

- *Ten fields.* The merged `Budget` counts fields "at all levels together". They are the eight of decision 1 and the two inside `mek_pub`.
- *Only upwards.* Once a real bundle exists, a lower limit could refuse it.
- *The source of the number.* Finding AF-32: "Cap a KeyBundle at 16 KiB." It is a proposal. SCR-036 gives the ceiling of the frame
  only, 1,048,572 bytes, and this is far below it.
- *What it leaves for `cert`* (*worked out*): 28 for the label, 8 × 8 = 64 for the prefixes, 64 for the signature, and
  16 + 8 + 0 + 32 + 8 + 16 = 80 for the fields other than `cert` and `mek_pub`: 236 bytes.

  | Suite | `mek_pub` | All but `cert` | Shortest container | Longest `cert` |
  |---|---|---|---|---|
  | `0x0001` | 50 | 286 | 287 | 16,098 |
  | `0x0002` | 1,234 | 1,470 | 1,471 | 14,914 |

- *How large a certificate is.* *Measured* on one: the published certificate in `vectors/third-party/pgp/a1-2-public-key.asc`, with a
  v6 Ed25519 primary key, one user id and one ML-KEM-768+X25519 subkey, is 1,763 bytes in binary form (a short script outside the repository decoded the armour and walked the packets). Its subkey packet has 1,229
  bytes and the signature behind it 141, so one more subkey costs about 1,370. *Worked out:* (14,914 − 1,763) / 1,370 = 9.6, so nine more
  fit. A user id with its signature has 48 + 141 = 189 bytes, so instead of subkeys about 69 more user ids fit. Subkeys "rotate yearly" (B6.4). It is one data point and no certificate of our own clients.
- **Owed before real mail: a measurement of our own.** The card that first makes one of our own certificates measures it, with the most subkeys and user ids
  that it allows, against the longest `cert` above. SCR-036 has "**T33** checks that the largest real KeyBundle fits in 1 MiB". A KeyBundle within the limit
  does; whether every real one is within the limit is what that measurement shows. Until then the duty is open.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) One limit, for the container (ruled)** | One comparison | Raising it needs new edges first |
| (b) A limit for `cert` too | Two numbers that must agree | The same |
| (c) The ceiling of the frame only | None | 1 MiB is held and hashed for each check |

*Judgment*, medium confidence for the number, high for having one. What would change it: a measured certificate of our own clients
near the limit.

### 7. The order of a reader's checks

**A reader checks in this order and stops at the first refusal. Lines 1 to 5 come before any field is read.** The names are those of
`ReadError` in `crates/inkfold-keybundle`. None carries data (INV-7).

| # | Refused when | Name | From |
|---|---|---|---|
| 1 | the container is longer than `Budget::bytes`, or `Budget::fields` is less than 10 | `OverBudget` | INV-5; SCR-007, Change 2 |
| 2 | the container does not start with the 28 bytes of the label. An empty one, one that is shorter, and one with another label are among them | `Malformed` | SCR-007, Change 2 |
| 3 | the container is longer than 16,384 bytes | `Malformed` | decision 6 |
| 4 | fewer than 64 bytes follow the label | `Malformed` | decision 2 |
| 5 | the strict check of the last 64 bytes over all bytes before them, with the pinned key, fails, or the pinned key cannot be used | `NotSigned` | INV-16; decision 3 |
| 6 | for the next field, fewer than 8 bytes are left: a missing field | `Malformed` | SCR-007, Change 2 |
| 7 | the length of the field, compared as a 64-bit number, is more than the bytes left in the signed part | `Malformed` | SCR-007, Change 2 |
| 8 | the field does not have its width: 16, 8, at least 1, 0, 32, 8 and 16 bytes for fields 1, 2, 3, 5, 6, 7 and 8. Field 4 has no line here: 9 and 10 fix it | `Malformed` | SCR-007, Change 2 |
| 9 | field 4 does not start with the `LP` of exactly two bytes, or those bytes are a suite that B6.6 does not list | `Malformed` | decision 4 |
| 10 | the rest of field 4 is not exactly the `LP` of a key with the length that the suite fixes: it is missing, has another length, runs past the end of the field, or has bytes behind it | `Malformed` | decision 4 |
| 11 | bytes are left in the signed part after field 8 | `Malformed` | SCR-007, Change 2 |

Lines 6 to 10 run for one field after another. Inside field 4 a length is compared with the bytes left in the field, and not with those left in the signed
part. Lines 6 to 11 all give `Malformed`, so their order among themselves cannot be seen from outside.

- *`Malformed` for a wrong label, and not `NotSigned`.* T33a left this to T33b. No signature has been checked at line 2, so nothing
  can be said about one, while "The bytes are not a bundle" is known (*judgment*). One case is a device list signed by the same AIK.
- *What `Malformed` can mean after line 5:* the account's own AIK signed something that is not this format.
- *The charge.* Line 1 takes the length of the container out of `bytes` and 10 out of `fields`, once, before anything is read. If
  either does not cover it, neither is changed. After line 1 both stay charged, whatever a later line answers.
  The number 10 can be taken at once because every KeyBundle has eight fields and two inside `mek_pub`. Card T03b's reader has a
  budget of its own, in bytes. The caller's budget is charged once, in `inkfold-keybundle`, and T03b's reader is given the length of the signed part.
- *Line 1 stands before the label.* SCR-007, Change 2, has the reader compare the label "first". The label is the first thing that is
  read; the length is known without reading a byte. The merged `check` refuses a container over the budget before it calls the reader,
  and the merged trait wants `OverBudget`, "never" `Malformed`, for such input.
- *No case for text.* Change 2 also refuses "text that is not valid UTF-8". No field of a KeyBundle is text, so that refusal has no line.
- *Nothing is reserved on the word of a length.* The reader hands out parts of its input.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) The signature before the fields (recommended)** | The parser never sees bytes that the AIK did not sign | A new layout is refused at the label |
| (b) The fields first | A clearer reason for a damaged bundle | An attacker reaches the parser. Against SCR-007, Change 2 |

*Judgment*, high confidence. What would change it: nothing that is known.

### 8. What the caller checks after the reader

**A container that the reader accepts is a KeyBundle. The edge may seal to it only if these checks pass too, in this order.** `check`
in `inkfold-keybundle` makes them.

| # | Refused when | Name | From |
|---|---|---|---|
| 12 | `account_uuid` is not the account of the pin | `WrongAccount` | T33a, ruling 2 (judgment, CTO, 2026-12-29): "A bundle that names another account than the pin is refused." |
| 13 | `install_id` is not the edge's own install | `WrongInstall`, a new case | proposed here (decision 1) |
| 14 | `version` is lower than the highest that the edge accepted for the account | `LowerVersion` | B5.1: "It rejects lower versions" |
| 15 | `expires` is now or before now | `Expired` | T33a, ruling 2 (judgment, CTO, 2026-12-29). B3.2 says "in the future" for the Directory |

- **An equal version is accepted.** It is T33a's reading: "it is the bundle that the edge serves every day". Two different
  bundles with one version both pass; which one is kept is OP-8 and not decided here.
  They can differ in the signature alone (decision 2).
- *Before the reader*, `check` refuses an account without a pin (`NoPin`) and without a bundle (`NoBundle`), as merged.
- *Every refusal is `451 4.7.0` and an alert* (B5.1). The name is for the alert.
- *Lines 14 and 15 are the edge's.* The vault relays a bundle whatever they say.
- *Fractions of a second do not matter.* `expires` is a whole number, so comparing it with a clock that has fractions and with the
  same clock cut to seconds gives one answer (*worked out*).

### 9. Which crate calls Ed25519

`xtask/layers.txt` has "never vault-core inkfold-crypto" and "never vault-auth inkfold-crypto", through any chain of our own crates.
`inkfold-keybundle` may use `inkfold-crypto` and `inkfold-wire`. SCR-045 let `inkfold-authsvc` use `ed25519-dalek` directly, for a
signature that has no label of ours.

| | **(a) A module in `inkfold-crypto` (ruled)** | (b) `ed25519-dalek` in `inkfold-keybundle` |
|---|---|---|
| Lines in `xtask/layers.txt` | `dev-allow inkfold-keybundle proptest` | `allow inkfold-keybundle ed25519-dalek zeroize` and `dev-allow inkfold-keybundle proptest` |
| B4 | Unchanged: it lists `ed25519-dalek` for `inkfold-crypto` | Its row for `inkfold-keybundle` changes |
| What the card must own besides `crates/inkfold-keybundle/` | In `crates/inkfold-crypto/`: the new module and its tests, one line in `lib.rs`, `labels.rs` and its test, `Cargo.toml` | In `crates/inkfold-crypto/`: `labels.rs` and its test |
| Who can use the check next | Every crate that may use `inkfold-crypto`: the clients' crates and the edge. The module has one strict check. A later signed object that wants it, or another, says so in a text of its own | Nobody else. Each next signed object makes its own call and chooses its own strictness |
| Can the vault check a KeyBundle? | No | **No, either.** The label and the codec of T03b are in `inkfold-crypto`, so the crate still reaches it |

- **Ruled: (a).** T33b owns the module, and the line for `ed25519-dalek` in that crate's `Cargo.toml`. (b) costs a line and a change of B4, and frees no crate: it would help the vault only if the label and the
  codec left `inkfold-crypto` as well. The KeyBundle does not need the vault to check it: "The vault stores and relays it unchanged" (B5.1).
- **O-37 stays open.** The vault may not link `inkfold-crypto`, so it can check no signature of an AIK. Neither option changes that. The device list needs
  an answer before T22 (SCR-037, group H).
- *If O-37 later moves labels, codec and signatures to a small crate*, (a) moves one module with them.
- *The functions take the label.* The public functions of the module sign and check only bytes that start with a label of the
  registry, which the caller names. A function that signs bare bytes "invites misuse" (T33, OP-7).
- *The dependency* is in `Cargo.lock` at 3.0.0, through `pgp` and `mail-auth`. SCR-045 has read its licence (BSD-3-Clause) and its
  `cargo vet` state. **`inkfold-crypto/Cargo.toml` does not declare it today, and an engineer may not add it.** Accepting option (a) is the
  CTO's yes to that one line: default features off, `zeroize` on, because the private half of the AIK must be wiped. The pull request that adds
  it carries the G3 evidence. Whether it adds a package was not resolved.

*Judgment*, high confidence. What would change it: O-37 answered first, with the small crate.

## Values this request proposes

No accepted text gives any of these, but for the conflicts of sources that decision 1 names (rows 1 and 5). Each is **proposed here, judgment**. Rows 21 and 22 are
T33a's rulings, which hold "inside this crate" only until this request carries them.

| # | Value | Proposed | Reason in one line |
|---|---|---|---|
| 1 | The label | `inkfoldmail/v1/sig/keybundle` | ADR-003, point 2, has this string, and no other text names one |
| 2 | Width of `version` | `u64`, 8 bytes; every value allowed | The merged crate holds a `u64`, so nothing is cut or widened |
| 3 | Width of `expires` | `u64`, 8 bytes | Every value fits a `Duration`, so no reader overflows |
| 4 | Unit of `expires` | whole seconds since 1970-01-01 00:00:00 UTC | The merged crate counts from the Unix epoch, and SCR-045 writes `iat` in seconds |
| 5 | `install_id` is a field | yes | ADR-003 point 2 and X-29 point 14; the decisions log is not of one mind (decision 1) |
| 6 | `install_id`: width | 16 bytes | The width of every other id that the project signs or sends (`edge_id`, `delivery_id`) |
| 7 | `install_id`: place | field 8, the last | B5.1's seven keep their order and their numbers |
| 8 | `install_id`: the refusal | `WrongInstall`, after `WrongAccount` | A signed field that nobody compares protects nothing |
| 9 | The suite of `mek_pub` | inside the field: `LP(suite) ‖ LP(key)`, `suite` a big-endian `u16` | Change 2's form for two values in one field |
| 10 | `cert`: smallest length | 1 byte | An empty certificate is a missing one |
| 11 | `push_pubs` | 0 bytes | Nothing defines an item, and previews are deferred (H30) |
| 12 | Width of `device_list_hash` | 32 bytes | The length of SHA-256, which O-38 recommends |
| 13 | The version of the format | the `v1` of the label; no byte of its own | The label is compared first in any case |
| 14 | What needs a new label | the list of fields, a width, the order, the form of an item; not a new suite, not a higher limit | Two later requests then read one rule |
| 15 | The place of the signature | the last 64 bytes, without a prefix | The input must start with the label |
| 16 | The largest container | 16,384 bytes, not part of the signed bytes | AF-32 is the only source that names a number |
| 17 | The budget of a caller, and the charge | 16,384 bytes and 10 fields; all of it taken once, before anything is read | They follow from 16 and from the ten fields, whose number never varies |
| 18 | The strict check | `verify_strict`; a second valid signature by the same key is accepted | The same check as the DPoP proof, and a weak pin forges nothing |
| 19 | The public half of an AIK | 32 bytes, as RFC 8032, 5.1.5, encodes it; a reader follows `from_bytes` until a text on the pin | It is what the merged `AikPublic` holds |
| 20 | The order of lines 1 to 5, and the names | budget, label, size, 64 bytes, signature; a wrong label is `Malformed`, a pin that cannot be used is `NotSigned` | Nothing is read before the budget, and each name is what the merged text of that case says |
| 21 | Another account | refused, `WrongAccount` | T33a, ruling 2 |
| 22 | `expires` equal to now; an equal version | refused, `Expired`; accepted | T33a, ruling 2; and T33a's merged `check` |

## Proposed text

**B5.1.** The KeyBundle's line becomes:

> `KeyBundle { account_uuid, version, cert, mek_pub, push_pubs, device_list_hash, expires, install_id }`

and after the rules: "The bytes of a KeyBundle and the checks of its reader are in B6.10."

**B6.2.** The list gains `inkfoldmail/v1/sig/keybundle`. Its role is the start of signed bytes.

**B6.10.** After the paragraph that is there:

> **The bytes of a KeyBundle.** `signed` of the `KeyBundle` frame (B5.3) and `key_bundle` (B5.5) hold the signed part and then the
> 64 bytes of its signature, with nothing between them and nothing after. The signed part is the label
> `inkfoldmail/v1/sig/keybundle` and then `LP(field)` (B6.12) for each of eight fields, in this order:
>
> 1. `account_uuid`: 16 bytes.
> 2. `version`: a `u64`.
> 3. `cert`: at least one byte.
> 4. `mek_pub`: a nested structure, `LP(suite) ‖ LP(key)`. `suite` is a number of B6.6 as a `u16`; `key` has 32 bytes for `0x0001` and 1,216 for
>    `0x0002`.
> 5. `push_pubs`: no bytes.
> 6. `device_list_hash`: 32 bytes.
> 7. `expires`: a `u64`, whole seconds since 1970-01-01 00:00:00 UTC.
> 8. `install_id`: 16 bytes.
>
> Integers are big-endian. The list of fields, a width, the order or the form of an item changes only with a new label, and so does what `push_pubs` holds. A
> new suite of B6.6 needs no new label: an edge that does not know it refuses the KeyBundle as `Malformed`.
>
> The whole has at most 16,384 bytes. This limit is not part of the signed bytes and may be raised without a new label.
>
> Until `device_list_hash` has a defined content and somebody makes `install_id`, only tests sign a KeyBundle.
>
> **The signature** is Ed25519 (RFC 8032, 5.1.6) over the signed part, label included. The signature of a KeyBundle is checked
> strictly: a scalar that is not reduced, and a public key or an `R` of small order, are refused, and the equation is the one
> without the factor 8. It is checked with the pinned AIK and no other key, over the bytes as received, before any field is read.
> The fields are then read from those same bytes, and nothing is encoded again. A key can make more than one valid signature over
> the same bytes, so nothing may rest on a KeyBundle having one form only.
>
> **A reader** takes a budget in bytes and in fields. The whole length and ten fields, the eight and the two inside `mek_pub`, are charged once,
> before anything is read, and stay charged after a later refusal. It checks in this order and stops at the first refusal: the budget; the label; the
> 16,384 bytes; that 64 bytes follow the label; the signature; then each field, by B6.12, with its width, and for `mek_pub` a suite that
> B6.6 lists, the length of that suite's key and nothing behind it; then that nothing is left over. A budget that does not cover the container or the fields is
> `OverBudget`. A signature that does not hold is `NotSigned`, and so is a pinned key that cannot be used. Everything else is
> `Malformed`.
>
> **The edge** then refuses a KeyBundle that names another account than the pin or another install than the edge's own, one whose version is lower than the
> highest it accepted for the account, and one whose `expires` is now or in the past. An equal version is accepted.

B6.12 is the section that SCR-007 adds. B5.3, B6.5 and B6.6 keep their words.

## A worked example

**The values are made up, but for the key.** The signing key is the published one of RFC 8032, 7.1, "TEST 1"
(`vectors/third-party/dpop/rfc8032.txt`): private `9d61b19d…1cae7f60`, public `d75a9801…f707511a`. It protects nothing and is for tests
only. `cert` is five bytes that are no certificate, and the 32 bytes of the MEK key are a count; the reader looks into neither. Suite
`0x0001` keeps the example short. The default is `0x0002`.

| Input | Value |
|---|---|
| `account_uuid` | `00010203-0405-0607-0809-0a0b0c0d0e0f` |
| `version` | 7 |
| `cert` | `c0 c1 c2 c3 c4` |
| `mek_pub` | suite `0x0001`, key `40` to `5f` |
| `push_pubs` | empty |
| `device_list_hash` | `a0` to `bf` |
| `expires` | 1800000000, which is 2027-01-15 08:00:00 UTC |
| `install_id` | `f0` to `ff` |

| Offset | Length | What | Bytes |
|---|---|---|---|
| 0 | 28 | label | `69 6e 6b 66 6f 6c 64 6d 61 69 6c 2f 76 31 2f 73 69 67 2f 6b 65 79 62 75 6e 64 6c 65` |
| 28 | 8 | prefix of `account_uuid` | `00 00 00 00 00 00 00 10` |
| 36 | 16 | `account_uuid` | `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` |
| 52 | 8 | prefix of `version` | `00 00 00 00 00 00 00 08` |
| 60 | 8 | `version` | `00 00 00 00 00 00 00 07` |
| 68 | 8 | prefix of `cert` | `00 00 00 00 00 00 00 05` |
| 76 | 5 | `cert` | `c0 c1 c2 c3 c4` |
| 81 | 8 | prefix of `mek_pub` | `00 00 00 00 00 00 00 32` |
| 89 | 8 | prefix of the suite | `00 00 00 00 00 00 00 02` |
| 97 | 2 | the suite | `00 01` |
| 99 | 8 | prefix of the key | `00 00 00 00 00 00 00 20` |
| 107 | 32 | the key | `40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50 51 52 53 54 55 56 57 58 59 5a 5b 5c 5d 5e 5f` |
| 139 | 8 | prefix of `push_pubs` | `00 00 00 00 00 00 00 00` |
| 147 | 0 | `push_pubs` | none |
| 147 | 8 | prefix of `device_list_hash` | `00 00 00 00 00 00 00 20` |
| 155 | 32 | `device_list_hash` | `a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 ba bb bc bd be bf` |
| 187 | 8 | prefix of `expires` | `00 00 00 00 00 00 00 08` |
| 195 | 8 | `expires` | `00 00 00 00 6b 49 d2 00` |
| 203 | 8 | prefix of `install_id` | `00 00 00 00 00 00 00 10` |
| 211 | 16 | `install_id` | `f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 fa fb fc fd fe ff` |
| 227 | 64 | the signature | **not given: it is for the card to make** |

*Worked out:* field 4 has 8 + 2 + 8 + 32 = 50 bytes (`32`). 28 + 8 × 8 + (16 + 8 + 5 + 50 + 0 + 32 + 8 + 16) = 28 + 64 + 135 = 227. With the signature, 291
bytes. 1800000000 = `6b49d200`.

The signed part as one text, 227 bytes:

```text
696e6b666f6c646d61696c2f76312f7369672f6b657962756e646c6500000000
00000010000102030405060708090a0b0c0d0e0f000000000000000800000000
000000070000000000000005c0c1c2c3c4000000000000003200000000000000
0200010000000000000020404142434445464748494a4b4c4d4e4f5051525354
55565758595a5b5c5d5e5f00000000000000000000000000000020a0a1a2a3a4
a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000000000
000008000000006b49d2000000000000000010f0f1f2f3f4f5f6f7f8f9fafbfc
fdfeff
```

Its SHA-256, to compare with, is `61edd21e81ec9348c8d523d10cfafec57b239dec30c51e17aadda27337ed6ee5`.

**These bytes still have to be computed by the code of the card.** The table came from a short script outside the repository, and the independent check's own
script gave the same length and the same start and end of the hash. Neither is a second implementation. The signature is computed by the card with the key above, checked with a second
library, and then added to the vectors. The reader takes 291 bytes and 10 fields out of its budget.

## The tests that the build card must carry

The names can be improved; the cases cannot be dropped. *E* is the worked example with its signature, and *signed again* means with the
TEST 1 key, so that only the named fault is left. The pin is the TEST 1 public key unless a test says otherwise.

1. **The example.** The writer gives the 227 bytes above, written out as a literal, and the signature behind them. The reader gives back the
   eight values. Writing twice gives the same 291 bytes.
2. **RFC 8032, 7.1.** The strict check accepts each of the published signatures of that section, and refuses each with the lowest bit of the first byte of the
   signature changed. Signing gives the published signature of TEST 1 to TEST 3. These
   messages start with no label, and the one of TEST 1 is empty, so this test stands inside the Ed25519 module and calls its private functions, not the public ones of decision 9.
3. **`inv_16_…`, a forged bundle.** *E*'s fields signed with the TEST 2 key: `NotSigned`. *E* read with the TEST 2 public key as the pin:
   `NotSigned`.
4. **Every byte.** One bit changed at each offset of *E*: `Malformed` for 0 to 27, `NotSigned` for 28 to 290.
5. **Every cut.** *E* cut to *n* bytes: `Malformed` for *n* from 0 to 91, `NotSigned` for 92 to 290. *E* with one byte `00` behind it:
   `NotSigned`.
6. **The label.** The label with `v2` for `v1`, the label `inkfoldmail/v1/sig/device-list`, and the label in capitals, each signed again: `Malformed`.
   The signature over the fields without the label, behind the right label: `NotSigned`.
   Two labels that go on where ours ends, `inkfoldmail/v1/sig/keybundlex` and `inkfoldmail/v1/sig/keybundle-another`, signed again: `Malformed`, at line 7.
7. **Strictness.** *S* + *L* in place of *S* in *E*: `NotSigned`. The pin `01` and 31 zero bytes (the neutral point), with *E*'s signed part and
   the signature `01` and 63 zero bytes: `NotSigned`. (*Worked out:* there `[0]B = R + [k]A` holds for every message, so `verify` would accept it.)
   The pin `02` and 31 zero bytes, which is no point (*computed* with a few lines of Python): `NotSigned`, and no panic.
   *A second valid signature over* E, made by the TEST 1 key with *r* = 1, so that *R* is `58` and 31 bytes `66`, and *S* = (1 + *k a*) mod *L*: accepted, and the same
   eight values come out. The test holds it as a literal, because no public function makes it. The CTO supplies the literal with the vectors; the independent check's value is in its report.
8. **Widths**, each signed again: `account_uuid` of 15 and 17 bytes; `version` of 4, 7 and 9; `cert` of 0; `push_pubs` of 1 byte, and of one empty
   item (eight zero bytes); `device_list_hash` of 0, 31 and 33; `expires` of 4 and 9; `install_id` of 0, 15 and 17: all `Malformed`.
9. **`mek_pub`**, each signed again. *The suite:* `0x0000`, `0x0003`, `0x0100`, `0x0200` and `0xffff` with a key of 32 bytes; a suite of 1 byte and of 3. *The key:*
   suite `0x0001` with keys of 0, 31, 33 and 1,216 bytes; suite `0x0002` with keys of 32, 1,215 and 1,217. *The form:* an empty field; the 34 bytes `00 01` and the key
   without prefixes; the suite alone; the key in front of the suite; one byte behind the key; a prefix of the key of 33 and of 2^64 − 1, and a prefix of the suite of
   2^32 + 2, with nothing else changed. All `Malformed`. Suite `0x0002` with 1,216 bytes: accepted.
10. **Lengths**, each signed again: the prefix of `cert` as 2^64 − 1, 2^63, 2^32 + 5 and one more than the bytes left: `Malformed`, and no
    panic, also in a build for 32 bits.
11. **Missing and left over**, each signed again: the label alone; the first seven fields; two fields in the other order (`cert` before
    `version`); a ninth field; one byte behind field 8: all `Malformed`.
12. **Size.** Suite `0x0001` with a `cert` of 16,098 bytes makes a container of 16,384: accepted with a budget of 16,384. With one byte more the
    writer refuses. The same container made by hand and signed: `OverBudget` with a budget of 16,384, and `Malformed` with one of 16,385. The same with a **wrong**
    signature and a budget of 16,385: `Malformed`, because the size comes before the signature.
13. **The writer** also refuses an empty `cert`, a suite that B6.6 does not list and a key whose length is not its suite's, where its types let a caller
    give one. What the types make impossible needs no test.
14. **`inv_5_…`, the budget.** *E* with 291 bytes and 10 fields is accepted, and both numbers are 0 afterwards. With 290 bytes, and with 9
    fields, it is `OverBudget` and neither number changed. With 300 bytes and 12 fields, *E* with a wrong label (`Malformed`) and *E* with a wrong signature
    (`NotSigned`) both leave 9 and 2. **These fail if the charge is taken out.** The reader is called directly, because `check` refuses the 290 by itself.
15. **Two faults.** One case for each neighbouring pair that can occur together: a wrong label over the budget is `OverBudget`; a
    wrong label with a wrong signature is `Malformed`; a wrong width with a wrong signature is `NotSigned`.
16. **`check` with the real reader.** Account `00…0e` in the pin: `WrongAccount`. Another install than the edge's own: `WrongInstall`. Highest version 8:
    `LowerVersion`; 7 and none: accepted. Now 1799999999, and 1799999999.999: accepted; 1800000000 and 1800000001: `Expired`.
    With everything wrong and put right one step at a time, the refusals come in the order of decision 8.
17. **Extremes.** `version` and `expires` of 0 and of 2^64 − 1 are read back unchanged.
18. **proptest.** What is written is read back. Any bytes never panic and are never accepted. The fields of what is accepted, written
    again, give the same signed part. The test compares no signature.
19. **The fuzz target `keybundle_decode`** (B10.2), with raw bytes, and with raw fields that are signed first, so that the parser is reached. Seeds: *E*,
    and one bundle of suite `0x0002`.
20. **INV-7.** No text of a refusal, in `Debug` or `Display`, holds a marker planted in `cert` or `account_uuid`.
21. **INV-2.** The type that the reader returns has the eight fields and no private key. The test names every field without `..`, so a new one stops
    the build.

*The vectors.* The card keeps the finished values in its tests, and the CTO copies them to `vectors/keybundle.json` (B6.8), as SCR-045, ruling 4,
has it. The file gets its line in `contracts.lock`.

## What this does not decide

**Out of scope, by the CTO's ruling:**
- the rotation of an AIK, and any object that carries one: its fields, its label and its frame;
- how the first pin reaches the edge, how a pin is stored, which 32-byte values may be pinned, and the reset of a pin;
- what a push key is and how it is used, and the label under which it comes;
- the format of the device list, which hash `device_list_hash` is and what it covers;
- which 16 bytes `install_id` is.

**Left open, and to whom:**
- what is inside `cert`: which keys and user ids it must have, and what happens when the AIK signed one that cannot be used (T33, OP-17). In code,
  `Certificate::from_bytes` takes the binary form and exactly one key (`plan/status/T06.md`);
- whether an expiry inside `cert` counts beside `expires` (SCR-019). That draft says it is "to be settled with the KeyBundle contract". This request
  does not settle it, so it still stands before the first card that seals;
- the lifetime of a KeyBundle, the refusal of an `expires` that is too far ahead, the largest jump of `version`, and a counter for each pinned AIK
  (E-2; ADR-002, points 1 and 7, proposed). Until then a device that signs `version` 2^64 − 1 leaves its account no higher one;
- which of two different bundles with one version is kept (T33, OP-8);
- what an edge that lost its stored versions does: every older bundle that has not expired passes again ("How AIK pins survive re-provisioning is open", B5.12);
- a vault that holds back a higher version: the edge serves the old one until `expires`;
- `compat_x25519`: what B5.2 step 2 does without a flag, and H8, the CEO's; whether V1 allows suite `0x0002` only (SCR-004);
- who makes the id of an install, how the edge learns its own, and whether it is the relay's;
- how an AIK is made and wrapped (SCR-007, Changes 5 and 10); O-37; how strict any other Ed25519 check is;
- whether the vault checks what it relays.

## Which open points of card T33 it closes

| Point | Closed? |
|---|---|
| "What waits", row 1 (label), row 3 (types, order, signature) and row 4 (suite); OP-4 | yes |
| Row 2 (`install_id`) | its bytes and its check; not where it comes from |
| Row 9 (size) | the limit; the measurement of a certificate of our own is owed |
| Row 5 (`push_pubs`) | yes under this label: the field is empty |
| Row 6 (`device_list_hash`) | its width only |
| Row 7 (expiry in `cert`) | no: SCR-019 |
| Row 8; OP-5, OP-6 and OP-7 | yes. The vectors of OP-7 are pinned already, in `vectors/third-party/dpop/rfc8032.txt`, and the card may read them there |
| Ruling 2 of T33a, both halves | written in: lines 12 and 15 |
| Ruling 5 of T33a: the order of `NotSigned` and `Malformed` | yes: decision 7 |
| OP-14 | the size limit; not the lifetime, the jump or the counter |
| OP-8 to OP-13, and OP-15 to OP-17 | no. OP-16 asks whether T33b waits for `spec/keybundle.md`; that is the CTO's |

## Lines for `xtask/layers.txt`

One line is new:

```text
# SCR-049: the tests of the KeyBundle's reader and writer.
dev-allow inkfold-keybundle proptest
```

`allow inkfold-crypto … ed25519-dalek zeroize` and `allow inkfold-keybundle inkfold-crypto inkfold-wire` are in the file. No `never` line changes.

## Effects elsewhere

- **Card T03b comes first.** It builds `LP` and the strict reader (SCR-007, Changes 1 and 2). T33b uses them and writes no second codec. The card of
  T33 names the two Changes and not the card.
- **Card T33.** T33b's row in "The split" has "the AIK and its rotation": the rotation goes. The card needs the files of decision 9, and `FUZZ_TARGETS` in
  `xtask/src/gates.rs` for `keybundle_decode`. `Pinned` and `Contents` gain an install and `Refusal` gains `WrongInstall`, in merged code. `Pinned` is an
  input in memory that the caller fills, so this says nothing of what a stored pin holds: the caller puts the edge's own install there. The gap that
  T33a's handoff names in `ValidBundle` (item 7) stays the card's.
- **Card T33c** is told that `NotSigned` can also mean a damaged store of pins (decision 3), that a second container with the same fields can come (decision 2), and that it
  supplies the edge's own install.
- **The card that first makes one of our own certificates** measures it against the limit (decision 6). It has no number yet, and has to be named in `docs/plan.md`.
- **SCR-004** loses one point of O-15 (decision 4), and, for the KeyBundle, how B5.1 and B5.3 carry a signed object (decision 2; SCR-007, "Effects elsewhere"). **SCR-003** finds B5.1's KeyBundle line changed.
- **`inkfold-envelope`** (SCR-046) has the step from a number to a `Suite` in its private reader. This format needs the same step. One function in `hpke.rs` would
  serve both; the card says where it goes.
- **B6.10** keeps "It signs the KeyBundle and its own rotations". Nothing here builds the second half.
- **`spec/crypto.md`** (draft): 4.9 gets the row of the KeyBundle as exact, and O-15, O-22 and O-38 lose what is decided here. **`spec/keybundle.md`** (B11.3) takes
  this text over when it is written.
- **Card T12c4** gets the suite of a `mek_pub` from the reader.
- **Stored data.** None to convert: no KeyBundle has been written.

## Ruled by the CTO

All on 2026-12-29, after the independent check. They take effect with the rest, when this request is accepted.

1. **`install_id`** is field 8, with 16 bytes, and `check` compares it now, with the edge's own install (decisions 1 and 8).
2. **`push_pubs`** is empty under this label (decision 5).
3. **The limit** is 16,384 bytes now. It is not part of the signed bytes, so raising it needs an update of the edges and no new signature. The measurement of a
   certificate of our own is owed before real mail (decision 6).
4. **Ed25519** is called in a module of `inkfold-crypto`. T33b owns that module and the `ed25519-dalek` line in that crate's `Cargo.toml`. O-37 stays open (decision 9).
5. **`mek_pub`** is the nested form, `LP(suite) ‖ LP(key)`, because that is the form of SCR-007, Change 2 (decision 4).
6. **What may change under this label** is the rule of decision 1.

## Not checked

- No code of the project was built or run, and no `cargo` command. The example was laid out by a script and its sums were worked out as well.
- The refusals of decision 7, and the tests 1, 3 to 12, 14 and 15 as far as they are about the reader, were walked with a literal reader and an Ed25519 of a few lines of
  Python, which gives the signatures of TEST 1 to 3. It is not reviewed and is no second implementation. No signature it made is given here.
- `verify_strict` was read in the source of `ed25519-dalek` 3.0.0 and not run. That the crate builds for `wasm32-unknown-unknown` and
  `aarch64-apple-ios`, which both crates need, was not tried; nor was whether its features add a package.
- One certificate was measured. How many old subkeys our clients keep in a certificate is not stated anywhere that was read.
- The proposed records were read in the points cited here. No outside standard was opened but the pinned RFC 8032.
- No cryptographer has read any of this.

## Draft row for `docs/company/decisions.md`

Added with the pull request that carries this request:

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-049 accepted, for building with disposable test keys only: the bytes of a KeyBundle and its signature. The label `inkfoldmail/v1/sig/keybundle`, then eight length-prefixed fields: B5.1's seven in their order and `install_id` last; then the 64 bytes of an Ed25519 signature. `version` and `expires` are big-endian `u64`, `expires` in seconds; `mek_pub` is `LP(suite) ‖ LP(key)`; `push_pubs` is empty; at most 16,384 bytes, a limit that is not signed and may be raised without a new label. Any change of the list, a width, the order or the form of an item takes a new label; a new suite does not. Until `device_list_hash` has a defined content and somebody makes `install_id`, only tests sign a KeyBundle. The signature is checked strictly, with the pinned AIK, over the bytes as received and before any field is read. A wrong label is `Malformed`. The edge refuses another account, an install that is not the edge's own, a lower version and an `expires` that is not after now; an equal version is accepted. Ed25519 is called in a module of `inkfold-crypto`; O-37 stays open. One layer line: `proptest` for the tests of `inkfold-keybundle`. | CTO, under the CEO's delegation | B5.1 gives seven names and no byte, so T33b could not be built. One Fable 5.2 check ("Accept after the listed fixes"). A Fable 5.2 read of the corrected text ("accept", no must-fix) and the CTO's read of the whole text. Protected parts: B6.2, the strictness of B6.5, and what `signed` holds in B5.3. Not reviewed by a cryptographer (B6.9). | `suite ‖ key` as one byte string (not a row of SCR-007, Change 2); the suite of `mek_pub` by its length (two suites of one length could not be told apart); `push_pubs` as an opaque byte string (the edge would accept content that no text defines); `ed25519-dalek` in `inkfold-keybundle` (a line and a change of B4, and the vault could still not use it). Not decided: rotation, what `compat_x25519` does, how the first pin arrives, the device list, the lifetime, the expiry inside `cert` (SCR-019). Owed before real mail: the measurement of a certificate of our own. | — |
