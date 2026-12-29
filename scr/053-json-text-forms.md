# SCR-053: The text forms of ids, states, bytes and integers in the API's JSON

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, after one check and one delta read by Opus 5.6 and the CTO's read of the whole
  text. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.5, "`/changes`" (one sentence added under "State is `base32(last_change)`"); B5.6, "JSON" (one block
  added) and "Endpoints" (one block added); the examples in B5.6 and B5.10 (two ids replaced)
- Protected parts touched (B0.9): "the commit ordering and `/changes` design (B5.5)", because decision 3 says what `base32` means there
  (the ordering and the design stay); "JSON strictness and the error model (B5.6)", because decision 5 narrows the integers and
  decision 1 refuses second spellings (the error model stays)
- Human review needed: none beyond the CTO, under the CEO's delegation (`CLAUDE.md`, the SCR rule). It is a wire format, so the review of
  B6.9 stays owed before real mail (`scr/README.md`). No cryptography changes. **Not reviewed by a cryptographer**
- Sources: cards T02 (OP-6, OP-7), T18 (branch `81-t18a1-jmap-door`) and T20 (OP-7, OP-8); SCR-027, 032, 036 (decision 6), 044, 045 and 048, all accepted;
  SCR-038, accepted, on branch `43-scr-account-db`; the check of this request, 2026-12-29, and the CTO's rulings on it; RFC 8620 and RFC 8887 in `vectors/third-party/jmap/`, RFC 4648 in `vectors/third-party/dpop/`; `crates/inkfold-wire`,
  `inkfold-store` and `inkfold-authsvc` on `main` at `1edbf70`

*Observed*: read in the named file. *Worked out*: a sum or a step of logic. *Computed*: by a throwaway script in Python, not by our code.
*Judgment*: an opinion. *Measured by the check*: run by the check of this request against `inkfold-wire`, with types of its own, and not by its drafter.

## Summary

B5.6 shows ids, states and bytes in its examples and gives no rule for any of them. Card T02b cannot be built without
one. T18b, which writes ids and states to the wire, and the RFC tests of T20b need it too. This request gives each value one text: the forms of SCR-032 and SCR-044 for the 16-byte ids, one letter and a number in base 32 for
email ids, mailbox ids and states, unpadded base64url for bytes, and the integer range of RFC 8620. It also says what a `StateChange`
holds, and when the first one is sent. What a client may send over the WebSocket is not small and is left out (see "Left out").

## The forms at a glance

| Value | In the spec | Text | Example |
|---|---|---|---|
| account id | `Uuid`, 16 bytes | 8-4-4-4-12 lower-case hexadecimal, with hyphens, 36 characters | `00010203-0405-0607-0809-0a0b0c0d0e0f` |
| blob id, device id | 16 bytes | 32 lower-case hexadecimal digits | `b9f00102030405060708090a0b0c0d0e` |
| email id | `INTEGER`, from 1 | `e` and the number in base 32 | `e7Q` is 250 |
| mailbox id | `INTEGER`, from 1 | `m` and the number in base 32 | `m1` is 1 |
| state | `last_change`, from 0 | `s` and the number in base 32 | `s4K2` is 4738 |
| bytes | `BLOB` | base64url without padding | `VkUB` is `56 45 01` |
| integer | — | a JSON number from −(2^53 − 1) to 2^53 − 1 | `9007199254740991` |

## The decisions

### 1. One value has one text, and the reader takes no other

**A reader accepts a text only if it is exactly the text that the writer writes for that value. Texts are compared after the escapes of
JSON are decoded. A refusal carries no text from the input.**

- *Why.* These texts are keys of maps (`mailboxIds`, `update`, `changed`). `crates/inkfold-wire/src/lib.rs` already asks that the key type of
  a map "has exactly one text for each value". Two texts for one id would get past the check for duplicate keys (*worked out*).
- *What follows.* Comparing two texts is comparing two values. So the door of T18 may go on comparing the account id "byte for byte"
  (T18, "Shape") without parsing it, and a malformed account id gets the same refusal as another member's (T18, ruling 3).
- *Escapes.* `"\u00657Q"` is `"e7Q"`, as SCR-027 has it for keys.

**The order of refusals.** There are two, and the reader checks them in this order:

| # | Check | Error of `inkfold-wire` |
|---|---|---|
| 1 | the text is longer than what is left in `Budget.bytes`; nothing is looked at, and nothing is charged | `BytesSpent` |
| 2 | the text is not one that decisions 2 to 4 write: length, letter, digits, leading zero, range, last bits | `WrongShape` |

Everything under 2 is one error, so the order inside it cannot be seen. No new error is needed. The door of T18 compares the `accountId` of a call as a text
**before** any typed read. So there a malformed account id gets the door's refusal, the one for another member's id, and never `WrongShape`.

**Where the `Budget` comes in.** Inside `inkfold_wire::read` the whole input is charged before any type is read, so the `serde` readers
charge nothing again. Outside JSON (a URL, for example) a text is read by a function that takes the text and `&mut Budget` and charges
the length of the text. Both use one parser. Decoded bytes are never longer than three quarters of their text (*worked out*).

*Judgment*, high confidence. What would change it: nothing known.

### 2. The 16-byte ids

**An account id is written in lower-case hexadecimal in the 8-4-4-4-12 form with hyphens. A blob id and a device id are 32 lower-case
hexadecimal digits. The bytes are in the order in which the text shows them. Any 16 bytes are an id: the version bits of a UUID are not
checked.**

- *Observed.* SCR-032 (lines 19-21) has the first two forms for paths, SCR-044 the account's for the spool. SCR-036, decision 6 (line 171), has the byte order. No
  accepted text gives a device id a text; that it takes the blob id's is *judgment*.
- *RFC 8620, 1.2 (lines 291-318).* An id has 1 to 255 octets from `A-Za-z0-9`, `-` and `_`: met. The same section says that it is "wise to avoid" ids that start
  with a digit or have only digits. **We depart from that in two points:** a hexadecimal id may start with a digit, and in rare
  cases a blob id or a device id has only digits (*computed:* one random id in about 3.4 million; an account id never, because of its hyphens). The letters
  `NIL`, which the RFC names too, can stand in a number of decision 3 (`eNIL` is 24149), but never alone, because every number has its letter in front. The reasons it gives are globs and
  spreadsheets, and the store already has these texts as file names.
- The hyphens stay for the account only. Without them it would have a second form (SCR-044, line 146, refused that), and with them an account id is
  never taken for a blob id or a device id.

| Option | For | Against |
|---|---|---|
| **(a) The forms of SCR-032 (recommended)** | Built already; an id in a request is the name on the disk | 36 and 32 characters; the SHOULD above |
| (b) Base64url, 22 characters | Short; one codec with decision 4 | A second text for each id; ids that differ only by case or start with `-`, which the RFC also advises against |
| (c) (a) with a letter in front | Follows the advice on digits; blob and device ids cannot change places | An id in a request is no longer the name on the disk |

*Judgment*, high confidence. What would change it: a client platform that cannot hold such an id as a key, or a second kind of 32-digit id whose mix-up does harm.
A prefix is cheap now and breaks the wire once a client has stored ids.

### 3. Numbers in base 32: states, email ids and mailbox ids

**The text is one small letter and then the number in base 32, most significant digit first. The letter is `s` for a state, `e` for an email id,
`m` for a mailbox id. The digits are `0` to `9` and `A` to `V`, capitals only, with the values of Table 4 in RFC 4648, section 7. There is no
leading zero, except that zero itself is `0`. A state is from 0 to 2^63 − 1, an id from 1 to 2^63 − 1.**

- *The digits.* B5.5 (protected, `spec/SPEC.md:658`) says "State is `base32(last_change)`" and names no alphabet. The examples are `"s4K2"` (line 706) and `"s91"` (line 806). The usual
  alphabet, RFC 4648, section 6, has no `0`, `1`, `8` or `9`, so `s91` rules it out.
- *A number, not 8 encoded bytes.* The base 32 of 8 bytes has 13 characters before its padding. The examples have 3 and 2 after the `s`
  (*worked out*).
- *The letter.* B5.6 and B5.10 show it in every state, email id and mailbox id, and RFC 8620, 1.2, calls it "a good solution": "prefix every id with a single
  alphabetical character". It also makes an email id in the place of a mailbox id, or of a state, an error.
- *Computed:* `s4K2` is 4738, `s91` is 289, `e7Q` is 250, `m1` is 1. So those four examples of the spec stand as they are.
- *The name.* RFC 4648 calls this alphabet "base32hex" and says that it "should not be referred to as only 'base32'". B5.5 does so. The added
  sentence removes the doubt without changing the words. We take its digits, not its way of grouping bits.
- *The range.* SQLite holds a signed 64-bit integer. The largest text is `s7VVVVVVVVVVVV`, 14 characters, so a reader refuses a longer one without
  reading it. **A text of 14 characters can still be above 2^63 − 1, and above 2^64. The reader uses checked arithmetic and refuses it; nothing wraps.**
  *Computed:* `eG000000000001` is 2^64 + 1, and a reader that wraps would take it for `e1`. That an id is never 0 or negative is *judgment*: SQLite counts up from 1 unless told otherwise (*recalled*), and SCR-038
  has "The id of a new item is the `change_id` that created it".
- *A client treats these texts as opaque*, so 2^53 does not matter here. The state does not say its type: a state of `Mailbox` is accepted for
  `EncryptedEmail`. That is as B5.5 has it, and is not changed.
- *`since > last_change`* is SCR-038's (`cannotCalculateChanges`). A mark for a restore stays with SCR-006.

| Option, for the digits of a state | For | Against |
|---|---|---|
| **(a) `0`–`9`, `A`–`V` (recommended)** | Fits every example; its table is in the repository | The name above |
| (b) Crockford's alphabet (*recalled*) | Fits the examples; has no `I`, `L`, `O`, `U` | No text of it is placed; its usual readers take several spellings |
| (c) RFC 4648, section 6 | The usual meaning of "base32" | Both examples of a state are wrong or read differently |
| (d) Decimal | Simplest | Changes a protected sentence |

| Option, for email and mailbox ids | For | Against |
|---|---|---|
| **(a) The same as a state (recommended)** | One codec; `e7Q` and `m1` stand | A person cannot read the number at sight |
| (b) A letter and a decimal number | Easy to read beside the database | A second codec; `e7Q` is wrong |
| (c) A decimal number alone | Simplest | Ids with digits only, which the RFC advises against; the two kinds can change places |

*Judgment*, high confidence for the state, medium for the two ids. What would change it: SCR-006 needs a state that also names a restore. Then the
state gets a second form, and the letter tells them apart.

### 4. Bytes

**Bytes are base64url (RFC 4648, section 5) without padding, white space or any other character. A length that no bytes can have is refused, and so
are last bits that are not zero. No bytes are the empty text. A field of fixed length refuses every other length: `edgeSig` is 64 bytes, 86
characters.**

- *Observed.* This is SCR-045, decision 8 (line 320), and its code is on `main`: `base64url` and `decode` in `crates/inkfold-authsvc/src/dpop.rs`.
- *Computed:* the example `"envelope":"VkUB…"` in B5.6 is `56 45 01`, which is `"VE"` and version 1, the start of the envelope in B5.2. That holds
  for both base64 alphabets; the examples do not tell them apart.
- *Where it lives.* `inkfold-wire` gets its own encoder and decoder, written by hand as in `dpop.rs`: no crate for it is allowed there. `inkfold-authsvc`
  may use `inkfold-wire` (`xtask/layers.txt`), so a later card can drop its copy. Nothing in `inkfold-authsvc` changes with this request.
- Whether `envelope` may be empty and whether `pkesk` may be `null` after shredding belongs to the struct (T02c).

| Option | For | Against |
|---|---|---|
| **(a) As SCR-045 (recommended)** | One form in the project; needs no escape in a URL | A client whose library writes padding must strip it |
| (b) Base64 with padding | The default of many libraries (*recalled*) | A second form; `+` and `/` |
| (c) Hexadecimal | Simplest | Twice the bytes, where base64url adds a third |

*Judgment*, high confidence. What would change it: a client platform that cannot write it.

### 5. The range of integers

**Every integer in the JSON of the API (B5.6 and B5.10) is from −(2^53 − 1) to 2^53 − 1, and one that cannot be negative is from 0 to 2^53 − 1. The reader
refuses any other, and the writer refuses to write it. A field whose Rust type is narrower keeps its narrower range.**

- *Observed*, RFC 8620, 1.3 (lines 320-327): "-2^53+1 <= value <= 2^53-1, the safe range for integers stored in a floating-point double". 2^53 − 1 is 9007199254740991.
- *How.* `inkfold-wire` gets two types, a signed and an unsigned one, that cannot be made outside the range. No wire struct of the API has a
  bare `u64`, `i64`, `usize` or `isize`.
- *What enforces it.* `read` does not see a forgotten type. T02c and T02d carry a test that searches the wire structs of the API for `u64`, `i64`, `usize`,
  `isize`, 128-bit integers and floats, as SCR-048 does for its attributes. The `xtask` gate that SCR-048 owes covers the other crates. Until then only
  review does. A number in a call's opaque arguments is checked when the arguments are read into their type, not before.
- SCR-027 stays word for word: `-0`, `1.0` and `1e2` are refused, and nothing wraps, rounds or saturates.
- *What it costs.* The largest `quotaBytes` is 2^53 − 1 bytes, just under 8 PiB (*worked out*).
- **Not covered:** the claim `iat` of a proof (SCR-045) and any other JSON outside the API.

| Option | For | Against |
|---|---|---|
| **(a) Two types in `inkfold-wire` (recommended)** | Changes no merged code | An author can forget them, without an error: hence the search |
| (b) `read` refuses every number outside the range | Nobody can forget it; it also sees values that are only stored | Contradicts merged tests: `tests/json/shape.rs:26-27` reads `u64::MAX` and `i64::MIN`, and `crates/inkfold-authsvc/src/dpop/tests/proof.rs:341` reads `u64::MAX` as an `iat`. SCR-045 would need an amendment |
| (c) No range | Nothing to do | A client in JavaScript rounds a larger number without a word |

*Judgment*, high confidence for the range, medium for (a) over (b). What would change it: a wire struct merged with a bare `u64`.

### 6. What a `StateChange` holds (T20, OP-8)

**A `StateChange` has two members. `@type` is `"StateChange"`. `changed` has exactly one member: its key is the id of the account the socket belongs to, and
its value has one or both of the members `Mailbox` and `EncryptedEmail`, each with the state of that type. There is no `pushState`. A
reader refuses every other form with `WrongShape`: no account or two, no type, a type with `null`, an unknown type or member, and an `@type` that is not the
plain text. The types cannot hold such a value, so nothing can write one.**

**The vault answers each `WebSocketPushEnable` with one `StateChange` that holds the current states of the types it asked for. If it asked for none of the two
types, nothing is sent.**

- *Observed*, RFC 8620, 7.1 (from line 3501): `changed` is "a map of an 'account id' to an object"; its keys are "the type name 'Foo'", and the value is "the 'state' property that
  would currently be returned by a call to 'Foo/get'". Our method is `EncryptedEmail/get`, so the name is `EncryptedEmail` and not `Email`. These two are the
  only types with `/changes` (B5.6, `spec/SPEC.md:691`).
- *One account:* INV-11. *`pushState`:* RFC 8887, 4.3.5.1 (line 293), marks it "(optional)". It could be made from the two states and
  needs no stored value. It is left out because the first `StateChange` after an enable message tells the client the same.
- *How it is read.* One account id and its states, not a map. `@type` is an ordinary member, read by hand as `ErrorName` is, because a derived enum also takes
  `{"StateChange":null}`. None of the attributes that SCR-048 forbids is needed. *Measured by the check:* the plain derived struct takes five of the refused forms.

**Why the current states are sent: the race.** `WebSocketPushEnable` has no acknowledgement, and `/changes` goes over HTTP, another connection. So this order is
possible (*worked out*; no socket exists to run it on):

1. the client connects again and asks `/changes`; the answer is complete at that moment;
2. a mail arrives; push is not on yet, so nothing is sent;
3. the vault handles the enable message.

With nothing sent at step 3, the client hears of the mail only with the next change or its own next request. No mail is lost, but it shows late, and this socket is the
fallback for when the relay fails (B5.8). With the states sent, the client compares them with its own and asks again. T20b's acceptance, "the client ends with the
newest state of each type it asked for", holds only so.

- *The order in the vault* (*worked out*): it turns push on **first** and reads the states **after** that. The other way round, a change between the two is lost again. For each type the vault
  sends the highest of three: the state it read, the one that waits, and the last one it sent on this socket. So no state that goes out is lower than one that went out
  before. The answer may be joined with a `StateChange` that waits: there is still at most one.
- *The RFC allows it.* RFC 8887, 4.3.5.2 (lines 318-319), "will only be sent if the data for one of these types changes", stands under `dataTypes` and says which types are sent, not
  when. No sentence was found that asks for a first message or forbids it.
- *Cost:* one read of the caller's own two states for each enable message. How many such messages a client may send is a limit for T20c (T20, OP-10).

```json
{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}}
```

The options are `Email` for the second name (a client for RFC 8621 would know it, and `Email/get` does not exist here), a `pushState` (one more member to read and
check), and sending nothing at the start (the race above). *Judgment*, high confidence for the names and the first message, medium on `pushState`. What would change it: a stock JMAP library in our client.

## Examples and refused inputs

*Computed.* The script read and wrote each row, and 20,000 random numbers and byte strings came back unchanged. Every refusal is
`WrongShape`, given that the text stands in valid JSON; a raw line break in a string is `Malformed`. *Measured by the check:* every row of the first draft, through `read`, as a
value and, for the ids, the states and the integers, as a key of a map. The four rows marked ° are new; the check ran them too.

| Kind | Accepted: text and value | Refused |
|---|---|---|
| account id | `00010203-0405-0607-0809-0a0b0c0d0e0f`: bytes `00` to `0f` | the same in capitals (`…0A0B0C0D0E0F`); without hyphens; in `{}`; a space in front; one digit fewer or more; a hyphen one place on; `a1`; `install`; empty |
| blob id, device id | `b9f00102030405060708090a0b0c0d0e`: bytes `b9 f0 01 … 0e` | capitals; 31 or 33 digits; with hyphens; `0x…`; `+…`; a `g`; `#k1`; empty |
| email id | `e1`: 1. `eV`: 31. `e10`: 32. `e7Q`: 250. `e7VVVVVVVVVVVV`: 2^63 − 1 | `e`; `e0`; `e07`; `e7q`; `E1`; `7Q`; `m1`; `e1W`; `e+1`; `e-1`; `e 1`; `e7Q=`; `#k1`; `e8000000000000` (2^63); `eG000000000000`° (2^64); `eG000000000001`° (2^64 + 1, which wraps to 1); `e10000000000000` (15 characters); `e` and the Arabic digit one; empty |
| mailbox id | `m1`: 1 | `m0`; `m01`; `M1`; `e1` |
| state | `s0`: 0. `s91`: 289. `s4K2`: 4738. `s80000000000`: 2^53. `s7VVVVVVVVVVVV`: 2^63 − 1 | `s`; `s00`; `s04K2`; `s4k2`; `S4K2`; `4K2`; `s4K2=`; `sW`; `e1`; `s8000000000000` (2^63); `sG000000000000`° (2^64, which wraps to 0); `sVVVVVVVVVVVVV`° (2^65 − 1); empty |
| bytes | empty: none. `AA`: `00`. `VkUB`: `56 45 01`. `VkUBAA`: `56 45 01 00`. `____`: `ff ff ff`. `-_8`: `fb ff` | `A` and `AAAAA` (no such length); `AB` and `VkV` (last bits not zero); `AA==`; `VkUB=`; `Vk+/`; `Vk UB`; an escaped line break at the end |
| `edgeSig` | 86 characters for 64 bytes | 63 or 65 bytes; empty |
| integer | `0`; `9007199254740991`; for a signed one `-9007199254740991` | `9007199254740992`; `-9007199254740992`; `-1` for an unsigned one; `-0`; `1.0`; `1e2`; `"1"` |

For every kind but the integer, a JSON value that is no string (`null`, `7`, `[…]`, `{…}`) is refused.

## Proposed text

For B5.5, after "State is `base32(last_change)` per type, within the account database.":

> The text is `s` and then `last_change` as a number in base 32, most significant digit first, with the digits `0`–`9` and `A`–`V` (RFC 4648,
> Table 4), in capitals and without a leading zero. Zero is `s0`. A number above 2^63 − 1 is refused; nothing wraps.

For B5.6, "JSON", after the sentences of SCR-027 and SCR-048:

> - **One text for each value.** A reader accepts only the text that the writer writes, after the escapes of JSON are decoded.
>   - An account id is lower-case hexadecimal in the 8-4-4-4-12 form with hyphens. A blob id and a device id are 32 lower-case hexadecimal digits.
>   - An email id is `e`, and a mailbox id is `m`, followed by the number, from 1 to 2^63 − 1, in the digits of a state (B5.5). A state is from 0 to 2^63 − 1.
>   - Bytes are base64url (RFC 4648, 5) without padding. A length that no bytes can have, and last bits that are not zero, are refused.
> - In the requests, responses and `StateChange` objects of the API (B5.6, B5.10), an integer is from −(2^53 − 1) to 2^53 − 1, and from 0 if it cannot be negative
>   (RFC 8620, 1.3). A field with a narrower type keeps its narrower range. The writer keeps the same range. Other strict JSON, such as the claims of a DPoP proof,
>   keeps the range of its field's type.

For B5.6, "Endpoints", after "The WebSocket (RFC 8887) carries `StateChange` only.":

> A `StateChange` names one account, that of the socket, and one or both of the types `Mailbox` and `EncryptedEmail`. It has no `pushState`, and a reader refuses every other
> form. The vault answers each `WebSocketPushEnable` with one `StateChange` that holds the current states of the types it asked for, read after push is on
> and never lower than a state already sent on that socket; `null` asks for both. If it asked for
> none of the two types, nothing is sent.

In the examples, `"accountId":"a1"` (B5.6, lines 701 and 706) and the key `"u7K"` (B5.10, lines 802 and 806) become `"00010203-0405-0607-0809-0a0b0c0d0e0f"`.

## Tests that the build cards must carry

For T02b, in `inkfold-wire`:

1. Every accepted row of the table: read to its value, and the value written back to the same text.
2. Every refused row: `WrongShape`, read as a JSON string and read as a bare text with a `Budget`.
3. As a key of a map: an id is read. Each kind as `null`, a number, an array of 16 numbers and an object: refused.
4. proptest: any value written and read is the same; any text that is accepted is what the writer writes for it.
5. `inv_5_…`: a text one byte longer than the budget is `BytesSpent` and charges nothing; one that fits charges exactly its length, also when it is then refused.
   Inside `read`, the budget falls by the length of the input once.
6. `inv_7_…`: a marker in a refused text is in neither the `Debug` nor the `Display` text of `inkfold_wire::Error`. The id types are also read through plain
   `serde_json`, and that error shows no marker text. This holds for a refused text. For a value that is no string, only the error of `read` is promised: `serde`'s own message quotes a number.
   For the integer types only the error of `read` is promised: `serde`'s own message quotes a wrong value, so it is
   never kept or printed. The `Debug` text of an id is the name of its type and shows no value.
7. The two integer types at 2^53 − 1, one above, and the same below zero; making one outside the range is an error and never wraps,
   so nothing can write it. The same for a state and the two numbered ids at 0, −1 and 2^63 − 1.
8. The bytes against the test vectors of RFC 4648, section 10, without their padding.
9. The readers are added to the fuzz target `strict_json`: no panic, and what is accepted is written back to the same text. No new target.

For T18a2: an account id in capitals is refused exactly as another member's is; `maxChanges`: 0 is refused by the method, 1 and
2^53 − 1 are taken, 2^53 is refused by the type.
For the card that builds `StateChange`: its bytes as in the example; one type and both; refused: no account, two accounts, no type, `null` for a type, `Email`, `pushState`, another
`@type`, no `@type`, `{"StateChange":null}` as the `@type`, an array for the object; no `inv_11` in the name of a test over fakes.
For T20b, over values: a change before, between and after the enable message and the read of the states; a change whose state is sent before the answer is; the client ends with the newest state each time; an enable message for
neither type sends nothing.

### Ruled by the CTO for T02b (2026-12-29)

1. **`Debug`** of an id shows the name of the type and no value (INV-7).
2. **A constructor** returns an error for a value out of range and never wraps.
3. **Fuzzing:** the readers are added to `strict_json`. There is no new target, so `xtask/src/gates.rs` does not change.

## What this does not decide

- Which error name of the API a bad id or state gets, and at which level (T02, OP-5; T18, OP-5).
- The text of a creation id (a key of `create`), and references to one (`#k1`), which these readers refuse: no card has the question yet; T19 or T18b must take it.
- `"install"` as an `accountId` (B5.10). It is no account id, and the type for one refuses it. T34 compares it as a text.
- Other ids: submission, invite, domain, address, thread, delivery. Each comes with its card. *Judgment:* 16 bytes as a blob id, a number with a letter of its own.
- Dates, keywords, `null` for a missing `pkesk`, unknown members of a request, and how strict a client is with an answer (T02, OP-4).
- In which text an id stands in a URL. All forms here need no escape there (*worked out*).
- Which crate the store and the frames take their id types from, and the layer line `allow vault-core inkfold-wire`, which T20b needs and no accepted text gives.

## Left out: what a client may send over the WebSocket (T20, OP-7)

It is not small, for two reasons. The quotes are *observed*; what follows from them is my *reading*:

1. RFC 8887, 4.3 (lines 192-200), lets a client send a Request, a `WebSocketPushEnable` or a `WebSocketPushDisable`, and 4.3.1 (line 219) says that a server "MUST return an appropriate JSON Problem Details
   object" for a bad request. To close the socket instead, as the card recommends, departs from both, and the second touches the error model, which is protected.
2. Appendix A (`spec/SPEC.md:1411`) says "8887 M", so it must then say what is left out.

For that request, *judgment*, medium confidence: take the two push messages only and close on anything else. What the vault sends
after an enable message is decided above (decision 6). The messages can be read without the
`tag` that SCR-048 forbids, through one private struct and `try_from` (*measured by the check*). **Until it is accepted, the reader of client messages in T20b stays blocked.** The conversation over values, and `StateChange`, do not wait for it.

## Effects elsewhere

- T02: OP-6 and OP-7 are answered for what is named here. The error registry (OP-5) leaves T02b and gets a part of its own. OP-11 (the contract file) stays open;
  T02b can go before it only as T02a did (T02, ruling on OP-1).
- T18a2: did not wait for text forms (T18, ruling 1); T18b does.
- T20: OP-8 is answered whole; OP-7 stays.
- `spec/wire/*.rs` and `spec/jmap.md`, when written, take these forms.

## Not checked

- The drafter built nothing and ran no `cargo` command. The check ran the first draft's rows with types of its own; that shows that the rules can be built, not that T02b's code is right.
- The race of decision 6 and the order in the vault are worked out from the texts.
- No fuzzing, no wasm32 or iOS build.
- Whether client libraries on each platform write unpadded base64url with zero last bits.
- RFC 8621 is not in the repository; what is said of it is *recalled*.

## Draft row for `docs/company/decisions.md`

| 2026-12-29 | SCR-053 accepted: the text forms in the API's JSON. One text for each value, and a reader refuses every other. An account id in the 8-4-4-4-12 form, a blob id and a device id as 32 lower-case hexadecimal digits; an email id, a mailbox id and a state as `e`, `m` or `s` and the number in base 32 (`0`–`9`, `A`–`V`, no leading zero); bytes as unpadded base64url; integers of the API within ±(2^53 − 1), the claims of a proof not included. A `StateChange` names one account and the types `Mailbox` and `EncryptedEmail`, with no `pushState`; the current states are sent at each `WebSocketPushEnable` (`null` asks for both; none if it asks for neither), never lower than one already sent on that socket. | CTO, under the CEO's delegation | B5.6 gives examples and no rule, so T02b could not be built, and T18b and the tests of T20b would have had to guess. Without the first states, a mail that arrives between the client's `/changes` and the enable message is not announced. The forms are those of SCR-032, SCR-044 and SCR-045, and four of the spec's own examples stand. | Base64url for ids; decimal numbers; the range inside the reader for every caller (it contradicts merged tests); sending nothing when push starts. | Hexadecimal ids may start with a digit, and a rare one has only digits, which RFC 8620, 1.2, advises against. Until T02c's search, only review finds a bare `u64` in a wire struct. What a client may send over the WebSocket is not decided. Protected parts (B5.5, B5.6). Not reviewed by a cryptographer. |
