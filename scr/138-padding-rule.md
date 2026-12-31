# SCR-138: How a message is padded to its size bucket

- Status: accepted by the CTO under the CEO's delegation, 2026-12-30, after the CTO's whole read and a check on Fable 5.2 of the same day (accept after fixes; the fixes are in this text); not reviewed by a cryptographer (B6.9). For test installs and disposable test keys only
- Date: 2026-12-30
- Author: drafter for the CTO
- Spec sections changed: B5.2, step 5 "Padding" (added text); B4, the rows of `inkfold-envelope` and `inkfold-pgp` (a few words); B11.6, the row of T05
- Protected parts touched: B0.9, "the sealing format (B5.2)", and nothing else
- Human review needed: the CTO under the CEO's delegation, after the check. The review of B6.9 stays owed before real mail
- Sources: `spec/SPEC.md` B0.9, B4, B5.1, B5.2, B5.6, B11.6; SCR-004 part a, SCR-047, SCR-056, SCR-085, SCR-107 (accepted); SCR-037 part 1 (accepted), group J; RFC 9580 as pinned in `vectors/third-party/pgp/rfc9580.txt`, sections 4.2.1, 5.9 and 5.14. Not authority: `spec/crypto.md`, O-17 (a draft)

*Worked out*: a sum or a step of logic. *Computed*: by a throwaway script that uses none of the project's code. *Judgment*: an opinion, or a value that no text gives.

## Summary

B5.2 step 5 asks for a Padding packet and names eight sizes. Accepted requests have since said that `seipd` has exactly the size of its bucket. This request says what is inside: how the bytes of a bucket divide between the message and the Padding packet, the longest message of each bucket, what happens above the largest, and where the code lives. Every length header inside is written in the 5-octet form. A message of more than 67,092,404 bytes is not sealed.

## What is fixed already

| What | Where |
|---|---|
| The eight sizes, 4 KiB to 64 MiB; their numbers 0 to 7 | `spec/SPEC.md:450`; `scr/047-routing-record-bytes.md:88` to `:95` |
| `seipd` has exactly the size of the smallest bucket that holds the message | `scr/004-sealing-spool-and-evp.md:223`; `scr/056-spool-file-order.md:73` |
| For a bucket of `T` bytes, the plaintext inside has `inner(T) = T − 58 − 16 × ceil((T − 58) / 65,552)` bytes, and `seipd` has `58 + inner + 16 × ceil(inner / 65,536)` | `scr/056-spool-file-order.md:73` |
| The bucket is chosen from the length of `M`, the received message without a results header | `scr/056-spool-file-order.md:45`; `scr/004-sealing-spool-and-evp.md:192`, `:224` |
| The pad is a packet of its own beside `M`, random, drawn while the body is written; `content_sha256` does not cover it | `scr/004-sealing-spool-and-evp.md:220`, `:221`; `scr/056-spool-file-order.md:51` |
| The caller has the whole `pkesk` before the first byte of `seipd`; what is held between the two steps holds the session key, is used up by the second, shows nothing in `Debug`, gives the key to nobody and is wiped on drop | `scr/056-spool-file-order.md:59` to `:67` |
| The content is padded here. The envelope is not: O6 | `scr/004-sealing-spool-and-evp.md:227`, `:328` |
| The reader on `main` skips a Padding packet before or after the literal one | `crates/inkfold-pgp/src/message.rs:220`; the test `the_contents_are_one_literal_packet`, `crates/inkfold-pgp/tests/pgp/refusals.rs:293` |

Where SCR-051, SCR-054 and SCR-056 take a size, a length or a bucket from a padding rule, they take it from this request.

## The rule

### 1. What has the bucket's size

`seipd`, its packet header included, has exactly `T` bytes, where `T` is one of the eight sizes. `pkesk ‖ seipd` is a little longer.

### 2. The bytes

`n` is the length of `M`, `p` the number of pad bytes.

**The body, `T` bytes:**

| Offset | Length | What |
|---|---|---|
| 0 | 1 | `d2`, the packet type SEIPD |
| 1 | 5 | `ff`, then `T − 6` as a big-endian `u32` |
| 6 | 4 | `02 09 02 0a`: version 2, AES-256, OCB, chunks of 64 KiB |
| 10 | 32 | the salt, random |
| 42 | `T − 58` | the plaintext below in chunks of 65,536 bytes, the last one shorter or full, each followed by its tag of 16 bytes |
| `T − 16` | 16 | the final tag |

**The plaintext inside, `n + p + 18` bytes:**

| Offset | Length | What |
|---|---|---|
| 0 | 1 | `cb`, the packet type Literal Data |
| 1 | 5 | `ff`, then `n + 6` as a big-endian `u32` |
| 6 | 6 | `62 00 00 00 00 00`: binary, an empty file name, a date of zero (RFC 9580, 5.9) |
| 12 | `n` | the message |
| 12 + `n` | 1 | `d5`, the packet type Padding |
| 13 + `n` | 5 | `ff`, then `p` as a big-endian `u32` |
| 18 + `n` | `p` | the pad |

2.1. Each of the three packet lengths is written in the 5-octet form (RFC 9580, 4.2.1.3), and no Partial Body Length is written.

*Why, worked out:* the standard gives the 1-octet form to lengths up to 191 and the 2-octet form to 192 to 8,383 (`rfc9580.txt:1009` to `:1013`). With the shortest form for each, a whole Padding packet can have 2 to 193, 195 to 8,386, or 8,390 bytes and more. No Padding packet would have 194, 8,387, 8,388 or 8,389 bytes, and a message that leaves such a gap could not be padded. The standard allows the 5-octet form for any length up to 4,294,967,295 (`:1015`).

2.2. There is always exactly one Padding packet, and it is the last packet, also when `p` is 0. RFC 9580, 5.14, says it SHOULD be last.

2.3. The pad is random, from the operating system, and fresh for each account's body. RFC 9580, 5.14: "Its contents SHOULD be random octets".

2.4. Chunks are 64 KiB. The sums of section 3 rest on it.

2.5. The session key and the salt are new for every body, drawn inside `inkfold-pgp`, and never given by a caller.

### 3. Which bucket

The bucket is the smallest size `T` for which `p` is not negative, with

`p = inner(T) − 18 − n` and `inner(T) = T − 58 − 16 × ceil((T − 58) / 65,552)`.

So the longest message of a bucket is `inner(T) − 18` bytes: 6 bytes of literal header, 6 bytes of literal fields and 6 bytes of padding header.

| Bucket | `T` | `inner(T)` | Longest message |
|---|---|---|---|
| 0 | 4,096 | 4,022 | 4,004 |
| 1 | 16,384 | 16,310 | 16,292 |
| 2 | 65,536 | 65,462 | 65,444 |
| 3 | 262,144 | 262,022 | 262,004 |
| 4 | 1,048,576 | 1,048,262 | 1,048,244 |
| 5 | 4,194,304 | 4,193,222 | 4,193,204 |
| 6 | 16,777,216 | 16,773,062 | 16,773,044 |
| 7 | 67,108,864 | 67,092,422 | **67,092,404** |

**The second way, by whole chunks.** A full chunk takes 65,552 bytes. Write `T − 58 = k × 65,552 + r`. For each of the eight sizes `r` is above 16, and then `inner = k × 65,536 + (r − 16)`.

| `T` | `T − 58` | `k` | `r` | `k × 65,536 + (r − 16)` | minus 18 |
|---|---|---|---|---|---|
| 4,096 | 4,038 | 0 | 4,038 | 0 + 4,022 = 4,022 | 4,004 |
| 16,384 | 16,326 | 0 | 16,326 | 0 + 16,310 = 16,310 | 16,292 |
| 65,536 | 65,478 | 0 | 65,478 | 0 + 65,462 = 65,462 | 65,444 |
| 262,144 | 262,086 | 3 | 65,430 | 196,608 + 65,414 = 262,022 | 262,004 |
| 1,048,576 | 1,048,518 | 15 | 65,238 | 983,040 + 65,222 = 1,048,262 | 1,048,244 |
| 4,194,304 | 4,194,246 | 63 | 64,470 | 4,128,768 + 64,454 = 4,193,222 | 4,193,204 |
| 16,777,216 | 16,777,158 | 255 | 61,398 | 16,711,680 + 61,382 = 16,773,062 | 16,773,044 |
| 67,108,864 | 67,108,806 | 1,023 | 49,110 | 67,043,328 + 49,094 = 67,092,422 | 67,092,404 |

*Computed* too: a search for the plaintext length whose body, counted chunk by chunk, has `T` bytes gives the same eight numbers.

*On the edge:* a message of 4,004 bytes gets bucket 0 with `p` = 0. One of 4,005 gets bucket 1 with `p` = 12,287.

### 4. Above the largest bucket

A message of more than 67,092,404 bytes has no bucket, and nothing is sealed. It is refused where the bucket is chosen, before a byte of the message is read. There is no ninth size and no unpadded body: the routing record has no number for either (`scr/047-routing-record-bytes.md:96`).

Mail from port 25 cannot reach it: it stops at 52,428,800 bytes (`spec/SPEC.md:388`). B5.6 allows an upload of 72 MiB (`spec/SPEC.md:685`); no body of this format is larger than 64 MiB.

### 5. What the writer refuses, in this order

The caller names `n` and `T` before it gives the writer a byte of the message.

| # | Refused | Kind of error | Given out so far |
|---|---|---|---|
| 1 | No body of `T` bytes can hold `n`: `p` would be negative, `T` is above 4,294,967,301, or `T` is a length that no body has, such as 65,611 to 65,626 (the smallest body has 92 bytes) | **target** (new) | nothing, no random drawn |
| 2 | The certificate lacks a subkey asked for | as today | nothing |
| 3 | The system gives no randomness | random source, as today; also when the pad cannot be drawn, never a panic | nothing; for the pad, a part |
| 4 | The message has fewer or more than `n` bytes; found before the first pad byte is drawn | **length** (new) | a part |
| 5 | Reading the message or writing the body fails | the input or output error, as today | a part |
| 6 | The body written has not exactly `T` bytes: a fault in the code | encryption failed, as today | all of it |

Every failure uses the writer up: nothing is tried again with its key and salt (a retry would use a nonce twice under one key; SCR-107, R1). After any error the caller throws away what was given out. Such a part has no final tag, so it never opens. Neither new error carries a number.

### 6. The reader

`open_message` does not change. It does not check the pad or the length of a body (RFC 9580, 5.14: "Such a packet MUST be ignored when received"), so a body of another length, for example from another OpenPGP tool, stays readable. A client never shows a pad as content.

Consequences for the budget of a reader, *worked out*: a body with one session-key packet needs 4 packets (that one, the body, the literal, the padding), and 5 with `compat_x25519`.

### 7. Where it is built

- `inkfold-pgp` seals with padding. No call seals without a named `n` and `T`. One public function gives the smallest body for `n` (`p` = 0). The crate does not know the eight sizes.
- `inkfold-envelope` takes that length and gives the smallest of the eight buckets, or none. `BUCKET_SIZES` stays the only list of sizes. The crate gains the dependency `inkfold-wire`, for `SizeBucket`; `xtask/layers.txt` has the line already.
- `inkfold-pgp` stays the only crate that writes OpenPGP (`spec/crypto.md`, O-17, and SCR-037, group J, recommend this).
- The two steps are those of SCR-056, decision 3.
- No crate from outside is added.

The pad is never held whole in memory: under section 3 it can have 50,319,359 bytes (a message of 16,773,045 bytes in bucket 7), and up to 67,092,404 when a caller names the largest size for an empty message. Sealing holds at most 256 KiB of the message and the pad that it has taken and not yet given out, the bound that the memory test on `main` already has.

## The rules of this request

| # | Rule | State | The other way |
|---|---|---|---|
| P1 | The length measured is that of `seipd` | fixed already | |
| P2 | 5-octet lengths for the three packets, no partial lengths | **accepted**, *judgment* | The shortest form: four gaps cannot be filled |
| P3 | Always one Padding packet, last | **accepted**, *judgment* | None when the message fits exactly: a second shape, and a gap of 1 to 5 bytes that nothing fills |
| P4 | Random pad from the operating system, streamed | **accepted**, *judgment* | Zeros: against the SHOULD of RFC 9580 |
| P5 | Chunks of 64 KiB are part of this format | as merged | 4 KiB: more tags |
| P6 | The smallest bucket that fits | fixed already | |
| P7 | Above 67,092,404 bytes nothing is sealed | **accepted**, *judgment* | A ninth bucket: needs a new version of the routing record |
| P8 | The caller names the length first, and a message of another length is an error | **accepted**, *judgment* | Count while sealing and choose the bucket at the end: partial lengths, and the size is known too late to refuse |
| P9 | The reader checks neither padding nor size | **accepted**, *judgment* | Refuse other sizes: loses good mail |
| P10 | No call seals without a named length. `inkfold-pgp` does not know the sizes, so a caller that names the smallest body gets an empty pad and shows the length. The documentation of both functions says that `T` comes from `inkfold-envelope`, and the test of every card that seals checks it | **accepted**, *judgment* | The sizes in `inkfold-pgp` too: a second list |

## What is still seen

Whoever sees a body learns one of eight values, so at most 3 bits. Large buckets are rare (*judgment*), so their number tells more, and a sender chooses the bucket by the size of what it sends. Padding does not hide the arrival, the number of recipients, the length of the envelope, or the size on the sender's own connection to the edge. A message of 4,005 bytes is stored as 16,384, and the quota counts the padded length (SCR-038, decision 2). Whoever seals can put anything into the pad, and it stays in the stored body and in an export.

## Worked examples

*Computed*, twice, by two scripts. Disposable values: session key `00` to `1f`; salt `20` to `3f`; the pad is SHA-256 of a big-endian `u32` counter from 0, joined and cut, only so that the example can be made again. A real pad is random.

| | Message | Bucket | `p` | Literal header | Padding header | The body begins |
|---|---|---|---|---|---|---|
| A | `Subject: hi`, CR LF, CR LF, `hello`, CR LF (22 bytes) | 0 | 3,982 | `cb ff 0000001c 62 00 00000000` | `d5 ff 00000f8e` | `d2 ff 00000ffa 02 09 02 0a` |
| B | 4,004 times `x` | 0 | 0 | `cb ff 00000faa 62 00 00000000` | `d5 ff 00000000` | `d2 ff 00000ffa 02 09 02 0a` |
| C | 4,005 times `x` | 1 | 12,287 | `cb ff 00000fab 62 00 00000000` | `d5 ff 00002fff` | `d2 ff 00003ffa 02 09 02 0a` |
| D | 65,000 times `x` | 2 | 444 | `cb ff 0000fdee 62 00 00000000` | `d5 ff 000001bc` | `d2 ff 0000fffa 02 09 02 0a` |

| | SHA-256 of the plaintext inside | SHA-256 of the body |
|---|---|---|
| A | `65be9342a52f87067434f349009d06524dd4522b9a84aa5c72625f9ba7ac2dda` | `d1cbbe25f44b3529cb798b4fb067e4c029b743330b2a7857cd797c2ac136c7b5` |
| B | `5017360b40538fc5b343f70d910bc79285b2caae96baf50251ae8a3ea6ea0d0d` | `cf85f0080e860da773bcf35bb1614d55175fbbdd4e2b1376439cf62e60957199` |
| C | `409cc7158422cb8903c72342e9ed01383717108299924501feb6cd90f92801a8` | `d5c3ee95fd6dbbd6fca22e0cd9e88bd8ecd947a3cde6dd5ffe190955a1c6d74a` |
| D | `1c424d0809dc63310e26ddfae8be15633f3fd3805390fe77e7b5f5c218874d4a` | `273afbf09b12126eeedf58914d0bd16ec209531cc5a532baca8f1fa15d9800ae` |

The message keys and nonces are those of RFC 9580, 5.13.2, the same as in SCR-107, R1.

## Tests

The card carries each of these. Names can change; cases cannot be dropped.

| # | Case | Expected | The fault it must notice |
|---|---|---|---|
| 1 | Examples A to D through a private writer that takes the key, the salt and the pad | The headers and both hashes, as literals | Another byte anywhere in the format |
| 2 | The bodies of test 1, each with a session-key packet for a test key, opened | The message | A body that our reader does not open |
| 3 | For each of the eight sizes: the longest message, and one byte more | The bucket and `seipd` of exactly its size; then the next bucket; above the last, none. The numbers stand in the test as literals | An off-by-one in `inner`, or a wrong bucket |
| 4 | Lengths 0 and 1, each length from 65,218 to 65,818, and each edge up to 262,004. Each is sealed twice: into its bucket, and into the smallest body for its length (an empty pad; at 65,518 the plaintext inside fills one chunk exactly) | `seipd` has exactly the length named and opens to the message | A wrong count of tags at a chunk's end |
| 5 | `n` = 3,816 in bucket 0; 7,911, 7,910 and 7,909 in bucket 1: Padding packets of 194, 8,387, 8,388 and 8,389 bytes in all | As test 4 | A length written in the shortest form |
| 6 | The empty message with `T` = 91, 92, 65,610, 65,611, 65,626 and 65,627 | target, sealed, sealed, target, target, sealed; a refusal gives nothing out | A length that no body has is accepted |
| 7 | `n` too large for `T`, with a certificate that also lacks the subkey | target, and the message was not read | The order of rows 1 and 2 |
| 8 | A message one byte shorter and one longer than `n`, for `n` = 0 (longer only), 22 and 4,004; the same with a pad source that always fails | length, each time | The length check comes after the pad is drawn, or is missing |
| 9 | A random source that fails at the pad | random source, no panic | A panic, or another error |
| 10 | One message sealed twice | The two pads, the two salts and the two session keys differ | A reused random value |
| 11 | Memory: a message of 50 MiB into bucket 7, the message and the pad both counted; and a message of 67,092,404 bytes opened | At most 256 KiB taken and not yet given out, in both | The message or the pad is held whole |
| 12 | Example A with one byte changed at each place from 10 on | The reader's "damaged", each time | A byte that the seal does not cover |
| 13 | A body with a pad of zeros, with two Padding packets, with one in front | Opens | A reader that checks the pad |
| 14 | `compat_x25519` on and off | `seipd` has the same length | The recipients change the body |
| 15 | Index `i` of `BUCKET_SIZES` against `SizeBucket` number `i`, all eight; no ninth | Equal (owed by SCR-047) | The two lists drift |
| 16 | proptest: any message up to 300,000 bytes | Exact size, smallest bucket, opens | A length between the fixed cases |
| 17 | `inv_7_…`: `Display` and `Debug` of the two new errors | No length and no byte of the message | Content in an error |
| 18 | `inv_1_…`: each refusal and each failure of section 5 after the first byte, with a marker in the message | The marker is in nothing that was given out | Readable text of the message leaves the sealer |

A test cannot see a sealer that draws the whole pad first and then streams it. The reviewer looks for that.

**Merged tests.** The tests on `main` that seal gain the two lengths, and none is dropped. Four also change a number, because the bytes change: in `another_version_is_refused` the version of the body is byte 6 and not byte 2; in `inv_5_every_limit_of_the_budget_holds` opening needs 4 packets and not 3; in `a_truncated_message_is_an_error` the borders of the long body are 42, 65,594, 131,146, 196,698 and the length less 16; `fifty_mebibytes_pass_through_a_quarter_of_one` becomes test 11. Tests that walk over every byte ask for the smallest body (116 bytes for the text of the tests), so that they still try every bit. The pull request lists these changes.

**Card T12c4d:** for each sealed record, the length of `seipd` is `BUCKET_SIZES[size_bucket]`, with the bucket read from the routing record.

## What this changes

| Text | Change |
|---|---|
| SCR-051, SCR-054, SCR-056 | No byte and no decision changes. Their references to a padding rule read as this request |
| `plan/tasks/T05.md` | OP-10 is closed by this request. The row T05c (`:29`) waits for this request in place of OP-10. The card of T05c replaces the outline |
| `docs/plan.md`, row T05c | Follows the card |
| SCR-047 | None. Test 15 pays what it owes |
| SCR-004, `:315` | None. T12c4d still waits for the card that builds this |
| SCR-085, `:40` | None. A check of the bucket at ingest stays not added |
| SCR-019 (draft) | It may also change the arguments of the sealing call. It does not touch these bytes. The two are not built at the same time |
| Stored data | None to convert: no code outside tests seals a message on `main` |
| `contracts.lock` | No change |

## Proposed text

**B5.2, step 5**, behind the sentence on the bucket index (SCR-047):

> The content is `seipd`: with its packet header it has exactly the size of its bucket. It is the smallest bucket that fits. Inside it stand one Literal Data packet with the message and, always and last, one Padding packet, which may be empty. The literal packet is binary, with an empty file name and a date of zero. The three packets have lengths in the 5-octet form, and no partial lengths. Chunks are 64 KiB. The pad is random, and fresh for each account. For a bucket of `T` bytes and a message of `n`, the pad has `T − 58 − 16 × ceil((T − 58) / 65,552) − 18 − n` bytes. A message of more than 67,092,404 bytes has no bucket and is not sealed. The writer is told `n` before it starts, and a message of another length is an error. A reader skips Padding packets and does not check them, and no client shows a pad as content.

**B4:** in the row of `inkfold-envelope`, "envelope, padding" (as SCR-037 leaves it) becomes "envelope, bucket sizes". In the row of `inkfold-pgp`, "`seal_message`, `split_pkesk`, limits" becomes "`seal_message` with padding, `split_pkesk`, limits".

**B11.6**, the row of T05, "Owns": `inkfold-envelope`, the routing record in `inkfold-wire`, and the padding in `inkfold-pgp`.

## Open questions

| | Question | Options | Recommendation (*judgment*) |
|---|---|---|---|
| Q1 | Another OpenPGP tool has opened the bodies of examples A to D with the session key given ("Not checked"). A whole message with `pkesk`, and a second tool, were not run | a) run both before the release of a test install; b) with the release check of B5.5 only | a. Ruled: a |
| Q2 | A client that seals a message above 67,092,404 bytes (an upload may be 72 MiB) | a) it refuses, as section 4 says; b) a ninth bucket, a new version of the routing record | a. The client's card says what the user is told |

Padding of the envelope (SCR-004, O6) is not part of this request.

## Not checked

- Nothing was built or run in Rust.
- No cryptographer has read this.
- Left for the cryptographer: a caller that names the smallest body shows the exact length; only documentation and T12c4d's test stand against it.
- The bodies of examples A to D, with their session key given, were opened by one stock tool (`sq` 1.5.1, `decrypt` with the session key): it reads the 5-octet lengths and the empty Padding packet. Not run: a whole message with `pkesk`, and a second tool (Q1).
- The examples were computed a third time by a script that first rebuilds the body of the RFC's sample A.10.3 from the pinned text.

## The row in `docs/company/decisions.md`

`| 2026-12-30 | SCR-138 accepted: how a message is padded to its size bucket. The rules P2 to P4 and P7 to P10: 5-octet lengths, always one Padding packet and last, a random streamed pad, nothing sealed above 67,092,404 bytes, the caller names the length first, the reader checks neither pad nor size, no call seals without a named length. Not reviewed by a cryptographer; test installs and disposable keys only | the CTO, under the CEO's delegation | The other ways are in the request's table of rules |`
