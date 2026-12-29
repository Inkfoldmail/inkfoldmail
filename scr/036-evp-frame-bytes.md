# SCR-036: The bytes of an EVP frame

- Status: accepted by the CTO under the CEO's delegation on 2026-12-28, after two Fable 5.2 checks (the first text, then the split and corrected text) and the CTO's read of the whole text: decisions 1 to 8 and 13. The sentence on the spool file header is not accepted. `spec/SPEC.md` is not edited here: the proposed text is what B5.3 gains
- Date: 2026-12-28
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, the paragraph "EVP"; the sentence under "Spool file" was not accepted
- Protected parts touched: EVP semantics (B0.9)
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule). `scr/README.md` also
  asks for the B6.9 review for "a wire format". Nothing here is cryptographic, and by `CLAUDE.md` that review
  stays owed before real mail. Not reviewed by a cryptographer
- Sources: the draft of card T15 (branch `27-card-t15`), open points OP-3, OP-5 and OP-10; card T14 (branch
  `34-t14a-spool`), OP-6 to OP-8 and OP-13; finding AF-03; ADR-019 (proposed), point 10; `spec/crypto.md` (draft), O-01,
  O-02 and O-38; the draft SCR-007; the measurement of `postcard` 1.2.0 made for gate G3 on 2026-12-28; the
  two independent checks of this request, same day

## Summary

EVP is the protocol between the edge and the vault. B5.3 names its frames and their fields, but two engineers who
read it would write different bytes. This request settles the header, and the bodies of seven small frames.
The frames that carry mail are left for a later request. The sending rules, decisions 9 to 12 of the earlier draft, are
now in SCR-043; the numbers of the others stay as they were.

**All decisions below are ruled by the CTO, 2026-12-28, under the CEO's delegation.** The sentence for the spool file
header is a recommendation and not ruled; it waits for the request that settles the header (card T14b).

*Measured* marks what a test program showed with `postcard` 1.2.0; bytes are hexadecimal. *Worked out* marks
arithmetic or a trace by hand. *Judgment* marks an opinion.

## What B5.3 fixes today

> Postcard frames, `u32 len (≤ 72 MiB) | u8 type | body`, over mutual TLS on `wg0:7443`

The seven frames that the card calls buildable first:

```rust
// EdgeToVault
SubmissionKey { signed: Vec<u8> },                     // weekly key, signed by the edge seal key (M-2)
AuditHead { seq: u64, hash: [u8; 32] },
Ping,
// VaultToEdge
Ack { delivery_id: [u8; 16], account: Uuid },
Nack { delivery_id: [u8; 16], account: Uuid, retry_after_s: u32, code: u16 },
KeyBundle { signed: Vec<u8> },                         // AIK-signed, relayed unchanged (M-2)
Pong,
```

And B7: "The vault accepts N and N−1. Unknown frames close the connection."

## What is missing

| Missing | Decision |
|---|---|
| The byte order of `len` | 1 |
| What `len` counts, and in what order a reader checks | 2 |
| Every value of `type`, and what stays the same between versions | 3 |
| What a reader does with a broken frame that is not "unknown" | 4 |
| Whether the body repeats which frame it is, and how fields become bytes | 5 |
| The bytes of `Uuid` (`Ack`, `Nack`) | 6 |
| Whether a number or a length has one form only (`Nack`, `AuditHead`, `SubmissionKey`, `KeyBundle`) | 7 |
| The largest and smallest size of each frame | 8 |
| What the type of a later frame may hold | 13 |

Missing in the meaning, and not settled here: what `signed` holds, which entry `seq` counts from, when to send a `Ping`,
and what a `code` says. See "What this does not settle".

## The decisions

### 1. The byte order of `len`

**Big-endian, four bytes.**

- *Reason.* `spec/crypto.md`, O-01, recommends it for its length prefix because it "is the only order any source
  names", and the draft SCR-007 proposes the same. Neither is accepted.
- *Not taken:* little-endian, a second order beside that one; and `len` as postcard writes a number, which takes one to
  five bytes (*measured*: `00` for 0, `ff ff ff ff 0f` for the largest), so a reader could not wait for a fixed header.
- *Limit.* This is not one order for the whole frame. The numbers inside a body follow decision 5.

### 2. What `len` counts, and the order of the checks

**`len` counts the type byte and the body: all that follows it.** The reader works in this order:

1. read the four bytes of `len`;
2. refuse a `len` of 0;
3. read the type byte;
4. refuse an unknown type, and a type that belongs to the other direction;
5. refuse a `len` outside the limits of that type (decision 8);
6. only then read the body.

So a reader decides on at most five bytes, and reads no byte of a body that it will refuse for its type or its length.

- *Not taken:* the body only, because the reader must then always add one; and the whole frame, because 0 to 4 are
  then all errors.

### 3. The values of `type`, and what never changes

**One table for both directions, in the order of B5.3.** The edge's frames count from 1. The vault's frames count from 1
with the highest bit set, so from `0x81`. The spec gives no numbers; these are new.

| `type` | Edge to vault | `type` | Vault to edge |
|---|---|---|---|
| `0x01` | reserved: `Hello` | `0x81` | reserved: `Welcome` |
| `0x02` | reserved: `Deliver` | `0x82` | **`Ack`** |
| `0x03` | reserved: `OutStatus` | `0x83` | **`Nack`** |
| `0x04` | **`SubmissionKey`** | `0x84` | reserved: `Directory` |
| `0x05` | **`AuditHead`** | `0x85` | **`KeyBundle`** |
| `0x06` | **`Ping`** | `0x86` | reserved: `Feedback` |
| | | `0x87` | reserved: `Submit` |
| | | `0x88` | **`Pong`** |

*Reserved* means: the number belongs to that frame and to no other, and its body is another request's. Until that
request is accepted, a reader treats the number as unknown. `0x00` and `0x80` are never used.

**The header, and the type numbers, the fields and the `len` limits of `Hello` and `Welcome`, are the same in every value
of `proto`.** The values in the fields may differ. Two sides of different versions can then always read each other's
first frame, and a later format can be negotiated. The request that gives `Hello` and `Welcome` their bodies is bound
by this. What it leaves out can later be added only in another frame.

- *Not taken:* counting from the start in each direction, because a frame sent the wrong way is then read as another
  frame; and 1 to 7 for the seven frames, because the later ones would follow in no order.
- *Cost.* A gap, if a later request drops a reserved frame.

### 4. A frame that is broken

**Each of these closes the connection,** as B7 says for an unknown frame:

- a `len` of 0 or outside the limits of its type; an unknown type; a type of the other direction. These close before any
  byte of the body is read (decision 2);
- a body that does not decode, has bytes left over, or has a longer form (decision 7);
- a wrong first frame. The first frame the vault reads is `Hello`, and the first frame the edge reads is `Welcome`. The
  edge sends nothing between its `Hello` and that `Welcome`. The last sentence binds the sender only: the vault cannot
  check it, because a frame may cross its `Welcome`;
- a second `Hello`, and a second `Welcome`. `Welcome` carries `proto`, and a second one could change how the rest of the
  stream is read;
- a frame that has begun and whose rest has not arrived at the deadline that the caller sets. No number is given
  here.

The third to fifth need to know what came before, or the time. They bind the running link (T15d) and not the codec.
For the codec a frame that is not complete is "more bytes are needed".

- *Measured.* postcard's `from_bytes` ignores bytes left over without a word. It reads `05 aa bb` as the `u16` 5, and
  it reads a structure without fields from `aa`. So the reader checks by itself.
- *Not taken:* to skip the frame, because nobody would notice the loss; and to allow bytes left over for later
  fields, because a sender's fault would pass unseen.
- *Cost.* A new field needs a new type or a new `proto`. A sender with a fault makes the link close each time; what that
  does to the sending rules is in SCR-043.

### 5. What the body is

**One `struct` for each frame, its fields in the order of B5.3, with nothing between them. `type` alone says which
frame it is.** The encoding is this rule, and not a library:

| Field | Bytes | *Measured* |
|---|---|---|
| Unsigned number of 16, 32 or 64 bits | Seven bits to a byte, the lowest part first; the highest bit of a byte says that another follows (unsigned LEB128) | `u16`, `u32`, `u64`: 0 `00`; 127 `7f`; 128 `80 01`; 16384 `80 80 01`; the largest `ff ff 03`, `ff ff ff ff 0f`, and `ff` nine times and then `01` |
| Signed number: a measurement for later, not a rule | Zigzag first, so that 0, −1, 1 become 0, 1, 2; then as above | `i64` only: 0 `00`; −1 `01`; 1 `02`; 127 `fe 01`; 128 `80 02` |
| Number of 8 bits | One byte, as it is | `u8` 128 `80`; `i8` −1 `ff` |
| Array of bytes of fixed length | Its bytes, no length | 16 and 32 bytes |
| Byte string | Its length, written as an unsigned number; then its bytes | empty `00`; one byte `01 aa`; 128 bytes `80 01` and the bytes |
| No fields | No bytes | none |

- `postcard` 1.2.0 is the implementation that was measured. The rule and the vectors decide, not its next version.
- *What the rule does not cover.* None of the seven frames has a signed number. Signed numbers of 16 and 32 bits were not
  measured. Nor is there a rule here for a number of 128 bits, `bool`, `Option`, text or a variant number. A later frame
  that needs one of these brings its rule and its vectors.
- *Not taken:* the postcard form of the whole `enum`. *Measured*: it puts the number of the variant in front (`00`,
  `01 aa`), so the frame would say twice what it is. And a layout of our own, which contradicts "Postcard frames" in
  B5.3.

### 6. The bytes of `Uuid`

**A type of our own around `[u8; 16]`. It is 16 bytes, in the order in which the text form
shows them, with no length in front. The plain `serde` form of `uuid::Uuid` is never used.**

*Measured*, for `00010203-0405-0607-0809-0a0b0c0d0e0f`:

| Form | Bytes | Count |
|---|---|---|
| Our own type | `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` | 16 |
| `uuid::Uuid` | `10 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` | 17 |

- *Not taken:* `uuid::serde::compact`, which also gives the 16 bytes (*measured*). One forgotten attribute would change
  the wire format.
- *Not taken:* the text form. It has more than twice the bytes, and upper and lower case to settle.
- *Cost.* A small type of our own.

The draft SCR-007 proposes the same bytes for signed objects. This request sets them for EVP bodies only. The use
of an account id in a key or a signature stays with SCR-007.

### 7. One form for each body

**A body has one form only: the bytes that decision 5 gives for its value. A number, and the length in front of a byte
string, has the shortest form, and nothing follows the last field. A reader refuses any other body, and the connection
closes.**

Encoding the decoded value again and comparing with the whole body is one sufficient check. The codec card chooses the
check.

- *Measured.* postcard writes the shortest form and accepts longer ones. `80 00` and `80 80 00` are read as the `u16`
  0, and `81 00 aa` as the byte string `01 aa`. That we refuse them is our rule, not postcard's.
- *What the comparison finds:* a longer number, a longer length, a longer variant number (`80 00` for `00`), and
  bytes left over.
- *Not taken:* to accept longer forms, because one frame would then have several byte forms. On `wasm32` and on 64-bit
  machines postcard also differs in which long lengths it accepts (*measured*).
- *Cost of the comparison.* One more encoding for each frame read, with up to 1 MiB of memory if it goes into a buffer
  and `signed` is read without a copy. Its time was not measured. A reader that compares while it encodes, or checks
  each number as it reads it, needs no buffer.

**Known limit: no such check can find a wrong value in the right form.** A `Nack` whose account is written in
the 17-byte form of `uuid::Uuid` can decode as another, valid `Nack`, and the reader cannot detect it. *Worked out*,
with the test values D (`00` to `0f`) and A (`a0` to `af`), `retry_after_s` 127 and `code` 127:

- the faulty writer gives D `10` A `7f 7f`: a body of 35 bytes, inside the limits of `Nack`;
- the reader takes `10 a0 … ae` as the account, `af 7f` as `retry_after_s` 16303, and `7f` as `code` 127;
- nothing is left over, and encoding again gives the same 35 bytes.

This happens when the last byte of the account is `80` or above and `retry_after_s` is from 1 to 33,554,431 (2^25 −
1). In the other cases the reader refuses. `Nack` is written only by our own vault code. So the field types of B5.3
stay, and the writer is tested against the vectors.

### 8. The smallest and largest `len` of each frame

**Each type has its own limits. 1 MiB is for `SubmissionKey` and `KeyBundle` only.** *Worked out* from the measured
sizes: a `u16` takes 1 to 3 bytes, a `u32` 1 to 5, a `u64` 1 to 10.

| Frame | Type byte + fields | Smallest `len` | Largest `len` |
|---|---|---|---|
| `Ping`, `Pong` | 1 | 1 | 1 |
| `Ack` | 1 + 16 + 16 | 33 | 33 |
| `Nack` | 1 + 16 + 16 + (1 to 5) + (1 to 3) | 35 | 41 |
| `AuditHead` | 1 + (1 to 10) + 32 | 34 | 43 |
| `SubmissionKey`, `KeyBundle` | 1 + (1 to 3) + `signed` | 2 | 1,048,576 |

The bodies that were measured agree: 32 bytes for `Ack`, 34 and 40 for the smallest and largest `Nack`, 33 and 42
for `AuditHead`. At the largest `len`, `signed` holds 1,048,576 − 1 − 3 = 1,048,572 bytes.

- *Source of 1 MiB.* It is the only smaller frame limit any source names: finding AF-03 ("Cap any frame at 1 MiB") and
  ADR-019, point 10. Neither is accepted, and taking the number here does not accept them.
- *Cost.* A larger `signed` cannot be sent. No real KeyBundle has been measured. One near 1 MiB would reopen this.

**`Deliver` is not under the 1 MiB limit.** It keeps the 72 MiB of B5.3. B5.1 advertises `SIZE 52428800`, and B5.2
pads such a message to its 64 MiB bucket. 72 MiB less 64 MiB leaves 8,388,608 bytes for everything else in the
record (*worked out*). No text bounds the number of previews or the size of the envelope. So whether the largest
message fits rests on bounds that SCR-004 owes.

### 13. What the type of a frame may hold

Decisions 9 to 12 are in SCR-043.

**Four rules, which replace the four bans of the earlier draft:**

1. Every list, byte string and text states its largest count. A larger count is refused when it is read, before an item is
   read or memory is reserved.
2. Every item takes at least one byte on the wire.
3. The depth is fixed by the type. So no type contains itself. There is no map, no set, and no `usize` or `isize`, whose
   width differs between machines.
4. Each frame states its worst decoded size in memory, and that size is within the reader's `Budget`. For a list the
   size of an item is its size in memory, and for a list inside a list the item's own worst size.

What was *measured*, and which rule answers it:

- *Memory (1 and 4).* 1 MiB of input took 402,647,040 bytes as a list of large optional items, and 50,330,880 bytes
  as a list of empty byte strings. A plain `Vec<u8>` took 1,048,573.
- *Time (2).* 4 bytes of input asked for 100 million items of `Vec<()>` and took 3.5 s in a development build.
- *Stack (3).* In a development build, on the main thread, on macOS, a type that contains itself was read at 30,000
  levels, one byte each. At 50,000 the stack overflowed and the process stopped. A smaller stack stops earlier.
- *Maps.* `02 02 0b 01 0a` is read as the same map as `02 01 0a 02 0b`.

The seven frames keep these rules. The only counted field in them is the byte string `signed`. Their worst decoded sizes
are *worked out*. To each comes a small fixed amount for alignment and for managing a byte string:

| Frame | Largest count | Worst decoded size |
|---|---|---|
| `Ping`, `Pong` | no list | 0 |
| `Ack` | no list | 16 + 16 = 32 |
| `Nack` | no list | 16 + 16 + 4 + 2 = 38 |
| `AuditHead` | no list | 8 + 32 = 40 |
| `SubmissionKey`, `KeyBundle` | 1,048,572 bytes | 1,048,572 |

*Cost.* A frame that needs a map must carry it as a list in a stated order.

## Proposed text for B5.3

After "over mutual TLS on `wg0:7443`" and the list of frames. It holds rules only; what was measured is in the
decisions above.

> `len` is four bytes, big-endian. It counts the type byte and the body.
>
> `type` is one number for each frame, never used for another. Edge to vault: `Hello` `0x01`, `Deliver` `0x02`,
> `OutStatus` `0x03`, `SubmissionKey` `0x04`, `AuditHead` `0x05`, `Ping` `0x06`. Vault to edge: `Welcome` `0x81`,
> `Ack` `0x82`, `Nack` `0x83`, `Directory` `0x84`, `KeyBundle` `0x85`, `Feedback` `0x86`, `Submit` `0x87`, `Pong`
> `0x88`. `0x00` and `0x80` are never used. The numbers of `Hello`, `Deliver`, `OutStatus`, `Welcome`, `Directory`,
> `Feedback` and `Submit` are reserved: until this section gives such a frame its bytes, a reader treats its number
> as unknown.
>
> The header, and the type numbers, the fields and the `len` limits of `Hello` and `Welcome`, are the same in every
> value of `proto`.
>
> `len` is exactly 1 for `Ping` and `Pong`, exactly 33 for `Ack`, 35 to 41 for `Nack`, 34 to 43 for `AuditHead`, and
> 2 to 1,048,576 (1 MiB) for `SubmissionKey` and `KeyBundle`. For `Deliver` it is at most 72 MiB (75,497,472).
>
> A reader reads `len` and refuses 0. It then reads the type byte, and refuses an unknown type, a type of the other
> direction, and a `len` outside the limits of the type. Only then does it read the body.
>
> The body is the frame's fields in the order written here, with nothing between them. It does not repeat which
> frame it is. An unsigned number of 16, 32 or 64 bits is written seven bits to a byte, the lowest part first; the
> highest bit of a byte says that another follows. A number of 8 bits is one byte. An array of bytes is its bytes. A
> byte string is its length, written as an unsigned number, and then its bytes. A frame without fields has an empty
> body.
>
> A `Uuid` in a body is its 16 bytes, in the order in which its text form shows them, with no length in front, like
> `delivery_id`.
>
> A body has one form only: the bytes that the rule above gives for its value. A number, and the length in front of
> a byte string, has the shortest form, and nothing follows the last field. A reader refuses any other body.
> Encoding the decoded value again and comparing with the whole body is one sufficient check.
>
> The first frame the vault reads is `Hello`, and the first frame the edge reads is `Welcome`. The edge sends
> nothing between its `Hello` and that `Welcome`. Any other first frame, a second `Hello` and a second `Welcome`
> close the connection.
>
> These close the connection too: every refusal above; a body that does not decode; and a frame whose rest has not
> arrived at the deadline that the caller sets.
>
> In the type of a frame every list, byte string and text states its largest count. A larger count is refused when
> it is read, before an item is read or memory is reserved. Every item takes at least one byte. The depth is fixed
> by the type. There is no map, no set, and no `usize` or `isize`. Each frame states its worst decoded size in
> memory, and that size is within the reader's `Budget`.

This request does not change "Semantics". SCR-043 (a draft, not proposed) would, and SCR-038 (a draft on branch `43-scr-account-db`) rewrites
one sentence there, on deduplication, and adds one. Whoever applies more than one of them joins the texts.

## The measurement, and the crate

`postcard` was measured on 2026-12-28 with Rust 1.100.1, on macOS (aarch64). Two things were also run for `wasm32`:
a build, and how long a length may be. The test program and its report are not in the repository.

- **Other versions.** 1.1.3, 1.2.0 and 2.0.0-rc.5 wrote the same bytes in all 87 encoding cases. In reading, one
  difference showed: 1.1.3 accepts `02 00 00` as a `char` and the others refuse it. No frame has a `char`. The
  vectors are run at each update.
- **Ruled by the CTO at gate G3, 2026-12-28:** `postcard` 1.2.0 is allowed, with
  `default-features = false, features = ["alloc"]`.
- **The pull request that adds it** carries the `cargo vet` exemptions and the owners of the crates. Without exemptions
  `cargo vet` fails on four: `postcard` 1.2.0, `cobs` 0.3.0, `embedded-io` 0.4.0 and `embedded-io` 0.6.1. The last two
  are in the lock file only and are not compiled.
- **`cargo deny`** passed in a copy of the workspace with postcard added, licences included. In the small test
  crate, with the same rules, its licence check failed. The only errors there: BSD-3-Clause and ISC are allowed but
  not used by that crate.

## Test vectors the text needs

`vectors/evp.json` (B6.8) does not exist, and this request does not make it. It should be made by a second
implementation that uses neither our codec nor postcard. It can be compared with these bodies, all *measured*. Below,
D is `00 01 02 … 0f` (16 bytes), A is `a0 a1 a2 … af` (16 bytes) and H is `00 01 02 … 1f` (32 bytes).

| Frame | Value | Body |
|---|---|---|
| `Ping`, `Pong` | no fields | no bytes |
| `Ack` | D, A | D A |
| `Nack` | both numbers 0 | D A `00 00` |
| `Nack` | both 127 | D A `7f 7f` |
| `Nack` | both 128 | D A `80 01 80 01` |
| `Nack` | both at their largest | D A `ff ff ff ff 0f ff ff 03` |
| `AuditHead` | `seq` 0 | `00` H |
| `AuditHead` | `seq` 127 | `7f` H |
| `AuditHead` | `seq` 128 | `80 01` H |
| `AuditHead` | `seq` at its largest | `ff ff ff ff ff ff ff ff ff 01` H |
| `SubmissionKey`, `KeyBundle` | `signed` empty | `00` |
| `SubmissionKey`, `KeyBundle` | `signed` of 1 byte, `cc` | `01 cc` |
| `SubmissionKey`, `KeyBundle` | `signed` of 127 bytes | `7f`, then the 127 bytes |
| `SubmissionKey`, `KeyBundle` | `signed` of 128 bytes | `80 01`, then the 128 bytes |

**Frames that must decode, and encode to the same bytes:** each row of the table, with its header; and
`SubmissionKey` and `KeyBundle` with a `len` of exactly 1 MiB (`signed` of 1,048,572 bytes), given as a rule for
making them. The codec accepts an empty `signed`; whoever checks the signature refuses it.

**Our writer, for every frame:** the bytes it gives are compared with the vectors. This is the only test that finds the
17-byte account in a `Nack`.

**Input that must be refused before the body is read:**

- `len` 0; and a `len` written little-endian: an `Ack` with `21 00 00 00`, which reads as 553,648,128;
- `len` one below the smallest and one above the largest of each type: 2 for `Ping` and `Pong`; 32 and 34 for `Ack`;
  34 and 42 for `Nack`; 33 and 44 for `AuditHead`; 1 and 1,048,577 for `SubmissionKey` and `KeyBundle`; and the
  largest `u32` for each;
- `type` `0x00`, `0x80`, each reserved number, another unused number in each half, and each of the seven sent in the
  wrong direction.

**Input that must be refused after the body is read,** with a `len` inside the limits:

- one byte left over in a `Nack`, an `AuditHead`, a `SubmissionKey` and a `KeyBundle`;
- the largest `Nack` and the largest `AuditHead`, each cut by one byte;
- a `signed` that claims more bytes than the body has;
- a number written longer than needed, in `seq`, `retry_after_s`, `code` and the length of `signed`:
  for example `80 00` for 0, and `81 00 aa` for a `signed` of one byte;
- a `Nack` with a 17-byte account and both numbers 0: D `10` A `00 00`. `af 00` is a longer form of 47.

**Accepted, and wrong:** the `Nack` D `10` A `7f 7f` of decision 7. The vector records that the reader gives another
account and `retry_after_s` 16303. An `Ack` with a 17-byte account has a `len` of 34 and is refused.

**Input that is not yet a frame:** every shorter beginning of a valid frame gives "more bytes are needed".

**For the running link (T15d), not the codec:** another first frame, on each side; a second
`Hello`; a second `Welcome`; a frame that stalls.

## Should the spool file header follow? (T14b)

In part, and this is a recommendation. The header of a spool file has two of the same gaps: the byte order of
`hdr_len`, and the bytes of `Uuid`. Recommendation: big-endian for `hdr_len` now, in one sentence under "Spool
file": "`hdr_len` is big-endian." The 16 bytes of `Uuid` should be the same there too, but the check finds it early
to say so, because the encoding of `hdr` is still open (T14, OP-6). It belongs to the request that settles `hdr`
(*judgment*, high confidence; what would change it: another answer to decision 1). B5.3 says "postcard" for EVP and
not for the spool file, and B4 does not allow `postcard` to `inkfold-spool`. Also open there: an unknown `ver`, the
text of the file name (OP-8), the `blake3` trailer (OP-7; `spec/crypto.md`, O-38), and a return path (OP-13).

## What this does not settle

For SCR-004 or another later request:

- **The sending rules**: SCR-043.
- **`Deliver`**: whether a record travels in one frame of up to 72 MiB or in pieces (AF-03; T15, OP-10), and the
  bounds for previews and the envelope. `OutStatus`, `Submit` and `Feedback` too.
- **`Hello` and `Welcome`**: their bodies and limits, the first value of `proto`, and what happens when the versions do
  not fit. ADR-007 (proposed) adds content to both. Its "newest ids for each account" is a list that grows with the
  accounts, and inside `Hello` its form could never change. It belongs in a frame sent after `Welcome` (*judgment*).
- **The deadline** for a frame that stalls, and when to send a `Ping`.
- **The Directory.** B5.1 calls it "a postcard structure" and writes its `entries` as a map. It travels inside
  `signed`, so decision 13 does not reach it. Its own request must say how the map is written.
- **The IPC frames** of B4 (T15, OP-9), and whether decision 13 binds them.
- **Who opens the connection**, which process does, and with which key (T15, OP-6).
- **The audit chain.** The bytes of an `entry`, which O-38 gives to `spec/evp.md` and the audit card, and which entry
  `seq` counts from.
- **Whether an EVP certificate past its end date is accepted** (T15, OP-1). It is about the pin of INV-9 and not
  about frames.
- **In which crate our own `Uuid` type lives.**

For SCR-007 and the cryptographer's review, with no proposal here:

- what `signed` holds in `SubmissionKey` and `KeyBundle`, and how it is signed (`spec/crypto.md`, O-02);
- the type of the two EVP certificate keys (K-44, K-54).

## Not checked

- Linux, musl and iOS builds. The product runs on Linux with musl (B1.3).
- The content of the `unsafe` blocks. `postcard` has 11, of which 8 are compiled with these features. They were
  counted by a text search, not reviewed.
- The real envelope type, and with it the form of `ip_/24`.
- The owners of the four crates, and whether anybody outside has audited these versions.
- A target without the standard library, though `inkfold-evp` is `no_std` (B4).
- The time of the second encoding, and any release build.
- The size of a real KeyBundle.
- The shifted `Nack` was worked out by hand and with a small model of the number rules, not run with postcard.

## For the card

The codec card (T15c) must still decide these five things. None of them changes a byte:

1. whether `signed` is borrowed from the input or copied. With a copy and a second encoding in a buffer, a frame at
   the limit holds about 3 MiB; with a borrow, about 2 MiB (*worked out*);
2. where our own `Uuid` type lives. The code of T15a uses a plain `[u8; 16]` for the account;
3. which value and frame the test of a little-endian `len` uses. The vectors above propose an `Ack` with `21 00 00 00`;
4. what the reader's `Budget` counts, now that each type has fixed limits;
5. whether an unknown type, a reserved type and a type of the other direction give one error or several.

## Effects elsewhere

- **T15c** builds decisions 1 to 8. Its card changes in four places: the limits are fixed for each type and no
  longer one value from the caller; reading may no longer be free of copies, by the check it chooses for decision 7;
  `Ping` and `Pong` refuse a body by `len`; and the vectors gain the shifted `Nack`. `serde` for `inkfold-evp`, which postcard needs
  for our types, is asked for in SCR-037, group C.
- **T15d** takes the last three cases of decision 4.
- **T33** checks that the largest real KeyBundle fits in 1 MiB.
- **`spec/evp.md`** (B11.3) takes this text over when it is written.
