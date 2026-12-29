# SCR-036: The bytes of an EVP frame, and two sending rules

- Status: draft, measured; not accepted
- Date: 2026-12-28
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, the paragraph "EVP", the list "Semantics", and one sentence under "Spool file"
- Protected parts touched: EVP semantics (B0.9)
- Human review needed: the CEO gave the EVP decisions to the CTO (see the summary). `scr/README.md` also
  asks for the B6.9 review for "a wire format", and this is one. Nothing here is cryptographic and the list in B6.9
  does not name EVP frames. The CTO says which reading holds before this is accepted
- Sources: the draft of card T15 (branch `27-card-t15`), open points OP-3, OP-5, OP-7, OP-8, OP-10 and OP-11;
  card T14 (branch `34-t14a-spool`), OP-6 to OP-8 and OP-13; findings AF-03, AF-11 and VB-20; ADR-019 (proposed), points 7
  and 10; `spec/crypto.md` (draft), O-01, O-02 and O-38; the draft SCR-007;
  the measurement of `postcard` 1.2.0 made for gate G3 on 2026-12-28

## Summary

EVP is the protocol between the edge and the vault. B5.3 names its frames and their fields, but two engineers who
read it would write different bytes. It also leaves open when the waiting time between attempts starts again,
and how long a refused record waits. This request settles the bytes for seven small frames, and those two rules.
It leaves the frames that carry mail for a later request.

On 2026-12-28 the CEO gave the CTO the EVP decisions: "Take your best decsion for T15 (EVP, the edge-to-vault
link) and SCR-033 (signed configuration)". Under that, the CTO has ruled on these of the thirteen decisions below:

- 9 and 10, the sending rules. Card T15a is being built on both;
- 5 to 8 and 13, and the part of 4 on bytes left over, after `postcard` was measured.

The others are recommendations: 1, 2, 3, the rest of 4, 11 and 12. Decisions 11 and 12 recommend leaving a point open
for now. The request as a whole is not accepted: the CTO accepts it after reading this file and after an independent
check. The sentence for the spool file header stands apart: the CEO's words name EVP and not the spool, so
the CTO says who accepts it.

*Judgment* marks a recommendation. *Measured* marks what a test program showed with `postcard` 1.2.0; bytes are
hexadecimal. *Proposed* marks a value that no accepted text gives.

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

The sending rules this request touches:

> - at most 4 frames in flight;
> - backoff from 5 s, doubling to 10 minutes;

And B7: "Unknown frames close the connection."

## What is missing

**(a) The frame header**

| Missing | Decision |
|---|---|
| The byte order of `len` | 1 |
| What `len` counts | 2 |
| Every value of `type` | 3 |
| What a reader does with a broken frame that is not "unknown" | 4 |

**(b) The seven frames**

Every body also needs decision 5: whether it repeats which frame it is.

| Frame | Missing in its bytes | Missing in its meaning |
|---|---|---|
| `SubmissionKey` | The largest size of `signed` (8) | What `signed` holds: not for this request, see "What this does not settle" |
| `AuditHead` | The form of `seq` (7) | Which entry `seq` counts from; what an entry's bytes are. Not for this request |
| `Ping` | Nothing beyond decision 5 | When to send one (12) |
| `Ack` | The bytes of `Uuid` (6) | Nothing |
| `Nack` | The bytes of `Uuid` (6); the form of `retry_after_s` and `code` (7) | A bound on `retry_after_s`, and the meaning of any `code` (11) |
| `KeyBundle` | The largest size of `signed` (8) | As `SubmissionKey` |
| `Pong` | Nothing beyond decision 5 | When a missing one means a dead link (12) |

**(c) The sending rules**

| Missing | Decision |
|---|---|
| When the backoff starts again at 5 s | 9 |
| Whether the backoff applies to a refused record, and how it combines with `retry_after_s` | 10 |
| How long `retry_after_s` may be, and what the edge does with a `code` | 11 |
| When a silent link counts as dead | 12 |

## The decisions

### 1. The byte order of `len`

- (a) **Big-endian.** Cost: none known.
- (b) Little-endian. Cost: a second order beside the one the drafts on cryptography propose.
- (c) Write `len` as postcard writes a number, a reading of "Postcard frames". Cost: `u32 len` would take one to
  five bytes (*measured*: `00` for 0, `ff ff ff ff 0f` for the largest), so a reader could not wait for a fixed header.

Recommendation: (a). *Judgment*, high confidence. `spec/crypto.md`, O-01, recommends big-endian for its length
prefix because it "is the only order any source names", and the draft SCR-007 proposes the same. Neither is
accepted. What would change it: a different answer to O-01.

This does not give the whole frame one order. The numbers inside a body are written by postcard in its own way
(decision 7). One order for the whole project can hold only for numbers of fixed width that we write ourselves.

### 2. What `len` counts

- (a) **The type byte and the body**: all that follows `len`. A length of zero is then an error.
- (b) The body only. Cost: the reader must always add one, and the 72 MiB limit no longer covers all it holds.
- (c) The whole frame, `len` included. Cost: 0 to 4 are all errors.

Recommendation: (a). *Judgment*, medium confidence: each works if both sides do the same. What would change it:
nothing expected.

### 3. The values of `type`

- (a) **One table for both directions, taken from the order of B5.3.** The edge's frames count from 1. The
  vault's frames count from 1 with the highest bit set, so from `0x81`. Only the seven
  get a number now, as card T15 recommends. The places of the other seven are left free. Cost: gaps, if a later
  request replaces those frames.
- (b) Count from the start in each direction. Cost: a frame sent the wrong way is read as another frame.
- (c) Number only the seven frames now, 1 to 7. Cost: the later ones follow in no order.

Recommendation: (a). *Judgment*, medium confidence. All these numbers are **proposed**; the spec gives none.

| `type` | Edge to vault | `type` | Vault to edge |
|---|---|---|---|
| `0x01` | left free for `Hello` | `0x81` | left free for `Welcome` |
| `0x02` | left free for `Deliver` | `0x82` | **`Ack`** |
| `0x03` | left free for `OutStatus` | `0x83` | **`Nack`** |
| `0x04` | **`SubmissionKey`** | `0x84` | left free for `Directory` |
| `0x05` | **`AuditHead`** | `0x85` | **`KeyBundle`** |
| `0x06` | **`Ping`** | `0x86` | left free for `Feedback` |
| | | `0x87` | left free for `Submit` |
| | | `0x88` | **`Pong`** |

"Left free" gives no number yet: a reader treats it as unknown, and the later request decides.
`0x00` and `0x80` are never used. What would change it: a redesign that replaces most of the other frames before
any code exists.

### 4. A frame that is broken

B7 covers a frame of unknown type. It does not cover bytes left over after the body, a body that does not decode, a
length of zero or above the limit, or a frame sent in the wrong direction.

- (a) **Close the connection, as for an unknown frame.** Cost: a new field in a frame needs a new type or a new
  protocol version, because an old reader refuses the longer body. A sender with a fault makes the link close
  each time.
- (b) Skip the frame and go on. Cost: a lost frame that nobody notices.
- (c) Accept bytes left over, so that fields can be added later. Cost: a sender's fault passes unseen.

Recommendation: (a). *Judgment*, high confidence. Mail is not lost: a record without an `Ack` is sent again.
What would change it: a wish to add fields without a new version.

For bytes left over, (a) is **ruled by the CTO, 2026-12-28**. *Measured*: postcard's `from_bytes` ignores them without
a word. It reads `05 aa bb` as the `u16` 5, and it reads a structure without fields from `aa`. So the
reader checks by itself, for `Ping` and `Pong` too. The check is in decision 7.

### 5. What the body is: ruled

**Ruled by the CTO, 2026-12-28: one `struct` for each frame. The body is the postcard form of its fields, in the
order of B5.3, and nothing else.** `type` alone says which frame it is.

- *Measured.* Fields are written as declared, with no names and nothing between them: `{ b: 1u8, a: 300u16, z: true, c: 2u8 }`
  gives `01 ac 02 01 02`. A structure without fields gives no bytes, so the body of `Ping` and of `Pong` is empty.
- *Not taken:* the postcard form of the whole `enum`. *Measured*: it puts the number of the variant in front, counted from 0
  in the order of declaration (`00`, `01 aa`). The frame would say twice what it is, and the number would change
  when the list is reordered.
- *Not taken:* a layout of our own. It contradicts "Postcard frames" in B5.3 and `postcard` in B4.
- *Cost.* Our code matches the type to the fields.

### 6. The bytes of `Uuid`: ruled

**Ruled by the CTO, 2026-12-28: a type of our own around `[u8; 16]`. It is 16 bytes, in the order in which the text form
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

### 7. Numbers and lengths inside a body: ruled

**Ruled by the CTO, 2026-12-28: each has the shortest form, and the reader checks this itself. It decodes the body,
encodes the result again, and compares that with the whole body. Any difference is an error and closes the
connection.**

- *Measured, writing.* postcard writes seven bits in each byte, the lowest part first; the highest bit says that more follows.
  `u16`, `u32` and `u64` give `00` for 0, `7f` for 127 and `80 01` for 128. Their largest values are `ff ff 03`,
  `ff ff ff ff 0f`, and `ff` nine times and then `01`. The length in front of a `Vec<u8>` is written the same way: `01 aa`.
- *Measured, reading.* postcard accepts longer forms. `80 00` and `80 80 00` are read as the `u16` 0, and `81 00 aa` as
  the byte string `01 aa`. Two `Nack` bodies of 34 and 37 bytes gave equal values.
- *What the comparison finds:* a longer number, a longer length, a longer variant number (`80 00` for `00`), and bytes left
  over, also after the empty body of `Ping` and `Pong`. No frame here has a variant number; the rule covers
  later ones.
- *Not taken:* to accept longer forms, because one frame would then have several byte forms. On `wasm32` and on 64-bit
  machines postcard also differs in which long lengths it accepts (*measured*).
- *Cost.* One more encoding for each frame read. Its time was not measured.

### 8. The largest `SubmissionKey` and `KeyBundle`: ruled

Only the 72 MiB limit applies today, so a peer may send 72 MiB in either.

**Ruled by the CTO, 2026-12-28: `len` is at most 1 MiB for each of the seven frames.**

- *Source.* 1 MiB is the only smaller frame limit any source names: finding AF-03 ("Cap any frame at 1 MiB") and
  ADR-019, point 10. Neither is accepted. Taking the number here does not accept them, and does not change the
  72 MiB for `Deliver`.
- *Not taken:* a closer number for each frame, because nobody has the real sizes; and 72 MiB, because a reader would have
  to be ready to hold that much for a small object (INV-5).
- *Cost.* A body above it cannot be sent. No real KeyBundle has been measured. One near 1 MiB would reopen this.

At the limit `signed` holds 1,048,572 bytes: 1 MiB less the type byte and three bytes of length (worked out; *measured*
is that a length of 1 MiB takes three bytes, `80 80 40`).

### 9. When the backoff starts again at 5 s: decided

**Decided by the CTO, 2026-12-28: the waits start again at 5 s after `Welcome`.** A TCP or TLS connection alone does not
count. A link that is lost counts as a failed attempt.

- *Reason.* `Welcome` is the first sign that the vault accepts the edge. A vault that takes the connection and then
  refuses every `Hello` is still tried more and more slowly.
- *The slower side, not taken:* after the first `Ack`. A quiet link has none, and one lost connection a day would then
  wait longer each time.
- *Cost.* If one fault breaks the link just after each `Welcome`, the two sides try again every 5 s without end.
  That is a small load, and the tests with partitions should look for it.

### 10. How long a record waits after a `Nack`: decided

B5.3 does not say whether its backoff is for the link or for a record.

**Decided by the CTO, 2026-12-28: a record waits the larger of `retry_after_s` and its own backoff.** Its own backoff
has the same steps, one for each `Nack` of that record: 5 s, 10 s, 20 s, up to 600 s. Other records do not wait for it.

- *Reason.* It never sends earlier than either reading allows. A `retry_after_s` of 0 cannot make the edge send one
  record in a tight loop.
- *Not taken:* `retry_after_s` alone, because of that loop; and a wait for the whole link, because one full
  mailbox would then delay everybody's mail.
- *Cost.* A vault that asks for a short wait does not get it after several refusals. Mail may arrive up to 10
  minutes later than it could.

One detail comes from the card and is not part of the decision: a lost link does not reset the steps. This draft adds
that a restart of the edge's process may, because nothing in B5.3 stores them (*judgment*).

### 11. A bound on `retry_after_s`, and the meaning of `code`

- (a) **Leave both to the later request (SCR-004), with one safe rule now:** the edge takes `retry_after_s` as
  sent, treats every `code` as "try later", and never deletes a record because of a `Nack`. Cost: one wrong
  answer can hold a record for as long as the largest `u32`, about 136 years, or until the edge's process
  restarts.
- (b) Set a bound now. Cost: no source gives a number for it.
- (c) Set a table of codes now. Cost: the causes are still being decided (AF-11; VB-20; ADR-019, point 7).

Recommendation: (a). *Judgment*, medium confidence. The sending rules and the codec need no code value: they
carry the number. The vault does need one before it can send its first `Nack` (T17), so SCR-004 must come before
that. What would change it: T17 being built first.

### 12. When a silent link counts as dead

- (a) **Leave it to the later request (SCR-004).** Cost: until then, four records without an answer stop the
  mail until the link breaks. No running link is built before that request (T15d), so no mail is at risk.
- (b) Set an interval for `Ping` and a time limit for `Pong` now. Cost: no source gives either number.
- (c) Set a time limit for `Ack`. Cost: it is wrong during a migration, when "the vault withholds `Ack`" on
  purpose.

Recommendation: (a). *Judgment*, high confidence. What would change it: a running link wanted before SCR-004.

### 13. What the type of a frame may hold: ruled

**Ruled by the CTO, 2026-12-28: no map, no set, no list of items without bytes such as `Vec<()>`, and no type that
contains itself.** The seven frames hold none of these, so this binds later ones.

Three things were *measured* that `len` alone does not stop:

- *Memory.* 1 MiB of input took 403 MB as a list of large optional items, and 50 MB as a list of empty byte strings. A plain
  `Vec<u8>` of the same size took 1 MiB.
- *Stack.* A type that contains itself was read at 30,000 levels, one byte for each. At 50,000 the stack overflowed and the
  process stopped; it is not an error that code can handle.
- *The `Vec<()>` loop.* 4 bytes of input asked for 100 million steps and took 3.5 s in a development build.

A map or a set also has several byte forms for one value: `02 02 0b 01 0a` is read as the same map as
`02 01 0a 02 0b`. The comparison of decision 7 would find that; without maps it need not.

*Not covered by the ruling.* The two lists in the memory measurement are of none of the four forbidden kinds. A later
frame that holds a list of anything but bytes therefore also needs a limit on the number of its items, checked before
or while it is read. Recommendation: say so in the request that adds such a frame (*judgment*, high confidence).

*Cost.* A frame that needs a map must carry it as a list in a stated order, with a limit.

## Proposed text for B5.3

*Measured* marks a sentence that rests on the measurement of `postcard` 1.2.0.

After "over mutual TLS on `wg0:7443`" and the list of frames:

> `len` is four bytes, big-endian. It counts the type byte and the body. It is at least 1 and at most 72 MiB
> (75,497,472). For `SubmissionKey`, `AuditHead`, `Ping`, `Ack`, `Nack`, `KeyBundle` and `Pong` it is at most 1
> MiB (1,048,576).
>
> `type` is one number for each frame, never used for another. Edge to vault: `SubmissionKey` `0x04`,
> `AuditHead` `0x05`, `Ping` `0x06`. Vault to edge: `Ack` `0x82`, `Nack` `0x83`, `KeyBundle` `0x85`, `Pong`
> `0x88`. `0x00` and `0x80` are never used. Every other number is unknown until a later change to this section
> gives it to a frame.
>
> The body is the form that `postcard` 1.2.0 gives to one `struct` for each frame, with the fields in the order written
> here and nothing between them. It does not repeat which frame it is. `{ b: 1u8, a: 300u16, z: true, c: 2u8 }` is
> `01 ac 02 01 02`. The body of `Ping` and of `Pong` is empty: no bytes. (*measured*)
>
> A `Uuid` in a body is a type of our own around `[u8; 16]`: its 16 bytes, in the order in which its text form shows
> them, with no length in front, like `delivery_id`. `00010203-0405-0607-0809-0a0b0c0d0e0f` is
> `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f`. The plain `serde` form of `uuid::Uuid` puts `10` in front, 17 bytes
> in all, and is never used. (*measured*)
>
> A number in a body, and the length in front of a byte string, has the shortest form that postcard allows: the form
> postcard writes. postcard's decoder also accepts longer forms, so the reader checks this itself. A longer form is
> an error and closes the connection. 0 is `00`, 127 is `7f` and 128 is `80 01`; `80 00` is also read as 0, and
> is refused. (*measured*)
>
> The check: the reader decodes the body, encodes the result again, and compares that with the whole body. Any difference is
> an error and closes the connection: a longer number, a longer length, a longer variant number, or bytes left
> over, also for the empty `Ping` and `Pong`.
>
> The type of a frame holds no map, no set, no list of items without bytes, and no type that contains itself.
>
> A reader checks `len` before it reserves memory for the frame. A length outside these limits, a type that is
> unknown or belongs to the other direction, and a body that does not decode each close the connection.

In "Semantics", in place of "backoff from 5 s, doubling to 10 minutes":

> - backoff from 5 s, doubling to 10 minutes, for the link: the side that opens the connection waits this long
>   after each failed attempt. A link that is lost counts as a failed attempt. The wait starts again at 5 s
>   after `Welcome`, and not before;
> - after a `Nack` the record waits for `retry_after_s` or for its own backoff, whichever is longer. Its own
>   backoff has the same steps, one for each `Nack` of that record. A lost link does not reset it; a restart of
>   the edge's process may. Other records do not wait for it;
> - until a table of codes exists, the edge treats every `code` as "try later". A `Nack` never lets the edge
>   delete a record;

The other five sentences of "Semantics" stay as they are.

## The measurement, and the crate

`postcard` was measured on 2026-12-28 with Rust 1.100.1, on macOS (aarch64). Two things were also run for `wasm32`:
a build, and how long a length may be. The test program and its report are not in the repository.

- **All eight questions of the earlier draft are answered,** in decisions 4 to 7. Nothing it had written from memory
  about postcard was wrong.
- **Other versions.** 1.1.3, 1.2.0 and 2.0.0-rc.5 wrote the same bytes in all 87 encoding cases. That promises
  nothing for the next version, so the vectors are run at each update.
- **Ruled by the CTO at gate G3, 2026-12-28:** `postcard` 1.2.0 is allowed, with
  `default-features = false, features = ["alloc"]`.
- **The pull request that adds it** carries the `cargo vet` exemptions and the owners of the crates. Without exemptions
  `cargo vet` fails on four: `postcard` 1.2.0, `cobs` 0.3.0, `embedded-io` 0.4.0 and `embedded-io` 0.6.1. The last two
  are in the lock file only and are not compiled. `cargo deny` passed with the repository's rules, licences included.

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

**Frames that must decode, and encode to the same bytes:**

- `Ping`; `Pong`;
- `Ack` with 16 different bytes in each id, so that a wrong order shows;
- `Nack` with `retry_after_s` and `code` both 0; both at their largest; and each at 127 and 128;
- `AuditHead` with `seq` 0, 127, 128 and the largest `u64`;
- `SubmissionKey` and `KeyBundle` with `signed` of 0, 1, 127 and 128 bytes, and with `len` exactly 1 MiB
  (`signed` of 1,048,572 bytes). The large one is given as a rule for making it. The codec accepts an
  empty `signed`; whoever checks the signature refuses it.

**Input that must be refused:**

- `len` of 0; `len` of 1 MiB plus one for each of the seven types; `len` of 72 MiB plus one, and the largest
  `u32`, both refused after four bytes;
- a `len` written little-endian;
- `type` `0x00`, `0x80`, each number left free, another unused number in each half, and each of the
  seven sent in the wrong direction;
- one byte left over after the body, for each of the seven, for example `aa` as the body of `Ping` and of `Pong`;
- a body one byte short, with a `len` that agrees with it, for each frame that has fields;
- a `signed` that claims more bytes than the body has;
- a number written longer than needed, in `seq`, `retry_after_s`, `code` and the length of `signed`:
  for example `80 00` for 0, and `81 00 aa` for a `signed` of one byte;
- an `Ack` whose `account` has the 17 bytes of `uuid::Uuid`.

The same fault in a `Nack` is not always refused: the bytes shift by one, and some values then read as another valid
`Nack` (worked out, not run). So the bytes that our writer gives must be tested against the vectors, not only the reader.

**Input that is not yet a frame:** every shorter beginning of a valid frame gives "more bytes are needed".

The sending rules change no bytes. Their tests are in card T15a.

## Should the spool file header follow? (T14b)

In part. The header of a spool file has two of the same gaps: the byte order of `hdr_len`, and the bytes of
`Uuid`. Recommendation: the same answers, big-endian and 16 bytes, as an addition to this request (*judgment*, high
confidence; what would change it: another answer to decision 1 or 6). One sentence under "Spool file"
would do it: "`hdr_len` is big-endian, and a `Uuid` in the header
is its 16 bytes, in the order in which its text form shows them, with no length in front." The rest does not
follow. B5.3 says "postcard" for EVP and not for the spool file, and B4 does not allow `postcard` to
`inkfold-spool`, so the encoding of `hdr` stays open (T14, OP-6). So do an unknown `ver`, the text of the file
name (OP-8), and the `blake3` trailer (OP-7; `spec/crypto.md`, O-38). A return path may still add a field to the
header (OP-13).

## What this does not settle

For SCR-004 or another later request:

- **The frames that carry mail.** `Deliver`, and whether a record travels in one frame of up to 72 MiB or in
  pieces (AF-03; T15, OP-10). The 72 MiB stays as written. `OutStatus`, `Submit` and `Feedback` too.
- **`Hello` and `Welcome`**: their bytes, the first value of `proto`, and what happens when the versions do not
  fit.
- **The Directory.** B5.1 calls it "a postcard structure" and writes its `entries` as a map. It travels inside `signed`, so
  decision 13 does not reach it. Its own request must say how the map is written.
- **The IPC frames** of B4 (T15, OP-9).
- **Who opens the connection**, which process does, and with which key (T15, OP-6).
- **Repeating a `SubmissionKey`, `KeyBundle` or `AuditHead`** that was lost with the link. B5.3 gives them no
  answer frame.
- **The audit chain.** The bytes of an `entry`, which O-38 gives to `spec/evp.md` and the audit card, and which entry
  `seq` counts from.
- **What counts as "in flight".** The card reads it as records sent without an `Ack` or `Nack`. ADR-019, point
  10, proposes one record in flight for each account. Neither is decided here.
- **Whether an EVP certificate past its end date is accepted** (T15, OP-1). The card wanted that sentence in
  this request. It is about the pin of INV-9 and not about frames, so it is left out.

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

## Effects elsewhere

- **T15c** can start on this text. It merges only after the request is accepted. Its card says that reading copies nothing;
  the comparison of decision 7 encodes each frame once more, so the card changes there. `serde` for `inkfold-evp`, which postcard
  needs for our types, is still open (T15, OP-4).
- **T15a** is being built on decisions 9 and 10. It also takes `retry_after_s` as sent, which is decision 11.
- **T17** needs a `code` table (decision 11) before the vault sends a `Nack`.
- **T33** checks that the largest real KeyBundle fits in 1 MiB.
- **`spec/evp.md`** (B11.3) takes this text over when it is written.
