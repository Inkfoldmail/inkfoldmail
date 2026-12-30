# SCR-092: The memory that one API request may hold while its JSON is read

- Status: **proposed**. One number, `c`, is open until it is measured (O-1). No card is released by this file
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.6, "Endpoints" (the paragraph on memory that SCR-060 adds)
- Accepted request changed: SCR-060, decision 2 ("Memory") and decision 3 (row 15a). "What is replaced" lists the sentences
- Protected parts touched: B0.9, "JSON strictness and the error model (B5.6)", because one refusal moves in the order of SCR-060. No error name is added, and what counts as strict JSON does not change
- Invariants: INV-5 is served, none is changed: "Every untrusted parser is bounded in bytes, items, depth and time"
- Human review needed: none beyond the CTO, under the CEO's delegation, after the independent check that a protected part gets. Nothing here is cryptographic
- Sources: SCR-060 (accepted); `plan/status/T20c2.md`, `T20c3.md`, `T18a2.md`; pull request 110 and its CI run 52603232383; the test at commit `77c53fd`;
  `serve.rs`, `ceiling.rs` and `body.rs` of `crates/vault-core/src/http/`, `json.rs` and `envelope.rs` of `crates/inkfold-wire/src/`; `serde_json` 1.0.157, `src/value/de.rs` and `src/map.rs`; Rust 1.100.1, `library/alloc/src/collections/btree/node.rs`
- Line numbers: `main` at `431bd9d`

*Measured*: run, and recorded in the named place. *Observed*: read in the named file. *Worked out*: arithmetic, or a step from what was read. *Judgment*: an opinion. *Recalled*: from memory. *The CTO's note*: the
note with which this request was ordered.

## Summary

The install's ceiling counts twice the length of an API request. The values read from it were measured at 87 times the length. This request adds what is missing: **before the JSON is read, the vault holds a fixed number of bytes, `c`, for each item that
a body of this length can have.** It takes them together with the answer's share, so there is one such hold for each account at a time. When there is no room the client gets the `503` that it gets today.

**`c` = 512, the value in the CTO's note, is not shown to be enough.** It covers the one shape that was measured. For a shape that nests, about 630 bytes for each item are worked out. That shape must be measured before acceptance.

## The problem

1. SCR-060 sets the share of a body at "twice the declared length, or twice the largest body allowed if none is declared" (`scr/060-http-binding.md:166`). Its table estimates the values read from the bodies at "as much again" (`:160`), marked "estimates, not measured" (`:155`).
2. The measurement (`plan/status/T20c3.md:34`, and the body of pull request 110):

   > The values read from 256,051 bytes of JSON with 32,000 objects of one member, **Linux, x86-64, CI** | **22,294,528 bytes, 87 times the length**

3. What follows from it (`plan/status/T20c3.md:38-40`):

   > The share of a body counts twice its length, and the values can take 87 times. […] One such request takes 22 MB that no ceiling counts, and one account can send four at once. The limit is not changed, as ruled; T18b2 has to answer for it.

So the ceiling of 75,497,472 bytes (`serve.rs`, `Limits::START`) bounds nothing here. Four such requests of one account are 4 × 22,294,528 = 89,178,112 bytes that nobody counts (*worked out*).

## What a value costs

**Why it is so much** (*observed*). The arguments of a call are kept as a `serde_json` map until the method is known (`envelope.rs`, `Arguments`). That map is a B-tree (`src/map.rs`, without the feature `preserve_order`), and each of its leaves has room for 11 members, however few there are (`node.rs`, `CAPACITY`).

**For each item** (*worked out*; an item is an element of a list or a member of an object, as `Budget` counts):

| Shape | Bytes for each item | Mark |
|---|---|---|
| 32,000 objects of one member in a list | **348** = 22,294,528 / 64,000 | *measured*, divided here |
| the same, by the model below | 352 | *worked out*, 1.2% above the measurement |
| numbers in one list | 32 | *worked out* |
| **objects of one member inside each other, down to depth 16** | **617 to 627**, and the length of the text once | *worked out*, **not measured** |

*The model.* A leaf has 8 + 11 × 24 + 11 × 32 + 2 + 2 = 628 bytes, 632 with its alignment, if a key takes 24 bytes and a value 32. An allocator gives 640 for it and at least 32 for a short text (*recalled*, for glibc). No compiler was asked for the sizes. In the measured shape a leaf is shared by two items, the object
in its list and its member. In a nested one each level is one item and one leaf, so an item costs almost a whole leaf.

*What the 348 is not.* It is the growth of the resident memory between the start and the end of `inkfold_wire::read` in a test binary without optimisation, so it is not the peak. The job ran on the runner's own target, not on the static musl binaries that B1.3 ships. The body has 64,007 items by `Budget`'s
count with its envelope; the handoff says 64,000. That does not change the 348.

## Decisions

### 1. How much is held

For a request to `/jmap` whose body has arrived with `L` bytes:

> **hold = c × min(65,536, L / 2)**, rounded down

- **65,536** is the most items that SCR-060 allows (`:151`). It is the same constant as the `Budget`'s `items`, not a second one.
- **L / 2** is the most items that `L` bytes can hold (*worked out*): each item needs at least one byte for its value and one for a comma or a bracket. `L` is the length received, so a chunked body is not charged for the largest.
- **The share of row 12 stays as it is**, twice the length. Its first half is the body. Its second half is the text inside the values, which is never longer than the body. With it this rule is the one of the CTO's note, "length + 512 x min(65,536, length/2)", on top of the body itself.
- `c` covers everything but that text: the nodes, the slots of the lists, and the rounding of the allocator. It is one constant. **Its value is O-1.**
- The first pass of `read` keeps the keys of the open objects. It ends before the values are built, and an item costs less there (a leaf of keys only), so the hold covers it (*worked out*).
- **For `/jmap` only.** The bodies of `/auth` have at most 4,096 bytes and keep their share of twice the length.

### 2. From which pool, when, and how many

**From the install's ceiling, in one step with the answer's share, before the JSON is read.** Row 15a moves in front of row 15 and asks for `16,777,216 + hold`.

| Option | For | Against |
|---|---|---|
| **(a) One share for the values and the answer, before the read (recommended)** | Nobody holds one and waits for the other. "One for each account" is there already: it is the account's turn in `Ceiling::answer` | A body that is no JSON waits for the share too |
| (b) A share of its own for the values, one for each account, then the answer's share as today | Bad JSON is refused without the large share. Nearest to the CTO's note | **Two accounts can stop each other**, below |
| (c) The values' share without a wait, `503` at once | The smallest change | Two requests of one honest client at the same time: the second fails |

*Why not (b)* (*worked out*, `c` = 512). Two accounts each send one request of 1,048,576 bytes. Each holds 2,097,152 + 33,554,432 = 35,651,584 bytes, both together 71,303,168. The ceiling has 4,194,304 left, and each now needs 16,777,216. Both wait 5 s and both get `503`, though either alone would have been served. With (a) the second waits and
holds only its body.

**What (a) does not solve** (*worked out*). Whoever waits, or is still sending, holds the share of its body. The largest request gets its share only while all body shares together, its own among them, are at most 75,497,472 − 16,777,216 − `c` × 65,536. In shares of the largest body (2,097,152 bytes, also held by every chunked body
that is still arriving) that is **12 with `c` = 512 and 6 with `c` = 704**; today it is 28. One account can hold 4. So a few accounts that send large bodies slowly keep the largest request of another from its share, and it gets `503` after 5 s. Small requests go on being served as long as their own share fits. (b) fails with two accounts and
one request each; (a) needs more. O-2 covers this too.

- **For each account: one at a time.** Its other requests, up to `maxConcurrentRequests` (4), wait with their bodies held, as they do today for the answer's share (`:169`).
- **For the install:** as many as fit under the ceiling, in the line that `Ceiling` has. No new number.
- **The wait** is the 5 s of row 15a. After a wait the token, the device and the account are looked up again, as today, and now before the JSON is read.
- **The end.** The values live until the work has run. The share then falls to the length of the answer, in the one step that exists (`AnswerShare::shrink`), and stays until the last byte is sent. A request that is refused in row 15 gives all of it back at once. A thread that has passed its deadline keeps its share until it ends.

*Confidence:* high for (a) over (b), medium that (a) is enough without a smaller hold. *What would change it:* a reader that needs no such hold (alternatives 1 and 2 below).

### 3. The order, and what the client gets

| # | Check | Refused when | Answer |
|---|---|---|---|
| 12 | *unchanged:* the length, a place, the body's share | no share free for twice the length | `503` `serverUnavailable`, at once |
| 14 | *unchanged:* the second step | | rows 6, 8 and 9 |
| **15a, now before 15** | the share for the values and the answer (`/jmap` only) | none free within 5 s | `503` `serverUnavailable` |
| | after a wait | the token has ended, or the device or the account is no longer in order | rows 6, 8 and 9 |
| 15 | *unchanged:* the JSON | too many items or levels | `400` `limit`, `"limit":"maxSizeRequest"` |
| | | the others of SCR-060, "The request" | as there |
| 16 | *unchanged:* the work | | as there |

On the wire the `503` is what SCR-060 has: `{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503}`. Nothing has run, so the client may send the request again. It is not `limit`: the request is within every limit that the Session shows. **One thing changes for a client:** a body that is no JSON gets `503`
instead of `400` while there is no room.

### 4. The ceiling must fit it

`Settings::new` refuses a ceiling below `MOST_OF_ONE`, "2 * MOST_REQUEST + MOST_ANSWER" = 18,874,368 (`serve.rs`). It becomes that plus `c` × 65,536. Otherwise a vault could start that never serves the largest request.

## The arithmetic

All *worked out*. `c` = 512 is the CTO's note. `c` = 704 is 640 + 32 + 32: a leaf, a short key and a short text, the most that one member costs in the model; it rests on the allocator's sizes, which are *recalled*. Both are candidates and neither is a ruling.

| Body | Items at most | Held in all, `c` = 512 | Held in all, `c` = 704 |
|---|---|---|---|
| 248 bytes (the example of B5.6, without spaces) | 124 | 16,841,200 | 16,865,008 |
| 16,384 bytes | 8,192 | 21,004,288 | 22,577,152 |
| 131,072 bytes | 65,536 | 50,593,792 | 63,176,704 |
| 1,048,576 bytes | 65,536 | 52,428,800 | 65,011,712 |

"Held in all" is 2 × L + `c` × items + 16,777,216.

| At the limits | `c` = 512 | `c` = 704 | From |
|---|---|---|---|
| the values of one request | 33,554,432 | 46,137,344 | `c` × 65,536 |
| one account: 4 bodies of 1,048,576 counted twice (8,388,608), one hold, one answer | 58,720,256 | 71,303,168 | SCR-060 has 25,165,824 without the hold (`:172`) |
| left of the ceiling for everybody else | 16,777,216 | 4,194,304 | 75,497,472 less the row above |

- **The ceiling as it is bears a `c` of at most 768:** (75,497,472 − 25,165,824) / 65,536. Above that, one account at its limits does not fit.
- **One account can now hold most of the ceiling while its work runs**, and not "a third" (`:172`). Others then wait up to 5 s and get `503`. That is the price of counting what was used uncounted until now. O-2 is about it.
- An ordinary request is hardly touched: the example of B5.6 holds 63,488 bytes more than today with `c` = 512.
- **The nested shape against `c` = 512:** a body of 414,028 bytes with 65,527 items takes 41,504,352 bytes by the model. The hold and the text have 33,554,432 + 414,028. **7,535,892 bytes are missing.**

## Alternatives

| | What | For | Against |
|---|---|---|---|
| 1 | **A streaming reader:** each call is read into the type of its method, without a map between | The cost falls to that of the types | The method's name stands before its arguments, but a bad argument must fail one call and not the request (T18, deliverable 1). It is a new reader in `inkfold-wire`, for every method. Too large for T18b2 |
| 2 | **Count first, then hold `c` × the items that are there.** `read` counts them in its first pass already | Exact. A long body with few items holds little | `read` must be cut in two in `inkfold-wire`, or the body is scanned twice; the first pass needs a bound of its own. *A good second step if O-2 shows that the ceiling is too tight* |
| 3 | **A smaller items budget** | Cuts the hold in proportion: with half the items one account holds half of `c` × 65,536 | Nobody has counted what the largest honest request needs. SCR-060 has only what the limits leave: "16 items and 256 bytes for each object" (`:151-152`) |
| 4 | **A fixed cap for each request,** the largest hold always | One number, no formula | 248 bytes would hold as much as 1,048,576, and one request at a time would fill the ceiling |
| 5 | **Leave it as it is** | Nothing to build | INV-5 has no true bound: 87 times the length is not counted |

**Recommended: the rule of decision 1, and alternative 3 as O-2.** *Judgment*, high confidence that a hold for each item is right, low for any value of `c` before the measurement.

## What must be measured before acceptance

**The second shape**, on Linux. Its bytes, which a generator can write (`…` stands for repetition):

```
{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Quota/get",{"x":[C,C,…]},"c0"]]}
C = {"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":"b"}}}}}}}}}}}     11 objects inside each other, 5,460 times
```

*Computed* with a throwaway Python script, not with our code: 382,282 bytes, 65,528 items, depth 16. So it is inside every limit. The model gives 40,799,120 bytes.

| What | How |
|---|---|
| Three shapes | as a control, the one of commit `77c53fd` (on the branch of pull request 110) again: `{"using":[],"methodCalls":[["A/a",{"list":[{"a":1},…]},"a"]]}` with 32,000 objects, 256,051 bytes; the one above; the same chain with 12 objects, 5,040 times as the members of the arguments themselves, with the keys `0` to `13af` (414,028 bytes, 65,527 items; the model gives 41,504,352) |
| Where | x86-64 and aarch64, target `*-unknown-linux-musl`, release build, because B1.3 ships that. Once more on the runner's own target, to compare with 22,294,528 |
| What is read | the **peak**: `VmHWM` in `/proc/self/status` after `inkfold_wire::read`, less the resident memory before it. One process for each shape, which makes nothing larger before. No allocator of our own: it would take `unsafe` |
| And then | the same figure after the largest `Arguments::into_type` that a handler has. It builds a second form while the first is taken apart. If no handler is there yet, T19a owes it |
| Also | the resident memory after everything is dropped. If the allocator keeps it, the ceiling is right and the budget of B1.3 is still missed |
| How it is seen | a job on a throwaway commit that prints the figures; `nextest` hides what a passing test prints (`plan/status/T20c3.md:41`) |
| **It passes if** | for each shape and target: peak ≤ `c` × items + the length of the body |

## The tests that T18b2 carries

1. The hold as a function of the length: 0, 1, 2, 3, 131,071, 131,072 and 1,048,576 bytes, written out as numbers.
2. No JSON is read before the share is there: with the ceiling full, a body that is no JSON gets `503` after 5 s, and `Work::read` was not called. With room it gets `400` `notJSON`.
3. Two accounts with the largest request at once: both are served, one after the other. This test fails with option (b).
4. Two requests of one account at once: the second waits, then runs. While it waits, the device is revoked: `x:deviceRevoked`, and no JSON was read.
5. The share is whole again after: a refusal in row 15, a refusal by the work, a panic in `read` and in `run`, a broken connection. After an answer it has exactly the answer's length, until the last byte.
6. `Settings::new` one byte below and at the new least ceiling.
7. A chunked body holds by what was received.
8. A body with 65,537 items, within the length: `400` `limit`, `maxSizeRequest`.

SCR-060's test 13a stays ("A body is taken while an answer waits"). A test that asserts today's order of rows 15 and 15a changes with this request, and the card's pull request names it.

## What is replaced

| Where | Now | Then |
|---|---|---|
| SCR-060, the rulings, `:46` | "the answer's right before the work" | "the answer's, with that of the values, before the JSON is read" |
| decision 2, `:160` | "as much again" for the values | `c` × 65,536 for the one request that is being read, and the text of the values |
| `:167` | "after row 15 and right before the work (row 15a)" | "after row 14 and before the JSON is read (row 15a), together with the hold of SCR-092" |
| `:172` | "25,165,824 bytes […] a third of a ceiling of 75,497,472" | that plus `c` × 65,536 |
| decision 3, `:213-214` | row 15, then row 15a | row 15a, then row 15 |

## Text the spec gains

B5.6, "Endpoints": the paragraph of SCR-060 (`:652`) becomes

> The bytes of request bodies, of the values read from them and of unsent answers have one ceiling for the install. A body takes twice its length before it is read. Before its JSON is read, a request to the API takes one more share: 16,777,216 bytes for its answer, and `c` bytes for each item that a body of its length can
> have, which is half its length and at most 65,536. An account holds at most one such share at a time. Who gets none within 5 s is answered `serverUnavailable`, and nothing has run.

`c` is replaced by the number when O-1 is ruled.

## What this does not change

`maxSizeRequest`, the depth of 16, the 8,388,608 bytes after which later calls are refused, the place of the four requests, the bodies of `/auth`, uploads and downloads (they stand outside the ceiling), and every error name. `inkfold-wire` is not touched.

## Effects elsewhere

| Card | Effect |
|---|---|
| **T18b2** | Builds this, in `vault-core`: `ceiling.rs` (the size of the share), `serve.rs` (the order, `MOST_OF_ONE`), and the `Budget` of its `Work::read` from the same constant. Its card must own these files. Not released before O-1 and O-3 |
| T20d | Sets the ceiling. Its least value rises, and 75,497,472 needs the measurement with every program part running |
| T26c2 | None of its own: `PushSubscription` is a method behind the same door. It waits for T18b2 |
| T47a | The same for `Quota/get`. It waits for T18b2 |
| T19a | Owes the figure for `into_type`, if T18b2 has no handler to measure |
| T20c4 | None: the WebSocket carries no API requests, and an open socket holds "no share of the ceiling" (`plan/tasks/T20.md`, T20c4, deliverable 9) |

**Not solved here.** At 250 open accounts B1.3 leaves 5 MB (SCR-060, `:172-173`). One answer's share was already more than that, and this adds to it.

## Open for the CTO

| | Point | Options | Recommendation |
|---|---|---|---|
| **O-1** | The value of `c`. **It blocks acceptance** | (i) 512, as in the note: 1.47 times what was measured. (ii) 704, the most that one member costs in the model. (iii) The highest peak for one item among the three shapes and both processors, rounded up | **(iii).** Not 512 before the nested shape is measured. If the result is above 768, the ceiling, the items or the reader must change too. *Judgment*, high confidence that 512 is too low by the model, medium in the model for musl |
| **O-2** | One account can hold most of the ceiling while its work runs, and a few with large bodies can keep out another's largest request | (i) Accept it for version 1. (ii) A smaller items budget. (iii) Count first (alternative 2). (iv) A higher ceiling | **(i) for T18b2, then (ii) before real mail,** once T19 and T25 give the largest honest request. No number is proposed: no source has one. *Judgment*, medium |
| **O-3** | The order of rows 15 and 15a | (a), (b) or (c) of decision 2 | **(a).** *Judgment*, high over (b); medium that it is enough by itself (decision 2, "What (a) does not solve") |
| **O-4** | The second request of one account while the first is read or its answer is being sent | (i) It waits up to 5 s, then `503`. (ii) `429` `maxConcurrentRequests` at once | **(i),** as today for the answer. (ii) would contradict the 4 that the Session shows. *Judgment*, high |

## Draft row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| (on acceptance) | SCR-092 accepted: before its JSON is read, a request to the API holds `c` bytes for each item that a body of its length can have, together with the share of its answer; one such share for each account; `503` `serverUnavailable` when there is no room within 5 s. | CTO, under the CEO's delegation | Measured: values took 87 times the length of the body, and the ceiling counted twice. | A share of its own for the values (two accounts can stop each other); a streaming reader (too large for T18b2). | One account can hold most of the ceiling while its work runs. Protected part (the order of refusals). |

## Not verified

- Nothing was built or run but one Python script for lengths, items and the model. The nested shape was **not** measured.
- The sizes of a key, a value and a leaf were not taken from a compiler, and the rounding of glibc is *recalled*. For musl nothing is known here.
- What a handler's own types take, and what the allocator gives back to the system.
- That the CI run used glibc is concluded from the job, which names no other target.
