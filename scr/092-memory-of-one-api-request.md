# SCR-092: The memory that one API request may hold while its JSON is read

- Status: **proposed**. The CTO has ruled on O-1 to O-4 ("Ruled by the CTO"), and `c` is 704 after the measurement. It waits for the check of these changes. No card is released by this file
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.6, "Endpoints" (the paragraph on memory that SCR-060 adds)
- Accepted request changed: SCR-060, decision 2 ("Memory") and decision 3 (row 15a). "What is replaced" lists the sentences
- Protected parts touched: B0.9, "JSON strictness and the error model (B5.6)", because two refusals move in the order of SCR-060 (decision 3). No error name is added, and what counts as strict JSON does not change
- Invariants: INV-5 is served, none is changed: "Every untrusted parser is bounded in bytes, items, depth and time"
- Human review needed: none beyond the CTO, under the CEO's delegation, after the independent check that a protected part gets. Nothing here is cryptographic
- Sources: SCR-060 (accepted); `plan/status/T20c2.md`, `T20c3.md`, `T18a2.md`; pull request 110 and its CI run 52603232383; draft pull request 172 and its run 52661013957 (the measurement); the test at commit `77c53fd`;
  `serve.rs`, `ceiling.rs` and `body.rs` of `crates/vault-core/src/http/`, `json.rs` and `envelope.rs` of `crates/inkfold-wire/src/`; `serde_json` 1.0.157, `src/value/de.rs` and `src/map.rs`; Rust 1.100.1, `library/alloc/src/collections/btree/node.rs`
- Line numbers: `main` at `431bd9d`

*Measured*: run, and recorded in the named place. *Observed*: read in the named file. *Worked out*: arithmetic, or a step from what was read. *Judgment*: an opinion. *Recalled*: from memory. *The CTO's note*: the
note with which this request was ordered.

## Summary

The install's ceiling counts twice the length of an API request. The values read from it were measured at 87 times the length. This request adds what is missing: **before the JSON is read, the vault holds a fixed number of bytes, `c` = 704, for each item that
a body of this length can have.** It takes them together with the answer's share, so there is one such hold for each account at a time. When there is no room the client gets the `503` that it gets today.

**The cost:** any body of 131,072 bytes or more holds 63,176,704 bytes or more in all, and two of them do not fit under the ceiling of 75,497,472 bytes, so the install reads one such request at a time, whoever sends it.

**Why 704:** the most that was measured for one item on the targets that ship is 654.397 bytes. Rounded up to a multiple of 32 that is 672, and `c` is one step of 32 above it (ruling O-1). The 512 of the CTO's note would have been too low.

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
| the same, arm64 Mac | **356** = 22,806,528 / 64,000 (`plan/status/T20c3.md:35`) | *measured*, divided here |
| the same, by the model below | 352 | *worked out*, 1.2% above the measurement on Linux and 1.1% **below** the one on the Mac |
| numbers in one list | 32 | *worked out* |
| objects of one member inside each other, down to depth 16, by the model | 617 to 627, and the length of the text once | *worked out* |
| **the same, on the musl targets that ship** | **643 to 654**, and the length of the text once | *measured* ("The measurement") |

*The model.* It adds what each list, object and text takes from the allocator, so that a reader can compute each shape again:

- **G(n)**, what an allocator gives for `n` bytes: `n` + 8, rounded up to a multiple of 16, and at least 32 (*recalled*, for glibc). For an empty text or list nothing.
- **A leaf:** 8 + 11 × 24 + 11 × 32 + 2 + 2 = 628 bytes, 632 with its alignment, if a key takes 24 bytes and a value 32. G = **640**. An inner node has 12 pointers more, 728 bytes. G = **736**. The compiler gives these two sizes too, 24 and 32 (*measured*, "The measurement"); the size of the leaf was not asked for.
- **An object** of 1 to 11 members: 640, and G(key) and the cost of the value for each member. With `n` above 11: `n`/7 + 1 leaves, and one inner node for each 7 leaves, and one (an *assumption* on how full the nodes are; a node has at least 5 members).
- **A list** of `n` elements: G(32 × slots), where the slots are the first of 4, 8, 16, … that is not below `n` (*recalled*: a list grows by doubling), and the cost of each element.
- **A text** of `n` bytes: G(n), so 32 up to 24 bytes. A number: nothing beside its slot.

| | The control | The second shape | The third shape |
|---|---|---|---|
| the chains | 32,000 × (640 + 32) = 21,504,000 | 5,460 × (11 × 672 + 32) = 40,535,040 | 5,040 × (12 × 672 + 32) = 40,803,840 |
| the list or the object around them | 32,768 slots: 1,048,592 | 8,192 slots: 262,160 | keys 5,040 × 32 = 161,280; nodes 721 × 640 + 104 × 736 = 537,984 |
| the envelope | 1,728 | 1,920 | 1,248 (the arguments are in the row above) |
| **Sum** | **22,554,320** | **40,799,120** | **41,504,352** |
| (sum − length) / items | 348.4 | 616.8 | 627.1 |

The shapes are those of "The measurement". In the control a leaf is shared by two items, the object in its list and its member. In a nested one each level is one item and one leaf, so an item costs almost a whole leaf. The room that a list holds twice while it grows is not in the model.

*Two figures that were asked about.* The check of this request had 40,709,760 for the second shape. That is 5,460 × (11 × 672 + 64), with a slot for each chain, and without the 2,732 slots that stay empty (87,440 with the rounding) and the envelope (1,920). With them it is the 40,799,120 above, so the figure stands.
Without the empty slots the control has 352.0 for each item and is 1.05% above the 348.352 of Linux; with them it has 352.4, and that is the 1.2%.

**The model against the measurement** (the read alone, less the length, for each item):

| | The control | The second shape | The third shape |
|---|---|---|---|
| the model | 348.4 | 616.8 | 627.1 |
| *measured*, glibc, both processors | 348.1 | 615.6 to 616.1 | 627.2 to 627.7 |
| *measured*, musl, both processors | 363.6 | 642.8 | 654.1 |

The model fits glibc, for which it was made. **On musl, which ships, the figures are 4.2% to 4.4% higher than the model,** and the measurement on the Mac is above it too. So the model is no upper bound across allocators, and `c` rests on the measurement and not on the model.

*What the 348 is not.* It is the growth of the resident memory between the start and the end of `inkfold_wire::read` in a test binary without optimisation, so it is not the peak. The job ran on the runner's own target, not on the static musl binaries that B1.3 ships. The body has 64,007 items by `Budget`'s
count with its envelope; the handoff says 64,000. That does not change the 348.

## Decisions

### 1. How much is held

For a request to `/jmap` whose body has arrived with `L` bytes:

> **hold = c × min(65,536, L / 2)**, with **c = 704**, where L / 2 is rounded down to a whole number of items

- **65,536** is the most items that SCR-060 allows (`:151`). It is the same constant as the `Budget`'s `items`, not a second one.
- **L / 2** is the most items that `L` bytes can hold (*worked out*): each item needs at least one byte for its value and one for a comma or a bracket. The exact bound is (`L` − 1) / 2, so a body of 2 bytes, which can have no item, holds for one. That is on the safe side. `L` is the length received, so a chunked body is not charged for the largest.
- **The share of row 12 stays as it is**, twice the length. Its first half is the body. Its second half is the text inside the values, which is never longer than the body. With it this rule is the one of the CTO's note, "length + 512 x min(65,536, length/2)", on top of the body itself, with 704 in place of 512.
- `c` covers everything but that text: the nodes, the slots of the lists, and the rounding of the allocator. It is one constant, **704** (ruling O-1), from the measurement.
- The first pass of `read` keeps the keys of the open objects. It ends before the values are built, and an item costs less there (a leaf of keys only), so the hold covers it (*worked out*).
- **For `/jmap` only.** The bodies of `/auth` have at most 4,096 bytes and keep their share of twice the length.

### 2. From which pool, when, and how many

**From the install's ceiling, in one step with the answer's share, before the JSON is read.** Row 15a moves in front of row 15 and asks for `16,777,216 + hold`.

| Option | For | Against |
|---|---|---|
| **(a) One share for the values and the answer, before the read (ruled)** | Nobody holds one and waits for the other. "One for each account" is there already: it is the account's turn in `Ceiling::answer` | A body that is no JSON waits for the share too |
| (b) A share of its own for the values, one for each account, then the answer's share as today | Bad JSON is refused without the large share. Nearest to the CTO's note | **Two accounts can stop each other**, below |
| (c) The values' share without a wait, `503` at once | The smallest change | Two requests of one honest client at the same time: the second fails |

*Why not (b)* (*worked out*). Two accounts each send one request of 100,000 bytes. Each holds 200,000 + 50,000 × 704 = 35,400,000 bytes, both together 70,800,000. The ceiling has 4,697,472 left, and each now needs 16,777,216. Both wait 5 s and both get `503`, though either alone would have been served. With (a) the second waits and
holds only its body. (With 704 the example needs bodies of about this size. Of two requests of 1,048,576 bytes the second gets no share for its values, and the first is served.)

**What (a) does not solve** (*worked out*). Whoever waits, or is still sending, holds the share of its body. The largest request gets its share only while all body shares together, its own among them, are at most 75,497,472 − 16,777,216 − 46,137,344 = 12,582,912. In shares of the largest body (2,097,152 bytes, also held by every chunked body
**until its work has run**, however short it is: `serve.rs:518`, `body.rs:35`) that is **6**; today it is 28. One account can hold 4. So a few accounts that send large bodies slowly keep the largest request of another from its share, and it gets `503` after 5 s. (b) fails with two accounts and
one request each; (a) needs more. O-2 covers this too.

**The line stays first come, first served** (ruled; `ceiling.rs`, `Ceiling::answer`). The install has one line, and only its first waiter looks for room. Until now every ask was 16,777,216 bytes, so the order did not matter. Now the asks differ, and **a large request at the head of the line holds up every account behind it, also
a small request that would fit.** The small one waits until the large one has its share or gives up after its 5 s, and it can get `503` while room is free. *Worked out* from `answers_share` and `Ceiling::answer`: the 5 s begin before the wait for the account's own turn. A small request that enters the line at once began after the large one, so
it outlasts it and is late, not refused. One that has first waited for its own account's turn has less of its 5 s left, and that one gets the `503`. *Why this order:* the large request is not starved by small ones, and no code is new.

- **For each account: one at a time.** Its other requests, up to `maxConcurrentRequests` (4), wait with their bodies held, as they do today for the answer's share (`:169`).
- **For the install:** as many as fit under the ceiling, in the line that `Ceiling` has, first come, first served. No new number.
- **The wait** is the 5 s of row 15a. After a wait the token, the device and the account are looked up again, as today, and now before the JSON is read.
- **The end.** The values live until the work has run. The share then falls to the length of the answer, in the one step that exists (`AnswerShare::shrink`), and stays until the last byte is sent. A request that is refused in row 15 gives all of it back at once. A thread that has passed its deadline keeps its share until it ends.

*Confidence:* high for (a) over (b), medium that (a) is enough without a smaller hold. *What would change it:* a reader that needs no such hold, or a smaller one (alternatives 1 and 2 below).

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

`Settings::new` refuses a ceiling below `MOST_OF_ONE`, "2 * MOST_REQUEST + MOST_ANSWER" = 18,874,368 (`serve.rs`). It becomes that plus 704 × 65,536, **65,011,712**. Otherwise a vault could start that never serves the largest request.

## The arithmetic

All *worked out*, with `c` = 704.

| Body | Items at most | Held in all |
|---|---|---|
| 248 bytes (the example of B5.6, without spaces) | 124 | 16,865,008 |
| 16,384 bytes | 8,192 | 22,577,152 |
| 131,072 bytes | 65,536 | 63,176,704 |
| 1,048,576 bytes | 65,536 | 65,011,712 |

"Held in all" is 2 × L + 704 × items + 16,777,216, **for a declared length only.** A chunked body has 2,097,152 in place of 2 × L until its work has run.

| At the limits | Bytes | From |
|---|---|---|
| the values of one request | 46,137,344 | 704 × 65,536 |
| one account: 4 bodies of 1,048,576 counted twice (8,388,608), one hold, one answer | 71,303,168 | SCR-060 has 25,165,824 without the hold (`:172`) |
| left of the ceiling for everybody else | 4,194,304 | 75,497,472 less the row above |

- **The ceiling as it is bears a `c` of at most 768:** (75,497,472 − 25,165,824) / 65,536. Above that, one account at its limits does not fit. 704 is 64 below it.
- **One account can now hold most of the ceiling while its work runs**, and not "a third" (`:172`). Others then wait up to 5 s and get `503`. That is the price of counting what was used uncounted until now. O-2 is about it.
- **Two requests of 131,072 bytes or more do not fit together** (at least 126,353,408), and two accounts at their limits do not either (142,606,336).
- An ordinary request is hardly touched: the example of B5.6 holds 87,296 bytes more than today.
- **The largest that was measured against the hold:** the third shape, a body of 414,028 bytes, took 43,294,720 bytes. The hold and the text have 46,137,344 + 414,028 = 46,551,372. 3,256,652 bytes are left. With `c` = 512 9,326,260 bytes would have been missing.

## Alternatives

| | What | For | Against |
|---|---|---|---|
| 1 | **A streaming reader:** each call is read into the type of its method, without a map between | The cost falls to that of the types | The method's name stands before its arguments, but a bad argument must fail one call and not the request (T18, deliverable 1). It is a new reader in `inkfold-wire`, for every method. Too large for T18b2 |
| 2 | **Count first, then hold `c` × the items that are there.** `read` counts them in its first pass already | Exact. A long body with few items holds little | `read` must be cut in two in `inkfold-wire`, or the body is scanned twice; the first pass needs a bound of its own. **The next step after T18b2** (ruling O-2) |
| 3 | **A smaller items budget** | Cuts the hold in proportion: with half the items one account holds half of `c` × 65,536 | Nobody has counted what the largest honest request needs. SCR-060 has only what the limits leave: "16 items and 256 bytes for each object" (`:151-152`) |
| 4 | **A fixed cap for each request,** the largest hold always | One number, no formula | 248 bytes would hold as much as 1,048,576, and one request at a time would fill the ceiling |
| 5 | **Leave it as it is** | Nothing to build | INV-5 has no true bound: 87 times the length is not counted |

**Ruled: the rule of decision 1 for T18b2, and alternative 2 as the next step.** *Judgment*, high confidence that a hold for each item is right, medium that 704 is enough for every shape and every handler: three shapes and one stand-in type were measured.

## The measurement

*Measured* on 2026-12-29 in run 52661013957 of GitHub Actions, by the program of draft pull request 172, which is not to be merged. **It passes with `c` = 704.** First what was asked for, then what came out.

### What was asked for

The shapes, as a generator can write them (`…` stands for repetition):

```
control   {"using":[],"methodCalls":[["A/a",{"list":[{"a":1},{"a":1},…]},"a"]]}                      {"a":1} 32,000 times
second    {"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Quota/get",{"x":[C,C,…]},"c0"]]}
          C = {"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":"b"}}}}}}}}}}}                  11 objects inside each other, 5,460 times
third     {"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Quota/get",{"0":D,"1":D,…,"13af":D},"c0"]]}
          D = the same chain with 12 objects, 5,040 times; the keys are the numbers from 0 in hexadecimal
```

- **Shapes (three):** the control of 256,051 bytes; the chain of 11 objects 5,460 times in a list (382,282 bytes); the chain of 12 objects 5,040 times as members of the arguments (414,028 bytes). The program checks the length, and that `Budget` was charged 64,007, 65,528 and 65,527 items with depth 16.
- **Where:** Linux, release profile, `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, **each on a processor of its own kind and not under emulation** (an emulator's memory would be in the figure). Once more on the runner's own target, to compare with 22,294,528.
- **How:** a plain program, one process for each shape. The body is read from a file, so that making it leaves no earlier peak. Before `read`: resident memory `R0`, and the peak; if the peak is above `R0`, the run does not count. Then `inkfold_wire::read::<Request>` with 1,048,576 bytes, 65,536 items, depth 16: peak `P1`. Then the
  largest `Arguments::into_type` that exists: peak `P2` (if no handler exists, say so, and T19a owes it). Then everything dropped: resident `R3`. `/proc/self/status` is read as a file, so no `unsafe`.
- **What is printed:** `P1 − R0`, `P2 − R0`, `R3 − R0`, (`P` − length) / items for both peaks, the page size, the compiler's version, and the sizes of a key, a value and a map as the compiler gives them (`size_of`). Three runs each; the highest counts.
- **It passes if** the highest (`P` − length) / items over all shapes, both targets and both peaks is at most `c`, and `c` is at most 768. That number, rounded up, is `c`.

In the last line and in the printed quotient `P` is the peak less `R0`. "Depth 16" is what the `Budget` allows; the control itself is 6 deep. "Rounded up" is to a multiple of 32 (ruling O-1).

### What came out

Linux, release build, `rustc` 1.100.1, pages of 4,096 bytes, each target on a processor of its own kind. `size_of`: a key 24, a value 32, a map 24. All 36 runs count: the peak before the read was the resident memory `R0`. Lengths and items were as asked. The highest of three runs for each figure:

| Target | Shape | `P1 − R0` | `P2 − R0` | `R3 − R0` | read, for each item | `into_type`, for each item |
|---|---|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | control | 23,527,424 | 24,383,488 | −159,744 | 363.575 | 376.950 |
| `x86_64-unknown-linux-musl` | second | 42,504,192 | 42,659,840 | −188,416 | 642.808 | 645.183 |
| `x86_64-unknown-linux-musl` | third | 43,278,336 | 43,294,720 | −217,088 | 654.147 | 654.397 |
| `aarch64-unknown-linux-musl` | control | 23,527,424 | 24,387,584 | −159,744 | 363.575 | 377.014 |
| `aarch64-unknown-linux-musl` | second | 42,504,192 | 42,610,688 | −188,416 | 642.808 | 644.433 |
| `aarch64-unknown-linux-musl` | third | 43,278,336 | 43,294,720 | −217,088 | 654.147 | 654.397 |
| `x86_64-unknown-linux-gnu` | control | 22,536,192 | 23,457,792 | 21,319,680 | 348.089 | 362.488 |
| `x86_64-unknown-linux-gnu` | second | 40,755,200 | 41,017,344 | 40,325,120 | 616.117 | 620.118 |
| `x86_64-unknown-linux-gnu` | third | 41,545,728 | 41,558,016 | 41,140,224 | 627.706 | 627.894 |
| `aarch64-unknown-linux-gnu` | control | 22,536,192 | 23,535,616 | 21,319,680 | 348.089 | 363.703 |
| `aarch64-unknown-linux-gnu` | second | 40,718,336 | 40,906,752 | 40,288,256 | 615.554 | 618.430 |
| `aarch64-unknown-linux-gnu` | third | 41,512,960 | 41,525,248 | 41,107,456 | 627.206 | 627.394 |

- **The highest on the musl targets is 654.397**, the same on both processors. The two glibc targets are there to compare and do not count for `c`.
- **`into_type` was measured with a stand-in,** `BTreeMap<String, Value>`, because no handler exists yet. T19a owes the figure for a real one.
- **After everything was dropped,** the resident memory was below `R0` on musl, and 21,319,680 to 41,140,224 bytes above it on glibc.

### What follows for `c`

| `c` | Left for each item above 654.397 | |
|---|---|---|
| 672 | 17.6 | 654.397 rounded up to a multiple of 32 |
| **704** | **49.6** | **ruled:** one step of 32 more |
| 768 | 113.6 | the most that the ceiling bears |

The step more is there because (a) the type behind `into_type` was a stand-in, and (b) nothing shows that these three shapes are the worst. **The rule for later:** if a real handler or another shape measures above 704, count first (alternative 2) or cut the items budget (alternative 3). Never raise the ceiling.

## The tests that T18b2 carries

1. The hold as a function of the length: 0, 1, 2, 3, 131,071, 131,072 and 1,048,576 bytes hold 0, 0, 704, 704, 46,136,640, 46,137,344 and 46,137,344, written out as numbers. (With 2 bytes the hold is for one item, though such a body can have none.)
2. No JSON is read before the share is there: with the ceiling full, a body that is no JSON gets `503` after 5 s, and `Work::read` was not called. With room it gets `400` `notJSON`.
3. Two accounts at once, each with a request of 100,000 bytes, under the ceiling of 75,497,472: both are served, one after the other. This test fails with option (b). With the largest request it would not, so the size matters. The same once more with the largest request.
4. Two requests of one account at once: the second waits, then runs. While it waits, the device is revoked: `x:deviceRevoked`, and no JSON was read.
5. The share is whole again after: a refusal in row 15, a refusal by the work, a panic in `read` and in `run`, a broken connection. After an answer it has exactly the answer's length, until the last byte.
6. `Settings::new` one byte below and at the new least ceiling, 65,011,711 and 65,011,712.
7. A chunked body holds by what was received.
8. A body with 65,537 items, within the length: `400` `limit`, `maxSizeRequest`.
9. **First come, first served.** A large request of one account waits at the head of the line, and a small one of another account, which would fit, comes after it. While the large one waits, the small one is not served and its JSON is not read. When there is room, both are served, the large one first. And once more where no room comes: the large one gets
   `503` after its 5 s, and then the small one is served.
10. The cost of that order: the small request has first waited for its own account's turn, and enters the line behind the large one. It gets `503` when its own 5 s are over, though its share would fit.

SCR-060's test 13a stays ("A body is taken while an answer waits").

**Tests of today that this request changes,** for the `test-deletion` gate (T01b). All are in `crates/vault-core/src/http/tests/`.

- **`a_body_that_says_nothing_does_not_wait_for_an_answers_share`** (`ceiling.rs:473`, "Row 15 stands before row 15a") asserts today's order. It becomes `a_body_that_says_nothing_waits_for_the_share_first`, "Row 15a stands before row 15": while there is no room for the second request it gets `503` and not `400`, and `Work::read` was not called for it;
  when there is room, the same body gets `400`. That is test 2 above.
- *Worked out from the code, not run:* `ONE_REQUEST` (`ceiling.rs:20`) and the row with 18,874,368 in `limits.rs:107` are the least ceiling, which rises to 65,011,712 (decision 4). The tests that fill the least ceiling with one answer, or with nine of the largest bodies, then need more to fill it: 31 of the largest bodies. Their names and what they assert stay.

## What is replaced

The exact text. This request edits none of these files.

| Where | Now | Proposed |
|---|---|---|
| SCR-060, the rulings, `:46` | "One ceiling for the install, in two shares: twice the body before it is read, the answer's right before the work. One answer's share for each account" | "One ceiling for the install, in two shares: twice the body before it is read, and that of the values and the answer before the JSON is read (SCR-092). One such share for each account" |
| decision 2, `:160`, "What" | "the values read from them (`inkfold_wire::read` reads the bytes and then builds the type)" | "the text inside the values read from them (`inkfold_wire::read` reads the bytes and then builds the type)" |
| `:160`, "Bytes, about" | "as much again" | "as much again" (unchanged) |
| after `:160`, a new row | | "the rest of the values of the one request that has its share: 704 bytes for each of at most 65,536 items (SCR-092)", and "46,137,344" |
| `:162`, the sum | "25,165,824, **25.2 MB**" | "71,303,168, **71.3 MB**" |
| `:167`, its first sentence | "*for the answer*, 16,777,216 bytes, after row 15 and right before the work (row 15a)." | "*for the values and the answer*, 16,777,216 bytes and the hold of SCR-092, decision 1, after row 14 and before the JSON is read (row 15a)." |
| `:172`, its first sentence | "So one account holds at most 8,388,608 + 16,777,216 = 25,165,824 bytes (without the small bodies of the `/auth` calls, up to 4,096 bytes each, which take a share of twice their length), a third of a ceiling of 75,497,472 (the starting value of card T20c2; *judgment*)." | "So one account holds at most 8,388,608 + 16,777,216 + 46,137,344 = 71,303,168 bytes (without the small bodies of the `/auth` calls, up to 4,096 bytes each, which take a share of twice their length). That is most of a ceiling of 75,497,472 (the starting value of card T20c2; *judgment*)." |
| `:172`, its second sentence | "Three accounts together can still fill it, until the deadline." | "Two accounts at their limits do not fit under it together: the second waits, and gets `503` after 5 s if there is still no room." |

Decision 3, the rows `:213` and `:214`. Now:

```
| 15 | the JSON | see "The request" below | see there |
| 15a | a share for the answer (`/jmap` only) | none free within 5 s; after a wait: the token has ended, the device or the account is no longer in order | `503` `serverUnavailable`; rows 6, 8 and 9 |
```

Proposed. The order changes, and the Check cell of row 15a; the numbers stay, because other texts name them:

```
| 15a | a share for the values and the answer (`/jmap` only) | none free within 5 s; after a wait: the token has ended, the device or the account is no longer in order | `503` `serverUnavailable`; rows 6, 8 and 9 |
| 15 | the JSON | see "The request" below | see there |
```

`plan/tasks/T20.md`, T20c2:

| Where | Now | Proposed |
|---|---|---|
| deliverable 1, `:495` | "What the body says (row 15), and then for the API the share for the answer (row 15a)." | "For the API the share for the values and the answer (row 15a), and then what the body says (row 15)." |
| deliverable 2, `:500`, its second sentence | "It covers the values read from the body, and ends with the work." | "It covers the text inside the values read from the body, and ends with the work." |
| `:501`, its first sentence | "For the answer of the API: 16,777,216 bytes, right before the work." | "For the values and the answer of the API: 16,777,216 bytes and the hold of SCR-092, decision 1, before the JSON is read." |

## Text the spec gains

B5.6, "Endpoints". The paragraph of SCR-060 (`:652`) is now

> The bytes of request bodies, of the values read from them and of unsent answers have one ceiling for the install, taken in the two shares of SCR-060, decision 2. An account holds at most one answer's share at a time.

and becomes

> The bytes of request bodies, of the values read from them and of unsent answers have one ceiling for the install. A body takes twice its length before it is read. Before its JSON is read, a request to the API takes one more share: 16,777,216 bytes for its answer, and 704 bytes for each item that a body of its length can
> have, which is half its length, rounded down, and at most 65,536. An account holds at most one such share at a time, and who waits for one is served first come, first served. Who gets none within 5 s is answered `serverUnavailable`, and nothing has run.

## What this does not change

`maxSizeRequest`, the depth of 16, the 8,388,608 bytes after which later calls are refused, the place of the four requests, the bodies of `/auth`, uploads and downloads (they stand outside the ceiling), and every error name. `inkfold-wire` is not touched.

## Effects elsewhere

| Card | Effect |
|---|---|
| **T18b2** | Builds this, in `vault-core`: `ceiling.rs` (the size of the share), `serve.rs` (the order, `MOST_OF_ONE`), and the `Budget` of its `Work::read` from the same constant. Its card must own these files, and the tests above. Not released before the acceptance of this request |
| T20d | Sets the ceiling. Its least value rises to 65,011,712, and 75,497,472 needs the measurement with every program part running |
| T26c2 | None of its own: `PushSubscription` is a method behind the same door. It waits for T18b2 |
| T47a | The same for `Quota/get`. It waits for T18b2 |
| T19a | Owes the figure for `into_type` with a real handler, measured as in "The measurement". Above 704 for each item: the rule for later there |
| T20c4 | None: the WebSocket carries no API requests, and an open socket holds "no share of the ceiling" (`plan/tasks/T20.md`, T20c4, deliverable 9) |

**Not solved here.** At 250 open accounts B1.3 leaves 5 MB (SCR-060, `:172-173`). One answer's share was already more than that, and this adds to it.

## Ruled by the CTO, 2026-12-29

The rulings take effect with the rest, when this request is accepted. The status stays "proposed".

| | Point | Ruling |
|---|---|---|
| **O-1** | The value of `c` | **(iii), and `c` is 704.** The highest (peak − length) / items that was measured is 654.397, which rounds up to 672. `c` is one step of 32 above that, because `into_type` was measured with a stand-in and T19a owes the figure for a real handler, and because nothing shows that these three shapes are the worst. 704 is under the 768 that the ceiling bears. If a real handler or another shape measures above 704: count first (alternative 2) or cut the items budget (alternative 3), by a change to this request. **Never raise the ceiling to fit it** |
| **O-2** | One account can hold most of the ceiling while its work runs, and a few with large bodies can keep out another's largest request | **(i)** Accepted for T18b2. The next step is **count first** (alternative 2): it is exact, and it makes a long body with few items cheap |
| **O-3** | The order of rows 15 and 15a | **(a)** of decision 2: one share for the values and the answer, before the read |
| **O-4** | The second request of one account while the first is read or its answer is being sent | **(i)** It waits up to 5 s, then `503`, as today for the answer. `429` at once would contradict the 4 that the Session shows |
| **The line** | A small request behind a large one that waits | **First come, first served,** as `ceiling.rs` has it. The cost is in decision 2, and tests 9 and 10 hold it |

**Open:** the check of these changes, before acceptance. **Owed later:** T19a's figure for a real handler.

## Draft row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| (on acceptance) | SCR-092 accepted: before its JSON is read, a request to the API holds 704 bytes for each item that a body of its length can have, together with the share of its answer; one such share for each account; `503` `serverUnavailable` when there is no room within 5 s. | CTO, under the CEO's delegation | Measured: values took 87 times the length of the body, and the ceiling counted twice. The most for one item was 654.397 bytes on musl. | A share of its own for the values (two accounts can stop each other); a streaming reader (too large for T18b2). | One account can hold most of the ceiling while its work runs, and a large request at the head of the line holds up small ones. Protected part (the order of refusals). |

## Not verified

- Whether another shape costs more for each item than the three that were measured.
- What a real handler's types take: `into_type` was measured with a stand-in.
- The measurement was made by another agent. For this file its 36 printed lines were computed again; nothing was run again.
- The tests 9 and 10, and the list of today's tests that change, are worked out from the code. No red run was seen.
- That a waiter which gives up leaves the line at once, and that the line is in the order of arrival, is read from `ceiling.rs` and *recalled* for `tokio`'s lock.
- In the model, the size of a leaf was not taken from a compiler. The rounding of glibc and the doubling of a list are *recalled*, and how full the nodes of a large object are is assumed. `c` does not rest on them.
- That the CI run of pull request 110 used glibc is concluded from the job, which names no other target.
