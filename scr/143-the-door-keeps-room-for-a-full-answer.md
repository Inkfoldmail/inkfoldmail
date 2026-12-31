# SCR-143: The door keeps room for a full answer, and what one answer takes of memory

- Status: **Accepted by the CTO under the CEO's delegation**, 2026-12-31, with amendments A1 to A7 of the Fable 5.2 check. The texts of section 3 and of section 7 are placed; the number in the code and in the tests is card T18a4's, not yet built.
- Date: 2026-12-31
- Author: drafted by an agent for the CTO
- Spec sections changed: B5.6, the sentence that SCR-060 adds under "Capabilities" (the bound on the answers of a request)
- Protected parts touched (B0.9): "JSON strictness and the error model (B5.6)", as SCR-060's header names it, because this changes when `requestTooLarge` is given. So the CTO read it whole and a Fable 5.2 check came before acceptance
- Invariants: none changed. INV-5 is touched (the second part)
- Human review needed: none beyond the CTO. Nothing here is cryptographic
- Sources: SCR-060, SCR-061 (3.2), SCR-092; cards T18 (O-5, and point 8 of T18b2b) and T19a2 (J-6); the review of pull request 383 and the CTO's note under it; `plan/status/T19a2.md` of that pull request; `door.rs`, `envelope.rs`, `bytes.rs`, `text.rs`, `ceiling.rs`, `serve.rs` and `api.rs` on the base of this request

## Amendments at acceptance (2026-12-31)

- **A1.** The premise stands in the new text of SCR-060 (section 3).
- **A2.** Section 2: 14 refused entries against the safe 15; premise 2 (a written name is the request's own text); the longest body that can be built.
- **A3.** O-4 has its condition: T18a4 is merged before T20d3.
- **A4.** The client text says which `requestTooLarge` means what (section 7).
- **A5.** The row for `docs/company/decisions.md` (section 8).
- **A6.** Section 5 says what acceptance covers and how the owed measurement is made.
- **A7.** Card T18a4: the table of tests, "merged before T20d3", the rulings, and a raw control byte in a call id.

*Observed*: read in the named file. *Worked out*: a sum or a step of logic. *Measured*: run, by the one named. *Judgment*: an opinion.

## 1. The fault

A request with two calls, each answer near 8,388,608 bytes, is answered `500`. *Worked out* by the engineer and again by the review of pull request 383 (the review's figure is also *measured* through `run_request`): the body would have 16,777,328 bytes, 112 above 16,777,216. The same request gets `500` again, and nothing tells the client which call to send alone. SCR-060, `:155`, says that "a client that sends the refused calls again always gets on". No call is refused here.

The cause (*observed*): the door runs a later call while the entries so far are at most 8,388,608 bytes (`door.rs:17`, `:306`). The share of an answer is 16,777,216 (`ceiling.rs:10`), and `serve.rs:560-566` turns a longer body into `500` after the calls have run. SCR-060, `:162`, counts the share as two answers, with no room for names, call ids and the ends of the body.

## 2. What is asked (option A)

**A later call is not run once the entries so far are above 7,339,008 bytes.** It gets `requestTooLarge`, as such a call does today. Nothing new is on the wire and no share changes. The first call always runs.

```
16,777,216 (the share) − 8,388,608 (one more answer) − 1,048,576 (maxSizeRequest) − 1,024 (framing) = 7,339,008
```

"The entries so far" is `Response::written` (`envelope.rs:106-110`): each entry with its brackets, name, answer and call id, and the commas between entries. The start of the body is not in it.

### The sum (*worked out* from `envelope.rs`)

The body is at its longest so: `T` bytes of entries (at most 7,339,008), then one last call that runs, then only refused calls. `A` is that call's answer, `I` a call id as written, with its quotes.

| Part | Text | Bytes |
|---|---|---|
| start | `{"methodResponses":[` | 20 |
| the entries before the last call that runs | | `T` |
| the entry of that call | `,[` name `,` `A` `,` `I` `]`, the name quoted at most 24 (`"EncryptedEmail/changes"`) | 29 + `A` + `I` |
| each refused entry: at most 14 when there are entries before the last call that runs; 15 is the safe count used here | `,["error",{"type":"requestTooLarge"},` `I` `]` | 38 + `I` |
| end | `],"sessionState":"` 43 characters `"}` | 63 |

Without `T`, `A` and the ids: 20 + 29 + 15 × 38 + 63 = **682**, under the 1,024. All call ids stand in one request of at most 1,048,576 bytes, so their sum is below that. With `A` at most 8,388,608:

```
body ≤ T + 8,388,608 + 1,048,576 + 682
     ≤ 7,339,008 + 9,437,866 = 16,776,874,  342 below 16,777,216
```

The largest `T` that this sum allows is 7,339,350. The number asked for is below it, so it stands.

The longest body that can be built (*worked out* by the check): 16,776,577 bytes at the door with an account id of one character, 16,776,563 for administration calls and 16,776,507 for a member over HTTP, where an account id has 36 characters. With short call ids a last answer of up to 9,438,098 bytes still fits.

### What the sum rests on

1. **A written call id is never longer than it was sent.** The review *measured* one id with `\u00e9`, `\^A`, `\/` and a surrogate pair. Not run for this request. The card has a test.
2. **A written name is the request's own text** (`door.rs:312`), written only when it equals a name of ours. It stands in the same request as the call ids, so the 1,048,576 covers names and ids together, and the sum does not depend on the longest name.
3. **The answer of one call is at most 8,388,608 bytes.** No rule in code says it for every method:

| Answer | Bound | How known |
|---|---|---|
| `EncryptedEmail/get`, several ids | 8,388,608 | SCR-061, 3.2; the handler of pull request 383 |
| `EncryptedEmail/get`, one id | about 1.4 million characters | only through the check at ingest; the store does not bound `pkesk` and `envelope` (the review of 383, *read, not run*) |
| `Thread/get` | about 4.5 million | *worked out* in card T19a1, point 8 |
| `Mailbox/get`, both `/changes`, `EncryptedEmail/query` | below that | card T19a1, point 8 |
| every `/set`, the key, device, alias, submission, push, quota and administration methods | **not verified** | a card that adds one has to state its bound |

Where the premise fails, the `500` of `serve.rs` is still there. It becomes a guard for a fault of ours and no request within the premise reaches it.

### What it costs

A request whose earlier entries are between 7,339,009 and 8,388,608 bytes now has its next call refused, and sends it again.

A call is refused before it runs, so no `/set` that committed is ever answered as refused.

### Not taken

| | What | Why not |
|---|---|---|
| B | The share grows by 1,048,576 + 1,024 | Every request to `/jmap` then takes more of the ceiling, and the longest body grows. See open point O-2 on its cost as stated before SCR-092 |
| C | Refuse a call after it ran, when its answer does not fit | A `/set` that has committed would be told that nothing was done |

## 3. The text: now and new

`spec/SPEC.md` is not edited. The files below were changed with the acceptance; "now" is the text as it was before.

**SCR-060, the header**, after `:8`: add "**Amended by SCR-143** (the bound on the answers of a request: 7,339,008)."

**SCR-060, decision 2, `:154-155`.**

- Now: "**When the answers so far in a request are above 8,388,608 bytes, counted as written, each later call is answered `requestTooLarge` and is not run** (*judgment*: SCR-061's number, used once more). The first call always runs, so a client that sends the refused calls again always gets on. Without it, 16 calls could be 128 MiB (*worked out*)."
- New: "**When the answers so far in a request are above 7,339,008 bytes, counted as written with their names, call ids and commas, each later call is answered `requestTooLarge` and is not run.** 7,339,008 is the share of an answer, 16,777,216, less the largest answer of one call (8,388,608), less the largest request (1,048,576, which holds the name and the call id of every call), less 1,024 for the refused entries and the two ends of the body (SCR-143). **This keeps the body within the share only while no answer of one call passes 8,388,608 bytes.** SCR-061, 3.2, says that for an `EncryptedEmail/get` with several ids; for every other method its card states the bound and tests it, and a call with one id rests on the limit of SCR-054. An answer above the share is still `500` `serverFail`, after its calls have run. The first call always runs, so a client that sends the refused calls again always gets on. Without it, 16 calls could be 128 MiB (*worked out*)."

**SCR-060, decision 2, `:162`** (SCR-092 leaves this row as it is).

- Now: "one answer of up to 16,777,216 at a time: up to 8,388,608, and then one more call of up to 8,388,608"
- New: "one answer of up to 16,777,216 bytes as written, at a time: up to 7,339,008 of entries, then one more call of up to 8,388,608, and the call ids and framing (SCR-143). **This counts the body as written, not the memory that writing it takes** (SCR-143, section 5)"

**SCR-060, decision 3, `:255`.**

- Now: "the answers before this call are above 8,388,608 bytes (decision 2)"
- New: "the answers before this call are above 7,339,008 bytes (decision 2)"

**SCR-060, "The text the spec gains", `:639`.**

- Now: "When the answers of a request are above 8,388,608 bytes, its later calls are not run and get `requestTooLarge`"
- New: "When the answers of a request are above 7,339,008 bytes, its later calls are not run and get `requestTooLarge`"

**SCR-060, test 6, `:683`.**

- Now: "answers on each side of 8,388,608 bytes, where the refused `/set` has changed nothing."
- New: "answers on each side of 7,339,008 bytes, where the refused `/set` has changed nothing."

**SCR-061** does not change. Its 8,388,608 (`:194`) is the bound of one call, and "one call never needs more than the half of the answer's share" stays true.

## 4. Merged tests that change (changed expectations)

Two merged test files hold the old number. No test is renamed, moved, deleted or skipped, and nothing else is allowed by this request.

| File and line | Old | New | Tests |
|---|---|---|---|
| `crates/inkfold-jmap/tests/door.rs:85`, `const MAX_ANSWERED` (card T18a2's file), and the doc comment at `:1079` | 8,388,608 | 7,339,008 | `no_call_runs_behind_too_many_bytes_of_answers` (`:1082`, boundary at `:1092-1094`), `the_answers_of_a_request_count_together` (`:1121`), `the_answers_of_administration_count_towards_the_bytes` (`:713`) |
| `crates/vault-core/src/http/tests/api.rs:536` and `:544` (card T18b2b) | 8,388,608 and 8,388,609 | 7,339,008 and 7,339,009 | `a_refused_set_behind_a_long_answer_has_changed_nothing` (`:521`) |

**Why this is not weaker.** The boundary tests keep their three points (one below, at, one above) and their single point on each side over HTTP, with every assertion, at the new number, which is stricter. The two tests that count together use halves of the constant: two halves with their framing still pass it after the second call (*worked out*: 7,339,063 against 7,339,008), so the same calls run and the same are refused. Not run for this request.

## 5. Memory: the share does not say what an answer takes

Accepting this request accepts sections 2 to 4 and 6. Of this section it accepts the finding, option 3 as the plan, and the owed measurement. It changes no share and no ceiling. Whether a higher ceiling is an option at all is the CTO's to rule: SCR-092, O-1, rules "Never raise the ceiling to fit it" for the hold of the values, and the same reasoning applies here.

### What the table counts

SCR-060, `:156-173`, as SCR-092 amends it, counts for one request: twice the body, 704 bytes for each item that a body of that length can have, and 16,777,216 for the answer. The last is the longest **written body**. It does not count what exists while it is written:

| Held during one `EncryptedEmail/get` | *Observed* in | Bytes at the largest answer (*worked out*) |
|---|---|---|
| the stored `pkesk` and `envelope`, until the answer is written | `read_emails` in the store; the handler moves them into the answer's type | up to about 6.3 million |
| the text of each byte value, built as a `String` of its own before it is copied into the answer | `text.rs`, `Serialize` of `text_form!`; `bytes.rs`, `base64url` | up to the length of the largest value as text |
| the answer as written, in a buffer that grows | `json.rs`, `write` | 8,388,608, and while it grows about 4.2 million more (the review of 383) |
| the copy of the answer into the response | `envelope.rs`, `Response::push` | 8,388,608 |
| the response, when it takes room for the next entry or for the end | `envelope.rs`, `append` takes exact room each time | up to the whole body once more |

### What was measured

*Measured* by the engineer of card T19a2, not rerun here: a Linux container on a development machine, a release build, one processor family, the highest of three runs, two C libraries. `delta` is the highest resident memory during the request less that before it, so it holds the request, the store, the answer and what the allocator keeps. "Taken" is what the ceiling takes for that body (*worked out*: 2 × length + `hold(length)` + 16,777,216).

| Shape | Request | Status | Taken | `delta`, glibc | `delta`, musl |
|---|---|---|---|---|---|
| one call, the most | 442 | 200 | 16,933,684 | 21,286,912 | 21,225,472 |
| two calls, short ids | 566 | 500 | 16,977,580 | 38,195,200 | 29,159,424 |
| two calls, the second with a long id | 1,047,568 | 500 | 65,009,696 | 43,483,136 | 33,632,256 |
| two calls, the first with a long id | 1,047,568 | 500 | 65,009,696 | 42,758,144 | 29,859,840 |

- With a short body an answer takes more than was taken for it: by 4.4 million for one call, by 21 million for two.
- With a long body it does not, because the hold for items (46 million) is taken and these requests have few items. A long body with many items and large answers: **not measured**.
- The two-call requests ran both calls and ended `500`. Under option A they run one. **The largest request that passes under option A** (entries just under 7,339,008, then an answer of 8,388,608): **not measured**. *Judgment*: not far below the two-call rows, since the work is nearly the same.
- Any other method, processor family or real vault process under load: **not measured**.

### Options

| | What | For | Against |
|---|---|---|---|
| 1 | Set the share to what is measured, and the ceiling with it | No code but constants; the bound of INV-5 becomes nearer to true | Fewer requests at once, see below. The measured shapes are not the shape that passes after option A |
| 2 | Hold less: (a) write a byte value straight into the answer, without the `String` (`inkfold-wire`); (b) the response keeps each answer's own buffer and sends them one after another, so that there is no copy at `push` and no growth at `append` (`envelope.rs`, `answer.rs`, `serve.rs`); (c) write each message's sealed bytes as they are read | The share may then be true without a smaller number of requests | A card of its own; (b) changes what `vault-core` sends from; (c) changes the store's answer and is not proposed. The saving is **not measured** |
| 3 | 2 (a) and (b), then measure, then 1 with the new figures | The table is corrected once, from the code that will run | Until then the table says less than is held |

**Requests at once** (*worked out*: ceiling 75,497,472 ÷ what one small request takes, 2 × 442 + `hold(442)` + share; one share for each account):

| Share | Requests at once |
|---|---|
| 16,777,216 (today) | 4 |
| 21,286,912 (measured, one call) | 3 |
| 29,159,424 (measured, two calls with short ids, musl, the shipped C library) | 2 |
| 38,195,200 (measured, two calls with short ids, glibc) | 1 |

And one account at its limits (4 bodies of 1,048,576 counted twice, one hold, one share) fits under the ceiling only with a share of at most 20,971,520. Each measured figure is above that, so option 1 with any of them needs a higher ceiling too, or a smaller hold. This adds figures that count the request twice in part, since `delta` holds the request and its values, so it is an upper estimate. Whether a higher ceiling fits B1.3 is **not worked out**.

**Recommended: 3.** *Judgment*, medium confidence. Option A first (card T18a4), then a card for 2 (a) and (b), then the measurement, then the figures. **Owed measurement:** the largest request that passes after option A, one call and two, with short and long ids, in both C libraries, before and after the copies are lowered, in the way of SCR-092: both musl targets that ship, each on a processor of its own kind; and once with four accounts answering at once in one vault process. **Owed before real mail and before T20d sets the ceiling.** What would change the recommendation: the measurement showing that the copies are not where the memory goes; then 1.

## 6. Tests that the card must carry

Card T18a4 in `plan/tasks/T18.md` has the table. In short: a first entry of 8,388,608 bytes and a second answer of as many (`500` today) get the first answered and the second refused, and the repeat of the second alone is answered; one byte under, at and over the new number; the longest body that the rule allows fits the share; a `/set` that ran is never answered as refused; the `500` for an answer above the share is still there; a written call id is not longer than it was sent.

## 7. Effects elsewhere

| Where | Effect |
|---|---|
| Card T19a2, J-6 (`plan/tasks/T19.md`) | Answered by this request for the bound. The measurement it asks for is section 5 |
| Card T19a2, test 7 (`plan/tasks/T19.md:161`) | "after the answers have passed 8,388,608 bytes" becomes 7,339,008. The test of pull request 383, `a_later_call_is_not_run_after_a_long_answer`, holds under both numbers: its first entry has about 7.0 million bytes (*worked out, not run*) |
| T18, point 8 of T18b2b (`plan/tasks/T18.md:757`) | "Nothing here makes one so long (O-5)" becomes "The door keeps every request below it (SCR-143), as long as no answer passes 8,388,608 bytes; it is a guard for a fault of ours" |
| T18, the door's rule as other parts state it (`plan/tasks/T18.md:483`, `:503`, `:770`) | 8,388,608 becomes 7,339,008 |
| SCR-092, `:318` | It lists "the 8,388,608 bytes after which later calls are refused" as unchanged by it. That stays true of SCR-092; the number is changed here |
| T18, O-5 | Answered for the bound; the memory stays open (section 5) |
| `crates/vault-core/src/http/ceiling.rs:9` | The comment "up to 8,388,608 bytes, and then one more call of up to as many" changes with the card |
| Client text, `docs/api/ui-endpoints.md:413` | New: "When the answers so far are above 7,339,008 bytes, later calls get `requestTooLarge` and do not run. Send them in a new request. A call that gets `requestTooLarge` as the first call of its request is itself too large: make it smaller." `:757` (one call) does not change |
| Client library | A refused call that was not first is sent again first; only a first call that is refused is made smaller |
| Card T20d3 | T18a4 stands under what it waits for (O-4) |

The test files of the open branches of pull requests 376, 380 and 382 were searched for the old number: they have only a bound on one `Thread/get` answer (`src/mail/list.rs:151`), which stays (*observed*, not run).

## Open points, ruled by the CTO on 2026-12-31

| # | Point | Ruled |
|---|---|---|
| O-1 | Where the number lives. The door sees neither the share (`MOST_ANSWER`, private to `vault-core`) nor the request's budget, which its caller sets | (a): `door.rs` writes `16_777_216 - 8_388_608 - MAX_SIZE_REQUEST - 1_024`, so it follows the request size by itself, and a test in `vault-core` with the longest body fails if the share is lowered |
| O-2 | The cost of option B was stated as "three accounts no longer fit the ceiling", a sum from before SCR-092. With B a small request takes about 18 million and 4 still run at once | Keep A |
| O-3 | No rule bounds the answer of every method (premise 3) | (a): each method card states the bound of its answer and has a test of its largest answer |
| O-4 | Does pull request 383 wait for card T18a4 to merge, or only for this request to be accepted (its J-6)? | Accepted is enough for pull request 383, **on the condition that card T18a4 is merged before T20d3**: until something listens, no network request reaches the `500`. T20d3's card names T18a4 |
| O-5 | The store does not bound `pkesk` and `envelope` | As ruled: card T16b6 (written on branch `529-cards-t25c4`), and before any second writer of the table `email` |

## Owed elsewhere

- `Mailbox/get` with `ids: null` reads every row and is bounded only while at most 256 mailboxes exist; a card of its own states and tests that bound (the CTO writes it).

## 8. Row for `docs/company/decisions.md`

| 2026-12-31 | SCR-143 accepted: once the entries of a request are above 7,339,008 bytes (was 8,388,608), its later calls are not run and get `requestTooLarge`, so that one more full answer, the call ids and the framing fit the answer's share of 16,777,216. No share, error name or member changes. | CTO, under the CEO's delegation | Two full answers in one request gave `500` after both calls had run. | A larger share (more memory for every request); refusing a call after it ran. | Holds only while no answer of one call passes 8,388,608 bytes; no rule in code says that for every method. The share counts the written body, not the memory: measured above it. Protected part (B5.6, the error model). |

## Not checked

Nothing was built or run. The figures of section 5 are those of `plan/status/T19a2.md`; their program was not read. The answers of the methods marked "not verified". Whether `hyper` or TLS holds a further copy of the body while it is sent.
