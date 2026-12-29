# SCR-043: The EVP sending rules

- Status: Draft, not proposed
- Date: 2026-12-28
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, the list "Semantics"
- Protected parts touched: EVP semantics (B0.9)
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule). No byte on the wire
  changes and nothing here is cryptographic
- Sources: the draft of card T15, open points OP-7, OP-8 and OP-11; findings AF-11 and VB-20; ADR-019 (proposed),
  point 7; the independent check of SCR-036 of 2026-12-28; the code of card T15a (branch `44-t15a-evp-sending`);
  SCR-038 (a draft on branch `43-scr-account-db`)

## Summary

B5.3 leaves open when the waiting time between attempts starts again, how long a refused record waits, how long
`retry_after_s` may be, and when a silent link counts as dead. These were decisions 9 to 12 of SCR-036. They are
moved here unchanged and keep their numbers. The bytes of the frames stay in SCR-036.

**This request is not proposed yet.** The check of SCR-036 found that decision 9 and decision 4 of that request
together can stop all mail. The findings stand under "Found by the check", without a cure. A measurement is running
on pull request 22, and the text is written again after it.

*Judgment* marks an opinion of the author or of the check.

## What B5.3 fixes today

> - at-least-once delivery;
> - the vault deduplicates on `(delivery_id, account)` for 30 days;
> - no ordering guarantee;
> - at most 4 frames in flight;
> - backoff from 5 s, doubling to 10 minutes;
> - during a migration the vault withholds `Ack`, so the edge keeps the mail.

## What is missing

| Missing | Decision |
|---|---|
| When the backoff starts again at 5 s | 9 |
| Whether the backoff applies to a refused record, and how it combines with `retry_after_s` | 10 |
| How long `retry_after_s` may be, and what the edge does with a `code` | 11 |
| When a silent link counts as dead | 12 |

## The decisions, as they stood in SCR-036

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

## Found by the check

The check read the code of card T15a and traced the rules by hand. It did not run them.

### On decision 9: one bad record is sent first on every link

- When the link is lost, each record in flight waits again and may go as soon as the link is up. Its own backoff
  takes no step.
- The oldest record that may go is sent first.
- The link's backoff starts again at 5 s after every `Welcome`.

So take one record whose frame makes the vault close the link. It is sent first on each new link, every 5 s, for ever.
The vault reads it first and closes, so no mail behind it is delivered.

### On decision 9 against decision 4 of SCR-036

Decision 4 closes the connection on every broken frame. Decision 9 says of a link that breaks after each `Welcome`:
"That is a small load". The two do not fit together. Each new link starts up to four records again. At B5.3's limit
of 72 MiB that is up to 288 MiB begun every 5 s. A network fault that breaks each link soon after `Welcome` gives
the same load.

### On decision 10: what a restart does

The text says that a restart of the edge's process "may" reset the steps of a record. An engineer has to guess. The
code of T15a does reset them, because its table starts empty.

The cost is also larger than the text says. B3.3: "**Vault disk full:** ingest sends `Nack` and the edge keeps the
mail." Then every record is refused, and each is sent whole to learn it. In the steady state the edge sends every
record it holds in its table again every 600 s, unless `retry_after_s` is longer. No code tells "this record" from
"the whole vault".

### On decision 11: "14 days"

The cost is more than one record that waits 136 years. B5.3 says: "8 GB by default, configurable (E-8), or 14 days.
Beyond either, reply `452 4.3.1`." If the 14 days are the age of the oldest record, one wrong `Nack` makes the
edge refuse all mail after 14 days. That reading is *judgment*: the spec does not say what the 14 days count.

### On decision 12 and SCR-038

SCR-038 leaves some cases without an answer from the vault, and says of a failed commit: "The next delivery finds
the id or stores the mail." Here, nothing starts a next delivery while the link stands: no timer ends the wait for
an `Ack`. Four such records stop everybody's mail until the link breaks. Neither text is wrong alone. The two must
be settled together, before a running link is built (T15d) and before the vault's side of delivery (T17).

## Text for B5.3 as it stood, not proposed

In "Semantics", in place of "backoff from 5 s, doubling to 10 minutes":

> - backoff from 5 s, doubling to 10 minutes, for the link: the side that opens the connection waits this long
>   after each failed attempt. A link that is lost counts as a failed attempt. The wait starts again at 5 s
>   after `Welcome`, and not before;
> - after a `Nack` the record waits for `retry_after_s` or for its own backoff, whichever is longer. Its own
>   backoff has the same steps, one for each `Nack` of that record. A lost link does not reset it; a restart of
>   the edge's process may. Other records do not wait for it;
> - until a table of codes exists, the edge treats every `code` as "try later". A `Nack` never lets the edge
>   delete a record;

The other five sentences of "Semantics" are not changed by this request. SCR-038 rewrites one of them, "the vault
deduplicates on `(delivery_id, account)` for 30 days", and adds one on what a repeat is answered with. Whoever
applies both requests joins the texts.

## Effects elsewhere

- **T15a** is being built on decisions 9 and 10. The check's *judgment*: it should not merge before the finding on
  decision 9 is answered.
- **T17** needs a table of codes before the vault sends a `Nack` (decision 11).
- **SCR-004** (not written) owes the codes, the bound, and the times for `Ping`.
- The decisions log and card T15 say that decisions 9 and 10 are recorded in SCR-036. They are now here.

## Not checked

- Nothing was run. The findings rest on reading the code and on traces by hand.
- The size of the edge's table, which sets the load on a full disk, is not decided (T15, OP-12).
