# SCR-043: The EVP sending rules

- Status: Draft
- Date: 2026-12-28
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, the list "Semantics"
- Protected parts touched: EVP semantics (B0.9)
- Human review needed: none beyond the CTO, who accepts it after an independent check (`CLAUDE.md`, the SCR rule).
  No byte on the wire changes and nothing here is cryptographic
- Sources: card T15, OP-7, OP-8, OP-11 and OP-12, and its rulings for T15a; the code of T15a (branch
  `44-t15a-evp-sending`, commit a5da007); the review of pull request 22, "Poison record"; the check of SCR-036;
  decisions 9 to 12 of the first draft of SCR-036; SCR-038 and SCR-042 (drafts); findings AF-11 and VB-20

*Measured* means shown by a simulation that drives the real `Window` and `Backoff` of T15a. *Judgment* is the author's
opinion. A **bad record** is one that makes the vault close the link.

## Summary

Today one bad record is sent 720 times an hour for ever, and with a vault that works in order no mail behind it is
delivered. This request adds one rule: **when a link is lost, the record that was sent first of those without an
answer waits one step of its own backoff and goes behind all others.** With it a bad record is sent 6 times an hour
in the steady state, and in every run with up to 20 bad records no good record older than an hour was left (*measured*).

The link's own backoff stays as the CTO ruled: it starts again at 5 s after `Welcome`. The fault was thought to lie
there too. The measurement says otherwise: every rule that restarts it later stops or delays good mail.

## The fault

*Measured* by the reviewer over one simulated day: 12 good records and one bad one, then 4 more good ones after an
hour. The numbers were reproduced exactly with the reviewer's own program.

| Vault | Place of the bad record | Its sends per hour | Good bodies started and thrown away | Good records acknowledged |
|---|---|---|---|---|
| in order | 0 (oldest) | 720 | 51,840 | 0 of 16 |
| in order | 2 | 720 | 51,840 | 2 of 16 |
| in order | 6 | 720 | 51,840 | 6 of 16 |
| in order | 12 (newest) | 720 | 49,680 | 12 of 16 |
| answers the good ones first | 0, 2, 6, 12 | 720 | 0 | 16 of 16 |

Three rules of card T15 cause it together:

1. A record in flight at a lost link goes back without a step of its own backoff.
2. The oldest record goes first, so the bad one leads every link.
3. The link's wait starts again at 5 s at every `Welcome`.

One change to 1 and 2 is enough. Rule 3 is what lets the good mail pass while the bad record waits.

### Why the edge cannot simply blame the bad record

Up to four records are in flight when the link is lost, and nothing says which one closed it. The check of SCR-036
traced four rules by hand and found that each stops mail or leaves records stuck. The measurement agrees and shows why:

- *The link and the record step together* (5 s and 5 s, 10 s and 10 s). When the link is back, the bad record may go
  too, and it is first again.
- *All four step together.* Then the three good ones fall due with the bad one each time, and fly with it for ever.

What separates them is order. A vault that works in order has answered everything before the bad record. A
vault that answers the good ones first leaves only the bad one. In both, **the first record without an answer is the
bad one**. A vault that closes at once, with good frames still in work, can put the blame on a good record. That
record waits 5 s, and it is no longer in front of the bad one next time.

## The candidates

All waits have the steps of B5.3: 5 s, doubling, at most 600 s.

| Name | Rule |
|---|---|
| today | T15a as built |
| R1 | Every record in flight at a loss takes a step of its own backoff |
| R2 | The link's wait starts again only after an `Ack` on that link |
| R3 60 s, 600 s | The link's wait starts again only after the link was up for that long |
| R2 or R3 | Either of the two is enough |
| R4 | As R1, only for the first record sent on the link, and only if it has no answer |
| R4b | As R1, only for the first record sent of those without an answer |
| R5 | The record with the fewest failures goes first, then the oldest |
| due | The record that has been allowed to go for longest goes first |
| last | A record that took a step at a loss goes behind all others; otherwise the oldest first |
| probe | One record in flight until the first answer on a link, then four |
| one at a time | After a loss the records that were in flight go one at a time. One that is lost alone takes a step and goes last. (The check's fifth rule, which it did not trace) |

### The simulation

It is driven by events, reads no clock and sends no byte. Each run has these parameters:

- *Vault.* **O** (in order): handles frames in order and closes at the bad one. **A** (answers first): answers every
  good frame it was sent, then closes. **C** (closes at once): closes when the bad frame has arrived; good frames still
  in work get no answer. The first two are the reviewer's.
- *Times.* Connect, transfer of a frame, work on a frame, in seconds: 0, 0, 0; 1, 0, 0; 1, 0.2, 0.5; 1, 5, 0.5.
  Frames travel one after another. The tables give the worst of the four, except where a time is named.
- *Mail.* The reviewer's records, and one good record a minute for 24 h: 1,455 good ones. Table capacity 64.
- With all candidates off, it gives the reviewer's 720 sends an hour, 17,280 links and 0, 2, 6 and 12 of 16. Its counts of
  deliveries started and thrown away differ from the reviewer's by at most 3 in a day, and so does the largest number on one link (4
  and not 6 at place 2), because it orders events of the same instant in another way. The reviewer's own program reproduced exactly.

### Bad records (*measured*)

"Left" is the number of good records that still wait after 24 h although they were offered more than 1 h before the
end. It must be 0. Each cell gives the vaults O / A / C.

| Rule | Left: one bad record, at place 0, 2, 6 or 12 | Left: it comes after 30 min on an up link | Left: two bad records | Left: twenty | Sends per hour of the bad record, last hour | Good bodies thrown away, last hour |
|---|---|---|---|---|---|---|
| today | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 720 / 720 / 720 | 2160 / 0 / 2160 |
| R1 | 3 / 0 / 3 | 1 / 0 / 1 | 4 / 0 / 6 | 0 / 0 / 0 | 6 / 6 / 6 | 18 / 0 / 18 |
| R2 | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 6 / 218 / 6 | 18 / 0 / 18 |
| R3 60 s | 1395 / 962 / 1395 | 1354 / 942 / 1354 | 1395 / 1105 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R3 600 s | 1395 / 962 / 1395 | 1354 / 942 / 1354 | 1395 / 1105 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R2 or R3 60 s | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 6 / 218 / 6 | 18 / 0 / 18 |
| R4 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 12 / 12 / 12 | 2 / 0 / 2 |
| R4b | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R5 | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 720 / 720 / 720 | 2160 / 0 / 2160 |
| R1+R2 | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 0 / 18 |
| R1+R3 60 s | 1395 / 962 / 1395 | 1354 / 942 / 1354 | 1395 / 1105 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R1+R5 | 3 / 0 / 3 | 1 / 0 / 1 | 6 / 0 / 6 | 0 / 0 / 1 | 6 / 6 / 6 | 18 / 0 / 18 |
| R1+R2+R5 | 3 / 0 / 3 | 1 / 0 / 1 | 6 / 0 / 6 | 0 / 0 / 2 | 6 / 6 / 6 | 18 / 0 / 18 |
| R4b+R2 | 1395 / 0 / 1395 | 1354 / 0 / 1354 | 1395 / 0 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 0 / 18 |
| R4b+R3 60 s | 1395 / 962 / 1395 | 1354 / 942 / 1354 | 1395 / 1105 / 1395 | 1395 / 1395 / 1395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R4b+R5 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 0 / 0 / 0 |
| R4b+due | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| **R4b+last** | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+R2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 195 / 0 / 1220 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+R3 60 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 432 | 1089 / 1092 / 1311 | 6 / 6 / 6 | 12 / 12 / 18 |
| R4b+last+R3 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 432 | 1114 / 1092 / 1311 | 6 / 6 / 6 | 15 / 12 / 18 |
| R4b+last+(R2 or R3 60 s) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 195 / 0 / 1220 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+probe | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one at a time | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 0 / 0 / 0 |

The same runs with one and with two bad records: how long good mail waits, and what is started. With a record every
minute, the longest wait stands for the time until the last good record. "–" means that good records were left.

| Rule | One bad record: good ones acknowledged, of 1,455 | One: longest wait, s | One: deliveries started, last hour (60 are the good mail) | Two: longest wait, s | Twenty: longest wait, s |
|---|---|---|---|---|---|
| today | 0 / 1455 / 0 | – / 101 / – | 2880 / 780 / 2880 | – / 154 / – | – / – / – |
| R1 | 1452 / 1455 / 1452 | – / 89.5 / – | 84 / 66 / 84 | – / 111 / – | 369.5 / 369.5 / 369.5 |
| R2 | 0 / 1455 / 0 | – / 101 / – | 24 / 278 / 24 | – / 154 / – | – / – / – |
| R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R3 600 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R2 or R3 60 s | 0 / 1455 / 0 | – / 101 / – | 24 / 278 / 24 | – / 154 / – | – / – / – |
| R4 | 1455 / 1455 / 1455 | 127.5 / 96 / 320 | 73 / 72 / 73 | 182.5 / 132.5 / 340 | 1810.5 / 1755.5 / 1810.5 |
| R4b | 1455 / 1455 / 1455 | 105.5 / 89.5 / 170 | 67 / 66 / 67 | 160.5 / 127.5 / 343 | 1799.5 / 1755.5 / 1799.5 |
| R5 | 0 / 1455 / 0 | – / 101 / – | 2880 / 780 / 2880 | – / 154 / – | – / – / – |
| R1+R2 | 0 / 1455 / 0 | – / 89.5 / – | 24 / 66 / 24 | – / 111 / – | – / – / – |
| R1+R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R1+R5 | 1452 / 1455 / 1452 | – / 78 / – | 84 / 66 / 84 | – / 111 / – | 257.4 / 116.5 / – |
| R1+R2+R5 | 1452 / 1455 / 1452 | – / 78 / – | 84 / 66 / 84 | – / 111 / – | 246.5 / 246.5 / – |
| R4b+R2 | 0 / 1455 / 0 | – / 89.5 / – | 24 / 66 / 24 | – / 127.5 / – | – / – / – |
| R4b+R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R4b+R5 | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 66 / 66 / 66 | 83.5 / 89.5 / 251 | 281.5 / 298 / 922.2 |
| R4b+due | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 203 | 292.4 / 311.9 / 1421.8 |
| **R4b+last** | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 197 | 292.4 / 311.9 / 1226.7 |
| R4b+last+R2 | 1455 / 1455 / 1455 | 108.6 / 73 / 1250 | 67 / 66 / 67 | 282.2 / 89.5 / 3082.9 | – / 9016.9 / – |
| R4b+last+R3 60 s | 1436 / 1439 / 1413 | 1235.4 / 1145.4 / 3184.9 | 79 / 78 / 105 | 1869.4 / 1749.1 / – | – / – / – |
| R4b+last+R3 600 s | 1436 / 1439 / 1413 | 1267.4 / 1145.4 / 3184.9 | 79 / 78 / 105 | 1928.4 / 1749.4 / – | – / – / – |
| R4b+last+(R2 or R3 60 s) | 1455 / 1455 / 1455 | 108.6 / 73 / 1250 | 67 / 66 / 67 | 282.2 / 89.5 / 3082.9 | – / 9016.9 / – |
| R4b+last+probe | 1455 / 1455 / 1455 | 73.5 / 74 / 73.5 | 67 / 66 / 67 | 84.5 / 90 / 84.5 | 293.9 / 293.9 / 392.7 |
| one at a time | 1455 / 1455 / 1455 | 85 / 85 / 85 | 66 / 66 / 66 | 108.5 / 108.5 / 108.5 | 336.5 / 336.5 / 336.5 |

- With 0 and 1 s, and also with 4 and 6 s to connect, each rule passes or fails in the same way. No verdict in the first
  column hangs on two waits of 5 s that end together.
- R1 looks good in the rate, and leaves up to 6 good records stuck for ever. That is the "three records" of the check.
- R4 passes, but the bad record is sent twice as often: when a good record went first and was answered, R4 blames
  nobody, so the bad one gets another try without a step.
- R5 alone changes nothing, because a lost link counts as no failure.
- Each rule with R2 or R3 is worse than the same rule without. A bad record is then alone on its link, no `Ack`
  comes, and the link's wait grows for all mail.

**Little mail** (one bad record, a good one every 47 minutes, 10 days; connect 1 s): the longest wait of a good record is
6.7 s with R4b+last. With R4b+last+R2 it is 831 s, 230 s and 6,324 s for the vaults O, A and C.

### No bad record (*measured*)

Connect 1 s, work 0.5 s. In the first four columns the link breaks 30 s after each `Welcome`.

| Rule | 200 records of 5 s each: the last is acknowledged, s | 60 records of 1 s behind one of 40 s, which can never pass: s | One record a minute: longest wait, s | One every 10 min: longest wait, s | Quiet link lost once a day, then a record: wait, s | Three days without a vault: last of 104 records, s after its return | A full account (20 records) and a link that breaks every 30 s: longest wait of others, s | Silent for an hour, timer 60 s: backlog gone, s after | Every link breaks after 1 s: deliveries started per hour, capacity 32 / 1,024 |
|---|---|---|---|---|---|---|---|---|---|
| today | 1430.5 | 0 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.2 | 2056 / 2056 |
| R1 | 1430.5 | 57 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 192 / 2056 |
| R2 | 1430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 60.2 | 24 / 24 |
| R3 600 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 136.2 | 24 / 24 |
| R2 or R3 60 s | 1430.5 | 0 of 60 | 11.6 | 307.6 | 6.7 | 526.2 | 21.6 | 60.2 | 24 / 24 |
| R4 | 1430.5 | 60 by 296.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 191 / 2056 |
| R4b | 1430.5 | 60 by 224.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 191 / 2056 |
| R5 | 1430.5 | 0 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.2 | 2056 / 2056 |
| R1+R2 | 1430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R1+R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 624.7 | 24 / 24 |
| R1+R5 | 1446.5 | 57 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2056 |
| R1+R2+R5 | 1446.5 | 57 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 11.6 | 137.7 | 24 / 24 |
| R4b+R2 | 1430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R4b+R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 624.7 | 24 / 24 |
| R4b+R5 | 1430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2056 |
| R4b+due | 1430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2056 |
| **R4b+last** | 1430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2056 |
| R4b+last+R2 | 1430.5 | 60 by 152.5 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R4b+last+R3 60 s | 90 of 200 | 60 by 202.5 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 60.7 | 24 / 24 |
| R4b+last+R3 600 s | 90 of 200 | 60 by 202.5 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 136.2 | 24 / 24 |
| R4b+last+(R2 or R3 60 s) | 1430.5 | 60 by 152.5 | 11.6 | 307.6 | 6.7 | 526.2 | 21.6 | 60.7 | 24 / 24 |
| R4b+last+probe | 1431 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.4 | 11.8 | 60.9 | 192 / 514 |
| one at a time | 1432.5 | 60 by 152.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 71 | 192 / 514 |

- *Honest flapping link.* R4b+last costs nothing for ordinary mail: 1,430.5 s against 1,430.5 s for 200 records of 5 s,
  and 120.7 s against 120.7 s for 200 records of 0.2 s.
- *One long record on a flapping link pays.* 25 s of transfer on links of 30 s, among 199 records of 2 s: acknowledged
  after 638.5 s, today 282.5 s. With 20 s: 423.5 s against 277.5 s. With one other record a minute: 39.5 s
  against 38.5 s.
- *A record that is too long for the link* stops all mail today, as a bad record does. With R4b+last the other 60 pass.
- *The outage.* 474.7 s of the 526.2 s are the wait for the next attempt, for every rule. B5.3's 10 minutes set that.
- *A full account.* On a steady link all 1,430 others are delivered under every rule, with a longest wait of 11.6 s (probe:
  11.8 s).
- *A silent link without a timer:* no rule helps. 10 of 1,430 records are delivered and the rest wait for ever.

### Between the rules that pass

R4, R4b, R4b+R5, R4b+due, R4b+last, R4b+last+probe and "one at a time" leave nothing. These runs separate them (*measured*):

| Rule | 150 bad records in a table of 256: left, O / C | The vault needs 30 s to come back after each close: left; longest wait, s | One `Ack` withheld for 6 h, one lost link: longest wait of the others, s | 3,000 random runs: runs with a good record left or later than 1 h; longest wait, s; good bodies thrown away |
|---|---|---|---|---|
| today | 1,380 / 1,380 | 1,395; – | 1.6 | 2,516; –; 35,209,516 |
| R1 | 1 / 1 | 1; 195.1 | 1.6 | 83; –; 27,622 |
| R4 | 1,380 / 1,380 | 0; 233.5 | 1.6 | 0; 145.9; 56,256 |
| R4b | 1,380 / 1,380 | 0; 233.5 | 1.6 | 0; 145.9; 17,851 |
| R4b+R5 | 0 / 34 | 5; 9,907.0 | 1.6 | 0; 499.0; 14,600 |
| R4b+due | 0 / 581 | 0; 272.7 | 1.6 | 0; 116.1; 14,452 |
| **R4b+last** | 0 / 912 | 0; 388.7 | 1.6 | 0; 94.5; 17,574 |
| R4b+last+probe | 0 / 0 | 0; 215.1 | **20,940.6** | 0; 75.7; 6,499 |
| one at a time | 0 / 0 | 0; 81.8 | **20,940.6** | 0; 82.2; 3,782 |

The random runs last 24 h each: 1 to 6 bad records and 200 good ones at random times, connect and transfer 0 to 8 s, work 0
to 3 s, any of the three vaults; in half of them the link also breaks every 45 to 600 s.

- "Probe" and "one at a time" waste least, and they are refused for one reason: a single `Ack` that the vault
  withholds stops everybody's mail, for 5.8 h in the run. B5.3 lets the vault withhold it.
- R4b+R5 fails when the vault is slow to come back.
- R4b+due and R4b+last differ little. "Last" needs no time in `offer` and no second time in each record (*judgment*).
- R4b alone is the smallest change. "Last" is worth one line more: with 150 bad records R4b delivers nothing,
  and after a silent hour with a 60 s timer the backlog is gone after 60.7 s and not after 624.7 s.

## Recommendation

**R4b+last, and the link's wait as ruled.** *Judgment* on these measurements, high confidence for the record's rule. What would
change it: a vault that often closes with good frames in work, or a real count of bad records above about a hundred.

| *Measured* | Today | Recommended |
|---|---|---|
| Sends of one bad record per hour, last hour; worst hour | 720; 720 | 6; 12 (vault C: 18) |
| Good records delivered in 24 h, one bad record, vault O or C | 0 of 1,455 | 1,455 of 1,455 |
| The same, vault A | 1,455 of 1,455 | 1,455 of 1,455 |
| Longest wait of a good record, one bad record | without end | 73 s |
| Good bodies thrown away in the last hour, one bad record | 2,160 | at most 1 |
| Links per hour, one bad record | 720 | 6 |
| Two bad records: good ones left; longest wait | 1,395; without end | 0; 197 s |
| Flapping link, 200 good records of 5 s | 1,430.5 s | 1,430.5 s |
| Three-day outage, last record after the return | 526.2 s | 526.2 s |

The bound for one bad record in the steady state: one send every 600 s, and at most three other deliveries lost with it
(worked out from the rule). At B5.3's 72 MiB that is up to 288 MiB begun every 600 s, in place of every 5 s.

## Changes

The list "Semantics" is protected. Change 1 replaces one sentence. Change 2 adds two that bind the vault. They may instead go
into SCR-004 and card T17 as the duties below; change 1 works without them.

### Change 1: B5.3, "Semantics", the backoff

This change is the cure and can be accepted alone.

- **Now:** "backoff from 5 s, doubling to 10 minutes;"
- **Proposed**, in its place. The numbers in brackets are for this request and are not part of the text:

> - (1) backoff from 5 s, doubling to 10 minutes, for the link: the side that opens the connection waits this long after
>   each failed attempt. A link that is lost counts as a failed attempt. The wait starts again at 5 s after
>   `Welcome`, and not before;
> - (2) a record leaves the edge's table only on its `Ack`. A lost link or a `Nack` never removes it;
> - (3) when a link is lost, every record in flight waits again. The one that was sent first of them waits one step of
>   its own backoff, counted from the loss, and goes behind all other records. The others keep their place and may go
>   as soon as a link is up;
> - (4) of the records that may go, the edge sends the one that is first in its table. A new record goes to the end;
> - (5) after a `Nack` the record waits for `retry_after_s` or for one step of its own backoff, whichever is longer. It
>   keeps its place. Other records do not wait for it;
> - (6) a record's own backoff has the steps 5 s, doubling to 10 minutes: one step for each `Nack` of it and one for each
>   loss under (3). `Welcome` does not reset it. A restart of the edge's process does;
> - (7) until a table of codes exists, the edge treats every `code` as "try later".

- **Why.** (3) is the cure. (1), (5) and (7) are decisions 9, 10 and 11 of the first draft of SCR-036. (2) states
  "at-least-once delivery" as a rule for the edge. (4) says what T15a does. (6) replaces "may" by "does", as the check asked.
- **Invariants and tests.** No invariant changes. "No ordering guarantee" already allows (3) and (4).
  Each sentence is one test. The new ones: with four in flight and a lost link, records 2 to 4 go at once on the next link,
  and record 1 goes 5 s after the loss and after all others; the same after `Ack` of record 1, when record 2 takes
  the step. The simulated link gains a bad record, with the vaults O, A and C, and the check that every other record is delivered.

### Change 2: B5.3, "Semantics", the vault's answers

- **Now:** "during a migration the vault withholds `Ack`, so the edge keeps the mail."
- **Proposed:** the sentence stays, and these follow it:

> - (8) in every other case the vault answers each `Deliver` with `Ack` or `Nack`, or closes the link;
> - (9) when a migration ends, the vault closes the link once, so that the edge sends again what had no answer.

- **Why.** No timer ends the wait for an `Ack` (T15, OP-8). Four records without an answer stop all mail while the link
  stands. *Measured*: after a migration of 6 h and one close, the backlog of 360 records, one a minute, is gone
  186.2 s later, under the recommended rule and under today's.
- **Tests:** T17's: every refusal of the store gives a `Nack` or a closed link; the end of a migration closes it.

## Rulings of card T15

- **OP-11, ruling 1** (the link's wait starts again after `Welcome`): **kept**, as sentence (1). This request was
  asked to replace it. The measurement does not support that:
  - alone, neither R2 nor R3 lets mail pass with vault O or C;
  - added to the recommended rule, R2 leaves 195 (O) and 1,220 (C) good records waiting with twenty bad ones, and R3 at 60 s
    leaves 432 with two (C);
  - after a loss on a quiet link the next mail waits 601.7 s with R2, and 6.7 s as ruled.

  Its stated cost, "a small load", is wrong and is corrected under "Costs".
- **OP-11, ruling 2** (after a `Nack`, the larger of the two waits): **kept**, as sentence (5).
- **Replaced** in the card, T15a, deliverable 1: "Every record in flight waits again, and may go as soon as the link is
  up", and "The oldest offered record that may go". Deliverable 3: "one step for each `Nack` of that record" gains the loss.

## Code changes in `crates/inkfold-evp/src/sending.rs`

A trial version was written outside the repository. In 2,000 random runs of 500 steps it never differed from the rule
that was measured (*measured*).

| Where | Change |
|---|---|
| `State::InFlight` | Carries a `u64`: its place in the order of the sends |
| `Window` | A new field `sends: u64`, and `new` sets it to 0. The comment on `records` says that a record may go to the end |
| `send` | Writes `sends` into the state and adds one. The search stays: the first record that may go |
| `link_down` | Takes `now`. Every record in flight waits from time zero, as today. The one with the lowest number then calls `refusals.failed()`, waits from `now` plus that wait, and moves to the end: `remove`, then `push`, which needs no new memory |
| `link_up` | If the link is up already, calls `link_down` with the last time first. This removes the stall that the review found: four in flight and a second `Welcome` |
| `next_send`, `in_flight`, `may_send` | Only the pattern `InFlight(_)` |
| `ack`, `nack`, `offer`, `Backoff` | No change |

Of the 24 tests of T15a, 19 pass unchanged but for the new argument of `link_down`. Five state the old rule and must be
rewritten (*measured*). None may be deleted:

- `every_accepted_record_is_stored_exactly_once`: its model of a lost link. With the model changed to sentence (3)
  it passes 20,000 random cases, so delivery stays at-least-once and the vault stores each record once;
- `a_lost_link_frees_the_places_and_the_records_go_again_at_once`;
- `a_link_that_is_reported_up_twice_keeps_what_is_in_flight`;
- `an_answer_for_a_record_that_is_not_in_flight_changes_nothing`: its second send is now 5 s later;
- `a_lost_link_keeps_the_steps_and_the_wait_of_a_refused_record`.

## Duties

**The vault (T17):**

1. Answer every `Deliver`, or close: sentence (8). SCR-038 has nine cases with "no answer" while the link stands, "over the
   quota" among them. Four such records stop everybody's mail. Each needs a `Nack` or a close before T17b.
2. Answer a record that it can name but not take with `Nack`, and do not close. *Measured*, today's rules and a `Nack` with
   `retry_after_s` 0: 6 sends an hour, no lost link, nothing thrown away, all 1,455 good records delivered. Closing is
   for a frame whose ids cannot be read.
3. Answer the good frames it has finished before it closes. The rule holds without this. It saves blame on good
   records: 20 bad ones give a longest wait of 312 s with vault A and 1,227 s with vault C.
4. Close the link when a migration ends: sentence (9).
5. Recognise a repeat and answer `Ack`. A record that was stored and whose `Ack` was lost comes again.

**The caller on the edge (T15d):**

1. Call `Backoff::succeeded` and `Window::link_up` after `Welcome`; at a loss, `Window::link_down(now)` and `Backoff::failed`.
2. Report a loss before the next `link_up`. If it does not, `link_up` now treats the old link as lost.
3. Drop a silent link with a timer, and call `link_down` then. `Window` has no timer of its own, and without one a silent
   link stops all mail for ever (*measured*). *Measured* for a silent hour, a timer that ends when no byte has arrived for
   30, 60 or 120 s: the backlog is gone 162.7, 60.7 and 84.7 s after the vault is back, and 391, 216 and 114
   deliveries are started in vain. No number is proposed for B5.3 here: SCR-004 sets it, with the interval of `Ping`.
   It must allow for a long body, during which the vault has nothing to say, and a missing `Ack` alone must never end the link.
4. Drop the taken records of a connection when it ends (SCR-042). An `Ack` without a matching record gives `NotInFlight`: ignore it, delete nothing.
5. Tell the operator about a record that fails again and again. See open question 1.

## Costs

- **A fault that breaks every link soon after `Welcome` is not cured.** The edge still tries every 5 s: 514 links an hour
  in the run. The deliveries started fall from 2,056 to 192 an hour with a table of 32, and stay at 2,056 with a table of
  1,024 while it is full of records that have not failed yet. R2 or R3 would give 24, at the price shown above. A small table bounds this (OP-12).
- A good record can take the blame. It waits 5 s, longer if it happens again. The longest wait in the random runs was 94.5 s.
- A long record on a flapping link arrives later: 638.5 s against 282.5 s in the worst run.
- With 20 bad records about 1,300 to 1,600 good bodies a day are thrown away (vaults C and O), against about 340 for R4b+due and R4b alone at 674.
- There is a limit. Each bad record costs 6 links an hour, and the edge makes at most 720. With 150 bad records and
  vault O all mail passes with a longest wait of 944 s; with vault C 912 of 1,430 good records were still waiting. There each bad record went up to
  13.8 times an hour and not 6: only the first of the four in flight takes a step.
- A bad record keeps its place in the table. As many bad records as the table has places stop all mail (OP-12).

## Found by the check of SCR-036, and where it stands

The first draft of SCR-036 had these rules as decisions 9 to 12. The check read the code and traced by hand.

| Finding | Now |
|---|---|
| Decision 9: one bad record is sent first on every link, for ever. No mail behind it is delivered | Cured by sentences (3) and (4) |
| Decision 9 against decision 4 (every broken frame closes the link): each new link starts up to four records again, up to 288 MiB every 5 s. A network fault that breaks each link soon after `Welcome` gives the same load | The first is cured. The second is not: see "Costs" |
| Decision 10: a restart of the edge's process "may" reset a record's steps, so an engineer has to guess | Sentence (6): it does |
| Decision 10: with a full vault disk every record is refused, and each is sent whole again every 600 s unless `retry_after_s` is longer. No code tells "this record" from "the whole vault" | Open. SCR-004 owes the codes. Until then the vault's brake is a long `retry_after_s` |
| Decision 11: `retry_after_s` has no bound: 136 years at most. If the "14 days" of B5.3 count the age of the oldest record, one wrong `Nack` makes the edge refuse all mail after 14 days. The spec does not say what they count | Open. SCR-004 |
| Decision 12 and SCR-038: "The next delivery finds the id or stores the mail", but nothing starts a next delivery while the link stands. To be settled before T15d and T17 | Sentences (8) and (9), and duty 3 of the caller. The times stay open for SCR-004 |

## What this does not change

"At-least-once delivery", "no ordering guarantee", "at most 4 frames in flight" and the 5 s and 10 minutes stay as written.
So does the vault's removal of repeats, which SCR-038 rewrites. Whoever applies both joins the texts.

## Effects elsewhere

- **SCR-036's branch** (`41-scr-evp-frames`) holds a stub under this file name. This file replaces it; keep this one.
- **T15a** changes as above before it merges, or in a change of its own before T15d (the CTO decides).
- **Card T15**: deliverables 1 and 3, and the note "`link_up` on a link that is already up changes nothing" in `plan/status/T15a.md`.
- **T17, SCR-038**: the vault's duties. **T15d**: the caller's. **SCR-004**: codes, a bound on `retry_after_s`, and the times of the silent-link timer.
- **The decisions log**: the row on T15a's rulings names SCR-036. They are here.

## Open questions

1. **What ends a bad record?** Under this rule it is tried every 10 minutes for ever. If the "14 days" of B5.3 are the age of
   the oldest record, one bad record makes the edge refuse all mail after 14 days. Recommendation: the edge never deletes
   it, reports it after a stated number of failures, and it does not count for the 14 days. SCR-004. *Judgment*.
2. **The table's capacity** (OP-12). It bounds the load of the fault under "Costs" and the number of bad records that stop
   the mail. Recommendation: T15d sets it, and measures both.
3. **The times for `Ping` and for a silent link.** Recommendation: SCR-004 sets them before T15d, from the runs under duty 3 and a
   run with long bodies.

## Not measured

- Anything real: TCP, TLS, WireGuard, frames, disks, a vault. T15d's turmoil tests owe that.
- Bytes. The runs count bodies and their transfer times. The MiB above are worked out from B5.3's limit.
- `Ping`: the runs have none. Nor a silent-link timer with a body that takes longer than the timer.
- R3 with 30 s, and any random spread of the waits.
- One record in flight for each account (ADR-019, proposed).
- More than one restart of the edge's process, which resets every step.
- A bad record that closes the link only sometimes, or only together with another one.
- `cargo mutants`, clippy and `ci-local` on the trial version.
