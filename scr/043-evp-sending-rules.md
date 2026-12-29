# SCR-043: The EVP sending rules

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after three Fable 5.2 checks (the first refuted the first rule; the second and third each said "accept after fixes"), a diff-only read of the last fixes by the third checker, and the CTO's read of the whole text. Every figure is from a simulation: no real link, vault or disk has run this rule. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, the list "Semantics"
- Protected parts touched: EVP semantics (B0.9)
- Human review needed: none beyond the CTO, who accepts it after an independent check (`CLAUDE.md`, the SCR rule).
  No byte on the wire changes and nothing here is cryptographic
- Sources: card T15, OP-7, OP-8, OP-11 and OP-12, and its rulings for T15a; the code of T15a (branch
  `44-t15a-evp-sending`, commit a5da007); the review of pull request 22, "Poison record"; the check of SCR-036;
  decisions 9 to 12 of the first draft of SCR-036; SCR-036 and SCR-042 (accepted); SCR-038 (draft); findings AF-11 and
  VB-20; three Fable 5.2 checks of this request: the first refuted its first rule, the second ("accept after fixes") led to this version, the third ("accept after fixes", text only) corrected figures;
  the CTO's rulings on the second, and on the last byte and the spread

*Measured* means shown by a simulation that drives the real `Window` and `Backoff` of T15a. *The check's figure* means that the second
check ran it and this author did not. Where the text counts five or six sets of random numbers, two of them are the third check's runs. *Judgment* is the author's opinion. A **bad record** is one that makes the vault close the link.

## Summary

Today one bad record is sent 720 times an hour for ever, and with a vault that works in order no mail behind it is
delivered. This request adds three rules:

1. **When a link is lost, the record that was sent first of those without an answer waits one step of its own backoff, goes
   behind all others, and is marked.**
2. **A marked record is not sent while another marked record has no answer, until 10 minutes after the edge's write of the last byte of that other one returned.**
3. **That wait after a loss is a new random time each time: from half of the step to the whole of it.**

With them one bad record is sent 7 to 10 times an hour in the steady state in the runs (*measured*, four sets of random numbers), and 6 to 12 by the rule. With many bad records each goes less often: 3.8 times with 150 in a table of 256. The first version of this request had
only rule 1. Its check found that a vault that closes at once can then keep one good record with a long body from ever
being delivered. That is reproduced here, and rule 2 is the cure on the edge's side.

The rule passes the three tests that were set: the long record, the withheld `Ack`, and a vault that dies on the bad frame.
The second version counted the 10 minutes from the first byte, and a body of 10 minutes was then never delivered. Counted from the last byte the length of the
body no longer matters. Without rule 3 a link that breaks at the same age every time can keep some good records from ever being delivered, with no bad record at all. Rule 3 cures that in every
case that was run, and costs more sends of each bad record. One limit stays:
if the vault closes at once and needs about 10 minutes of **work** for a good record, that record is still never delivered beside a bad one. See "Costs".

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

Changing 1 and 2 is enough. Rule 3 is what lets the good mail pass while the bad record waits.

### Why the edge cannot simply blame the bad record

Up to four records are in flight when the link is lost, and nothing says which one closed it. The check of SCR-036
traced four rules by hand and found that each stops mail or leaves records stuck. The measurement agrees and shows why:

- *The link and the record step together* (5 s and 5 s, 10 s and 10 s). When the link is back, the bad record may go
  too, and it is first again.
- *All four step together.* Then the three good ones fall due with the bad one each time, and fly with it for ever.

Order separates them, but not always. A vault that works in order has answered everything before the bad record. A
vault that answers the good ones first leaves only the bad one. In both, **the first record without an answer is the
bad one**. A vault that closes at once, with good frames still in work, can put the blame on a good record. So the edge
only suspects a record; it never knows.

### Why the first version of this request starved a long record

Its rule was rule 1 alone ("R4b+last" below). *Measured*, vault "closes at once", connect 1 s, other frames 0.2 s, work 0.5 s:

- A good record whose body takes 6 s or longer and one bad record, both offered at time 0: the good one is never
  acknowledged in 24 h. With 2 s and 4 s it is acknowledged after 32.3 s and 62.5 s.
- 500 random runs (body 1 to 60 s, the bad record 0 to 60 s after it): never acknowledged in 147.

The bad frame arrives just behind the long one, so the long one is first without an answer and takes the step. On the next
link the bad one goes alone and takes the same step. Their waits stay equal and about 6 s apart, which is shorter than
the body. So they meet on every try, for ever. Rule 2 breaks this: once both are marked, the second is not sent until the first has its answer, or
10 minutes have passed since its last byte.

## The candidates

All waits have the steps of B5.3: 5 s, doubling, at most 600 s. The first group is the first version's table. The second
was added after the check, and each is R4b+last with one thing changed.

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
| one at a time | After a loss the records that were in flight go one at a time. One that is lost alone takes a step and goes last. (The fifth rule of the check of SCR-036, which it did not trace) |
| blame last | The record sent last takes the step, not the first |
| blame alternates | The first and the last in turn, loss by loss |
| grows alone | The step grows only when the record was alone in flight |
| spread | Each wait is 50 to 100 % of its step, worked out from the record's id |
| empty | A marked record is sent only when nothing is in flight without an answer |
| one marked | A marked record is not sent while another marked one is in flight |
| ... 300 s, 600 s, 1800 s | The same, but one that was sent that long ago no longer holds others back |
| ... last byte | The same as 600 s, but counted from the last byte of the body and not from the first |
| ... spread | And each wait after a loss is 50 to 100 % of its step, worked out from the id as in "spread" |
| ... random spread | The same, but with a new random number for each such wait. **This is the recommended rule** |
| ... passed | The same, but one that a later record has overtaken with its answer no longer holds others back; "passed 600 s": 600 s after that |
| ... it steps | At a loss a marked record in flight takes the step before an unmarked one |
| ... first marked | And the first without an answer is marked even if another takes the step |

### The simulation

It is driven by events, reads no clock and sends no byte. Each run has these parameters:

- *Vault.* **O** (in order): handles frames in order and closes at the bad one. **A** (answers first): answers every
  good frame it was sent, then closes. **C** (closes at once): closes when the bad frame has arrived; good frames still
  in work get no answer. The first two are the reviewer's. In some runs the vault also dies: it is away for a time after the close.
- *Times.* Connect, transfer of a frame, work on a frame, in seconds: 0, 0, 0; 1, 0, 0; 1, 0.2, 0.5; 1, 5, 0.5.
  Frames travel one after another. The tables give the worst of the four, except where a time is named.
- *A time for each record.* Since the check, each record can have its own transfer time and its own work time. The first version gave
  every record of a run the same transfer time, and that hid the fault.
- *Mail.* The reviewer's records, and one good record a minute for 24 h: 1,455 good ones. Table capacity 64.
- *Random numbers.* Each run of the recommended rule starts its random numbers from a seed of its own. The tables show one set. The whole program ran with four sets, and the text gives the range of the four
  where they differ. A range is what four sets gave and is no bound; the third check's two further sets fell outside some of them by a little. "Four seeds" are four sets of random days.
- With all candidates off, it gives the reviewer's 720 sends an hour, 17,280 links and 0, 2, 6 and 12 of 16. Its counts of
  deliveries started and thrown away differ from the reviewer's by at most 3 in a day. The largest number on one link differs too
  (vault A at places 2 and 6: 6 and 10, the reviewer's 4 and 7), because it orders events of the same instant in another way.
  No verdict hangs on it.

### The three tests (*measured*)

Every candidate went through every run. A rule must pass all three:

- **(a) The long record**, vault C or all three: both offered together, the bad one first, the bad one during the body, a sweep of
  work time against frame time, and 500 random runs; 586 runs, bodies of 2 to 120 s. And random days: 1 to 6 bad and 200
  good records, every body from 0.01 s to 72 MiB, all three vaults. *Fast*: 10 Mbit/s, 1,500 days. *Slow*: 1 Mbit/s, 600 days.
- **(b) The withheld `Ack`** for 6 h, with and without bad records: one lost link; 300 random runs with a good record a
  minute; 500 random runs without other mail, vault C.
- **(c) The vault dies** on the bad frame and is away for 0, 5, 30 or 120 s: 48 runs.

| Rule | (a) long record never delivered, of 586; longest wait, s | (a) random days with a good record left or later than 1 h, fast O / A / C, of 500 each | (a) the same, slow, of 200 each | (b) one lost link: longest wait of the others, s | (b) random runs with a good record later than 1 h, of 300; of 500 without other mail | (c) never delivered, of 48; longest wait, s | Passes |
|---|---|---|---|---|---|---|---|
| today | 298; 120.5 | 500 / 248 / 500 | 200 / 107 / 200 | 0.8 | 171; 468 | 48; – | no |
| R1 | 292; 177.5 | 44 / 0 / 60 | 56 / 2 / 95 | 0.8 | 1; 204 | 48; – | no |
| R2 | 298; 120.5 | 500 / 248 / 500 | 200 / 107 / 200 | 0.8 | 171; 468 | 48; – | no |
| R3 60 s | 298; 120.5 | 500 / 324 / 500 | 200 / 115 / 200 | 0.8 | 182; 468 | 48; – | no |
| R3 600 s | 298; 120.5 | 500 / 340 / 500 | 200 / 150 / 200 | 0.8 | 187; 468 | 48; – | no |
| R2 or R3 60 s | 298; 120.5 | 500 / 248 / 500 | 200 / 107 / 200 | 0.8 | 171; 468 | 48; – | no |
| R4 | 119; 887.2 | 5 / 0 / 26 | 22 / 6 / 50 | 0.8 | 0; 70 | 12; 4,043.9 | no |
| R4b | 207; 1,753.5 | 3 / 0 / 20 | 18 / 6 / 50 | 0.8 | 0; 62 | 18; 3,763.7 | no |
| R5 | 298; 120.5 | 500 / 248 / 500 | 200 / 107 / 200 | 0.8 | 171; 468 | 48; – | no |
| R1+R2 | 298; 120.5 | 500 / 216 / 500 | 200 / 66 / 200 | 0.8 | 152; 468 | 48; – | no |
| R1+R3 60 s | 298; 120.5 | 500 / 289 / 500 | 180 / 62 / 191 | 0.8 | 165; 468 | 48; – | no |
| R1+R5 | 292; 202.7 | 43 / 0 / 64 | 62 / 0 / 104 | 0.8 | 1; 196 | 48; – | no |
| R1+R2+R5 | 292; 218.7 | 121 / 0 / 225 | 74 / 0 / 128 | 0.8 | 6; 263 | 48; – | no |
| R4b+R2 | 298; 120.5 | 500 / 248 / 500 | 200 / 95 / 200 | 0.8 | 166; 468 | 48; – | no |
| R4b+R3 60 s | 295; 839.7 | 500 / 310 / 500 | 170 / 74 / 184 | 0.8 | 167; 466 | 36; 5,251.1 | no |
| R4b+R5 | 90; 59,303.7 | 0 / 0 / 41 | 0 / 0 / 125 | 0.8 | 0; 190 | 6; 216,235.7 | no |
| R4b+due | 166; 18,510.8 | 0 / 0 / 17 | 0 / 0 / 47 | 0.8 | 0; 169 | 18; 3,751.7 | no |
| R4b+last | 170; 18,510.8 | 0 / 0 / 18 | 1 / 0 / 41 | 0.8 | 0; 154 | 24; 561.3 | no |
| R4b+last+R2 | 132; 713.5 | 127 / 0 / 363 | 57 / 4 / 138 | 0.8 | 14; 340 | 24; 668.1 | no |
| R4b+last+R3 60 s | 7; 2,386.7 | 171 / 62 / 431 | 19 / 3 / 114 | 0.8 | 38; 373 | 12; 1,887.7 | no |
| R4b+last+R3 600 s | 0; 2,386.7 | 171 / 82 / 460 | 115 / 84 / 178 | 0.8 | 55; 459 | 0; 1,887.7 | no |
| R4b+last+(R2 or R3 60 s) | 132; 713.5 | 78 / 0 / 300 | 10 / 0 / 93 | 0.8 | 8; 342 | 24; 668.1 | no |
| R4b+last+probe | 74; 148.9 | 0 / 0 / 0 | 0 / 0 / 5 | 20,940.6 | 152; 413 | 18; 561.8 | no |
| one at a time | 0; 246.7 | 0 / 0 / 0 | 1 / 0 / 0 | 20,940.6 | 151; 407 | 0; 400.7 | no |
| blame last | 262; 135.7 | 262 / 0 / 246 | 158 / 34 / 175 | 0.8 | 17; 20 | 42; 93.9 | no |
| blame alternates | 4; 13,547.5 | 17 / 0 / 41 | 32 / 9 / 60 | 0.8 | 0; 5 | 6; 2,117.9 | no |
| grows alone | 0; 14,223.2 | 0 / 0 / 169 | 0 / 0 / 116 | 0.8 | 32; 400 | 0; 1,599.1 | no |
| spread | 0; 1,094.9 | 0 / 0 / 26 | 0 / 0 / 64 | 0.8 | 0; 0 | 0; 1,094.9 | no |
| empty | 0; 253.8 | 0 / 0 / 0 | 0 / 0 / 0 | 0.8 | 0; 122 | 0; 563 | no |
| empty+passed | 0; 253.8 | 0 / 0 / 0 | 0 / 0 / 0 | 0.8 | 0; 65 | 0; 563 | no |
| one marked | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 2 | 0.8 | 0; 117 | 0; 561.3 | no |
| one marked+passed | 0; 253.3 | 0 / 0 / 2 | 1 / 0 / 3 | 0.8 | 0; 67 | 0; 561.3 | no |
| one marked, it steps | 0; 259.5 | 0 / 0 / 1 | 5 / 0 / 11 | 0.8 | 0; 56 | 0; 722.1 | no |
| one marked, it steps+passed | 0; 259.5 | 0 / 0 / 1 | 5 / 2 / 11 | 0.8 | 0; 45 | 0; 722.1 | no |
| one marked, it steps, first marked+passed | 0; 259.5 | 0 / 0 / 0 | 1 / 0 / 0 | 0.8 | 0; 51 | 0; 722.1 | no |
| one marked, it steps, first marked+passed 600 s | 0; 259.5 | 0 / 0 / 0 | 1 / 0 / 0 | 0.8 | 0; 54 | 0; 722.1 | no |
| one marked+passed 600 s | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 2 | 0.8 | 0; 66 | 0; 561.3 | no |
| one marked 300 s | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 6 | 0.8 | 0; 0 | 0; 561.3 | **yes** |
| one marked 600 s | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 2 | 0.8 | 0; 0 | 0; 561.3 | **yes** |
| one marked 1800 s | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 2 | 0.8 | 0; 36 | 0; 561.3 | no |
| empty 600 s | 0; 253.8 | 0 / 0 / 0 | 0 / 0 / 0 | 0.8 | 0; 26 | 0; 563 | no |
| R4+last | 173; 13,027.4 | 0 / 0 / 28 | 6 / 0 / 59 | 0.8 | 0; 171 | 30; 842.5 | no |
| one marked 600 s, last byte | 0; 253.3 | 0 / 0 / 0 | 1 / 0 / 2 | 0.8 | 0; 0 | 0; 561.3 | **yes** |
| one marked 600 s, last byte, spread | 0; 253.3 | 0 / 0 / 0 | 0 / 0 / 5 | 0.8 | 0; 0 | 0; 561.3 | **yes** |
| one marked 600 s, spread | 0; 253.3 | 0 / 0 / 0 | 0 / 0 / 5 | 0.8 | 0; 0 | 0; 561.3 | **yes** |
| **one marked 600 s, last byte, random spread** | 0; 253.3 | 0 / 0 / 0 | 0 / 0 / 4 | 0.8 | 0; 0 | 0; 561.3 | **yes** |

"Passes" means: no long record lost in (a) and (c), no random day of the fast link over 1 h, and nobody later than 1 h in (b).

- **Six rules pass: "one marked" with 300 s, with 600 s, with 600 s from the last byte, and the three with a spread.** The recommended one passes with each of the four sets of random numbers.
- **First or last byte** (measured without a spread). The two rows are equal in every cell. Behind the cells the last byte is worse by about a second, because its count starts later: the longest wait
  in (b) is 2,083.8 s against 2,083.2 s without other mail, and 658.9 s against 657.8 s with it. On three other seeds the first of these is 0.6 s more each time. On the
  check's four seeds, run again here, it is up to 60.5 s more on one seed: 2,094.0 to 2,144.2 s against 2,059.1 to 2,094.5 s. In the harder days it is 0.4 to 0.6 s more, with the
  same number of late days. On the slow link one of four seeds has one late day less. For that it removes the limit on the body: 610, 700, 1,000 and 1,700 s are delivered beside a new bad record
  after 1,232.9, 1,412.9, 2,012.9 and 3,412.9 s, where the count from the first byte never delivers them. With the random spread these four are the same. **The last byte is recommended**, as the CTO ruled on the check's advice.
- **600 s or 300 s is a trade** (measured without a spread; 300 s was not run with one). 300 s is better on a withheld `Ack`: without other mail the longest wait is about 1,200 s, not 2,100 s (seeds: 1,183.2 to 1,218.0 s and
  2,050.8 to 2,111.7 s), and no harder day is late, where 600 s has 4 of 6,000 on this author's four seeds and 10 of 6,000 on the check's. 600 s is better on
  the slow link: 11 late days of 2,400 and none with a record left, against 27 and 5. The check tried more times, on four seeds of its own (the check's
  figures, counted from the first byte; with 600 s from the last byte the late days are the same):

  | Time | Withheld, no other mail: longest wait, s | Harder days with 1 or 2 withheld: late, of 1,500, four seeds | Slow days, vault C: late, of 200, four seeds |
  |---|---|---|---|
  | 150 s | 695.5 to 824.6 | 0, 0, 0, 0 | 17, 5, 15, 17 |
  | 300 s | 1,159.1 to 1,194.5 | 0, 0, 0, 0 | 9, 6, 12, 12 |
  | 450 s | 1,609.1 to 1,644.5 | 0, 1, 0, 0 | 7, 4, 6, 6 |
  | **600 s** | 2,059.1 to 2,094.5 | 4, 4, 1, 1 | 4, 1, 4, 4 |
  | 900 s | 2,959.1 to 2,994.5 | 9, 4, 6, 4 | 4, 1, 4, 4 |
  | 1,200 s | 3,859.1 to 3,894.5 | 20, 12, 23, 15 | 4, 1, 4, 4 |

  600 s is the shortest time that is at its best on the slow link. It stays, by the CTO's ruling.
- **"Passes" leaves out two things in which the recommended rule is not clean.** On the slow link 15 of 2,400 days had a good record later than 1 h, all with vault C, at most 5,490.3 s. On the check's four seeds
  it was 18 to 20 of 2,400 (three sets of random numbers), at most 5,019.2 s. And the harder days, in the next table. No good record was left at the end in either. On the fast link and in the runs of (b) without other mail no seed gave a late one.
  The longest wait in (b) without other mail is 2,111.7 s on this author's seeds and 2,144.2 s on the check's.
- **The random spread is adopted**, by the CTO's ruling. It cures the periodic link. Its price is under "Costs".
- **Why R4 is not the cure.** It lost the first table because it blames nobody when the first record sent was answered: the
  bad record is sent 12 times an hour, where R4b sends it 6 times, and 150 bad records stop all mail. That reason stands. The new runs add a stronger
  one: it loses the long record in 119 of 586 runs, and in 12 of 48 when the vault dies. The check had tried it on one case, where it passes.
- **Probe and one at a time** still fail (b), as in the first version: one withheld `Ack` stops everybody's mail for 5.8 h.
- **"Empty"**, with 600 s too, lets a withheld `Ack` or a busy link hold back a marked record for hours (21,501.1 s with 2 and with 4 good records a second).
- **"One marked" without a time** does the same to marked records: up to 6 h.
- **"Spread", "blame alternates", "grows alone"** only make the meeting less likely. "Spread" fails nothing in (b) and (c), and leaves 26 fast days and 64 slow ones with vault C.
- **"It steps", "first marked", passed 600 s** is the best of the longer rules: 0 / 0 / 0 and 1 / 0 / 0 in the random days, and it has no limit on
  the body. It fails (b) without other mail: 54 of 500, up to 6 h.

### Harder runs (*measured*)

"Harder days" are 12 h with vault C: long bodies, new bad records, breaks and withheld answers, all in the first 40 minutes.

| Rule | Harder days, none withheld: a good record later than 1 h, of 1,500; longest wait, s | The same with 1 or 2 withheld | 40 bad records and a long good one offered at 1,000 s: acknowledged after, s | 150 bad records in a table of 256: left, O / C | The vault needs 30 s after each close: left; longest wait, s | 3,000 random days, one transfer time for all: days with a good record later than 1 h; longest wait, s; good bodies thrown away |
|---|---|---|---|---|---|---|
| today | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,516; –; 35,209,516 |
| R1 | 551; 43,187.5 | 509; 43,193.7 | 66 | 1 / 1 | 1; – | 83; –; 27,622 |
| R2 | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,516; –; 707,092 |
| R3 60 s | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,715; –; 716,235 |
| R3 600 s | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,715; –; 715,354 |
| R2 or R3 60 s | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,516; –; 707,270 |
| R4 | 34; 43,187.5 | 19; 42,939.4 | 5,385.8 | 1,380 / 1,380 | 0; 233.5 | 0; 145.9; 56,256 |
| R4b | 35; 43,187.5 | 15; 42,939.4 | never | 1,380 / 1,380 | 0; 233.5 | 0; 145.9; 17,851 |
| R5 | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,516; –; 35,209,516 |
| R1+R2 | 1,499; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,471; –; 704,631 |
| R1+R3 60 s | 1,499; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,715; –; 716,235 |
| R1+R5 | 548; 43,187.5 | 508; 43,193.7 | 66 | 0 / 0 | 1; – | 82; –; 25,188 |
| R1+R2+R5 | 604; 43,187.5 | 559; 43,193.7 | 1,554 | 0 / 6 | 1; – | 475; –; 97,109 |
| R4b+R2 | 1,500; 43,187.5 | 1,500; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,516; –; 704,718 |
| R4b+R3 60 s | 1,499; 43,187.5 | 1,498; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 2,715; –; 716,235 |
| R4b+R5 | 34; 43,174.1 | 39; 42,839.9 | 1,672 | 0 / 34 | 5; – | 0; 499; 14,600 |
| R4b+due | 41; 43,174.1 | 43; 43,034.7 | never | 0 / 581 | 0; 272.7 | 0; 116.1; 14,452 |
| R4b+last | 43; 43,174.1 | 37; 43,152.2 | 1,411 | 0 / 912 | 0; 388.7 | 0; 94.5; 17,574 |
| R4b+last+R2 | 98; 43,187.5 | 138; 43,172.3 | never | 1,380 / 1,380 | 0; 568.2 | 572; –; 311,058 |
| R4b+last+R3 60 s | 906; 43,139.9 | 958; 43,139.9 | never | 1,380 / 1,380 | 0; 2,533 | 938; –; 533,985 |
| R4b+last+R3 600 s | 917; 43,139.9 | 972; 43,139.9 | never | 1,380 / 1,380 | 0; 2,533 | 939; –; 534,792 |
| R4b+last+(R2 or R3 60 s) | 97; 43,187.5 | 139; 43,172.3 | never | 1,380 / 1,380 | 0; 568.2 | 323; –; 111,001 |
| R4b+last+probe | 17; 43,093.4 | 1,282; 43,172.3 | 330 | 0 / 0 | 0; 215.1 | 0; 75.7; 6,499 |
| one at a time | 0; 2,861 | 1,500; 21,621.6 | 329.5 | 0 / 0 | 0; 81.8 | 0; 82.2; 3,782 |
| blame last | 1,086; 43,187.5 | 1,042; 43,193.7 | never | 1,380 / 1,380 | 1,395; – | 0; 2,628.2; 54,587 |
| blame alternates | 4; 42,520 | 5; 41,608.8 | 2,510 | 3 / 988 | 0; 383.8 | 0; 238.6; 22,593 |
| grows alone | 346; 43,142.5 | 586; 43,172.3 | never | 0 / 912 | 0; 852.2 | 33; –; 618,587 |
| spread | 0; 3,577.9 | 1; 3,750.2 | 25,413 | 0 / 912 | 0; 504.3 | 0; 132.4; 21,922 |
| empty | 0; 2,864.2 | 53; 21,633.5 | 117.8 | 0 / 0 | 0; 59.1 | 0; 77.1; 16,530 |
| empty+passed | 10; 9,488.1 | 3; 42,674.9 | 436.8 | 0 / 0 | 0; 59.1 | 0; 77.1; 16,530 |
| one marked | 0; 2,863 | 76; 21,633.3 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked+passed | 10; 8,830.1 | 2; 42,100.9 | 1,411 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked, it steps | 0; 2,810.2 | 55; 21,621.6 | never | 0 / 0 | 0; 157.9 | 0; 82.4; 16,816 |
| one marked, it steps+passed | 0; 3,040.3 | 0; 2,874.1 | never | 0 / 0 | 0; 157.9 | 0; 82.4; 16,816 |
| one marked, it steps, first marked+passed | 0; 3,040.3 | 0; 2,822.7 | never | 0 / 0 | 0; 119.4 | 0; 75.3; 16,788 |
| one marked, it steps, first marked+passed 600 s | 0; 2,804.6 | 8; 5,221.4 | 394.8 | 0 / 0 | 0; 119.4 | 0; 75.3; 16,788 |
| one marked+passed 600 s | 0; 2,863 | 3; 3,801.7 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked 300 s | 0; 2,863 | 0; 3,193 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked 600 s | 0; 2,863 | 1; 3,708.3 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked 1800 s | 0; 2,863 | 31; 6,529.8 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| empty 600 s | 0; 2,864.2 | 1; 3,705.7 | 117.8 | 0 / 0 | 0; 59.1 | 0; 77.1; 16,530 |
| R4+last | 46; 43,187.5 | 42; 43,070.1 | 3,789.2 | 0 / 976 | 0; 384.4 | 0; 143.7; 55,621 |
| one marked 600 s, last byte | 0; 2,863 | 1; 3,708.7 | 655.6 | 0 / 0 | 0; 157.8 | 0; 75.3; 16,939 |
| one marked 600 s, last byte, spread | 0; 2,746.4 | 2; 3,958.7 | 655.6 | 0 / 0 | 0; 157.8 | 0; 99.4; 21,022 |
| one marked 600 s, spread | 0; 2,746.4 | 2; 3,958.1 | 655.6 | 0 / 0 | 0; 157.8 | 0; 99.4; 21,022 |
| **one marked 600 s, last byte, random spread** | 0; 2,941.5 | 3; 4,278.2 | 655.6 | 0 / 0 | 0; 157.8 | 0; 110.2; 20,872 |

With three other seeds the recommended rule gave 0, 0, 0 and 1, 2, 1 late harder days, at most 4,129.9 s. With three other sets of random numbers on the first seed it gave 0, 0, 0 and 1, 1, 1. On the check's
four seeds, with three sets, it gave 5 to 10 of 6,000 with an `Ack` withheld, at most 4,409.9 s, and 0 without. It left no good record undelivered in any of them.

### Bad records (*measured*)

"Left" is the number of good records that still wait after 24 h although they were offered more than 1 h before the
end. It must be 0. Each cell gives the vaults O / A / C.

| Rule | Left: one bad record, at place 0, 2, 6 or 12 | Left: it comes after 30 min on an up link | Left: two bad records | Left: twenty | Sends per hour of the bad record, last hour | Good bodies thrown away, last hour |
|---|---|---|---|---|---|---|
| today | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 720 / 720 / 720 | 2,160 / 0 / 2,160 |
| R1 | 3 / 0 / 3 | 1 / 0 / 1 | 4 / 0 / 6 | 0 / 0 / 0 | 6 / 6 / 6 | 18 / 0 / 18 |
| R2 | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 218 / 6 | 18 / 0 / 18 |
| R3 60 s | 1,395 / 962 / 1,395 | 1,354 / 942 / 1,354 | 1,395 / 1,105 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R3 600 s | 1,395 / 962 / 1,395 | 1,354 / 942 / 1,354 | 1,395 / 1,105 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R2 or R3 60 s | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 218 / 6 | 18 / 0 / 18 |
| R4 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 12 / 12 / 12 | 2 / 0 / 2 |
| R4b | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R5 | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 720 / 720 / 720 | 2,160 / 0 / 2,160 |
| R1+R2 | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 0 / 18 |
| R1+R3 60 s | 1,395 / 962 / 1,395 | 1,354 / 942 / 1,354 | 1,395 / 1,105 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R1+R5 | 3 / 0 / 3 | 1 / 0 / 1 | 6 / 0 / 6 | 0 / 0 / 1 | 6 / 6 / 6 | 18 / 0 / 18 |
| R1+R2+R5 | 3 / 0 / 3 | 1 / 0 / 1 | 6 / 0 / 6 | 0 / 0 / 2 | 6 / 6 / 6 | 18 / 0 / 18 |
| R4b+R2 | 1,395 / 0 / 1,395 | 1,354 / 0 / 1,354 | 1,395 / 0 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 0 / 18 |
| R4b+R3 60 s | 1,395 / 962 / 1,395 | 1,354 / 942 / 1,354 | 1,395 / 1,105 / 1,395 | 1,395 / 1,395 / 1,395 | 6 / 6 / 6 | 18 / 12 / 18 |
| R4b+R5 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 0 / 0 / 0 |
| R4b+due | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+R2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 195 / 0 / 1,220 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+R3 60 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 432 | 1,089 / 1,092 / 1,311 | 6 / 6 / 6 | 12 / 12 / 18 |
| R4b+last+R3 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 432 | 1,114 / 1,092 / 1,311 | 6 / 6 / 6 | 15 / 12 / 18 |
| R4b+last+(R2 or R3 60 s) | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 195 / 0 / 1,220 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4b+last+probe | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one at a time | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 0 / 0 / 0 |
| blame last | 1,395 / 0 / 1,395 | 0 / 0 / 0 | 1,395 / 0 / 1,395 | 1,395 / 0 / 1,395 | 327 / 6 / 327 | 984 / 0 / 984 |
| blame alternates | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| grows alone | 0 / 0 / 3 | 0 / 0 / 0 | 0 / 0 / 6 | 0 / 0 / 817 | 6 / 6 / 720 | 1 / 0 / 2,160 |
| spread | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 9 / 9 / 9 | 1 / 0 / 1 |
| empty | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| empty+passed | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked+passed | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked, it steps | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked, it steps+passed | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked, it steps, first marked+passed | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked, it steps, first marked+passed 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked+passed 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked 300 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked 1800 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| empty 600 s | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| R4+last | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 12 / 12 / 12 | 3 / 0 / 3 |
| one marked 600 s, last byte | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 6 / 6 | 1 / 0 / 1 |
| one marked 600 s, last byte, spread | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 9 / 9 / 9 | 1 / 0 / 1 |
| one marked 600 s, spread | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 9 / 9 / 9 | 1 / 0 / 1 |
| **one marked 600 s, last byte, random spread** | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 8 / 9 / 8 | 0 / 0 / 0 |

The same runs with one and with two bad records: how long good mail waits, and what is started. With a record every
minute, the longest wait stands for the time until the last good record. "–" means that good records were left.

| Rule | One bad record: good ones acknowledged, of 1,455 | One: longest wait, s | One: deliveries started, last hour (60 are the good mail) | Two: longest wait, s | Twenty: longest wait, s |
|---|---|---|---|---|---|
| today | 0 / 1455 / 0 | – / 101 / – | 2,880 / 780 / 2,880 | – / 154 / – | – / – / – |
| R1 | 1452 / 1455 / 1452 | – / 89.5 / – | 84 / 66 / 84 | – / 111 / – | 369.5 / 369.5 / 369.5 |
| R2 | 0 / 1455 / 0 | – / 101 / – | 24 / 278 / 24 | – / 154 / – | – / – / – |
| R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R3 600 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R2 or R3 60 s | 0 / 1455 / 0 | – / 101 / – | 24 / 278 / 24 | – / 154 / – | – / – / – |
| R4 | 1455 / 1455 / 1455 | 127.5 / 96 / 320 | 73 / 72 / 73 | 182.5 / 132.5 / 340 | 1,810.5 / 1,755.5 / 1,810.5 |
| R4b | 1455 / 1455 / 1455 | 105.5 / 89.5 / 170 | 67 / 66 / 67 | 160.5 / 127.5 / 343 | 1,799.5 / 1,755.5 / 1,799.5 |
| R5 | 0 / 1455 / 0 | – / 101 / – | 2,880 / 780 / 2,880 | – / 154 / – | – / – / – |
| R1+R2 | 0 / 1455 / 0 | – / 89.5 / – | 24 / 66 / 24 | – / 111 / – | – / – / – |
| R1+R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R1+R5 | 1452 / 1455 / 1452 | – / 78 / – | 84 / 66 / 84 | – / 111 / – | 257.4 / 116.5 / – |
| R1+R2+R5 | 1452 / 1455 / 1452 | – / 78 / – | 84 / 66 / 84 | – / 111 / – | 246.5 / 246.5 / – |
| R4b+R2 | 0 / 1455 / 0 | – / 89.5 / – | 24 / 66 / 24 | – / 127.5 / – | – / – / – |
| R4b+R3 60 s | 0 / 433 / 0 | – / – / – | 24 / 36 / 24 | – / – / – | – / – / – |
| R4b+R5 | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 66 / 66 / 66 | 83.5 / 89.5 / 251 | 281.5 / 298 / 922.2 |
| R4b+due | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 203 | 292.4 / 311.9 / 1,421.8 |
| R4b+last | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 197 | 292.4 / 311.9 / 1,226.7 |
| R4b+last+R2 | 1455 / 1455 / 1455 | 108.6 / 73 / 1,250 | 67 / 66 / 67 | 282.2 / 89.5 / 3,082.9 | – / 9,016.9 / – |
| R4b+last+R3 60 s | 1436 / 1439 / 1413 | 1,235.4 / 1,145.4 / 3,184.9 | 79 / 78 / 105 | 1,869.4 / 1,749.1 / – | – / – / – |
| R4b+last+R3 600 s | 1436 / 1439 / 1413 | 1,267.4 / 1,145.4 / 3,184.9 | 79 / 78 / 105 | 1,928.4 / 1,749.4 / – | – / – / – |
| R4b+last+(R2 or R3 60 s) | 1455 / 1455 / 1455 | 108.6 / 73 / 1,250 | 67 / 66 / 67 | 282.2 / 89.5 / 3,082.9 | – / 9,016.9 / – |
| R4b+last+probe | 1455 / 1455 / 1455 | 73.5 / 74 / 73.5 | 67 / 66 / 67 | 84.5 / 90 / 84.5 | 293.9 / 293.9 / 392.7 |
| one at a time | 1455 / 1455 / 1455 | 85 / 85 / 85 | 66 / 66 / 66 | 108.5 / 108.5 / 108.5 | 336.5 / 336.5 / 336.5 |
| blame last | 0 / 1455 / 0 | – / 133.5 / – | 1,308 / 66 / 1,308 | – / 208 / – | – / 876 / – |
| blame alternates | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 116.5 / 106 / 510.5 | 1,079.4 / 568.5 / 2,145 |
| grows alone | 1455 / 1455 / 1452 | 72.5 / 73 / – | 67 / 66 / 2,940 | 83.5 / 89.5 / – | 292.4 / 320.4 / – |
| spread | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 69 / 69 / 69 | 83.5 / 89.5 / 304.6 | 292.4 / 311.9 / 1,490.2 |
| empty | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 281.5 / 298 / 281.5 |
| empty+passed | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 281.5 / 298 / 281.5 |
| one marked | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked+passed | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked, it steps | 1455 / 1455 / 1455 | 72.5 / 73 / 83 | 67 / 66 / 67 | 83.5 / 89.5 / 97 | 292.4 / 298 / 301 |
| one marked, it steps+passed | 1455 / 1455 / 1455 | 72.5 / 73 / 83 | 67 / 66 / 67 | 83.5 / 89.5 / 97 | 292.4 / 298 / 301 |
| one marked, it steps, first marked+passed | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked, it steps, first marked+passed 600 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked+passed 600 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked 300 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked 600 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked 1800 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| empty 600 s | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 281.5 / 298 / 281.5 |
| R4+last | 1455 / 1455 / 1455 | 83.5 / 84.5 / 83.5 | 73 / 72 / 73 | 94.5 / 106 / 227 | 325.4 / 322.9 / 1,241.3 |
| one marked 600 s, last byte | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 67 / 66 / 67 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked 600 s, last byte, spread | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 69 / 69 / 69 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| one marked 600 s, spread | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 69 / 69 / 69 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |
| **one marked 600 s, last byte, random spread** | 1455 / 1455 / 1455 | 72.5 / 73 / 72.5 | 68 / 69 / 68 | 83.5 / 89.5 / 83.5 | 292.4 / 298 / 292.4 |

- With 0 and 1 s, and also with 4 and 6 s to connect, the recommended rule leaves nothing. The verdict does not hang on two waits of 5 s
  that end together.
- R1 looks good in the rate, and leaves up to 6 good records stuck for ever. That is the "three records" of the check.
- R5 alone changes nothing, because a lost link counts as no failure.
- Each rule with R2 or R3 is worse than the same rule without. A bad record is then alone on its link, no `Ack`
  comes, and the link's wait grows for all mail.

**Little mail** (one bad record, a good one every 47 minutes, 10 days; connect 1 s): the longest wait of a good record is
6.6 s with the recommended rule. With R4b+last+R2 it is 831 s, 230 s and 6,324 s for the vaults O, A and C.

**A busy link** (one bad record, vault C, 1, 2 and 4 good records a second for 6 h): all delivered, longest wait 33.7 to 34.5, 46.4 and 69.4 to 72.2 s.

### No bad record (*measured*)

Connect 1 s, work 0.5 s. In the first four columns the link breaks 30 s after each `Welcome`.

| Rule | 200 records of 5 s each: the last is acknowledged, s | 60 records of 1 s behind one of 40 s, which can never pass: s | One record a minute: longest wait, s | One every 10 min: longest wait, s | Quiet link lost once a day, then a record: wait, s | Three days without a vault: last of 104 records, s after its return | A full account (20 records) and a link that breaks every 30 s: longest wait of others, s | Silent for an hour, timer 60 s: backlog gone, s after | Every link breaks after 1 s: deliveries started per hour, capacity 32 / 1,024 |
|---|---|---|---|---|---|---|---|---|---|
| today | 1,430.5 | 0 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.2 | 2,056 / 2,056 |
| R1 | 1,430.5 | 57 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 192 / 2,056 |
| R2 | 1,430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 60.2 | 24 / 24 |
| R3 600 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 136.2 | 24 / 24 |
| R2 or R3 60 s | 1,430.5 | 0 of 60 | 11.6 | 307.6 | 6.7 | 526.2 | 21.6 | 60.2 | 24 / 24 |
| R4 | 1,430.5 | 60 by 296.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 191 / 2,056 |
| R4b | 1,430.5 | 60 by 224.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 624.7 | 191 / 2,056 |
| R5 | 1,430.5 | 0 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.2 | 2,056 / 2,056 |
| R1+R2 | 1,430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R1+R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 624.7 | 24 / 24 |
| R1+R5 | 1,446.5 | 57 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| R1+R2+R5 | 1,446.5 | 57 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 11.6 | 137.7 | 24 / 24 |
| R4b+R2 | 1,430.5 | 0 of 60 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R4b+R3 60 s | 90 of 200 | 0 of 60 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 624.7 | 24 / 24 |
| R4b+R5 | 1,430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| R4b+due | 1,430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| R4b+last | 1,430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| R4b+last+R2 | 1,430.5 | 60 by 152.5 | 11.6 | 307.6 | 601.7 | 526.2 | 21.6 | 136.2 | 24 / 24 |
| R4b+last+R3 60 s | 90 of 200 | 60 by 202.5 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 60.7 | 24 / 24 |
| R4b+last+R3 600 s | 90 of 200 | 60 by 202.5 | 592.6 | 532.6 | 6.7 | 526.2 | 611.6 | 136.2 | 24 / 24 |
| R4b+last+(R2 or R3 60 s) | 1,430.5 | 60 by 152.5 | 11.6 | 307.6 | 6.7 | 526.2 | 21.6 | 60.7 | 24 / 24 |
| R4b+last+probe | 1,431 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.4 | 11.8 | 60.9 | 192 / 514 |
| one at a time | 1,432.5 | 60 by 152.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 71 | 192 / 514 |
| blame last | 1,430.5 | 0 of 60 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| blame alternates | 1,430.5 | 60 by 183.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| grows alone | 1,430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 2,056 / 2,056 |
| spread | 1,430.5 | 60 by 147.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 361 / 2,056 |
| empty | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 67.1 | 192 / 514 |
| empty+passed | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 67.1 | 192 / 514 |
| one marked | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked+passed | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked, it steps | 1,432.5 | 60 by 111.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 2,056 |
| one marked, it steps+passed | 1,432.5 | 60 by 111.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 2,056 |
| one marked, it steps, first marked+passed | 1,432.5 | 60 by 112 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked, it steps, first marked+passed 600 s | 1,432.5 | 60 by 112 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked+passed 600 s | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked 300 s | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked 600 s | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked 1800 s | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| empty 600 s | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 67.1 | 192 / 514 |
| R4+last | 1,430.5 | 60 by 111.5 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 60.7 | 192 / 2,056 |
| one marked 600 s, last byte | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 192 / 514 |
| one marked 600 s, last byte, spread | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 252 / 514 |
| one marked 600 s, spread | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 252 / 514 |
| **one marked 600 s, last byte, random spread** | 1,432.5 | 60 by 148 | 1.6 | 1.6 | 6.7 | 526.2 | 11.6 | 64.4 | 251 / 514 |

- *Honest flapping link.* The recommended rule costs almost nothing while each body is short beside the life of the link: 1,432.5 s against 1,430.5 s today for 200
  records of 5 s, and 120.7 s against 120.7 s for 200 records of 0.2 s. Longer bodies cost time, but all are
  delivered: 200 records of 28 s on links of 30 s take up to 20,549.5 s, today 7,193.5 s. See "Costs" for what happens without the spread.
- *One long record on a flapping link pays.* 25 s of transfer on links of 30 s, among 199 records of 2 s: acknowledged
  after 710.5 to 1,107.3 s, today 282.5 s. With 20 s: 423.5 s against 277.5 s. With one other record a minute: 39.5 s
  against 38.5 s.
- *A record that is too long for the link* stops all mail today, as a bad record does. With the recommended rule the other 60 pass.
- *The outage.* 474.7 s of the 526.2 s are the wait for the next attempt, for every rule. B5.3's 10 minutes set that.
- *The random days without their bad records*: longest wait 171.0 s on the fast link and 1,881.2 s on the slow one, the same as with
  R4b+last. Run for the recommended rule too, with the same result for each set of random numbers. On three other seeds: at most 183.5 s and 1,875.5 s, none over 1 h. Today: 148.6 s and 1,697.3 s.
- *A silent link without a timer:* no rule helps. 10 of 1,430 records are delivered and the rest wait for ever.

## Recommendation

**"One marked, 600 s, last byte, random spread", and the link's wait as ruled.** *Judgment* on these measurements, high confidence for the record's rule. What would
change it: a real count of bad records above about a hundred, or a vault for which 7 to 10 closed links an hour are too many.

The CTO's reasons (*judgment*):

- **The last byte.** On a withheld `Ack` it is up to 60.5 s more on one seed (the check's seeds), and it removes the limit on the body.
- **The spread.** Without it, on a link that breaks at a regular interval, good records are never delivered with no bad record at all: in 14 of 120 cases, where today's rule leaves none, also on links of 45 s and with bodies of 12 s.
  A middlebox that cuts connections on a fixed timer is an ordinary thing on a home network. "Never delivered" is worse than the measured cost of the spread. The figures stand side by side under "Costs", so that the choice can be reopened.

The CTO ruled on the figures of the spread that is worked out from the id. The recommended rule draws a new number each time, and was measured after the ruling. Both are in that table.

| *Measured* | Today | First version (R4b+last) | Recommended |
|---|---|---|---|
| Long record never delivered, (a), of 586 | 298 | 170 | 0 |
| Sends of one bad record per hour, last hour; worst hour | 720; 720 | 6; 12 (vault C: 18) | 7 to 10; 14 to 16 (vault C: 17 or 18) |
| Good records delivered in 24 h, one bad record, vault O or C | 0 of 1,455 | 1,455 | 1,455 |
| The same, vault A | 1,455 of 1,455 | 1,455 | 1,455 |
| Longest wait of a good record, one bad record, all bodies equal and of 5 s or less | without end | 73 s | 73 s |
| The same, one good record with a body of up to 120 s among small ones | without end | without end | 253.3 s |
| Longest wait on the random slow days, bodies to 604 s, 1 to 6 bad records, four seeds | without end | without end | 5,490.3 s |
| Periodic link (30 s), no bad record, 200 records of 20 s, table of 64: delivered in 48 h; the last after | 200; 7,185.5 s | 191; never | 200; 8,697.5 to 10,353.5 s |
| Good bodies thrown away in the last hour, one bad record | 2,160 | at most 1 | 0 to 3 (six sets of random numbers) |
| Links lost in the last hour, one bad record | 720 | 6 | 7 to 10 |
| Two bad records: good ones left; longest wait | 1,395; without end | 0; 197 s | 0; 89.5 s |
| Twenty: longest wait, O / A / C | without end | 292.4 / 311.9 / 1,226.7 s | 292.4 / 298 / 292.4 s |
| 150 in a table of 256, vault C: good ones left | 1,380 | 912 | 0 (longest wait 2,068 s) |
| Flapping link, 200 good records of 5 s | 1,430.5 s | 1,430.5 s | 1,432.5 s |
| Three-day outage, last record after the return | 526.2 s | 526.2 s | 526.2 s |

What got worse against the first version is listed under "Costs".

The bound for one bad record in the steady state: one send every 300 to 600 s, 450 s on average, and at most three other deliveries lost with it
(worked out from the rule). At B5.3's 72 MiB that is up to 288 MiB begun every 300 s at worst, in place of every 5 s.

## Changes

The list "Semantics" is protected. Change 1 replaces one sentence. It is the cure and it needs no duty of the vault.
Change 2 adds two sentences that bind the vault.

### Change 1: B5.3, "Semantics", the backoff

- **Now:** "backoff from 5 s, doubling to 10 minutes;"
- **Proposed**, in its place. The numbers in brackets are for this request and are not part of the text:

> - (1) backoff from 5 s, doubling to 10 minutes, for the link: the side that opens the connection waits this long after
>   each failed attempt. A link that is lost counts as a failed attempt. The wait starts again at 5 s after
>   `Welcome`, and not before;
> - (2) the edge keeps a table of the ids of the records it is delivering, with a fixed number of places. A record that does not fit stays
>   in the spool until a place is free. A record leaves the table only on its `Ack`: a lost link or a `Nack` never removes it. What the
>   edge has taken from the spool for sending ends with the connection; the id stays in the table. After a restart of the
>   edge's process the table is filled again from the spool, in any order;
> - (3) a record is in flight from the first byte of its `Deliver` until its `Ack`, its `Nack` or the loss of the link. A link that
>   the edge closes itself, for whatever reason, counts as lost. When a link is lost, every record in flight waits again. The one that comes first of
>   them by its last send waits as (6) says, counted from the loss, goes behind all other records, and is marked. The
>   others keep their place and may go as soon as a link is up. A record stays marked until its `Ack` or a restart of the edge's
>   process; a `Nack` does not clear the mark. A marked record is not sent while another marked record is in flight,
>   until 10 minutes have passed since the edge's write of the last byte of that other record's `Deliver` to the connection returned;
> - (4) of the records that may go, the edge sends the one that is first in its table. A new record goes to the end, also behind
>   a record that went there under (3);
> - (5) after a `Nack` the record waits for `retry_after_s` or for one step of its own backoff, whichever is longer, counted from the
>   arrival of the `Nack`. It keeps its place. Other records do not wait for it;
> - (6) a record's own backoff has the steps 5, 10, 20, 40, 80, 160, 320, 600 and then always 600 seconds: one step for each
>   `Nack` of it and one for each loss at which it was the first under (3). After a `Nack` the step counts in full. After a loss the record waits a random time, evenly spread
>   from half of the step to the whole of it and drawn anew for each such wait, to the millisecond or finer. The random numbers are no secret, and any even source
>   will do. The draw does not change the steps. The link's own wait under (1) has no random part. `Welcome` does not reset the steps. A restart of the edge's process does;
> - (7) until a table of codes exists, the edge treats every `code` as "try later".

- **Why.** (3) is the cure. (1), (5) and (7) are decisions 9, 10 and 11 of the first draft of SCR-036. (2) states
  "at-least-once delivery" as a rule for the edge, and says what the table is, in line with SCR-042: the taken records belong to a
  connection, the ids do not. SCR-042 defines no order in which the spool lists its records, so after a restart any order is right. (2) also means that the edge never gives up a bad record. **That holds until SCR-004 rules on what ends a
  bad record** (open question 1). (4) says what T15a does. (6) replaces "may" by "does", as the check asked, and settles that the eighth step is
  600 s and not 640 s. Its random wait keeps a record from falling due at the same point of every link. Only the wait after a loss was measured with one, so the waits of (1) and (5) have none.
- **The clauses on a restart in (2), (3) and (6) are *judgment*.** The only runs are the check's, repeated for the recommended rule with the same deliveries, with the table filled in the order of the
  offers; no other order was run. A good record with a long body, a bad one 1 s later, vault C, one good record a minute, a day. Restarts every 300 or 400 s with a body of 120 s: delivered after 454.7 s and
  253.3 s. Every 700 or 1,300 s with a body of 300 s: 1,215.9 s and 613.9 s. Every 120 or 200 s with a body of 120 s: never, as with every rule. The bad record is sent 646 to 2,314 times a day in the runs of this group that
  delivered, because its steps are forgotten.
- **Invariants and tests.** No invariant changes. "No ordering guarantee" already allows (3) and (4).
  Each sentence is one test. The new ones:
  - four in flight and a lost link: records 2 to 4 go at once on the next link, and record 1 goes 2.5 to 5 s after the loss and after all
    others. After an `Ack` of record 1, record 2 takes the step;
  - a record that is offered after the loss goes behind the record that took the step, and is sent before it only because that one still waits;
  - a record that was refused and sent again on the same link counts by its last send;
  - with one marked record in flight a second marked one does not go, and an unmarked one does. While the body is going `next_send` names no
    time for the second one. Once `body_sent` was called, when the edge's write of the last byte returned, it names the moment 10 minutes later. The caller wakes then, and the second one goes;
  - a second `body_sent`, or one for a record that is not in flight, changes nothing;
  - a `Nack` leaves the mark, and the `Ack` of the marked record in flight lets the next marked one go at once;
  - a link that the edge closes itself has the same effect as one that breaks;
  - the steps by name, with a `Nack` each time: 5, 10, 20, 40, 80, 160, 320, 600, 600. With a loss each time every wait lies between half of these and the whole. Two windows with one seed wait alike, two waits at the
    same step differ, and a `Nack` after a loss waits its step in full;
  - no bad record, 200 records of 28 s, a link that breaks 30 s after each `Welcome`, a table of 64: all are delivered;
  - the simulated link gains a bad record, bodies with transfer times of their own, and the vaults O, A and C, with the check that
    every other record is delivered. One case is a body of 25 s with a bad record 1 s later and vault C,
    and one a body of 1,000 s.

### Change 2: B5.3, "Semantics", the vault's answers

**It binds from card T17b.** T17a leaves nine cases without an answer (SCR-038, a draft, rows 5 to 13), which SCR-038 calls right for
T17a only. The cure does not rest on this change.

- **Now:** "during a migration the vault withholds `Ack`, so the edge keeps the mail."
- **Proposed:** the sentence stays, and these follow it:

> - (8) in every other case the vault answers each `Deliver` with `Ack` or `Nack`, or closes the link;
> - (9) when a migration ends, the vault closes the link once, so that the edge sends again what had no answer.

- **Why.** No timer ends the wait for an `Ack` (T15, OP-8). Four records without an answer stop all mail while the link
  stands: 9 of 1,439 delivered, under every rule in the table (*measured*). With one or three such records
  all others pass, with a longest wait of 0.8 s and 1.2 s. After a migration of 6 h and one close, the backlog of 360 records, one a minute, is gone
  186.2 s later (*measured*).
- **Tests:** T17b's: every refusal of the store gives a `Nack` or a closed link; the end of a migration closes it.

## Rulings of card T15

- **OP-11, ruling 1** (the link's wait starts again after `Welcome`): **kept**, as sentence (1). This request was
  asked to replace it. The measurement does not support that:
  - alone, neither R2 nor R3 lets mail pass with vault O or C;
  - added to R4b+last, R2 leaves 195 (O) and 1,220 (C) good records waiting with twenty bad ones, and R3 at 60 s
    leaves 432 with two (C). Neither was tried together with the mark;
  - after a loss on a quiet link the next mail waits 601.7 s with R2, and 6.7 s as ruled.

  Its stated cost, "a small load", is wrong and is corrected under "Costs".
- **OP-11, ruling 2** (after a `Nack`, the larger of the two waits): **kept**, as sentence (5).
- **Replaced** in the card, T15a, deliverable 1: "Every record in flight waits again, and may go as soon as the link is
  up", and "The oldest offered record that may go". Deliverable 3: "one step for each `Nack` of that record" gains the loss.

## Code changes in `crates/inkfold-evp/src/sending.rs`

A trial version was written outside the repository. In 2,000 random runs of 500 steps it never differed from the rule
that was measured (91,441 sends), its random waits included, a second `link_up` on an up link and calls of `body_sent` included (*measured*).

| Where | Change |
|---|---|
| `State::InFlight` | Carries a `u64`, its place in the order of the sends, and an `Option<Duration>`: when the edge's write of the last byte returned, `None` while the body is going |
| `Record` | A new field `marked: bool`, false in `offer` |
| `Window` | Two new fields: `sends: u64`, 0 at first, and `seed: u64`. `new(capacity, seed)` takes the seed from the caller, because the crate has no source of random numbers. The comment on `records` says that a record may go to the end |
| `body_sent(key, now)`, new and public | Sets that time for a record in flight, if it has none yet |
| `marked_from`, new and private | The latest "last byte plus 600 s" of the marked records in flight; zero if there is none, `Duration::MAX` if the body of one is still going |
| `spread(step)`, new and private | Moves `seed` on and returns half of the step plus an even random part of the other half, in milliseconds. SplitMix64 in five lines of whole numbers: no dependency, and nothing cryptographic |
| `send` | Writes `sends` and `None` into the state and adds one to `sends`. The search stays: the first record that may go. A marked one may not before `marked_from` |
| `next_send` | For a marked record the later of its own time and `marked_from`; no time while that is `Duration::MAX` |
| `link_down` | Takes `now`. Every record in flight waits from time zero, as today. The one with the lowest number is then marked, calls `refusals.failed()`, waits until `now` plus `spread` of that step, and moves to the end: `remove`, then `push`, which needs no new memory |
| `link_up` | If the link is up already, calls `link_down` with the last time first. This removes the stall that the review found: four in flight and a second `Welcome` |
| `in_flight`, `may_send` | Only the pattern `InFlight(..)` |
| `ack`, `nack`, `Backoff` | No change |

## Tests of T15a that this request rewrites

For the `test-deletion` gate (T01b). All are on `origin/44-t15a-evp-sending`, commit a5da007. They state the old rule. Each is rewritten to the new
one, under its name or a better one, and none is dropped.

In `crates/inkfold-evp/tests/sending/window.rs`:

- `a_lost_link_frees_the_places_and_the_records_go_again_at_once`: the first record now waits 2.5 to 5 s and goes last;
- `a_link_that_is_reported_up_twice_keeps_what_is_in_flight`: the second `link_up` now counts the old link as lost;
- `an_answer_for_a_record_that_is_not_in_flight_changes_nothing`: its second send is now 2.5 to 5 s later;
- `a_lost_link_keeps_the_steps_and_the_wait_of_a_refused_record`: the loss is now a step too.

In `crates/inkfold-evp/tests/sending/link.rs`:

- `every_accepted_record_is_stored_exactly_once`, the property test: its model of a lost link gains the step with its random wait, the mark and `body_sent`. What it asserts stays.

*Measured* on the trial version: the four window tests fail as they stand, and the other 20 of the 24 pass once the new arguments of `link_down` and `Window::new` are given.
Every test that makes a `Window` or calls `link_down` gains that argument; its name stays. The property test with its changed
model is one of these 20 and passes 20,000 random cases, so delivery stays at-least-once and the vault stores each record once.

## Duties

**The vault (T17):**

1. Answer every `Deliver`, or close: sentence (8). SCR-038 has nine cases with "no answer" while the link stands, "over the
   quota" among them. Four such records stop everybody's mail. Each needs a `Nack` or a close in T17b.
2. Answer a record that it can name but not take with `Nack`, and do not close. *Measured*, a `Nack` with
   `retry_after_s` 0: 6 sends an hour, no lost link, nothing thrown away, all 1,455 good records delivered. Closing is
   for a frame whose ids cannot be read.
3. Before it closes, answer every frame that it received in full before the bad one. The edge's rule does not need this up to its limits, and
   a vault process that dies cannot do it. It is worth having: such a vault delivers the long record at once (*measured* for bodies up
   to 120 s: the body plus 0.5 s), so the limit of 10 minutes of work would only remain for a vault that dies.
4. Close the link when a migration ends: sentence (9).
5. Recognise a repeat and answer `Ack`. A record that was stored and whose `Ack` was lost comes again.

**The caller on the edge (T15d):**

1. Give `Window::new` a seed that differs from one start of the process to the next, from any source; it is no secret. A constant seed still spreads the waits, but repeats them after each restart. Call `Backoff::succeeded` and `Window::link_up` after `Welcome`; at a loss, `Window::link_down(now)` and `Backoff::failed`. Call `Window::body_sent` when
   the edge's write of the last byte of a `Deliver` to the connection returned: if that call is forgotten, a marked record without an answer holds back the other marked ones until the link is lost. If the vault
   withholds that `Ack` and still answers `Ping`, nothing else ends this, so a missed call can hold them for hours. Wake at the time that
   `next_send` gives: it now also covers the end of the 10 minutes.
2. Report a loss before the next `link_up`. If it does not, `link_up` now treats the old link as lost.
3. Drop a silent link with a timer, and call `link_down` then. `Window` has no timer of its own, and without one a silent
   link stops all mail for ever (*measured*). *Measured* for a silent hour, a timer that ends when no byte has arrived for
   30, 60 or 120 s: the backlog is gone 36.5 to 120.0, 64.4 and 86.2 s after the vault is back, and 385, 216 and 114
   deliveries are started in vain. No number is proposed for B5.3 here: SCR-004 sets it, with the interval of `Ping`.
   It must allow for a long body, during which the vault has nothing to say, and a missing `Ack` alone must never end the link.
4. Drop the taken records of a connection when it ends (SCR-042). An `Ack` without a matching record gives `NotInFlight`: ignore it, delete nothing.
5. Tell the operator, in two cases:
   - **A record has taken 8 steps while other records were acknowledged.** The number is *judgment*. A bad record that is lost alone
     reaches it after 317.5 to 635 s of waits.
     *Measured* on the check's four seeds, with three sets of random numbers: in the random days good records had taken at most 4 steps at their `Ack`.
     In the harder days, where the link breaks during long bodies, up to 12. With 8 steps or more there were 95 to 118 good records of about 2.19 million on each seed, in 73 to 89 of 3,000 days, about one harder
     day in 40 to one in 33. So the notice can name a good record. It can also name one that a periodic link holds up (up to 14 steps in the check's case with records of 20 s), and the good one
     beside a record that closes the link only in company; see "Costs" for both. It says "this record
     may be bad, or too long for the link", and nothing is deleted.
   - **All four places have been without an answer for a stated time.** Nothing on the edge ends that state while the link answers
     `Ping`, and sentence (8) binds only our own vault. T15d sets the time. None is proposed here.

## Costs

- **The spread: more sends of each bad record, against good records that are never delivered.** *Measured*. "Without" is the last byte with no spread. "From the id" is the spread on whose figures the CTO ruled. "Random" is the
  recommended rule, with the range of its four sets of random numbers where it has one:

  | | Without | From the id | **Random** |
  |---|---|---|---|
  | **Periodic link, no bad record: cases of 120 with good records never delivered** | **14** | 0 | **0**, four times |
  | Sends of one bad record in the last hour | 6 | 9 | 8 or 9 |
  | The same, worst hour: vault O; A; C | 12; 12; 15 | 15; 15; 18 | 14 to 16; 15; 17 or 18 |
  | Good bodies thrown away a day, one bad record: vault O; C | 16; 16 | 29; 29 | 17 to 27; 12 to 24 |
  | The same, twenty bad records: vault O; C | 1,768; 1,658 | 1,451; 1,451 | 1,336 to 1,459; 1,290 to 1,391 |
  | Late days on the slow link, of 2,400: this author's four seeds; the check's | 11; 13 | 13; 21 | 15; 18 to 20 |
  | Late harder days, of 12,000: this author's four seeds; the check's | 4; 10 | 7; 7 | 7; 5 to 10 |
  | 3,000 random days with one transfer time: longest wait, s; bodies thrown away | 75.3; 16,939 | 99.4; 21,022 | 103.2 to 110.8; 20,872 to 21,364 |
  | Twenty bad records and a long good one (6 s of work): acknowledged after, s | 66 | 252.6 | 235.5 to 252.6 |
  | A long record on a flapping link, s | 638.5 | 710.5 | 710.5 to 1,107.3 |
  | Withheld `Ack`s, 300 random runs: longest wait, s | 658.9 | 430.0 | 159.6 to 690.9 |
  | A blamed record of 25 s beside withheld `Ack`s, five cases: longest wait, s | 139.1 | 72.8 | 63.1 to 72.8, once 619.8 |
  | A new bad record every 15 min for a day (the check's case): good records left; longest wait, s | 0; 2,561.1 | 5 to 12; 4,935.2 | 2 to 13; 4,869.6 (three sets) |
  | Every link lost for 24 h, then well (table of 32, frames of 5 s): first `Ack` after, s | 153.5 | 14 | 7.8 to 15.0 |

- **The periodic link, in detail.** *Measured* with the check's case: the link breaks 30 s after each `Welcome`, 200 good records at time 0, connect 1 s, work 0.5 s, 48 h. When the last is acknowledged, in s:

  | Rule | Table | Records of 5 s | Of 16 and 20 s | Of 25 and 28 s |
  |---|---|---|---|---|
  | today | 4 to 256 | 1,430.5 | 7,181.5 to 7,185.5 | 7,190.5 to 7,193.5 |
  | without the spread | 4, 16 | 1,430.5 to 1,431.5 | 7,181.5 to 7,257.5 | 7,190.5 to 7,265.5 |
  | without the spread | 32 | 1,432.5 | 7,219.5 to 7,223.5 | 7,228.5; **199 of 200** for 28 s |
  | without the spread | 64 | 1,432.5 | **191 of 200** | **191 of 200** |
  | without the spread | 256 | 1,432.5 | 7,227.5; **197 of 200** for 20 s | **197 of 200** |
  | recommended | 4, 16 | 1,430.5 to 1,431.5 | 7,185.5 to 8,591.2 | 7,190.5 to 20,549.5 |
  | recommended | 32 | 1,432.5 | 7,187.3 to 7,657.1 | 7,193.4 to 10,793.5 |
  | recommended | 64 | 1,432.5 | 7,508.4 to 10,353.5 | 9,171.4 to 20,297.5 |
  | recommended | 256 | 1,432.5 | 7,406.3 to 9,417.5 | 7,841.5 to 16,410.2 |

  The sweep of 120 cases has links of 30, 45 and 60 s, tables of 4 to 256 and records of 0.2 to 28 s. The first version leaves records in 17, today's rule in none. Without the spread, links of 45 s with a table of 32 leave 8 records of 12 and of 14 s, and 12 of 25 and of 28 s;
  with links of 60 s all are delivered. The recommended rule delivers all 200 in all 120 cases, with each of the four sets of random numbers. It is slower than today's rule by up to 2.9 times.
  The check's explanation of the loss, from the code and the counts (*judgment*): once a record's wait is at 600 s, it falls due at the same point of a link's life each time, with too little of the link left. A random wait moves that point.
- **The limit in the vault's work.** If the vault closes at once and needs about 10 minutes or more after the last byte of a good record, that record is never delivered beside a bad one. *Measured* with the check's case, bodies of 60 to 610 s, no other mail: with
  590 s of work all are delivered (a body of 60 s after 722.4 s), with 700 s none. The length of the body does not matter: 3,000 s are delivered after 6,012.9 s. In the
  second version body and work together had to stay under 600 s (the check's figures: 580 s and 30 s of work, never; 60 s and 590 s of work, never).
- **A bad record that closes the link only beside another record stops that other one for ever** (the check's note D) **without the spread. With it the other one is late, and is delivered.** Such a record gets a `Nack` with retry 0 when it is alone. *Measured*, bodies of 8 to 300 s, 3 days:
  without the spread the good record beside it is never delivered. It is always first, so it takes every step, and the bad one is never marked. With the recommended rule it is delivered after 37.3 s to 77,866.2 s (40 runs, five sets of
  random numbers). Other mail waits at most 304.1 s. So 21 h are seen, and no bound is claimed. The first notice of duty 5 can name the good record.
- **A stream of new bad records is worse than a fixed number** (the check's note E, run for the recommended rule with three sets of random numbers). Vault C, a table of 4,096, one good record a minute, a day. "Left" does not count records offered in the last hour:

  | A new bad record every | Good records left at the end, of 1,440 | Longest wait of the others |
  |---|---|---|
  | 1 min | 1,355 to 1,362 | 13,120.2 s |
  | 5 min (288 in all) | 155 to 173 | 58,644.4 s |
  | 15 min (96 in all) | 2 to 13 | 4,869.6 s |
  | 1 h | 0 | 294.0 s |

  A marked good record is starved only when a new bad one comes more often than its body takes: with one a minute 25 s are delivered after 106.7 s, 120 s and 300 s never. With one every 10 minutes a table of 64 is full of bad records after 10.7 h, and
  none of the next day's 1,440 good records is delivered. It takes records that each make the vault close, so a fault of the vault and not a sender alone. Not bounded here: open question 1.
- **A good record can take the blame.** It then waits 2.5 s or more, goes behind all others, and from then on waits its turn among the marked
  ones. With one bad record and vault C a body of 25 s is acknowledged after 63.1 s and one of 120 s after 253.3 s, about twice the body. Its steps never go back, so it waits longer each time.
- **Worse than the first version**, all *measured*:

  | | First version | Recommended |
  |---|---|---|
  | Good bodies thrown away a day, 150 bad records in a table of 256, vault O; C | 4,275; 21,215 | 39,592; 21,437 |
  | The same, twenty bad records, vault O; C | 1,631; 1,281 | 1,336 to 1,459; 1,290 to 1,391 |
  | Withheld `Ack`s, 300 random runs: longest wait of a good record | 289.7 s | 159.6 to 690.9 s |
  | Every link lost for 24 h, table of 1,024: the 200 oldest records are gone after | 2,047.5 to 2,050.5 s | 3,791.1 to 3,794.6 s |
  | Migration of 6 h with a link that breaks every 60 s: backlog gone after | 186.2 s | 209.4 s |
  | Silent hour, timer 60 s; 120 s: backlog gone after | 60.7; 84.7 s | 64.4; 86.2 s |
  | Flapping link, 200 records of 5 s | 1,430.5 s | 1,432.5 s |

  And the window holds one more flag and one more time for each record and one number for the random waits, and the sender makes one more call.
- **A fault that breaks every link soon after `Welcome` is not cured.** The edge still tries every 5 s: 514 links an hour
  in the run. The deliveries started fall from 2,056 to 251 to 259 an hour with a table of 32, and to 514 with a table of
  1,024 after 24 h. In the first hour they stay at 2,060 with 1,024, while the table is full of records that have not failed yet.
  R2 or R3 would give 24, at the price shown above. A small table bounds this (OP-12).
- **After such a fault ends, mail waits longer than today**, because no record's steps start again. *Measured*, links
  lost 0 or 1 s after `Welcome` for 1 or 24 h, tables of 4 to 1,024, 200 records waiting: the first `Ack` comes 3.5 to 342.6 s after the end of
  the fault, today 3.5 to 8.5 s. The 200 oldest are gone after 410.0 to 3,794.6 s, today 401.5 to 406.5 s. In another run with a table
  of 32 and frames of 5 s: 7.8 to 15.0 s against 7.5 s.
- A long record on a flapping link arrives later: up to 1,107.3 s against 282.5 s.
- **There is a limit in the number of bad records.** Each costs 8 links an hour on average and 12 at most in the steady state (worked out from the rule), and the edge makes at most 720. With 150 bad records and a table of 256
  all mail still passes, also over 7 days, with a longest wait of 944.2 s (vault O), 859.8 s (A) and 2,070.0 s (C). Each bad
  record goes 3.8 times an hour. (Under the first version it went 13.8 times with vault O and 9.1 times with vault C, and with C the mail never recovered:
  2,279 of 10,079 in 7 days.)
- **Above the limit the mail does not recover.** With 255 bad records in a table of 256: 382 (vault O) and 190 (C) of 10,079 good records in 7 days, none of
  the last day's. Vault A delivers all.
- A bad record keeps its place in the table. As many bad records as the table has places stop all mail: 0 delivered, with every vault (OP-12).

## Found by the checks, and where it stands

The first draft of SCR-036 had these rules as decisions 9 to 12. The check read the code and traced by hand.

| Finding | Now |
|---|---|
| Decision 9: one bad record is sent first on every link, for ever. No mail behind it is delivered | Cured by sentences (3) and (4) |
| Decision 9 against decision 4 (every broken frame closes the link): each new link starts up to four records again, up to 288 MiB every 5 s. A network fault that breaks each link soon after `Welcome` gives the same load | The first is cured. The second is not: see "Costs" |
| Decision 10: a restart of the edge's process "may" reset a record's steps, so an engineer has to guess | Sentence (6): it does |
| Decision 10: with a full vault disk every record is refused, and each is sent whole again every 600 s unless `retry_after_s` is longer. No code tells "this record" from "the whole vault" | Open. SCR-004 owes the codes. Until then the vault's brake is a long `retry_after_s` |
| Decision 11: `retry_after_s` has no bound: 136 years at most. One wrong `Nack` keeps a record in the table and in the spool for that long | Open. SCR-004 |
| Decision 12 and SCR-038: "The next delivery finds the id or stores the mail", but nothing starts a next delivery while the link stands. To be settled before T15d and T17 | Sentences (8) and (9), and duty 3 of the caller. The times stay open for SCR-004 |
| The first version of this request: a good record with a long body is starved for ever by one bad record if the vault closes at once | Cured by the mark in sentence (3), unless the vault works on it for about 10 minutes |
| The second version: a body of 10 minutes is still starved; a periodic link holds up good records; the restart order was a guess; some figures held for one seed only | The first is cured by counting from the last byte. The second is cured by the random wait in sentence (6). Any order is allowed. The figures are corrected |

## What this does not change

"At-least-once delivery", "no ordering guarantee", "at most 4 frames in flight" and the 5 s and 10 minutes stay as written.
So does the vault's removal of repeats, which SCR-038 rewrites. Whoever applies both joins the texts.

## Effects elsewhere

- **This file wins.** `main` and the branches `41-scr-evp-frames`, `54-scrs-accepted-2` and `57-scrs-accepted-3` hold a stub under this file name ("Draft, not proposed"). The file
  on `53-scr043-sending` replaces it everywhere. Whoever merges keeps this one.
- **T15a** changes as above before it merges, or in a change of its own before T15d (the CTO decides).
- **Card T15**: deliverables 1 and 3, and the note "`link_up` on a link that is already up changes nothing" in `plan/status/T15a.md`.
- **T17, SCR-038**: the vault's duties, (8) and (9) from T17b. **T15d**: the caller's. **SCR-004**: codes, a bound on `retry_after_s`, what ends a
  bad record, and the times of the silent-link timer.
- **SCR-042**: agrees. Its rule that the taken records end with the connection is in sentence (2).
- **The decisions log**: the row on T15a's rulings names SCR-036. They are here.

## Open questions

1. **What ends a bad record?** Under this rule it is tried every 10 minutes for ever and keeps its place. SCR-042 reads the "14 days" of B5.3 as the time for which
   the edge goes on receiving, and no text gives an age at which a stored record is deleted. Recommendation: the edge never deletes
   it by itself, and reports it (duty 5). SCR-004 rules. *Judgment*. The two cases under "Costs" that this request does not bound go with it: a stream of new bad records, and a
   record that closes the link only beside another.
2. **The table's capacity** (OP-12). It bounds the load of the fault under "Costs" and the number of bad records that stop
   the mail. Recommendation: T15d sets it, and measures both.
3. **The times for `Ping` and for a silent link.** Recommendation: SCR-004 sets them before T15d, from the runs under duty 3 and a
   run with long bodies.
4. **The price of the spread.** It is ruled on. Reopen it if real installs show many bad records and no link that breaks on a timer: the table under "Costs" has both sides. A narrower spread, or one on the 600 s step only, could cost less.
   Neither was measured.

## Not measured

- Anything real: TCP, TLS, WireGuard, frames, disks, a vault. T15d's turmoil tests owe that. Whether a real vault can close with a good
  frame in work for a time that matters is not known either.
- The limit of about 10 minutes of work in random runs: their longest work is 3 s. Only the runs under "Costs" show it.
- How long a last byte stays in the buffers of the edge's system after the edge's write of it returned. The 10 minutes start that much too early. In the runs it is no time.
- Bytes. The runs count bodies and their transfer times. The MiB above are worked out from B5.3's limit.
- `Ping`: the runs have none. Nor a silent-link timer with a body that takes longer than the timer.
- That the edge learns of a close late. In the runs it knows at once.
- The mark together with R2 or R3, and R3 with 30 s.
- A spread of another width, or on the 600 s step only; a spread on the link's own wait or on the wait after a `Nack`; 300 s together with a spread; a link whose period is nearly but not quite regular.
- More than six sets of random numbers. The delivery of every record on a periodic link is seen in the runs and not proven.
- One record in flight for each account (ADR-019, proposed).
- A restart that fills the table in another order than that of the offers.
- What makes the mail late in a stream of bad records. Neither the check nor this author traced it.
- The second notice of duty 5.
- `cargo mutants`, clippy and `ci-local` on the trial version.
