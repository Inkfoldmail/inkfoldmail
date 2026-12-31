# SCR-055: The start and the life of an EVP link

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29**, after an independent check (Opus 5.6), a delta read by the same checker, and the CTO's own read of the whole text. Not reviewed by a cryptographer. Where it names the frames `DeliverPiece` and `DeliverStop` it relies on SCR-054, accepted the same day. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- **Amended on 2026-12-30** by the CTO's ruling on card T15g3b (L-8): three figures of section 5. The accepted text stays as written; [Amendment 1](#amendment-1-ruled-by-the-cto-on-2026-12-30) holds where they differ
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.3, "EVP" and "Semantics"; B7, the first bullet; B3.1, two rows
- Protected parts touched: EVP semantics (B5.3) and the protocol compatibility rules (B7), both in B0.9. B3.1 is not in that list.
  INV-2, INV-5, INV-8 and INV-9 are applied and not changed; decision 3 has one reading of INV-2
- Human review needed: the CTO accepts it under the CEO's delegation, after an independent check. Decision 3 is about a handshake:
  **not reviewed by a cryptographer** (B6.9), and that review stays owed before real mail
- Sources, **accepted**: the spec (B1.2, B1.3, B3, B5.3, B5.4, B5.9, B5.11, B5.12, B7); SCR-036, SCR-042, SCR-043, SCR-044. All at `main`, `1edbf70`
- Sources, **merged or released, but no authority for the design**: cards T15, T20 and T44; `crates/inkfold-evp` (`frame.rs`, `sending.rs`) with `plan/status/T15a.md`
  and `T15c.md`; the CTO's rulings R1 to R10 on T15d1 (2026-12-29; no row for them was found in the decisions log at `1edbf70`)
- Sources, **only proposed or draft**: ADR-001, 004, 007, 012, 013, 014, 016, 019; SCR-033 (parked); SCR-037 part 2; SCR-051 Part 3; SCR-054, accepted since (its
  text on order, memory and deadlines was read, not the whole); cards T13 and T17 (local branches); `spec/crypto.md`. T28 has no card, only its row in B11.6
- The CEO's directive of 2026-12-28 was searched: it does not say who opens the link. "The edge must restart without the vault" fits both answers

*Worked out* is arithmetic or a trace by hand. *By script* is the output of `example.py`, which uses neither postcard nor our codec. *Measured* is SCR-043's
simulation. *Recalled* is memory. *Judgment* is an opinion. Bytes are hexadecimal.

## Summary

The frames of a running link and the rules for sending mail over it are accepted. How a link starts, how each side notices that it is dead, and which of two links
counts are not. Without them a silent link stops all mail for ever (SCR-043, duty 3 of the caller). This request settles:

1. `edge-spool` opens the link, and the vault listens;
2. `Hello` and `Welcome` carry `proto` and nothing else. The first `proto` is 1. A vault that cannot speak the edge's version says which one it speaks and closes;
3. nothing is signed or repeated inside the pinned mutual TLS;
4. the newest link that the vault accepted counts, and an answer never crosses from one link to another;
5. the edge sends `Ping` every 30 s, the vault answers without waiting for a commit, and each side ends a link that is silent or stuck for 120 s.

## 1. Who opens the link

**`edge-spool` opens it. The vault listens on `wg0:7443` and nowhere else. There is one link at a time for each EVP key of an edge.** Medium-high confidence, on condition of the keepalive below.

**The reason that decides it: the mail waits on the edge.** If the edge opens, one process holds the mail, the timer, `Window` and `Backoff`, and mail flows again when that one timer works. If the vault opens, a dead link that the vault misses stops all mail, and the edge can do nothing about it.

*No accepted text says who opens.* B3.1 gives both sides `wg0:7443` (`spec/SPEC.md:309`, `:313`). The other texts split:

| Text | Says |
|---|---|
| T20 on `main`, a list for a later part (`plan/tasks/T20.md:249`) | "Open the EVP listener on `wg0:7443`": the vault listens |
| T15, OP-6 (a recommendation, `plan/tasks/T15.md:483`); T17b (a draft outline) | The vault listens |
| ADR-014, point 5 (proposed, `adr/014-owner-key.md:237`), and the redesign papers under it | The vault "pins the edge from it and dials" |
| SCR-036 | The edge speaks first (`Hello`). That holds whoever opens |
| SCR-043, sentence (1) (`:524`) | "the side that opens the connection". Its duty 1 gives `Backoff::succeeded` and `Backoff::failed` to "The caller on the edge (T15d)" (`:660` and after). Together that points to the edge. It is no ruling: SCR-036 (`:429`) leaves the question open |

| | The edge opens (recommended) | The vault opens |
|---|---|---|
| Vault behind NAT | Works inside WireGuard, **if the vault's side keeps the tunnel open**. The edge cannot reach a vault whose NAT entry is gone. Public mode needs the same: `edge-gate` opens connections to `vault-core:8443` over WireGuard (`spec/SPEC.md:847`) | Works without that: the vault's own packets open the tunnel again |
| After a long outage of the vault | Up to 600 s, the largest wait, until the next attempt. SCR-043 *measured* 526.2 s for one three-day case | At once when the vault starts |
| After a long outage of the home network | Up to 600 s | The same: the vault's wait has grown |
| After a restart of the edge | At once for the process. After a reboot of the host, when the vault's side has renewed the tunnel (2 to 3 minutes with a keepalive alone, *recalled*) | When the vault notices: up to 120 s, and its next attempt |
| Who needs a working timer so that mail never stops | The edge only, where the mail waits. The vault's timers only free resources | Both. If the vault misses a dead link, nobody opens a new one |
| `Backoff` and `Window` | In one process, as SCR-043 was simulated | In two processes on two hosts |
| Listener | On the vault, on `wg0` only | On the host that faces the Internet, in the process that holds the spool. A wrong bind address shows it to everybody |

**INV-9** asks the same either way: both sides show a certificate and both check a pin. **INV-8** too: neither side opens or listens before
its signed configuration was verified.

**What a compromised edge gains.** It can use the edge's EVP key in both designs, so once a link stands it can send any frame. If the vault listens, it can also open connections when it likes.
That buys the TLS server code and handshake work on the vault, and decision 4 bounds the work. If the vault opened, the vault could refuse every
connection from `wg0` in tailnet mode; in public mode it must accept some anyway (`wg0:8443`, B5.11). So the vault that dials is the safer one, by a
small margin (*judgment*). B3.1 also gives `wg0` to `edge-gate` and `edge-out`. Either could reach the listener without the EVP key and push out unfinished handshakes. That
keeps a new link from coming up for as long as it lasts, and does not touch one that is up; T44e's firewall answers it. A compromised vault gains the mirror image: a listener in `edge-spool`, if the edge listened.

**Conditions that come with the recommendation:**

- *The tunnel is kept open from the vault's side,* with WireGuard's persistent keepalive (25 s is the usual value, *recalled*). No accepted text names
  one. B5.12 already has `doctor` ask for "a WireGuard handshake younger than 180 s" (`spec/SPEC.md:873`). T44e writes the setting; real hosts are the CEO's. Change 2 has the rule: without it a lost link may never come back, and no text would be broken.
- *`edge-out` is left open.* B3's drawing has a second link, from `vault-core` to `edge-out`; B3.1 gives `edge-out` `wg0`; and B5.4 says that it "drops its local state and pulls again". With one
  shared key, "the newest counts" (decision 4) would make two links close each other. So `edge-out` either gets its frames from `edge-spool` over a Unix socket (recommended, *judgment*; that socket has no
  bytes yet, SCR-051 leaves it out) or a link with an EVP key of its own. The request for `Submit` and `OutStatus` decides. Its row in B3.1 does not change here.

*What would change it:* a pilot in which the home tunnel does not stay reachable, a wish for a vault without any listener towards the edge, or 10 minutes after an
outage being too long.

*If you rule that the vault opens,* no byte changes, and the edge still sends `Hello` first. These lines flip: the TLS roles; `Backoff` moves to `vault-core`; the
limit on unfinished handshakes and "the newest counts" move to the edge; the vault's silent-link timer becomes one that mail depends on; the keepalive is no longer needed;
the two rows of B3.1.

## 2. `Hello` and `Welcome`

### The fields

**Recommended (A): `Hello { proto: u16 }` and `Welcome { proto: u16 }`.** `edge_id` leaves `Hello`. Medium confidence.

B5.3 has `Hello { proto: u16, edge_id: [u8; 16] }` (`spec/SPEC.md:498`). SCR-036, decision 3 (`:113`), freezes the fields for every later version, so a field that is not needed is there for ever, while one
that is missing "can later be added only in another frame" (`:116`).

- The vault knows which edge it talks to from the pinned key, before it reads a byte. `edge_id` is the edge's own word for the same thing.
- If the vault compares it, there is a second check without a gain and a new way for a link never to come up. If it does not, the field is a trap for whoever trusts it later.
- No accepted text says who makes an `edge_id` or where the vault would find the expected one. Only proposals do (ADR-001, ADR-014).

**The other way (B): keep `edge_id`,** as B5.3 stands, which changes less protected text. The vault then compares it with a value that its caller passes in and closes without a
`Welcome` if it differs. *What would change A to B:* two edges that must share one EVP key. Nothing else in this request depends on the choice.

| | Type byte + fields | `len` | Largest frame | Worst decoded size |
|---|---|---|---|---|
| `Hello` (A), `Welcome` | 1 + (1 to 3) | 2 to 4 | 8 bytes | 2 bytes |
| `Hello` (B) | 1 + (1 to 3) + 16, `proto` first | 18 to 20 | 24 bytes | 18 bytes |

`proto` is written by SCR-036, decisions 5 and 7: seven bits to a byte, the shortest form only. *By script*, with E the 16 bytes `e0 … ef`:

| `proto` | `Hello` (A) | `Welcome` | `Hello` (B) |
|---|---|---|---|
| 0 (readable, never spoken) | `00 00 00 02 01 00` | `00 00 00 02 81 00` | `00 00 00 12 01 00` E |
| **1** | **`00 00 00 02 01 01`** | **`00 00 00 02 81 01`** | `00 00 00 12 01 01` E |
| 2 | `00 00 00 02 01 02` | `00 00 00 02 81 02` | `00 00 00 12 01 02` E |
| 127 | `00 00 00 02 01 7f` | `00 00 00 02 81 7f` | `00 00 00 12 01 7f` E |
| 128 | `00 00 00 03 01 80 01` | `00 00 00 03 81 80 01` | `00 00 00 13 01 80 01` E |
| 16,383 | `00 00 00 03 01 ff 7f` | `00 00 00 03 81 ff 7f` | `00 00 00 13 01 ff 7f` E |
| 16,384 | `00 00 00 04 01 80 80 01` | `00 00 00 04 81 80 80 01` | `00 00 00 14 01 80 80 01` E |
| 65,535 | `00 00 00 04 01 ff ff 03` | `00 00 00 04 81 ff ff 03` | `00 00 00 14 01 ff ff 03` E |

### The version

- **The first `proto` is 1. 0 is never a version.** B7's "N and N−1" would otherwise make a vault with N = 1 accept 0.
- **`proto` names the whole set of frames and rules after `Welcome`.** An unknown frame closes the connection (B7), so a new frame type needs a new `proto`, and so does a changed field or limit. Most releases
  change none of these and keep the number. The times of decision 5 are not part of it (Change 4). Until the tag `contracts-v1` (B11.4) no install exists, so frames accepted before it, SCR-054's among them, join `proto` 1. *Judgment*, high confidence.
- **The edge sends the one `proto` it speaks.** The vault speaks N and N−1. If it accepts, it answers with the *edge's* number, and both use that version until the link ends.
- **If the versions do not fit, the vault answers with its own N, closes, and leaves an older link alone.** To the edge a `Welcome` with another number than its own is a failed attempt, not a link: it sends nothing more, closes and
  waits longer each time.

| When the versions do not fit | Cost |
|---|---|
| **`Welcome` with the vault's N, then close (recommended)** | "Up" must mean a `Welcome` that fits. SCR-043, sentence (1), restarts the wait at 5 s "after `Welcome`"; read loosely, the edge would come back every 5 s for ever. This request adds the words |
| Close without a word | The edge cannot tell this from a crash, and neither can the operator. Its wait does grow |
| The edge tries again with an older `proto` | Not needed: "Upgrade the vault first" (`spec/SPEC.md:884`). It can come later without a changed byte |

*What would change it:* releases in which the edge may be upgraded first. Then the third row is worth its code.

**What each sees.**

- *The edge:* no link. It keeps the mail, up to the spool limit or 14 days, then `452 4.3.1` (B3.3).
- *The vault:* counts and reports a refused `proto`.
- *The operator:* one notice on the edge with both numbers. Vault's number lower: "upgrade the vault". Higher: "upgrade the edge". Two numbers are no secret and no address (INV-7). `doctor`'s "EVP round trip" fails with the same text (T44d).
- *A cost:* if the edge was upgraded to a new `proto` and the vault is then rolled back (FR-18), the link stays down until the edge is rolled back too. Mail waits; none is lost within the limits above.

**What a later version can still do:** use any new number; change or replace every frame but these two; require a frame, such as a state report, directly after `Welcome` and before any mail (ADR-007 and ADR-016,
proposed, need that); let an edge that speaks two versions open again with the number the vault named. **What it cannot do:** add a field to the two frames, or make the vault speak first.

## 3. What the handshake binds to

**Nothing in `Hello` or `Welcome` is signed, hashed or repeated.** High confidence. **Not reviewed by a cryptographer.**

In TLS 1.3 each side signs the handshake so far with its certificate key, and the keys of the connection come from the same handshake (*recalled*, RFC 8446). With both keys pinned, a frame that arrives was written by the holder
of the other pinned key, on this connection. A signature inside would use a key on the same host for the same statement. It would stop nobody who can use the EVP key, and it would add bytes that never change.

| Option | Gain | Cost |
|---|---|---|
| **Nothing (recommended)** | | Rests on the five conditions below |
| A signature over the connection's exported secret, with the EVP key or the edge's seal key | None with the EVP key. With the seal key: it would name the seal epoch at the start | Up to 64 bytes and a label that can never change; a new kind of object for a key that signs mail |
| Repeat the pin, the install or the configuration's version | Finds two hosts with different configurations | A second check. It can go into a later frame, where it can change |

*What would change it:* TLS ending in another process than the one that reads the frames, a cryptographer's finding, or a wish to show the seal key at every start.

This rests on five conditions, for T15b and T13b:

1. **TLS 1.3 only, a certificate from both sides, both pins checked** (INV-9). Each side also checks the peer's handshake signature with the pinned key: a certificate is public, so the pin alone proves nothing. TLS ends in the process that reads the frames, and key logging is off. The vault reads no frame before it has checked both.
2. **No session resumption and no early data.** A resumed session shows no certificate, so a pin that was replaced would live on in an old ticket. Early data can be replayed (*recalled*).
   *Read in `rustls` 0.23.49, not run:* **resumption is on by default on both sides, and T15b must switch it off on both.** Client: `Resumption::disabled()`. Server: `send_tls13_tickets = 0` (the default is 2) and `NoServerSessionStorage` (the default keeps 256
   sessions). When a session is resumed, the server copies the stored client certificate and calls no verifier (`server/tls13.rs:354` to `:359`). Early data is off by default on both sides (`enable_early_data: false`, `max_early_data_size: 0`) and stays off.
3. **The two EVP keys are used for nothing else:** not port 25, not `wg0:8443`, not a seal. The pins of the two sides differ.
4. **A link does not outlive the configuration it was opened under.** When other pins come into force, the link ends.
5. **The private key of the edge stays in `edge-keyd`.** *Reading* of INV-2 (`spec/SPEC.md:195`), the stricter one: "TLS" in its list covers this key. It weakens nothing. The looser one, a key file for `edge-spool`, would be an exception to an
   invariant, and the CEO's. `edge-spool` asks for one signature per attempt. As the edge opens, it is the TLS
   client, so the daemon must allow the *client's* signature form for this key and only that one (T13 draft, OP-9, has the server's).

*Why the edge must wait for `Welcome`:* in TLS 1.3 the client finishes before the server has checked the client's certificate (*recalled*). So a finished handshake does not tell the edge that it was accepted. `Welcome` does.

*Not settled here:* the type of the two keys and where they rest (`spec/crypto.md`, O-31, O-42), and a certificate past its end date (T15, OP-1). Tests use disposable keys.

## 4. Wrong frames, and two links at once

### The order of refusals for a first frame

Steps 1 to 3 and 5 to 6 are SCR-036's. Step 4 is new.

1. `len` is 0;
2. the type is unknown;
3. the type belongs to the other direction;
4. **the type is not the one this side waits for** (`Hello` at the vault, `Welcome` at the edge);
5. `len` is outside 2 to 4;
6. the body is not the one form of a `u16`: cut, longer than needed, above 65,535, or with bytes left over.

Then, at the vault, the version (decision 2). So a first frame that claims 1 MiB is refused at its fifth byte. Each side reads 4 bytes, then 1, then `len` − 1, and so never takes a byte of the next frame.

### The cases

| Case | What happens |
|---|---|
| A wrong or broken first frame at the vault | It closes and sends nothing. An older link is left alone |
| The same at the edge | It closes. A failed attempt: `Backoff::failed`; `Window` is not told, since no link was up |
| A second `Hello` or `Welcome` | The reader closes (SCR-036). At the edge the link was up, so it counts as lost |
| The edge sends before `Welcome` | The edge must not. The vault cannot tell, "because a frame may cross its `Welcome`" (SCR-036, `:131`), so it does not check. It reads the next frame only after it has written `Welcome` |
| The vault sends before `Welcome` | A wrong first frame at the edge |
| The connection ends without a TLS goodbye | A lost link like any other |

### Two links at once

**The newest link counts. When the vault accepts a `Hello`, it ends an older link of the same pinned key first: it reads nothing more from it, writes nothing more to it, and closes it. Then it sends `Welcome`.** High confidence.

**"Older" means: taken earlier from the listening socket.** The time of the `Hello` does not count. *Worked out:* the edge's process stops in the middle of a slow start and begins again, and its second connection comes up. If the `Hello` of the first is
handled only now, it must not end the live link. It is older, so the vault closes it and sends nothing.

The edge opens a new link only after it dropped the old one. So a second one means that the old one is dead and the vault has not noticed. *Worked out:*

- *The newest counts:* the new link is up at once.
- *The older counts:* the edge's attempts at 0, 5, 15, 35 and 75 s are all refused. The vault drops the old link after 120 s, and the attempt at 155 s succeeds. Every crash of the edge's host costs that. Without a timer at the vault it lasts for ever.

*What would change it:* an edge that wants two links with one key.

Only an *accepted* `Hello` ends the older link. A wrong pin, a wrong frame or a version that does not fit must not. Two edges with two keys (B3.3 has a second one as an option) have one link each.

**Records in flight on the old link** (SCR-043):

- At the edge they all wait again, and the first one takes its step. `Window::link_down` does it. T15d4 calls it before it opens the next link, so `link_up` never meets a link that is still up.
- At the vault a record that had arrived whole may finish its commit. What happens to a record that had not is SCR-054's.
- **The vault answers a record only on the link on which it came, or not at all.** An old `Ack` on the new link would, while the edge is writing that record again, end a good link (the ruling R7 of T15d1).
- The same record may arrive again while its first commit still runs. One row must come of it: the removal of repeats and the commit are one step (T17a). The second copy gets the `Ack`.

*A cost:* two running edges with one key, for example a copied host, close each other's link every few seconds. The vault counts links that were replaced within 30 s of their last byte (one `PING_EVERY`, *judgment*), and the operator is told. It is a fault or a theft.

**Unfinished handshakes at the vault: at most 4 at once.** A fifth closes the oldest unfinished one. The edge needs one or two. 4 is *judgment*.

## 5. `Ping`, silence, and the times

`Ping` goes from the edge to the vault and `Pong` back (SCR-036, decision 3). So the edge asks, and the vault can only notice silence.

### The rules

1. **The edge sends a `Ping` every 30 s from `Welcome` on,** also when other frames flow. It goes between two frames, never inside one. If the writer is busy, one `Ping` waits, never more. SCR-054 allows it between two pieces of a record. It need not go there: rule 3 counts the bytes of a record that is being written. It must not wait for the *first* read of the file (SCR-044), in which no byte moves. So T15d2 gives the port a step of its own for that read, before it takes the writer.
2. **The vault answers a `Ping` with a `Pong`, and no commit, migration or open answer delays it.** So its reader never waits for a commit: it reads on while a record is committed. It remembers *that* a `Pong` is owed and not how many: one `Pong` may answer several `Ping`s. A peer that sends `Ping` without end then
   costs no memory (INV-5). A `Pong` that nobody asked for is ignored.
3. **Silent.** Each side ends the link when no byte has arrived for 120 s. Any byte counts, not only a `Pong`. At the edge the time counts from the later of two moments: the last byte that arrived, and the last time that the connection took bytes of a `Deliver` or a `DeliverPiece`. **Before a side ends a link because nothing arrived, or because a frame or the next frame of a record is late, it first reads what has already arrived.** So bytes that lay there while it was held up, by a slow disk for example, still count.
4. **Stuck.** Each side ends the link when bytes wait to be written and the connection has taken none for 120 s, whatever arrives meanwhile. Waiting in `flush` counts as bytes that wait to be written.
5. **A frame that has begun** must be whole 60 s after its first byte (ruling R2 of T15d1), on both sides, for every frame. The same 60 s are the deadline that SCR-054 sets between two frames of an unfinished record. What already lies there when the time is over still counts, as in T15d1.
6. **The start:** 30 s from the first step of the connection to the last byte of `Welcome`, at the edge; from the accepted connection to the last byte of `Hello`, at the vault.
7. **A missing `Ack` ends nothing,** however long.

| Other ways | Why not |
|---|---|
| `Ping` only when nothing else flows | The vault may then hear nothing for long while it sends itself. It saves a few bytes |
| The edge waits for *its* `Pong` | A long frame from the vault stands before the `Pong`, and a good link would end |
| TCP's own keepalive or user timeout | It asks the other kernel and not the process, so a vault that hangs looks alive. turmoil cannot test it |
| A time limit for `Ack` | Forbidden by SCR-043 (`:671`) |
| `Ping` from the vault too | A new frame. The vault loses only a little memory by waiting |

*What would change the rules:* a port that gives the writer back between two pieces, so that `Ping` always goes in time. Then the exception in rule 3 is hardly needed, and does no harm.

*Why the exception in rule 3.* While a long record goes out, a `Ping` may have to wait and the vault has nothing to say. A `Ping` does not count as progress: a dead connection still takes 5 bytes into its buffer. The frames of a record are safe to count, because at most four records are in flight.
*Why rule 4 besides rule 3.* A vault that writes but never reads would keep rule 3 content for ever.

### Does anything stop mail for ever, or take work for death?

| Case | What happens |
|---|---|
| The network goes silent, nothing being sent | Rule 3 after 120 s; the next attempt 5 s later |
| It goes silent during a body | The buffer fills, no piece is taken: rules 3 and 4, 120 s after the last piece |
| The vault stops reading, its host still up | The same. Without a body in progress, `Ping` stays unanswered: rule 3 |
| The vault stops reading and keeps sending | Rule 4, once the buffers are full. Small records fit into them; then nothing here ends the link, and SCR-043's duty 5 tells the operator |
| A long commit, or a migration while the link stands | `Pong` arrives. **The link stays** |
| A migration before `vault-core` listens (B3.2, step 3) | Refused connections, and the wait grows to 600 s |
| A body of 604 s | Pieces are taken all the time. The link stays |
| Four records without an `Ack`, and `Pong` arrives | The link stays, by SCR-043. Nothing here ends that state. SCR-043's duty 5 tells the operator; its time is still T15d2's |

A vault that lies is not covered and need not be: it could as well send `Ack` and throw the mail away.

### The numbers

**No source gives one. All are *judgment*: starting values.** Medium confidence. *What would change them:* the pilot's link, a home line below 0.14 Mbit/s, or false ends in the counters.

| Name | Value | Arithmetic (*worked out*, sizes *by script*) |
|---|---|---|
| `HANDSHAKE` | 30 s | About four round trips with WireGuard's own. It leaves room for lost packets and a slow signature from `edge-keyd` |
| `PING_EVERY` | 30 s | 2,880 a day. A quarter of `SILENT`, so one slow answer ends nothing |
| `SILENT`, also for "stuck" | 120 s | A `Ping` may go up to 30 s after the last piece and stands behind what the edge's send buffer holds. So 90 s are left to empty it: see below. SCR-043 (`:667` to `:671`) *measured*, for a silent hour, timers of 30, 60 and 120 s: 385, 216 and 114 deliveries begun in vain; the backlog gone 36.5 to 120.0, 64.4 and 86.2 s after the return |
| `FRAME` | 60 s | The largest frame of any type, 1,048,580 bytes, takes 8.4 s at 1 Mbit/s (SCR-043's slow link) and 33.6 s at 0.25 Mbit/s. The slowest link that works is 0.14 Mbit/s |

- **The edge limits the send buffer of the socket to 256 KiB.** The card that writes the connector does it, because T15d4 works over any stream and cannot set a socket option. `rustls` holds up to 64 KiB more (`common_state.rs:1152`), and what lies there counts as written: 320 KiB in 90 s need 0.029 Mbit/s. At 1 Mbit/s the 256 KiB empty in 2.1 s. Linux may let the buffer grow to about 4 MiB by itself (*recalled*). That takes 33.6 s at 1 Mbit/s, and below 0.37 Mbit/s a
  good link would end after every long body, so that body would never be delivered. The limit costs speed on fast, distant links: about 42 Mbit/s at 50 ms.
  *Amended 2026-12-30:* the figures of 320 KiB, 2.1 s and 42 Mbit/s are replaced, see [Amendment 1](#amendment-1-ruled-by-the-cto-on-2026-12-30).
- *Outage.* The longest wait after the vault is back is 600 s, plus at most one attempt of 30 s. Three days are 438 attempts if each fails at once and 418 if each takes 30 s.
- *B1.3.* A quiet link holds no frame and wakes each side about once in 30 s. The idle CPU was not measured.

**Constants, not settings.** They stand in `inkfold-evp`, because `PING_EVERY` on one host and `SILENT` on the other belong together. The functions still take them as arguments, as T15d1 does (ruling R3), so tests use their own. No operator setting:
a wrong pair would break the link. A later release may change them within the rule of Change 4.

*The clock* is tokio's, as ruled for T15d1 (R4). B5.9's "`CLOCK_BOOTTIME`" still needs its own request.

## 6. The two state tables

**The edge.** `P` is its `proto`. "End" means: drop the connection, `Window::link_down(now)` (T15d1's call does it), then `Backoff::failed`.

| State | Event | Action | Next |
|---|---|---|---|
| Off | Configuration verified (INV-8) | | Opening |
| Opening (`HANDSHAKE` runs) | TLS done and the vault's pin fits | Write `Hello { P }` | Greeting |
| | Refused, broken, wrong pin, time over | Close, `failed` | Waiting |
| Greeting (the same time runs on) | `Welcome { P }` | `Backoff::succeeded`; hand the stream to T15d1, which calls `link_up` | Up |
| | `Welcome` with another number | Close, `failed`, the notice with both numbers | Waiting |
| | Any other frame, a refusal, the peer closes, time over | Close, `failed` | Waiting |
| Up | 30 s since the last `Ping` fell due | A `Ping` is owed; written between two frames | Up |
| | `Ack`, `Nack`, `KeyBundle`, `Pong` | As T15d1 | Up |
| | A refusal, a second `Welcome`, the peer closes, silent, stuck, a frame over its time, other pins in force | End | Waiting |
| Waiting | `Backoff::wait()` is over, counted from the failure | | Opening |

**The vault,** for each connection. N is its newest `proto`.

| State | Event | Action | Next |
|---|---|---|---|
| (listening) | Configuration verified, and it pins at least one edge; databases checked (B3.2) | Listen on `wg0:7443` | |
| | A connection, and 4 are unfinished | Close the oldest unfinished one | Securing |
| Securing (`HANDSHAKE` runs) | TLS done with a pinned edge key K | Read nothing before this | Greeting |
| | Wrong pin, broken, time over | Close | gone |
| Greeting (the same time runs on) | `Hello { p }`, p is N, or p is N−1 and not 0 | End the older link of K; then write `Welcome { p }` | Up |
| | The same, but K has a link that was taken from the socket later | Close, send nothing | gone |
| | `Hello` with another number | Write `Welcome { N }`, close; count it | gone |
| | Any other frame, a refusal, the peer closes, time over | Close, send nothing | gone |
| Up | `Ping` | A `Pong` is owed (yes or no, not a count) | Up |
| | Other frames of the edge | To their owners. Answers go out on this link only | Up |
| | A refusal, a second `Hello` | Read nothing more. Answer what came whole before it (SCR-043, `:654`), for at most `SILENT`, when the edge would leave anyway; close | gone |
| | Silent, stuck, a frame over its time, other pins in force, the peer closes | Close | gone |
| | A migration ends | Close once (SCR-043, sentence (9)) | gone |
| | A newer link of K was accepted | Read and write nothing more, close | gone |

When the vault closes after `Welcome { N }`, the edge has sent nothing since its `Hello`. So no unread byte is left that could make the close destroy the `Welcome` on its way (*recalled*: TCP resets a connection that is closed with unread bytes).

## Proposed text

### Change 1: B5.3, the two frames

- **Now:** "`Hello { proto: u16, edge_id: [u8; 16] },`" — **Proposed:** "`Hello { proto: u16 },`". `Welcome` stays. (With option B nothing changes here.)

### Change 2: B5.3, after the text of SCR-036

`Hello` and `Welcome` leave SCR-036's list of reserved numbers. Added:

> `len` is 2 to 4 for `Hello` and for `Welcome`.
>
> `edge-spool` opens the connection, and the vault listens on `wg0:7443` only. The vault's side keeps the WireGuard tunnel open with a persistent keepalive, because the edge cannot reach a vault behind NAT otherwise. There is one connection at a time for each EVP key of an edge. Both sides use TLS 1.3 without resumption or early data, and each checks the other's pin and its handshake signature (INV-9). The
> EVP keys are used for nothing else. A connection ends when other pins come into force.
>
> The edge sends `Hello` with the `proto` it speaks. If the vault speaks it, it answers `Welcome` with the same number, and the link is up. If not, it answers `Welcome` with the newest number it speaks and closes. For the edge a `Welcome` with another number than
> its own is a failed attempt. A first frame of another type is refused before its length is compared with its limits and before its body is read.
>
> When the vault accepts a `Hello`, it first ends an older link of the same edge key. Older is the one that it took from the listening socket earlier; a `Hello` on a connection older than the link that is up is closed without a `Welcome`. It answers a record only on the link on which the record came. For each edge key the vault works on at most four records at a time, those of ended links included. It answers a further one with `Nack`. A copy of a record that it is still committing takes no further place: it drops the body and answers when that commit has ended. It keeps at most 4 connections that have not finished their `Hello`; one more closes the oldest of them.
>
> The edge sends a `Ping` every 30 seconds, between two frames; from the first byte of a record's `Deliver` it may wait for the last byte of that record, and then goes before the next `Deliver`. The time in which the edge reads and checks a file before that first byte does not hold it back. The vault answers with `Pong` and does not wait for a commit, a migration or an open answer. While a record is committed, the vault goes on reading. One `Pong` may answer several `Ping`s.
>
> Either side ends the link when no byte has arrived for 120 seconds; at the edge, bytes of a `Deliver` or a `DeliverPiece` that the connection took count like bytes that arrived. Before a side ends a link because nothing arrived, or because a frame or the next frame of a record is late, it first reads what has already arrived. Either side ends the link when it has bytes to write and the connection has taken none for 120 seconds. A frame
> is whole 60 seconds after its first byte, or the link ends; the same time runs between two frames of an unfinished record. The start, up to the end of `Hello` or `Welcome`, has 30 seconds. A missing `Ack` never ends a link.

### Change 3: B5.3, "Semantics", sentence (1) of SCR-043

- **Now** (`scr/043-evp-sending-rules.md:525`)**:** "The wait starts again at 5 s after `Welcome`, and not before;"
- **Proposed:** "The wait starts again at 5 s after a `Welcome` that carries the edge's own `proto`, and not before;"
- **Why:** otherwise two versions that do not fit meet every 5 s for ever. No rule that SCR-043 measured changes.

### Change 4: B7, the first bullet

- **Now** (`spec/SPEC.md:990`)**:** "EVP carries `proto: u16`. The vault accepts N and N−1. Unknown frames close the connection."
- **Proposed:** the same, and: "The first `proto` is 1, and 0 is never one. A new frame, or a change of a frame, its limits or its rules, is a new `proto`; frames accepted before the tag `contracts-v1` belong to 1. Only a minor release raises it, and by one at most. The times of B5.3 (the start, the `Ping`, a silent or stuck link, a frame) are not part of `proto`. A release may change them if its `Ping` interval is
  at most half of the silent time of the release before, and its silent time at least twice that release's `Ping` interval."
- **Why the last two sentences:** the vault is upgraded first, so either side may be the newer one, and each needs the other's old times to fit.

### Change 5: B3.1, the column "Network"

| Process | Now | Proposed |
|---|---|---|
| `edge-spool` | "`wg0:7443`" | "`wg0:7443` out, Unix sockets" |
| `vault-core` | "…; `wg0:7443`; 443 out" | "…; `wg0:7443` in; 443 out" |

## Which card builds what

| Card | Part | Waits for |
|---|---|---|
| **T15d4, first half** | In `inkfold-evp`: the two frames in the codec, the read of a first frame, the constants, the choice of the version as a pure function. Pure code | This request only |
| **T15d4, second half** | In `edge-spool`: attempts and the start in a new module, over any stream and a connector that the caller passes; `Ping` and rules 3 and 4 **inside** T15d1's module `link`, see below. turmoil | T15d1; `turmoil` at G3. Without TLS, as T15 plans it |
| T15b | The two TLS configurations and pins, conditions 1 to 3 of decision 3 | SCR-037 part 2, group D; the provider |
| T13b | The edge's EVP key and its one operation, with a time limit well below 30 s: `rustls` calls the signer and waits (T13 draft, OP-7) | SCR-051; the key's type |
| T17b | The vault's table | The first half; SCR-054; T17a |
| T20 | The socket on `wg0:7443` | T17b, T15b |
| T15d2 | Whether a `Ping` goes between two pieces, and the port's first read as a step of its own. Test: a first read that takes 300 s: the link stays, and `Ping`s go out meanwhile | SCR-054 |
| T28 | `edge-spool` connects and never listens or accepts; `vault-core` the reverse on `wg0` | Its card |
| T44d, T44e | "EVP round trip" (a link that is up, a `Pong` younger than `SILENT`, both `proto` numbers); the keepalive, with a test that the generated vault configuration has it; on the edge only the UID of `edge-spool` may open `wg0:7443` | Running hosts |
| The part of T15 that lets `main` open the link (no card written yet; the CTO's working ruling) | The connector: TCP to the vault, the 256 KiB, TLS around it | T15b |

`main` of `edge-spool` still opens nothing until the signed configuration exists (INV-8).

**What T15d4 changes in T15d1's module `link`** (on branch `90-t15d1-link` at `166d863`, not merged). That loop owns every read and the only writer, and its port holds the writing half during a `Deliver`. So `Ping`, "silent" and "stuck" cannot be added from outside:

- the loop puts a thin wrapper around the writing half before it lends it to the port. The wrapper notes when a write began to wait and when the connection last took a byte. It is the one place that sees "a piece was taken", and the port needs no new call;
- the loop notes the time of each read, and waits for three more things: the next `Ping`, "silent", "stuck". When one of the last two ends the link, the port's unfinished *deliver* is dropped;
- it takes `PING_EVERY` and `SILENT` as arguments beside the deadline and the capacity;
- a `Welcome` in the running loop is a second one: it ends the link with a reason of its own, as "silent" and "stuck" do.

T15d1's card forbids "sending a `Ping`"; that ends with T15d4. **Its tests, read on that branch, for the `test-deletion` gate. None is dropped:**

| Test | What changes |
|---|---|
| All of `edge-spool`'s `link` tests, through `Link::new` in `fakes.rs`, `records_are_taken_from_the_port_while_there_is_room` and `a_record_that_did_not_fit_is_kept_over_a_connection_and_offered_again` | Only the call of `Link::new`. They pass `Duration::MAX` for `PING_EVERY` and `SILENT`: `within` sets no timer for a time beyond the clock. So no `Ping` stands in the fake port's filler, and their claims and bodies stay. Test 9 below is "four records for three days" with a `Ping` |
| `after_every_end_the_first_record_waits_and_the_others_go_at_once` (`ends.rs`) | Its list of ends gains the new ones: silent, stuck, a second `Welcome`. It would pass without them, and its name would be false. The new cases need a `Link` with real times, since `fakes::link` passes `Duration::MAX`, which is added with `saturating_add` |
| `inv_5_a_refused_frame_ends_the_link_and_what_is_behind_it_stays_unread` (`reading.rs`) | `0x81` with a `len` of 33 is now `Length`. A number that stays unknown, `0x84`, takes its place for `UnknownType` |
| `each_of_the_256_types_is_known_in_one_direction_at_most` (`inkfold-evp`, `tests/frame/refused.rs`) | The tables `EDGE` and `VAULT` gain `0x01` and `0x81` with 2 to 4 |
| `inv_5_a_length_outside_the_limits_of_its_type_is_refused_at_five_bytes` (the same file) | Reads the same two tables, so it gains two rows. Its body stays |
| `inv_5_a_refused_header_leaves_what_is_behind_it` (`tests/incoming.rs`) | With a `len` of 33, `0x81` is now `Length` and `0x01` is `WrongDirection` |

The generators of `tests/frame/properties.rs` and `tests/incoming.rs` do not fail, but should gain the two frames. The tests that name `0x02` and `0x07` as unknown are SCR-054's.

## Vectors and tests

**Vectors** (`vectors/evp.json`, still owed; made by a second implementation): the table of decision 2, and these.

*Refused by the vault as a first frame, by script:* `00000000`, `02000000 01` (little-endian), `00000001 01`, `00000005 01` (length); `00000002 03`, `00000002 00` (unknown type); `00000002 81 01` (direction); `00000001 06`, `00100000 04` (wrong first frame, no body
read); `00000003 01 8000`, `00000003 01 8100`, `00000004 01 818000` (longer than needed); `00000004 01 808004` (65,536); `00000003 01 0100` (left over); `00000002 01 80`, `00000004 01 ffffff` (cut).
*By the edge:* `00000001 88`, `00100000 85` (wrong first frame); `00000002 01 01` (direction). Every shorter beginning of a valid frame is "more bytes are needed".

**T15d4** (paused clock, `duplex` streams; values passed in):

1. our writer against the vectors; the fuzz target `evp_frame` reads both frames;
2. `Welcome` in the same packet as an `Ack`: the `Ack` reaches T15d1;
3. each row of the edge's table once, with the calls to `Backoff` and `Window` in order. A lost attempt calls no `Window` function;
4. versions that do not fit: the waits are 5, 10, 20 … 600 s and never start again at 5; the notice has both numbers; no byte follows `Hello`;
5. `inv_5`: a first frame that claims 1 MiB: at most 5 bytes are read;
6. a silent link ends at 120 s, not 2 ms before; with a `Pong` every 119 s it stays. The clock passes 120 s while a `Pong` lies in the pipe: the link stays;
7. a body whose pieces are taken for 604 s, with nothing arriving: the link stays. The same body, stuck: it ends 120 s after the last piece;
8. a vault that writes and never reads: rule 4 ends it. The pipe must be smaller than the record, or nothing is stuck. The same while the edge waits in `flush`. One that takes `Ping`s and says nothing: rule 3;
9. four records without an `Ack` for three days, with `Pong`: the link stays;
10. a `Ping` falls due during a frame: it follows that frame, and only one does;
11. turmoil: partitions, a three-day outage, duplicates (B10.3), reconnects.

**T17b:** N = 1 accepts 1 and refuses 0 and 2; N = 2 accepts 1 and 2; each row of its table; `Pong` while a commit is blocked, also to a `Ping` that stands behind the next `Deliver`, and during a migration; a `Ping` that lies unread when its 120 s are over keeps the link; a reader that is held for 70 s after a piece, with the next pieces waiting: the link stays; 10,000 `Ping`s from a peer that does not read: memory stays flat; a second link: the old one gets no byte more, the record whose commit was running is stored once,
its answer is dropped, and the copy that the edge sends again on the new link gets the `Ack`; a link replaced while four commits hang: a new record gets a `Nack`, a copy of one of the four gets its `Ack` after the commit, and never more than four are held; a late `Hello` on an older connection leaves the live link; a refused `Hello` leaves the old link; a fifth unfinished handshake.

**T15b:** `inv_9`: a wrong key on each side, and no frame is read; the pinned certificate with a signature by another key, on each side, is refused; a second connection shows both certificates again (it fails with the defaults of `rustls`); TLS 1.2 is refused.

By hand, for the pull requests: count `Ping` as progress; drop rule 4; restart the wait at every `Welcome`; let the older link win. Each must fail a test.

## Where this touches SCR-054 (the bytes of `Deliver`)

SCR-054 sends a record in pieces and allows a `Ping` between them, so no frame is above 1 MiB. What is left:

1. **The reader never waits for a commit** (rule 2). SCR-054 bounds what the vault holds meanwhile: the small fields of at most four records; the number is SCR-054's. Ours never sends a fifth; at one, the vault closes the connection (SCR-054).
   *That bound is for one link.* A commit that still runs for a link that was replaced comes on top, and the same record may already be there again. Change 2 bounds them.
2. **`FRAME`, 60 s,** is the number for its deadline between two frames of a record.
3. **`proto` 1** includes what SCR-054 fixes, if it is accepted before `contracts-v1`.
4. **When the vault may answer** a record whose body is still going out (R7) stays with SCR-054.

## What this does not settle

`Deliver`; `OutStatus`, `Submit`, `Directory`, `Feedback`; the codes of `Nack` and a bound for `retry_after_s`; the time after which four unanswered records are reported (T15d2); the types and places of the keys; a certificate past its end date; how `edge-out` gets `Submit`; the fields of the signed configuration
(SCR-033) that give the address and the pins; the state report of a restored vault (ADR-007 and ADR-016, proposed); a single-host install over loopback (ADR-012, proposed, deferred); `CLOCK_BOOTTIME`.

## Effects elsewhere

- **SCR-036:** `Hello` and `Welcome` are no longer reserved. Its rules on them stand. **SCR-043:** sentence (1), by Change 3.
- **ADR-014, point 5 (proposed),** has the vault dial, and would change one word. Its order, the edge's configuration first, still works: the edge tries until the vault listens, at most 600 s after. A restart of `edge-spool` tries at once.
- **ADR-007 (proposed)** adds content to both frames. That content goes into a frame after `Welcome`, as SCR-036 says already.
- **T02** (`plan/tasks/T02.md:53`) lists `edge_id` with B5.3 as a source. With A only the proposals still use it. No crate on `main` has the type.
- **T15** (OP-6, OP-8), **T17** (OP-8, OP-10, OP-12) and **T20** take their answers from here.

## Points for the CTO

The recommended answers are the CTO's rulings of 2026-12-29, accepted with this request.

| # | Point | Recommended | Confidence |
|---|---|---|---|
| P1 | Who opens | The edge; the vault listens and keeps the tunnel open | Medium-high |
| P2 | One link for each EVP key; `edge-out`'s way to its frames stays open | Yes | High |
| P3 | `edge_id` in `Hello` | Leave it out (A) | Medium |
| P4 | First `proto` 1, 0 never; what raises it | As decision 2 | High |
| P5 | Versions that do not fit | `Welcome` with the vault's number, then close; a failed attempt | High |
| P6 | Nothing signed or repeated; the five conditions | Yes | High; not reviewed by a cryptographer |
| P7 | Two links | The newest, by the order of the listening socket; no answer crosses | High |
| P8 | The rules of `Ping`, silent and stuck | As decision 5 | High |
| P9 | The numbers 30, 30, 120, 60 s, 4 handshakes, 256 KiB | Starting values, constants | Medium |
| P10 | The EVP key of the edge in `edge-keyd`: the stricter reading of INV-2 | Yes | High |
| P11 | T15d4 changes T15d1's loop and the tests listed above | Yes | High |

**The CEO's:** nothing is needed to accept or build this with test keys, if P10 is ruled as recommended. Later, as always: hosts and their WireGuard settings, live keys, DNS, real mail.

## Decisions row

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-055 accepted: the start and the life of the edge-to-vault link. `edge-spool` opens the link and the vault listens on `wg0:7443` and keeps the tunnel open; one link for each EVP key; `Hello` and `Welcome` carry `proto` only, the first is 1; a vault that does not speak the edge's version answers with its own and closes, and that is a failed attempt; nothing is signed inside the pinned mutual TLS; the newest accepted link counts and an answer never crosses links; `Ping` every 30 s, 120 s for a silent or stuck link, 60 s for a frame, 30 s for the start; these times are not part of `proto`; at most four records in work for each edge key, those of ended links included. | CTO, under the CEO's delegation | Without it a silent link stops all mail for ever (SCR-043). One independent check, with a model of the rules and its own codec ("accept after four must-fixes"). A delta read found that a slow first read of a file, and a slow disk at the vault, could end a healthy link at every try; both are cured in this text. | The vault opens; `edge_id` kept; to close without a word when versions do not fit; the older link counts. | The numbers are judgment; no real link has run them. Protected parts (EVP semantics; B7). Not reviewed by a cryptographer. |

## Not checked

- The author ran only `example.py`: no link, no TLS, no turmoil. The check ran a model of the timers, without TLS and without TCP's own repeats. postcard was not run on the two frames; SCR-036 measured the same rule for `u16`.
- TLS 1.3, TCP, the Linux buffer sizes, WireGuard's keepalive and NAT times are *recalled*. No RFC or manual was opened.
- `rustls` 0.23.49 was read and not run. It is not in `Cargo.lock`, so T15b must look again at the version it adds.
- `ADR-001` and `ADR-013` were searched for the link, not read whole. SCR-054 was read in part, as a draft; it was accepted later the same day.

## Amendment 1 (ruled by the CTO on 2026-12-30)

From the measurement of card T15g3b (L-8). Section 5 stays as written above; these figures replace its own. The edge still asks the socket for 262,144 bytes.

| Section 5 says | It is | The sum |
|---|---|---|
| 320 KiB in flight, 0.029 Mbit/s in 90 s | 653,128 bytes taken by `write`, 0.058 Mbit/s | see below the table |
| At 1 Mbit/s the 256 KiB empty in 2.1 s | about 4.2 s, worked out | 524,288 × 8 / 1,000,000 bit/s = 4.19 s |
| About 42 Mbit/s at 50 ms | about 84 Mbit/s, worked out | 524,288 × 8 / 0.05 s = 83.9 Mbit/s |

The test measures what `write` took before it stopped, which counts the buffers of both ends. Measured in CI on Linux, both processors: 653,128 bytes. The sender's side alone is worked out as at most 589,824 (524,288 + 65,536) and was not measured. The test holds 1,048,576: 1,048,576 bytes in 90 s is 0.093 Mbit/s, below 0.14. At 653,128 bytes in 90 s the rate is 0.058 Mbit/s, below 0.14, so `SILENT` 120 s stands (ruled by the CTO, 2026-12-30).

A host whose documented limit on a socket's send buffer is lower gives a lower bound. Nothing else of this request changes.

