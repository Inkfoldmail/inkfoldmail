# SCR-084: The client's handshake signature between `edge-spool` and `edge-keyd`

- Status: **proposed.** Nothing here is in force. An independent check (Fable 5.2, 2026-12-29) confirmed every byte and said "accept after changes"; its findings and the CTO's rulings on them are in this text. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B2.4, one sentence; B3, one line of the drawing; B3.4 (the section of SCR-051); B5.3, three sentences in the text of SCR-055. Outside the spec: one sentence of SCR-051, section 5, for three deadlines (decision 6)
- Protected parts touched: **EVP semantics (B5.3, in B0.9), by Change 4,** the type of the two keys and their certificates. SCR-055's sentence "The EVP keys are used for nothing else." stays as it is. The rest is not in B0.9's list, but it fixes what a key signs, so it is handled as protected. INV-2, INV-5, INV-7 and INV-9 and B6.5 are applied and not changed
- Human review needed: the CTO under the CEO's delegation, after an independent check of the whole text. A cryptographer's (B6.9), owed before real mail
- Sources, **accepted**: B2.4, B3, B5.3, B6.5; SCR-036; SCR-051, Parts 1 and 2; SCR-055; SCR-057; SCR-059; the CTO's rulings of 2026-12-29 on T15g (OP-10) and on the link cards (Q5, Q7, Q8; no row in the decisions log yet)
- Sources, **no authority**: SCR-083 (proposed with this one); cards T13 and T15; `spec/crypto.md`, K-44, K-54, O-31, O-42 (a draft)
- Sources, **outside**, read on rfc-editor.org on 2026-12-29: RFC 9846, 4.5.2, and RFC 8446, 4.4.3; RFC 8448, 6; RFC 8032. The repository quotes none of the first three. `rustls` 0.23.49, read and not run

*Measured*: a result of the drafter's script. *Read*: in the source named. *Worked out*: a sum or a step of logic. *Recalled*: memory. *Judgment*: opinion. Bytes are hexadecimal.

## Summary

`edge-spool` opens the link to the vault as the TLS client, and its private key stays in `edge-keyd` (SCR-055, condition 5). No accepted frame lets it ask for the signature: `SignTls` is the server's, for `edge-smtpd` and the key of port 25. This request adds one question, `SignLink`, and one answer, `LinkSignature`. The daemon builds the client's text itself and signs it with a key of its own for this link. Both keys of the link are Ed25519. It also gives the time limits of the two processes as one table. It unblocks T15b3 and T13f.

## Decision 1: a request number of its own

| Option | Result |
|---|---|
| **(a) `0x15` and `0x95` (recommended)** | The same bytes never mean two signatures. A reader that gets the frame on the wrong socket does not know it |
| (b) `SignTls`, read by the role of the caller | No new frame. But then the UID alone decides between the server's and the client's text, and one mistake in the roles gives the wrong signature with a valid frame |
| (c) `SignTls` with a field for the side | The caller names the side. The daemon must check it against the role, and a check can be forgotten |

*Judgment*, high confidence. `0x14` and `0x94` stay reserved for opening submissions. `0x15` and `0x95` are used nowhere: `scr/`, `crates/`, `plan/` and `docs/` were searched.

## Decision 2: the type of both keys is Ed25519

**The spec names it.** B6.5, "Signatures": "Ed25519 now." It names other types only for uses of their own: ECDSA P-256 for device certificates (B5.11), ES256 for Apple's push token (B5.8), and RSA-2048 beside Ed25519 for DKIM (B5.4).

| | Ed25519 (**recommended**) | ECDSA P-256 |
|---|---|---|
| In the spec | B6.5, for signatures as such | B5.11, for device certificates |
| In the code | `edge-keyd` loads it, and `rustls` checks it as scheme `0x0807` (T13a) | The same, `0x0403` |
| A signature | Always 64 bytes. No random number is needed to sign (RFC 8032) | DER, of varying length. A bad random number gives the key away (*recalled*) |
| A key in a chip | Few TPMs have it (*recalled*) | Common (*recalled*) |

*Judgment*, medium confidence. What would change it: a wish to keep one of the keys inside a TPM (O-31), or the cryptographer. Then the frames below change with it, because they have no field for a scheme; both ends come from one release, so that costs a request and no migration.

It is one type for **different** keys, one for each edge and one for the vault. The key exchange of the link stays as it is ("prefer X25519MLKEM768", Appendix A). The signatures are not post-quantum, as B6.5 has it for now.

## Decision 3: the frames

The form, the order of checks and the turn are those of SCR-051, sections 1, 5 and 6.

| `type` | Frame | Fields, in order | `len` | Largest frame |
|---|---|---|---|---|
| `0x15` | `SignLink` | `transcript_hash` (byte string) | 34 to 50 | 54 |
| `0x95` | `LinkSignature` | `signature: [u8; 64]` | 65 | 69 |
| `0x9f` | `Refused` | `code: u8`, the table of SCR-051 | 2 | 6 |

- **`transcript_hash` has 32 or 48 bytes,** the output of SHA-256 or SHA-384. 33 to 47 bytes fit the frame, and the daemon answers them with code 3. Fewer than 32 or more than 48 do not fit `len`, so no count needs a check of its own (*worked out*).
- **There is no `scheme`.** The key has one type and that type has one scheme. There is nothing for the caller to choose.
- **There is no key, name or side in the frame.** The role that the UID gives picks the key.
- **The budgets, header included:** 54 bytes for a request, 69 for an answer, fresh for each frame.
- **Each reader knows its own rows only.** The daemon's reader for `edge-spool` knows `0x15` and nothing else, so `SignTls`, `SignSeal` and `SignDkim` are unknown there. `0x15` is unknown to its readers for `edge-smtpd` and `edge-out`, which do not change. The reader in `edge-spool` for this socket knows `0x95` and `0x9f`.
- In the code `signature` is two arrays of 32 bytes, as `edge_sig` is.

*Why the hash and not the message:* as in SCR-051, section 7. With the hash alone no request can ask for another kind of signature.

## Decision 4: what the daemon signs

**The text, 130 or 146 bytes:** 64 bytes `20`; the 33 letters `TLS 1.3, client CertificateVerify`; one byte `00`; the hash. Signed with PureEdDSA (RFC 8032, Ed25519), scheme `0x0807`.

- **The daemon builds the text from the hash and signs nothing else with this key.** No frame carries a text.
- **The key is the link's alone.** It has a type of its own in the code, so that no path leads from the role `edge-spool` to the key of port 25, or from the other roles to this one. **Whenever the daemon loads a key, it compares the public half of this key with those of all its others:** port 25, DKIM, the edge seal and the submission key. If one is the same at the start, it does not start. If a key that comes later is the same, the daemon refuses that key. Later ones do come: a new seal key with every epoch, new DKIM keys, a submission key each week.
- **It has its own limit, connections and audit entry** (operation `SignLink`). Requests of one role never use up the limit of another.
- **There is no exception, not even for its own certificate** (P4, ruled by the CTO). So SCR-055's "The EVP keys are used for nothing else" and "only that one" hold to the letter.

**The certificates of both sides.** TLS needs one from each side, and a certificate has a field for a signature. **For the edge's key and for the vault's that field is a fixed filler, 64 bytes `00`, and no verifier reads it** (SCR-083, decision 2).

| | Who makes the certificate |
|---|---|
| The edge | The step of `edge-keyd` that makes the key (T13d), from the public half alone |
| The vault | The step that makes the vault's key, on the vault, in the same way. No card has it yet, and where that key rests stays open (O-31) |

- Both algorithm fields name Ed25519, because the library compares them (*read*: `rustls-webpki` 0.103.17, `cert.rs:90`). It does not check the signature when it reads a certificate (*read*, not run).
- Only the public key varies: serial number, names and dates are fixed, and there is no extension. T13d gives the bytes.
- **A condition for T15b1 and T13d:** a test shows that the pin verifier accepts such a certificate. **If the locked `rustls` cannot, the card stops and reports.**
- *The cost:* common tools call such a certificate broken. The operator's guide says so.

**In `edge-spool`,** `rustls` hands its signer the whole message (*read*: `client/tls13.rs:1373` to `:1376`). The signer compares the first 98 bytes with the client's text, refuses any other, checks that 32 or 48 are left, and sends those. It offers `0x0807` only, and only if the vault asked for it.

**When a signature is asked for.** The TLS client signs only after it has checked the vault's certificate, handshake signature and `Finished` (*read*: `client/tls13.rs:1270`, `:1287`, `:1441`, `:1500`). So with the pin check in place, somebody on `wg0` without the vault's key cannot make the edge ask the daemon.

**What a taken-over `edge-spool` can do** (not reviewed by a cryptographer).

- It can finish handshakes as this edge towards the vault, from any machine, for as long as it reaches the daemon. SCR-055 has counted that already: "once a link stands it can send any frame".
- It gets no key, no server's signature, no seal and no DKIM signature.
- A signature covers one handshake, with the vault's fresh random value in it, so none can be made ahead (*recalled*).
- After it has lost the daemon it cannot open a new link, because the vault gives no tickets (SCR-055, condition 2). A link that is open stays until the vault takes the pin out (condition 4).

A taken-over `edge-smtpd` gets nothing here: it cannot pass the directory `keyd-spool`, and it has another UID (SCR-059).

## Decision 5: the order of refusals in `edge-keyd`

That of SCR-051, section 8, for this role:

| # | Refused | Answer | The connection |
|---|---|---|---|
| 1 | a UID that is not `edge-spool`'s; too many connections of this role | none | closes |
| 2 | a broken or unknown frame, in the order of SCR-051, section 5: `len` 0 or above 50; the type; `len` below 34; the body. Every other request is an unknown frame here | none | closes |
| 3 | more requests than the limit. Every whole request counts, refused ones too | 2, over the limit | stays |
| 4 | a hash that has neither 32 nor 48 bytes | 3, wrong value | stays |
| 5 | the audit entry cannot be written, or signing fails | 4, failed | stays |

**A request that the audit cannot count gets code 4, whatever else is wrong with it.** The daemon never sends code 1 here: `SignTls`, `SignSeal` or `SignDkim` from `edge-spool` is an unknown frame, and the connection closes. The audit then has an entry for a broken frame of this role (*read*: `converse` in `serve.rs`), but not which operation was asked for. The audit, the log and every `Debug` hold neither the hash nor the signature (INV-7).

**In `edge-spool`** each of these is one failed attempt, and `Backoff` gives the next one: any code, any other answer, a close, a deadline. One attempt has one connection and one request. After its answer, or its failure, the signer closes the connection.

**The figures** (*judgment*, starting values; no source gives one):

| What | Value | Reason |
|---|---|---|
| Requests | 20 in 60 s | A link that comes up and drops at once makes the edge try every 5 s: 12 in 60 s (*worked out*). A restart of the process also takes 5 s or more. 20 leaves room |
| Connections | 2 | The edge has one attempt at a time. A second place, for one that the daemon has not seen end |

The connection is opened before the handshake and may wait unused for most of `HANDSHAKE`. The daemon has no limit on that wait (SCR-051, section 6: "An idle connection may stay open.").

## Decision 6: the time limits, as one table

`rustls` calls the signer and waits, so `edge-spool`'s one thread stands still meanwhile, and its listener with it (ruled: Q7, option (a), "block with a hard limit").

| Name | Side | From, to | Value | Reason (*judgment*, medium confidence) |
|---|---|---|---|---|
| `R`, read, a constant | `edge-keyd` | first byte of the request to its last | 1 s | At most 54 bytes, written in one call on the same host. It only ends a broken caller |
| `A`, audit, **a setting** | `edge-keyd` | the moment when the request is whole to the audit's answer, the wait for the audit's turn included | 2 s at first | The one step that waits for another process, and perhaps for its disk (T13, OP-B3). So it gets the most |
| `W`, write, a constant | `edge-keyd` | start of the answer to its end | 1 s | At most 69 bytes into an empty socket. It only ends a caller that does not read |
| **`S`, the signer's hard limit,** a constant | `edge-spool` | before the first byte of the request to the last byte of the answer | **5 s** | `R` + `A` + `W` = 4 s, and 1 s for the signature itself and for the wait for a processor |
| The listener's deadline for an answer, a setting | `edge-spool` | T15f, OP-4: a starting value | 10 s | Given. After a wait of `S` half of it is left |
| `HANDSHAKE` | `edge-spool` | SCR-055 | 30 s | Given. After a wait of `S` 25 s are left for TCP, TLS and `Welcome` |

The signature itself is made between the request and the audit without waiting for anything. The merged code starts the time of `A` just after it, which the 1 s of room covers.

**The rules. They stand if a figure is changed later:**

1. **`S` > `R` + `A` + `W`.** `edge-keyd` checks its setting `A` against it when it starts, and **refuses to start with a bad value.** With these constants `A` must be below 3 s. Then, on the three conditions below, every answer that the daemon can still give arrives in time, a code 4 after a late audit too, and the operator reads the right reason. With a smaller `S` a slow audit would let no link come up, although each signature was made and counted.
2. **`S` is at most half of the listener's deadline.** `edge-spool` checks that setting when it starts, and **refuses to start if it is below twice `S`.** At 10 s the two are equal, so there is no room left: if `A` must grow to 3 s or more, **the link gets a thread of its own** (Q7, option (b)), and not a longer `S`.
3. **`S` is one limit for the whole exchange.** The signer sets the time that is left before each read and each write.
4. Connecting, and the check of the daemon's UID, come before, in the asynchronous part. They hold up nobody and count into `HANDSHAKE`.

**Three conditions, without which rule 1 proves nothing:**

1. **`A` covers the whole wait for the audit,** its turn behind other entries included. Nothing that waits lies outside the three terms.
2. **The daemon begins to read this connection at once,** whatever its other roles are doing: each connection has a task of its own, as in the merged code.
3. **The audit must not wait for the one who waits for it.** T13, OP-B3, has "one other process of the edge" write the audit chain. It must not be the thread of `edge-spool` that waits in the signer: whoever takes the entries must be able to take one while that thread stands still. Otherwise every attempt ends with code 4 and no link ever comes up. No mail would be lost, but it would stop. **This is a condition for the ruling on OP-B3.**

**What the listener feels** (*worked out*). It stands still only while a daemon that accepted the connection does not answer: at most 5 s for each attempt. An absent daemon refuses the connection at once, and an absent vault is noticed before the daemon is asked. If each attempt fails this way, the waits between are 5, 10, 20 and up to 600 s, so it is 5 s of every 605 in the end. The worst case is a link that comes up after nearly 5 s and drops at once, again and again: about half of the time. `edge-smtpd` must count these 5 s into its own wait for `Stored` (T12c4).

**`R`, `W` and `S` are constants,** in `inkfold-evp` beside `HANDSHAKE`, because values in two processes belong together (as SCR-055 has it for `PING_EVERY` and `SILENT`). The functions still take them as arguments. `A` stays a setting (`audit_deadline`).

**This replaces a sentence of SCR-051 for these three.** Its section 5 says of the deadlines of a frame, of the wait for an answer and of the writing of one: "They are settings; no number is given here (T12, OP-23; T13, OP-13)." That no longer holds for:

- `R` and `W`, the daemon's reading of a request and writing of an answer in `edge-keyd`, for all its roles (P6);
- `S`, the wait for an answer, for `edge-spool` as the caller of `edge-keyd` only.

The waits of `edge-smtpd` and `edge-out`, and every deadline between `edge-smtpd` and `edge-spool`, stay settings.

*What would change the figures:* a measured audit entry above 1 s on the slowest edge host; other values for the listener after T12c4's measurements.

## Worked example

The key is the published test key of RFC 8032, 7.1, TEST 1, **never to be used for anything else.** Its public half is `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`. The hash is `00 01 … 1f`, and in the second case `00 01 … 2f`.

The 34 bytes after the 64 bytes `20` are the same in both:

`544c5320312e332c20636c69656e7420436572746966696361746556657269667900`

| | 32-byte hash | 48-byte hash |
|---|---|---|
| The signed text | 130 bytes, SHA-256 `1966c2cd010c80d3607e611e792a0dcd83f695e8ec04d11934f61edae13b16bf` | 146 bytes, SHA-256 `f3979ceacb86c1044dc36bc4c34fd11b04e81dc8464111b78567dd5b1e212bc7` |
| `SignLink` | 38 bytes: `00000022` `15` `20` `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` | 54 bytes: `00000032` `15` `30` `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f` |
| `LinkSignature`, 69 bytes | `00000041` `95` `69b15932d9c5129274b7e6c5454e3458169381cb574056abfb5a9c1fc00f42cdf2c673501b86d86216284a2e7dc2c4d2d593cb018be8e316ae4bbb2338edde00` | `00000041` `95` `74ff027888a7d9889b0a42c7024a65c54339f7aec4d8891214e03aa810c0e2cad5da0f1a1b83ab2c71cda39ce4252187236a658e547a870c1b49c2a447b42e07` |

`Refused`: `00000002` `9f` and `02`, `03` or `04`.

**How this was made and checked** (*measured*, one script of the drafter):

- Both signatures come out the same from Python `cryptography` 43.0.3 and from a second Ed25519 written out from RFC 8032 by the drafter. Both also give the signature that the RFC prints for TEST 1.
- Neither signature verifies over the server's text with the same hash.
- **The text against the RFC.** RFC 9846, 4.5.2, and RFC 8446, 4.4.3, have the same rule: 64 octets of `20`, the context string, a zero byte, the hash; "The context string for a client signature is "TLS 1.3, client CertificateVerify"". Both print the bytes of one example, the server's, for a hash of 32 times `01`. The script's server text is equal to them, and its client text differs from it in the six letters of the side alone.
- **The text against a real handshake.** RFC 8448, 6, prints a whole handshake with a certificate from both sides. The script takes its messages, hashes them, and checks both printed signatures: the client's is good over the client's text and bad over the server's, and the server's the other way round. That handshake uses RSA and P-256 keys and SHA-256, so it proves the text and the place of the hash, and not our key type.

## Proposed text

### Change 1: B2.4, the line on `edge-keyd`

After the sentences that SCR-051 gives it (`spec/SPEC.md:270`), and before "DKIM signing and submission-key decapsulation are served only to `edge-out`'s UID":

> `edge-spool` may only request TLS 1.3 client signatures for the link to the vault, with a key that serves nothing else, and no other process may request them. They have a limit of their own.

And "elevation from a compromised `edge-smtpd`" becomes "elevation from a compromised `edge-smtpd` or `edge-spool`".

### Change 2: B3, the drawing

After the line that ends in "══ EVP ══► vault-core" (`:287`):

> ```
>                                             edge-spool ──UDS──► edge-keyd (the link's client signature)
> ```

### Change 3: B3.4

- In the first sentence, as SCR-057 has it, after "between `edge-out` and `edge-keyd`,": "between `edge-spool` and `edge-keyd`,".
- In the sentence on the largest `len`, added: "and 50 and 65 on the connection of `edge-spool` to `edge-keyd`".
- The sentence "What is said of the session holds for `edge-out` too, where it is about frames, turns and deadlines." (SCR-057) becomes: "What is said of the session holds for `edge-out` too, and for `edge-spool` where it asks `edge-keyd`, where it is about frames, turns and deadlines."
- At the end of the part on the edge, before the text of SCR-064:

> **`edge-spool` and `edge-keyd`.**
>
> | Type | Frame | Fields | `len` |
> |---|---|---|---|
> | `0x15` | `SignLink` | `transcript_hash`: a byte string of 32 or 48 | 34 to 50 |
> | `0x95` | `LinkSignature` | `signature: [u8; 64]` | 65 |
>
> `SignLink` is for `edge-spool` only and is answered by `LinkSignature` or `Refused`. On this connection the daemon knows no other request, and on its other connections `0x15` is an unknown frame. The daemon signs 64 bytes `0x20`, `TLS 1.3, client CertificateVerify`, a zero byte and the hash, with Ed25519 and the edge's EVP key, and never anything else with this key. Whenever a key is loaded, its public half is compared with those of the others: the daemon does not start with one that equals the EVP key, and refuses one that comes later.
>
> A request over the limit gets code 2, a hash of another length that fits the frame code 3, and one that could not be audited or signed code 4. They are checked in this order, but a request that the audit cannot count always gets code 4. `edge-spool` makes one connection and one request for each attempt to open the link.
>
> `edge-keyd` gives a request 1 second from its first byte to its last and its answer 1 second. The time for the audit, from the whole request to the audit's answer, is a setting, at first 2 seconds. `edge-spool` waits 5 seconds for the whole exchange. `edge-keyd` does not start if its three times together are not below these 5 seconds, and `edge-spool` does not start if its time to write an answer to `edge-smtpd` is below twice as much. `edge-keyd` begins to read each connection at once. Whoever takes its audit entries can take one while `edge-spool` waits for a signature.

### Change 4: B5.3, in the first paragraph of SCR-055, Change 2

"The EVP keys are used for nothing else." **stays as it is.** Added after it:

> Each side's EVP key is an Ed25519 key (B6.5). Its certificate is made together with it, on the side that holds the key. The certificate's signature field is a fixed filler of 64 zero bytes that no verifier reads.

## The tests

**T15b3** (`inkfold-evp`, `edge-spool`):

1. The example, every frame, literal bytes both ways.
2. `len` 33, 34, 50 and 51 for `0x15`; 64, 65 and 66 for `0x95`; `len` 0; a budget of 54 and of 69, and one byte less. A count that does not agree with `len`, and a count written in two bytes: broken.
3. `0x15` and `0x95` on every other reader of the crate, and every other number on these two: unknown. All merged tests of the other pairs pass unchanged. The fuzz target `evp_frame` runs the two new readers.
4. The signer: the client's text with 32 and with 48 bytes; the server's text, 97 and 98 bytes, a hash of 47: nothing is sent.
5. A stand-in daemon that refuses with each code, answers with `0x91`, sends one byte and stops, answers late, closes, or has another UID (needs root; it gets no byte): the attempt fails, and the connection is not used again.
6. **One limit:** a stand-in that sends one byte just before each single wait would end is cut off at `S`, counted from the start.

**T13f** (`edge-keyd`):

7. The daemon, with the key of the example, gives the answers of the example. The signature is good over the client's text and bad over the server's.
8. Each of the three roles with each of the four operations: only the four right pairs sign (`edge-smtpd` with two, one of them today refused with code 4 by O-13; `edge-out` with one; `edge-spool` with one).
9. Each line of decision 5, and two faults at once for neighbours. An audit that fails gives code 4 for lines 3 and 4 too.
10. The full window and the full connections of one role do not touch another.
11. The key of the link once more as the key of port 25, of DKIM, of the edge seal, and as the submission key: no start; and refused when it is loaded later. A P-256 key for the link: no start. The cases of the seal and the submission key come with the cards that load them (T13c, T13d).
12. An audit entry that takes just under `A` still gives a signature before `S`. One that never ends gives code 4 before `S`. Both also while another role floods the daemon, and with the entry waiting behind others for its turn.
13. A handshake with the vault's configuration from T15b1, as a static program in the job `musl`.

**At the start:**

14. `edge-keyd` with `A` just below 3 s starts, and with 3 s it does not.
15. `edge-spool` with 10 s for the listener's answer starts, and with a little less it does not (T15g4).

**The certificate** (T13d; T15b1 has its half in SCR-083, test 7):

16. The certificate that T13d makes has the filler and is accepted by the pin verifier. Making it signs nothing.

**By hand:** the server's text in the daemon must fail test 7; a limit for each read in place of one for all must fail test 6.

## What this does not decide

How the file keeps the edge's key and certificate, and the other bytes of the certificate (T13d). The vault's own key: where it rests and who signs with it (O-31); only its type and its certificate's signature field are here. How the configuration writes the pins (SCR-033). How the audit chain takes entries (T13, OP-B3), but for the condition in decision 6. The figures of the other roles' limits (OP-13). Opening submissions (`0x14`, `0x94`). Live keys are the CEO's (G5).

## Effects elsewhere

- **T15b3** and **T13f** are built on this, side by side. **T13b2** gives the daemon its constants.
- **Today `edge-keyd` has one set of deadlines for all roles** (`Settings`, `serve.rs`), and all three are settings. `read_deadline` and `write_deadline` get the constants; `audit_deadline` gets the check of rule 1. See P6.
- **T13, OP-B3,** gets the condition of decision 6: the process that writes the audit chain is not the thread of `edge-spool` that waits in the signer.
- **T13d** makes the certificate with the filler. **T15b1's** test certificate has the same form.
- **T12c4:** the session's wait for `Stored` counts 5 s more. **T15g3b** holds by a test that a daemon that never answers holds up the listener for `S` and no longer.
- **SCR-051 and SCR-057:** no byte and no answer changes. One sentence of SCR-051, section 5, no longer holds for `R`, `W` and `S` (decision 6). **SCR-059** has the directory `keyd-spool` already.
- **`spec/crypto.md`,** K-44 and K-54: the type is stated once this is accepted.
- **`contracts.lock`:** no line. The example goes into the tests as literal bytes, as SCR-051's did. If it goes into the file `vectors/evp.json` that SCR-055 still owes, that file's line comes with it.

## Points for the CTO

| # | Point | Recommended | Confidence |
|---|---|---|---|
| P1 | A number of its own, `0x15` and `0x95` | Yes | High |
| P2 | Both keys Ed25519, from B6.5 | Yes. What would change it: a key that must live in a TPM | Medium |
| P3 | No `scheme` in the frame | Yes, it follows from P2. With P-256 the answer needs a varying length | High |
| P4 | May the key sign its own certificate once, when it is made? | **Ruled: no.** The signature field is a fixed filler, for both keys. The draft had leaned to yes; the filler needs no change of SCR-055's sentence | – |
| P5 | 1, 2 and 1 s in the daemon, 5 s in the signer, on the same thread | Yes. The sum is 4 s, and the signer's 5 s are half of the listener's 10 s, so no thread of its own. **Ruled:** `R`, `W` and `S` are constants, `A` is a setting with a check at the start | Medium |
| P6 | Do `R`, `W` and `A` hold for all roles of the daemon? | Yes, one set. The largest request of `edge-out`, 65,831 bytes, also stays on the host. This answers the deadlines of T13, OP-B5, and not its limits | Medium |
| P7 | 20 requests in 60 s, 2 connections | Yes, as starting values | Medium |

## What was not checked

No Rust code ran: the frames were not read by `inkfold-evp`, and no `rustls` handshake was made with this key. No certificate with a filler was read by the library. No time was measured: not the audit, which does not exist yet, nor a signature. No other person's or tool's Ed25519 checked the two signatures beside `cryptography` (OpenSSL) and the drafter's own code. The statements about TPMs, about random numbers in ECDSA and about signatures made ahead are *recalled*.

## Row for `docs/company/decisions.md`, once accepted

> | DATE | SCR-084 accepted: the client's handshake signature for the edge-to-vault link. `edge-spool` sends `edge-keyd` the 32 or 48 bytes of the transcript hash in a frame of its own (`0x15`, answer `0x95`); the daemon builds TLS 1.3's client text and signs it with a key that serves nothing else. Both EVP keys are Ed25519. The key signs nothing else; the signature field of both sides' certificates is a fixed filler. The daemon has 1 s to read, 2 s for the audit (a setting, checked at the start) and 1 s to write; the signer waits 5 s for all, on the one thread of `edge-spool`. For these constants a sentence of SCR-051, section 5, is replaced. | CTO, under the CEO's delegation | No accepted frame gave this signature: `SignTls` is the server's, with the key of port 25. | `SignTls` read by the caller's role; P-256; a certificate signed by its own key; a thread of its own for the link. | Not reviewed by a cryptographer. Known: a taken-over `edge-spool` can act as the edge towards the vault while it reaches the daemon; the listener of `edge-spool` can stand still for up to 5 s in an attempt. The times are judgment and not measured. A condition for the audit chain (T13, OP-B3): its writer must not be the thread that waits in the signer. |
