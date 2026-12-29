# SCR-057: The request for DKIM signatures between `edge-out` and `edge-keyd`

- Status: Accepted by the CTO under the CEO's delegation, 2026-12-29. Not reviewed by a cryptographer
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B3.4 (the section that SCR-051 adds), B5.4 "Delivery", one row of B2.3
- Protected parts touched: none by the letter of B0.9. Handled as protected all the same, because it fixes what two keys sign
- Human review needed: a cryptographer's (B6.9), owed before real mail. An independent check (Opus 5.6) asked for fixes twice; they and the CTO's rulings are in this text, and the CTO read it whole
- Sources: B2.3, B2.4, B5.4, B10.5; FR-5; SCR-036; SCR-051, Parts 1 to 3 (accepted); finding R-19; card T13 on `origin/95-t13a-keyd` (OP-13, OP-19); RFC 6376, 8301 and 8463 in `vectors/third-party/authcheck/`

## Summary

SCR-051 reserves `0x13` and `0x93` for a DKIM signature and gives them no bytes, so card T13e cannot be built. This request gives them. `edge-out` sends the domain, the body's hash and the header fields to sign. The daemon writes the two `DKIM-Signature` fields itself and returns them signed, ready to be put in front of the message.

*Measured*: a result of the drafter's script. *Measured by the check*: a result of the checker's own code or of `Mail::DKIM` 0.58. *Worked out*: a sum. *Recalled*: memory. *Judgment*: opinion.

## What the texts say

| Text | Where |
|---|---|
| "`edge-keyd` returns Ed25519 (RFC 8463) and RSA-2048 DKIM signatures, with per-domain keys." | B5.4, `spec/SPEC.md:539` |
| "`edge-keyd` serves DKIM signing and decapsulation only to `edge-out`'s UID, checked with `SO_PEERCRED`. Requests are rate-limited and audited." | B5.4, `:540` |
| "outbound mail via `EmailSubmission` with DKIM dual signing" | FR-5, `:173` |
| "`0x13` and `0x93` are reserved for a DKIM signature and its answer" | SCR-051, section 7 |
| "`edge-keyd` builds the signed bytes from typed fields, binds each type to one caller UID" | R-19, a finding and not a rule: `spec/review/step-0-reviewer-report.md` |

**The spec limits who may ask, and how often. It does not limit what is signed.** The limits on content below are new.

## Decision 1: what the request carries

| Option | Result |
|---|---|
| **(a) Domain, body hash and header fields; the daemon writes the `DKIM-Signature` field (chosen)** | Each signature covers one whole body, one set of header fields and the daemon's own time. The header fields pass through the key process |
| (b) The finished input of RFC 6376, 3.7, "hash step 2"; the daemon checks its form | The same limits, but the daemon must parse the tag list, and a check can be forgotten |
| (c) A 32-byte hash | Smallest frame. The daemon signs anything |

*Why not (c).* A taken-over `edge-out` could ask for a signature with `l=0`, which allows "complete alteration of the text of the message without invalidating the signature" (RFC 6376, 5.4.1). One such signature serves any number of false messages, from any machine, until the key leaves DNS. It could also date signatures ahead, or leave fields such as `Subject` out of `h=`. *Judgment*, high confidence. What would change it: a ruling that no header text may enter `edge-keyd`.

*What (a) costs.* `edge-keyd` then sees `From`, `To`, `Cc` and `Subject` of outgoing mail in RAM; so the row of B2.3 changes. It also reads up to 65,536 bytes from `edge-out`, by the small rule of decision 3.

**What a taken-over `edge-out` can still do.** It can have any whole message signed, up to its limit, under any domain of the install that it names. **The daemon does not compare `From` with that domain,** so any text can stand in `From`, also an address outside the install (*measured by the check*). And it can send one signed message to any number of recipients (RFC 6376, 8.6). It never gets a key. It cannot change a signed body or a signed field, date a signature, or have a text signed that is no DKIM input. That the author may send from the address is `edge-out`'s to check (ADR-018, proposed), not the daemon's. *Ruled:* the daemon gets no such comparison. `edge-out` could name another domain of the install anyway, and a parser for addresses would move into the key daemon. **After such a break-in the DKIM keys must be replaced and their DNS records removed:** the runbook of B10.5 names the seal key and the submission key only.

## Decision 2: the frames

The form, the order of checks and the turn are those of SCR-051, sections 1, 5 and 6.

| `type` | Frame | Fields, in order | `len` | Largest count |
|---|---|---|---|---|
| `0x13` | `SignDkim` | `domain` (byte string, not empty), `body_hash: [u8; 32]`, `fields` (byte string, not empty) | 37 to 65,827 | `domain` 253, `fields` 65,536: both checked by themselves |
| `0x93` | `DkimSignatures` | `fields` (byte string, not empty) | 3 to 1,883 | 1,880 |

- An empty `domain` and an empty `fields` are broken frames: the connection closes without an answer. `len` alone does not find them.
- **One request gives both signatures, or none.** They cannot disagree, and a message costs one request. If one fails, no signature leaves: the answer is code 4, or the connection closes (decision 5).
- `body_hash` is the SHA-256 of the body in the relaxed form (RFC 6376, 3.4.4), never cut short. `edge-out` computes it. The daemon cannot check it.
- 65,536 is *judgment*, the size of a piece in SCR-051. More than 65,536 bytes of these twelve fields cannot be signed; `edge-out` must refuse such a message before it asks. The other limits are *worked out*: 253 for a domain name; 1,880 for the longest answer (domain 253, selectors 63 each, times of 12 digits; *measured*).
- `SignDkim` is answered by `DkimSignatures` or `Refused` (`0x9f`), and by nothing else.
- **The role from the UID picks the reader.** The daemon's reader for `edge-smtpd` stays as it is: 53 bytes at most, and `0x13` is unknown to it. Its reader for `edge-out` knows `0x11`, `0x12` and `0x13`, so that a TLS or seal request of `edge-out` still gets code 1 (SCR-051, section 8, line 3). The reader in `edge-out` knows `0x93` and `0x9f`. The budgets, header included: 65,831 bytes for a request of `edge-out`, 1,887 for its answer.

## Decision 3: the header fields in the request

`fields` holds the header fields in the relaxed form (RFC 6376, 3.4.2), each ending in `CR LF`. The daemon checks, and changes nothing:

1. It ends in `CR LF`, and no line is empty.
2. Each line is a name, `:` and a value. The names are from this list, in this order, each at most once. `from` is there.

   `from`, `to`, `cc`, `subject`, `date`, `message-id`, `reply-to`, `in-reply-to`, `references`, `mime-version`, `content-type`, `content-transfer-encoding`

3. A value has no `CR`, `LF`, `NUL` or tab, no space at its start or end, and no two spaces in a row. It may be empty.

**Every byte of `fields` belongs to a line that is checked.** If bytes behind the last `CR LF` went through, a caller could end `fields` with a field of its own. The forgery, with no `CR LF` at the end:

```
from:ceo@football.example.com
dkim-signature:v=1; l=4; foo=
```

The daemon's own text would then be the value of the unknown tag `foo`, and the signature would be valid for a field with an `l=` of the caller's (*measured by the check*: one signature passed over two different bodies). Rule 1 and the list of names each stop this. "Each at most once" stops a signature over two `From` fields. The other rules find mistakes.

**`h=` is one constant text: every name of the list, twice.** A name that has no field counts as empty (RFC 6376, 3.5 and 5.4). So whoever adds a second `From` or `Subject`, or a `Cc` or `Reply-To` that was not there, breaks the signature (*measured* for these four, in front and behind).

*Left out: `Sender`, `List-*`, `Resent-*`, trace fields.* Mailing lists add `Sender` and `List-*` (*recalled*), and the signature should live through that. The cost: a false `Sender` can be added unseen, though RFC 6376, 5.4, advises signing one that is present. RFC 6376, 5.4.1, also names `Resent-*` and `List-*` as common examples. *Judgment*, medium confidence.

## Decision 4: what the daemon writes and signs

For each of the two keys, the value `V` is this text. Each `; ` is a semicolon and one space.

```
v=1; a=A; c=relaxed/relaxed; d=D; s=S; t=T; x=X; h=LIST; bh=B; b=
```

- `A` is `ed25519-sha256` or `rsa-sha256`. `D` is the domain. `S` is the selector of that key. `B` is `body_hash` in base64 with padding (44 characters). `LIST` has the names joined by `:`, without spaces (237 characters).
- `T` is the daemon's clock in whole seconds, decimal. **`X` is `T` + 432,000:** five days, the "Expiry at 5 days" of B5.4. That this is the right life for a signature is *judgment*, medium confidence. RFC 6376 recommends `t=` and `x=`.
- **`edge-out` asks again at each attempt** (B5.4: it "decrypts in RAM on each attempt"). A signature made once, at the first attempt, would end at the moment when the queue gives up, so the last attempts and every relay behind them could arrive expired. RFC 6376, 3.5: `x=` "is not intended as an anti-replay defense", and a verifier may ignore it.
- There is never an `l=`, `i=`, `q=` or `z=`.
- **The signed input** is `fields`, then `dkim-signature:`, then `V`, with no `CR LF` at the end.
- **RSA:** RSASSA-PKCS1-v1_5 with SHA-256 over the input (RFC 6376, 3.3.2). **Ed25519:** PureEdDSA over the 32-byte SHA-256 of the input (RFC 8463, 3).
- **The answer** is the Ed25519 field and then the RSA field. Each is `DKIM-Signature: `, `V`, the signature in base64 with padding, and `CR LF`; and in it each `; ` is written `;` `CR LF` and one space. The relaxed form of that is the signed text again. `edge-out` puts the bytes in front of the message unchanged.

**The keys.** For each domain the daemon has one current pair: an Ed25519 key and an RSA key of exactly 2,048 bits, each with its own selector ("the signatures have to use different selectors", RFC 8463, 6). A selector is one label. The request names no selector. In a rotation the old and the new records overlap in DNS; the daemon signs with the current pair only.

## Decision 5: the order of refusals

That of SCR-051, section 8. Only line 5 gains cases.

| # | Refused | Answer | The connection |
|---|---|---|---|
| 1, 2 | as there | none | closes |
| 3 | `SignTls` or `SignSeal` from `edge-out` | 1 | closes |
| 4 | above the limit for DKIM requests, which is a setting of its own | 2 | stays |
| 5 | a `domain` that is not one of the daemon's, compared byte for byte; `fields` that break decision 3 | 3 | stays |
| 6 | the audit fails; one of the two keys gives an error; the clock gives no `T`, or an `X` above 12 digits | 4 | stays |

A request that the audit cannot count gets code 4 before every other code, as there. If the library's Ed25519 call fails, it ends the task: the connection closes without an answer or an entry, and no signature leaves. T13a has the same. The audit, the log and every `Debug` hold neither the domain nor a header field nor a signature (INV-7).

*The figure for line 4 stays open* (T13, OP-13). It counts attempts and not messages: B5.4's schedule gives up to 65 in five days for one destination (*worked out*).

## Worked example

Published test keys only: Ed25519 from RFC 8463, A.1; RSA-2048 from RFC 7515, A.2.1 (`vectors/third-party/dpop/rfc7515.txt`). The message of RFC 8463, A.3, without its signatures. Domain `football.example.com`, selectors `brisbane` and `test`, `T` = 1528637909.

`fields` is 217 bytes; each line ends in `CR LF`:

```
from:Joe SixPack <joe@football.example.com>
to:Suzie Q <suzie@shopping.example.net>
subject:Is dinner ready?
date:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
message-id:<20030712040037.46341.5F8J@football.example.com>
```

| Part of the request | Bytes |
|---|---|
| `len` 273, `type` | `00 00 01 11` `13` |
| `domain` | `14`, then `football.example.com` |
| `body_hash` | `da3512387f4d86d54609058dafd06b2003eb78a4233ba4a7ed72247c954eceff` |
| `fields` | `d9 01`, then the 217 bytes |
| all 277 bytes, SHA-256 | `052d0e113c25a750f74f0ea0bb9e622e897bd84919b2d3d5da244ecff281b8f8` |

The answer: `00 00 05 0f` `93` `8c 0a`, then these 1,292 bytes (each line ends in `CR LF`). All 1,299 bytes have the SHA-256 `aeef7c60d6f09d5ddbd680627e4c30dd9d26b07ac8b2b83f1e6a8e6b56080935`.

```
DKIM-Signature: v=1;
 a=ed25519-sha256;
 c=relaxed/relaxed;
 d=football.example.com;
 s=brisbane;
 t=1528637909;
 x=1529069909;
 h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=nb6ITcnOqLpDfb+hd0sWW7FWNr/fRpA7pi55kM8BF5YPkg0L0DJItryeR3VzE8GReySF/ct/Yx7LHxjVYQfpAw==
DKIM-Signature: v=1;
 a=rsa-sha256;
 c=relaxed/relaxed;
 d=football.example.com;
 s=test;
 t=1528637909;
 x=1529069909;
 h=from:from:to:to:cc:cc:subject:subject:date:date:message-id:message-id:reply-to:reply-to:in-reply-to:in-reply-to:references:references:mime-version:mime-version:content-type:content-type:content-transfer-encoding:content-transfer-encoding;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=LdNVPzB1wZPhL5b99fE01JneAxLdWNrFJBkzhPXfMUww2+GOwSnFLLq6ieO6WZvCrh0x08EsSm9dFIoKU6mAaVRrhTpw5EhGJFhEBbE6Z4Z/eNmXlZ04Mt0E+E0XneNJO9wLo7gHKW1GmveQgUyni0+BacySMbH+LoY6kv/wSUsbQfBJp/1emCjOY5K+G+uAGnlef1B39kGYoptA3ZhNtetTFiGmRdclyrIDScI1QJHDe1LPJ6l5bE9OY+m6pmvCfUJ/brDjzFTOtbm0GOBkxtEPn9oT7whhwooWYiPPgFgX8xshG+BVtShjK8lRs74cxVOqRNaQ8xCLeCWPd2pHsg==
```

*Measured*, with Python `cryptography` 43.0.3: a small verifier, written from RFC 6376 by the same author, takes both signatures in the finished message, and neither after a changed body. *Measured by the check:* a second implementation in another language gives the same 277 and 1,299 bytes, and `Mail::DKIM` passes the RSA signature. The drafter's signing functions give the two printed signatures of RFC 8463, A.3, bit for bit.

## Proposed text

**B3.4.** The first sentence, as Part 3 of SCR-051 has it, becomes:

> The frames of this section pass between `edge-smtpd` and `edge-keyd`, between `edge-out` and `edge-keyd`, and between `edge-smtpd` and `edge-spool`, each over a Unix stream socket. What is said of the daemon holds for `edge-keyd` and for `edge-spool`. What is said of the session holds for `edge-out` too, where it is about frames, turns and deadlines.

The two sentences that follow in Part 3 stay: "The largest `len` is 65,540 for `edge-spool` and 2 for the session that reads its answers. "The turn" is for `edge-keyd` only."

The sentence on reserved numbers becomes: "`0x14` and `0x94` are reserved for opening submissions." "53 for the daemon, 515 for the session" becomes "53 for the daemon and 515 for the session, and 65,827 and 1,883 on a connection of `edge-out`". Added at the end:

> | Type | Frame | Fields | `len` |
> |---|---|---|---|
> | `0x13` | `SignDkim` | `domain`: a byte string of 1 to 253, `body_hash: [u8; 32]`, `fields`: a byte string of 1 to 65,536 | 37 to 65,827 |
> | `0x93` | `DkimSignatures` | `fields`: a byte string of 1 to 1,880 | 3 to 1,883 |
>
> An empty `domain` and an empty `fields` are broken frames: the connection closes without an answer. `len` alone does not find them.
>
> `SignDkim` is for `edge-out` only and is answered by `DkimSignatures` or `Refused`. The role that the UID gives picks the reader. For `edge-smtpd` `0x13` is an unknown frame. `SignTls` and `SignSeal` from `edge-out` get code 1, and the connection closes.
>
> `body_hash` is the SHA-256 of the whole body in the relaxed form. `fields` holds header fields in the relaxed form, each ending in CRLF, each name at most once and in this order: `from` (required), `to`, `cc`, `subject`, `date`, `message-id`, `reply-to`, `in-reply-to`, `references`, `mime-version`, `content-type`, `content-transfer-encoding`. Every byte of `fields` belongs to such a line. An unknown domain and `fields` of any other form get code 3.
>
> The daemon writes both signature fields itself: `v=1; a=…; c=relaxed/relaxed; d=…; s=…; t=…; x=…; h=…; bh=…; b=`, separated by a semicolon and one space. `t` is its own clock and `x` is `t` + 432,000. `h` is every name of the list above, twice, joined by colons. It signs `fields`, `dkim-signature:` and this text, with `rsa-sha256` (RFC 6376) and with `ed25519-sha256` (RFC 8463), and never anything else with these keys. It answers with the Ed25519 field and then the RSA field, each `DKIM-Signature: `, the text and the base64 signature, with a CRLF in front of each space that separates two tags, and a CRLF at the end. If either cannot be made, no signature leaves: the answer is code 4, or, if the library ends the task, the connection closes without an answer.

**B5.4, "Delivery", the second bullet:**

> - `edge-keyd` writes and signs two `DKIM-Signature` fields for each request. `edge-out` asks at each attempt. The fields are signed with Ed25519 (RFC 8463) and RSA-2048, and with per-domain keys (B3.4). `edge-keyd` takes no hash or text to sign from `edge-out` but the header fields and the body's hash. `edge-out` puts the two fields in front of the message.

**B2.3, the row "Outbound MIME":**

> | Outbound MIME | the client; `edge-out` RAM per attempt; its signed header fields and its body's hash also in `edge-keyd` RAM, while it answers | per attempt; freed memory is not wiped | `edge-out`; the signed header fields and the body's hash also `edge-keyd` |

## The tests that card T13e must carry

1. The example, both frames, literal bytes both ways; the signing function, given this time, makes the answer above.
2. `len`, `domain` and `fields` at, below and above each limit, and each of the two empty beside a longer other one; `0x13` to the reader of `edge-smtpd` is unknown, and all its tests pass unchanged.
3. Each rule of decision 3 broken alone; each name of the list; two names exchanged; `from` missing. The forgery of decision 3, byte for byte, with `l=4` and with `l=0`: code 3, no key used.
4. Each line of decision 5, and two faults at once for neighbours; one key that gives an error gives code 4 and no field.
5. The two printed signatures of RFC 8463, A.3: the Ed25519 one from our signing function. The RSA one cannot be made, because that key has 1,024 bits: the loader refuses it.
6. The finished message, signed with the present time, passes in `inkfold-authcheck`, a verifier that we did not write for this (the example of 2018 has expired); it fails with an added `From`, `Subject`, `Cc` or `Reply-To`.

## What this does not decide

The figures of the limits (OP-13). Who makes the keys and names the selectors, how they are replaced, and how `doctor` reads the public halves (OP-19; T13d). Where the settings come from. Which messages `edge-out` has signed, and what it does with a `Sender` (T24). Opening submissions (`0x14`, `0x94`). ARC. Live keys and DNS records are the CEO's (G5).

## Effects elsewhere

- **T13e** is built on this. **T24** owns the relaxed form, the body hash and the client's half, and must change none of the twelve fields after it asked.
- **SCR-051:** no byte and no answer that it gives changes.
- **B10.5, the runbook "edge compromise"**, should also name the DKIM keys. A request on B10 is needed for that (protected).
- **INV-1 now covers `edge-keyd`:** no core file, not dumpable, no swap (T13b2, SCR-058), and the canary scan of T31 also sends mail out.
- **The pilot's list, before real mail:** how large receivers take a signature with this long `h=`. Nobody has shown it.
- **B11.4:** the types go into `inkfold-evp` and freeze with it.

## Ruled by the CTO on 2026-12-29

| # | Point | Ruling |
|---|---|---|
| P1 | Typed fields, or a hash | Typed fields; header text passes through `edge-keyd` |
| P2 | Both signatures in one request | Yes |
| P3 | `h=` | One constant text, each name twice, without `Sender` |
| P4 | `x=` | Five days, and `edge-out` asks at each attempt |
| P5 | Header fields | 65,536 bytes |

## What was not checked

No Rust code ran. No second DKIM implementation verified the Ed25519 signature as a whole: `Mail::DKIM` made the hash, and separate code checked the signature over it. How large receivers treat an `h=` line of about 240 characters with names listed twice: *recalled* as common, unproved. RFC 8616 (header text that is not ASCII) is not in `vectors/`. The claim about mailing lists is *recalled*.

## Row for `docs/company/decisions.md`

> | 2026-12-29 | SCR-057 accepted: the request for DKIM signatures. `edge-out` sends the domain, the body's hash and up to 65,536 bytes of header fields; `edge-keyd` writes both `DKIM-Signature` fields itself, with its own clock, an end after five days (so `edge-out` asks at each attempt) and a constant list of signed fields, and returns them signed with Ed25519 and RSA-2048, or neither. | CTO, under the CEO's delegation | With a bare hash, a taken-over `edge-out` could get a signature that covers no body and forge mail with it until the key leaves DNS. Not reviewed by a cryptographer. Known: a taken-over `edge-out` can still have any whole message signed under any domain of the install, with anything in `From`, up to its limit, and send it to anybody; the header fields pass through `edge-keyd`. | A 32-byte hash; the finished hash input, checked by the daemon. | — |
