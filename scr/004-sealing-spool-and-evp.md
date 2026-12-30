# SCR-004, part a: The plaintext of the envelope

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-30, for building with disposable test keys only, after an independent check and a delta check (Fable 5.2, on pull request 240) and the CTO's read of the whole. **Not reviewed by a cryptographer:** the review of B6.9 stays owed before real mail. No real mail is stored before O6 is ruled. `spec/SPEC.md` is not edited here
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.1, "Sender authentication" (two sentences replaced); B5.2, step 1 (replaced), step 3 (one sentence replaced) and step 4 (one sentence added). B5.3: checked, no change needed here
- Protected parts touched: B0.9, "the sealing format (B5.2)". The container, the seal, its `info` and its associated data stay as they are
- Invariants: INV-5 and INV-7 are applied. None is changed
- Human review needed: a stored format inside a seal, so the review of B6.9 stays owed before real mail
- Sources, accepted: SCR-007, 014, 030, 033, 036, 037, 038, 042, 043, 044, 046, 047, 049, 050, 051 (Parts 1 and 2), 054, 055, 056, 061, 069, 070, 074, 078, 085, 088, 089, and 005 (part 1); `spec/SPEC.md` B0.9, B5.1 to B5.3, B6.6; the CEO's directive of 2026-12-28 (`docs/company/directives/2026-12-28-architecture-decision.md`)
- Sources, no authority: `spec/crypto.md` O-13 to O-27 (a draft); SCR-019 (a draft); ADR-001, 011, 013, 016 and 019 (proposed); findings AF-09, AF-32, R-24, R-26 and R-39; cards T05, T12, T14, T15, T24, T31, T33, T37 and T51
- Line numbers: `main` at `65716a24`

*Measured*: by running it. *Computed*: by a throwaway script in Python, which shares no code with ours. *Worked out*: a sum or a step of logic. *Read*: in the file named. *Recalled*: memory. *Judgment*: opinion, or a value that no text gives.

## Summary

About twenty places leave something to SCR-004, which had no file. Since they were written, other accepted requests have settled most of it, **every frame that carries a message from the edge to the vault included**. Appendix A has the whole list. What is left in the receive path and belongs to this request is the content of the envelope (T05d), and how the edge comes to hold a member's keys (part b, not proposed here).

This part gives each field of the envelope a type and a limit, says how it becomes bytes, what is cut and what a reader refuses. It chooses no primitive, no label and no construction. Two decisions change protected text beyond the plaintext and stand by themselves: where the authentication results sit (P9), and how a delivery id is made (P10).

**It releases one card, T05d.** T12c4d, which seals, waits for more: see "Cards".

## Why no frame is proposed

Card T15d waits for "the frames that wait for SCR-004, and the turmoil tests (outline)" (`docs/plan.md`, row T15d). They are "`OutStatus`, `Directory`, `Submit` and `Feedback`, each as SCR-004 leaves it" (`plan/tasks/T15.md:1571`).

| Frame | Settled by | Left |
|---|---|---|
| `Directory` | SCR-088; to be built by T15j, which is not released | nothing |
| `Submit`, `OutStatus` | SCR-005, part 1; built by T15h | nothing |
| `Feedback` | the directive: "Defer external password-protected mail, push previews, remote image fetching and content-based feedback to the edge." Its number `0x86` stays reserved (SCR-036, decision 3) | nothing in version 1 |
| `Deliver`, `Hello`, `Welcome`, `Ping`, the codes of `Nack` | SCR-054, 055 and 085 | nothing |

So nothing of T15d waits for this request any more. What remains of it is the test with turmoil, which waits for a merged link (T15g3a, T15g3b) and for the crate at gate G3.

## Proposals

### P1. The form: postcard, by the rule of SCR-036

B5.2 calls the plaintext postcard and gives no rule for it. SCR-036, decision 5, has a rule for the bodies of frames, and says: "Nor is there a rule here for a number of 128 bits, `bool`, `Option`, text or a variant number. A later frame that needs one of these brings its rule and its vectors." (`scr/036-evp-frame-bytes.md:163`)

**The plaintext is one structure, its fields in the order of P3 with nothing between them. Numbers, byte strings and arrays of fixed length are those of SCR-036, decision 5. These rows are added, for the envelope only:**

| Kind | Bytes |
|---|---|
| Text | UTF-8, as a byte string: its length in bytes, then the bytes |
| List | the number of items, as an unsigned number; then the items |
| Optional value | `00` for none; `01` and then the value |
| Number of a closed list | one byte |

Each value has one form (SCR-036, decision 7), and each count has a largest value that is checked before anything is reserved (decision 13). There is no `bool`, no signed number, no map and no variant number. **A number of a closed list, and the first byte of `auth_summary`, are plain 8-bit numbers with the values of P6.** Those have gaps, so nobody writes them as the position of a variant.

| Option | Cost |
|---|---|
| **(a) Postcard, by the rule of SCR-036 (recommended, high)** | None in bytes: the rows were measured against the library ("Worked example") |
| (b) `LP` fields, as in the signed objects of SCR-007 | Contradicts "The postcard plaintext". 8 bytes for each length: a message to 32 people carries 512 bytes of lengths more |
| (c) JSON | Contradicts it too, and brings a second strict reader into the envelope |

### P2. The version is the container's

**The plaintext has no version of its own. Any change to a field, a limit, a number of a closed list or the order takes a new `ver` in the `"VE"` header.** B7 has a reader refuse an unknown one. While only test keys exist, the CTO may instead change version 1 by a further request. **A new mark is such a change too,** because P8 refuses a free bit that is set, and `cut` has none free.

`ver` itself is not covered by the seal of the envelope (O4). That holds while there is one `ver` and the edge's seal covers the container (B5.2, step 7). **So the spec's text gains the sentence that a second `ver` must bind itself.** Not reviewed by a cryptographer.

*Alternative:* a first byte `v` inside. It costs one byte and gives two versions that can disagree. It would be authenticated by the seal of the envelope itself, which `ver` is not (O4). *Judgment*, medium confidence.

### P3. The fields

Lengths of text are in bytes of UTF-8. Every limit without a source is *judgment*.

| # | Field | Type | Largest | What it holds |
|---|---|---|---|---|
| 1 | `from` | list of address | 4 | the `From` field |
| 2 | `to` | list of address | 32 | the `To` field |
| 3 | `cc` | list of address | 32 | the `Cc` field |
| 4 | `subject` | text | 1,000 | |
| 5 | `date` | optional u64 | | the `Date` field in whole seconds since 1970-01-01 UTC. None if it is missing, unreadable, earlier or not read; **none never means that the message has no date.** The sender's time zone is not kept |
| 6 | `message_id` | text | 512 | without `<` and `>`; empty if there is none |
| 7 | `in_reply_to` | list of text | 4 of 512 | as `message_id` |
| 8 | `references` | list of text | 16 of 512 | as `message_id` |
| 9 | `snippet` | text | **200 characters**, so at most 800 bytes | the start of the readable text. Empty if there is none or it was not read; **empty never means that the message has no text** |
| 10 | `attachments` | list of attachment | 32 | see below |
| 11 | `auth_summary` | structure | | P6 |
| 12 | `spam_score` | optional u32 | | the classifier's number. It has no scale and no meaning until the classifier's card gives them, and that card says what it writes for a negative or a larger one. None if nothing was scored |
| 13 | `mail_from` | text | 320 | the sender of the envelope, without a source route; empty for `<>` |
| 14 | `rcpt_to` | list of text | 16 of 320 | P5 |
| 15 | `ip_net` | byte string | 0, 3 or 8 bytes | `ip_/24` in B5.2. The first 3 bytes of an IPv4 address, the first 8 of an IPv6 one (O5). **An IPv4 address written inside an IPv6 one (`::ffff:0:0/96`) counts as IPv4:** 3 bytes. Empty if no foreign host sent it |
| 16 | `content_sha256` | 32 bytes | | P7 |
| 17 | `cut` | one byte | | **New.** P4 |

- *Address*: `name` (text, 128), `addr` (text, 320). A group is written as its members.
- *Attachment*: `name` (optional text, 255), `mime` (text, 127), `size` (u32). `name` is none if the edge **cannot tell** whether there is one: the guard's `Undetermined`, which it says to "Treat it as a name that could be anything" (*read*, `crates/inkfold-mime-guard/src/structure.rs:59`). It is empty if there is none. `size` is the length of the part as received, before any transfer encoding is removed, because that is what the guard counts. A client calls it approximate.
- *What is an attachment*: each part that holds no other part and has a name or an undetermined one, or is neither `text/plain` nor `text/html`, or was not opened by the guard.
- *Characters, not bytes, for `snippet`.* B5.2 says only "snippet ≤ 200". Counted in bytes, Hindi or Chinese would get about 66 characters. A character is one Unicode scalar value. *Alternative:* 200 bytes; it is smaller, and unfair to most scripts.
- *Text* is what the header means: encoded words decoded, folds removed, U+FFFD for what is not valid. Control characters (U+0000 to U+001F, U+007F to U+009F) become a space. **It is still the sender's text and hostile:** a client shows it as text and never as markup, and guards against characters that turn the direction. *Alternative:* the raw bytes of the fields, so that the edge parses less. Each client would then decode them, and two clients would show two senders for one message. *Judgment*, medium confidence.
- *From the message to the values.* **This request fixes what the bytes are for given values. Which values a message gives is owned by the card of the guard (O8).** T05d's vectors therefore start from values, not from messages. The contract that card must meet:
  1. It states for each field which occurrence counts if the field stands twice, which character sets are decoded, and which forms of a date are read.
  2. `from` and `from_domain` come from the same occurrence. If `from_domain` is not empty and `from` was read, `from` holds exactly one address, and its domain is `from_domain`; the two are compared as bytes after ASCII letters are lowered. Where the two readers disagree, `from` is empty and bit 0 is set, so that no message shows one sender and carries a pass for another.
  3. It states what `from` holds when `dmarc` is 8 (not exactly one `From` field with exactly one address). Whatever it holds, a client never shows it as checked.
- *A writer without a field reader* writes fields 1 to 4 and 6 to 9 empty, `date` as none, and **sets bits 0 to 4 of `cut`**. It fills the others: 10 from the guard, 11 and 12 from the checks, 13 to 15 from the session, 16 from its own read. So "not read" is never written as "there is none".
- *Mail without a sender's host* (a bounce, a local message, later a client's own copy) fits without a change: 12 is none, 15 is empty, 11 is "nothing checked".

### P4. The cap, and what is cut

**With these limits the largest plaintext is 63,951 bytes (*computed*), so none is longer than 64 KiB, AF-32's number, and no second round of cutting exists.** Its container is at most 65,094 bytes. SCR-054 allows 1 MiB for `pkesk` and `envelope` together and warns: "A message whose envelope would pass 1 MiB is refused until the sealer cuts the envelope as AF-32 proposes." (`scr/054-deliver-bytes.md:98`) After this no message is refused for its envelope's length.

- **What a person reads is cut at the end of a character:** `name` of an address or an attachment, `subject`, `snippet`.
- **What names something is never cut, because a part of it names something else.** An `addr`, a `mail_from`, a `message_id`, a `mime` or a domain that is too long is written as empty text. An address or an attachment stays in its list with that part empty.
- **In `in_reply_to`, `references` and `rcpt_to` there is one order: first each item that is too long by itself is dropped, then the list is brought to its largest count.**
- **A list with too many items keeps its first ones,** in the order of the message or of the session. `references` keeps its first and its newest 15, because `thread_hint` rests on the root (B8) and a reply on the newest.

*Worked out:* of 17 references whose first is too long, items 2 to 17 stay, 16 of them. Of 18 whose third is too long, 17 are left, and items 1 and 4 to 18 stay. Of 5 items in `in_reply_to` whose second is too long, items 1, 3, 4 and 5 stay. Of 17 addresses in `rcpt_to` whose first is too long, items 2 to 17 stay.

**`cut` says what is not whole.** A bit is set if anything of its field was cut, emptied, left out or not read (bit 5: only if it was cut, emptied or left out):

| Bit | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| Field | `from` | `to` | `cc` | `subject` | `message_id`, `in_reply_to`, `references` | `attachments` | `rcpt_to` | `mail_from` |

- **Bit 7 is `mail_from` alone,** because its empty value has a meaning. Empty with bit 7 clear is `<>`, a bounce. Empty with bit 7 set is a sender too long to write, and no bounce.
- **Bit 4 is shared by three fields, because no bit is free.** If it is set, a reader knows only that one of the three is not whole. It may use the ids that are there, and it may not conclude from an empty one that the message has none.
- Bit 5 is one bit for the whole list. If it is set, an empty `mime` means "no type, or one too long", and there may be more attachments than the list has. It is set only for a value that was cut, emptied or left out, or for a list that was shortened. An attachment whose `name` is none (undetermined), or a part that the guard did not open, does not set it.
- `snippet` has no bit: it is always a cut. `date` has none: see field 5. The marks of `auth_summary` are in P6.

**What a client owes.** It shows that a field with a set bit is not whole; it never reads an empty value as "none" while its bit is set; and when it needs the whole of a field of bits 0 to 5, it takes it from the opened body.

**What is lost for good.** The message itself is whole in the sealed body, so nothing of bits 0 to 5 is lost. `mail_from`, `rcpt_to`, `auth_summary`, `spam_score` and `ip_net` do not come from the message and stand in the envelope only (P9). What is left out of them is gone.

| Option | Cost |
|---|---|
| **(a) A limit for each field, and marks (recommended, high for the cap, medium for the numbers)** | One field that B5.2 does not list |
| (b) One cap of 64 KiB over all, cutting from the end | The order of cutting is a rule of its own, and one long list pushes out the rest |
| (c) Refuse the message | A sender with 40 people in `Cc` could not write to us |

### P5. `rcpt_to` holds this account's own addresses only

**`rcpt_to` holds the addresses of accepted `RCPT` commands that lead to this account, as the client sent them, without a source route, and no other.** The finding: "It must hold only this account's own addresses." (`spec/review/step-0-findings.md:444`) With the whole list each member would learn who got a blind copy. They stand in the order in which they were accepted. *Why 320 and not 254:* SCR-088 bounds the normal form at 254 bytes (`scr/088-directory-bytes.md:72`), after everything from the first `+` on is cut off. The address as sent still has that part, and the codec takes a command line of up to 512 bytes, so an accepted address can be longer than either number (*worked out*). *Alternative:* leave the field out; then a member does not see which of their aliases a message came to. *Judgment*, high confidence.

### P6. `auth_summary`

**The first byte is 0 or 1. 0: nothing was checked, and nothing follows. 1: these fields follow:**

| Field | Type | Values |
|---|---|---|
| `spf` | one byte | 0 to 7 of the list below |
| `spf_domain` | text, 253 | the domain that SPF was about |
| `dkim` | list, 8 | one byte (1, 2, 3, 5, 6 or 7) and `domain` (text, 253). Signatures that pass come first, then the others, each group in the order of the header |
| `arc` | one byte | 0, 2, 3 or 7 |
| `dmarc` | one byte | 0, 2, 3, 5, 6, 7 or 8 |
| `from_domain` | text, 253 | the domain of the `From` field. Empty if `dmarc` is 8, if it was not read, or with bit 4 of `marks` |
| `marks` | one byte | bit 0: SPF passed and is aligned; bit 1: a DKIM signature passed and is aligned; bit 2: signatures were left out; bit 3: `spf_domain` was too long and is empty; bit 4: the same for `from_domain`; bit 5: the same for a `domain` in `dkim`; bits 6 and 7 always 0 |
| `policy` | one byte | the policy in effect: 0 not known, 1 none, 2 quarantine, 3 reject |

The one list of results: 0 none, 1 neutral, 2 pass, 3 fail, 4 softfail, 5 temperror, 6 permerror, 7 stopped at a limit of ours, 8 no single `From` address.

- These are the results that `inkfold-authcheck` gives (*read*, `src/results.rs`). **7 and 8 stay numbers of their own.** RFC 8601 has no word for them, so a header line calls them `temperror`, `permerror` or `fail` and blames the sender for a limit of ours. A client never shows 7 as a pass.
- More than 8 signatures: the first 8 of the order above stay, and bit 2 is set. A domain longer than 253 bytes is written as empty, and its bit is set. `dmarc` and bits 0 and 1 come from the whole check and do not depend on what was left out. An empty domain in `dkim` with bit 5 clear means that the signature's field could not be read.
- *Alternative:* the text of an `Authentication-Results` field. It needs a parser in each client and loses 7 and 8. *Judgment*, high confidence.
- The mark of a local submission (ADR-011, proposed) is no value yet (O7).

### P7. What `content_sha256` covers

SCR-056 fixes one half: "`content_sha256` is computed from the message before padding and encryption." (`scr/056-spool-file-order.md:251`) It leaves open whether the results header is part of it.

**It is the SHA-256 of all of `M` of B5.2, step 1: exactly the bytes that a client has after it opens the body and drops the padding.** So a client compares without taking anything apart, with `M` as P9 defines it. *Alternative:* only the received message. If the results header stays in front, a client must then find its end first, in text that a sender shaped. *Judgment*, high confidence; not reviewed by a cryptographer.

### P8. What a reader refuses

The reader takes a `Budget` and works in this order. It stops at the first refusal, gives no field out, and its error holds nothing of the content (INV-7).

1. The length of the plaintext is compared with 63,951, the largest that can be valid, before anything is charged. More: **over budget**, and a plaintext that is too long charges nothing. Then the length is charged. More than the budget: **over budget**. The charge goes to the `Budget` of the crate that `open` already takes the container from (*read*, `crates/inkfold-envelope/src/lib.rs`), a second time, because the plaintext is a second copy in memory.
2. The fields in their order. **Malformed**, one kind for all: the bytes end early; a number or a length is not in its shortest form, or does not fit its width (`size` and `spam_score` above the largest `u32`, `date` above the largest `u64`, a count or a length above its own type); a count or a length is above its limit in P3 or P6 (seen before anything is reserved); text is not UTF-8; `snippet` has more than 200 characters; an optional value begins with another byte than `00` or `01`; a number is not in its closed list; `ip_net` has another length than 0, 3 or 8; bit 6 or 7 of `marks` is set.
3. Bytes are left over: **malformed**.

It does **not** refuse a control character, an address that is none or a strange date: its work is to be bounded, not to judge the content.

**Who wrote it, the reader cannot know.** The envelope is sealed in HPKE base mode, which names no sender. That the writer is the edge holds only after the edge's seal is checked. So a client reads the fields as the edge's, `auth_summary` above all, only under a valid edge seal. That rests on how a client learns the edge's seal key, O-24, **which is open.**

The writer refuses to write what the reader would refuse.

*Memory, worked out:* at most 63,951 bytes of input and 250 texts of 24 bytes on a 64-bit machine, with the numbers beside them: below 72,000 bytes.

### P9. The authentication results sit in the envelope only (O-16)

*A decision of its own, on a protected part. Ruled by the CTO. Not reviewed by a cryptographer.*

**Two sources disagree.** B5.2, step 1: "`M = Authentication-Results header ‖ received message` (dot-unstuffed)." (`spec/SPEC.md:446`) B5.1: "Results go into an `Authentication-Results` header inside the sealed plaintext. Clients trust that header only under a valid edge seal signature" (`spec/SPEC.md:431`). Step 3 has `auth_summary` in the envelope as well, so the spec has them twice. ADR-019, point 2 (proposed): "The authentication results no longer sit in front of the sealed message body; they travel in the envelope."

**`M` is the received message, dot-unstuffed and otherwise unchanged. The results stand in `auth_summary` and nowhere else.**

| Option | Cost |
|---|---|
| (a) The spec, in both places | The edge must finish every check before the first byte of the body; two copies of one message have different hashes; a forged results header must be cut out of the received bytes (T12, OP-9) |
| **(b) The envelope only (ruled)** | Another OpenPGP program that opens the body sees no results. **A results header that the sender wrote, with our name in it, stays in `M`, and a foreign program that reads an exported message may show it as ours.** That it need not be removed holds only for our own clients, which never read results from a header |

The edge's seal covers the envelope as it covers the body, so the results lose no protection (*worked out*). `spec/crypto.md`, O-16, recommends (b) too.

### P10. A delivery id is 16 fresh random bytes (O-21)

*Also a decision of its own. Ruled by the CTO. Not reviewed by a cryptographer.*

SCR-042 fixes that it "never depends on the content of the message" (`scr/042-spool-write-order-conditions.md:122`).

**`delivery_id` is 16 random bytes, new for each record, so nothing ties the ids of two accounts' records together. It is drawn once, before anything of the record is sealed,** because it stands in the routing bytes and in the file name. **It is never drawn again for a record that the edge sends again; a message that the sender sends again is a new transaction and gets new ids (SCR-042, change 4).** If the random source fails, there is no `250`.

| Option | Cost |
|---|---|
| (a) Derived under an edge key from the transaction and the account (AF-09) | A key, a function and a label that the spec does not name |
| **(b) Random (ruled)** | Nothing links the ids of one message. Nothing needs to: the list of SCR-050 names each record and is gone after the commit (*worked out*) |

Which source gives the bytes inside the sandbox of `edge-smtpd` is a question of gate G3, not for an engineer.

## What sealing needs from the padding rule

This section states what sealing needs from the padding rule, with the line each point rests on. Card T05c builds the rule. *P* is the padding.

- *P* is a packet of its own in the encrypted content, beside `M` and never a part of it: "An RFC 9580 Padding packet brings the content up to one of the buckets" (`spec/SPEC.md:450`).
- It is random and drawn while the body is written, and so after the hash of P7, which is computed before padding and encryption (`scr/056-spool-file-order.md:51`).
- A client never sees it: `open_message` "skips a Padding packet before or after the literal one" (`plan/tasks/T05.md:252` to `:253`).
- `seipd` has exactly the size of the smallest bucket that holds the message, one of eight (`scr/051-ipc-frame-bytes.md:264`; `scr/056-spool-file-order.md:73`).
- The bucket is chosen from the length of `M` (`scr/056-spool-file-order.md:45`). With P9 that is the length of the received message, without a results header.
- The largest `seipd` is 67,108,864 bytes (`scr/054-deliver-bytes.md:101`).
- The caller has the whole `pkesk` before the first byte of `seipd` (`scr/056-spool-file-order.md:63`).
- It pads the content only (`spec/SPEC.md:450`). The envelope is not padded: O6.

**T05d needs nothing of it. T05c and T12c4d do.**

## Worked example

*Measured:* postcard 1.2.0, the version in `Cargo.lock`, writes exactly these 184 bytes for these values, and reads them back equal. It was a throwaway program outside the repository; the vectors come with T05d. The same run gave the smallest and the largest plaintext (48 and 63,951 bytes), the two attachments below, and one byte for each 8-bit number. It covers text, lists, optional values, the nested structures and the numbers with gaps. The table itself was *computed* first, by a script that does not use postcard.

The values are those of a message of 138 bytes from `bob@example.net` to `a@example.com`, sent from a host in `192.0.2.0/24`. SPF, DKIM and DMARC pass, the policy is `reject`, the score is 1. The message, with CR LF after each line and an empty line before the last: `From: Bob <bob@example.net>`, `To: a@example.com`, `Subject: Hi`, `Date: Fri, 15 Jan 2027 08:00:00 +0000`, `Message-ID: <1@example.net>`, `Hello`. No results header stands in front of it (P9).

| At | Bytes | Field | Hexadecimal |
|---|---|---|---|
| 0 | 21 | `from` | `0103426f620f626f62406578616d706c652e6e6574` |
| 21 | 16 | `to` | `01000d61406578616d706c652e636f6d` |
| 37 | 1 | `cc` | `00` |
| 38 | 3 | `subject` | `024869` |
| 41 | 6 | `date`, 1,800,000,000 | `0180a4a7da06` |
| 47 | 14 | `message_id` | `0d31406578616d706c652e6e6574` |
| 61 | 1 | `in_reply_to` | `00` |
| 62 | 1 | `references` | `00` |
| 63 | 6 | `snippet` | `0548656c6c6f` |
| 69 | 1 | `attachments` | `00` |
| 70 | 44 | `auth_summary` | `01020b6578616d706c652e6e657401020b6578616d706c652e6e657400020b6578616d706c652e6e65740303` |
| 114 | 2 | `spam_score` | `0101` |
| 116 | 16 | `mail_from` | `0f626f62406578616d706c652e6e6574` |
| 132 | 15 | `rcpt_to` | `010d61406578616d706c652e636f6d` |
| 147 | 4 | `ip_net` | `03c00002` |
| 151 | 32 | `content_sha256` | `02a976b8044821d09b8bbb709e5a8e18c1c19ace10b6f07de157aae3e32b3a14` |
| 183 | 1 | `cut` | `00` |

184 bytes. One attachment `a.pdf`, `application/pdf`, of 300 bytes: `0105612e7064660f6170706c69636174696f6e2f706466ac02`. With an undetermined name, no type and 300 bytes: `0000ac02`. The smallest plaintext has 48 bytes: 15 of `00`, the hash, and `00`.

## Text the spec gains

**B5.2, step 3.** *Now* (`spec/SPEC.md:448`, its last sentence; SCR-046 and SCR-056 already add to this step and stay):

> The postcard plaintext is `{from, to, cc, subject, date, message_id, in_reply_to, references, snippet ≤ 200, attachments[{name, mime, size}], auth_summary, spam_score, mail_from, rcpt_to, ip_/24, content_sha256}`.

*Proposed:*

> The postcard plaintext is `{from, to, cc, subject, date, message_id, in_reply_to, references, snippet, attachments[{name, mime, size}], auth_summary, spam_score, mail_from, rcpt_to, ip_net, content_sha256, cut}`. SCR-004, part a, gives each field its type, its limit and its bytes. It is at most 64 KiB: text for people is cut at a character, an address, an id or a domain is never cut but left out, and `cut` marks the fields that are not whole or were not read. `snippet` is at most 200 characters. `rcpt_to` holds only this account's own addresses. `content_sha256` is the SHA-256 of all of `M`. A change to the plaintext takes a new `ver`, and a second `ver` must bind itself, by its `info` or its associated data, so that one cannot pass as the other (not reviewed by a cryptographer).

**B5.2, step 1.** *Now:* the sentence quoted in P9. *Proposed:*

> `M` = the received message, dot-unstuffed and otherwise unchanged.

**B5.2, step 4** gains:

> `delivery_id` is 16 random bytes, new for each record, drawn once before sealing and never again for a record that the edge sends again; a message that the sender sends again is a new transaction and gets new ids (SCR-042, change 4).

**B5.1, "Sender authentication".** *Now:* the two sentences quoted in P9. *Proposed:*

> Results go into `auth_summary` in the envelope. Clients trust them only under a valid edge seal signature, and read the signature as "processed by edge epoch E". A client never takes a result from a header of the message.

The last sentence of that paragraph stays.

**The files that would change on acceptance, by the CTO's own commit:** `spec/crypto.md` (4.6, O-15, O-16 and O-21: the plaintext, what the hash covers, the place of the results, the id); `vectors/envelope.json`, which does not exist (B6.8), with the example above and one container of it under a disposable key, and with it `contracts.lock`; and `spec/wire/`, which does not exist either, only if the CTO wants the types there and not in `inkfold-envelope` alone. This request edits none of them.

## Tests (T05d)

1. *All vectors start from values.* The example and the two attachments, byte for byte, in both directions; the smallest plaintext.
2. Each limit of P3 and P6 just at and just above it: the writer cuts or empties and sets the bit, the reader refuses. The largest plaintext is 63,951 bytes and is read.
3. Cutting inside a character of 2, 3 and 4 bytes; 200 characters of 4 bytes in `snippet`; an address one byte too long becomes empty and never a shorter address; the four cases worked out in P4, each with its bit. An empty `mail_from` with bit 7 clear and with bit 7 set. Nine signatures, and each domain of P6 one byte too long, with their marks. A writer that got no header fields sets bits 0 to 4.
4. Every refusal of P8 for the reason it names: an overlong number and length, each unknown number, a number one above the largest `u32` and `u64`, a set free bit of `marks`, a byte left over, a cut at every length.
5. proptest: what is written is read back equal, and arbitrary bytes that are read are written back the same. The fuzz target `envelope_decode` is widened to the plaintext.
6. `inv_5_…`: a count of the largest number with no items behind it reserves nothing. `inv_7_…`: marked text is in no error and no `Debug` output.
7. Owed by T12c4d: a message to two addresses of one account and one of another; neither envelope names the other account's address. **This test is not dropped when T12c4d is cut into parts.**

## Effects elsewhere (nothing is edited here)

| Text | After acceptance |
|---|---|
| T05, OP-7 | closed by P2 to P7, and P9. OP-9: the cap is closed; padding of the envelope stays (O6). OP-8: P10 |
| `docs/plan.md`, row T15d; `plan/tasks/T15.md:46`, `:68` and `:1571` | T15d no longer waits for SCR-004. Already true today |
| `plan/tasks/T12.md:1300` to `:1305`; `plan/tasks/T14.md:757`, `:786` | the commit over several recipients is SCR-050, the exact bound is SCR-054, decision 3. Already true today |
| `docs/plan.md`, row T51h | its second half loses T05d and O-15; it still waits for O-24. O-13 is answered already |
| SCR-037, group C | the line `allow inkfold-envelope postcard serde` is accepted as names; the CTO's row at G3 for this crate comes with T05d |
| T12, OP-9 (removing forged result headers) | not needed for our clients (P9), at the cost named there |
| SCR-061, `:699` | "The bytes of `auth_summary`" exist; the mark of a local submission does not (O7) |
| `docs/api/ui-endpoints.md:738` | "the exact layout" is no longer open |
| SCR-003, being drafted | catch-all, sender filters, letters outside ASCII and the replies to refused content are its matter |

## Cards

| Card | What this does |
|---|---|
| **T05d** 🔴 (M) | Released, once this is accepted. Owns `inkfold-envelope`: types, writer with the cutting, reader, vectors, fuzz |
| T15d, the rest | Not by this text: Appendix A shows that nothing of it waits for SCR-004 |
| T12c4d (sealing in `edge-smtpd`) | **Not released.** It still needs the padding rule (T05c), staging (SCR-107, proposed), the random source at G3 (P10), O10 ruled in SCR-019, and part b for the keys. It can go before the card of O8, with the writer that has no field reader (P3) |
| T51h, second half | Not released: O-24, how a client learns the edge's seal key |

## Open, for the CTO

*Ruled by the CTO after the check. O1 and O2 are now P9 and P10, and O9 is the section on the padding rule.*

**O3. Whether version 1 allows suite `0x0002` only (O-15).** *Ruled:* no rule here. The edge seals with the suite that the KeyBundle names (SCR-049, decision 4), and clients make `0x0002`, the default of B6.6. *Cost:* a KeyBundle of suite `0x0001` puts the subject and the snippet, which is text of the body, under another suite than the body. Which suite a real install uses is the CEO's (H4, O-36), and so is `compat_x25519` (H8). *Alternative:* refuse `0x0001`; it would decide a part of H4.

**O4. Whether the `"VE"` header is authenticated (O-15).** *Ruled:* no change while there is one `ver`. Card T05a tests that an envelope with any one byte changed does not open, and the edge's seal covers the whole container. P2 has the condition for a second `ver`. *For the cryptographer:* whether `ver`, `suite` and `enc_len` should be associated data, which would change B5.2 and T05a.

**O5. The network of an IPv6 sender.** The spec has two pairings: B5.1 counts "5 per IPv4 /24 or IPv6 /64" (`spec/SPEC.md:395`), and "a /64 counts as one rate-limit unit" (`spec/SPEC.md:905`), while `edge-gate` has "200 per /24 or /48" (`spec/SPEC.md:854`); finding R-26 asks for /48. *Ruled:* the first 8 bytes, a /64, because B5.1, the section of this process, pairs /24 with /64. *Cost:* a /64 is often one subscriber or one server, and it is stored for good: a client can show less of it, and nobody takes back what is stored. If R-26 is accepted for the counting, this field need not follow. Medium confidence; a ruling to keep stored data to the least, made before use, would change it.

**O6. Padding of the envelope.** *Ruled:* none, **for test installs only. No real mail is stored before this is ruled.** *Cost:* the ciphertext is the plaintext and a fixed number of bytes, so **the vault knows the length of the plaintext to the byte.** That shows more than R-24's "roughly how many recipients and attachments a message has" (`spec/review/step-0-reviewer-report.md:209`): whether a message is a reply (`references`), how long its subject is, how many signatures it has. Two copies of one message for two accounts have almost the same length, in the same hour and bucket, so the length links what the separate ids of P10 keep apart. *Alternative, for the cryptographer:* zero bytes behind the last field up to one of a few sizes. P8 refuses bytes left over, so that takes a new `ver`; and stored envelopes cannot be padded afterwards (O-14). To accept the leak for real mail is a part of the approval to carry real mail, which is the CEO's.

**O7. The mark of a local submission.** SCR-061, 3.5, lets a client file its own sent copy only if `auth_summary` says that this account submitted it, and until then "the copy stays where the edge put it". *Ruled:* later, with the checks on a submission (part c), because the value may be written only after checks that nobody has specified. *Cost:* a member's own copy stays in the Inbox until then.

**O8. Who reads the header fields and the text at the edge.** `inkfold-mime-guard` is the only crate that may use the MIME library, and it leaves `From`, `To`, `Subject` and the others unread on purpose (*read*, `src/structure.rs`). *Ruled:* the guard hands out the fields of P3 with its own settings, on a new card that meets the contract in P3; first without `snippet`, because decoding text parts and HTML is a card of its own. *Alternative:* a second parser in `edge-smtpd`, which SCR-014 allows only if its result passes the same checks. A message can be received and stored before that card, but its list view shows no sender and no subject.

**O10. Which expiry stops sealing (O-18, SCR-019, a draft).** *Ruled, for test installs:* the KeyBundle's `expires` alone, which SCR-049 checks already. *Cost:* a certificate that carries an expiry of its own is sealed to after it. It touches INV-6: marked for the cryptographer. SCR-019 is the place that states it.

**O11. Encrypted staging.** T12c4b needs it (O-26; T12, OP-7 and OP-28), and card T14, OP-14, gives it to SCR-001 and SCR-003, not to this one. *Ruled:* a request of its own. That request is SCR-107 (proposed, pull request 244). A cipher over pieces needs a rule against reordering and cutting that the spec does not name, and no card invents one.

## What this does not decide

O-14 (re-wrapping): nothing re-wraps an envelope before it is ruled (SCR-089, decision 6). The bytes of a client's own sealed mail and its associated data (O-20, SCR-006). Whether a trace field or `REQUIRETLS` is recorded (T12, OP-17 and OP-18): no field here, so both are lost, and a field later takes a new `ver`. Everything in Appendix B.

## Not checked

- The sums of P3 and P4 were made by one script and by a second one of the check, and the largest and smallest plaintext by postcard. No code of ours was written: the measurement used plain structures with the limits of P3 filled, and **not** the reader of P8. That the library alone refuses all that P8 refuses was not tested, and T05d must not assume it.
- That the sandbox of `edge-smtpd` lets it draw random bytes (P10).
- No envelope of real mail was measured against the limits.
- Whether `inkfold-authcheck` can give a domain above 253 bytes, whether every caller sees all that P6 needs, and in which order it lists signatures beyond what its comments say.
- ADR-001, 013, 016 and 019 were read in part.

## Row for `docs/company/decisions.md`, if accepted

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-004, part a, accepted, for building with disposable test keys only: each field of the envelope's plaintext has a type, a limit and its bytes; at most 64 KiB; what names something is never cut; `rcpt_to` holds only the account's own addresses; `content_sha256` covers all of `M`; the authentication results stand in the envelope only; a delivery id is 16 random bytes. No new frame: accepted requests had settled those of the receive path. | CTO, under the CEO's delegation | T05d is needed before anything can be sealed or read. | A cap over the whole; the raw header fields; a version inside. | The numbers are judgment. The vault knows the envelope's length to the byte: no real mail before that is ruled. Not reviewed by a cryptographer. |

---

# Appendix A: what was left to SCR-004 (not proposed here)

*R*: needed to receive, store and read the first message in the first install. *S*: needed to send one. *Later*: neither, though often owed before real mail. "Nothing" means that nothing of the point is left.

| # | What, and where it is left | Waiting | Settled since by | Left | For |
|---|---|---|---|---|---|
| 1 | `Deliver` in pieces, bounds of the envelope and previews (`plan/tasks/T15.md:68`; `scr/036-evp-frame-bytes.md:243`) | T15d | SCR-054; built (T15d3) | nothing | R |
| 2 | The exact bound of a record (`scr/044-spool-file-bytes.md:251`; `plan/tasks/T14.md:757`; `plan/tasks/T12.md:1302`) | T12c4 | SCR-054, decision 3: "nothing that the spool's writer accepts is unsendable" | nothing | R |
| 3 | `Hello`, `Welcome`, the times of `Ping` and of a silent link (`scr/043-evp-sending-rules.md:811`; `plan/status/T15a.md:36`) | T15d | SCR-055; built (T15d4) | nothing | R |
| 4 | The codes of `Nack`, a bound on `retry_after_s`, the vault's check of the ids (`scr/038-account-database-for-mail-from-the-edge.md:261`; `scr/047-routing-record-bytes.md:277`; `scr/061-jmap-methods.md:695`) | T15d, T17b | SCR-085; the vault's half is built | nothing here. The 600 s at the edge wait for a card of T15 | R |
| 5 | One commit for several recipients (`plan/tasks/T12.md:1300`; `plan/tasks/T14.md:786`) | T12c4, T14c | SCR-050: "It no longer waits for SCR-004"; built (T14c1) | nothing | R |
| 6 | What a start of the spool does (`plan/tasks/T14.md:691`) | T14 | SCR-030 and SCR-042; built | nothing | R |
| 7 | The Directory: bytes, lookup, versions (`plan/tasks/T15.md:1571`) | T15d, T12c3 | SCR-088 | nothing for ASCII addresses without catch-all | R |
| 8 | The bytes under the edge seal, the `LP` (`scr/007-auth-keys-and-crypto.md:376`; `plan/tasks/T13.md:876`) | T13c, T12c4d | SCR-089; built (T13c1) | nothing | R |
| 9 | The integers of the `"VE"` header (`scr/007-auth-keys-and-crypto.md:377`) | T05a | SCR-046; built | nothing | R |
| 10 | The suite of a `mek_pub`; how a KeyBundle is carried (`scr/046-envelope-header-integers.md:97`; `scr/007-auth-keys-and-crypto.md:378`) | T33b | SCR-049; built | nothing | R |
| 11 | What the hash covers; whether the header is authenticated; suite `0x0002` only (`scr/046-envelope-header-integers.md:98` to `:100`) | T05d, T12c4d, T51h | the half on padding: SCR-056 | **P2, P7, O3, O4** | R |
| 12 | The envelope's plaintext and its cap (`plan/tasks/T05.md:27`, `:333`) | T05d | no | **P1 to P8** | R |
| 13 | Where the results sit (`spec/crypto.md:934`; `scr/README.md`, row 004) | T12c4d | no | **P9** | R |
| 14 | How a delivery id is made (`plan/tasks/T05.md:337`; `scr/038-account-database-for-mail-from-the-edge.md:449`) | T12c4d | in part: SCR-042, change 4 | **P10** | R |
| 15 | Who takes `KeyBundle` at the edge, where bundles, pins and versions lie, the alert to the vault (`plan/tasks/T31.md:75`; T33, OP-9 to OP-11) | T33c, T12c3, T31a3 | no | **part b** | R |
| 16 | How a pin arrives: grant, binding, receipt (`scr/070-invites-and-enrolment.md:126`, `:239`; the idea document of the admin console, pull request 234; X-52) | T37e to T37g for real use | the binding's bytes only: SCR-070, decision 6 | **part b** | R for a real member; a test places the pin itself |
| 17 | Whether the edge's authority is known (`plan/tasks/T37.md:41`, `:109`) | T37 | no | **part b** | R, as row 16 |
| 18 | `Submit`, `OutStatus`, the id of a repeat, X-56 (`plan/tasks/T15.md:1571`) | T15d, T24 | SCR-005, part 1; frames built (T15h) | nothing | S |
| 19 | Opening a submission, its checks, the frames `0x14` and `0x94` (`plan/tasks/T24.md:16`; `docs/plan.md`, row T24e; `scr/005-outbound.md:306`) | T24e | no. SCR-005 names the conditions | **part c**, with SCR-003 for the right to an address | S |
| 20 | How the edge gets the device list (`scr/069-device-list-bytes.md:134`) | T24e | its bytes only: SCR-069 | **part c** | S |
| 21 | Frames for a stop, a suspension and its lift (`scr/005-outbound.md:309`) | T24e, T35 | no | **part d** | Later, before real mail |
| 22 | The protected return path (`scr/README.md`, row 004; T14, OP-13) | T24d | no (O-26) | **part d** | Later |
| 23 | What ends a record that is refused for ever; `452 4.2.2`; X-64, X-67 (`scr/043-evp-sending-rules.md:807`; `plan/tasks/T17.md:335`) | T12c, T14 | no. SCR-085: no code lets the edge delete | **part d** | Later, before real mail |
| 24 | How long a delivery id is kept (`plan/tasks/T16.md:929`) | T16 | no. The code removes none | **part d** | Later |
| 25 | The 14 days; the hand-over list; X-59 and X-60 (T14, OP-12) | T14 | in part: SCR-050 has a list and no commit record, so both readings need new words | **part d** | Later |
| 26 | The default size of the spool (T14, OP-5) | T15g4 | the value is a field of the signed configuration (SCR-033) | ADR-008's formula: **part d** | Later |
| 27 | An acknowledgement of the Directory, the routing snapshot, catch-all, sender filters, a new `dir_key`, addresses outside ASCII, the domains for `edge-out` (`scr/088-directory-bytes.md`, "What stays with SCR-004") | T17d, T24d | no | **part d**; addresses with SCR-003 | Later; the domains are S for local mail |
| 28 | `Feedback`, and the keys of the spam model | T43 | the CEO's directive defers it | nothing in version 1 | Later |
| 29 | A brake for the whole link on a full disk (`scr/085-nack-codes-and-ingest-check.md:88`) | none | no | only if wanted | Later |

**On the receive path, but not left to SCR-004:** padding (T05c), the expiry (O10), staging (O11), the reader of the fields (O8), the address parser and the replies to refused content (T12, OP-8, OP-10 and OP-24; SCR-003), and how a client learns the edge's seal key (O-24).

# Appendix B: the later parts (an outline, not proposed here)

| Part | What | Why in this place | What it needs first |
|---|---|---|---|
| **b** | **The keys of an account at the edge.** First half: `edge-spool` takes `KeyBundle` (`0x85`), checks it under a pin, keeps the bundle, the pin and the highest version in a folder like that of the Directory; `edge-smtpd` reads and checks again; one frame for the alert. Second half: how the pin arrives | Without a pin every message gets `451` (INV-16). It is receive path and not an extra | The CTO's working preference is the pins in the owner-signed configuration, not a file that root places on the edge, which is the question WB-09 and waits for the CEO. Also what "authority known" rests on without ADR-016's snapshot, and how the edge and a vault restored from an older backup come together again (SCR-078, "Open: owed before real mail") |
| **c** | **Opening a submission.** The bytes of the sealed submission (O-23), the public half of the submission key and its signature, the device's signature, the frames `0x14` and `0x94`, the checks 1 to 6, the device list at the edge, the mark of O7 | The send path. T24e | A way to open 50 MB in parts within B1.3 (SCR-005, "What this needs from other requests", 1), which is a cryptographer's choice; the right to an address (SCR-003); part b, because the device list is signed by the AIK |
| **d** | **Ends and changes.** Records refused for ever, the life of an id, the 14 days, the return path, stops and suspensions, the snapshot or an answer to the Directory, `dir_key`, the domains for `edge-out` | Needed before real mail, not for the first message | The three redesigns named in `scr/README.md` |
