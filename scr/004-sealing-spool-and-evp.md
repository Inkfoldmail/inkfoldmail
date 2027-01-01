# SCR-004: sealing, spool and EVP. Part a: the plaintext of the envelope. Part b: an account's keys at the edge

**Part a stands first. [Part b](#part-b-an-accounts-keys-at-the-edge) has a header of its own. Both are accepted.** The header here is part a's.

- Status of part a: **accepted by the CTO under the CEO's delegation**, 2026-12-30, for building with disposable test keys only, after an independent check and a delta check (Fable 5.2, on pull request 240) and the CTO's read of the whole. **Not reviewed by a cryptographer:** the review of B6.9 stays owed before real mail. No real mail is stored before O6 is ruled. `spec/SPEC.md` is not edited here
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

About twenty places leave something to SCR-004, which had no file. Since they were written, other accepted requests have settled most of it, **every frame that carries a message from the edge to the vault included**. Appendix A has the whole list. What is left in the receive path and belongs to this request is the content of the envelope (T05d), and how the edge comes to hold a member's keys (part b, below).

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

**O7. The mark of a local submission.** SCR-061, 3.5, lets a client file its own sent copy only if `auth_summary` says that this account submitted it, and until then "the copy stays where the edge put it". *Ruled:* later, with the checks on a submission (part d; it was part c when this was ruled), because the value may be written only after checks that nobody has specified. *Cost:* a member's own copy stays in the Inbox until then.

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

# Part b: an account's keys at the edge

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-30, for test installs and disposable test keys only, after an independent check and a delta check (Fable 5.2, on pull request 253) and the CTO's read of the whole. **Not reviewed by a cryptographer.** K-O2 was reserved to the CEO on acceptance. For the delegated ruling of 2027-01-01, see [SCR-195](195-private-test-install-enrolment.md). WB-09 blocks use with real mail
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** K2: the slip is bounded by one frame's write limit, 5 seconds (*judgment*). A yes of `still_allowed` is good for one frame, is asked for as the last step before the frame is handed to the writer, and is never used again. The limit runs from that question. When it passes before a byte was offered, the question is asked again; later, the frame is dropped and the connection closed (card T17e1). The limit bounds what the vault offers: what the system has taken by then can still arrive after it. Not reviewed by a human cryptographer
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** "Cards of part b", the row of `edge-spool`: that the check is shown to run under the sandbox, with its list of calls, is a condition of that card's merge and not of its release. Its layer line is granted. Not reviewed by a human cryptographer
- Author: drafter for the CTO (Opus 5.6), on the CTO's rulings of 2026-12-30. Changed the same day after a Fable 5.2 check ("accept after changes", on pull request 253) and his rulings on it
- Spec sections changed: B3.1 (two rows), B5.1 "KeyBundle" (rules), B5.9 (one field)
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)": when the vault sends a `KeyBundle`, and that nothing answers it. No frame changes. How a pin arrives is B5.1 and E-1, which B0.9 does not list; it decides whom the edge trusts, so it is treated as protected. The bytes and the checks of SCR-049 stay
- Invariants: INV-2, 5, 6, 7, 11 and 16 are applied. None is changed
- Sources, accepted: SCR-029, 033, 036, 049, 061, 069, 070, 071, 075, 078, 088, 099. Sources, no authority: ADR-001, 002 and 014 (proposed); findings in T12, T15, T33 and T47
- Line numbers of part b: `main` at `f65e2787`

## Summary of part b

Today a `KeyBundle` that reaches the edge is dropped (`plan/status/T15d2b.md:31`), and no text says how the edge learns an account's AIK. So every message would get `451 4.7.0`.

**The pin** (account id and AIK) stands in the signed configuration. **The bundle** comes from the vault, is checked by `edge-spool` under that pin and lies in one file per account. `edge-smtpd` reads the file and checks it again for each recipient.

**The cost: each new member needs an owner's signature on a new configuration, a restart of the edge, and after it one request by the member's app.** The app's first `Key/set` always comes before the pin, so that first bundle is always refused (`NoPin`). Pins without a restart, a pin that changes, and an answer to the vault are part c.

**When part b was accepted, two things blocked use in the running programs:** no program showed the AIK to the owner (K-O1), and the vault's authority check blocked enrolment (K-O2). SCR-195 allows the single-edge disposable test-install exception following the delegated ruling.

## Decisions

### K1. The pin stands in the signed configuration

**A new list `[[pins]]`. Each entry has `account`, 32 lower-case hex digits, and `aik`, 64 lower-case hex digits. At most 250 entries. No `account` and no `aik` stands twice. The list may be absent, and then nothing is pinned. `edge-spool` and `edge-smtpd` use it.** Neither value is a secret. **An `aik` that is no usable Ed25519 key is refused at the start,** by the check `usable` that `vault.directory_key` and the seal keys get (`crates/inkfold-config/src/fields.rs`), and not later as `NotSigned` for every bundle.

- **A new member:** the member enrols; the owner gets the AIK (K-O1), adds the entry, raises `version`, signs, and places the file; `edge-spool` and `edge-smtpd` are restarted; the restart makes a new link, and the bundle comes with the first request that the member's app makes after it (K2). **This is the normal way for every member:** the bundle of the first `Key/set` came before the pin and was refused. Until all that is done, mail for the member gets `451 4.7.0`.
- **A restart** cuts the sessions that are open. Their senders try again.
- **A pin never changes in this part.** B5.1 lets the edge accept a new AIK "only when the old AIK signs the rotation" (`spec/SPEC.md:426`), and nothing here can show that signature. An owner who does change an `aik` gets no mail for that account: the stored bundle fails under the new key and counts as damaged (K5). This fails closed.
- **A pin that is taken out:** `NoPin`, so `451 4.7.0`. `edge-spool` deletes the account's file at the start that reads the new configuration (K5).
- **A build that does not know the field refuses the whole file** (SCR-033, decision 1). So the new programs come first, on both hosts, then the first file with pins.
- Whether an owner-signed file may change a **real** host is WB-09, which awaits the CEO. A test install accepts a higher version (`scr/033-signed-configuration.md:60`).

**Do 250 pins fit?** *Measured* with a copy of the merged reader (`crates/inkfold-config/src/reader.rs`) whose item limit was lifted, and all other fields at their largest (7 domains, 32 seal keys):

| | Items (limit 512) | Bytes with certificates of 2,048 bytes (limit 65,536) |
|---|---|---|
| Without pins | 330 | 20,709 |
| 250 pins as tables | **1,830: does not fit** | 52,459: fits |
| 250 pins as one text each, `"account:aik"` | **582: does not fit** | 45,967: fits |

Within 512 items, **30** tables fit beside the largest rest, and 74 beside one domain and one seal key (*worked out*: 6 items a table).

| Option | For an engineer | For the operator |
|---|---|---|
| **(a) Tables, and the item limit goes from 512 to 2,048 (ruled)** | One number of SCR-033, decision 1, and its tests. The limits on bytes, parts and nesting stay | 250 members in every configuration |
| (b) One text each, 512 stays | A small parser of our own inside a signed field | 180 pins beside the largest rest; 250 only with fewer seal keys, and those only grow in number |
| (c) Tables, 512 stays | Nothing | At least 30 members |
| (d) A second signed file for pins | A new label, a new mark, a new reader | A second file to sign |

2,048 is *judgment*: the 1,830 and 218 of room.

**This changes the contract of the configuration's reader, and a card of its own carries it.** The accepted text is SCR-033, decision 1: "at most **512 items**" (`scr/033-signed-configuration.md:28`). In the code it is `items: 512` in the constant `BUDGET` (`crates/inkfold-config/src/reader.rs:27`), the test `the_budget_has_512_items` beside it, and the entry `pins` in `LISTS.tables` (`crates/inkfold-config/src/fields.rs`). The largest configuration of that decision grows from 330 items to 1,830.

### K2. When the vault sends a bundle

**A `KeyBundle` leaves the vault only while that member has a live session.** There are two occasions:

1. **`Key/set` with a `keyBundle`:** after the commit, the bytes that were just written.
2. **The member's first request with a token after each start of the link** (each `Welcome`): the stored bytes, read inside that request through `MessageStore::account(auth)`. "First" is counted for each account. The account counts as served once the frame is written, or if there is no bundle yet; else the next request tries again. A refresh of a token is not such a request.

**If the link is down,** the bytes of a `Key/set` wait in memory, together with the `Caller` of the request that brought them. **Right before every write to the link, a waiting one included, `vault-core` asks once more whether that `Caller` still stands.** The question exists: `Gate::still_allowed` (`crates/inkfold-authsvc/src/gate.rs:584`) looks up the token, the device and the account again. If the answer is no, or cannot be had, the bytes are dropped and nothing is sent. At a sign-out and at the end of the token they are dropped as well, without waiting for the link.

*What "live" means here:* the access token of the request that brought the bytes is still good, so at most 15 minutes. A member who stays signed in gets a new token by a refresh; the bytes held under the old one may be dropped, and occasion 2 then sends the stored ones. This is the strict reading.

**One waiting place for each account, and the higher version keeps it.** The vault takes the version from bytes 60 to 67 of the container, where SCR-049 puts it, as a hint: it can check no signature. A lower version never replaces a higher one, whichever came later. The same version with other bytes is refused, and the first is kept. The same bytes again only bring the newer `Caller` with them. A container of fewer than 68 bytes is not sent. At most 250 × 16,384 = 4,096,000 bytes. There is no answer from the edge.

**A login is no occasion.** In the merged code `Gate::login_finish` answers with a pair of tokens (`crates/inkfold-authsvc/src/gate.rs:705`) and with no `Caller` and no account id, so nothing there could open the store. Occasion 2 covers it: the app's first request after the login has both.

**How INV-11 reads here** (*the CTO's reading, and the CEO is told*): **no new exception.** Every send happens inside or beside a live session of that member, and reads only that member's own stored bundle through `MessageStore::account(auth)`. Between the last question and the write a sign-out can still slip in; what then leaves is a public object that the member had asked to publish. The other way, all bundles after each `Welcome` with nobody signed in, would be a further exception, which only the CEO can give. It is not taken.

| What happens | At the edge | When it is whole again |
|---|---|---|
| The vault restarts before the frame is sent | keeps the older bundle and seals to it | at that member's next request: a restart makes a new link |
| The vault restarts after the edge stored it | has the new one | no gap |
| The link is down at `Key/set`, and the session is live when it comes up | keeps the older one | when the link is up |
| The same, and the session has ended | keeps the older one | at that member's next request after the link is up |
| The link drops after the frame was written and before the edge has it | keeps the older one | at that member's next request on the new link |
| `edge-spool` stops between the frame and the rename | keeps the older one | the same |
| `edge-spool` or `edge-smtpd` restarts | the files are there | **no gap** (K5) |
| The edge refuses the frame or cannot write it, and the link stays up | keeps the older one, or none | at that member's next request after the **next** start of the link, or at the next `Key/set` |
| The pin is added after the bundle was sent | refused it (`NoPin`), holds none: `451` | at that member's next request after the edge's restart |
| The edge's disk is lost or made new | holds none for anybody: `451` | **for each member at that member's own next request** |
| The vault is restored from an older backup | keeps the higher version and refuses the older | the app must sign above it: part c (`scr/078-restore-and-rollback.md`, "Open: owed before real mail") |

**What it costs.** One read and at most 16,384 bytes for each member and start of the link. **And mail: while the edge has no usable bundle for a member, each message is answered `451 4.7.0`. The sender's server tries again for as long as it is set to, which is days and not forever (about 5, `spec/SPEC.md:327`), and then returns the message to its sender. The member never gets it.** So a member whose app stays shut for longer than that after the edge's disk was lost loses mail. An *older* bundle loses none, but it can be from before a device was revoked.

### K3. How `edge-spool` finds the pin

The frame has one field, `signed`, and names no account. **`edge-spool` reads bytes 36 to 51 of the container, where SCR-049 puts the account id, as an unverified hint. It compares them with the pinned accounts. With no match the frame is refused as `NoPin`. With a match, `check` runs with that account's pin.** A container of fewer than 52 bytes is `Malformed`.

The size and the 52 bytes are looked at before a pin is chosen, so an oversize frame for an account without a pin is `OverBudget` here, where `check` alone would say `NoPin`. Both are refusals, and only the name in the alert differs.

*Why a forged hint can do no more than fail.* It only chooses which pinned key is tried.

- If it names an account whose AIK did not sign the container, the signature fails: `NotSigned`.
- If the signature is good, the hint was a signed byte string: the reader accepts the container only with a first field of exactly 16 bytes, so bytes 36 to 51 are `account_uuid`. `WrongAccount` can then not happen. The line stays in `check`.
- No file name is made from the hint. The name comes from the pin that matched.

**SCR-049's order is unchanged.** Its decision 7 orders the checks of the reader, which starts after a pin is chosen, and `check` refuses an account without a pin before the reader already. The reader still sees no field before the signature.

*Alternative:* try every pin, up to 250 signature checks for each frame. Or a frame that names the account: a new layout of `0x85`, and that name would be a hint as well.

### K4. Who checks, and when

**`edge-spool`, before it stores.** The callback of the link must not block (`crates/edge-spool/src/link.rs:73`), so it does steps 1 to 3 and a task does the rest.

| # | Step | Otherwise |
|---|---|---|
| 1 | the container has at most 16,384 bytes; checked before it is copied | `OverBudget` |
| 2 | the hint matches a pin (K3) | `Malformed`, `NoPin` |
| 3 | it is put in the one waiting place of that pin. **The higher version keeps the place, whichever came first,** by bytes 60 to 67 as a hint. The same version with other bytes: the first stays. At most 4,096,000 bytes in all | fewer than 68 bytes: `Malformed`; else dropped and counted |
| 4 | the held file is read: missing means no highest version; whole means its version, expired or not; anything else is *damaged* (K5) | damaged: refused |
| 5 | `check` of SCR-049 with the pin, the edge's `install_id`, that highest version and the clock | its nine names |
| 6 | `expires` is at most now + 7,776,000 seconds (K7) | `TooFarAhead` |
| 7 | the version is higher than the held one (K6) | equal: nothing is written |
| 8 | it is written (K5) | the held one stays |

**Steps 4 to 8 run as one unit for an account:** nothing else reads or writes its file in between.

A forged frame with a high number can keep a good one out of the waiting place until it is refused, a moment later. Only the vault can send one, and it could as well not have sent the good one.

**`edge-smtpd`, for each recipient at `RCPT` and again before sealing.** It opens the account's file by the pinned id, reads at most 16,385 bytes, and runs `check` and step 6 itself. As highest version it uses the highest that it has seen for the account since its start. There is no cache: one small file and one signature check for each recipient.

**What that second check does not catch.** After its own restart `edge-smtpd` remembers no version. An older bundle that the AIK did sign, put back behind it, is then accepted until it expires. A forged or a foreign one never is.

**A certificate that cannot be used** (it does not parse, is revoked, or has no suitable subkey) counts as no valid key, at `RCPT` already (T33, OP-17). `edge-spool` does not look into the certificate and stores such a bundle.

**A clock that cannot be read:** no key (`crates/inkfold-keybundle/src/lib.rs`, on `check`).

### K5. Where it lies

**The folder is `/var/lib/inkfoldmail/keys`.** The deployment makes it, as it makes `routes`: owner `edge-spool`, group `edge-smtpd`, exactly mode 0710. Both daemons check it at their start and do not repair it.

**One file for each account. Its name is the account id in 32 lower-case hex digits. Its content is the signed container, byte for byte as it came, and nothing else.** Mode 0644, behind the folder's fence (SCR-088, decision 7). The file is also the mark of the highest version, so the bundle and its mark cannot disagree. **An expired one is kept**, for the mark.

**Writing:** a temporary file `new` in the same folder (SCR-099, O2), sync, rename, sync of the folder. One write at a time. A left-over `new` is removed at the start.

**Files of pins that were taken out:** at its start, after the configuration is accepted and its mark is raised (SCR-033, decision 6), `edge-spool` deletes each file whose name is an account id without a pin. Any other name is left alone and gives an alert. So the id of an ended account does not stay on the edge. *Cost:* the mark goes too. If the pin comes back later, the account starts as after a lost disk; and a configuration that leaves out all pins by mistake deletes every file, which each member's next request repairs once the pins are back.

**A torn write** leaves `new` and never the account's file. If a disk still gives back a file that is cut or altered, its signature fails.

**A damaged file is not a missing one.** If the held file cannot be read, or fails any check of SCR-049 before the version is compared (its lines 1 to 13), `edge-spool` takes **no** bundle for that account and raises an alert. Otherwise an old bundle could come in by way of a broken disk. **It stays refused until the operator acts** (ruled). *Remedy:* the operator stops both daemons, removes the file and starts them again. `edge-smtpd` must restart too, because it remembers the highest version and would refuse a lower one that `edge-spool` now takes. The new link then lets the member's next request bring a bundle. That gives up the mark, as a lost disk does.

**After a lost mark** a vault that was taken over could bring back an older bundle that the AIK did sign, for example one from before a device was revoked. It works only until that bundle expires, so for at most 90 days (K7).

**What somebody who holds the edge gains from the files:** the public keys, which accounts exist, when each bundle changed, and what the certificate carries, which can be a user id (SCR-049 measured one that has it). They can also put back an older signed bundle, as above. No private key and no mail lies there. *Worked out:* a live edge sees more than this already, since each message passes through it before it is sealed; a copy of the disk alone gains the list of accounts and keys.

**The sandbox** (SCR-075, decision 4): `edge-spool` gets the folder with the rights that it has on `routes` (make, read, list, remove a file), and `edge-smtpd` gets it read-only. The rename stays in one folder, so no floor changes. With mode 0710 `edge-smtpd` cannot list the folder and does not need to: it knows the names from the pins.

| Option | Cost |
|---|---|
| **(a) One file for each account, the container alone (recommended, high)** | 250 small files |
| (b) One file for all | Each change rewrites everybody's keys, and one fault stops everybody's mail |
| (c) A version beside the bundle | Two things that can disagree after a crash |
| (d) A frame between the two daemons | `edge-smtpd` depends on `edge-spool` for each recipient, and still has to check |

### K6. Which bundle is kept

| The new one | |
|---|---|
| higher version | replaces the held one |
| equal version, the same bytes | nothing to do |
| equal version, other bytes | **the held one stays** (T33, OP-8). Counted |
| lower version | refused, `LowerVersion`. The held one stays |
| refused for any other reason | the held one stays |

A refusal never closes the link.

**The held one has expired and the member's app has made no request with a token since the link started.** Mail for that member gets `451 4.7.0`, at `RCPT`. Senders try again for some days and then return the message; the member never gets it (K2). Nothing older or other is used (INV-6). The way out is the member's app, which signs a higher version as soon as it is used.

**Who notices:** the operator, by the alert of K9, from 14 days before.

**The member is told nothing by this part, in none of these cases:**

- the first bundle was refused because the pin was not there yet (`NoPin`): **this happens to every new member**;
- the bundle expires too far ahead (`TooFarAhead`), or has expired;
- it has the version of the held one and other bytes, or a lower version;
- its certificate cannot be used;
- the held file is damaged, or the edge could not write;
- the pin is wrong or was taken out;
- mail for the member was answered `451` and has gone back to its sender.

To the app a `Key/set` looks done in each case. Warnings are ADR-002, point 4 (proposed), and the way back to the vault is part c.

**The highest number.** A bundle with version 2^64 − 1 that the AIK signed shuts the account: nothing is higher, and only a new pin helps. ADR-002's limit on the jump would prevent it and is not taken. Only a holder of the AIK can do this, by a fault or on purpose.

### K7. How far ahead a bundle may expire

**A client signs a bundle for 83 days: 7,171,200 seconds. The edge refuses one that expires more than 90 days ahead: more than now + 7,776,000 seconds.** The name is `TooFarAhead`. Both daemons compare it after `check`, which must hand `expires` out for that. **The ceiling lies 7 days above the signing lifetime,** so a client whose clock is up to a week ahead loses nothing.

Both are **working values for test installs.** B5.1 leaves the lifetime to an ADR; ADR-002 has 90 days for both and is **only proposed**. Its other rules (a configured lifetime, a jump of at most 1,000 versions, a floor) are not taken. *Why have a ceiling now:* expiry is the only bound on a vault that withholds a newer bundle, and on a lost mark. The 7 days are *judgment*.

*E-2 says "At least 90 days"* (`spec/SPEC.md:1533`). That is a recommendation of the spec (‡) and not a rule; 83 is below it. *Alternative:* sign for 90 days and refuse above 97, which follows E-2 and lets an old bundle live a week longer. The ruling keeps the ceiling at 90.

When a client signs again is not set here; ADR-002 proposes after a third.

*Cost:* a client whose clock is more than 7 days ahead makes bundles that the edge refuses, and it is not told. **If the edge's own clock steps back by more than 7 days,** the bundles that were signed most recently become `TooFarAhead` in `edge-smtpd`, and mail for those members gets `451` until the clock is right. It fails closed, and nothing is deleted.

### K8. Devices, and the reply

- **A new or a revoked device** is a new `device_list_hash` and so a new bundle with a higher version (SCR-069, decision 4). This part carries it like any other. **Until it has arrived the edge seals to the keys of the older one.**
- **A stolen device** holds the AIK, so a higher version does not shut it out. The answer is a new account (`scr/071-device-link-and-recovery.md`, "A reset after a theft"), which here means a new pin.
- **No valid key:** `451 4.7.0`, at `RCPT` or at the end of the message (`scr/029-smtp-session-replies.md:67`). Nothing is stored, and a staged file goes. If one recipient's key is lost between the two moments, the whole message gets the `451`: the reply at the end is one for all.

### K9. The alert

**At the edge only: one error line and a metric.** B5.1 asks for "a vault alert"; no frame can carry it. That is part c, and until then this sentence of B5.1 is not met.

- `edge-spool` at each refused bundle, damaged file and failed write, at most once an hour for each pin and cause. **A frame without a pin (`NoPin`) has a limit of its own: once an hour for all of them together.** Every enrolment raises it once.
- `edge-spool` at its start and once a day, for each pin whose bundle is missing, damaged, expired, or expires within 14 days.
- `edge-smtpd` when a recipient is refused for want of a key, once for each pin and cause until the cause changes. A sender cannot flood the log this way.

**The line has the cause, the position of the entry in `[[pins]]` and the `version` of the configuration,** never an account id, a key or the version of a bundle (ruled, K-O6; INV-7; T33 has "never with an account or a key"). The operator finds the member with the two numbers. The second is needed because positions move when an entry is added or taken out. For a frame without a pin there is no position. The numbers are *judgment*.

## Text the spec gains from part b

**B3.1, the row `edge-smtpd`, "Filesystem view":** "read Directory, KeyBundles, spam model" gains where the KeyBundles are: `/var/lib/inkfoldmail/keys`. **The row `edge-spool`:** "read-write `/var/spool/inkfoldmail`" gains "and `/var/lib/inkfoldmail/keys`", beside what SCR-088 adds.

**B5.1, "KeyBundle", Rules.** *Now* (`spec/SPEC.md:426`): "The edge pins each account's AIK at enrolment and accepts a new AIK only when the old AIK signs the rotation (E-1)." *Proposed:*

> The edge takes each account's AIK from `pins` in the signed configuration. An owner enters it after the enrolment, from a source other than the vault. Without a pin the account has no valid KeyBundle. In version 1 of this rule a pin does not change; a new AIK is accepted only when the old AIK signs the rotation, and that needs a further request (E-1).

*After* the sentences on the highest versions (`spec/SPEC.md:427`), which stay, *new:*

> The vault sends a KeyBundle after the member's `Key/set` and at the member's first request with a token after each start of the link, and only while that member has a live session. One that waits for the link is dropped when the session ends. `edge-spool` checks it under the pin and stores the signed bytes in one file for each account; that file is also the record of the highest version. A lower version is refused, and at an equal version the edge keeps the one it has. A file that cannot be read or verified is not treated as a missing one, and is refused until the operator acts. The file of an account without a pin is deleted at the next start. `edge-smtpd` checks the bundle again at `RCPT` and before sealing. A client signs a KeyBundle for 83 days, and the edge refuses one that expires more than 90 days ahead (working values; the lifetime is E-2's).

"and a vault alert" (`spec/SPEC.md:428`) stays as a duty that part c meets.

**B5.9, the list of fields:** `pins[]`: `account`, `aik`; at most 250, neither twice. **The `Budget` of SCR-033, decision 1:** 2,048 items for 512, a change to the contract of the reader (K1).

## Invariants under part b

| | |
|---|---|
| INV-2, INV-3 | The pin and the bundle hold public keys only |
| INV-5 | The container is bounded before it is copied; the waiting places, the file and the configuration have limits |
| INV-6, INV-16 | Every doubt is `451`: no pin, no file, damaged, expired, clock unreadable. Sealing needs a `ValidBundle` |
| INV-7 | The position in the list and the configuration's version, no id |
| INV-8 | The pin has the protection of the signed configuration |
| INV-11 | *The CTO's reading:* no new exception. Every send happens inside or beside a live session of that member, and reads only that member's own stored bundle through `MessageStore::account(auth)` (K2) |

## Tests the cards must carry

1. *Configuration:* 250 pins beside the largest rest are read; 251 refused; an account twice, an AIK twice, an AIK that is not usable, a wrong length and a capital letter refused; 2,048 items pass and 2,049 do not.
2. *The hint:* a good container whose bytes 36 to 51 are changed to another pinned account, to an unknown one, and a container of 51 bytes: `NotSigned`, `NoPin`, `Malformed`. The held file is unchanged each time.
3. *Each row of K4 and K6*, with the held file compared byte for byte. The version of an expired held bundle still counts. In the waiting place: version 6 and then 5, 5 and then 6, and 6 twice with other bytes: the first 6 is stored each time.
4. *A crash at each step of the write:* the old file or the new one, never none and never a third. A held file cut at every length, and one with each byte changed: a lower **and** a higher version are refused, and an alert is raised. After the remedy of K5 a bundle is taken again. A pin that is taken out: its file is gone after the start, the others are untouched, and so is a file with another name.
5. *Expiry* at 7,776,000 seconds ahead and one more. A clock that steps back by 8 days: `451`, and the file stays. A held bundle that expires while the process runs: `451` at the next `RCPT`.
6. *Over a real session:* `inv_16_…`, a bundle signed by another AIK gives `451 4.7.0`; `inv_6_…`, an expired and a missing one do too; a bundle that expires between `RCPT` and the end of the message. Nothing is left on the disk.
7. *`edge-smtpd` does not trust the file:* a forged and a foreign file, put in place behind its back, are refused always; an older one that the AIK signed is refused while it runs, and accepted after its restart (K4).
8. *The vault:* each row of K2's table. `Key/set` with the link down, then up with the session live: one frame. **The same after a sign-out, after the token's end, and with the device revoked: no frame, and the place is empty.** The first request after a `Welcome` sends one frame, the second none, and a refresh none. Version 5 read by a request and version 6 by a `Key/set`, in both orders, with the link down: 6 is sent. `inv_11_…`: after a `Welcome` with nobody signed in, no account file is opened and no `KeyBundle` is sent; and a request of one member never sends another's.
9. `inv_7_…`: no account id, no key and no version of a bundle in a log line or a metric.
10. *The sandbox:* `edge-smtpd` can read the folder's files and make none; `edge-spool` can rename in it.

## Effects elsewhere of part b (nothing is edited here)

| Text | After acceptance |
|---|---|
| SCR-033, decision 1 and the working list; `plan/tasks/T27c.md:45` | the item limit, 2,048 for 512; the field `pins`, and its header among the lists that the reader allows |
| SCR-075, decision 4; `plan/tasks/T28.md:162` (C-2) | the KeyBundles' folder has a path |
| SCR-099, O2 | who writes the KeyBundles' files, and in which folder, is said |
| T33, OP-8, OP-9 and OP-17 | closed. OP-10: the first pin only. OP-11: at the edge only, the frame is part c |
| T12, OP-29 | closed for the KeyBundle, but for the frame of the alert |
| T37, deliverable 3 | unchanged: the only real answer stays "no" |
| ADR-002 (proposed) | 90 days as the ceiling, 83 for the signer, as working values; nothing else of it |

## Cards of part b

Numbers are the CTO's to give. Each card is released by the CTO when it is written out.

| Card | What |
|---|---|
| new, in `inkfold-config` 🔴 (S) | **the reader's contract:** the item limit and its tests, the field `pins` with `usable`. A card of its own |
| new, in `inkfold-keybundle` 🔴 (S) | `expires` of a `ValidBundle`; the version of a held bundle that may be expired. `check` stays as it is |
| new, in `edge-spool` 🔴 (M) | K3 to K6, K9. After T15g4. **Conditions, before it is released:** the line `allow edge-spool inkfold-keybundle` in `xtask/layers.txt`, which brings `inkfold-crypto` into this program; and shown under the sandbox, with its list of calls, that the check runs there |
| new, in the command-line client 🟡 (S) | shows the member's account id and AIK (K-O1) |
| new, in `vault-core` 🔴 (M) | K2, with `still_allowed` before each write: the way for the vault's own frames in T17b3's loop, which `plan/tasks/T17.md:331` leaves to the first card that needs it. After T47b and T20d |
| T33c 🔴 | can be written out: the reading half in `edge-smtpd`, with `allow edge-smtpd inkfold-keybundle`. Its "alert to the vault" goes to part c |
| T12c3 | its deliverables 11 and 13 have their contract for the KeyBundle. 15 waits for part c |
| T28, T45 | the folder in both views; the folder in the deployment |
| T31a3 | a harness can place a pin and send the frame itself, before the vault's card is built |

## The points of part b, as ruled by the CTO on 2026-12-30

K-O2 was reserved to the CEO when part b was accepted. On 2027-01-01 the CEO delegated it to Astra, who ruled the private disposable single-edge case in [SCR-195](195-private-test-install-enrolment.md). SCR-195 was accepted after independent Astra review.

**K-O1. How the owner gets the AIK without the vault's word. No accepted text gives a way.** If the bytes come from the vault, a vault that is taken over at that moment enters its own key and reads all new mail for the member. B0.6 names this limit (E-1); the pin in a signed file only helps if the bytes come another way.

| Option | What it rests on | Missing today |
|---|---|---|
| **(a) The member's own app or command-line client shows account id and AIK, and the owner takes them from that screen, in person (ruled)** | The member's device, and that the two meet | A command or a screen that shows the two values, as text of 32 and 64 hex digits, and the sentence that says what they are for |
| (b) The owner's app checks the enrolment binding (`scr/070-invites-and-enrolment.md:100`), which the invite key signed over `account_uuid` and `aik_pub` | The secret `s` of the invite. Whoever saw the invite can sign one too | A method that returns the binding to the inviter; the invite's public half kept by the inviter's app. The first owner's `s` is drawn on the vault's own host (`scr/070-invites-and-enrolment.md`, decision 9), so it is no help for that account |
| (c) `account.aik_pub` from the vault's database | The vault | Nothing. **Rejected** |

*Ruled:* (a). A small card of the command-line client comes first. (b) could later be a second check. **The code of a device link must not be reused for this:** it holds the AIK, but also the link's secret. Until that card is built, only a harness that makes the AIK itself can set a pin.

**K-O2. The ruling at part b's acceptance.** The vault answers `x:edgeUnreachable` to an enrolment, a link and a recovery until the edge's authority is known, and today nothing can say so (SCR-070, decision 7; `plan/tasks/T37.md:41`). Part b has no answer from the edge, so it changes nothing there. *Ruled:* **that stays so until the CEO has answered.** Only tests with a fake go through. The other way changes how a directive of his is read, so it is a question under "For the CEO". Nothing in this text and no card of it rests on the answer.

**K-O3. When the bundle is sent again.** *Ruled:* at the member's first request with a token after each start of the link. It is now occasion 2 of K2, and the login is no occasion.

**K-O4. The item limit of 2,048.** *Ruled:* yes, with option (a) of K1, on a card of its own.

**K-O5. A damaged file.** *Ruled:* refused until the operator acts, and `edge-smtpd` is restarted too (K5). *Alternative:* accept any valid bundle and raise the alert. Mail flows again by itself, but an older bundle may have come in by then.

**K-O6. What a log line names.** *Ruled:* the position of the pin and the configuration's version, never an id (K9). With the configuration beside it that does tell which account it is; the line alone names nobody. *Alternative:* counts only; the operator then knows that somebody gets no mail and not who.

## For the CEO

### One question

> **On your test servers only: may a new person join as soon as your home server and your VPS are connected?**
>
> Your directive of 28 December says to suspend adding devices "when current authority cannot be established": when the home server cannot be sure that the VPS is up to date with who may do what. The part that would make it sure is not built. Until it is, the real program lets nobody join, link a device or recover an account, on test servers too.
>
> If you say yes, a test version of the program would take "the two servers are connected" as good enough. The risk: a change that has not reached the VPS, such as a blocked device, would not stop somebody from joining. Test servers carry no real mail. The program you will use for real mail keeps your rule as it is.
>
> I recommend yes, because otherwise no test with real people joining can start before that part is built. If you say no, only automatic tests go on.

The CEO delegated the question and the CTO ruled the case described in [SCR-195](195-private-test-install-enrolment.md). The running program keeps its existing refusal until SCR-195 is implemented.

### Told, and not agreed by him yet

1. **Each new member costs an owner's action:** meet the member, read one long number from the member's own device, enter it in the settings file, sign the file, and restart the mail programs on the VPS. Then the member's app has to be opened once, and only then does mail arrive. A later part can remove the restart.
2. **That number must not come from the home server.** If it did, someone who controls that server could put in a key of their own and read the new member's future mail.
3. **Mail can be lost to a member while the VPS has no valid key for them:** before the steps in 1 are done, after the VPS's disk is lost, or if the app is not opened for about three months. The sender's server tries again for some days, not forever. Then the sender gets the message back and the member gets nothing. After a lost disk, opening the app once is enough. **The app does not warn the member yet.**
4. **How we read the rule that nobody's mailbox is opened without them here** (the CTO's reading; no new exception). The home server sends a member's public key to the VPS only while that member is signed in, as part of or right beside something the member's app does. It reads only that member's own stored key, with that member's sign-in. If the member signs out first, it is not sent. Sending everybody's keys by itself would close the gap in 3 sooner, but it would need a new exception from him. It is not proposed.

*Already waiting for him, and not answered here:* WB-09, whether a file signed by an owner and placed by an operator may change a real server. **Part b cannot be used with real mail before that answer.**

## Not in part b

Part c: an alert and a receipt to the vault, a changed or reset AIK, a restored vault, pins without a restart. And: the bytes of a KeyBundle (SCR-049), who signs again and when (ADR-002), an expiry inside the certificate (O10), the right to an address.

## Not checked in part b

- That the `Caller` of a request can be kept beside the waiting bytes in the real program: `still_allowed` takes one and gives one back (*read*), and nothing in `vault-core` calls it for this yet. How a sign-out reaches the waiting place at once is for the card.
- The size that `edge-spool` gains through `inkfold-keybundle`. The calls are a condition of its card.
- **No code of part b was written or run.** Measured were only the sizes of K1, with a copy of the reader and invented values.
- That Landlock and the filters allow both daemons what K5 needs, on a kernel.
- The time of one file and one signature check for each recipient, on a small VPS.
- That `vault-core` can queue a frame after a commit without holding the account's lock while the link is slow.
- Whether `doctor` or any other check compares the configuration of the two hosts, and so whether the vault's copy must change with each pin.
- The memory of both programs with 250 waiting bundles at their largest.
- That real certificates fit in 16,384 bytes: owed by SCR-049, decision 6.

## Row for `docs/company/decisions.md`, part b

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-30 | SCR-004, part b, accepted, for test installs and disposable test keys only: the edge takes each account's AIK from `pins` in the signed configuration; the vault sends a KeyBundle only while that member has a live session, at the member's `Key/set` and at the first request with a token after each start of the link. **INV-11, the CTO's reading, told to the CEO:** no new exception; every send happens inside or beside a live session of that member and reads only that member's own stored bundle through `MessageStore::account(auth)`; `edge-spool` checks and stores it, one file for each account, which is also the mark; `edge-smtpd` checks again; a client signs for 83 days and more than 90 days ahead is refused; a damaged file is refused until the operator acts; the configuration's item limit goes from 512 to 2,048. | CTO, under the CEO's delegation | Without a pin and a bundle every message gets `451`. | All bundles after each `Welcome` (a new exception to INV-11); the AIK from the vault. | Each new member needs a signature and a restart. Without a usable bundle mail is answered `451` and goes back to its sender after some days, and nothing tells the member. Enrolment in test installs is the CEO's question (K-O2). The alert stays at the edge. 90 days rests on a proposed ADR. Not reviewed by a cryptographer. |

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
| 15 | Who takes `KeyBundle` at the edge, where bundles, pins and versions lie, the alert to the vault (`plan/tasks/T31.md:75`; T33, OP-9 to OP-11) | T33c, T12c3, T31a3 | no | **part b**; the alert to the vault: **part c** | R |
| 16 | How a pin arrives: grant, binding, receipt (`scr/070-invites-and-enrolment.md:126`, `:239`; the idea document of the admin console, pull request 234; X-52) | T37e to T37g for real use | the binding's bytes only: SCR-070, decision 6 | **part b** for the first pin; the receipt and pins without a restart: **part c** | R for a real member; a test places the pin itself |
| 17 | Whether the edge's authority is known (`plan/tasks/T37.md:41`, `:109`) | T37 | no | **part c**; K-O2 of part b | R, as row 16 |
| 18 | `Submit`, `OutStatus`, the id of a repeat, X-56 (`plan/tasks/T15.md:1571`) | T15d, T24 | SCR-005, part 1; frames built (T15h) | nothing | S |
| 19 | Opening a submission, its checks, the frames `0x14` and `0x94` (`plan/tasks/T24.md:16`; `docs/plan.md`, row T24e; `scr/005-outbound.md:306`) | T24e | no. SCR-005 names the conditions | **part d**, with SCR-003 for the right to an address | S |
| 20 | How the edge gets the device list (`scr/069-device-list-bytes.md:134`) | T24e | its bytes only: SCR-069 | **part d** | S |
| 21 | Frames for a stop, a suspension and its lift (`scr/005-outbound.md:309`) | T24e, T35 | no | **part e** | Later, before real mail |
| 22 | The protected return path (`scr/README.md`, row 004; T14, OP-13) | T24d | no (O-26) | **part e** | Later |
| 23 | What ends a record that is refused for ever; `452 4.2.2`; X-64, X-67 (`scr/043-evp-sending-rules.md:807`; `plan/tasks/T17.md:335`) | T12c, T14 | no. SCR-085: no code lets the edge delete | **part e** | Later, before real mail |
| 24 | How long a delivery id is kept (`plan/tasks/T16.md:929`) | T16 | no. The code removes none | **part e** | Later |
| 25 | The 14 days; the hand-over list; X-59 and X-60 (T14, OP-12) | T14 | in part: SCR-050 has a list and no commit record, so both readings need new words | **part e** | Later |
| 26 | The default size of the spool (T14, OP-5) | T15g4 | the value is a field of the signed configuration (SCR-033) | ADR-008's formula: **part e** | Later |
| 27 | An acknowledgement of the Directory, the routing snapshot, catch-all, sender filters, a new `dir_key`, addresses outside ASCII, the domains for `edge-out` (`scr/088-directory-bytes.md`, "What stays with SCR-004") | T17d, T24d | no | **part e**; addresses with SCR-003 | Later; the domains are S for local mail |
| 28 | `Feedback`, and the keys of the spam model | T43 | the CEO's directive defers it | nothing in version 1 | Later |
| 29 | A brake for the whole link on a full disk (`scr/085-nack-codes-and-ingest-check.md:88`) | none | no | only if wanted | Later |

**On the receive path, but not left to SCR-004:** padding (T05c), the expiry (O10), staging (O11), the reader of the fields (O8), the address parser and the replies to refused content (T12, OP-8, OP-10 and OP-24; SCR-003), and how a client learns the edge's seal key (O-24).

# Appendix B: the later parts (an outline, not proposed here)

| Part | What | Why in this place | What it needs first |
|---|---|---|---|
| **b** | **The keys of an account at the edge**, with pins from the signed configuration | Without a pin every message gets `451` (INV-16) | Written above, accepted |
| **c** | **The way back, and pins that change.** A frame for the alert and a receipt to the vault; whether the edge's authority is known; a rotation and a reset of the AIK; a vault restored from an older backup (SCR-078, "Open: owed before real mail"); pins without a restart | Needed before real mail. Part b works without it in a test install | Part b. For pins that owners grant without a restart: WA-10 and WB-09, the CEO's |
| **d** | **Opening a submission.** The bytes of the sealed submission (O-23), the public half of the submission key and its signature, the device's signature, the frames `0x14` and `0x94`, the checks 1 to 6, the device list at the edge, the mark of O7 | The send path. T24e | A way to open 50 MB in parts within B1.3 (SCR-005, "What this needs from other requests", 1), which is a cryptographer's choice; the right to an address (SCR-003); part b, because the device list is signed by the AIK |
| **e** | **Ends and changes.** Records refused for ever, the life of an id, the 14 days, the return path, stops and suspensions, the snapshot or an answer to the Directory, `dir_key`, the domains for `edge-out` | Needed before real mail, not for the first message | The three redesigns named in `scr/README.md` |
