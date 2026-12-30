# SCR-004, part a: The plaintext of the envelope

- Status: **proposed.** Not accepted, and nothing may be built on it. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.2, step 3 (one sentence replaced). B5.3: checked, no change needed here
- Protected parts touched: B0.9, "the sealing format (B5.2)". The container, the seal, its `info` and its associated data stay as they are
- Invariants: INV-5 and INV-7 are applied. None is changed
- Human review needed: a stored format inside a seal, so the review of B6.9 stays owed before real mail
- Sources, accepted: SCR-007, 014, 036, 038, 042, 043, 044, 046, 047, 049, 050, 054, 055, 056, 061, 069, 070, 078, 085, 088, 089, and 005 (part 1); `spec/SPEC.md` B0.9, B5.1 to B5.3, B6.6; the CEO's directive of 2026-12-28 (`docs/company/directives/2026-12-28-architecture-decision.md`)
- Sources, no authority: `spec/crypto.md` O-13 to O-27 (a draft); ADR-001, 011, 016 and 019 (proposed); findings AF-09, AF-32, R-24, R-26 and R-39; cards T05, T12, T14, T15, T24, T31, T33, T37 and T51
- Line numbers: `main` at `c508ff28`

*Computed*: by a throwaway script in Python, which shares no code with ours. *Worked out*: a sum or a step of logic. *Read*: in the file named. *Recalled*: memory. *Judgment*: opinion, or a value that no text gives.

## Summary

About twenty places leave something to SCR-004, which had no file. Since they were written, other accepted requests have settled most of it, **every frame that carries a message from the edge to the vault included**. Appendix A has the whole list. What is left in the receive path and belongs to this request is the content of the envelope (T05d), and how the edge comes to hold a member's keys (part b, not proposed here).

This part gives each field of the envelope a type and a limit, says how it becomes bytes, what is cut and what a reader refuses. It chooses no primitive, no label and no construction. What would need such a choice, or where two sources disagree, stands under "Open, for the CTO".

**It releases one card, T05d.** T12c4d, which seals, waits for more: see "Cards".

## Why no frame is proposed

Card T15d waits for "the frames that wait for SCR-004, and the turmoil tests (outline)" (`docs/plan.md:107`). They are "`OutStatus`, `Directory`, `Submit` and `Feedback`, each as SCR-004 leaves it" (`plan/tasks/T15.md:1571`).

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

Each value has one form (SCR-036, decision 7), and each count has a largest value that is checked before anything is reserved (decision 13). There is no `bool`, no signed number, no map and no variant number.

| Option | Cost |
|---|---|
| **(a) Postcard, by the rule of SCR-036 (recommended, high)** | The added rows must be measured against the library first: see "Not checked" |
| (b) `LP` fields, as in the signed objects of SCR-007 | Contradicts "The postcard plaintext". 8 bytes for each length: a message to 32 people carries 512 bytes of lengths more |
| (c) JSON | Contradicts it too, and brings a second strict reader into the envelope |

### P2. The version is the container's

**The plaintext has no version of its own. Any change to a field, a limit, a number of a closed list or the order takes a new `ver` in the `"VE"` header.** B7 has a reader refuse an unknown one. While only test keys exist, the CTO may instead change version 1 by a further request.

*Alternative:* a first byte `v` inside. It costs one byte and gives two versions that can disagree. It would be authenticated by the seal of the envelope itself, which `ver` is not (O4). *Judgment*, medium confidence.

### P3. The fields

Lengths of text are in bytes of UTF-8. Every limit without a source is *judgment*.

| # | Field | Type | Largest | What it holds |
|---|---|---|---|---|
| 1 | `from` | list of address | 4 | the `From` field |
| 2 | `to` | list of address | 32 | the `To` field |
| 3 | `cc` | list of address | 32 | the `Cc` field |
| 4 | `subject` | text | 1,000 | |
| 5 | `date` | optional u64 | | the `Date` field in whole seconds since 1970-01-01 UTC. None if it is missing, unreadable or earlier. The sender's time zone is not kept |
| 6 | `message_id` | text | 512 | without `<` and `>`; empty if there is none |
| 7 | `in_reply_to` | list of text | 4 of 512 | as `message_id` |
| 8 | `references` | list of text | 16 of 512 | as `message_id` |
| 9 | `snippet` | text | **200 characters**, so at most 800 bytes | the start of the readable text. Empty if there is none, or if the edge has no reader for it (O8) |
| 10 | `attachments` | list of attachment | 32 | see below |
| 11 | `auth_summary` | structure | | P6 |
| 12 | `spam_score` | optional u32 | | the classifier's whole number; a larger one is written as the largest `u32`. None if nothing was scored |
| 13 | `mail_from` | text | 320 | the sender of the envelope, without a source route; empty for `<>` |
| 14 | `rcpt_to` | list of text | 16 of 320 | P5 |
| 15 | `ip_net` | byte string | 0, 3 or 8 bytes | `ip_/24` in B5.2. The first 3 bytes of an IPv4 address, the first 8 of an IPv6 one (O5), none if no foreign host sent it |
| 16 | `content_sha256` | 32 bytes | | P7 |
| 17 | `cut` | one byte | | **New.** P4 |

- *Address*: `name` (text, 128), `addr` (text, 320). A group is written as its members.
- *Attachment*: `name` (optional text, 255), `mime` (text, 127), `size` (u32). `name` is none if the edge **cannot tell** whether there is one: the guard's `Undetermined`, which it says to "Treat it as a name that could be anything" (*read*, `crates/inkfold-mime-guard/src/structure.rs:59`). It is empty if there is none. `size` is the length of the part as received, before any transfer encoding is removed, because that is what the guard counts. A client calls it approximate.
- *What is an attachment*: each part that holds no other part and has a name or an undetermined one, or is neither `text/plain` nor `text/html`, or was not opened by the guard.
- *Characters, not bytes, for `snippet`.* B5.2 says only "snippet ≤ 200". Counted in bytes, Hindi or Chinese would get about 66 characters. A character is one Unicode scalar value. *Alternative:* 200 bytes; it is smaller, and unfair to most scripts.
- *Text* is what the header means: encoded words decoded, folds removed, U+FFFD for what is not valid. Control characters (U+0000 to U+001F, U+007F to U+009F) become a space. **It is still the sender's text and hostile:** a client shows it as text and never as markup, and guards against characters that turn the direction. *Alternative:* the raw bytes of the fields, so that the edge parses less. Each client would then decode them, and two clients would show two senders for one message. *Judgment*, medium confidence.
- *Mail without a sender's host* (a bounce, a local message, later a client's own copy) fits without a change: 12 is none, 15 is empty, 11 is "nothing checked".

### P4. The cap, and what is cut

**With these limits the largest plaintext is 63,951 bytes (*computed*), so none is longer than 64 KiB, AF-32's number, and no second round of cutting exists.** Its container is at most 65,094 bytes. SCR-054 allows 1 MiB for `pkesk` and `envelope` together and warns: "A message whose envelope would pass 1 MiB is refused until the sealer cuts the envelope as AF-32 proposes." (`scr/054-deliver-bytes.md:98`) After this no message is refused for its envelope's length.

- **What a person reads is cut at the end of a character:** `name` of an address or an attachment, `subject`, `snippet`.
- **What names something is never cut, because a part of it names something else.** An `addr`, a `mail_from`, an id, a `mime` or a domain that is too long is written as empty text. In a list of ids, or in `rcpt_to`, the item is left out.
- **A list that is too long keeps its first items.** `references` keeps its first and its newest 15, because `thread_hint` rests on the root (B8) and a reply on the newest.
- **`cut` says what is not whole**, one bit for each, set if anything was cut, emptied or left out by these rules:

| Bit | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| Field | `from` | `to` | `cc` | `subject` | `message_id`, `in_reply_to`, `references` | `attachments` | `mail_from`, `rcpt_to` | always 0 |

`snippet` has no bit: it is always a cut. For `auth_summary` see P6. The whole message is in the sealed body in every case; only the list view is shortened.

| Option | Cost |
|---|---|
| **(a) A limit for each field, and marks (recommended, high for the cap, medium for the numbers)** | One field that B5.2 does not list |
| (b) One cap of 64 KiB over all, cutting from the end | The order of cutting is a rule of its own, and one long list pushes out the rest |
| (c) Refuse the message | A sender with 40 people in `Cc` could not write to us |

### P5. `rcpt_to` holds this account's own addresses only

**`rcpt_to` holds the addresses of accepted `RCPT` commands that lead to this account, as the client sent them, without a source route, and no other.** The finding: "It must hold only this account's own addresses." (`spec/review/step-0-findings.md:444`) With the whole list each member would learn who got a blind copy. *Alternative:* leave the field out; then a member does not see which of their aliases a message came to. *Judgment*, high confidence.

### P6. `auth_summary`

**The first byte is 0 or 1. 0: nothing was checked, and nothing follows. 1: these fields follow:**

| Field | Type | Values |
|---|---|---|
| `spf` | one byte | 0 to 7 of the list below |
| `spf_domain` | text, 253 | the domain that SPF was about |
| `dkim` | list, 8 | one byte (1, 2, 3, 5, 6 or 7) and `domain` (text, 253). Signatures that pass come first, then the others, each group in the order of the header |
| `arc` | one byte | 0, 2, 3 or 7 |
| `dmarc` | one byte | 0, 2, 3, 5, 6, 7 or 8 |
| `from_domain` | text, 253 | the domain of the `From` field; empty if it was refused |
| `aligned` | one byte | bit 0: SPF passed and is aligned; bit 1: a DKIM signature passed and is aligned; the rest 0 |
| `policy` | one byte | the policy in effect: 0 not known, 1 none, 2 quarantine, 3 reject |

The one list of results: 0 none, 1 neutral, 2 pass, 3 fail, 4 softfail, 5 temperror, 6 permerror, 7 stopped at a limit of ours, 8 no single `From` address.

- These are the results that `inkfold-authcheck` gives (*read*, `src/results.rs`). **7 and 8 stay numbers of their own.** RFC 8601 has no word for them, so a header line calls them `temperror`, `permerror` or `fail` and blames the sender for a limit of ours. A client never shows 7 as a pass.
- More than 8 signatures: the rest is left out without a mark. A domain longer than 253 bytes is written as empty.
- *Alternative:* the text of an `Authentication-Results` field. It needs a parser in each client and loses 7 and 8. *Judgment*, high confidence.
- The mark of a local submission (ADR-011, proposed) is no value yet: O7.

### P7. What `content_sha256` covers

SCR-056 fixes one half: "`content_sha256` is computed from the message before padding and encryption." (`scr/056-spool-file-order.md:251`) It leaves open whether the results header is part of it.

**It is the SHA-256 of all of `M` of B5.2, step 1: exactly the bytes that a client has after it opens the body and drops the padding.** So a client compares without taking anything apart, whatever O1 makes of `M`. *Alternative:* only the received message. If the results header stays in front, a client must then find its end first, in text that a sender shaped. *Judgment*, high confidence; not reviewed by a cryptographer.

### P8. What a reader refuses

The reader takes a `Budget` and works in this order. It stops at the first refusal, gives no field out, and its error holds nothing of the content (INV-7).

1. The length of the plaintext is charged. More than the budget, or more than 65,536: **over budget**.
2. The fields in their order. **Malformed**, one kind for all: the bytes end early; a number or a length is not in its shortest form; a count or a length is above its limit in P3 or P6 (seen before anything is reserved); text is not UTF-8; `snippet` has more than 200 characters; an optional value begins with another byte than `00` or `01`; a number is not in its closed list; `ip_net` has another length than 0, 3 or 8; bit 7 of `cut` or a free bit of `aligned` is set.
3. Bytes are left over: **malformed**.

It does **not** refuse a control character, an address that is none or a strange date: the writer is the edge, and the reader's work is to be bounded. The writer refuses to write what the reader would refuse.

*Memory, worked out:* at most 63,951 bytes of input and 250 texts of 24 bytes on a 64-bit machine, with the numbers beside them: below 72,000 bytes.

## Worked example

*Computed*, for a message of 138 bytes from `bob@example.net` to `a@example.com`, sent from a host in `192.0.2.0/24`. SPF, DKIM and DMARC pass, the policy is `reject`, the score is 1. The message, with CR LF after each line and an empty line before the last: `From: Bob <bob@example.net>`, `To: a@example.com`, `Subject: Hi`, `Date: Fri, 15 Jan 2027 08:00:00 +0000`, `Message-ID: <1@example.net>`, `Hello`. No results header stands in front of it (O1, option b).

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

> The postcard plaintext is `{from, to, cc, subject, date, message_id, in_reply_to, references, snippet, attachments[{name, mime, size}], auth_summary, spam_score, mail_from, rcpt_to, ip_net, content_sha256, cut}`. SCR-004, part a, gives each field its type, its limit and its bytes. It is at most 64 KiB: text for people is cut at a character, an address, an id or a domain is never cut but left out, and `cut` marks the fields that are not whole. `snippet` is at most 200 characters. `rcpt_to` holds only this account's own addresses. `content_sha256` is the SHA-256 of all of `M`. A change to the plaintext takes a new `ver`.

**The files that would change on acceptance, by the CTO's own commit:** `spec/crypto.md` (4.6 and O-15: the plaintext, and what the hash covers); `vectors/envelope.json`, which does not exist (B6.8), with the example above and one container of it under a disposable key, and with it `contracts.lock`; and `spec/wire/`, which does not exist either, only if the CTO wants the types there and not in `inkfold-envelope` alone. This request edits none of them.

## Tests (T05d)

1. The example and the two attachments, byte for byte, in both directions; the smallest plaintext.
2. Each limit of P3 and P6 just at and just above it: the writer cuts or empties and sets the bit, the reader refuses. The largest plaintext is 63,951 bytes and is read.
3. Cutting inside a character of 2, 3 and 4 bytes; 200 characters of 4 bytes in `snippet`; an address one byte too long becomes empty and never a shorter address; 17 references keep the first and the last 15.
4. Every refusal of P8 for the reason it names: an overlong number and length, each unknown number, a set free bit, a byte left over, a cut at every length.
5. proptest: what is written is read back equal, and arbitrary bytes that are read are written back the same. The fuzz target `envelope_decode` is widened to the plaintext.
6. `inv_5_…`: a count of the largest number with no items behind it reserves nothing. `inv_7_…`: marked text is in no error and no `Debug` output.
7. Owed by T12c4d: a message to two addresses of one account and one of another; neither envelope names the other account's address.

## Effects elsewhere (nothing is edited here)

| Text | After acceptance |
|---|---|
| T05, OP-7 | closed by P2 to P7, but for the place of the results (O1). OP-9: the cap is closed; padding of the envelope stays (O6). OP-8: O2 |
| `docs/plan.md:107`, `plan/tasks/T15.md:46`, `:68` and `:1571` | T15d no longer waits for SCR-004. Already true today |
| `plan/tasks/T12.md:1300` to `:1305`; `plan/tasks/T14.md:757`, `:786` | the commit over several recipients is SCR-050, the exact bound is SCR-054, decision 3. Already true today |
| `docs/plan.md:282`, T51h | its second half loses T05d and O-15; it still waits for O-24. O-13 is answered already |
| SCR-037, group C | the line `allow inkfold-envelope postcard serde` is accepted as names; the CTO's row at G3 for this crate comes with T05d |
| SCR-061, `:699` | "The bytes of `auth_summary`" exist; the mark of a local submission does not (O7) |
| `docs/api/ui-endpoints.md:738` | "the exact layout" is no longer open |
| SCR-003, being drafted | catch-all, sender filters, letters outside ASCII and the replies to refused content are its matter |

## Cards

| Card | What this does |
|---|---|
| **T05d** 🔴 (M) | Released, once this is accepted and the measurement under "Not checked" is done. Owns `inkfold-envelope`: types, writer with the cutting, reader, vectors, fuzz |
| T15d, the rest | Not by this text: Appendix A shows that nothing of it waits for SCR-004 |
| T12c4d (sealing in `edge-smtpd`) | **Not released.** It still needs rulings on O1, O2, O9 and O10, a reader for the fields (O8), staging (O11), and part b for the keys |
| T51h, second half | Not released: O-24, how a client learns the edge's seal key |

## Open, for the CTO

*First the points where sources disagree or a choice is not named by the spec. Each has a recommendation; none is decided here. Where nothing else is said, a contrary finding of the CTO's check or of the cryptographer would change it.*

**O1. Where the authentication results sit (O-16). Two sources disagree.**
- B5.2, step 1: "`M = Authentication-Results header ‖ received message` (dot-unstuffed)." (`spec/SPEC.md:446`) And B5.1: "Results go into an `Authentication-Results` header inside the sealed plaintext. Clients trust that header only under a valid edge seal signature" (`spec/SPEC.md:431`). B5.2, step 3, has `auth_summary` in the envelope as well, so the spec has them twice.
- ADR-019, point 2 (proposed): "The authentication results no longer sit in front of the sealed message body; they travel in the envelope."
- *Options.* (a) The spec, in both places. The edge must finish every check before the first byte of the body; two copies of one message have different hashes; and a sender's forged header must be cut out of the received bytes (T12, OP-9). (b) The envelope only. `M` is the received message, byte for byte. Nothing need be cut out, because no client reads results from a header. *Cost:* another OpenPGP program that opens the body sees no results, and the results are hidden from it too.
- *Recommendation:* **(b)**, high confidence; `spec/crypto.md`, O-16, says the same. The edge's seal covers the envelope as it covers the body, so the results lose no protection (*worked out*; not reviewed by a cryptographer). If ruled, the text is ready. Step 1: "`M` = the received message, dot-unstuffed and otherwise unchanged." B5.1: "Results go into `auth_summary` in the envelope. Clients trust them only under a valid edge seal signature, and read the signature as "processed by edge epoch E". A client never takes a result from a header of the message." The last sentence of that paragraph stays.
- T05d does not wait for this: P7 holds either way.

**O2. How a delivery id is made (O-21).** SCR-042 fixes that it "never depends on the content of the message" (`scr/042-spool-write-order-conditions.md:122`). *Options:* (a) derived under an edge key from the transaction and the account (AF-09): needs a key, a function and a label that the spec does not name; (b) 16 bytes from the operating system's random source for each record, so that two accounts never share one. *Recommendation:* **(b)**, high confidence, as O-21 says. O-21 asks whether the edge must link the ids of one message: the list of SCR-050 names each record, and it is gone after the commit, so nothing does (*worked out*). If the random source fails, there is no `250`. Text for step 4: "`delivery_id` is 16 random bytes, new for each record." T12c4d has to name the crate that gives them.

**O3. Whether version 1 allows suite `0x0002` only (O-15).** *Options:* (a) refuse a `mek_pub` of suite `0x0001`; (b) no rule: the edge seals with the suite that the KeyBundle names (SCR-049, decision 4), and clients make `0x0002`, the default of B6.6. *Recommendation:* **(b)**. The suite itself waits for the CEO (H4, O-36), and (a) would decide a part of it. High confidence. `compat_x25519` is his too (H8).

**O4. Whether the `"VE"` header is authenticated (O-15).** Only `routing_bytes` is associated data. Card T05a tests that an envelope with any one byte changed does not open, and the edge's seal covers the whole container. *Options:* (a) no change; (b) the header joins the associated data, which changes B5.2 and T05a. *Recommendation:* **(a)** while there is one `ver`. A second `ver` must bind itself, by its `info` or its associated data, so that nobody can pass one off as the other. Medium confidence; a question for the cryptographer.

**O5. The network of an IPv6 sender.** B5.1 counts sessions by "IPv6 /64" (`spec/SPEC.md:395`); finding R-26 asks to count by /48, and `edge-gate` does. *Options:* (a) the first 8 bytes, written in P3; (b) the first 6. *Recommendation:* **(a)**: it is the accepted text for this process, and a client can shorten 8 bytes and not lengthen 6. A /64 often names one household (*recalled*), but only the member can read the field. Medium confidence. T05d needs this ruling.

**O6. Padding of the envelope.** R-24: its length "tells the vault roughly how many recipients and attachments a message has" (`spec/review/step-0-reviewer-report.md:209`). *Options:* (a) none; (b) zero bytes behind the last field up to one of a few sizes, inside the seal; (c) each field at a fixed size, 64 KiB for every message. B5.2 names no padding here, so (b) and (c) are new. *Recommendation:* **(a) for test installs, and (b) put to the cryptographer before real mail,** because stored envelopes cannot be padded afterwards (O-14). *Cost of (a), plainly:* the vault learns the length. Medium confidence.

**O7. The mark of a local submission.** SCR-061, 3.5, lets a client file its own sent copy only if `auth_summary` says that this account submitted it, and until then "the copy stays where the edge put it". ADR-011, point 3, is proposed. *Options:* (a) first byte 2 and the account's 16 bytes, defined now; (b) later, with the checks on a submission (part c), as a change of version 1 while only test keys exist. *Recommendation:* **(b)**: the value may be written only after checks that nobody has specified. High confidence. Cost: a member's own copy stays in the Inbox until then.

**O8. Who reads the header fields and the text at the edge.** `inkfold-mime-guard` is the only crate that may use the MIME library, and it leaves `From`, `To`, `Subject` and the others unread on purpose (*read*, `src/structure.rs`). T11, OP-10, asks for one reader and has no card. *Options:* (a) the guard hands out the fields of P3 with its own settings, on a new card; (b) a second parser in `edge-smtpd`, which SCR-014 allows only if its result passes the same checks. *Recommendation:* **(a)**, first without `snippet`, which stays empty: decoding text parts and HTML is a card of its own. High confidence.

*Then three things that this request found on the way, and that are not its own:*

**O9. SCR-052 has no file on `main`.** SCR-051, 054 and 056 name it among their accepted sources, SCR-056 as travelling with T05c (`scr/056-spool-file-order.md:9`). The text of pull request 65 says of it and three others that they "are accepted and come to `main` with their own" pull requests. The other three have come. SCR-052 was not found: no file `scr/052-*` in the history of any branch or tag fetched here, in any working copy on this machine, or in an open pull request. The decisions log does not name it, and card T05 still calls the padding open (OP-10). **So an engineer cannot build T05c from `main`, and without T05c nothing can be sealed.** *Options:* (a) the CTO finds the file and commits it; (b) it is written again as SCR-052, with the numbers that SCR-056 quotes from it. *Recommendation:* (a), and (b) if it is lost. High confidence; a file found anywhere changes it. Its content is not guessed here.

**O10. Which expiry stops sealing (O-18, SCR-019, a draft).** *Options:* (a) the KeyBundle's `expires` alone; (b) an expiry inside the certificate too. *Recommendation:* **(a) for test installs**: SCR-049 checks it already, `inkfold-pgp` shows no other, and a client of ours sets none in the certificate. *Cost:* a certificate that has one is sealed to after it. Medium confidence; it touches INV-6, so the cryptographer reads it. SCR-019 is the place to rule it.

**O11. Encrypted staging has no request.** T12c4b needs it (O-26; T12, OP-7 and OP-28), and card T14, OP-14, gives it to SCR-001 and SCR-003, not to this one. A chunked cipher needs a rule against reordering and cutting that the spec does not name. *Options:* (a) a request of its own now; (b) for the first test install, hold one message at a time in memory under one budget (T12, OP-7, option A), which goes above B1.3 and against ADR-019. *Recommendation:* **(a)**, and (b) only as a stated stop-gap for T31a's stage 3 if the CTO wants a message through sooner. Medium confidence.

## What this does not decide

O-14 (re-wrapping): nothing re-wraps an envelope before it is ruled (SCR-089, decision 6). The bytes of a client's own sealed mail and its associated data (O-20, SCR-006). Whether a trace field or `REQUIRETLS` is recorded (T12, OP-17 and OP-18): no field here, so both are lost, and a field later takes a new `ver`. Everything in Appendix B.

## Not checked

- **Postcard did not produce the example.** SCR-036 measured numbers, byte strings and arrays with postcard 1.2.0. That text, lists, optional values and a nested structure come out as in P1 is *recalled*. **It has to be measured before acceptance,** and the example compared.
- No Rust code was written, built or run. The sums were made by one script and not by a second one.
- No envelope of real mail was measured against the limits.
- Whether `inkfold-authcheck` can give a domain above 253 bytes, and in which order it lists signatures beyond what its comments say.
- ADR-001, 013, 016 and 019 were read in part. SCR-052 was not read, because it was not found.

## Row for `docs/company/decisions.md`, if accepted

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-004, part a, accepted, for building with disposable test keys only: each field of the envelope's plaintext has a type, a limit and its bytes; at most 64 KiB; what names something is never cut; `rcpt_to` holds only the account's own addresses; `content_sha256` covers all of `M`. No new frame: accepted requests had settled those of the receive path. | CTO, under the CEO's delegation | T05d is needed before anything can be sealed or read. | A cap over the whole; the raw header fields; a version inside. | The numbers are judgment. The envelope's length still shows. Not reviewed by a cryptographer. |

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
| 11 | What the hash covers; whether the header is authenticated; suite `0x0002` only (`scr/046-envelope-header-integers.md:98`) | T05d, T12c4d, T51h | the half on padding: SCR-056 | **P7, O3, O4** | R |
| 12 | The envelope's plaintext and its cap (`plan/tasks/T05.md:27`, `:333`) | T05d | no | **P1 to P8** | R |
| 13 | Where the results sit (`spec/crypto.md:934`; `scr/README.md`, row 004) | T12c4d | no | **O1** | R |
| 14 | How a delivery id is made (`plan/tasks/T05.md:337`; `scr/038-account-database-for-mail-from-the-edge.md:449`) | T12c4d | in part: SCR-042, change 4 | **O2** | R |
| 15 | Who takes `KeyBundle` at the edge, where bundles, pins and versions lie, the alert to the vault (`plan/tasks/T31.md:75`; T33, OP-9 to OP-11) | T33c, T12c3, T31a3 | no | **part b** | R |
| 16 | How a pin arrives: grant, binding, receipt (`scr/070-invites-and-enrolment.md:126`, `:239`; the idea document of the admin console, pull request 234; X-52) | T37e to T37g for real use | the binding's bytes only: SCR-070, decision 6 | **part b** | R for a real member; a test places the pin itself |
| 17 | Whether the edge's authority is known (`plan/tasks/T37.md:41`, `:109`) | T37 | no | **part b** | R, as row 16 |
| 18 | `Submit`, `OutStatus`, the id of a repeat, X-56 (`plan/tasks/T15.md:1571`) | T15d, T24 | SCR-005, part 1; frames built (T15h) | nothing | S |
| 19 | Opening a submission, its checks, the frames `0x14` and `0x94` (`plan/tasks/T24.md:16`; `docs/plan.md:185`; `scr/005-outbound.md:306`) | T24e | no. SCR-005 names the conditions | **part c**, with SCR-003 for the right to an address | S |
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

**On the receive path, but not left to SCR-004:** padding (O9), the expiry (O10), staging (O11), the reader of the fields (O8), the address parser and the replies to refused content (T12, OP-8, OP-10 and OP-24; SCR-003), and how a client learns the edge's seal key (O-24).

# Appendix B: the later parts (an outline, not proposed here)

| Part | What | Why in this place | What it needs first |
|---|---|---|---|
| **b** | **The keys of an account at the edge.** First half: `edge-spool` takes `KeyBundle` (`0x85`), checks it under a pin, keeps the bundle, the pin and the highest version in a folder like that of the Directory; `edge-smtpd` reads and checks again; one frame for the alert. Second half: how the pin arrives | Without a pin every message gets `451` (INV-16). It is receive path and not an extra | A ruling between: (1) the pin in a file that root places on the edge, for test installs (T33, OP-10, recommends a file in tests; a test install is one step further, *judgment*); (2) ADR-001's frame `AikPin` with a grant and the binding, which waits for the CEO on parts of that record (WA-10, WB-09); (3) the pins in the owner-signed configuration, which needs no new signature and makes the owner sign for each new member. *Recommendation:* the first half with (1) now; the choice between (2) and (3) for the first real member. Also what "authority known" rests on without ADR-016's snapshot, and how the edge and a vault restored from an older backup come together again (SCR-078, "Open: owed before real mail") |
| **c** | **Opening a submission.** The bytes of the sealed submission (O-23), the public half of the submission key and its signature, the device's signature, the frames `0x14` and `0x94`, the checks 1 to 6, the device list at the edge, the mark of O7 | The send path. T24e | A way to open 50 MB in parts within B1.3 (SCR-005, "What this needs from other requests", 1), which is a cryptographer's choice; the right to an address (SCR-003); part b, because the device list is signed by the AIK |
| **d** | **Ends and changes.** Records refused for ever, the life of an id, the 14 days, the return path, stops and suspensions, the snapshot or an answer to the Directory, `dir_key`, the domains for `edge-out` | Needed before real mail, not for the first message | The three redesigns named in `scr/README.md` |
