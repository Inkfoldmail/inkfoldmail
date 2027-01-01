# SCR-149: The signed record of a submission key

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-31, with the changes of its Fable 5.2 check; for building with disposable test keys only. Not reviewed by a human cryptographer.**
- Date: 2026-12-31
- Author: drafted by an agent for the CTO, on the CTO's ruling under card T25f, OP-2 (b): "a small request with the record alone"
- Spec sections changed: B5.4 (the paragraph "Submission key": the form of the signed public half), and the label's section, B6.2 "Labels" (`spec/SPEC.md:928`, and SCR-089's header; SCR-108 names it B6.12, the section that SCR-007 adds; ruling 16). `spec/SPEC.md` is not edited here. The text is under "Text the spec gains"
- Protected parts touched (B0.9): the cryptographic design in B6.1 to B6.8 (what a key signs, and how a signed object is checked); and a byte layout that the frame `SubmissionKey` of B5.3 carries and the table `submission_key` of B5.5 stores. The frame's own bytes and the table do not change
- Invariants: none changed. INV-5 is touched (the reader takes a budget)
- Human review needed: the CTO accepted it under the CEO's delegation on 2026-12-31, after reading it whole and after its Fable 5.2 check came back. The review of B6.9 stays owed before real mail, and it may change these bytes
- Sources, accepted: SCR-007, part 1 (Changes 1 and 2); SCR-005; SCR-036; SCR-049; SCR-061; SCR-089. `spec/SPEC.md`
- Sources, **not accepted**: [SCR-108](108-opening-a-submission.md) (proposed, its delta check owed), from which the sentences of section 1 are carried over; ADR-006 (proposed); card T25f ([T25](../plan/tasks/T25.md), released by the CTO on 2026-12-31 with this acceptance)
- Pinned: `vectors/third-party/hpke/hpke-pq-05-A5.txt` (its hash is in `contracts.lock`, line 39)
- Line numbers: this branch, which is `main` at `e1c04da4` with the cards T25f and T25c4 (branch `529-cards-t25c4`) merged. The line numbers of `plan/tasks/T25.md` are those of commit `5535f49f`, before the acceptance changed that file, and the words quoted from the card are its words at that commit

*Quoted*: the words of the file and line named. *Worked out*: a sum or a step of logic, shown. *Read*: in our code, in the file and line named. *Judgment*: an opinion, or a value that no text gives. Nothing of ours was built or run for this request. One script of five lines computed one SHA-256 ("Example"). That is the state when this was drafted; what its Fable 5.2 check built and ran is in section 4.

## Why

Card T25f, the reader of submission keys in the vault, cannot be released: "No text that is accepted gives the bytes of the signed record" (*quoted*, `plan/tasks/T25.md:988`). SCR-108 has the bytes. It is proposed, and it carries a condition (`edge-out` locks its memory) and two questions to the CEO that have nothing to do with the record. This request takes the record out of it and nothing else.

**Nothing here is new.** Section 1 carries sentences of SCR-108 over. Section 2 is the reading rule of card T25f. Where either is silent, or two texts differ, the place is listed under "Rulings", with the CTO's ruling.

## 1. What is asked

Three groups of sentences, the ones that card T25f's status lists (`plan/tasks/T25.md:989-991`).

### 1.1 The record (SCR-108, decision 5)

*Quoted*, `scr/108-opening-a-submission.md:134-144`:

> Signed with the edge seal key, by the rule of SCR-007, change 2: label `inkfoldmail/v1/sig/submission-key`, then
>
> | Field | Form |
> |---|---|
> | `pub` | nested: suite (u16), key (1,216 bytes) |
> | `not_before` | u64 |
> | `not_after` | u64, exactly `not_before` + 691,200 (8 days) |
> | `seal_epoch` | u32 |
> | `install_id` | 16 bytes |
>
> and then the 64 bytes of the signature: 1,343 + 64 = **1,407 bytes, always**. There is no field `key_id` as in ADR-006: a reader computes it, so it cannot disagree.

**The same table, complete.** The order is the order of the rows. The forms are those of SCR-007, Change 2 (accepted): "`label ‖ LP(field 1) ‖ LP(field 2) ‖ …`, with the fields in the order that the object's definition lists them" (*quoted*, `scr/007-auth-keys-and-crypto.md:62-63`); `LP(x)` "is the number of bytes in `x`, as an unsigned 64-bit big-endian integer (8 bytes), followed by the bytes of `x`" (`:49`); an unsigned integer is "Big-endian, at the width that the object's definition states" (`:71`); a 16-byte id is "Its 16 bytes, in the order in which the text form shows them" (`:70`); a nested structure is "`LP(field 1) ‖ LP(field 2) ‖ …`, with no label" (`:77`).

| Offset | Bytes | Content | Type |
|---|---|---|---|
| 0 | 33 | the label `inkfoldmail/v1/sig/submission-key`, as ASCII, no terminator, no prefix | label |
| 33 | 8 | the length of `pub`: 1,234 | |
| 41 | 8 | the length of `pub.suite`: 2 | |
| 49 | 2 | **1.** `pub`, first field: `suite` | u16, big-endian |
| 51 | 8 | the length of `pub.key`: 1,216 | |
| 59 | 1,216 | `pub`, second field: `key`, the raw bytes of the public key | byte string |
| 1,275 | 8 | the length of `not_before`: 8 | |
| 1,283 | 8 | **2.** `not_before` | u64, big-endian, Unix seconds |
| 1,291 | 8 | the length of `not_after`: 8 | |
| 1,299 | 8 | **3.** `not_after`, exactly `not_before` + 691,200 | u64, big-endian, Unix seconds |
| 1,307 | 8 | the length of `seal_epoch`: 4 | |
| 1,315 | 4 | **4.** `seal_epoch` | u32, big-endian |
| 1,319 | 8 | the length of `install_id`: 16 | |
| 1,327 | 16 | **5.** `install_id` | 16-byte id |
| 1,343 | 64 | the signature by the edge seal key over bytes 0 to 1,342. SCR-108 says "the 64 bytes of the signature" and does not name the algorithm for this object (ruling 1) | |

`suite` is two bytes. The module `fields` of `inkfold-signed` has no 16-bit integer: a writer gives the two bytes as a byte string, and a reader takes a field of exactly 2 bytes and compares it with `00 02`. These are the bytes of `mek_pub` in a KeyBundle (SCR-049, accepted, row 4), and `inkfold-keybundle` reads and writes them so.

The sum (*worked out*):

```
label                                                   33
pub         8 + (8 + 2) + (8 + 1,216) = 8 + 1,234 =  1,242
not_before  8 + 8                                =      16
not_after   8 + 8                                =      16
seal_epoch  8 + 4                                =      12
install_id  8 + 16                               =      24
                                                     -----
signed part                                          1,343
signature                                               64
                                                     -----
the record                                           1,407
```

The label has 33 bytes (*worked out*: `inkfoldmail` 11, `/v1` 3, `/sig` 4, `/submission-key` 15). The offsets follow from the widths. That the times are Unix seconds is *read* from SCR-108's frame `0x94`, "`key_ends`: u64, Unix seconds" (`scr/108-opening-a-submission.md:107`); decision 5 itself does not say it (ruling 9).

### 1.2 The key id and the suite (SCR-108, decision 1)

*Quoted*, `scr/108-opening-a-submission.md:36-37`, two rows of the table of **a sealed submission's head**:

> | 3 | 2 | HPKE suite, big-endian, `00 02` only (B5.4) |
> | 5 | 32 | `key_id`: SHA-256 of the 1,216 raw bytes of the public key |

Carried over for the record:

- **`key_id` is SHA-256 of the 1,216 raw bytes of the public key**, that is of `pub.key` (offsets 59 to 1,274), and of nothing else: not of the suite, not of a length prefix.
- **The suite is `00 02` only.** B5.4 has the key pair as "HPKE suite 0x0002" (*quoted*, `spec/SPEC.md:527`). 1,216 is the length of a public key of that suite (*read*, `crates/inkfold-crypto/src/hpke.rs:46`; accepted in SCR-049, `scr/049-keybundle-format.md:87`).

SCR-108 says "`00 02` only" of the head, and no sentence of it says so of `pub.suite` (ruling 2).

### 1.3 The end of a key (SCR-108, decision 5)

*Quoted*, `scr/108-opening-a-submission.md:146`, which stands there under "*Life, from ADR-006 (proposed)*":

> each is destroyed 1,814,400 seconds (21 days) after `not_before`, which is `key_ends`

Carried over:

- **A key ends 1,814,400 seconds after its `not_before`.**
- **"Issue" in SCR-061, ruling 15, is `not_before`.** The ruling (accepted): "21 days after issue, and its row is kept until then" (*quoted*, `scr/061-jmap-methods.md:629`). It does not say which instant "issue" is.

*Worked out*: 21 × 86,400 = 1,814,400, and 8 × 86,400 = 691,200. ADR-006, point 3 (proposed), has the same end by another way: "`not_after + 7 days (longest hold) + 5 days (queue lifetime) + 1 day (slack)`, that is 21 days after issue" (`adr/006-submission-key-retention.md:46-48`); with `not_after` = `not_before` + 8 days that is `not_before` + 8 + 7 + 5 + 1 = `not_before` + 21 days. SCR-005 (accepted) has the figure too: "21 days (1,814,400 s)" (`scr/005-outbound.md:256`).

**The rest of that bullet of SCR-108 is not carried over:** "a new key every 7 days", "at most four are kept", and who makes the key.

## 2. The reading rule for the vault

As card T25f has it in deliverable 2 and OP-6 (a) (`plan/tasks/T25.md:1054`, `:1092`). The order is the order of the rows; the first that fails decides.

| # | Rule | Who has it | If it is stricter: why that is safe (*judgment*) |
|---|---|---|---|
| 1 | The record has exactly 1,407 bytes | SCR-108: "**1,407 bytes, always**" (`:144`). That a reader refuses another length is the card's | Every honest record has this length (section 1.1) |
| 2 | The reader takes a budget: 1,343 bytes and 7 fields (5, and the 2 of `pub`), and refuses above it | SCR-007, Change 2, accepted: "A reader takes a budget in bytes and in fields" (`:86-87`). The figures are the card's (`plan/tasks/T25.md:1040-1041`) | An honest record uses exactly this |
| 3 | **The signature over the first 1,343 bytes holds under one of the configured seal keys. No field is read before that** | The order is SCR-007's, accepted: "A verifier checks the signature over the bytes it received and then reads the fields from those same bytes" (`:82-83`). **"One of the configured keys" is the card's** (OP-6 a). SCR-108 says only "Signed with the edge seal key" (`:134`) and, of a client, "under the pinned seal key" (`:147`) | Row 5 then narrows it to one key. Trying each key reads no field of an unsigned record; the cost is up to 32 checks (*read*, `crates/inkfold-signed/src/seal.rs:24`) |
| 4 | The five fields and the two of `pub`, each of its width, with nothing left over; the suite is `00 02`; the key has 1,216 bytes; `not_after` = `not_before` + 691,200, and a sum that no u64 holds is refused | The widths and "exactly" are SCR-108's (`:138-142`). The refusals of a wrong width, a missing field and bytes left over are SCR-007's (`:88-90`). **That the record's suite is refused unless `00 02`, and the overflow, are the card's** | An honest edge writes nothing else (section 1.2; B5.4) |
| 5 | **The key that signed is the key of `seal_epoch`** in the configured list | **The card's.** SCR-108 has the field and does not say what it means (ruling 3) | A record that names one epoch and is signed with the key of another is refused. The list has no epoch 0 and no key twice (*read*, `seal.rs:201`, `:205`), so at most one key signs and epoch 0 never passes |
| 6 | `install_id` is the vault's own, from its configuration | SCR-108 has this rule **for a client** (`:147`). For the vault it is the card's | A record of another install says nothing about this install's keys |
| 7 | `key_id` = SHA-256 of the 1,216 bytes; `ends` = `not_before` + 1,814,400, and a sum that no u64 holds is refused | SCR-108 (sections 1.2 and 1.3). The overflow is the card's | — |

**Where the card is stricter than SCR-108.** SCR-108, decision 5: "*The vault* can check the record's form and compute the key id with `inkfold-signed`. It does not need to trust it: a client that is shown a false record refuses it" (*quoted*, `:148`). The card checks the signature, the epoch and the install, because "the vault acts on `ends`" (`plan/tasks/T25.md:1054`): by SCR-061 a waiting row whose key has ended, or is not kept, becomes `keyExpired` (`scr/061-jmap-methods.md:333`), which tells the member that sending again is safe.

*Why stricter is safe* (*judgment*): every rule above refuses only what an honest edge of this install never writes, **if two things hold** that no other accepted text binds: the edge's writer puts the epoch of the key that signs into `seal_epoch` (ruling 3; no card builds the writer yet), and the seal key that signed is still in the vault's configuration (the card's OP-5). Where they hold, no honest record is lost; where they do not, an honest record is refused, and the fault is on the side of waiting. What a refused record then does is the card's (`end` answers `Err`, and "`Err` writes nothing and sends nothing", `plan/tasks/T25.md:1056`): a member is never told "safe to send again" on a record that the vault could not check. *Its cost:* a row can wait longer. The case of a seal key taken out of the configuration is the card's OP-5 and is not ruled here. A key that the vault wrongly takes for ended costs a sending again and never a second copy: `keyExpired` is given only to a row that is `queued`, in the transaction that would set `sending` (`crates/vault-core/src/outbox/row.rs:231`), so that row was never given to the edge.

**What the check does not give.** Every epoch in the configured list counts, so a record signed with a stolen old seal key passes, as `seal::check` says of the seal (*read*, `seal.rs:252`). That is O-24, open (SCR-089, `scr/089-edge-seal-bytes.md:67`).

**Not in the vault:** a client's rule on its clock (SCR-108, `:147`). The card forbids it (`plan/tasks/T25.md:1080`).

## 3. What this departs from

ADR-006, point 1 (**proposed**; `adr/006-submission-key-retention.md:38-43`): "Each submission key is published as `{key_id, pub, not_before, not_after}`, signed with the edge seal key under the label `inkfoldmail/v1/sig/submission-key`, by the rule of ADR-003 point 2, where `not_after = not_before + 8 days`. `key_id` is the SHA-256 of the submission public key (ADR-018 point 1)."

| | ADR-006, point 1 | This request (SCR-108, decision 5) |
|---|---|---|
| `key_id` | a signed field, the first | **no field.** "a reader computes it, so it cannot disagree" (`scr/108-opening-a-submission.md:144`) |
| `seal_epoch` | absent | a signed field, the fourth |
| `install_id` | absent | a signed field, the fifth |
| The rule of the bytes | "ADR-003 point 2" | "SCR-007, change 2". Change 1 of SCR-007 "restates ADR-003 point 2" (`scr/007-auth-keys-and-crypto.md:52`); Change 2 adds the table of forms |
| `pub` | not said | nested: suite, then key |
| What the hash covers | "the submission public key" | "the 1,216 raw bytes of the public key" |

The same: the label, the signer, `not_before`, `not_after` and the 8 days. ADR-006 is not edited here.

## 4. Example (test values)

From SCR-108, "Example" (`scr/108-opening-a-submission.md:292`, `:308-311`, `:344`). Only the rows of the record are copied. **Never use these values for anything else.**

| Input | Value | Where it stands |
|---|---|---|
| the seed of the seal key | 32 times `05` | SCR-108 (proposed) |
| `pub.suite` | `00 02` | section 1.2 |
| `pub.key` | `pkRm` of `vectors/third-party/hpke/hpke-pq-05-A5.txt`, 1,216 bytes | pinned |
| `not_before` | 1,798,502,400 | SCR-108 |
| `not_after` | 1,799,193,600 | *worked out*: 1,798,502,400 + 691,200 |
| `seal_epoch` | 1 | SCR-108 |
| `install_id` | `10 11 … 1f` | SCR-108 |

| Expected | Value | Recomputed here? |
|---|---|---|
| public key of the seal, 32 bytes | `6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1` | **Yes, and it matches** (the check of this request) |
| `key_id` | `ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099` | **Yes, and it matches** |
| the record, 1,407 bytes: its SHA-256 | `2e121f3c552c2689e70852a926e8cf19b501255a1a5ae0f8bde066685b737e0e` | **Yes, and it matches** (the check of this request) |
| the key's end | 1,800,316,800 | *Worked out*: 1,798,502,400 + 1,814,400. SCR-108 has the same as `key_ends` (`:344`) |

**What was recomputed when this was drafted.** `key_id` only: every byte of its input is in a pinned file. Python 3, called as `python3 -I`, standard library only:

```python
import hashlib, sys
lines = [l.split(": ", 1) for l in open(sys.argv[1]).read().splitlines() if ": " in l]
pk = [bytes.fromhex(v.strip()) for k, v in lines if k.strip() == "pkRm"]
assert len(pk) == 1 and len(pk[0]) == 1216
print(hashlib.sha256(pk[0]).hexdigest())
```

with the pinned vector as its argument. It printed `ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099`.

**What the check recomputed.** The whole record, twice: by a script that shares no code with ours (Ed25519 by RFC 8032 written out, which first reproduces the RFC's test 1), and by `fields::write` and `ed25519::sign` of `inkfold-signed` in a throwaway test. Both gave the same 1,407 bytes, the seal's public key above and the SHA-256 above. The hash is a test vector from now on.

## 5. What this does not decide

- Everything else of SCR-108: the sealed submission (its head and body), the statement that a device signs, the client's rules (the newest record, the clock, the 300 s), the frames `0x14`, `0x94`, `0x16` and `0x96`, the device list and its frame, that `edge-out` locks its memory, the readings of INV-2 and INV-11, and its cards. SCR-108 stays proposed, and this request accepts no other sentence of it.
- **Who writes the record on the edge**, when, and how often: `edge-keyd` or `edge-spool`, cards T13c2 and T13g. How many keys an edge keeps, and that it makes one each week.
- How a client learns the seal key, and a compromised epoch (O-24).
- **The bound on the table of kept keys, and the removal of ended keys** (card T25f, OP-4). No accepted text has a figure.
- What the vault does with a kept record that fails the check (OP-5). Whether it stores one at all is not decided by this request: the CTO ruled it at card T25c4 on 2026-12-31.
- The other open points of card T25f (OP-1, OP-3, OP-7). They are the CTO's, on the card.

## 6. Text the spec gains, if accepted

**B5.4, "Submission key",** after "signs the public half with the edge seal key": "The signed record is the label `inkfoldmail/v1/sig/submission-key` and five fields in the form of B6.12, in this order: `pub` (nested: `suite`, a u16, `00 02`; `key`, 1,216 bytes), `not_before` (u64), `not_after` (u64, exactly `not_before` + 691,200), `seal_epoch` (u32), `install_id` (16 bytes); then the 64 bytes of the signature: 1,407 bytes. The key's id is SHA-256 of the 1,216 bytes of `key`. The key ends 1,814,400 seconds after `not_before`."

**B6.2:** the label `inkfoldmail/v1/sig/submission-key`.

## 7. Tests that the build card carries

Those of card T25f (`plan/tasks/T25.md:1059-1068`), as they stood when this was drafted: the example of section 4, built in the test; one byte changed at each offset; 1,406 and 1,408 bytes, and a budget one byte and one field short; a key that the list has not, the key of another epoch, another install, suite `00 01`, `not_after` one off, `not_before` of `u64::MAX`; and the tests of `end` and of `submission_keys`. Its "By hand" too. The check of this request added rows to the card's tests and to its "By hand"; they stand in the card.

From SCR-108, test 8, for this object. (a) The example's 1,343 bytes and its signature do not verify under any other label of the registry. (b) A signed part of 1,343 bytes that starts with another label of the registry (`inkfoldmail/v1/sig/edge-seal`, with `key` made 5 bytes longer so that the length stays), rightly signed by a configured seal key, with its signature behind it: the reader answers `NotSigned`. An object of another length would be refused for its length and would show nothing.

## Effects elsewhere (nothing is edited here, but the cards T25f and T25c4)

| Text | Change |
|---|---|
| Card T25f (`plan/tasks/T25.md`) | Its status names this request as accepted. The CTO released the card on 2026-12-31, with the changes of the check. Card T25c4 gains one ruling: which records the vault stores |
| SCR-108 | Decision 5's record, decision 1's two rows and the sentence on the end would be accepted here. The rest stays proposed. Its card T24e1 loses the key record (card T25f, OP-1), if the CTO rules so |
| SCR-061, ruling 15, and its 3.5 | "Issue" is `not_before`. "The vault cannot check `keyId` before the bytes of the key record are accepted" (`:373`) ends with this request |
| ADR-006, point 1 | Section 3 |
| `spec/crypto.md`, O-23 | Answered for the signature on the submission key only, which SCR-089 leaves to O-23 (`scr/089-edge-seal-bytes.md:53`, `:177`) |

## Rulings (the CTO's; all for test keys)

Every place where SCR-108 is silent or two texts differ, each with the CTO's ruling of 2026-12-31, made after the CTO read the request whole and after its Fable 5.2 check came back. The third column is as it was drafted, before the rulings. The rulings are for building with disposable test keys only; the review of B6.9 stays owed before real mail and may change them. There is no row 15: it asked whether the record's hash is right, and the check recomputed it (section 4).

| # | Question | What the texts say | Ruling |
|---|---|---|---|
| 1 | **Which check of an Ed25519 signature applies to the record?** | SCR-108 names the strict check of SCR-049 for the device's statement (`:191`) and not for the record. `crates/inkfold-signed/src/ed25519.rs:4-5`: "Another signed object says in a text of its own that it wants this one." SCR-089 wants the strict check for the seal, by the same key (`:51`). The crate has one check, the strict one, and the card uses it. **Nor does SCR-108 name the algorithm for the record:** "the 64 bytes of the signature" (`:144`). That the seal key is one Ed25519 key for each epoch, signing by RFC 8032 with "no context, no prehash", is SCR-089's, said of the seal (`scr/089-edge-seal-bytes.md:42`, `:63`) | The strict Ed25519 check of `inkfold-signed`, the same as for the seal (SCR-089, decision 2). |
| 2 | **Is `pub.suite` refused unless `00 02`?** | SCR-108 says "`00 02` only" of the head (`:36`), and of the record "suite (u16)" (`:138`). B5.4: "HPKE suite 0x0002" (`spec/SPEC.md:527`). The card refuses another suite. **Acceptance as drafted answers this with yes** (section 1.2, and the text for B5.4 in section 6); the row stands so that it is not answered unseen | Yes, another suite is refused. |
| 3 | **What does `seal_epoch` mean, and which key verifies?** | SCR-108 gives the field's type and no sentence on it. ADR-006 has no such field. The card (OP-6): a) every configured key is tried, and the one that signed must be that of `seal_epoch`; b) `seal_epoch` is read unverified to pick the key. It is written as a | Reading (a): every configured key is tried, and the one that signed must be the key of `seal_epoch`. |
| 4 | A `seal_epoch` of 0 | SCR-089: "`seal_epoch` starts at 1", and 0 "always means a mistake" (`:63`). SCR-108 is silent for the record. By rule 5 of section 2 it never passes | Epoch 0 never passes. |
| 5 | A `not_before` so large that `not_after` or the end overflows | No text. The card refuses the record | The record is refused. |
| 6 | **Is the vault to trust the record?** | SCR-108: "It does not need to trust it" (`:148`). Card T25f: it checks the signature, the epoch and the install, and acts on `ends`. SCR-089, decision 4, has the vault check nothing of the seal on incoming mail (`:75`); that is another object | The vault checks signature, epoch and install, because it acts on the end. |
| 7 | `install_id` for the vault | SCR-108 has the rule for a client alone (`:147`) | The vault's own `install_id`. |
| 8 | **That the frame and the row hold exactly these 1,407 bytes** | The sentence is in SCR-108, decision 4, outside the three groups: `edge-spool` "sends its bytes to the vault as `SubmissionKey` (B5.3)" (`:112`), and "`signed`: byte string of exactly 1,407" (`:109`). Accepted texts say only `SubmissionKey { signed: Vec<u8> }` (`spec/SPEC.md:501`), that the vault serves "the `signed` bytes … unchanged" (`scr/061-jmap-methods.md:373`), and that "Their bytes are not looked into" (`crates/inkfold-tenancy/src/system/submission_key.rs:1`). The reader assumes that a row is one record and nothing else | A `SubmissionKey` frame and a row of `submission_key` are meant to hold one record, these 1,407 bytes and nothing else. The frame of B5.3 and its limit in `inkfold-evp` do not change, and the table does not look into the bytes: another length is not a broken frame. The reader refuses it. |
| 9 | The unit of `not_before` and `not_after` | Decision 5 says "u64". "Unix seconds" stands at `key_ends` (`:107`), and the sums are in seconds | Unix seconds. |
| 10 | **"Valid now by its dates", or not ended?** | SCR-061, 3.5: a `keyId` "passes if it names any kept key that is valid now by its dates" (`:373`), which reads as `not_before` to `not_after`. The same text: the end is "not its `not_after`" (`:333`). Card T25f gives `ends` alone and no `not_after`. Which of the two a create is judged by is not the record's, and is not answered here | The sender's gate (SCR-061, 3.2: `keyExpired`) judges a kept key by its end alone, `not_before` + 1,814,400. What a create is judged by stays SCR-061, 3.5 ("valid now by its dates"), and is not changed here. |
| 11 | The edge's hour | SCR-005, section 4, line 2: the edge says `KeyExpired` when "less than 1 hour of its life is left" (`scr/005-outbound.md:159`). The vault judges by the end itself (`scr/061-jmap-methods.md:333`). So for the last hour the two differ. Not the record's; named because the end is fixed here | Not the record's: in the last hour the edge answers `KeyExpired` and nothing went out. |
| 12 | Two kept records with the same `key_id` and different dates | No text. Ed25519 gives the same signature again (SCR-108, `:149`), so an honest edge writes one record for a key; a key signed again with another `not_before` would give two ends. Deliverables 3 and 4 of the card, as this drafter reads them and not in the card's words, take the first that passes, newest first (`plan/tasks/T25.md:1055-1056`) | Of two kept records with one `key_id`, the first that passes counts, by `seq` from the highest down. |
| 13 | SCR-108's test 8 for this object | Section 7. The label guards it by construction (SCR-007, Change 1, `:53-56`); no test of card T25f shows it | Card T25f gains the part of SCR-108's test 8 that concerns this object, in both directions (section 7). |
| 14 | "1,216 raw bytes" | SCR-108 does not say what "raw" excludes. Read here as: the bytes of `pub.key`, without the suite and without a prefix. `pkRm` of the pinned vector has 1,216 bytes, and its SHA-256 is SCR-108's `key_id` (section 4) | As read there. |
| 16 | **In which section of the spec does the label stand?** | SCR-108: "**B6.12:** the labels" (`:374`), the section that SCR-007 adds. `spec/SPEC.md:928` is "B6.2 Labels", and SCR-089 lists its label under "B6.2 (one label, and who holds the registry)" (`scr/089-edge-seal-bytes.md:6`) | The label stands in B6.2 "Labels". "In the form of B6.12" stays for the encoding. |

## Not checked

- When this was drafted, nothing was built or run but the script of section 4. The check of this request built and ran what section 4 says, in `inkfold-signed` and in a script of its own.
- That SCR-108 will not change these sentences in its delta check. If it does, the two texts differ, and the accepted one counts.
- That no text outside this repository uses the label.
- By the check: of the label test of section 7, direction (a) was run against the label of the edge seal, and direction (b) was not run.
- By the check: where `vault-core` gets its seal keys and its `install_id` (card T25c4); SCR-108's other values; no `cargo` run beyond `inkfold-signed`.
- No proof is given for anything here. **Not reviewed by a human cryptographer.**

## Row for `docs/company/decisions.md`, if accepted

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-149 accepted, for building with disposable test keys only: the signed record of a submission key is a label and five fields, 1,407 bytes; its id is the hash of the key; it ends 21 days after `not_before`. The vault checks the signature before it reads a field. The rest of SCR-108 stays proposed. Not reviewed by a cryptographer. | CTO, under the CEO's delegation | Card T25f, and with it sending, waited for bytes that only a proposed request had. | Accept SCR-108 whole: its delta check and its condition come with it. | |
