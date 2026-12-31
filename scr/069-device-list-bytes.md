# SCR-069: The bytes of the signed device list

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer.
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7 ("Devices and tokens", one bullet), B6.2 (one label), B6.10 (one block), B5.1 (what `device_list_hash` holds)
- Protected parts touched: B0.9, "the cryptographic design in B6.1–B6.8": B6.2 gains a label. No invariant changes
- Human review needed: the CTO's, done (see the status). **Not reviewed by a cryptographer** (B6.9). For disposable test keys only, like SCR-007 part 1, on which it rests
- Sources: B5.7, B6.10; SCR-007 part 1, Changes 1, 2, 6 and 11; SCR-049; SCR-061, section 9; T22, OP-10; O-37, O-38 and O-40 of `spec/crypto.md`; SCR-082 (accepted by the CTO on 2026-12-29) for the web page and the remembered browser; ADR-003 (**proposed**; the decisions row on SCR-007 says that its points 1 and 2 were accepted with it)

*Quoted* is from the source named. *Run*: by `scr/069-device-list-bytes.py`, which has the examples of SCR-069 to 071, not by our code. *Worked out*, *judgment* and *recalled* are what they say.

## Summary

B5.7 has "an Ed25519-signed `{version, devices, revoked}`" and no bytes. SCR-049 says of the KeyBundle: "Until `device_list_hash` has a defined content and somebody makes `install_id`, only tests sign a KeyBundle." This request gives the list its bytes, in the pattern of SCR-049, says how one list may follow another, and fixes the hash. SCR-070 says who makes `install_id`.

## Decisions

### 1. The bytes

The container is the signed part, then the 64 bytes of an Ed25519 signature by the account's AIK. The signed part is the label `inkfoldmail/v1/sig/device-list` (30 bytes, no terminator), then `LP(field)` for four fields, in this order:

| # | Field | Bytes | Allowed |
|---|---|---|---|
| 1 | `version` | 8, unsigned, big-endian | 1 or more |
| 2 | `devices` | a list; each item is `LP(device_id) ‖ LP(device_pub) ‖ LP(added) ‖ LP(kind)`: 16, 32, 8 and 1 bytes, so 89 for an item and 97 with its own prefix | 1 to 16 items, `device_id` strictly rising as bytes; `kind` is 1, 2 or 3; at least one item of kind 1 and at most one of kind 2 |
| 3 | `revoked` | a list; each item is a `device_id`, 16 bytes, 24 with its prefix | 0 to 256 items, strictly rising; none of them stands in `devices` |
| 4 | `install_id` | 16 | the caller compares it |

- `device_pub` is the Ed25519 key with which the device signs its proofs. `added` is seconds since 1970, by the clock of the device that signed; it is shown to the member and decides nothing.
- `kind` 1 is an installed app or the command-line client. `kind` 2 is the *web device* of SCR-082, 1.8: the one key with which a web session that forgets signs what it sends. `kind` 3 is a *remembered browser* (SCR-082, 1.10): a device of its own, with its own key, which an app has confirmed and which holds no account key.
- *Why the strict order:* SCR-007, Change 2: an object that leaves open "the order of a list that stands for a set, is not complete, and nothing may sign it."
- *Why no `account_uuid`:* the AIK belongs to one account, and the reader is given that AIK. B5.7 does not list the field.
- *Why no name and no certificate:* names are the member's secret (`name_enc`), and certificates change every 90 days.
- *Size:* the largest container is 7,846 bytes (*run*). A reader and a writer refuse more than that. This is below the 16,384 of `signedDeviceList` in SCR-061, which stays.
- 16 is the working number of ADR-005 and ADR-017 (**proposed**); 256 is *judgment*. What spends the 256, and what happens when they are full, is decision 6.
- Any change to a field, a width, an order or a limit takes a new label, as in SCR-049.

### 2. The reader

It takes a `Budget`, the AIK that the caller already trusts, and the bytes as received. It refuses in this order and stops at the first. Names are those of `ReadError` in `inkfold-keybundle`.

1. Longer than the budget: `OverBudget`.
2. Another label, or no room for a signature: `Malformed`. More than 7,846 bytes: `Malformed`.
3. The strict check of SCR-049, decision 3 (`verify_strict`), over the signed part: `NotSigned`.
4. A field missing, of another width, a list out of order, an id twice, an id in both lists, another `kind`, a count outside the table, or bytes left over: `Malformed`.

Then the caller's checks, in this order: another install, `WrongInstall`; a list that may not follow the one it holds (decision 3).

### 3. One list after another

> A reader that holds a list accepts another one only if its `version` is higher and nothing was dropped in silence: every id in the old `revoked` is in the new `revoked`, and every device in the old `devices` is in the new `devices` with the same key, `added` and `kind`, or in the new `revoked`. The same signed part again is accepted and changes nothing. The same version with another signed part is refused as a fork, and the member is warned.

- **So an id that was revoked never comes back.** A device that returns has a new id and a new key (SCR-071).
- *Who checks:* every client, and later the edge. B5.7: "Clients persist the highest version they have seen in the Keychain and reject rollback" (elsewhere: in the platform's key store).
- **The vault does not check it.** It may not link `inkfold-crypto` (O-37), and SCR-061 has "The vault cannot verify what it stores here". ADR-003, point 4 (**proposed**), wants the vault to verify the list before it adds a device. Ruled, below.
- *What a client without an earlier list does:* it takes the first list from a source that it can trust, which is the approval of a link (SCR-071). After a recovery it has no such source, and a vault can show it an older list (named in SCR-071). The list that the member then signs may have a version that the member's other devices have seen with other bytes. They report a fork. **That is the one way in which such a vault is noticed,** so an app never explains a fork away.
- *The limit of all this:* every device holds the AIK. A thief who copied it can sign a list too (ADR-003, **proposed**; H43).

### 4. `device_list_hash`

`device_list_hash` in a KeyBundle is the SHA-256 of the signed part of the newest list, label included, without the signature. That is the rule of ADR-003, point 2. A KeyBundle is signed after its list. A change of the list therefore needs a new KeyBundle with a higher version.

### 5. The web in the list

Asked on 2026-12-29 whether the web page stays signed in or asks for a login each time, the CEO said: "stay signed in like gmail". The form is SCR-082's (the CTO's reading, not the CEO's words):

| | In the list | Among the 16 |
|---|---|---|
| A remembered browser (SCR-082, 1.10) | yes, kind 3, one item for each browser | yes, also while its entry rests |
| The web device, for sessions that forget (SCR-082, 1.8) | yes, kind 2, once, while web access is on | yes |
| A session that forgets | no, and no row in `device_index` | no |

- The first confirmed login of a browser that stays signed in therefore changes the list, and with it the KeyBundle. A later login of the same entry changes neither. A session that forgets changes neither.
- An item of kind 2 or 3 never logs in at `/auth/login/*`, approves no link and signs no list. Kind 2 signs what a session that forgets sends, and nothing else; what kind 3 may do is SCR-082, 1.2.
- **Items of kinds 2 and 3 have a row in `device_index` too,** as an app has. The vault counts the 16 there (SCR-071, decision 5).
- An item of kind 3 does not count as the last app: a list needs one of kind 1.

If an account could begin in a browser, its list would have no item of kind 1. That is not proposed (SCR-070, decision 9), and allowing it later takes a new label.

### 6. What spends one of the 256, and what happens when they are full

Ruled by the CTO on 2026-12-29 (*judgment*). SCR-082, 1.10, asked for it.

- **Only a revoke spends an id:** an entry goes from `devices` to `revoked`. A logout, "end" in an app and an expiry only rest a browser's entry. It stays in `devices`, keeps its place among the 16, and serves the next confirmed login. **So an ended entry of kind 3 does not leave the list after a time (ruled): point (b) of SCR-082, 1.10, is answered with no.** SCR-082, 1.10, lists which events revoke; revoking an app device revokes every remembered browser with it, one id each.
- *How long 256 last* (*worked out*): one lost device a month, 21 years. A browser that loses its data every week and is confirmed anew each time, under five years (SCR-082, 1.10).
- **When they are full, the vault still revokes, and only the signed list cannot record it** (ruled). A list takes no 257th id. If the ids of a revoke do not all fit, the list records none of them (ruled). The app calls `Device/revoke` all the same, which writes `device_index` and works "at once and without a signature" (SCR-061, section 10). A recovery revokes at the vault too (SCR-071, decision 6).
- **What the member sees:** "This device is blocked at the server. Your signed list of devices is full and could not record it."
- *What is still lost:* the edge, and a vault that was put back from a copy, still find the old key in the list. The entry also keeps its place among the 16 items of the list. **The way out is owed** and is not designed here: a reset, after which the list starts again (O-12), or a rule by which old ids may leave. No real account before it is there (`plan/tasks/T37.md`).

## Example (*run*; test values)

Version 1, one device: id `20 … 2f`, key 32 times `a1`, `added` 1,798,502,400, `install_id` `10 … 1f`. `kind` 1. The signed part has 183 bytes and the container 247:

```
696e6b666f6c646d61696c2f76312f7369672f6465766963652d6c697374
0000000000000008 0000000000000001
0000000000000061 0000000000000059
  0000000000000010 202122232425262728292a2b2c2d2e2f
  0000000000000020 a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1
  0000000000000008 000000006b32f800
  0000000000000001 01
0000000000000000
0000000000000010 101112131415161718191a1b1c1d1e1f
```

SHA-256: `6c2fc6fe6cc5f7c7ada2de0dcd71bc4e0765bc313ea23e5a3d14100f40c7fadd`.
Version 2 with a second device (id `30 … 3f`, key 32 times `a2`, 60 s later) and the revoked id `01 … 10`: 304 and 368 bytes, SHA-256 `2036ec773504b27d21d025d6cbc5e61156f7ad71dee62bc306c9052e8d302a0c`.

## Options

| Question | Taken | Other options, and what each loses |
|---|---|---|
| The shape of `revoked` | Ids that stay for good | No `revoked`, only a shorter `devices`: a client cannot tell a removal from an old list. Ids with a date: 16 more bytes each, and nobody needs the date |
| Two lists with one version | A fork: refused, with a warning | Take the later one: a vault with a copied key can swap lists unseen |
| Who keeps two devices from signing at once | `ifUnchanged` in `Key/set` (SCR-061) and in the approval of a link | A counter from the vault: gives nothing that `ifUnchanged` lacks |

*Judgment*, high confidence for the bytes, medium for 256. What would change it: the cryptographer; a device key of another type.

## Tests for the card (T22c1)

1. The examples, both ways. 2. Each line of the reader, and each neighbouring pair, gives the earlier refusal. 3. 0, 1, 16 and 17 devices; 0, 256 and 257 revoked; equal, falling and doubled ids; an id in both lists; `kind` 0 and 4, two items of kind 2, two of kind 3, and only items of kinds 2 and 3 with no app. 4. A KeyBundle signed by the same AIK, and a list under another label: `Malformed`. A list signed by another key: `NotSigned`. 5. Decision 3: a device dropped, its key, `added` or `kind` changed, a revoked id dropped or back in `devices`, a lower version, the same bytes, the same version with other bytes. 6. A proptest: what the writer makes, the reader takes. 7. A fuzz target `device_list_decode`. 8. With 256 revoked ids the writer refuses one more, with an error of its own; with 255 it takes one and refuses two, and makes no list of a part.

## Text the spec gains

> **B5.7**, in place of "The device list is an Ed25519-signed `{version, devices, revoked}`.": "The device list is `{version, devices, revoked, install_id}`, signed by the account's AIK (B6.10). A revoked id never returns."

> **B6.2** gains `inkfoldmail/v1/sig/device-list`: the start of signed bytes.

> **B6.10** gains decisions 1, 2, 3 and 6 of SCR-069, with the table. **B5.1**: "`device_list_hash` is the SHA-256 of the signed part of the account's newest device list."

## What this does not decide

Who may add a device and how (SCR-070, SCR-071); the reset, after which the list starts again under a new AIK (O-12); the way out when 256 ids are revoked (decision 6); the hybrid signature of B6.5; how the edge gets and stores the list (SCR-004).

## The CTO's rulings (2026-12-29, *judgment*)

1. **The vault relays the list and does not verify it:** yes, for V1. A device is added by the authenticated call of a trusted device or with the words, so the signature protects against the vault and not for it. What it loses: a faulty client can store a list that other clients refuse. What would change it: an answer to O-37.

2. A remembered browser is a listed device of kind 3 and counts among the 16.
3. Only a revoke spends one of the 256. When they are full the vault still revokes; the signed list cannot record it, and the member is told so. The way out is owed (decision 6). Ended entries of kind 3 do not leave the list after a time.
4. If the ids of one revoke do not all fit among the 256, the list records none of them, and not as many as fit. The vault revokes all of them.

Not ruled one by one, and written here as recommended: the words that the member sees when the list is full; the numbers 256 and 16 under the label (*medium*); a fork as a warning to the member (*high*).

Amended on 2026-12-30, proposed; working reading of the CTO: of the numbers of the sentence above, 16 is ruled (SCR-071, decision 5, `scr/071-device-link-and-recovery.md:88`, "ruled") and is the ruled number of devices that SCR-091's ruling 10 asks for; 256 stays as recommended.

Nothing here waits for the CEO.

## Not checked

No Rust was built. The examples came from one script, whose SHA-256 is Python's; no second implementation checked them.

## Row for the decisions log (added on 2026-12-29)

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-069 accepted, for test keys only: the bytes of the device list. Label `inkfoldmail/v1/sig/device-list`, then version, 1 to 16 devices with a kind (app, web device or remembered browser), 0 to 256 revoked ids and `install_id`, signed by the AIK. A new list may drop nothing in silence and a revoked id never returns. `device_list_hash` is the SHA-256 of the signed part. A remembered browser and the web device are in the list; a session that forgets is not. Only a revoke spends one of the 256 ids; when they are full the vault still revokes and the list cannot record it. The vault relays the list and does not verify it | CTO, under the CEO's delegation | B5.7 gave no bytes, so nobody could sign a list or a KeyBundle | A list without `revoked`; verification in the vault before O-37 is answered | Not reviewed by a cryptographer. 256 is a judgment, and the way out for a full list is owed |
