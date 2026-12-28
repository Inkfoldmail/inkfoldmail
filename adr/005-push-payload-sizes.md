# ADR-005: Push payload sizes

- Status: Proposed, deferred from V1 (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-5, and confirms merge decision M-6. Related: ADR-010.
- Date: 2026-12-28. Amended the same day after the independent review (R-38).

## V1 (CEO decision, 2026-12-28)

This record is **deferred from V1**. The CEO deferred push previews. In V1 a push is a wake-up with no
content: nothing is sealed for a notification, the relay field `ct` is empty, and the device shows "New
message" and fetches. One rule from this record stays in V1 and moves to ADR-017: at most 16 devices per
account. The text below is kept for a later version. See ADR-020.

## Context

The review gave two numbers: a 1,536-byte sealed preview and a 3,072-byte relay field. B5.8 reads the
relay field `ct` as 3,072 characters of base64url text, which decode to 2,304 bytes: the preview followed
by 768 reserved bytes. E-5 asks for that reading to be confirmed.

Checked on 2026-12-28 (`spec/facts.md`, X2): Apple limits a regular remote notification payload to
4,096 bytes.

Two things in the spec do not yet add up:

- The preview plaintext is `{from_name, subject ≤ 80}`. It does not say 80 of what, and `from_name` has
  no limit. Under the default HPKE suite the room is small. The X-Wing encapsulation is 1,120 bytes and
  the AEAD tag is 16, so a 1,536-byte preview leaves about 398 bytes of plaintext. (The X-Wing size comes
  from the draft; re-check it against the pinned revision.)
- Nothing limits the number of devices per account, so the number of previews in one sealed record is
  unbounded.

## Decision

1. **Confirm M-6.** `ct` is exactly 3,072 base64url characters with no padding characters, decoding to
   exactly 2,304 bytes: `preview (1,536) ‖ aux (768)`. Wrapped in the relay's JSON, the APNs payload is
   about 3,150 bytes, under the 4,096-byte limit. Web Push carries the same 2,304 bytes inside its
   RFC 8291 record.
2. **Preview layout,** exactly 1,536 bytes: `suite u16 ‖ enc ‖ aead_ciphertext`. The plaintext is padded
   with zero bytes before sealing so that the total is always 1,536 for either HPKE suite.
3. **Preview plaintext** (postcard), with limits in bytes, not characters:
   `{v: u8, delivery_id: [u8; 16], received_hour: u32, seal_epoch: u32, from_name ≤ 64 bytes, subject ≤ 200 bytes, sig: [u8; 64]}`.
   Strings are UTF-8 and are cut at a character boundary. `sig` is the signature defined in ADR-010, and
   `seal_epoch` tells the device which edge seal key to check it against. At most 358 bytes encoded, so
   it fits the 398 bytes.
4. **`aux` is reserved** and is 768 zero bytes in v1. The client matches a notification to its message by
   `delivery_id`, which is also in the stored routing record, so no locator is needed.
5. **At most 16 devices per account.** A sealed record therefore carries at most 16 previews (24,832
   bytes). `Device/set` refuses a seventeenth with `invalidArguments`, and the KeyBundle decoder rejects
   a longer `push_pubs`.
6. **Schema tests** (INV-14): the relay rejects any `ct` that is not exactly 3,072 characters of the
   base64url alphabet; the preview decoder rejects any length other than 1,536.

## Alternatives

- **Raw 3,072 bytes in the relay field.** Encoded for JSON this is 4,096 characters before the wrapper,
  which exceeds the APNs limit. Rejected, as the merge author found.
- **A larger preview.** There is no room: 4,096 bytes minus the wrapper leaves about 3,000 bytes of
  ciphertext after encoding.
- **A subject limit in characters.** Eighty characters can be 320 bytes of UTF-8, which does not fit
  beside the signature. Bytes make the bound testable.

## Consequences

- A subject is cut at about 200 Latin letters or about 66 CJK characters in a notification. The full
  subject is in the envelope.
- The 16-device limit is new. The tested envelope of 750 devices for 250 accounts averages 3 per account.
- `inkfold-envelope` owns the preview encoder and decoder; vectors go in `vectors/` at M0.

## Revisit trigger

A change in the APNs payload limit; a post-quantum KEM with a smaller encapsulation; a need for more
than 16 devices per account.
