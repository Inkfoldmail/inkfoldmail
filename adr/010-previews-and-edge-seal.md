# ADR-010: Previews and the edge seal

- Status: Proposed, deferred from V1 (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-10. Related: ADR-001, ADR-005.
- Date: 2026-12-28. Amended the same day after the independent review (R-07, R-38).

## V1 (CEO decision, 2026-12-28)

This record is **deferred from V1**. The CEO deferred push previews, so V1 has no preview to sign. The
text below is kept for a later version. See ADR-020.

## Context

For each device, the edge seals a notification preview, the sender's name and the subject, to that
device's push key (B5.2 step 6). The edge seal signature covers the message but not the previews.

HPKE base mode does not authenticate the sender, and a device's push public key is in the KeyBundle,
which the vault holds. So anyone with vault access can build a preview that decrypts correctly and shows
any sender and subject on a member's lock screen. The relay cannot build one, but it can replay one it
has already carried. Inside the app, every message is checked against the edge seal. A notification is
not.

A forged notification cannot expose mail. It can impersonate a bank or a colleague on the lock screen,
which is a phishing channel the rest of the design denies to the vault.

A signature over the whole sealed record does not help here: the notification extension receives only
the 1,536-byte preview, not the record.

## Decision

1. **Sign each preview, inside its ciphertext.** Before sealing, the edge signs
   `label ‖ LP(device_id) ‖ LP(delivery_id) ‖ LP(received_hour) ‖ LP(from_name) ‖ LP(subject) ‖ seal_epoch`
   with the edge seal key, where the label is `inkfoldmail/v1/sig/push-preview` and `seal_epoch` is a
   big-endian u32. The 64-byte signature is the `sig` field of the preview plaintext in ADR-005, which
   also carries `seal_epoch` so that the device knows which key to use.
2. **The device id is signed,** so a preview sealed for one device cannot be re-sealed for another.
3. **The notification extension verifies** the signature against the edge seal key for that epoch, taken
   from the owner-signed configuration (ADR-001). If it verifies, the preview is shown. If not, or if the
   key is unknown, the extension shows the generic "New message" and nothing else.
4. **Replays.** The extension keeps the last 1,024 `delivery_id` values it has shown and drops a repeat.
   It also drops a preview whose `received_hour` is more than 48 hours old. The list must cover the
   window: at the tested 200 messages a day an account sees about 400 in 48 hours, so a list of 256
   would have let older previews be replayed.
5. **Signing budget.** `edge-keyd` allows `edge-smtpd` one preview signature per device per accepted
   message, on top of the record signature. With at most 16 devices per account (ADR-005), that is at
   most 17 signatures per recipient account. The limit in B2.4, twice the accepted-message rate, is
   restated in those terms.
6. **The record signature is unchanged.** Previews stay outside it, since each now carries its own.

## Alternatives

- **Leave previews unsigned** and say so in the threat model. Costs nothing. The vault keeps a channel to
  put arbitrary text on a lock screen.
- **Sign the ciphertext and carry the signature beside it,** in the 768 reserved bytes of the relay
  field. Equally sound, but it gives the relay a value that is stable per message, and it uses up the
  reserved space.
- **Authenticated HPKE.** Not defined for the post-quantum KEM in use.

## Consequences

- The plaintext budget of a preview drops by 64 bytes. ADR-005's limits already account for it.
- The edge does up to 16 more Ed25519 signatures per recipient. At the tested peak of 10 messages per
  second, with one local recipient each, this is at most 170 signatures per second. One message to 100
  local recipients with 16 devices each is a different case: 1,700 signatures and as many key
  encapsulations for a single message. Nothing caps that work today. Finding AF-02 asks for a per-message
  budget, and the cost of an encapsulation has not been measured.
- A vault can still withhold or delay a push. That is an availability matter and unchanged.
- Web Push to the web client carries the same signed preview.
- Vectors: a valid preview, one with a signature from the wrong epoch, one moved to another device, and
  a replay.

## Revisit trigger

A change to how clients learn the edge seal key; a decision to show richer notifications.
