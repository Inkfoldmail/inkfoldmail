# SCR-012: The MIME guard does not open a transfer-encoded message

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer (Opus 5.6), on the CTO's ruling for card T09
- Spec sections changed: B5.1
- Protected parts touched: none (the SMTP rules of B0.9 stay as they are; this adds a rule where B5.1 is
  silent)
- Human review needed: CEO only
- Sources: card T09; the CTO's ruling of 2026-12-28; B9 (limits before parsing); measurements in
  `plan/status/T09.md`

## Summary
B5.1 limits MIME depth and parts, and does not say whether a `message/rfc822` part that is base64 or
quoted-printable encoded must be decoded to count what is inside it. This request records the reading
that T09 built: it is not decoded, it counts as one part, and it is reported as a message that nobody
has checked.

## Changes

### Change 1: B5.1, limits
- **Now**: "- MIME depth 10; 500 parts; 50 MB per message;"
- **Proposed**: "- MIME depth 10; 500 parts; 50 MB per message. A `message/rfc822` or `message/global`
  part that is base64 or quoted-printable encoded is not decoded: it counts as one part, and the guard
  reports it as an encoded message it did not open. Code that decodes such a part MUST pass the decoded
  bytes through the guard before parsing them;"
- **Why**:
  - Decoding costs a new buffer for each level before our limits apply, which is the "limits applied
    late" lesson of B9. With `mail-parser` 1.1.2, a 50 MB message with three encoded levels took 213 MB
    at its peak, against 56 MB when it stayed closed (*measured*).
  - RFC 2046 section 5.2.1 permits only 7bit, 8bit and binary for the body of a `message/rfc822` part,
    so nothing conformant is lost for that type. The CTO quoted this from memory: **to be re-checked**
    against the RFC. `message/global` has its own rules (RFC 6532) and is to be checked with it.
  - Refusing the whole message would bounce mail from senders that encode such parts anyway
    (*judgment*, not measured).
- **Invariants and tests**: INV-5. `an_encoded_message_is_not_opened_and_says_so` and
  `an_encoded_message_in_a_digest_needs_no_content_type` in `crates/inkfold-mime-guard`.

## What this does not change
The numbers of B5.1. A part in an encoding that `mail-parser` does not know, such as `x-uuencode`, is
read as it stands, which is what every other user of that library sees. A nested message that is not encoded is opened, and its parts and depth count.

## Effects elsewhere
- SCR-003 rewrites B5.1. If both are accepted, this sentence goes into its text of the limits.
- The session card (T12) and the classifier get `Leaf::EncodedMessage` as a kind of its own and must
  decide what to do with it. The attachment names inside such a part are unknown to the edge.
- Any vault or client code that uses `mail-parser` opens up to three encoded levels by default. It has
  to turn that off (`max_encoded_nesting(0)`) or run the guard on the decoded bytes.

## Open questions
Whether the classifier should add to the score of a message that holds an encoded message.
Recommendation: decide it in the classifier's card, with real mail to measure on.
