# SCR-019: which expiry decides whether mail may be sealed to an account

- Status: Draft; open; to be settled with the KeyBundle contract before the first sealing caller's card is
  released
- Date: 2026-12-28
- Author: backend engineer (Opus 5.6), card T06, on the CTO's ruling S2 on pull request 10
- Spec sections changed: B5.2 (last line). Option 1 also B6.4
- Protected parts touched: INV-6 (B1.2) and, in B0.9, "the sealing format (B5.2)" and, with option 1,
  "the cryptographic design in B6.1–B6.8". The request says what "expired" means in them. No sealed byte
  changes with either option
- Human review needed: CEO and B6.9 cryptographer
- Sources: the independent review of pull request 10, finding S2; B5.1 (KeyBundle), B5.2, B6.4; INV-6;
  Appendix E, E-2; ADR-002 (Proposed)

## Summary
B5.2 says "A missing or expired key → `451 4.7.0` plus a vault alert", and INV-6 says an expired key never
yields plaintext storage. An account's key can carry two expiry times, and the spec does not say which one
is meant: the field `expires` of the KeyBundle, or the expiry inside the OpenPGP certificate that the
KeyBundle holds in `cert`. This request states the question. It proposes no answer.

**Blocked:** the first card that calls `seal_message`. Card T06 is not: its documentation says that the
crate does not check expiry and that the caller must.

## Evidence
- *Measured* by the review: `seal_message` seals to a subkey whose binding expired after one second.
- *Read*: `Certificate` in `inkfold-pgp` exposes no expiry, and that crate is the only door to OpenPGP
  (B4). As built, no caller can see an expiry in the certificate.
- *Read*: ADR-002 plans for `expires` only: 90 days, signed again by a client that is online, `451` when it
  has passed. It does not mention an expiry in the certificate.

## Options

1. **The KeyBundle's `expires` is the only expiry.** Devices set none in the certificate.
   - Cost: a rule for every client that makes keys (B6.4). A certificate that carries an expiry all the
     same is sealed to after it, and nobody is told, unless something checks for that. Other OpenPGP
     software that reads the certificate sees a key that never expires.
   - No change to `inkfold-pgp`. The caller compares `expires` with its clock.
2. **The certificate's expiry binds as well.** `seal_message` takes the time and refuses an expired
   certificate or subkey.
   - Cost: a new parameter and a new error in `inkfold-pgp`, and code and tests that read the expiry from
     the signatures. Two dates then have to be kept in step: signing the KeyBundle again (ADR-002) does not
     extend the certificate, so an account whose certificate expires first gets `451` although its
     KeyBundle is valid.
   - An expiry that a client did set is honoured.

With both, a refusal is `451 4.7.0`: the sender tries again, and mail is lost only if the key is not
renewed before the sender gives up.

## Changes

### Change 1: B5.2, last line
- **Now**: "A missing or expired key → `451 4.7.0` plus a vault alert."
- **Proposed**: none yet. The text follows from the option that is chosen; with option 1, B6.4 also gets
  the rule that a certificate carries no expiry.
- **Why**: above.
- **Invariants and tests**: INV-6. Its fixture is an expired Directory; the chosen option needs one for an
  expired key, and with option 2 one where only the certificate has expired.

## What this does not change
The bytes that B5.2 describes, the algorithms of B6.4, INV-16, and the lifetime of a KeyBundle (E-2).

## Effects elsewhere
- ADR-002, and the KeyBundle contract with its card (T33).
- The documentation of `seal_message`, which names this request.

## Open questions
- Which option. Nothing is recommended here: the CTO's ruling leaves it to the KeyBundle contract.
