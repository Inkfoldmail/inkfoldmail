# ADR-017: Login is separate from decryption

- Status: Proposed. It writes down the CEO's decisions of 2026-12-28 on R-06 and R-36. The text here has
  not been accepted. Needs the B6.9 cryptographer review.
- Resolves: findings R-06, R-36, R-16 (in part). Related: ADR-001, ADR-003, ADR-009, ADR-014.
- Date: 2026-12-28

## Context

In the spec a member's password does two jobs. It logs them in, and its OPAQUE export key unwraps the
account root key (ARK). The independent review showed that whoever has root on the vault's host can then
guess passwords offline and unwrap the keys of any member whose password is weak, although the spec says
stored mail is safe from that party (R-06). The spec also offers an organisation recovery key that lets
owners unwrap a member's keys (B5.10), whose safeguards members cannot check (R-36).

The CEO decided: a password alone cannot unlock historical mail or enrol a trusted device; that takes an
existing trusted device or the member's independently held recovery secret; recovery is verified during
onboarding; organisation recovery is out of V1; an administrator may suspend an account and nothing more.

## Decision

1. **The account key exists in two places only:** in the key store of each trusted device, and wrapped
   under the member's recovery secret. V1 has no password wrap, no organisation wrap and no wrap held by
   an owner or an admin.
2. **The password logs in, and that is all.** OPAQUE proves the password to the vault and starts a
   session. Its export key is not used for anything. A session still needs a registered device key
   (INV-4), so a password alone opens nothing: no key, no mail and no enrolment.
3. **The recovery secret.** The member's first device generates 24 words and shows them once. No server
   and no device stores them. Three things are derived from them, each under its own label:
   - a key that wraps the ARK; the wrapped ARK is stored on the vault;
   - a recovery identity, which lets a fresh app reach the vault's recovery endpoints (ADR-009);
   - a recovery signing key, whose public half is written into the account's pin chain at enrolment
     (ADR-001). It is the only key that can replace an account's keys after a theft (point 6).
4. **Recovery is proved during onboarding.** Enrolment is not complete until the member has entered the
   words again and the app has used them to unwrap the ARK. The app then says, in plain words, that
   losing every device and the words means losing the mailbox for good.
5. **A second device** gets the ARK from a device the member already trusts, sealed to a key the new
   device made for that hand-over. The vault relays ciphertext it cannot open (ADR-009).
6. **A stolen or lost device.** Every device holds the ARK and so the signing key (AIK). A thief can
   therefore sign whatever the member can sign with it. Replacing the account's keys is signed by the
   recovery signing key, which no device stores. The steps for replacing the keys and re-wrapping stored
   mail keys belong in `spec/crypto.md`.
7. **No organisation recovery in V1.** No organisation recovery key is created, no member key is wrapped
   to an owner or admin, and the related table, label and policy setting are left out of the V1
   contracts.
8. **What an admin or an owner may do to an account:** suspend it; revoke its devices, which only denies
   access (ADR-003); and, for an owner, reassign its addresses to another account, which affects new mail
   only and is visible to the member (ADR-013). They cannot read its mail, unwrap a key, add a device,
   reset its keys or send as its member.
9. **At most 16 devices per account** (carried over from ADR-005, which is deferred).

## Alternatives

- **Keep the password wrap, with a strength rule and a costlier KDF.** The architect's recommendation in
  step 0. Overruled: a password alone must not unlock mail.
- **A passkey as a third way to unwrap** (the spec's passkey-PRF wrap). Not named by the CEO's decision,
  which lists a trusted device and the recovery secret. Left out of V1 as the architect's reading; fact
  D6 about it is still open in any case. The CEO may add it back.
- **Organisation recovery, off by default, with each member's consent.** The architect's recommendation
  in step 0. Overruled: out of V1.

## Consequences

- **Losing both is final.** A member who loses every device and the recovery words cannot be recovered
  by anyone. The owner can only create a new account and move the address to it.
- **A browser is a device.** The web client needs a device key and gets the ARK from a trusted device
  each time its storage is cleared.
- **R-06 is closed:** nothing on the vault unwraps under a password, so guessing passwords yields only a
  login that still needs a device key. INV-12 loses its organisation-recovery clause.
- The spec text changes through `scr/001` (INV-3, INV-4, INV-12), `scr/007` (B5.7, B6.1) and `scr/009`
  (B5.10).
- Demonstration 3 of the CEO's five covers point 8: an administrator cannot authorise a submission as
  another member.

## Revisit trigger

The cryptographer's review; pilot evidence on how often members lose both; a decision on passkeys.
