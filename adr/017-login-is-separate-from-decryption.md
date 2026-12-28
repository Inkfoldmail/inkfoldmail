# ADR-017: Login is separate from decryption

- Status: Proposed. It writes down the CEO's decisions of 2026-12-28 on R-06 and R-36. The text here has
  not been accepted. Needs the B6.9 cryptographer review.
- Resolves: findings R-06, R-36, R-16 (in part). Related: ADR-001, ADR-003, ADR-009, ADR-014.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RT-01, RC-01, RC-02, RC-05, RC-06,
  RC-11, RC-12, RC-13, RC-14, RC-17, RC-19, RC-20, RC-21, SG-01, SG-04, SG-06, SG-07, RS-02.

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
   (INV-4), so a password alone opens nothing: no key, no mail and no enrolment. Its place in each flow:
   - *A device link* needs a password login before the call that adds the device (point 5).
   - *Recovery* needs the words only. The recovered device then sets a new password.
   - *A forgotten password* is replaced only with the recovery secret. An administrator cannot reset it.
   - *Passkeys* are out of V1, both to log in and to unlock mail.
3. **The recovery secret.** The member's first device generates 24 words and shows them once. No server
   and no device stores them. Three things are derived from them, each under its own label:
   - a key that wraps the ARK (`inkfoldmail/v1/recovery/wrap`); the wrapped ARK is stored on the vault;
   - a recovery identity, which lets a fresh app reach the vault's recovery endpoints (ADR-009). It has
     two labels, `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`;
   - a recovery signing key (`inkfoldmail/v1/recovery/reset`), whose public half, `recovery_pub`, is
     written into the account's pin chain at enrolment (ADR-001). It is the only key that can replace an
     account's keys after a theft (point 6). These records call it the *member recovery key*. It is a key
     of its own: it is not the key that signs recovery calls to the vault, and it is not the *owner
     recovery key* of ADR-014.

   *The trust anchor.* The wrap of the ARK also carries, inside the authenticated plaintext, the roster
   fingerprint and the install identity key that the first device pinned. A recovering app pins those. The
   recovery sheet also carries the account id and the host.

   *No replacement of lost words in V1.* A member's recovery secret is replaced only by a reset (point
   6), which needs the old words. A member who has lost the words while devices remain moves to a new
   account. So does one who believes the words were copied and cannot reset first. The onboarding text
   says so. Every other device of the account shows a notice when a device is added through recovery or a
   reset is made.
4. **Recovery is proved during onboarding.** Enrolment is not complete until the member has entered the
   words again and the app has used them to unwrap the ARK. The app then says, in plain words, that
   losing every device and the words means losing the mailbox for good, and that words lost while devices
   remain cannot be replaced (point 3).

   *Order and state.* The device sends the enrolment binding (ADR-001 point 3) only after the member has
   entered the words again and they have reproduced the wrap key, the recovery identity and
   `recovery_pub`. Until then nothing has left the device, the invite is unused, and a restart begins
   again with new words. The vault marks the account active only after one call signed with the signing
   key of the recovery identity (`inkfoldmail/v1/recovery/sig`).
5. **A second device** gets the ARK from a device the member already trusts, sealed to a key the new
   device made for that hand-over. The vault relays ciphertext it cannot open (ADR-009 point 8).
   - The new device signs its hand-over key and its device key with the link signing key. The trusted
     device verifies that signature against the link key it derived itself before it seals the ARK or
     signs the device list, and refuses otherwise.
   - The call that adds the device is refused unless the same connection has completed a password login.
   - In the same sealed message as the ARK, the trusted device hands over the roster chain it holds. The
     new device takes its roster from there, never from the install descriptor.
6. **A stolen or lost device.** Every device holds the ARK and so the signing key (AIK). A thief can
   therefore sign whatever the member can sign with it. Replacing the account's keys is signed by the
   recovery signing key, which no device stores. This is the reset of ADR-001 point 8, under the label
   `inkfoldmail/v1/sig/pin-reset`. It names a new AIK and a new `recovery_pub`, so the member gets new
   words with it. After a loss, recovery is followed by a reset while the words are in memory. After a
   reset the device list starts again under the new AIK, and the old AIK's bundles and device lists are
   refused. The steps for replacing the keys and re-wrapping stored mail keys belong in `spec/crypto.md`.
7. **No organisation recovery in V1.** No organisation recovery key is created, no member key is wrapped
   to an owner or admin, and the related table, label and policy setting are left out of the V1
   contracts.
8. **What an admin or an owner may do to an account:** suspend it; revoke its devices, which only denies
   access (ADR-003); and, for an owner, reassign its addresses to another account, which affects new mail
   only and is visible to the member (ADR-013). Neither an administrator nor an owner key alone can read
   its stored mail, unwrap a key, add a device, reset its keys, reset its password or send as its member.
   - *Suspending* blocks the account's sessions on the vault and its submissions on the edge. It does not
     change routing: mail for the account's addresses is still accepted, sealed to the member's keys and
     stored. To refuse mail for an address, the separate stop flag exists (ADR-013). Lifting a
     suspension restores the same state. The member's devices show it.
   - *Revoking a device* on the server is never undone by the server. The device returns only through a
     device link or recovery. The member's devices show it as revoked by the server (ADR-003 point 4).
   - *Reassigning* takes an owner key. A delegation cannot cover it. The grant carries `may_send` false,
     and the edge refuses it otherwise. The edge accepts `may_send` true on such an address only if the
     last holder's AIK also signed the grant. Without that signature the address stays receive-only in
     its new account (ADR-013 point 4).
   - *Sending as another member* means sending from an address whose holder is another account, or whose
     last holder was another account that has not signed a release.
   - *After a restore,* the vault serves no account to any device until the restriction is lifted. It
     takes the device lists and stops the edge holds before it admits any device, so a device revoked
     after the backup stays out (ADR-007 point 8).
   - *The residual.* An owner key together with control of the vault can list a seal key of its own, and
     with it forge receipts and read outgoing mail that a member's device seals to a false submission key
     (ADR-014 point 8). The threat model states this.
9. **At most 16 devices per account** (carried over from ADR-005, which is deferred).

## Alternatives

- **Keep the password wrap, with a strength rule and a costlier KDF.** The architect's recommendation in
  step 0. Overruled: a password alone must not unlock mail.
- **A passkey as a third way to unwrap** (the spec's passkey-PRF wrap). Not named by the CEO's decision,
  which lists a trusted device and the recovery secret. Left out of V1 as the architect's reading; fact
  D6 about it is still open in any case. The CEO may add it back. The CTO settled it on 2026-12-28:
  passkey login and passkey unlock are both out of V1 (CTO decision H18).
- **Organisation recovery, off by default, with each member's consent.** The architect's recommendation
  in step 0. Overruled: out of V1.
- **An owner key allows sending from a moved address.** Rejected (CTO decision H32). In the two-account
  pilot the administrator is the owner, so this would let the administrator send as the other member,
  which demonstration 3 forbids. It can be relaxed later without changing a format.
- **A suspension also refuses the account's mail.** Rejected (CTO decision H33). A suspension can be
  undone, and bounced mail cannot. Suspension would also become a way to disturb or divert a member's
  incoming mail.
- **A device signs a replacement for lost recovery words.** Rejected (CTO decision H34). A stolen device
  could then take the reset key.
- **An administrator resets a forgotten password.** Rejected (CTO decision H36).
- **A web client in V1.** Rejected (CTO decision H40). The pilot uses the command-line client.

## Consequences

- **Losing both is final.** A member who loses every device and the recovery words cannot be recovered
  by anyone. The owner can only create a new account and move the address to it. The address is then
  receive-only there, because the lost account's AIK cannot sign the release that point 8 asks for.
- **The web client is not in V1** (ADR-020). The pilot uses the command-line client. A browser would be a
  device: it would need a device key and get the ARK from a trusted device each time its storage is
  cleared, and whoever serves its code could take the ARK at that moment. A later version must settle
  that first.
- **R-06 is closed:** nothing on the vault unwraps under a password, so guessing passwords yields only a
  login that still needs a device key. INV-12 loses its organisation-recovery clause.
- **Open: what unlocks `ServerSetup`.** Spec B5.7 seals the login service's secret under a key "unlocked
  by the owner key or a TPM". The owner key is no longer on the vault (ADR-014), and what unlocks this
  secret instead is not decided. With login separate from decryption, a stolen copy lets an attacker
  guess passwords offline, which yields logins and no mail keys. Owner: `scr/007`.
- The spec text changes through `scr/001` (INV-3, INV-4, INV-12), `scr/007` (B5.7, B6.1) and `scr/009`
  (B5.10). Removing the password wrap, the passkey wrap and organisation recovery also changes the text
  below. `scr/001` and `scr/007` carry the full list.
  - FR-6 (passkey authentication) and FR-19 (the organisation recovery key);
  - B0.2, "Admin access to mail without a disclosed organisation recovery key";
  - B0.6, "four ways to unwrap the ARK";
  - B2.3, the row for the organisation recovery key, and the words "useless without a factor";
  - B5.4, where auto-hold requires "passkey re-authentication";
  - B5.5, the `org_recovery` table, and the rules in B11 and `CLAUDE.md` about reading it;
  - B5.7, `ServerSetup` "unlocked by the owner key", and "An admin can reset authentication factors";
  - B6.2, the labels `ark-wrap/opaque`, `ark-wrap/prf` and `ark-wrap/org`;
  - B6.7, the optional Shamir split;
  - B8, the rows for passkey unlock and the organisation recovery key;
  - task cards T22 and T36, work stream WS13, and H10 in B12.
- Demonstration 3 of the CEO's five covers point 8: an administrator cannot authorise a submission as
  another member. It is run with a receive-only alias, a catch-all, a revoked device, an administrator
  holding the widest delegation, and an owner key attempting to move an address and then send from it.
- Tests for keys and login: the vault holds exactly one wrap of an account's ARK, the one under the
  recovery secret (points 1 and 7); no organisation recovery key, table or setting exists (point 7); a
  password alone opens no mail and adds no device; a device link without a password login is refused; an
  administrator's attempt to reset a password is refused.
- Tests for recovery: an enrolment that skips the re-entry leaves no account on the vault and no pin on
  the edge; a wrong word is refused; a recovering app pins the roster and the identity key from the wrap
  and refuses a vault that shows others; the account's other devices show a notice after a recovery and
  after a reset; a reset signed by an owner key, an administrator, the current AIK or the vault is
  refused, and so is a replayed one; after a reset the old AIK's bundles and device lists are refused.
- Tests for a device link: a vault that swaps the hand-over key or the device key obtains no key and no
  device.
- Tests for point 8: a suspended account has no session and no submission, and mail for it is still
  accepted and stored; lifting the suspension restores the same state; a device revoked by the server
  comes back only through a link or recovery; a reassignment signed under a delegation is refused; a
  moved address with `may_send` true and no signature of its last holder is refused; after a restore from
  a backup older than a revocation, the revoked device gets no session.

## Revisit trigger

The cryptographer's review; pilot evidence on how often members lose both; a decision on passkeys.
