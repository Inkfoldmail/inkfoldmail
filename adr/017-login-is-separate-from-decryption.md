# ADR-017: Login is separate from decryption

- Status: Proposed. It writes down the CEO's decisions of 2026-12-28 on R-06 and R-36. The text here has
  not been accepted. Needs the B6.9 cryptographer review.
- Resolves: findings R-06, R-36, R-16 (in part). Related: ADR-001, ADR-003, ADR-009, ADR-014.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RT-01, RC-01, RC-02, RC-05, RC-06,
  RC-11, RC-12, RC-13, RC-14, RC-17, RC-19, RC-20, RC-21, SG-01, SG-04, SG-06, SG-07, RS-02.
  After the fixes: FX-03, FX-14, FX-15, FX-16, FX-30, FX-34, FX-40, FX-42, FX-45, FX-46,
  FX-52, FX-55.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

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
   - *Recovery* needs the words only. The recovered device then sets a new password. The vault refuses
     recovery while it holds no acknowledgement from the edge younger than 36 hours (ADR-016), because
     recovery adds a device and may be followed by a reset, and the edge must record both.
   - *A forgotten password* is replaced only with the recovery secret. An administrator cannot reset it.
     For a member who has a device but has lost the words, nothing replaces it. The device keeps working,
     and no new device can be added. The remedy is a new account.
   - *A release* of an address (point 8) needs the password. The client asks for it before it signs, and
     the vault relays a release only on a connection that has completed a password login.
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
   says so (point 4). Every other device of the account shows a notice when a device is added through
   recovery or a reset is made.
4. **Recovery is proved during onboarding.** Enrolment is not complete until the member has entered the
   words again and the app has used them to unwrap the ARK.

   *The onboarding text.* The app then says, in plain words:
   - losing every device and the words means losing the mailbox for good;
   - words lost while devices remain cannot be replaced, and the remedy is a new account (point 3);
   - a member who has a device but neither the words nor the password can keep using that device, and can
     add no other. The remedy is a new account (point 2);
   - revoking a device as stolen asks for the words. Without them the revocation depends on the vault
     being honest, and the sure remedy is a new account (point 6);
   - after new words are made, for a stolen device or after the install is founded again, every other
     device of the account must be linked again (point 6);
   - someone who has a member's unlocked device and also an owner key can give that member's address away,
     and making new words does not bring it back. That is why the app asks for the password before it
     hands over an address (point 8);
   - an address whose first holder can no longer sign can be given to another account to receive mail,
     and can never send again in V1. An address meant to pass from one person to another is handed over
     with a release while the one who can sign it still can (point 8).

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
   - *What a revocation alone does.* It holds against a device that is lost, locked or honest. It holds
     against any device while the vault is honest. A device whose keys were copied, working with a
     compromised vault, can sign a device list that lists itself or a new device as active, and the edge
     accepts it. It can also sign a rotation. Only a reset ends that.
   - *Revoking a device as stolen* therefore asks for the recovery words, and the client makes a reset
     in the same step. If the edge is out of reach, the vault's stop applies at once and the reset
     waits. The client shows it as pending, and keeps what it needs to sign it again over a newer link.
     A member who has no words is told that the revocation then depends on the vault being honest, and
     that the sure remedy is a new account.
   - *A reset is complete* when the edge has acknowledged it. After any reset, every other device of the
     account is linked again from the device that made the reset, because the device list starts again
     under the new AIK. That is a cost, and the onboarding text says so.
   - *After the install is founded again* (ADR-014 point 7) the wrap of the ARK still holds the old
     root, and a vault can always serve an old wrap. So the re-anchor is followed by a reset: the client
     asks for the words and makes new ones, and the member destroys the old sheet. The other devices are
     linked again, as after any reset. At the re-anchor the client also shows which addresses the
     account holds in the new install, and which it held before and no longer holds. A member without
     the words has no working recovery afterwards, is told so, and must not use an old sheet if it turns
     up.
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
     - It travels to the edge as a device stop does: in its own frame at once, and in every snapshot. It
       ends only by an explicit lift. A snapshot that omits it does not lift it.
     - Submissions of the account still queued on the edge are held, neither sent nor failed, and go out
       when the suspension is lifted. If the outbound queue's ordinary time limit runs out first, they
       fail as any queued message does.
     - It is not signed. The vault's word sets one and lifts one.
   - *Revoking a device* on the server is never undone by the server. The device returns only through a
     device link or recovery. The member's devices show it as revoked by the server (ADR-003 point 4).
     Point 6 says what this does not do against a device whose keys were copied, and when the member's own
     revocation of a stolen device is complete.
   - *Reassigning* takes an owner key. A delegation cannot cover it. For every address the edge keeps
     `send_holder`, the account that holds the say over sending from it. It is the first account the
     address was given to, whether or not that account may send, and it passes on only with a release. The
     edge accepts `may_send` true for an account only if that account is `send_holder`, or the grant
     carries a release from the `send_holder`. Any other grant that moves an address carries `may_send`
     false, and the address stays receive-only in its new account (ADR-013).
   - *A release* is signed by the AIK of the `send_holder`, under `inkfoldmail/v1/sig/send-release`. So a
     member who has lost the words but still has a device can hand an address to a new account of their
     own. The client asks for the password before it signs a release, and the vault relays one only on a
     connection that has completed a password login. The member's other devices warn at once (ADR-001
     point 4).
     The residual: every device holds the AIK, so an unlocked device in the wrong hands, together with an
     owner key, can release and move that member's address, and a later reset does not undo it.
   - *When the `send_holder` can no longer sign,* because every device and the recovery words are lost, or
     because the member has left and will not sign, the address can still be given to another account to
     receive mail. It can never send again in V1.
   - *Sending as another member* means sending from an address whose holder is another account, or whose
     `send_holder` is another account.
   - *After a restore,* the vault serves no account to any device until the restriction is lifted. It
     takes the device lists and stops the edge holds before it admits any device, so a device revoked
     after the backup stays out (ADR-007 point 8). The edge sends back the suspensions it holds too. Until
     the lift, an account stays suspended if either side holds it suspended, and the owner's tool shows
     the difference.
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
  which demonstration 3 forbids. Relaxing the rule later removes a check and no field.
- **A release that takes effect after a delay unless the earlier holder objects.** Rejected for V1 (CTO
  decision H42). It would cover the member who lost everything, but it would let an owner key send as a
  member who is away for the length of the delay. Revisit before primary mail, or before the first
  install that is not one household.
- **A signing key for each device, certified by a key that no device holds.** Rejected for V1 (CTO
  decision H43). It would let one device be cut off without the words, but it changes the identity design
  while it is being frozen. Revisit after V1.
- **A suspension also refuses the account's mail.** Rejected (CTO decision H33). A suspension can be
  undone, and bounced mail cannot. Suspension would also become a way to disturb or divert a member's
  incoming mail.
- **A device signs a replacement for lost recovery words.** Rejected (CTO decision H34). A stolen device
  could then take the reset key.
- **An administrator resets a forgotten password.** Rejected (CTO decision H36).
- **A web client in V1.** Rejected (CTO decision H40). The pilot uses the command-line client.

## Consequences

- **Losing both is final.** A member who loses every device and the recovery words cannot be recovered
  by anyone. The owner can only create a new account and move the address to it. The address can receive
  there and can never send again in V1, because the lost account's AIK cannot sign the release that point
  8 asks for (CTO decision H42). The onboarding text and the operator guide say so. They also say to hand
  over an address with a release while the one who can sign it still can.
- **Recovery needs the edge.** A member cannot recover while the edge has been out of reach for 36 hours
  (point 2).
- **A stolen device whose keys were copied is cut off only by a reset,** and a reset needs the words (point
  6, CTO decision H43). After it, every other device of the account is linked again.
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
  The revoked-device case is run three ways: an honest vault refuses the revoked device; the edge refuses
  a submission from a stopped device that a vault relays; and after a reset the edge refuses a device list
  and a submission signed under the old AIK, even when the vault relays them.
- Tests for keys and login: the vault holds exactly one wrap of an account's ARK, the one under the
  recovery secret (points 1 and 7); no organisation recovery key, table or setting exists (point 7); a
  password alone opens no mail and adds no device; a device link without a password login is refused; an
  administrator's attempt to reset a password is refused.
- Tests for recovery: an enrolment that skips the re-entry leaves no account on the vault and no pin on
  the edge; a wrong word is refused; a recovering app pins the roster and the identity key from the wrap
  and refuses a vault that shows others; the account's other devices show a notice after a recovery and
  after a reset; a reset signed by an owner key, an administrator, the current AIK or the vault is
  refused, and so is a replayed one; after a reset the old AIK's bundles and device lists are refused;
  revoking a device as stolen asks for the words and makes a reset, and without words shows the warning;
  with the edge out of reach, that device is stopped on the vault at once and the reset shows as pending
  until the edge acknowledges it; after a reset the account's other devices have no access until they
  are linked again; recovery is refused when the vault's last acknowledgement from the edge is older
  than 36 hours; after a re-anchor and its reset, a recovering app pins the new root.
- Tests for a device link: a vault that swaps the hand-over key or the device key obtains no key and no
  device.
- Tests for point 8: a suspended account has no session and no submission, and mail for it is still
  accepted and stored; lifting the suspension restores the same state; a snapshot that omits a
  suspension does not lift it; queued submissions of a suspended account are held, and go out after the
  lift; after a restore an account that only one side holds suspended stays suspended until the
  restriction is lifted; a device revoked by the server comes back only through a link or recovery; a
  reassignment signed under a delegation is refused; a moved address with `may_send` true and no release
  from its `send_holder` is refused, also in a second owner-signed grant, and also when that
  `send_holder` only ever received on the address; a release on a connection without a password login is
  not relayed; after a restore from a backup older than a revocation, the revoked device gets no
  session.

## Revisit trigger

The cryptographer's review; pilot evidence on how often members lose both; a decision on passkeys;
primary mail, or the first install that is not one household (H42); the end of V1, for a signing key for
each device (H43).
