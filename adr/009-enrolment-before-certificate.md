# ADR-009: Enrolment before a certificate exists

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-9. Related: ADR-001, finding AF-18 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-09, R-35). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RC-02, RC-06, RC-11, RC-12, RC-13, RC-16, RC-21, SG-04, RS-02. Then for what was found while fixing: FX-14, FX-29, FX-30, FX-40, FX-45, FX-46.

> **Not sound yet (2026-12-28).** An independent review after the fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

## Context

In public mode the vault demands a device client certificate before it reads any HTTP byte (B5.11). That
is the mode's main defence: the only thing an Internet attacker can reach is the TLS handshake. But a
device gets its certificate during enrolment, so a new device cannot connect in order to enrol.

Also unspecified: which process serves `/.well-known/inkfoldmail/enrol` and the install descriptor, in
each access mode.

The merge author proposed a second name, spliced to a `vault-auth` listener that accepts
invite-authenticated requests. That works, but it puts an HTTP parser in front of the Internet with no
authentication before it, which is exactly what public mode was designed to avoid.

The first draft of this record covered only a new account's first device. The independent review pointed
out that a member adding a second device, or one who has lost every device and holds the recovery words,
has neither a certificate nor an invite, and so could not reach the vault at all in public mode.

The CEO then decided that a password alone can never enrol a device, and that an administrator has no
authority to enrol a device for a member. So a new device is admitted in two ways only: by a device the
member already trusts, or by the member's own recovery secret.

## Decision

1. **The invite is a one-time client identity.** Besides the signing key of ADR-001, the inviter's
   client derives a P-256 key pair from the invite secret (HKDF label `inkfoldmail/v1/invite/tls`) and
   registers the hash of its public key with the invite. The new device derives the same key and
   presents a self-signed certificate for it.

   An invite creates an account. The one exception is the *re-anchor invite*, used when the install is
   founded again (ADR-014 point 7). It names an existing account. The client signs a new binding with
   its existing `aik_pub` and `recovery_pub`, so the re-anchor itself keeps every key, and it tells the
   member that the install's root is changing (ADR-001 point 3).

   The re-anchor is followed by a reset (ADR-001 point 8), because the wrap under the recovery secret
   still holds the old root (point 9) and a vault can always serve an old wrap. The client asks for the
   recovery words and makes new ones, and the member destroys the old sheet. A member without the words
   has no working recovery afterwards, is told so, and must not use an old sheet if it turns up. As after
   any reset, the member's other devices are then linked again (point 9).
2. **One listener, four accepted identities.** The vault's client-certificate verifier accepts:
   - a device certificate issued by the device CA and not revoked;
   - a certificate whose public-key hash belongs to an invite that is unused and unexpired;
   - a certificate whose public-key hash belongs to a device link that is unused and unexpired
     (point 8); or
   - a certificate whose public-key hash is the recovery identity of an account (point 9).

   A connection of the second kind may reach only the enrolment endpoints, one of the third kind only
   the link endpoints, and one of the fourth kind only the recovery endpoints. Everything else answers
   `forbidden`. No HTTP byte is read before mutual TLS in any
   case, so INV-13 and the public-mode promise hold on these paths too. No second name is needed, and
   `edge-gate` does not change.

   A vault restored from a backup is restricted until an owner lifts the restriction (ADR-007 point 8).
   Until then it accepts no enrolment, no device link and no recovery, and it serves no account to any
   device, because its own list of revoked devices may be out of date. Owner devices may reach the
   reconciliation calls only. The vault takes the device lists and stops the edge holds before it admits
   any device.

   *When the edge is out of reach.* While the vault holds no edge acknowledgement younger than 36
   hours, it refuses enrolment, device links and recovery (ADR-016 point 10). Recovery is included
   because it adds a device and may be followed by a reset, and the edge must record both. The cost: a
   member cannot recover while the edge has been out of reach for 36 hours. All three need the edge's
   *authority for the install*. They do not need a KeyBundle that already exists, which a new account
   does not have.
3. **Enrolment, link and recovery calls** are also signed with the signing key of the invite, the link
   or the recovery identity (point 9), in the same shape as a DPoP proof. These are defined exceptions
   to INV-4, which otherwise requires a registered device key. The call that activates a new account is
   signed with the recovery identity key, `inkfoldmail/v1/recovery/sig` (point 4).
4. **When an invite or a link is used** its identity is removed from the verifier. Later handshakes
   with it fail. An invite is still unused while the member is confirming the recovery words. The
   device sends the enrolment binding only after the words have been entered again and have reproduced
   the keys derived from them. Until then nothing the device generated has left it, and a restart
   begins again with new words. The vault marks the account active only after one call signed with the
   recovery identity key (ADR-017 point 4).
5. **Who serves what:**
   - *The secret never travels in an `https` URL.* It is carried only by the `inkfoldmail://` link and
     its QR code, which load no page. A page served by the vault or the edge could read a secret from
     its own URL, and the header that forbids scripts is set by that same server.
   - *The web address* `https://<host>/.well-known/inkfoldmail/enrol` is a plain page that says "install
     the app, then scan the code", with the app-association files. It receives no secret. In public mode
     `edge-public` serves it; in tailnet mode `vault-core` serves it on the tailnet listener.
   - *The install descriptor and the enrolment endpoints.* `vault-core` accepts the connection and
     passes the calls to `vault-auth` over their Unix socket. The descriptor is signed by the install
     identity key, under the label `inkfoldmail/v1/sig/install-descriptor`, and names the owner roster
     fingerprint (ADR-001, ADR-014). That fingerprint is information only. No client pins a roster from
     it.
   - *Tailnet mode* has no client certificates. The enrolment, link and recovery endpoints are reachable
     only on the tailnet and are authenticated by the signature of point 3.
6. **Limits.** At most 64 unused invites at once and 4 unused links per account; at most 10 handshakes
   per invite or link per hour, and 5 per recovery identity per hour; the `edge-gate` limits of B5.11
   apply unchanged.
7. **An expired device certificate.** A device offline for more than 90 days holds an expired
   certificate. The verifier accepts a certificate that expired less than 180 days ago, and is not
   revoked, for `Device/renewCert` only. Beyond that the device is added again through a device link or
   recovery. A restricted vault (point 2) renews no certificate.
8. **A device link: a new device, admitted by one the member already trusts.** A link is a one-time
   identity like an invite, derived from a link secret (HKDF labels `inkfoldmail/v1/link/tls` and
   `inkfoldmail/v1/link/sig`), carried by QR code or `inkfoldmail://` link, and valid for 15 minutes.
   The trusted device creates it with an ordinary signed call. The link identity may reach two things
   only: login, and the call that adds the new device. The add call is refused unless the same
   connection has completed a password login. The trusted device hands the account key to the new device
   sealed to a key the new device made for this link; the vault relays ciphertext it cannot open
   (ADR-017 point 5). The trusted device signs the new device list.

   The new device signs its hand-over key and its device key with the link signing key. The trusted
   device verifies that signature against the link key it derived itself before it seals the account key
   or signs the device list, and refuses otherwise. That signature has the label
   `inkfoldmail/v1/sig/link-handover`. So the vault cannot put a key of its own in place of either one.
   In the same sealed message as the account key, the trusted device hands over the roster chain it
   holds. The new device pins that roster, and never one the vault names.
9. **Recovery: a new device, admitted by the member's recovery secret.** A member with no device types
   their recovery words into a fresh app, with the account id and the host, which the recovery sheet
   also carries. The app derives the account's recovery identity from the words (HKDF labels
   `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`). Its public halves were registered
   when the account was created, after the member had entered the words again and they had reproduced it
   (ADR-017 point 4). With it the app may reach the recovery endpoints only: fetch the account key
   wrapped under the recovery secret, and add the new device. No admin, no owner and no password can
   stand in for the recovery secret.

   The recovery identity is not the member recovery key, whose public half `recovery_pub` is in the pin
   chain. The recovery identity key signs calls to the vault: recovery calls, and the call that
   activates the account (point 4). The member recovery key has its own label,
   `inkfoldmail/v1/recovery/reset`, and signs pin resets and nothing else (ADR-001 point 8). The key
   that wraps the account key has the label `inkfoldmail/v1/recovery/wrap`.

   *The trust anchor.* The wrap of the account key also carries, inside the authenticated plaintext, the
   roster fingerprint and the install identity key that the account's first device pinned. The
   recovering app pins those, and never a roster the vault names.

   *The password.* Recovery needs the words only. The recovered device then sets a new password. A
   forgotten password is replaced only with the recovery secret, and an administrator cannot reset it
   (decision H36).

   Neither path by itself changes a pin: the account's keys are the same, so the edge sees at most a new
   device list under the same AIK. After a loss, recovery is followed by the reset of ADR-001 point 8
   while the words are in memory, and that reset does replace the account's keys and its pin. Every
   other device of the account shows a notice when a device is added through recovery or a reset is
   made.

   A reset is complete when the edge has acknowledged it. Until then the client shows it as pending
   (ADR-003 point 4). After any reset the device list starts again under the new AIK, so every other
   device of the account is linked again, by a device link (point 8), from the device that made the
   reset. The onboarding text states that cost.

## Alternatives

- **A separate enrolment name and listener** (the merge author's proposal). Simpler to build, but HTTP
  is reachable before authentication.
- **Enrol only over the tailnet,** even for public-mode installs. No new surface at all, but every new
  member would need the tailnet once, which defeats the purpose of public mode for an organisation.
- **Carry the private key in the link** instead of deriving it. Equivalent security and a longer link.
- **A new invite for every new device** (this record's first draft, for expired devices). An invite
  creates an account and makes a first pin, so it cannot serve an account that exists. The re-anchor
  invite of point 1 is not a way round this: it belongs to a new install, whose edge holds no pin yet.
- **A recovery link created by an admin** (this record's second draft). It let an admin open the door
  for a new device. Excluded by the CEO: an administrator has no authority to enrol a device for a
  member.
- **An administrator resets a forgotten password.** Rejected (decision H36): only the recovery secret
  replaces it.
- **An `https` link with the secret in its fragment,** behind a script-free page. Works before the app
  is installed, but trusts the server not to serve a script.

## Consequences

- The threat model entry for A11 changes: the surface before authentication is the TLS handshake for
  devices, invitees, linked devices and recovering members, and nothing else. The open "enrolment path"
  residual is closed.
- The recovery identity is a long-lived key that the verifier accepts for as long as the account exists,
  or until a reset replaces the recovery secret (ADR-001 point 8).
  It is derived from 24 random words, so it cannot be guessed, and it reaches the recovery endpoints
  only. Whoever holds the words holds the mailbox; that is what a recovery secret is.
- A member who has lost every device and the words has no way in (ADR-017).
- The iOS client must present a derived P-256 identity. T41, the client-identity spike, gains this case.
- The invite grammar and the device-certificate profile, both frozen at M0, carry the derivations and
  the four verifier cases. A test covers each: an unknown key fails the handshake; a used invite or
  link fails; an invite identity cannot call a mail method; a link or recovery identity cannot call
  anything but its own endpoints; an admin cannot create a link or a recovery identity for a member; a
  password with no trusted device and no recovery words enrols nothing.
- Tests for the link: a vault that swaps the hand-over key or the device key obtains no key and no
  device; an add call on a connection with no completed password login is refused; the new device holds
  the roster chain of the trusted device, whatever the descriptor names.
- Tests for recovery: it works in tailnet mode and in public mode; a recovering app given a descriptor
  with another roster keeps the fingerprint from the wrap; recovery works with a forgotten password, and
  an admin cannot reset one; after a loss, recovery ends with a reset; a reset the edge has not
  acknowledged shows as pending; after it, another device of the account has no access until it is linked
  again.
- Tests for enrolment: one that skips the re-entry of the recovery words leaves no account on the
  vault, no pin on the edge and the invite unused, and a wrong word is refused; an account is not
  active before the call signed with the recovery identity key, and a call signed with the member
  recovery key does not activate it; a re-anchor invite keeps every key of the account and shows the
  member that the root is changing, and it is followed by a reset with new words; a member without the
  words is told that recovery no longer works.
- Tests for an edge out of reach: with no acknowledgement younger than 36 hours, an enrolment, a device
  link and a recovery are each refused; with a fresh one, a new account that has no KeyBundle yet can
  enrol.
- Tests for a restored vault: while it is restricted, an invite, a link, a recovery identity and
  `Device/renewCert` are all refused, and a device certificate opens no account.

## Revisit trigger

The T41 spike showing iOS cannot present a derived identity; a decision to gate the web client with
passkeys (B5.11).
