# ADR-009: Enrolment before a certificate exists

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-9. Related: ADR-001, finding AF-18 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-09, R-35). Revised the same day for the CEO's architecture decision.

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

1. **The invite is a one-time client identity.** Besides the signing key of ADR-001, the inviter's client
   derives a P-256 key pair from the invite secret (HKDF label `inkfoldmail/v1/invite/tls`) and registers
   the hash of its public key with the invite. The new device derives the same key and presents a
   self-signed certificate for it.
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
3. **Enrolment, link and recovery calls** are also signed with the invite, link or recovery signing key,
   in the same shape as a DPoP proof. These are defined exceptions to INV-4, which otherwise requires a registered device
   key.
4. **When an invite or a link is used** its identity is removed from the verifier. Later handshakes with
   it fail.
5. **Who serves what:**
   - *The secret never travels in an `https` URL.* It is carried only by the `inkfoldmail://` link and
     its QR code, which load no page. A page served by the vault or the edge could read a secret from
     its own URL, and the header that forbids scripts is set by that same server.
   - *The web address* `https://<host>/.well-known/inkfoldmail/enrol` is a plain page that says "install
     the app, then scan the code", with the app-association files. It receives no secret. In public mode
     `edge-public` serves it; in tailnet mode `vault-core` serves it on the tailnet listener.
   - *The install descriptor and the enrolment endpoints.* `vault-core` accepts the connection and
     passes the calls to `vault-auth` over their Unix socket. The descriptor is signed by the install
     identity key and names the owner roster fingerprint (ADR-001, ADR-014).
   - *Tailnet mode* has no client certificates. The enrolment and link endpoints are reachable only on
     the tailnet and are authenticated by the signature of point 3.
6. **Limits.** At most 64 unused invites at once and 4 unused links per account; at most 10 handshakes
   per invite or link per hour, and 5 per recovery identity per hour; the `edge-gate` limits of B5.11
   apply unchanged.
7. **An expired device certificate.** A device offline for more than 90 days holds an expired
   certificate. The verifier accepts a certificate that expired less than 180 days ago, and is not
   revoked, for `Device/renewCert` only. Beyond that the device is added again through a device link or
   recovery.
8. **A device link: a new device, admitted by one the member already trusts.** A link is a one-time
   identity like an invite, derived from a link secret (HKDF labels `inkfoldmail/v1/link/tls` and
   `inkfoldmail/v1/link/sig`), carried by QR code or `inkfoldmail://` link, and valid for 15 minutes. The
   trusted device creates it with an ordinary signed call. The link identity may reach two things only:
   login, and the call that adds the new device. The trusted device hands the account key to the new
   device sealed to a key the new device made for this link; the vault relays ciphertext it cannot open
   (ADR-017 point 5). The trusted device signs the new device list.
9. **Recovery: a new device, admitted by the member's recovery secret.** A member with no device types
   their recovery words into a fresh app. The app derives the account's recovery identity from them
   (HKDF labels `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`). Its public halves were
   registered when the account was created and proved during onboarding (ADR-017 point 4). With it the
   app may reach the recovery endpoints only: fetch the account key wrapped under the recovery secret,
   and add the new device. No admin, no owner and no password can stand in for the recovery secret.

   Neither path changes a pin: the account's keys are the same, so the edge sees at most a new device
   list under the same AIK.

## Alternatives

- **A separate enrolment name and listener** (the merge author's proposal). Simpler to build, but HTTP is
  reachable before authentication.
- **Enrol only over the tailnet,** even for public-mode installs. No new surface at all, but every new
  member would need the tailnet once, which defeats the purpose of public mode for an organisation.
- **Carry the private key in the link** instead of deriving it. Equivalent security and a longer link.
- **A new invite for every new device** (this record's first draft, for expired devices). An invite
  creates an account and makes a first pin, so it cannot serve an account that exists.
- **A recovery link created by an admin** (this record's second draft). It let an admin open the door for
  a new device. Excluded by the CEO: an administrator has no authority to enrol a device for a member.
- **An `https` link with the secret in its fragment,** behind a script-free page. Works before the app is
  installed, but trusts the server not to serve a script.

## Consequences

- The threat model entry for A11 changes: the surface before authentication is the TLS handshake for
  devices, invitees, linked devices and recovering members, and nothing else. The open "enrolment path"
  residual is closed.
- The recovery identity is a long-lived key that the verifier accepts for as long as the account exists.
  It is derived from 24 random words, so it cannot be guessed, and it reaches the recovery endpoints
  only. Whoever holds the words holds the mailbox; that is what a recovery secret is.
- A member who has lost every device and the words has no way in (ADR-017).
- The iOS client must present a derived P-256 identity. T41, the client-identity spike, gains this case.
- The invite grammar and the device-certificate profile, both frozen at M0, carry the derivations and
  the four verifier cases. A test covers each: an unknown key fails the handshake; a used invite or
  link fails; an invite identity cannot call a mail method; a link or recovery identity cannot call
  anything but its own endpoints; an admin cannot create a link or a recovery identity for a member; a
  password with no trusted device and no recovery words enrols nothing.

## Revisit trigger

The T41 spike showing iOS cannot present a derived identity; a decision to gate the web client with
passkeys (B5.11).
