# ADR-009: Enrolment before a certificate exists

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-9. Related: ADR-001, finding AF-18 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-09, R-35).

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

## Decision

1. **The invite is a one-time client identity.** Besides the signing key of ADR-001, the inviter's client
   derives a P-256 key pair from the invite secret (HKDF label `inkfoldmail/v1/invite/tls`) and registers
   the hash of its public key with the invite. The new device derives the same key and presents a
   self-signed certificate for it.
2. **One listener, three accepted identities.** The vault's client-certificate verifier accepts:
   - a device certificate issued by the device CA and not revoked;
   - a certificate whose public-key hash belongs to an invite that is unused and unexpired; or
   - a certificate whose public-key hash belongs to a device link that is unused and unexpired
     (point 8).

   A connection of the second kind may reach only the enrolment endpoints, and one of the third kind only
   the link endpoints. Everything else answers `forbidden`. No HTTP byte is read before mutual TLS in any
   case, so INV-13 and the public-mode promise hold on these paths too. No second name is needed, and
   `edge-gate` does not change.
3. **Enrolment and link calls** are also signed with the invite or link signing key, in the same shape
   as a DPoP proof. These are defined exceptions to INV-4, which otherwise requires a registered device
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
   per invite or link per hour; the `edge-gate` limits of B5.11 apply unchanged.
7. **An expired device certificate.** A device offline for more than 90 days holds an expired
   certificate. The verifier accepts a certificate that expired less than 180 days ago, and is not
   revoked, for `Device/renewCert` only. Beyond that the device uses a device link.
8. **Device links, for an account that already exists.** A link is a one-time identity like an invite,
   derived from a link secret (HKDF labels `inkfoldmail/v1/link/tls` and `inkfoldmail/v1/link/sig`), and
   carried the same way, by QR code or `inkfoldmail://` link.
   - *From a device the member still has:* that device creates the link with an ordinary signed call. It
     is valid for 15 minutes.
   - *For recovery, when the member has no device:* an admin creates the link for the named account. It
     is valid for 24 hours, is written to the audit log, and is announced to any device the account
     still has.

   A link identity may reach three things only: login, the account's wrapped keys, and the call that
   adds the new device. The new device then unwraps the account key with the member's password, passkey
   or recovery words, exactly as B0.6 describes, and signs the device list itself. A link never changes
   a pin: the account's keys are the same, so the edge sees at most a new device list under the same AIK.

## Alternatives

- **A separate enrolment name and listener** (the merge author's proposal). Simpler to build, but HTTP is
  reachable before authentication.
- **Enrol only over the tailnet,** even for public-mode installs. No new surface at all, but every new
  member would need the tailnet once, which defeats the purpose of public mode for an organisation.
- **Carry the private key in the link** instead of deriving it. Equivalent security and a longer link.
- **A new invite for every new device** (this record's first draft, for expired devices). An invite
  creates an account and makes a first pin, so it cannot serve an account that exists.
- **An `https` link with the secret in its fragment,** behind a script-free page. Works before the app is
  installed, but trusts the server not to serve a script.

## Consequences

- The threat model entry for A11 changes: the surface before authentication is the TLS handshake for
  devices, invitees and linked devices, and nothing else. The open "enrolment path" residual is closed.
- A recovery link gives its holder the account's *wrapped* keys. They are useless without the member's
  password, passkey or recovery words, with one caveat: a weak password can be guessed offline by
  whoever holds them (finding R-06). The admin who creates the link is audited.
- The iOS client must present a derived P-256 identity. T41, the client-identity spike, gains this case.
- The invite grammar and the device-certificate profile, both frozen at M0, carry the derivations and
  the three verifier cases. A test covers each: an unknown key fails the handshake; a used invite or
  link fails; an invite identity cannot call a mail method; a link identity cannot call anything but its
  three endpoints.

## Revisit trigger

The T41 spike showing iOS cannot present a derived identity; a decision to gate the web client with
passkeys (B5.11).
