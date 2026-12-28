# ADR-009: Enrolment before a certificate exists

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-9. Related: ADR-001, finding S-18 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28

## Context

In public mode the vault demands a device client certificate before it reads any HTTP byte (B5.11). That
is the mode's main defence: the only thing an Internet attacker can reach is the TLS handshake. But a
device gets its certificate during enrolment, so a new device cannot connect in order to enrol.

Also unspecified: which process serves `/.well-known/inkfoldmail/enrol` and the install descriptor, in
each access mode.

The merge author proposed a second name, spliced to a `vault-auth` listener that accepts
invite-authenticated requests. That works, but it puts an HTTP parser in front of the Internet with no
authentication before it, which is exactly what public mode was designed to avoid.

## Decision

1. **The invite is a one-time client identity.** Besides the signing key of ADR-001, the inviter's client
   derives a P-256 key pair from the invite secret (HKDF label `inkfoldmail/v1/invite/tls`) and registers
   the hash of its public key with the invite. The new device derives the same key and presents a
   self-signed certificate for it.
2. **One listener, two accepted identities.** The vault's client-certificate verifier accepts either:
   - a device certificate issued by the device CA and not revoked; or
   - a certificate whose public-key hash belongs to an invite that is unused and unexpired.

   A connection of the second kind may reach only the enrolment endpoints. Everything else answers
   `forbidden`. No HTTP byte is read before mutual TLS in either case, so INV-13 and the public-mode
   promise hold on the enrolment path too. No second name is needed, and `edge-gate` does not change.
3. **Enrolment calls** are also signed with the invite signing key, in the same shape as a DPoP proof.
   This is the defined exception to INV-4, which otherwise requires a registered device key.
4. **When the invite is used** its identity is removed from the verifier. Later handshakes with it fail.
5. **Who serves what:**
   - *The link target,* `https://<host>/.well-known/inkfoldmail/enrol`. In public mode `edge-public`
     serves a static page that says "open in the app", with the app-association files. In tailnet mode
     `vault-core` serves the same static files on the tailnet listener. The page has no script, enforced
     by a `Content-Security-Policy` of `default-src 'none'`, because a script could read the invite
     secret from the URL fragment.
   - *The install descriptor and the enrolment endpoints.* `vault-core` accepts the connection and
     passes the calls to `vault-auth` over their Unix socket. The descriptor is signed by the install
     identity key and names the owner key fingerprint (ADR-001).
   - *Tailnet mode* has no client certificates. The enrolment endpoints are reachable only on the
     tailnet and are authenticated by the invite signature of point 3.
6. **Limits.** At most 64 unused invites at once; at most 10 handshakes per invite per hour; the
   `edge-gate` limits of B5.11 apply unchanged.
7. **An expired device certificate.** A device offline for more than 90 days holds an expired
   certificate. The verifier accepts a certificate that expired less than 180 days ago, and is not
   revoked, for `Device/renewCert` only. Beyond that the device enrols again with a new invite.

## Alternatives

- **A separate enrolment name and listener** (the merge author's proposal). Simpler to build, but HTTP is
  reachable before authentication.
- **Enrol only over the tailnet,** even for public-mode installs. No new surface at all, but every new
  member would need the tailnet once, which defeats the purpose of public mode for an organisation.
- **Carry the private key in the link** instead of deriving it. Equivalent security and a longer link.

## Consequences

- The threat model entry for A11 changes: the surface before authentication is the TLS handshake for
  devices and for invitees, and nothing else. The open "enrolment path" residual is closed.
- The iOS client must present a derived P-256 identity. T41, the client-identity spike, gains this case.
- The invite grammar and the device-certificate profile, both frozen at M0, carry the derivation and the
  two verifier cases. A test covers each: an unknown key fails the handshake; a used invite fails; an
  invite identity cannot call a mail method.

## Revisit trigger

The T41 spike showing iOS cannot present a derived identity; a decision to gate the web client with
passkeys (B5.11).
