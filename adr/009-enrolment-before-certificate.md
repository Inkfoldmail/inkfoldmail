# ADR-009: Enrolment before a certificate exists

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-9. Related: ADR-001, finding AF-18 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-09, R-35). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RC-02, RC-06, RC-11, RC-12, RC-13, RC-16, RC-21, SG-04, RS-02. Then for what was found while fixing: FX-14, FX-29, FX-30, FX-40, FX-45, FX-46.
  Points 1, 2, 7 and 9 amended on 2026-12-28 from designs A, B and C in `spec/review/second-review/redesign/`.

> **Still open (2026-12-28).** Normal enrolment, device links and recovery on a serving vault can be read as they
> stand, but for how a wrap is tied to its reset (request 5). Not to be built on yet:
> - how a listed device gets into an account that was created empty, or whose restored password the member does
>   not know (design C, request 3; WC-02, XC-02). **It blocks the restore drill, and so does request 5;**
> - recovery on a closed account, which stays shut until the owners' approval has a form (XA-08);
> - a reset with no vault in reach (YC-01, ZA-01 to ZA-03, ZC-01), and how long a device holds what a waiting
>   reset needs (VA-19);
> - the vault's own check of a re-anchor (VA-12);
> - recovery while the edge is lost or rebuilding (point 2): it waits for WB-09 and WC-11, and how a vault knows that
>   the edge is lost is open;
> - an app that receives several delayed rosters at once (gap (f), point 9): "once for the whole chain" is not in force.
>   Working reading X-70, for the CEO;
> - WA-10, WB-09 and WC-11 await the CEO.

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

   *How it reaches the new edge.* That binding is the member's whole new chain. The member's app puts it in a card,
   and the owners sign one list that has a line with that head for every member and an entry for every old address
   (design A, section 5, VA-12). The `account` grant of the invite never reaches the edge. Each account goes live
   when its chain matches its line. All members bring their cards before the owners sign, or the edge is rebuilt
   again. *Awaits the CEO (WA-10), part 2:* on a "yes", this holds. On a "no", an install whose root was lost cannot
   carry its members over, and each of them starts again with a new account.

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

   *There is no fifth identity.* The device that holds an owner key never connects to the vault. What the owners sign
   for a host reaches it as a file that the operator places (design B, section 3.5). *Awaits the CEO (WB-09):* on a
   "yes", this holds. On a "no", the owner device becomes a fifth identity: a certificate whose key is registered for
   an owner key of the roster in force, which reaches only the calls that take owner-signed documents and the
   reconciliation calls. That way has to be designed, for the edge as well.

   *A vault that is CHECKING or RESTRICTED* (ADR-007 point 8) accepts none of the four identities. No device has a
   login, and there is no enrolment, link, recovery, invite or certificate renewal. That holds after every start until
   the vault has reached the edge. *Awaits the CEO (WC-11):* on a "no" to serving without the edge, it holds as
   written. On a "yes", it would hold for a RESTRICTED vault only, and what a vault in CHECKING accepts is not
   designed. After a full lift every session, open invite and open device link that came from the backup is gone, an
   account in state `invited` that the edge does not know is removed, and the owner makes new invites. Only listed
   devices that are not stopped get a session.

   *When the edge is out of reach.* While a serving vault holds no edge acknowledgement younger than 36
   hours, it refuses enrolment, device links and recovery (ADR-016 point 10). Recovery is included
   because it adds a device and may be followed by a reset, and the edge must record both. The cost: a
   member cannot recover while the edge has been out of reach for 36 hours. All three need the edge's
   *authority for the install*. They do not need a KeyBundle that already exists, which a new account
   does not have.

   *When the edge is lost or rebuilding: not in force.* Design A has a healthy vault that serves allow recovery all the
   same (section 9, open point 5). This waits for the CEO's answers on WB-09 and WC-11. Until both are given, the
   refusal after 36 hours holds here too. The reason for it: otherwise a member with the words and no device can never
   make the card that brings the account into the rebuild. The card and the owners' list would then record what the edge
   would have. Such a vault knows of every reset, so it would serve the present wrap only. No record says how the vault
   tells an edge that is lost from one that is only out of reach ("Open"). Enrolment waits until the install is *open*
   again.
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
   recovery. A vault that is CHECKING or RESTRICTED (point 2) renews no certificate.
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

   The roster in the wrap may be an older one, because the owners may have changed since. The app then takes the chain
   from any carrier, verifies every link from the roster it pinned, and counts the 72 hours of a delayed link by its
   own clock. Design B adds "once for the whole chain". That is not in force: working reading (X-70); needs the CEO's yes
   through SCR-009: each delayed link waits its own 72 hours, one after another. Meanwhile it reads stored mail.
   If its configuration does not list the present
   edge, it sends nothing. With the owner present the member can set the roster by hand and not wait (design B, 3.2).
   At the end of a recovery the app shows the fingerprint of its roster and asks the member to compare it with the
   owner. *Residual:* until somebody compares, a removed owner key together with the vault can keep a recovering app on
   the old roster (design B, row 8).

   *A closed account* (ADR-007 point 8 (j)) runs no recovery. The words in a backup may be ones that the member has
   replaced, and an old sheet would open the mailbox. Two things will be needed: the restored chain ends in the head
   that the owner client's daily list names, and the owners have signed an approval for that one account. The approval
   has no form yet, so the vault hands out no wrap on this path.

   *After a lift,* if the adopted chain has a reset that the backup lacks, the recovery identity from the backup is
   removed, and the replaced words are refused here.

   *The password.* Recovery needs the words only. The recovered device then sets a new password. A
   forgotten password is replaced only with the recovery secret, and an administrator cannot reset it
   (decision H36).

   Neither path by itself changes a pin: the account's keys are the same, so the edge sees at most a new
   device list under the same AIK. After a loss, recovery is followed by the reset of ADR-001 point 8
   while the words are in memory, and that reset does replace the pin, with a new AIK and new words (whether also the
   account key and the reading keys is ADR-017, "Open"). Every
   other device of the account shows a notice when a device is added through recovery or a reset is
   made.

   A reset is complete when the edge has acknowledged it. Until then the client shows it as pending
   (ADR-003 point 4). A reset made with no vault in reach, and what the device then holds: Not settled; see design A,
   section 9. This point is not rewritten. After any reset the device list starts again under the new AIK, so every other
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
- **A fifth identity for owner devices.** It keeps INV-4 as written, gives the owner device a revocation and a name in
  the audit trail. It makes the device that holds the owner key connect to the party in doubt, and it does not reach a
  new edge. It is the way that is left if the CEO says "no" to WB-09.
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
- Tests for a vault that is CHECKING and one that is RESTRICTED: an invite, a link, a recovery identity and
  `Device/renewCert` are all refused, and a device certificate opens no account. After a full lift an invite and a link
  from the backup are refused. A closed account whose head matches the list, with no approval from the owners, gets no
  wrap. An ended account that is kept as ciphertext can neither log in nor recover.
- Tests for a lost edge: with the edge rebuilding, a healthy vault refuses an enrolment. On a "yes" to WB-09 and WC-11 it
  allows recovery; until then it refuses that too.
- Tests for an older roster in the wrap: the recovering app waits 72 hours for a delayed link (whether several wait
  together rests on X-70), sends nothing to an edge that
  its configuration does not list, and shows the fingerprint at the end.

## Open

- **Request 3 of design C** (WC-02, XC-02), for the CEO's and the cryptographer's review. One call in two halves, open to a
  listed and unstopped device of an account that was created empty and has no password record, or whose chain has a
  reset with no wrap registered. *First,* the device sends a reset link made with the present words, and the vault
  relays it to the edge. *Second,* when the edge has acknowledged that link, the device sends the wrap, the recovery
  identity and a password, and the vault sets the three together. It refuses the second half before that
  acknowledgement. Each half can be sent again after a break. Until it is accepted, such an account cannot be entered.
  A device that is in no adopted list cannot use the call either (ZC-01, not settled). Put to the CEO (`resolutions.md`, list E), with VB-06.
- **Request 5 of design C** (with ADR-001 point 8). Nothing says what proves that a wrap and a recovery identity come from
  the same words as the reset link they are registered for. The question exists in ordinary running too. For the
  cryptographer: whether the AIK at the head of the chain signs the registration. Put to the CEO (`resolutions.md`, list E).
- **The form of the owners' approval** for recovery on a closed account (XA-08).
- **How a vault knows that the edge is lost,** and not only out of reach for 36 hours (point 2). Design A asks for recovery in
  the first case, and ADR-016 point 10 refuses it in the second, and for now in both (WB-09, WC-11). Neither
  says what tells the vault. A vault in CHECKING
  can run no recovery at all while the edge is lost (design C, section 9, on WC-11).
- **VA-12.** Who may issue a re-anchor invite, and the vault's check that the binding carries the AIK and the recovery key
  that it holds for the account and adds no device. Design A leaves it open.
  Working reading (X-51); needs the CEO's yes through SCR-009; not in force: that check, and only an owner issues the
  invite.
- **VA-19 and the reset with no vault in reach** (YC-01, ZA-01 to ZA-03, ZC-01). Design A, section 9. VA-19 in ordinary
  running: left unruled by the CTO (`resolutions.md`, list D).
- **WA-10, WB-09, WC-11,** as marked in points 1 and 2.

## Numbers to set

None is new. These are starting values, judgment (ruling X-38), and none goes into a wire type before it is set:

- *64 unused invites and 4 unused links* (point 6): set by the most that are open at once in the pilot and at the enrolment of
  a 250-account install;
- *10 and 5 handshakes per hour* (point 6): set by how many attempts an honest device needs on a bad network;
- *180 days after a certificate has expired* (point 7): set by how long devices stay offline in the pilot;
- *15 minutes for a device link* (point 8): set by how long members take to finish one.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-04 | Answered in design B, sections 3.1 to 3.4; the recovering app here, point 9 |
| VA-12 | Partly: the address and the pin are answered in design A, section 5, and point 1 here (awaits WA-10, part 2). The vault's check: working reading X-51, not in force |
| VA-14 | Answered here, point 2, by design B, section 3.5. Awaits the CEO (WB-09) |
| VA-19 | Left unruled by the CTO. Above |
| VA-23 | Answered: marked and listed under "Numbers to set" (ruling X-38) |
| VB-03 to VB-06, VB-08, VB-10, VB-11 (named in the earlier banner) | Answered in ADR-007 point 8 and design C, as its table says |
| VB-09 | Answered in ADR-007 point 7 and design B; rests on WB-09 |
| VB-33 | Answered here, point 2, and ADR-007 point 8 |
| WA-10 | Awaits the CEO. Point 1 |
| WB-01, XB-01 | Answered in design B, 3.2; applied here in point 9. Residual: a member who scans a false code |
| WB-09, ZB-01 | Awaits the CEO. Point 2 |
| WC-02 | Requests 3 and 5: put to the CEO. Above |
| WC-05 | Answered in ADR-019 point 7: an ended account has no recovery identity left, so its old words recover nothing |
| WC-11 | Awaits the CEO. Point 2 |
| XA-02 | Answered in design A, section 2, "A card without the words"; no part of it is here |
| XA-06, YC-01, ZA-01 to ZA-03 | **Not settled.** Design A, section 9 |
| XA-08 | **Open:** the form of the approval. The rule is in point 9 |
| XC-02 | Request 3: put to the CEO. Above |
| ZC-01 | **Not settled.** Request 3 does not reach that member |
| X-7 points 2, 3 and 6 | Applied, points 1, 4 and 9 |
| X-10 | Applied, points 8 and 9 |
| X-12 point 5 | Replaced by point 2 |
| X-14, X-27 points 5 and 8 | Applied, points 4, 5 and 8 |
| X-15 point 2 | Replaced by point 2 |
| X-24 points 1 and 3 | Applied, point 2. Design A's exception while the edge is lost or rebuilding is not in force |
| X-28 point 6 | Applied, point 1 |
| X-29 point 4 | Applied, point 9, except what the client keeps to sign a waiting reset again (VA-19) |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B1.2, INV-4 | "Every state-changing call is bound to a registered, non-revoked device key" | Add: "or, for the enrolment, link and recovery calls of ADR-009 point 3 only, to the signing key of an unused invite, an unused link or a registered recovery identity." The sentence on files is ADR-007's (WB-09) |
| B2.1, A11 | "the rustls handshake surface; the enrolment path (E-9)" | "the rustls handshake surface" |
| B5.5, `keyset` | "`wrapped_arks BLOB NOT NULL`" | It must be able to be empty, for an account that was created empty, and needs a place for a wrap that was set aside and for the mark that no recovery identity is registered |
| B5.7, Recovery | "An admin can reset authentication factors but can never read data, unless the organisation recovery key is enabled (B5.10)." | "Only the member's recovery words replace a forgotten password." |
| B5.10, Invites | "`https://<host>/.well-known/inkfoldmail/enrol#v=1&h=<host>&port=443&mode=public&spki=<b64u sha256>&iid=<b64u install pub>&s=<b64u 128-bit secret>`" and "The secret sits in the URL fragment, so it never reaches server logs." | The link and its QR code are `inkfoldmail://enrol?…` only. The web address carries no secret (point 5) |
| B5.10, Invites | "Who serves the enrolment endpoint, and how a device reaches it before it has a certificate, is open (E-9)." | "ADR-009 points 1 to 5." |
| B5.11, Public mode | "The vault requires a device client certificate before it reads any HTTP byte." | "The vault requires a client certificate of one of the four identities of ADR-009 point 2 before it reads any HTTP byte." |
| B5.11, Public mode | "valid 90 days, renewed through `Device/renewCert` from day 60" | Add: "An expired certificate is accepted for `Device/renewCert` only, for less than 180 days after it expired." |
| B6.7 | "A client-generated PDF with the words, the account id, the install name and a QR code." | Add the host |
| Appendix E, E-9 | "A separate enrolment name, spliced to a `vault-auth` listener that accepts only invite-authenticated requests" | Resolved otherwise: one listener and four identities |

## History

- 2026-12-28: point 2 no longer lets "owner devices reach the reconciliation calls only". Design B has no such call: the
  differences and the lift are files. It also refused for a restricted vault what now holds in CHECKING too.
- 2026-12-28: point 9 had the client keep what it needs to sign a waiting reset again, by reference to ADR-003. That text
  is left out until VA-19 is settled.
- 2026-12-28: cut from V1 by the designs, and not in this record: the words-only path of a rebuild with `recovery_hash` (a
  member with the words recovers in a fresh app instead, point 2), and organisation recovery.

## Revisit trigger

The T41 spike showing iOS cannot present a derived identity; a decision to gate the web client with
passkeys (B5.11).
