# ADR-001: AIK pin bootstrap, receipt and persistence

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-1. Related: ADR-003, ADR-009, ADR-012, ADR-013.
- Date: 2026-12-28

## Context

INV-16 says the edge seals only to KeyBundles signed by the account identity key (AIK) it has pinned.
The pin is therefore the root of every new message's confidentiality. The spec leaves three gaps:

1. The first AIK reaches the edge through the vault. A vault compromised at that moment can substitute it.
2. A device has no way to learn what the edge actually pinned.
3. The edge image is re-provisioned monthly (B5.12), and nothing says where pins live.

The step-0 review found two more:

4. `KeyBundle` carries no AIK public key, and the edge↔vault protocol (EVP) has no frame for a first pin.
   The mechanism INV-16 depends on is not on the wire.
5. A receipt signed with the edge seal key proves nothing if the device learned that key from the vault.
   Today clients learn it from the install descriptor, which is signed by the install identity key, and
   that key lives on the vault. A compromised vault can forge the seal key and then the receipt.

## Decision

1. **A trust anchor outside the vault.** The owners' config-signing public key (B5.9), called the
   *owner key* here, is the root for pins. Its SHA-256 fingerprint is added to the invite link as `ck=`,
   and `inkfoldmail init` writes it into the edge's provisioning. Clients and the edge pin it. The edge
   seal public key of every epoch is listed in the owner-signed configuration, and clients accept an edge
   seal key only from there.
2. **An invite key.** The inviter's client generates the invite secret `s` and derives an Ed25519 key
   pair from it (HKDF label `inkfoldmail/v1/invite/sig`). The vault stores only `invite_pub` and never
   sees `s`. `invite.secret_hash` in `system.sql` becomes `invite_pub`.
3. **First pin.** The edge pins an AIK only when it receives both of these:
   - an invite authorisation `{account_uuid, invite_pub, role, expires}`, signed as ADR-013 requires;
   - an enrolment binding `{account_uuid, aik_pub, created}`, signed by the invite key.

   The vault relays both unchanged in a new EVP frame, `AikPin`. Without a valid chain the edge pins
   nothing, and mail for that account gets `451 4.7.0`.
4. **Pin receipt.** The edge answers with
   `PinReceipt {account_uuid, sha256(aik_pub), keybundle_version, pinned_at, seal_epoch}`, signed with the
   edge seal key under the label `inkfoldmail/v1/sig/pin-receipt`. The vault relays it. The enrolling
   device verifies it against the owner-signed epoch key and does not finish enrolment without it. Every
   client re-checks the receipt for its own account when it publishes a KeyBundle and at least daily. It
   warns the user if the fingerprint is not its own AIK, or if the version lags its latest KeyBundle by
   more than 24 hours.
5. **Rotation** is unchanged: the old AIK signs the new one, and the edge issues a new receipt.
6. **Persistence.** Pins, the highest Directory and KeyBundle versions, and the route table of ADR-013
   live in one *pin store* on a persistent volume (`/var/lib/inkfoldmail`), next to the sealed key file.
   Re-provisioning replaces the OS image and never that volume. `edge-spool`, which terminates EVP, is the
   only writer. `edge-smtpd` reads the store read-only and checks every KeyBundle against it again before
   sealing. Every pin change is appended to the edge audit chain.
7. **Loss of the volume** is an edge re-key event, handled like an edge compromise: a new seal epoch in
   the owner-signed configuration, and pins restored from a pin set signed by the owner key. The owner's
   client builds that set from the receipts it has verified; it verifies one for every enrolment it
   authorises. An account missing from the set stays at `451` until an owner confirms its AIK fingerprint
   out of band.
8. **Pin reset** (a lost AIK, or a wrong first pin) needs an owner-key signature that names the account.

## Alternatives

- **A. The merge author's proposal:** a receipt signed by the edge seal key, pins on a persistent volume,
  and re-pinning after loss from an AIK-signed attestation. Cheaper. But the vault can forge the receipt
  unless the seal key is anchored outside it (gap 5), and re-pinning after loss is trust on first use
  again.
- **B. The inviter confirms a short authentication string and signs the binding itself.** Stronger
  against an intercepted link, but the inviter must be online to finish every enrolment. Kept as the
  public-mode hardening the spec already requires (the 6-digit SAS), on top of the invite key.
- **C. Accept trust on first use,** as the spec text does today. This leaves the flaw recorded as D8 open
  for every new account.

## Consequences

- New contract elements at M0: `ck` in the invite grammar; the `AikPin` and `PinReceipt` EVP frames;
  `invite_pub` in `system.sql`; edge seal keys in the configuration schema; `Key/get` returns the receipt.
- The invite link becomes the root of trust for a new account. Someone who reads the link before the
  member does, and who also controls the vault, can still substitute keys, so adversary A14 stands. The
  `https` enrol page must be static and script-free, because a script could read the secret from the URL
  fragment. The `inkfoldmail://` QR form loads no page at all.
- A compromised owner device can re-pin any account. That is the price of having a root.
- On a single host the separation this relies on is gone. See ADR-012.
- Tests: a forged binding gives `451`; a receipt for another AIK stops enrolment; an older pin store is
  rejected; after a re-key, pins come back only from an owner-signed set.

## Revisit trigger

The cryptographer's review; the first usability test of enrolment; any change to who holds the
config-signing key.
