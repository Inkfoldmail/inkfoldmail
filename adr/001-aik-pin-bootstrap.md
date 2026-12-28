# ADR-001: AIK pin bootstrap, receipt and persistence

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-1. Related: ADR-003, ADR-009, ADR-012, ADR-013, ADR-014.
- Date: 2026-12-28. Amended the same day after the independent review (R-04, R-05, R-17, R-18, R-35). Revised the same day for the CEO's architecture decision.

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

1. **A trust anchor outside the vault.** The *owner key* is the root for pins. ADR-014 defines it: a
   signed roster of per-owner keys, born on owner devices and never on a server. The fingerprint of the
   first roster is added to the invite link as `ck=`, and `inkfoldmail init` writes it into the edge's
   provisioning. Clients and the edge pin it and follow the roster chain from there. The edge seal public
   key of every epoch is listed in the owner-signed configuration, and clients accept an edge seal key
   only from there. An owner signs a seal key only after reading it from the edge over a channel that
   does not pass through the vault (ADR-014, point 5).
2. **An invite key.** The inviter's client generates the invite secret `s` and derives an Ed25519 key
   pair from it (HKDF label `inkfoldmail/v1/invite/sig`). The vault stores only `invite_pub` and never
   sees `s`. `invite.secret_hash` in `system.sql` becomes `invite_pub`. The secret travels only in the
   `inkfoldmail://` link or its QR code, never in an `https` URL (ADR-009, point 5).
3. **First pin.** The edge pins an AIK only when it receives both of these:
   - an account-creation grant (ADR-013, point 1), signed by an owner key or under an owner's
     delegation. It names the account, its first address, `invite_pub`, the role and an expiry. This is
     the invite authorisation: one structure, not two;
   - an enrolment binding `{account_uuid, aik_pub, recovery_pub, created}`, signed by the invite key.
     `recovery_pub` is the member's recovery signing key (ADR-017).

   The vault relays both unchanged in a new EVP frame, `AikPin`. The edge accepts one binding per grant
   and refuses a second. Without a valid chain the edge pins nothing, and mail for that account gets
   `451 4.7.0`.
4. **Pin receipt, with freshness.** A client asks with a fresh 16-byte nonce. The edge answers with
   `PinReceipt {edge_id, account_uuid, sha256(aik_pub), chain_len, keybundle_version, pinned_at, seal_epoch, config_version, roster_serial, store_head, routes_head, issued_at, nonce}`,
   signed with the edge seal key under the label `inkfoldmail/v1/sig/pin-receipt`. The vault relays the
   question and the answer. `chain_len` is the length of the account's pin chain (point 6).
   `config_version` and `roster_serial` are the newest owner-signed configuration and roster the edge
   holds. `store_head` is the count and hash of the whole pin store: every account's chain head and
   every address's holder record (ADR-013). `routes_head` is the count and hash of the addresses routed
   to the asking account.

   The enrolling device verifies the receipt against the owner-signed epoch key and does not finish
   enrolment without it. Every client asks again when it publishes a KeyBundle and at least daily. It
   warns the user if any of these is true:
   - the fingerprint is not its own AIK;
   - `chain_len` is lower than one it has already seen;
   - `routes_head` shows that an address has left the account;
   - the version lags its latest KeyBundle by more than 24 hours;
   - `config_version` or `roster_serial` differs from the client's own: higher at once (the vault is
     holding something back from the client), or lower for more than 24 hours (the vault is holding
     something back from the edge, for example the roster that removes a stolen owner key);
   - no receipt carrying its nonce arrives within 24 hours.

   Where a second edge exists (the optional second MX), the client checks a receipt from each `edge_id`.
5. **Rotation** is unchanged: the old AIK signs the new one, and the edge issues a new receipt. This
   replaces a healthy key. It does not recover from a stolen one, because the thief can sign a rotation
   too. Revoking a lost or stolen device ends with a reset signed by the member's recovery key (point 8,
   and ADR-017 point 6).
6. **Persistence and the pin chain.** Pins, the highest Directory and KeyBundle versions, and the route
   table of ADR-013 live in one *pin store* on a persistent volume (`/var/lib/inkfoldmail`), next to the
   sealed key file. Re-provisioning replaces the OS image and never that volume. `edge-spool`, which
   terminates EVP, is the only writer. `edge-smtpd` reads the store read-only and checks every KeyBundle
   against it again before sealing. Every pin change is appended to the edge audit chain.

   For each account the store keeps the whole signed history, not only the current pin: the
   account-creation grant and the enrolment binding, then every rotation (signed by the previous AIK) and
   every reset (signed by the account's recovery key). This *pin chain* verifies itself from the owner
   roster, through its first link. The
   vault keeps a copy of every chain. A chain is public data, and the vault cannot forge a link in it.
7. **Loss of the volume** is an edge re-key event, handled like an edge compromise: a new seal epoch in
   the owner-signed configuration, and the pin store rebuilt by replaying the chains the vault holds. The
   edge verifies every link, so the vault can withhold links but cannot invent them. Withholding the
   newest links would roll an account back to a key its member had rotated away from. Two checks catch
   that:
   - Owner clients fetch the list of every account's chain head and every address's holder record
     daily. The list comes through the vault, so the client checks it against the edge-signed
     `store_head` in a fresh receipt and keeps the newest list that matched. That list is the owner's
     own copy of what the edge held, and the vault could not have altered it.
   - After a rebuild an owner signs that list. An account or address whose restored record matches it
     is served again at once.
   - A record that is missing from the list, shorter than the list says, or newer than the list (a
     change made since the owner's last daily check) stays at `451` until one of the account's own
     devices confirms it with a receipt check. For a route, the grant's signer may sign it again.
8. **Pin reset** (a stolen device, or keys replaced for any other reason) is signed by the account's
   recovery signing key, whose public half is in the chain's first link (ADR-017). No owner or admin key
   can reset a pin. A reset adds a link to the chain, so every client of the account sees `chain_len`
   rise (point 4). A member who has lost every device and the recovery secret cannot reset. The owner
   can then only create a new account and move the address to it (ADR-013), which is a visible
   reassignment and gives no access to the old mailbox.
9. **If the edge cannot be reached during enrolment,** enrolment does not finish. No account exists on
   the edge, the invite stays unused until it expires, and the owner issues a new one. The vault removes
   the half-created account when the invite expires.

## Alternatives

- **A. The merge author's proposal:** a receipt signed by the edge seal key, pins on a persistent volume,
  and re-pinning after loss from an AIK-signed attestation. Cheaper. But the vault can forge the receipt
  unless the seal key is anchored outside it (gap 5), and re-pinning after loss is trust on first use
  again.
- **B. The inviter confirms a short authentication string and signs the binding itself.** Stronger
  against an intercepted link, but the inviter must be online to finish every enrolment. The spec names
  a 6-digit SAS for public mode (B5.10) and does not define it. The pin decision here does not depend on
  it. `spec/invite.md` must either define it (a commit-then-reveal over both keys, which the inviter
  signs into the binding) or remove it.
- **C. Accept trust on first use,** as the spec text does today. This leaves the flaw recorded as D8 open
  for every new account.
- **D. Restore pins from receipts the owner's client collected at enrolment** (this record's first
  draft). Those receipts predate every later rotation, so a restore would re-pin keys that members had
  replaced, and it has nothing for accounts a delegated admin created.

## Consequences

- New contract elements at M0: `ck` in the invite grammar; the `AikPin` and `PinReceipt` EVP frames;
  `invite_pub` in `system.sql`; edge seal keys in the configuration schema; `Key/get` returns the receipt;
  the pin chain and the owner-signed list of heads.
- The invite link becomes the root of trust for a new account. Someone who reads the link before the
  member does, and who also controls the vault, can still substitute keys, so adversary A14 stands.
- An invite can no longer be an ordinary web link that works before the app is installed. The member
  installs the app, then scans the code or opens the `inkfoldmail://` link. This is a usability cost.
- An owner key cannot re-pin an account or read its mail. A compromised owner device can still create
  accounts and reassign addresses, which sends *new* mail for an address elsewhere. The member's client
  reports a lost address within a day (point 4). ADR-014 says how a stolen owner key is removed.
- On a single host the separation this relies on is gone. See ADR-012.
- Tests: a forged binding gives `451`; a second binding under one grant is refused; a receipt for another
  AIK stops enrolment; a receipt with a stale nonce or a lower `chain_len` raises the warning; after a
  re-key, a chain with a missing or forged link is refused, and an account missing from the owner-signed
  list stays at `451`.
- A test this record first listed, "an older pin store is rejected", is withdrawn. The edge alone cannot
  tell a restored snapshot of its volume from the current state. The client-side `chain_len` check is
  what detects a rollback.

## Revisit trigger

The cryptographer's review; the first usability test of enrolment; any change to who holds the owner
keys.
