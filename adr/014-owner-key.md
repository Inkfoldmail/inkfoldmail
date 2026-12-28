# ADR-014: The owner key: origin, custody and rotation

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  Under gate G5, production and signing keys are the CEO's.
- Resolves: finding R-04 and R-05 of the step-0 review (`spec/review/step-0-reviewer-report.md`). It is
  not an Appendix E item. Related: ADR-001, ADR-010, ADR-013.
- Date: 2026-12-28. Revised the same day for the CEO's architecture decision.

## Context

ADR-001, ADR-010 and ADR-013 make the owners' config-signing key the root of trust for pins, routes,
edge seal keys and pin resets. The independent review found that the spec does not give that key what a
root needs:

- **Origin.** `inkfoldmail init` "generates keys and signed configuration" (B5.12). The key is then born
  on the machine that runs `init`, normally the vault host, which is the machine the key is meant to be
  independent of.
- **Custody.** B5.9 calls the key hardware-backed and also gives it a printed recovery sheet. A key that
  can be printed is not held by hardware. "The owners'" key is pinned as one fingerprint, so several
  owners would share one exportable secret, and one of them could never be removed.
- **Rotation.** Nothing says how the key is replaced after loss or theft, or how the edge and the clients
  learn the replacement.
- **What it signs.** An owner must sign each edge seal key, but nothing says how the owner's device
  learns the true key. If it arrives through the vault, the vault can substitute its own.

## Decision

1. **One key per owner, born on a device kept for that purpose.** Each owner has an Ed25519 signing
   key, generated on a device the owner controls and dedicates to this role: a hardware security key, or
   a spare phone or computer that is not used for daily mail. It is never generated on, copied to or
   stored on the vault host or the edge.
   `inkfoldmail init` takes owner *public* keys as input and never sees a private one.
2. **A signed roster.**
   `{v, install_id, serial, owners: [owner_pub], recovery_pub, recovery_enc_pub, threshold, created}`.
   Roster 1 is signed by every key it lists. The invite link's `ck=` is the SHA-256 of roster 1. Roster
   *n+1* is valid if `threshold` owners of roster *n* signed it, or if the recovery key did (point 4).
   The default threshold is 1 with one or two owners and 2 with three or more. Clients and the edge pin
   roster 1 and follow the chain.
3. **What owner keys sign.** Any one owner in the current roster may sign configuration (which lists the
   edge seal keys), account-creation grants, reassignments and delegations. A change to the roster needs
   the threshold. Every signature names the roster serial it was made under. An owner key cannot reset
   an account's pin (ADR-001 point 8).
4. **A separate recovery secret, on paper.** At setup the owner's device generates one more secret and
   shows it once, as 24 words, for the printed recovery sheet. No device stores it. Two key pairs are
   derived from it, and only their public halves go into the roster:
   - a *signing* key (`recovery_pub`), whose only power is to sign a new roster. A roster signed by it
     alone takes effect 72 hours after it is published. During that time the edge and the vault alert
     every owner device, and any current owner key can cancel it;
   - an *encryption* key (`recovery_enc_pub`), to which the vault seals the backup of its install
     identity key (ADR-007, point 7). The vault needs only the public half, so it can do this
     unattended. Opening that backup needs the sheet.

   This settles the conflict in B5.9: device keys never leave their devices, and the sheet holds a
   different key with one narrow use.
5. **An owner confirms each edge seal key directly with the edge.** `edge-keyd` generates every seal key
   on the edge, so INV-2 holds. Before signing a configuration that lists a seal key, the owner's tool
   reads the public key from the edge itself, in one of two ways:
   - over SSH from the owner's computer, with the edge's host key confirmed when the edge was first
     provisioned; or
   - by comparing, by eye, a fingerprint that `edge-keyd` prints on the edge's console.

   The signing step refuses a seal key that was not confirmed in one of those ways. The key is never
   taken from the vault or from EVP.
6. **Distribution.** Rosters and configuration travel through the vault: over JMAP to clients and in an
   EVP `Config` frame to the edge (finding AF-15). Each end verifies them against its pinned chain, so the
   vault can delay them but cannot forge them. The receipt of ADR-001 point 4 carries the edge's
   `config_version` and `roster_serial`, so a client notices when the vault holds one back.
7. **Loss and theft.**
   - *An owner loses a device, and other owners remain:* they sign a roster without that key.
   - *The only owner loses every device:* the recovery key signs a new roster, after the 72 hours.
   - *An owner key is stolen:* the other owners, or the recovery key, remove it. The edge's audit chain
     lists every grant that key signed, for review.
   - *The recovery sheet and every owner device are lost:* the root is gone. Members keep their mail,
     because their keys do not depend on it. No account can be created, no address reassigned and no seal
     key rotated. The install must be founded again with a new roster 1, which every member's client
     accepts only through a fresh invite. The operator guide must say this before setup, in plain words.

8. **Succession gives no access to mail.** A new owner is added by a roster change. Nothing an owner key
   can sign reaches a member's keys or stored mail: it cannot unwrap a key, add a device to an account,
   reset an account's pin or send as a member (ADR-017, ADR-018).

## Alternatives

- **One shared key,** as B5.9 reads today. Simplest. Several owners then share one exportable secret, an
  owner who leaves keeps it, and theft has no remedy short of founding the install again.
- **The key on the vault host,** as `init` implies today. Then the root is the vault, and ADR-001 and
  ADR-013 protect against nothing.
- **Threshold signatures** (FROST), so that the roster is one public key. Nothing new on the wire, but an
  interactive signing ceremony and a crate that Appendix B does not list. A later option.
- **No delay on the recovery key.** Faster recovery. A stolen sheet then takes over the install at once
  and silently.

## Consequences

- **Setup changes.** The owner creates their key on the dedicated device before the vault is
  initialised, and `init` asks for the public key. One more step, and one more device, for a product
  that promises a short setup.
- **A household has one owner.** Its protection is the device's lock and the recovery sheet. A thief with
  the unlocked owner device can create accounts and reassign addresses until the key is removed. Each
  affected member's client reports a moved address within a day (ADR-001 point 4).
- **A residual on the 72 hours.** The alert and the cancellation travel through the vault. Someone who
  holds the recovery sheet and also controls the vault can suppress both. The delay protects against a
  stolen sheet alone, not against that pair.
- **Key type.** Apple's Secure Enclave holds only P-256 keys, so an Ed25519 owner key on iOS is protected
  by the keychain, not by the enclave (finding AF-25). Whether owner keys should be P-256 for that reason
  is a question for the B6.9 review and the T41 spike.
- **No organisation recovery in V1** (ADR-017). Finding R-36 closes with it.
- New contract elements at M0: the roster, the recovery key, the roster serial in every owner signature,
  and the `Config` frame.
- Tests: a roster signed by fewer than the threshold is refused; a recovery-signed roster is refused
  before 72 hours and after a cancellation; a configuration whose seal key was not confirmed cannot be
  signed; a signature under a removed owner key is refused from the next roster on.

## Revisit trigger

The cryptographer's review; the first install with more than one owner; the T41 result on hardware key
storage; any wish to run `init` with no owner device at hand.
