# ADR-015: Edge keys at rest: sealed to a TPM

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-06 and R-14
  (`docs/company/directives/2026-12-28-architecture-decision.md`). The text here has not been accepted.
  Needs the B6.9 cryptographer review. The choice of host falls under gate G5.
- Resolves: findings AF-06 (b) and R-14. Related: ADR-001, ADR-016, ADR-019.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: SG-05, SG-14, ST-05, ST-11, ST-17,
  RS-09, RS-11, RS-16, FX-12, FX-22, FX-23, FX-41, FX-48, FX-56. Amended after the review of the
  fixes: VB-02.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

## Context

The edge holds private keys: TLS, DKIM, the edge seal key, the submission keys and its EVP credentials.
The spec says there are "no keys at rest on the edge" (B2.1, adversary A3) and also has `edge-keyd` read
"the sealed key file" (B3.1) without saying what seals it. On an ordinary VPS the unsealing secret would
sit on the same disk, so a copy of the disk would yield every key.

The CEO decided: one restart-capable deployment in V1; a TPM, or a qualified virtual TPM, tied to the
approved boot state; the edge must restart without the vault; a disk copy alone must not unlock it; no
vault-only boot and no plaintext fallback in V1; operator recovery after hardware replacement is tested.

## Decision

1. **The key file is sealed to a TPM 2.0.** `edge-keyd` unseals it at start, with no network and nobody
   present. The TPM may be physical, or a virtual TPM that qualifies under point 4.
   The key file changes every week, when a submission key is added or dropped (ADR-006). It is replaced
   only by writing a new file, syncing it and renaming it over the old one, so a power cut never leaves a
   file that does not unseal. The old file's blocks stay on the disk until they are overwritten, and the
   TPM may still unseal an old copy. Destroying a key by dropping it from the file therefore holds only
   against a later reader of memory, not against someone who controls the running host and can read its
   raw disk (ADR-006 point 3).
2. **Bound to the approved boot state, through a signed policy.** The sealing policy does not name raw
   measurement values, which change with every kernel update. It accepts any boot measurement that the
   release signing key has signed for the edge image. A signed update keeps the keys usable. Any other
   change to the boot chain does not unseal them. Linux documents one way to do this: bind the seal to
   a signing key over the measurement of the kernel image (PCR 11), together with the Secure Boot state
   (PCR 7), and leave out the firmware measurements (PCRs 0 and 2), which change with firmware updates
   (`spec/facts.md`, D20). `spec/crypto.md` fixes the exact policy.
   The release signing key that signs boot measurements is a long-lived key under gate G5, separate from
   the keyless signature of B10.5. Who holds the live key is the CEO's decision (H39). The build uses
   disposable test keys. A change of this key arrives in an update signed by the old key, which seals the
   key file again under the new one.
3. **No fallback.** There is no key released by the vault, no key in plain form on disk, and no
   passphrase prompt. If unsealing fails, `edge-keyd` does not start, the edge answers nothing on port
   25 (senders retry), and the edge alerts the operator directly (ADR-016, point 5).
4. **What makes a virtual TPM qualify.** All of: it is a TPM 2.0 visible to the guest; measured boot is
   documented; its state survives stop and start; and its state is not contained in a disk snapshot,
   backup or image that someone with only the disk could copy. `inkfoldmail init` refuses a host with no
   TPM, and `doctor` proves seal and unseal across a reboot before the edge goes live. `doctor` cannot
   see from inside the guest whether a snapshot carries the TPM's state. That property is taken from the
   host's own documentation and recorded in a list of supported hosts; a host that does not document it
   is not on the list.
5. **What this does and does not protect.** It protects against a copied, seized or discarded disk. It
   does not protect against the hosting provider, which runs a virtual TPM and can read the memory of a
   running guest. The threat model says so in those words.
   Every signed release stays accepted. There is no release counter, so an older signed image still
   unseals the keys. That is within this record's stated adversary, a disk alone: a disk without its TPM
   unseals nothing, whichever image is started. Someone who holds the whole machine with its TPM is
   outside it, and could start an old signed release that has a known hole.
6. **Hardware replacement loses the keys, by design.** A new machine has a new TPM. Recovery is an edge
   re-key: new keys, a new seal epoch signed by an owner (ADR-014), a new DKIM selector in DNS, and the
   pin store and route table rebuilt from signed records (ADR-001 point 7, ADR-013 point 9). No backup
   of the edge's private keys exists anywhere in V1.
   - *When it applies.* When the volume or the TPM is lost. A pin store without its TPM is discarded. If
     the vault sees the edge's audit head go backwards, or a receipt's `store_head` behind the vault's
     copy, it alerts every owner and the edge is treated as re-keyed.
   - *The roster.* The owner's tool gives the edge the current roster directly, over the channel of
     ADR-014 point 5. The edge accepts no older roster. The roster handed over is in force at once in
     two cases only: it is signed by owner keys and leaves the recovery keys alone, or it is a delayed
     roster that a receipt already showed as in force. Any other delayed roster waits 72 hours at the
     rebuilt edge, counted from the hand-over, and the edge serves only after that. ADR-014 has the
     detail. Senders' servers defer mail meanwhile.
   - *What the owner confirms.* In one step and one way, the edge's seal key, its EVP certificate key and
     its WireGuard key. All three are listed in the owner-signed configuration, and the vault pins the
     edge from there only. After a hardware replacement the SSH host key is confirmed again from the
     console before it is used.
   - *The old seal epoch* ends as *retired* when the hardware was lost, or as *compromised*. The
     configuration says which.
7. **Mail already accepted survives the loss of the TPM.** A spooled record can be delivered to the vault
   without any key from the lost TPM (ADR-019 point 9). If the volume is lost, the spool is lost with it,
   which is accepted for the pilot only (ADR-019 point 9). Two things are lost with the TPM:
   - *The protected return path of records still in the spool.* If such a record later fails for good, no
     failure notice can be sent. This is an exception to the CEO's rule to preserve protected return-path
     data for failure notices. It is accepted for the pilot. Before primary mail, the design of the
     second store (ADR-019 point 9) must also keep the return path.
   - *`edge-out`'s record of submission ids and of each recipient's outcome* (ADR-018 point 6). It is
     encrypted under a key in the key file, so the edge can no longer read the ids and reports nothing
     about them. The vault splits them:
     - *Relayed, with no final outcome on the vault.* The vault marks it "outcome unknown" and does
       not send it again. The client shows that the message may or may not have gone out, and the
       sender chooses whether to send again. A `Submit` that got no answer counts as relayed.
     - *Never put in a `Submit`.* It is sealed to a submission key the edge no longer holds, so it
       fails with `key-expired`, and the client seals it again to the new key (ADR-006 point 4).
       That is safe, because no edge ever had it.

     The vault makes the same split whenever a seal epoch ends, as retired or as compromised, and in
     ordinary running when a submission key has been destroyed (ADR-006 point 4). It also marks
     relayed submissions "outcome unknown" when the edge reports that it has lost its outbound
     record while the seal epoch goes on.

## Alternatives

- **The vault releases the unsealing key when the edge starts.** This was the architect's recommendation
  in step 0. Excluded by the CEO: an edge that reboots while the vault is away would stop receiving,
  which breaks the 14-day promise.
- **Keys on disk, and a corrected threat model.** Excluded by the CEO.
- **A backup of the key file sealed to the owner's recovery sheet.** Would avoid the DNS change after a
  hardware swap. It would also make that sheet unlock the edge's keys, which widens what one piece of
  paper can do. Left out of V1.
- **An attested confidential VM** (SEV-SNP). The spec places this later (B8).
- **Seal the return path to a vault key.** It would survive the loss of the TPM. Rejected for now, because
  it changes the sealing format while that format is being frozen (H41: decided by the CTO, awaits the CEO's yes).
- **A release counter in the TPM,** so that an older signed image does not unseal. Not added: the stated
  adversary is a disk alone, and a disk alone cannot use an older image (point 5).

## Consequences

- **Fewer hosts qualify, and none is free.** The edge needs port 25, reverse DNS and a qualifying TPM
  together. The check of 2026-12-28 (fact D20, from documentation only) found no host that offers all
  three without a request or an open question, and no free offer. The nearest: AWS EC2 (the virtual TPM
  is fully documented; port 25 needs an approval that can be refused; about 41 USD a month at 4 GB),
  Exoscale (measured boot and snapshots are undocumented; about 12 to 42 EUR a month) and OVHcloud
  dedicated servers (port 25 open by default; the TPM is reported in a forum post only; from about 65 EUR
  a month). Exoscale does not qualify under point 4 until it documents measured boot and what a snapshot
  carries. Two cheap and common choices, Hetzner Cloud and netcup, have no virtual TPM at all. The host
  is the CEO's decision under the money rules, and no qualifying host fits the current cap of 0 dollars.
- **Vendor advice is not followed on one point, on purpose.** Hosts and Linux guides advise keeping a
  recovery key outside the machine. Point 6 keeps none: recovery is an edge re-key. The reason is
  point 3, no fallback.
- **Reaching the TPM needs software this project does not have yet.** Either a crate or the operating
  system's own tools. That is a dependency decision for gate G3 and is not made here.
- **Updates need signed measurements.** Every edge image release carries its signed boot measurements,
  and the release process gains that step.
- **A runbook and a test for hardware replacement.** The test replaces the TPM under a running install
  and shows that mail flows again and that every accepted message is accounted for. "Accounted for" means
  delivered, still spooled, bounced, or removed with an audit entry and no notice. The count is made
  against the list of what the edge handed over and the edge audit chain (ADR-019 point 7).
- More tests: a power cut at each step of replacing the key file leaves a file that unseals; a pin store
  that outlived its TPM is discarded; at a re-key an older roster is refused, an owner-signed roster
  that leaves the recovery keys alone is in force at once, and a delayed roster that no receipt showed
  as in force waits 72 hours from the hand-over; the vault refuses an edge whose EVP or WireGuard key is
  not in the owner-signed configuration; an audit head that goes backwards alerts every owner; after a
  TPM loss, and after the edge reports a lost outbound record, the vault marks each submission it
  had relayed without a final outcome as "outcome unknown", none of those is sent again unasked, and
  one it had never put in a `Submit` fails with `key-expired` after a TPM loss and is sealed again;
  a relayed submission that gets `key-expired` from a new edge is "outcome unknown".
- The spec text changes through `scr/002` (threat model and architecture) and `scr/007` (cryptography).
- Demonstration 1 of the CEO's five (reboot on day three of a vault outage) depends on this record.

## Revisit trigger

A host that documents all of point 4 and offers port 25 without a request; a host that offers
attestation with port 25; the first seal and unseal proved on a real machine; a first real hardware
replacement.
