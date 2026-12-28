# ADR-015: Edge keys at rest: sealed to a TPM

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-06 and R-14
  (`docs/company/directives/2026-12-28-architecture-decision.md`). The text here has not been accepted.
  Needs the B6.9 cryptographer review. The choice of host falls under gate G5.
- Resolves: findings AF-06 (b) and R-14. Related: ADR-001, ADR-016, ADR-019.
- Date: 2026-12-28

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
2. **Bound to the approved boot state, through a signed policy.** The sealing policy does not name raw
   measurement values, which change with every kernel update. It accepts any boot measurement that the
   release signing key has signed for the edge image. A signed update keeps the keys usable. Any other
   change to the boot chain does not unseal them. Linux documents one way to do this: bind the seal to
   a signing key over the measurement of the kernel image (PCR 11), together with the Secure Boot state
   (PCR 7), and leave out the firmware measurements (PCRs 0 and 2), which change with firmware updates
   (`spec/facts.md`, D20). `spec/crypto.md` fixes the exact policy.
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
6. **Hardware replacement loses the keys, by design.** A new machine has a new TPM. Recovery is an edge
   re-key: new keys, a new seal epoch signed by an owner (ADR-014), a new DKIM selector in DNS, and the
   pin store and route table rebuilt from signed records (ADR-001 point 7, ADR-013 point 9). No backup
   of the edge's private keys exists anywhere in V1.
7. **Mail already accepted survives a re-key.** A spooled record can be delivered to the vault without
   any key from the lost TPM (ADR-019). What is lost with the TPM is only the protected return path of
   records still in the spool, so a failure notice cannot be sent for those.

## Alternatives

- **The vault releases the unsealing key when the edge starts.** This was the architect's recommendation
  in step 0. Excluded by the CEO: an edge that reboots while the vault is away would stop receiving,
  which breaks the 14-day promise.
- **Keys on disk, and a corrected threat model.** Excluded by the CEO.
- **A backup of the key file sealed to the owner's recovery sheet.** Would avoid the DNS change after a
  hardware swap. It would also make that sheet unlock the edge's keys, which widens what one piece of
  paper can do. Left out of V1.
- **An attested confidential VM** (SEV-SNP). The spec places this later (B8).

## Consequences

- **Fewer hosts qualify, and none is free.** The edge needs port 25, reverse DNS and a qualifying TPM
  together. The check of 2026-12-28 (fact D20, from documentation only) found no host that offers all
  three without a request or an open question, and no free offer. The nearest: AWS EC2 (the virtual TPM
  is fully documented; port 25 needs an approval that can be refused; about 41 USD a month at 4 GB),
  Exoscale (measured boot and snapshots are undocumented; about 12 to 42 EUR a month) and OVHcloud
  dedicated servers (port 25 open by default; the TPM is reported in a forum post only; from about 65 EUR
  a month). Two cheap and common choices, Hetzner Cloud and netcup, have no virtual TPM at all. The host
  is the CEO's decision under the money rules, and no qualifying host fits the current cap of 0 dollars.
- **Vendor advice is not followed on one point, on purpose.** Hosts and Linux guides advise keeping a
  recovery key outside the machine. Point 6 keeps none: recovery is an edge re-key. The reason is
  point 3, no fallback.
- **Reaching the TPM needs software this project does not have yet.** Either a crate or the operating
  system's own tools. That is a dependency decision for gate G3 and is not made here.
- **Updates need signed measurements.** Every edge image release carries its signed boot measurements,
  and the release process gains that step.
- **A runbook and a test for hardware replacement.** The test replaces the TPM under a running install
  and shows that mail flows again and that every accepted message is accounted for.
- The spec text changes through `scr/002` (threat model and architecture) and `scr/007` (cryptography).
- Demonstration 1 of the CEO's five (reboot on day three of a vault outage) depends on this record.

## Revisit trigger

A host that documents all of point 4 and offers port 25 without a request; a host that offers
attestation with port 25; the first seal and unseal proved on a real machine; a first real hardware
replacement.
