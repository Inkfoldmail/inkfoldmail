# ADR-012: Invariants on a single VPS

- Status: Proposed, deferred from V1 (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-12. Related: ADR-001, ADR-013.
- Date: 2026-12-28. Amended the same day after the independent review (R-06, R-42).

## V1 (architect's reading of the CEO's decision, 2026-12-28)

This record is **deferred from V1**. The CEO decided to keep the edge and vault split and to support one
deployment in V1. The architect reads that as: the single-host shape is not part of V1. The CEO's text
does not name this shape, so the reading needs the CEO's confirmation. The text below is kept for a
later version. Its remarks on password guessing are out of date: ADR-017 removes the password wrap. See
ADR-020.

## Context

Deployment shape B runs the edge and the vault as separate users on one host (B0.4). Setup must warn
that this "loses host separation", but the spec does not say what that does to the invariants, three of
which are written in terms of two machines.

## Decision

Each invariant keeps its text. `spec/requirements.md` adds, for shape B, the reading below.

| Invariant | Reading on a single host |
|---|---|
| INV-1, no plaintext on the edge's filesystem or swap | Applies to the whole host: no plaintext message bytes on any filesystem, swap or core path of the machine. The vault never has plaintext either, so the canary scan simply covers every disk. Swap is off for the host, so the vault's memory budget must fit in RAM. |
| INV-9, EVP peers pinned both ways | Unchanged in substance. EVP runs over the loopback interface with the same mutual TLS and the same pins. WireGuard is omitted, since there is no network between the peers. |
| INV-10, the edge cannot read stored mail | Holds for the edge processes. Stored mail is sealed to keys that exist only on devices. One exception applies to root on the host, in any shape: root on the vault's host can guess passwords offline and unwrap the account key of a member whose password is weak (finding R-06). On a single host, that root includes the VPS provider. |
| INV-13, the edge never terminates client TLS | Holds. `edge-gate` splices to the vault's loopback listener. |
| INV-16, the edge seals only to pinned, AIK-signed bundles | Holds against a compromise of the vault's *user account*. It does not hold against root on the host, which controls the vault's signing keys, the edge seal key and the pin store together. |

**Process separation is kept in full:** one user id per process, the Landlock views and seccomp filters
of B3.1, separate systemd units, and no shared group. The vault's data directory is unreadable to every
edge user, and the edge's key file and pin store are unreadable to the vault users.

**What is lost,** which the setup warning must say in these words:

1. One compromise of the host exposes in-flight mail **and** all routing metadata, wrapped keys and
   authentication records together. On two hosts an attacker must break both.
2. Root on the host can substitute keys for *new* mail (INV-16) and forge the edge's receipts. Stored
   mail stays unreadable.
3. The VPS provider, adversary A3, becomes a party to the vault's data as well as the edge's.
4. The provider can try passwords offline against every member's wrapped keys. A member with a weak
   password can lose their stored mail to it.

**Owner signatures stay mandatory, for the one case they still cover.** The owner-signed authorisations
of ADR-001 and ADR-013 stop someone who has taken over only the vault's user account from re-pinning
keys or rerouting addresses. They do not stop root on the host. Root controls the edge processes that
check those signatures, and can read mail in flight directly.

`doctor` reports the shape. CI runs the invariant suite once in shape B, on one virtual machine.

## Alternatives

- **Drop shape B.** Removes the ambiguity. B12 item H14 records that this would exclude small
  organisations with no machine of their own.
- **Give shape B a weaker, separate set of invariants.** Two sets to test and explain. One set with a
  stated reading is simpler.
- **Run the two halves in separate confidential VMs on one host.** A real answer where SEV-SNP is
  offered, but the spec places attested edges later (B8).

## Consequences

- The invariant table gains a "single host" column, and the threat model gains a short section on
  shape B.
- The setup warning becomes a tested string, not free text.
- The load test's memory budget for shape B is the sum of both halves with no swap.

## Revisit trigger

The attested-edge feature of B8; evidence of how many installs choose shape B.
