# Deployment plan of the first install

For the operator of the first install: one edge on a rented VPS, one vault on a NAS or a small server, two mail domains, named to the CTO.

| Page | What |
|---|---|
| [dns.md](dns.md) | every DNS record, the order, the checks, moving a domain that has mail elsewhere |
| [edge-host.md](edge-host.md) | the VPS |
| [vault-host.md](vault-host.md) | the NAS or small server |

## What this plan is worth today (2026-12-30)

- **It is a plan. Nothing in it has been done or tried,** and no agent may do it: DNS, hosts, accounts and live keys are the owner's (gate G5, B11.2; `CLAUDE.md`).
- **No real edge and no real vault can start today.** A release refuses to start, because the way to its keys is not built or not decided (SCR-074; T13d2b; O-31; O-33).
- Most texts named here are accepted "for building with disposable test keys only". None of them approves real mail. *Proposed*, *judgment*, *worked out* and *general practice* mark what is less than accepted.
- The commands are those of SCR-086 and SCR-078 and not of a run. SCR-104 later changes `--data /data` to `--vault /vault`.
- Names and addresses are examples. **Never write the real ones into this repository;** it is public.
- **The first version cannot erase the mailbox of a member who has left;** the mail stays on the vault's disk until an erase exists (card [T35b](../../plan/tasks/T35.md)).
- **NOT SPECIFIED** marks a gap. It is listed below with who owes it, and it is not filled here.

A short reference such as B5.12 is a section of [`spec/SPEC.md`](../../spec/SPEC.md), SCR-086 a file in [`scr/`](../../scr/), T45 a card in [`plan/tasks/`](../../plan/tasks/), H15 and O-31 an open decision ([`adr/000-decisions.md`](../../adr/000-decisions.md), [`spec/crypto.md`](../../spec/crypto.md)).

## The order of the whole

No accepted text has this order as one list. It is *worked out* from B3.2, SCR-003, SCR-078, SCR-086, T44 and T45.

| # | Step | Who | Page | Waits today for |
|---|---|---|---|---|
| 1 | The owner's decisions (checklist below) | owner | here | the owner |
| 2 | Look at both machines before paying or building: TPM, port 25, reverse DNS, kernel and Landlock, subfolder mounts, `fsync` | owner, with the operator | edge 2, vault 7 | – |
| 3 | A whole rehearsal with disposable keys and without real domains | agents, on test machines | – | T45b, T45c, T45d |
| 4 | Prepare the vault: folder, engine, clock, the machine's snapshots off for it; `init vault`; the first owner | owner | vault 1 to 4 | T44e1, T44e3, T45c, SCR-104's cards |
| 5 | Prepare the edge: users, folders, firewall, clock, swap off | owner | edge 2 to 5 | T45b |
| 6 | The tunnel between them | owner | edge 6 | the WireGuard gaps |
| 7 | Keys on the edge; the owner signs the configuration; both hosts get it | owner | edge 4 | T13d2b, WB-09 |
| 8 | DNS round 1 **without the MX**, and reverse DNS | owner | dns 1, 2 | the host's address |
| 9 | DNS round 2, compared with the edge's console | owner | dns 1, 2 | the command that shows the keys (T13, D-9) |
| 10 | Start the vault, then the edge | owner | vault 4, edge 7 | steps 4 to 7 |
| 11 | Accounts, addresses and devices of all members | owner, members | dns 4 | T44e1 and the invite cards |
| 12 | A first backup, and one restore as a trial | owner | vault 6 | T30a, T30b |
| 13 | **The approval for real mail** | owner | here | the conditions below |
| 14 | A domain that receives no mail: MX, `doctor` on both hosts, active, the two tests | owner | dns 3 | T44c3, T44d1 to T44d4 |
| 15 | Some days of watching | owner | – | – |
| 16 | A domain that receives mail elsewhere, if there is one | owner | dns 4 | **not moved until the CTO has ruled how** |
| 17 | Time to live up; backups each night; after a month `p=quarantine` | owner | dns 3, vault 6 | – |

Step 13 stands before the first real MX, because a domain that is active takes real mail and cannot be made inactive again (SCR-003, part a). Why step 16 waits: [dns.md, section 4](dns.md#4-moving-a-domain-that-already-receives-mail-elsewhere).

After that, an upgrade is: backup, new version, start, `doctor`; the vault first, then the edge (T45c, item 6, for the first part; the order of the hosts is *judgment*). It is held as a whole for the question on INV-15 (T45c, item 7).

## Only the owner can do this

- [ ] **Choose and pay for the edge host** (H15). It needs a TPM or a qualified virtual TPM, port 25 open in both directions and reverse DNS. *Recommended:* ask the provider about all three in writing before paying.
- [ ] **Confirm the vault's machine** (H7) after the checks of [vault-host.md, section 7](vault-host.md#7-what-to-measure-on-the-machine-before-real-mail).
- [ ] **Choose how devices reach the vault** (H6). *Recommended:* the private network only (SCR-101, point 10).
- [ ] **Choose the device that holds the owner key** (H21), and keep that key away from both hosts.
- [ ] **Say who holds the key that signs releases** (H39).
- [ ] **Decide what unlocks the vault's login secret after a restart** (O-33).
- [ ] **Name the outside mailbox** for the test mail (SCR-086).
- [ ] **Agree to the terms of a free certificate authority and name a contact,** then have the account made (SCR-079). Not before.
- [ ] **Say whether the web page is wanted now.** *Recommended:* later (decisions log, 2026-12-29: "The first real install does not wait for the web page"). Mail works without it, and each part that is left out is one less to go wrong.
- [ ] **Say whether anything else sends mail for either domain** (dns 4).
- [ ] **Say whether a domain receives mail elsewhere today,** to the CTO and not in this repository.
- [ ] **Look at the terms of the block lists** if `doctor` is to ask them (T44).
- [ ] Enter every DNS record and the reverse names.
- [ ] Order the machine, and open port 25 with the provider.
- [ ] Make the live keys, sign the configuration and put it on both hosts (WB-09).
- [ ] Set each domain active, after `doctor` has passed on both hosts.
- [ ] **Approve carrying real mail.**

## Before real mail

| Condition | Source | Card |
|---|---|---|
| The logins are out of the mail program's reach | SCR-102, O3; SCR-104 | T22d3b (merged, 271), T28d, T28e1, T30a, T30b, T44e3, T45c; the follow-up of T44d1 |
| The firewall holds `edge-smtpd` to the resolver | SCR-102, O4 | T45b |
| Receiving works at all: KeyBundles at the edge, the address parser, the replies, staging, the clock that once stood far ahead | SCR-003, "Is part a enough to receive?" | SCR-004 part b; T12d (merged, 252); SCR-107; T17d |
| Sending works at all | SCR-003 | SCR-003 part b (proposed); T24 |
| Domains and addresses are accepted for more than test installs | SCR-003, status | the CTO |
| The rules for outgoing mail, and for mail after a restore | SCR-005 | T24e, T25d |
| A restored vault can go on receiving for members who changed devices or keys | SCR-078, "Open" | a request of its own |
| `doctor` treats unlimited ports as a failure | SCR-102, O5; SCR-086 | T44d4 |
| The owner has been asked whether the key behind the list of addresses may lie in a file on the edge (P8) | SCR-088 | the CTO asks |
| Who can restart `vault-auth` is ruled | SCR-103 | – |
| The length of the envelope that the vault learns is ruled | SCR-004, part a (O6) | the CTO |
| One real start of both hosts, with a power cut of each | T45d | T45d |
| The owner has answered on INV-2 for the key that stages a received message | SCR-107, status | – |
| The owner has answered K-O2: until then nobody can enrol in the real program | SCR-004, part b | – |
| The listener for the apps is accepted for more than test installs | SCR-112, status | T38; O-31 |
| The review of the cryptography | B6.9; decisions log, 2026-12-30: no paid review, a second pass by Fable 5.2, and everything stays marked "not reviewed by a human cryptographer" | – |

This table is what was found, not a promise that it is all.

## Not specified yet

Every gap that the three pages mark, and those that belong to no page.

| Gap | Owed by | Page |
|---|---|---|
| **How a domain with live mail is moved without a time in which mail is refused for good** | the CTO; SCR-086 or SCR-003 | dns 4 |
| Whether the MX is entered in round 1 or last | the CTO (SCR-086) | dns 2 |
| The command that shows the DKIM public keys | a request (T13, D-9) | dns 1 |
| The address record of `mail-api` | the CTO (SCR-086) | dns 1 |
| Bringing in the old mail of an old provider | the CPO, then the CTO | dns 4 |
| The edge's sealed key file | the request on the key file (T13, D-4); T13d2b | edge 2 |
| Time servers | T45b | edge 2 |
| Modes of the two spool folders | T45b | edge 4 |
| The command for the store of outgoing mail | T24f | edge 4 |
| How the signed configuration gets onto a host | WB-09 | edge 4 |
| The text of the firewall | T45b | edge 5 |
| Which resolver, and where | the CTO; T45b; G3 | edge 5 |
| WireGuard's port, inner addresses, packet size, keepalive | T45b, T44e | edge 6 |
| WireGuard's keys: who makes, keeps and changes them | the CTO; no card | edge 6 |
| The certificate of port 25 | a request (T13, D-5); T48b | edge 7 |
| The base image and its digest | the CTO at G3 | vault 4 |
| A new image by hand while there is no signed update | a request on INV-15 and FR-18 (T45c) | vault 4 |
| The vault's certificate for the apps in a release | a request (O-31) | vault 5 |
| The mapping of 443 on a real host: the address, who makes it, and whether 8443 on the WireGuard address stays beside it | the CTO (T45c); the owner (G5, H6) | vault 5 |
| Whether an install with real mail takes mail while port 25 has no certificate file | the CTO, in SCR-111 | edge 7 |
| Who makes the key that signs the list of addresses | a request (SCR-003, O8) | – |
| The members' private network | the owner (H6), then the CTO | vault 5 |
| How to prove that the machine's `fsync` tells the truth | the CTO; no card | vault 7 |
| The vault's keys at rest, and what unlocks the login secret | O-31, O-33 | vault 4 |
| The size of the edge's spool | E-8; ADR-008 (proposed) | edge 2 |
| Enrolment and recovery in public mode | a request (SCR-101, point 10) | vault 5 |
| The way of `inkfoldmail-admin` into a running vault | SCR-093 (reserved, not written; named in SCR-079 and T30); T30f | – |
| Who tells the operator that a program stopped | the health card (T15g, OP-7) | – |

**Texts that disagree, for the CTO.** B1.3 has containers on both hosts, T45's ruling has plain services on the edge for the first install (this plan follows T45). SCR-055 lets the edge open the mail connection, a table of SCR-086 says the vault does (this plan follows SCR-055). T45c still has the folders from before SCR-104 (this plan follows SCR-104). T45c, item 4, has no mapping of the private network's 443, which SCR-112, decision 5, has (this plan follows SCR-112). SCR-111, sentence 5, has an edge without a certificate take mail without TLS, against the CTO's decision of 2026-12-30 ([edge-host.md](edge-host.md), section 7). B3.1 says that in tailnet mode `edge-gate` does not run and `edge-public` binds port 443; T45b gives `edge-gate` a unit and `edge-public` none, while this plan recommends the private network. SCR-086 enters the MX in round 1, this plan last ([dns.md](dns.md), section 2).
