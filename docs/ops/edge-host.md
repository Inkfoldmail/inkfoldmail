# The edge host

Part of the [deployment plan](README.md). The edge is a rented VPS with Linux and a public IPv4 address. **Nothing here is set up yet. The real files (units, firewall, WireGuard) are card [T45b](../../plan/tasks/T45.md)'s and go under `deploy/`; this page says what they must achieve.** Example names and addresses are those of [dns.md](dns.md).

Every program behaviour on this page is what a text asks for. Most of it is not built; the [README](README.md) names the cards.

## 1. The shape: services of the host, not containers

- B1.3 promises non-root OCI images. For the **first install** the ruling is another: "edge = systemd on Debian or Ubuntu, vault = Compose" (T45, *ruled by the CTO, 2026-12-29*). The image for the edge comes later.
- The reasons (T45): a container's network can hide the sender's address, which SPF and the limits of the gate need; the tunnel, the TPM and locked memory belong to the host; and the firewall in section 5 matches on the user id of a program, which the host sees with plain services.
- Every program still runs as its own user and never as root (section 3).

## 2. What the host must have

| What | Value | Source |
|---|---|---|
| System | Debian or Ubuntu | T45 |
| Kernel | Linux 5.19 or later with Landlock switched on, or `edge-spool` and `edge-out` do not start | SCR-099 |
| Kernel, better | From Linux 6.7 the sandbox limits TCP ports; UDP ports only from Linux 7.2, and never an address. So the firewall of section 5 is needed on every kernel | SCR-075, SCR-102 |
| TPM | a TPM or a qualified virtual TPM. The edge's keys are sealed to it. No plain key file and no passphrase as a way out | decisions log, 2026-12-28; ADR-015 (proposed) |
| Port 25 | open **out** and in at the provider. Many providers block it until asked (*general practice*) | SCR-086, decision 3 |
| Reverse DNS | can be set for each address | SCR-086, decision 4 |
| IPv6 | optional. Without it: no AAAA, and nothing listens on it | SCR-086, decision 4 |
| Memory | the edge may use 96 MB + 1.5 MB for each session; sessions at most `min(300, 20 + accounts)` | B1.3 |
| Disk | room for the spool: 8 GB by default | B5.3; the number is open (E-8) |
| Swap | **off**, and no core dumps | INV-1 |
| Clock | chrony with NTS, offset under 1 s | B3.3, B5.9 |

**Look at the TPM before paying for a host.** Without one the edge cannot be started for real mail. With one it cannot be started today either: the sealed key file is card T13d2b's and is not built, and a release refuses to start without keys (SCR-074).

- **NOT SPECIFIED:** the NTS time servers. Owed by: T45b.
- **NOT SPECIFIED:** the form and the final place of the edge's sealed key file. Owed by: the request on the key file (T13, D-4) and T13d2b.

## 3. Users and groups

One user for each program; its group has the same number (`plan/status/T15g2.md`, *ruled by the CTO, 2026-12-29*).

| Program | UID and GID | What it does |
|---|---|---|
| `edge-smtpd` | 47101 | receives mail on port 25 and seals it |
| `edge-out` | 47102 | sends mail |
| – | 47103 | the tests' stranger; keep it free |
| `edge-keyd` | 47104 | holds the edge's keys |
| `edge-spool` | 47105 | keeps sealed mail until the vault has it |
| `edge-public` | 47106 | web files; **not in the first install** (T45b) |
| `edge-gate` | 47107 | passes port 443 on to the vault |

No login shell, no home, no password for any of them (*judgment*).

## 4. Folders

| Folder | Owner : group | Mode | Who uses it | Source |
|---|---|---|---|---|
| `/etc/inkfoldmail` with `config`, `owner-key`, `install-id` | root | not writable by anybody else | read by all | SCR-033, decision 5 |
| `/var/lib/inkfoldmail/<program>`, one each, with `config-mark` | the program's user | 0700 | that program | SCR-033, decision 5 |
| `/var/lib/inkfoldmail/routes` | 47105 : 47101 | 0710 exactly | `edge-spool` writes the list of addresses, `edge-smtpd` reads it | SCR-088, decision 7 |
| `/var/lib/inkfoldmail/keys` | 47105 : 47101 | 0710 exactly | `edge-spool` writes the members' KeyBundles, `edge-smtpd` reads them | SCR-004, part b, K5 (accepted for test installs only) |
| `/run/inkfoldmail` | root | 0755 | – | SCR-059 |
| `/run/inkfoldmail/spool-smtpd` | 47105 : 47101 | 0710 exactly | socket | SCR-059 |
| `/run/inkfoldmail/keyd-smtpd` | 47104 : 47101 | 0710 exactly | socket | SCR-059 |
| `/run/inkfoldmail/keyd-out` | 47104 : 47102 | 0710 exactly | socket | SCR-059 |
| `/run/inkfoldmail/keyd-spool` | 47104 : 47105 | 0710 exactly | socket | SCR-059 |
| `/run/inkfoldmail/spool-out` | 47105 : 47102 | 0710 | socket, with the cards for sending | SCR-005, section 2; SCR-059 |
| `/var/spool/inkfoldmail` with `tmp`, `ready` | `edge-spool` | see below | `edge-spool` | B5.3; SCR-042 |
| `/var/spool/inkfoldmail-out` with `store`, `tmp`, `ready` | `edge-out` | see below | `edge-out` | SCR-097 |

- The folders under `/run` are made anew at each boot by the host, before any service, and not by the services themselves (SCR-059; T45b).
- The programs check owner and mode and repair nothing: a wrong folder stops the start (SCR-059).
- **Never delete or replace `/var/lib/inkfoldmail` or either spool.** The first holds the marks against an old configuration (SCR-033), the others hold mail.
- **NOT SPECIFIED:** the mode of the two spool folders. *Recommended* (*judgment*): 0700. Owed by: T45b.
- **NOT SPECIFIED:** the command that makes the store of `edge-out` the first time. Owed by: T24f (SCR-097).
- **NOT SPECIFIED:** how the owner's signed configuration gets onto a real host, and with which command. Owed by: WB-09 (SCR-033).

## 5. Ports and firewall

### In

| Port | For | Source |
|---|---|---|
| 25 TCP | mail | B5.1 |
| 443 TCP | `edge-gate` | T45b, item 8 |
| WireGuard's UDP port | the vault dials it | SCR-055; T45b |
| SSH | the operator | T45b |

Everything else is closed, 465 and 587 too (B5.1). For IPv4 **and** IPv6. The provider's own firewall, if there is one, gets the same list (*general practice*).

### Out

Three different things hold these rows, as the third column says. Only the first and the last are firewall rules that T45b has.

| Program | May reach | Held by | Source |
|---|---|---|---|
| `edge-smtpd` (47101) | **the resolver's address and port 53, and nothing else.** UDP and TCP. Not the rest of loopback, not the tunnel, not over IPv6 either. Answers on accepted connections to port 25 pass | firewall (T45b) | SCR-102, O4; T45b, item 8 |
| `edge-keyd` (47104) | nothing | sandbox | SCR-075 |
| `edge-spool` (47105) | the vault's tunnel address, port 7443. **No other user may open that port** | sandbox; the firewall rule for the other users is T44e's | SCR-055; SCR-075 |
| `edge-out` (47102) | port 25 anywhere, and DNS | sandbox (the sandbox limits TCP ports only from Linux 6.7 and never an address; below that, and for addresses, the host's firewall holds it) | B3.1; SCR-005, section 2 |
| `edge-gate` (47107) | only the configured ports of the vault, through the tunnel | firewall (T28f's rule, T45b) | SCR-075; T45b |

- **The first row is a condition before real mail** (SCR-102, O4). `edge-smtpd` is the program that reads what strangers send. The sandbox cannot limit where it sends UDP before Linux 7.2, and never limits an address, so only the firewall holds it (SCR-102).
- The port of the resolver is the one in `edge.resolver` of the signed configuration (SCR-033); this plan takes 53.
- Test it as each user, not by reading the rules: another address, another port on loopback, and IPv6 must all fail (T45b).
- **NOT SPECIFIED:** the text of the rules and the tool. Owed by: T45b.
- **NOT SPECIFIED:** which resolver, and whether it runs on this host. B3.1 says "local DNS". For mail with DANE a resolver that checks DNSSEC is needed (SCR-041; gate G3). Owed by: the CTO, T45b.

## 6. The WireGuard link

- The **vault** dials the edge and keeps the tunnel open with a persistent keepalive, so the home router needs no open port (SCR-055; T45c, item 4).
- Inside the tunnel **`edge-spool` opens** the mail connection to the vault's port 7443, and the vault only listens (SCR-055). SCR-086's table of checks says "the vault dials" for this connection; SCR-055 is the request that decides it, and this plan follows it.
- That connection has TLS 1.3 with certificates pinned on both sides in the signed configuration (SCR-055, SCR-083, SCR-084). The tunnel alone gives nobody access.
- `doctor` wants a WireGuard handshake younger than 180 seconds (B5.12).
- **NOT SPECIFIED:** WireGuard's UDP port, the addresses inside the tunnel, the packet size and the keepalive's number (SCR-055 names 25 s as recalled). Owed by: T45b and T44e.
- **NOT SPECIFIED:** who makes, keeps and changes the WireGuard keys of both hosts. "no card owns it yet" (T13, D-12). Owed by: the CTO.

## 7. How the programs are started

Order (B3.2; SCR-074; T45b):

1. the tunnel;
2. `inkfoldmail doctor --host edge --before-start`, once at boot. If it does not end with 0, nothing starts (SCR-086, decision 1);
3. `edge-keyd`;
4. `edge-spool`;
5. `edge-smtpd` and `edge-out`;
6. `edge-gate`.

A program that comes too early tries again (SCR-059). `edge-smtpd` does not listen until it has a list of addresses from the vault that has not expired (B3.2; SCR-088). **So a silent port 25 on a new edge is no fault** until a domain is active.

Settings of each service (T45b; B10.5):

| Setting | Value |
|---|---|
| Privileges | none. Only `edge-smtpd` and `edge-gate` may bind a low port, and give that right up after the bind |
| File system | read-only but for the program's own folders of section 4 |
| Memory | no swap, no core dump; at most 546 MB for `edge-smtpd`, 64 MB for `edge-keyd`, 128 MB each for the others (*judgment*, not measured) |
| Locked memory | 64 MB for `edge-keyd`; for `edge-smtpd` no limit until T12c5 has measured one |
| Restart | always; first after 5 s, longer up to 60 s; never given up |

- The certificate of port 25 (SCR-111, accepted by the CTO under the CEO's delegation on 2026-12-31). The chain is the file `/var/lib/inkfoldmail/certificate/smtp.pem`, and no setting moves it. It is PEM, at most 65,536 bytes, 1 to 5 certificates and nothing else, the leaf first. It is a regular file, owned by root, with no write bit for group or others (for example 0644). `edge-smtpd` reads it once, at its start. A new chain takes effect at the next start: the writer replaces the file by rename and then restarts `edge-smtpd`. Its key is made by `edge-keyd` and stays there.
- An edge without a certificate file (SCR-111, sentence 5). `edge-smtpd` does not start without a chain. If the file is missing or refused, it writes one constant line with the reason and ends with its failure code, and port 25 is never listened on. So the edge takes no incoming mail until the file is right; senders queue and retry. Until card T12c2b is merged, a test-install build may start with an empty chain. The dates, the names and the match with the daemon's key are not checked at the start: they are `doctor`'s (T44d4e, not built, owed before real mail).
- **NOT SPECIFIED:** who asks a certificate authority for the chain, and how it is written to the file before the first start. Owed by: a request of its own (T13, D-5; T48b).

## 8. What must never be on this host

| Never | Why |
|---|---|
| A private key of a member | INV-2 |
| Readable mail on a disk, swap, core dumps | INV-1 |
| The edge's keys in plain form, or a passphrase in their place | decisions log, 2026-12-28 |
| The owner's signing key | it signs the configuration that this host must obey (SCR-033; *worked out*) |
| The key of the web page's certificate, or of the account at the authority | they are the vault's only (SCR-079) |
| Anything that ends the members' TLS, a web server in front of `edge-gate` among them | INV-13 |
| Backups or copies of the vault | *judgment*: the edge is the host that is expected to be attacked |
| The name servers of the mail domains | the edge must not be able to change its own CAA (SCR-079) |
| Secrets in the provider's start-up script (cloud-init) | T44, OP-20 |
| A test build (`test-install`) with real mail | SCR-074 |
| Other services | *judgment* |

A provider's snapshot of this host is no backup: it brings back an old spool and old marks (*judgment*). The edge needs no backup of mail; what it holds is on its way to the vault.

## 9. When something is down

| What | What happens | Source |
|---|---|---|
| Vault or tunnel | The edge keeps mail for up to 14 days or until the spool is full, then answers `452 4.3.1` | B3.3 |
| Edge | Senders try again for about 5 days | B3.3 |
| The list of addresses expired | `451`, and senders try again | B3.3; SCR-088 |
