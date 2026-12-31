# SCR-086: What `doctor` holds up, and the first DNS records

- Status: **accepted by the CTO under the CEO's delegation on 2026-12-29 at `20b5da0`,** "for building with disposable test keys only; not reviewed by a cryptographer". His read was of the whole text, "long rows cut at 520 to 800 characters". **The changes of 2026-12-30 are accepted by the CTO under the CEO's delegation on 2026-12-30, after his read of the whole delta from `20b5da0`; for building with disposable test keys only; not reviewed by a cryptographer.** They all come after the Fable 5.2 review at `5563e155`:
  - *decision 1:* three rows (the Landlock floor, the port report, the version marks) with a paragraph on them; the TPM row's card;
  - *decision 4:* the selectors with the day (T13, D-8); two mail domains in one install;
  - *tests* 1, 3, 4 and 8; the names of the cards in "Effects elsewhere"; two new points under "Open questions" and one that is answered.

  What the CEO keeps is in "Human review needed". Nothing is built. `spec/SPEC.md` is not edited here
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** where decision 1 says `--data /data`, [SCR-104](104-the-login-records-leave-data.md), change 8 (accepted), governs: `--vault /vault`. The lines are not rewritten.
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. A Fable 5.2 check of pull request 125 at `5e992209`: "accept after changes". The changes are worked in; a delta check at `13151b0` says "accept", its points are worked in too, and two more, at `91bfaff` and `20b5da0`, say "accept". A review of the whole pull request at `5563e155` (2026-12-30): "approve after fixes"
- Spec sections changed: B0.6 (one line), B2.1 (A16), B5.10 ("Domains"), B5.12 (`init`, `doctor`). It changes the text that [SCR-040](040-doctor-not-checked.md) (accepted) gave B5.12
- Protected parts touched: none. `doctor`, B5.10 and B5.12 are not in the list of B0.9, and no invariant changes
- Human review needed: the CTO. **The CEO's:** the records of the real domain (G5), and a mailbox outside the install for the test mail
- Sources: card [T44](../plan/tasks/T44.md), OP-7, 8, 9, 12, 15, 16, 19 and 22; SCR-021, SCR-040; SCR-082 (accepted, pull request 117); [SCR-079](079-web-address.md) (accepted); finding AF-24; RFC 6376, 7208, 8463 and 9989 (`vectors/third-party/authcheck/`)

*Observed*: read in the named text. *Worked out*: a step of logic. *Judgment*: an opinion. *Recalled*: from memory. Nothing was run and no DNS was asked.

## Summary

"`doctor` blocks start on a failed check" (B0.6), but five of its checks need a system that already runs (port 25, WireGuard, the EVP round trip, the certificates, the test mail), and a stranger can make others fail. This request sorts the checks into three sets: *start*, *active* and *advice*. It lets `doctor` run on each host, drops the probe service, and gives the values of the first DNS records.

**Why now:** by SCR-040 a run exits with 0 only if no line is NOT CHECKED YET. Without this request no domain becomes `active` before MTA-STS, TLS-RPT and TLSA are built, which the first install can do without.

## Decision 1. Three sets

| Set | Command | What a failure does |
|---|---|---|
| **Start** | with `--before-start` | The services of this host are not started |
| **Active** | without it | The domain stays `pending`. Nothing that runs is stopped |
| **Advice** | without it, in the same run | A line, and no effect on the exit code |

**The command lines, and there are no others** (one line each; brackets mean optional):

```
inkfoldmail doctor --host edge --before-start
inkfoldmail doctor --host vault --data /data --before-start
inkfoldmail doctor --host edge --domain <domain> --edge-ipv4 <address> [--edge-ipv6 <address>] --resolver <address> --port25-to <name> [--dnsbl-zen <zone>] [--dnsbl-barracuda <zone>] [--dnsbl-spamcop <zone>]
inkfoldmail doctor --host vault --data /data [--web-name <name> --ca-account <uri> --edge-ipv4 <address> [--edge-ipv6 <address>] --resolver <address>]
```

T45b's unit has the first one, T45c's service the second, letter for letter. On the vault, `--ca-account`, `--edge-ipv4` and `--resolver` are required together with `--web-name` and refused without it, because only the web checks use them (*ruled by the CTO, 2026-12-29*). An option of the other host, or one that is missing, gives exit code 2; only a missing `--port25-to` is a FAIL (decision 3). Until T44d4 is merged, the forms that the program has today hold, `doctor --data <dir>` of T44d1 among them; T44d4 changes them to these.

**The rule for "start":** only what can be read on this host, without the network. So neither a block list, nor a DNS server, nor a time server can keep a mail server down after a power cut (OP-8). *Judgment*, high confidence.

| Check | Edge | Vault | Set | Built by |
|---|---|---|---|---|
| The signed configuration is there and valid | yes | yes | start | T44d4 |
| The four socket directories and the spool: owners and modes | yes | – | start | T44d4 |
| The TPM opens the key file | yes | – | start | T44d4, from T13d2b on (below) |
| The Landlock floor of each program of this host (SCR-099) | yes | yes | start | T44d4 |
| The version marks of the signed configuration (SCR-033) | yes | yes | start | T44d4 |
| Files, owners and modes; no unfinished restore | – | yes | start | T44d1 |
| MX; reverse DNS on IPv4 and IPv6; SPF; DMARC | yes | – | active | T44a |
| DKIM: both selectors match `edge-keyd` | yes | – | active | T44c3 |
| Port 25 out | yes | – | active | T44d3 |
| Clock | yes | yes | active | T44d2 |
| WireGuard | yes | yes | active | T44d2 |
| EVP round trip | – | yes (the vault dials) | active | T44d3 |
| Web address, CAA (SCR-079) | – | yes | active | T44c1 |
| Web certificate, port 443 (SCR-079) | – | yes | active | T44c2 |
| Certificate of port 25, more than 14 days | yes | – | active | T44d4 |
| Spamhaus ZEN, Barracuda, SpamCop | yes | – | advice | T44a |
| MTA-STS, TLS-RPT, TLSA | yes | – | advice | T44c4 |
| The age of the last backup; free space | – | yes | advice | T44d1 |
| The port report: which programs have their ports limited, for TCP and for UDP (SCR-102) | yes | yes | advice; **before real mail a failure** | T44d4 |

**No check is without a part.** An active or start check whose part is not merged gives no PASS, so no domain becomes `active` before T44c3, T44d1, T44d2, T44d3 and T44d4 are merged. That is meant: these are the checks that every install needs. The advice lines may come later.

- **The four web lines do not hold up an install without the page:** without a web name they are `NOT CHECKED` (decision 2), and T44d4 prints them so until T44c1 and T44c2 exist. With a web name and without those parts they are `NOT CHECKED YET`, and the run ends with 1.
- **The three rows of 2026-12-30** (*ruled by the CTO, 2026-12-30*):
  - *The floor.* A program that needs a newer Landlock than this kernel has refuses to start (SCR-099), so this is FAIL and names each such program. How `doctor` learns the ABI is open (SCR-099, O4).
  - *The port report.* `WARN` where a program's ports are not limited, with the sentence that the firewall is then what holds (SCR-102, decision 2). It is advice in test installs. **Before real mail it is a FAIL** (SCR-102, O5).
  - *The marks.* FAIL in the cases in which `load()` refuses: a mark that is missing or misshapen, a file older than a mark, or another file of the same version. *The drafter's reading:* a file that is newer than a mark is no failure, or no new configuration could ever be started. Marks that differ from each other only because one program has not started since are named in the line and hold nothing up; SCR-033 says of that report that it "stops nothing". `doctor` runs as root for this, because each mark's directory has mode 0700 (SCR-033).
- **The TPM line joins the start set with T13d2b,** which makes the sealed key file. Before that there is no such file and the set does not have the line: such an install has disposable keys only and carries no real mail.

- **T44d1 prints one line "Backup" today.** With this request it splits: an unfinished restore is start, the age of the last set is advice.
- **The clock is not in "start",** though a wrong one breaks proofs and certificates: right after a power cut chrony has not reached its servers yet (*worked out*), and B3.3 already has "Health is degraded past a 1 s offset".
- **The backup is advice,** because an install that has just begun has none.
- **Block lists as advice.** A listing is out of the operator's hands, and by SCR-040 it is not even looked at unless a zone is given. *The cost:* a domain becomes `active` while the edge is listed, and its first mail is refused somewhere. The test mail of decision 3 shows part of that. *Judgment*, medium confidence.

**Who enforces "start".** B3.2 has no step for it. The edge: a systemd unit of type `oneshot` that runs the command, and that the service units require. The vault: a service in the Compose file that the two others wait for. A service that crashes and is started again does not ask a second time. The programs refuse a bad configuration by themselves in any case (INV-8).

## Decision 2. The words

SCR-040 has four outcomes, and the exit code follows from the words alone. That stays. **One word is added: `WARN`,** for the advice set only.

- An advice check that fails, gets no answer, or cannot be made by this version prints `WARN`, with the text that it would have had.
- The exit code is 0 when a line was printed for every check of the set that was asked for on this host, and each is PASS, WARN or NOT CHECKED. It is 1 otherwise, and 2 for a wrong command line.
- The closed list of NOT CHECKED gets **one more case**: no web name was given, for the four web checks. The page is off by default (SCR-082). The two cases of SCR-040 stay.
- TLSA for a zone that is not signed, or for a resolver that cannot say (SCR-021): `WARN`, with a text that says it (OP-12). Nothing needs to trust the resolver's word.

## Decision 3. `doctor` runs on each host, and there is no probe

- **On each host** the same program checks that host (OP-9), with `--host`. No new frame in EVP, which B0.9 protects. The other way, the edge's facts carried to the vault, would make one report and a new protocol.
- **A domain may become `active`** when both runs, the edge's for that domain, ended with 0 and the two steps below are done. That they were on the same day is **the owner's word**: nothing checks it. An owner sets it, by an audited call (OP-22). No program believes another program's word for it.
- **Port 25 out:** a TCP connection from the edge to port 25 of a host that the operator names (`--port25-to <name>`), which must answer with `220`. Then `QUIT`. Without the option it is a FAIL and not NOT CHECKED: whether a provider blocks port 25 is the first thing that must be known.
- **Two checks leave `doctor`** and become steps of the operator's guide, because this program cannot see their result (OP-15, OP-16):
  - *Port 25 in:* from a network that is neither the edge's nor blocked for port 25, connect to the edge and see its `220`.
  - *The test mail:* send one message to a mailbox outside the install, and one back. A person reads the first one's `Authentication-Results`: `spf`, `dkim` and `dmarc` say `pass`.
- *What it costs:* no program proves these two. "The project's opt-in probe" is "a service someone must run" (finding AF-24): a host, money, and a new program. *Judgment*, high confidence for the pilot. T50's daily canary later repeats the test mail.

## Decision 4. The first DNS records

For `example.org`, with the edge `mx1.example.org` at addresses of RFC 5737 and 3849. The keys are cut short.

**One install may have more than one mail domain** (the first has two: the CEO, 2026-12-30). The first domain that is given to `init` also carries the names of the machines.

| Once for the install | Once for each mail domain |
|---|---|
| the edge's `A` and `AAAA` (`mx1.<first domain>`) | the MX, and it always names that one host |
| SPF at the edge's own name | SPF at the domain |
| the reverse name of both addresses, at the edge's provider | DMARC |
| the web name with its `A`, `AAAA` and CAA (SCR-079: one web name) | two DKIM names with that domain's own two keys (T13d2a) |

`doctor --host edge` runs once for each domain, with that `--domain`, and each domain becomes `active` by itself.

**Round 1,** before the edge has any key:

```
example.org.         MX   10 mx1.example.org.
mx1.example.org.     A    192.0.2.10
mx1.example.org.     AAAA 2001:db8::10
example.org.         TXT  "v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all"
mx1.example.org.     TXT  "v=spf1 a -all"
_dmarc.example.org.  TXT  "v=DMARC1; p=none"
```

At the edge's provider, not in the zone: the reverse name of both addresses is `mx1.example.org`.
With the web page: `A` and `AAAA` of the web name (SCR-079, change 4).

A second domain, `example.net`, adds only these to round 1:

```
example.net.         MX   10 mx1.example.org.
example.net.         TXT  "v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all"
_dmarc.example.net.  TXT  "v=DMARC1; p=none"
```

**Round 2,** when the edge shows its public keys and the vault has its account at an authority:

```
s20270115e._domainkey.example.org.  TXT  "v=DKIM1; k=ed25519; p=<44 characters>"
s20270115r._domainkey.example.org.  TXT  "v=DKIM1; k=rsa; p=<first part>" "<second part>"
```

the same two names below `_domainkey.example.net.` with the keys of `example.net`, and the CAA records of the web name (SCR-079, change 4).

| Record | Why this value |
|---|---|
| One MX | One edge. No second MX of somebody else: mail there would not be sealed. `init` tells the operator to remove any other |
| SPF with addresses | No DNS lookup, so none of the ten is used |
| `-all` | Only the edge sends for this domain. **`init` asks first, for each domain, whether anything else sends mail with it** (a newsletter, a shop). If so it prints no SPF record and says that the operator must add the edge's addresses to the one there is, because more than one record is a `permerror` (RFC 7208, 4.5) |
| SPF at the edge's own name | A bounce has no sender, and then "the only entity available for performing an SPF check is the 'HELO' identity", and it "has an appropriate SPF record" (RFC 7208, 10.1.3) |
| `p=none`, and no `rua` | "Domain Owners usually start with 'p=none'" (RFC 9989, 5.1.4), **and the same sentence goes on with `rua`, which this record leaves out against its advice.** Reports are XML from strangers, about when and to whom this household writes, and nothing here reads them. *Judgment*, medium confidence. The cost: a failure that the test mail does not show is not noticed |
| Two DKIM names | One for each key, as RFC 8463, 6, asks ("different selectors"). `s`, year, month **and day** of the making in UTC, then `e` or `r`: one lower-case label, as T13e takes it. A second making for the same domain on the same day is refused (T13, D-8; *ruled by the CTO, 2026-12-30*). A rotation makes new names, so the old ones can overlap (B10.5) |
| The RSA key in two strings | One string of a TXT record holds at most 255 bytes ("the 255-octet maximum length", RFC 7208, 3.3), and an RSA-2048 key has 392 characters (*worked out*: 294 bytes in base64). "Strings in a TXT RR MUST be concatenated together before use with no intervening whitespace" (RFC 6376, 3.6.2.2) |

- **Later, by the owner's hand:** `p=quarantine` after a month without trouble. Not `p=reject`: domains whose people write to mailing lists "SHOULD NOT publish" it (RFC 9989, 7.4).
- **Not printed for the first install:** MTA-STS, TLS-RPT, TLSA, WKD. Mail arrives without them.
- **The time to live** is 300 seconds until the domain is `active`, then 3,600 (*judgment*).
- `init` prints and changes nothing. Whoever sets the records compares round 2 with what the edge shows on its own console: a record from a wrong place would let its maker sign as this domain.

## Text for the spec

- **B0.6:** "and `doctor` blocks start on a failed check" becomes "and `doctor` blocks start on a failed check of what can be read on that host".
- **B2.1, A16:** "`doctor` blocks start on FAIL" becomes "`doctor` blocks start on a FAIL in its start set and activation on any FAIL".
- **B5.10:** "**Domains** go from `pending` to `active` once `doctor` passes" becomes "**Domains** go from `pending` to `active` when an owner sets it, after `doctor` passed on both hosts and the operator's two mail tests were done".
- **B5.12:** the two paragraphs of SCR-040 with the changes of decisions 1 and 2; "port 25 in and out, through the project's opt-in probe" becomes "port 25 out"; the line on the test mail moves to the operator's guide; the tables of decisions 1 and 4 are added.

## Effects elsewhere

- **T44:** T44d4 brings the sets, `--host`, `--before-start` and `WARN`, and changes the lines that are there. It also builds the three rows of 2026-12-30. Until then SCR-040 is in force. The table in `main` has 19 checks; two leave and the new ones of decision 1 come.
- **T45b, T45c:** the unit and the service that run `--before-start`.
- **T34:** the call that sets `active`. **T13d2a:** the names of the selectors, and the public keys as values. **T50:** the canary.
- **SCR-001 and SCR-009** are reserved for `doctor` and not written. They build on this text.

## Tests

1. For each check: its line stands in the right set and on the right host, and nowhere else. The three tables in code and here agree, the three rows of 2026-12-30 among them. *The floor:* one program below it is a FAIL that names it, on each host. *The marks:* a FAIL when one is missing, is misshapen, is above the file, or has another hash at the same version; a PASS when the file is newer than one mark or all of them.
2. The four command lines are taken as written; each option left out, and each option of the other host, gives 2. `--before-start` opens no socket and asks no DNS, shown by a resolver that counts.
3. A FAIL in each check of "active", in turn, gives 1. Each advice check as failed, unanswered and not built gives WARN and leaves 0, the port report too while the install is a test install.
4. Only the advice checks can say WARN, the port report among them and the floor and the marks not, and only the three cases can say NOT CHECKED, for every value of every fact.
5. A missing line gives 1, for each check in turn.
6. Without a web name the four web lines are NOT CHECKED and nothing is asked. With one and no answer: FAIL.
7. Port 25 out: `220`, another number, silence, a flood of bytes against the `Budget`, no option.
8. The printed records of round 1 and 2 are byte for byte the ones above for the same input. T10's SPF and DMARC checks and its DKIM key reader accept them, for both addresses. An edge without IPv6 gives no `AAAA` and no `ip6:`. A making on 2027-01-15 gives `s20270115e` and `s20270115r`. **With two domains:** the records of the left column of decision 4 are printed once, those of the right column once for each domain; both MX name the one host; the DKIM keys of the two differ.
9. A host whose start set fails starts no service (CI, with T45b's stand-in units).

## Open questions

- **For the CTO:** block lists as advice (above); whether a household wants `rua` after all. **Before real mail:** which set the port report joins when it is a FAIL, and how `doctor` knows that the install is one for real mail. *Recommended* (*judgment*): *active*, so that it holds up a domain and stops nothing that runs. The selector names are answered (T13, D-8). **`mail-api.<domain>`,** the name under which the native apps reach the vault through the edge (B5.11), has no address record in decision 4 (*found on 2026-12-30*). *Recommended:* `A` and `AAAA` to the edge in round 1, once for the install, at the first domain.
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** no record for `mail-api.<domain>` is added to round 1 now. `init` prints the name only with the question on the access mode, and only in public mode. The question stays open. The access mode (H6) and the records of the real domain are the CEO's.
- **For the CEO:** the mailbox outside the install for the test mail; the real records.
