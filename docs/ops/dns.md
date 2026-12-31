# DNS for the first install

Part of the [deployment plan](README.md): read there first what a plan is worth today. **Nothing here is entered yet, and only the owner enters it** (G5; [SCR-086](../../scr/086-doctor-sets-and-first-dns-records.md), "Human review needed").

Two mail domains, `example.org` (the first, which also names the machines) and `example.net`. One mail server, `mx1.example.org`, at `192.0.2.10` and, only if the host has IPv6, `2001:db8::10`. Replace the names and addresses; keep the forms.

**How far the source goes.** The record forms are SCR-086, decision 4. It is accepted, "for building with disposable test keys only". Its status line still calls the changes of 2026-12-30 (two domains in one install, the day in the DKIM names) "proposed until the CTO has read the delta"; the CTO's note on pull request 125 accepts that delta. *General practice* marks what comes from how mail works and not from an accepted text.

Every program behaviour on this page is what a text asks for. Most of it is not built; the [README](README.md) names the cards.

## 1. The records

The registrar's panel may want the name without the domain (`mx1`, `_dmarc`) or `@` for the domain itself. *General practice.*

### Round 1: before the edge has any key

| # | Name | Type | Value | Who produces the value |
|---|---|---|---|---|
| 1 | `mx1.example.org` | A | `192.0.2.10` | the edge's provider gives the address |
| 2 | `mx1.example.org` | AAAA | `2001:db8::10` | the provider. **No IPv6 on the edge: no AAAA, and no `ip6:` in rows 5 and 8** (SCR-086, test 8) |
| 3 | `mx1.example.org` | TXT | `v=spf1 a -all` | fixed; printed by `init` |
| 4 | reverse name of each address | PTR | `mx1.example.org` | the owner, in the **provider's** panel, not in the zone |
| 5 | `example.org` | TXT | `v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all` | `init`, from the addresses |
| 6 | `_dmarc.example.org` | TXT | `v=DMARC1; p=none` | fixed; printed by `init` |
| 7 | `example.org` | MX | `10 mx1.example.org.` | fixed; printed by `init` |
| 8 | `example.net` | TXT | as row 5 | `init` |
| 9 | `_dmarc.example.net` | TXT | `v=DMARC1; p=none` | fixed; printed by `init` |
| 10 | `example.net` | MX | `10 mx1.example.org.` | the same one host for every domain |

Source: SCR-086, decision 4, for every value.

**A domain that receives mail somewhere else today: leave its MX (row 7 or 10) and its SPF (row 5 or 8) alone and read section 4 first.**

### Round 2: when the keys are made

| # | Name | Type | Value | Who produces the value |
|---|---|---|---|---|
| 11 | `s20270115e._domainkey.example.org` | TXT | `v=DKIM1; k=ed25519; p=<44 characters>` | the key program `edge-keyd`, on the edge |
| 12 | `s20270115r._domainkey.example.org` | TXT | `v=DKIM1; k=rsa; p=<first part>` and `<second part>` | the same |
| 13, 14 | the same two names below `_domainkey.example.net` | TXT | **the keys of `example.net`**, not those of `example.org` | the same |

- The name is `s`, the day the key was made in UTC (year, month, day), then `e` or `r` (SCR-086, decision 4; T13, D-8). `20270115` is an example.
- An RSA key does not fit into one string of 255 bytes, so its record has two strings (SCR-086, decision 4). Some panels cut it themselves; check the result with `dig` either way (*general practice*).
- The private halves are made by `edge-keyd` and never leave it (B5.4; card T13d2a).
- **Compare each value with what the edge shows on its own console.** "A record from a wrong place would let its maker sign as this domain" (SCR-086, decision 4).
- **NOT SPECIFIED:** the command that shows the public halves on the edge. Owed by: a request of its own (T13, D-9).

### Only if the owner switches the web page on

It is off by default (SCR-079; SCR-082), and mail works without it.

| # | Round | Name | Type | Value | Who produces the value |
|---|---|---|---|---|---|
| 15 | 1 | `mail.example.org` | A, AAAA | the edge's addresses | the provider |
| 16 | 2 | `mail.example.org` | CAA | `0 issue "authority.example.com; validationmethods=tls-alpn-01; accounturi=https://authority.example.com/acct/1"` | the vault, when it makes its account at the authority; `init` prints the line |
| 17 | 2 | `mail.example.org` | CAA | `0 issuewild ";"` | fixed |

Source: SCR-079, change 4. The web name must differ from the mail server's name (T39b). The order is: the owner agrees to the authority's terms and names a contact; the vault makes the account; rows 16 and 17; `doctor` reads PASS for the web address and the CAA; only then the first certificate is ordered (SCR-079).

### Not entered for the first install

- MTA-STS, TLS-RPT, TLSA and WKD: "Mail arrives without them" (SCR-086, decision 4).
- `rua` in DMARC: nothing here reads the reports (SCR-086, decision 4; whether a household wants it is an open question there).
- **A second MX of anybody else.** "Mail there would not be sealed" (SCR-086, decision 4).
- **NOT SPECIFIED:** the address record of `mail-api.example.org`, under which native apps reach the vault through the edge (B5.11). SCR-086 lists it as an open question and recommends A and AAAA to the edge in round 1. Owed by: the CTO (SCR-086, "Open questions").

## 2. The order, and the check after each step

Ask one of the zone's own name servers first, then the resolver of the edge. `NS` and `RESOLVER` stand for their addresses.

| Step | Enter | Check | Expect |
|---|---|---|---|
| 1 | rows 1, 2 | `dig +short A mx1.example.org @NS`, the same with `AAAA` | the edge's address; **nothing** for AAAA without IPv6 |
| 2 | row 4 | `dig +short -x 192.0.2.10`, `dig +short -x 2001:db8::10` | `mx1.example.org.`, one line each. The name must lead back to the same address |
| 3 | row 3 | `dig +short TXT mx1.example.org @NS` | one line that starts with `v=spf1` |
| 4 | rows 5, 8 | `dig +short TXT example.org @NS`, then `example.net` | **exactly one** line that starts with `v=spf1` for each domain. Two are a permanent error (RFC 7208, 4.5) |
| 5 | rows 6, 9 | `dig +short TXT _dmarc.example.org @NS`, then `example.net` | exactly one `v=DMARC1` line each |
| 6 | rows 11 to 14 | `dig +short TXT s20270115r._domainkey.example.org @NS`, then the other three | the value on the edge's console, character for character, with the strings joined without a space |
| 7 | row 7 or 10, **by section 3 or 4** | `dig +short MX example.org @NS`, then `example.net` | one line: `10 mx1.example.org.` |
| 8 | rows 15 to 17, if wanted | `dig +short CAA mail.example.org @NS` | the two lines |

**The MX comes last here, which departs from SCR-086:** there it is in round 1, and `init` prints it there. The reason: that record moves the mail. For a domain that receives no mail it makes no difference. **Open, for the CTO:** round 1 or last.

Time to live: 300 seconds until the domain is active, then 3,600 (SCR-086, decision 4).

Then the project's own check, once for each domain, on the edge (SCR-086, decision 1; the option names come with card T44d4, which is not built):

```
inkfoldmail doctor --host edge --domain example.org --edge-ipv4 192.0.2.10 --edge-ipv6 2001:db8::10 --resolver RESOLVER --port25-to NAME
```

`NAME` is an outside mail server that the owner names; it must answer with `220` (SCR-086, decision 3). Leave `--edge-ipv6` out without IPv6. Exit code 0 is needed for each domain.

## 3. A domain becomes active

1. A new domain is `pending`. The edge accepts mail only for addresses in an **active** domain ([SCR-003](../../scr/003-domains-and-addresses.md), part a, accepted for test installs only; SCR-088).
2. `doctor` ends with 0 on both hosts, on the edge once for each domain. One of its checks is that the MX already names the edge (SCR-086, decisions 1 and 3).
3. An owner sets the domain active (SCR-003, part a). **There is no way back** in part a.
4. Then two tests by a person (SCR-003, O1, which puts them after step 3): port 25 of the edge answers `220` from a network that is neither the edge's nor blocked for port 25; and one test mail goes to a mailbox outside the install and one comes back. The first one's `Authentication-Results` says `pass` for `spf`, `dkim` and `dmarc` (SCR-086, decision 3).
   Both need cards that are not built: receiving needs the account's KeyBundle at the edge (SCR-004, part b), sending is SCR-003's part b.
5. The time to live goes up to 3,600.

**Later, by the owner's hand:** `p=quarantine` after a month without trouble, not `p=reject` (SCR-086, decision 4). DKIM keys change every 6 months, with old and new names side by side (B10.5).

## 4. Moving a domain that already receives mail elsewhere

No accepted text describes such a move as a whole. What follows is *general practice* unless a source is named.

### The trap

`doctor` wants the MX to name the edge **before** the domain is active, and an address in a domain that is not active gets a permanent `550` (SCR-003, SCR-088). A sender that gets a `550` returns the mail and does not try again. So between the new MX and "active" real mail can be lost, unless the edge does not listen in that time: then senders cannot connect, and try again "for about 5 days" (B3.3).

The edge does not listen while it has no Directory (SCR-088, decision 8), and it gets the first one when the first domain becomes active. So the order of the two domains matters. *Worked out*, not tried, not ruled:

| Order | Between the new MX and "active" | Price |
|---|---|---|
| The quiet domain first, then the one with mail | the edge listens for the first and answers `550` for the second: **mail is lost** | none of the others, but this one is enough |
| The domain with mail first | the edge does not listen yet: senders wait and try again | the first real test of the whole system is made with the domain that matters |
| The quiet domain first; `edge-smtpd` is stopped from the new MX until the second is active and the edge has the new Directory | senders wait and try again; both domains are down for that time | a step that no text names |

- **NOT SPECIFIED:** how a domain with live mail is moved. Owed by: the CTO, in a request. **Until that is ruled, a domain with live mail is not moved,** by none of the three orders. The rest of this section is preparation for that day. A quiet domain needs no answer.

### Before the move

1. **Every address in use exists** in the vault: each person, each alias, each address that only machines write to. There is no catch-all (SCR-088). An address that is missing gets `550` from the first minute. Look through the old provider's list and a year of received mail.
2. **Each account has enrolled a device.** Until the edge has the account's keys its mail is answered `451`, which means "later" (B5.1; SCR-088).
3. The old provider's MX records go down to a time to live of 300 seconds, at least one old time to live before the move.
4. Write down every record the domain has now, so that it can be put back.
5. If the domain has an MTA-STS policy (`dig +short TXT _mta-sts.example.org`) in mode `enforce`, it names the old servers, and senders that follow it will not deliver to a new one. Change it first and wait until its `max_age` has passed. If there are TLSA records at the old server's name, leave them there.
6. List everything that sends as this domain: the old provider, a shop, a newsletter, a printer.

### SPF, DKIM and DMARC while both exist

- **SPF: one record, never two.** As long as anything else sends for the domain, keep the record that is there and add the edge's addresses in front of its last word: `v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 include:_spf.provider.example.com -all`. `init` asks about this for each domain and then prints no SPF record (SCR-086, decision 4). Keep the ending that the record has. It may need at most ten DNS lookups in all (RFC 7208, 4.6.4).
- **DKIM: both sets side by side.** The names differ, so they do not disturb each other. Rows 11 to 14 can be entered long before the move.
- **DMARC: one record.** If there is one, keep it. If it says `p=quarantine` or `p=reject`, the edge's mail must pass from the first day; do not weaken it without a reason.

### The move (not before the ruling)

1. Enter everything but the MX, and check it.
2. Replace **all** old MX records by the one of the edge. Two providers side by side are not allowed: mail that goes to the other is not sealed (SCR-086, decision 4), and nobody knows which of the two gets a message.
3. `doctor`, active, the two tests of section 3.
4. **The old mailbox stays open and is read** for at least the old time to live and five days more: servers that kept the old MX still deliver there.
5. Remove the domain from the old provider only after that. Until then its other customers' mail for this domain may stay inside that provider and never reach the edge. Send a test from another account at the same provider.
6. No forwarding from the old mailbox to an address of the same domain: it can run in a circle.
7. After the last mail from the old provider: take its part out of SPF, and its DKIM names some weeks later.

**Back again:** put the old MX records back. That works while the old mailbox still exists. Mail that has arrived in the vault stays there.

**The old mail.** Moving stored mail from an old provider is **NOT SPECIFIED**; B5.5 has an import from one other server only. Owed by: the CPO (whether it is wanted) and the CTO.
