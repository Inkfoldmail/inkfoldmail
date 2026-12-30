# SCR-109: Outgoing TLS: the policy fetch, TLS versions, names, DANE, limits

- Status: **proposed**, 2026-12-30. Nothing here is accepted or ruled, and nothing changes until it is.
- Author: drafted by an agent (Sonnet 5.6) for the CTO
- Spec sections changed: B3.1 (the row of `edge-out`), B5.4 (under the TLS decision table), Appendix A (the line "Transport security"), B1.1 (FR-5, for version 1)
- Accepted requests changed: SCR-041 (decision 6: version 1 asks no TLSA question). SCR-005, SCR-028 and SCR-098 are not changed
- Protected parts touched (B0.9): "the outbound TLS decision table (B5.4)". No row changes; a sentence under it says that version 1 never fills the two DANE conditions
- Invariants: INV-5 and INV-7 are served. INV-9 is touched by decision 3 only (the link stays TLS 1.3)
- Cryptography: only what rustls already brings. **Not reviewed by a cryptographer**
- Sources: card T23; `plan/status/T23a.md`, `T24b.md`; SCR-005, 041, 098, 102; `vectors/third-party/mta-sts/rfc8461.txt` ("rfc8461:N" is line N); `vectors/third-party/smtp/rfc5321.txt`; `docs/company/decisions.md`; `Cargo.lock`, `cargo metadata`, the manifests in the local cargo registry

*Observed*: read in the named file. *Judgment*: an opinion. *Recalled*: from memory, not checked against any text.

## Summary

The TLS table says what a receiving server must give. Nothing says who fetches an MTA-STS policy, with which limits, which TLS versions we speak, which name a certificate must carry, or whether version 1 does DANE. This request proposes: `edge-out` fetches the policy itself, to checked public addresses only; a policy that cannot be had is "no policy", and counted; TLS 1.2 and 1.3 for outgoing mail with the link held to 1.3 in code; a certificate is checked only where the table demands it; DANE after the first install; working limits; TLS reports later.

## 1. Who fetches the MTA-STS policy, and how

**Now** (`spec/SPEC.md:310`): "| `edge-out` | read-write `/var/spool/inkfoldmail-out` (ciphertext) | 25 out, DNS, `wg0` | no files outside its spool |". The policy is at `https://mta-sts.<domain>/.well-known/mta-sts.txt` (rfc8461:356). So row 1 of the table cannot be reached.

| Option | Cost |
|---|---|
| **A. `edge-out` gains 443 out (recommended)** | A second parser of a stranger's bytes (HTTP) in the process that holds outgoing mail in the clear in RAM and may ask `edge-keyd` to sign. It already reads a stranger's TLS and SMTP replies |
| B. A new process that only fetches | Keeps HTTP away from the mail. Costs a binary (B4), a UID, a sandbox, a new frame format between the two, and several cards |
| C. `edge-public` fetches | The process that faces the internet on 443 gains an outbound path and a say in how mail is sent |
| D. The vault fetches | **Rejected.** The vault stores only ciphertext of a submission (B5.4); asking it would tell it the recipients' domains |
| E. No MTA-STS in version 1 | Row 1 never holds; nothing then stops a forged MX answer. Appendix A has "8461 M" |

*Recommendation:* A (*judgment*). *What would change it:* a review finding that the HTTP client's size or history is unfit for the process; then B.

**The fetch.**

- `GET` on port 443 of the fixed path, SNI and certificate name `mta-sts.<domain>` (rfc8461:521, 742), chain checked against the roots below. Status 200 only. **No redirect is followed** (rfc8461:521 on), no HTTP cache, no cookie, no proxy, no request body.
- `Content-Type` must be `text/plain`, parameters ignored (rfc8461:356 on, a SHOULD).
- At most 64 KiB of body and 8 KiB of headers, 60 s for the whole fetch with the lookup (the RFC's suggested values).
- **Addresses.** `edge-out` looks the name up itself, drops every address that is not a public unicast address, and connects **to the address it checked**, never to the name again. One lookup, so a second answer cannot move the connection (DNS rebinding). The same check guards every connection on port 25.
- Refused (*recalled*, from the registry of special-use addresses, whose text is not in the repository): IPv4 `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`. IPv6: allowed is `2000::/3` only, without `2001:db8::/32` and `2002::/16`; so loopback, link-local, unique-local, multicast and IPv4-mapped forms are all refused. Also refused: the edge's own public addresses, from the configuration.

**The sandbox and the firewall.** The profile of `edge-out` allows TCP connect to 25, 443 and the DNS port, and reading the file of roots. `crates/edge-out/src/sandbox.rs` says today "Not written yet: this process runs unconfined" (*observed*); the card that writes it takes this. A port rule limits no address, and holds only from the kernel versions of SCR-102, so the host's firewall must also allow the UID of `edge-out` outbound 25, 443 and DNS only and refuse the ranges above. There is no `deploy/` yet; the firewall is host work (G5).

**The cache.** In memory only: a list on disk names the domains that members write to. At most 1,000 domains, the longest unused goes first. A policy lives `min(max_age, 30 days)` (`spec/SPEC.md:555`). It is fetched again when the TXT record's `id` differs, and at its next use once it is a day old; a failed fetch keeps the old policy until it expires (rfc8461:573 on). After a failed fetch, no new one for the same domain and `id` for 5 minutes (rfc8461:521 on). *Departure:* rfc8461 says SHOULD refresh ahead of expiry; this refreshes on use. *Cost of memory only:* after a restart, someone who can block the fetch removes the protection until it succeeds.

**The HTTP client** is a crate decision for G3. Candidates in `Cargo.lock` (*observed*; this request adds none):

| Candidate | Fact |
|---|---|
| `hyper` 1.13.1, MIT (recommended) | Built today with `http1` and `server` only. Its `client` feature asks for `want`, which `Cargo.lock` does not have (*observed*), so at least that package comes new |
| `httparse` 1.10.1 and a hand-written GET | No new package. Status, headers, length and chunked bodies are then our parser, on a stranger's bytes |

`reqwest` and `ureq` are not in `Cargo.lock`.

**Trusted roots** for this connection and for decision 4:

| Option | Fact |
|---|---|
| **A file of public authorities in the released image, read at start (recommended)** | No new crate: `rustls-pki-types` 1.16.0, in `Cargo.lock`, reads PEM. The roots are as old as the image. The repository ships no list; the image does, and **the licence of that file must be looked up** (*recalled*: the common list comes from Mozilla under MPL-2.0, which the CEO allowed for three crates by name only) |
| `webpki-roots` | **Not in `Cargo.lock`.** Version 1.0.12 in the local registry says `CDLA-Permissive-2.0`, outside the allowed set: the CEO's, by crate name |
| `rustls-native-certs` | Not in `Cargo.lock`; 0.8.5 in the local registry says `Apache-2.0 OR ISC OR MIT`. A new crate to read the same file |

Revocation is not checked (MAY, rfc8461:644 on).

## 2. A policy that cannot be fetched and is not cached

| Option | Cost |
|---|---|
| **Treat it as no policy, and count it (recommended)** | Someone on the path who blocks the first fetch turns the protection off for that domain |
| Delay the message | Departs from a MUST: "senders MUST continue with delivery as though the domain has not implemented MTA-STS" (rfc8461:573 on). A broken policy host stops the mail for 5 days, then it bounces |

*What would change it:* nothing short of departing from the RFC. The same holds when the TXT lookup itself fails and nothing is cached. With a cached policy that has not expired, it applies.

**`tls_requirement` keeps its `bool`.** The caller holds the state as a type of its own with three cases, "enforce applies", "no enforce", "could not be fetched", and turns it into the `bool` by a `match` without a catch-all. The third case is counted, without the domain. This answers the note in `plan/status/T23a.md` ("must not fold that into `false` before it is ruled") once this request is accepted.

Under `enforce`, an MX name that no `mx` pattern matches is not used; if none is left the message waits, the TXT record is asked again before any bounce (rfc8461:653 on), and it bounces at 5 days like any other. Mode `testing` delivers as if there were no policy.

## 3. TLS versions of outgoing mail

The decisions log, 2026-12-30: "**Outgoing mail does not fall back to plain text when a server offers TLS and the handshake fails.** The CTO's reading: `edge-out` never retries in plain text after a refused `STARTTLS` or a failed handshake." So a server that we cannot shake hands with gets nothing. That row does not reach a server that offers no `STARTTLS`: there the table and SCR-098 still send in plain text where TLS is not required.

| Option | Cost |
|---|---|
| A. TLS 1.3 only | No change to the build. Mail to a server that offers TLS 1.2 and not 1.3 is never delivered: it returns to the member after 5 days. **Nobody here has measured how many receiving servers that is** |
| **B. `tls12` of rustls on in the workspace; the link pinned to 1.3 in code (recommended)** | TLS 1.2 code is compiled into the link's programs, because cargo joins features (the feature brings no new crate, *observed*: `tls12 = []`). Every other configuration must name its versions, and a test must hold it. The planned test 16 of T15g3b and the line "without `tls12`" of T15b1 change |
| C. Build `edge-out` apart, so that the feature stays off elsewhere | Depends on how the build command is typed; one `cargo build` of two packages joins them again |

*Observed:* the two configurations of the link already name TLS 1.3 alone (`crates/inkfold-evp/src/pinned.rs`, `with_protocol_versions(&[&TLS13])`), and the hand-made TLS 1.2 hello of its tests then tests our pin and not only the missing feature. rfc8461:773 asks for "TLS 1.2 ... or TLS 1.3", so A is within the RFC.

*Recommendation:* B (*judgment*, low confidence). Nothing below 1.2 is possible with rustls (*recalled*). *What would change it:* the measurement below showing next to no 1.2-only server.

**Measurement owed**, before the first real mail: for a list of receiving domains, from a host with port 25 out, one `STARTTLS` handshake offering TLS 1.3 alone and, where it fails, one offering 1.2 and 1.3. The counts go into the repository: how many MX hosts took 1.3, only 1.2, neither, no `STARTTLS`. The list itself stays private. It touches other people's servers and the CEO's host, so it is his to allow.

## 4. Names and certificate checks

SNI is the MX host name in every case (rfc8461:742 on).

| The table says | Chain and dates | Name | Without STARTTLS, or a failed handshake |
|---|---|---|---|
| PKIX (MTA-STS `enforce`) | checked, to the roots of decision 1 | a DNS name of the certificate's SAN matches the MX name; a `*` is the whole first label only; never the CN (rfc8461:644 on) | next host; delayed |
| DANE, DANE and PKIX | decision 5 | | |
| Unauthenticated (unusable TLSA, SCR-028) | not checked | not checked | next host; delayed |
| Opportunistic (no MTA-STS `enforce`, no DANE) | **not checked (recommended; the CEO's question 1)** | not checked | no STARTTLS: plain text (SCR-098). Failed handshake: delayed (the row above) |

In all of them the handshake signature is verified against the key of the certificate shown; "not checked" is about who the certificate belongs to, never about whether the server holds its key.

Why not check in the last row: with no plain-text retry, a server with an expired or self-signed certificate would then get no mail at all. RFC 7435 calls this opportunistic security (*recalled*; the text is not in the repository). *The price:* someone on the path can stand in the middle of such a connection and read the message.

## 5. DANE

DANE needs answers proved by DNSSEC. `hickory-resolver` 0.26.4 is in `Cargo.lock`, and as resolved today it has the features `default`, `system-config`, `tokio` (*observed*): **its DNSSEC validation is not compiled in.** It has the features `dnssec-aws-lc-rs` and `dnssec-ring`; what they add to `Cargo.lock` and whether it tells "proved", "proved absent", "not signed" and "failed" apart was not checked.

| Option | Cost |
|---|---|
| **A. After the first install (recommended)** | A domain that publishes TLSA records is treated like any other: opportunistic TLS, which someone on the path can strip. Departs for version 1 from FR-5, from rows 2 to 4 of the table and from "7672 and 6698 M" |
| B. In version 1 | Needs a G3 ruling on the validating features, the texts of RFC 6698 and 7672 in `vectors/third-party/`, TLSA and DNSSEC in `FakeDns` (T07, OP-6), the reader and verifier (card T23b2), and SCR-041's test 16 on recorded signed messages |

*Recommendation:* A (*judgment*). *What would change it:* a correspondent of the household that relies on DANE alone, or the G3 check showing that B is a small job.

Under A, `edge-out` sends **no TLSA query** and gives the table `ProvedNone` for every host. That is not SCR-041's forbidden case (a failed lookup passed off as none): there is no lookup. It must be said in the code, in one place.

## 6. Limits (working values)

| What | Value | Reason |
|---|---|---|
| MX records kept, sorted by preference | 16 | Real domains have a few (*judgment*); bounds the work a stranger sets |
| MX hosts tried in one attempt | 5 | Above the "at least two addresses" of RFC 5321, 4.5.4.1 |
| Addresses kept for one host | 4 | Both families, twice |
| Addresses connected to in one attempt | 8 | Ends an attempt on a domain of dead addresses |
| One DNS question | 5 s, tried twice | *Judgment* |
| Bytes of one DNS answer | the protocol's 65,535 | Whether the resolver lets a smaller bound be set was not checked |
| CNAME chain | 8 | *Judgment*; a loop ends |
| TXT records of `_mta-sts`, joined | 4 KiB in all | A record is short: `v` and an `id` of 32 |
| Policy body, headers, time | 64 KiB, 8 KiB, 60 s | rfc8461:521 on suggests 64 kilobytes and one minute |
| Policies cached | 1,000 | A household writes to far fewer (*judgment*) |
| TCP connect | 30 s | *Judgment* |
| TLS handshake | 60 s | *Judgment* |
| SMTP waits (T24b takes them as arguments) | greeting 5 min, `EHLO` 5, `STARTTLS` 2, `MAIL` 5, `RCPT` 5, `DATA` 2, block 3, `QUIT` 30 s | RFC 5321, 4.5.3.2, where it names one; `EHLO`, `STARTTLS` and `QUIT` are *judgment*. The final dot's 10 minutes is SCR-005's |
| TLSA records for one host | 16 | For card T23b2 |

Each is a constant of one place or a value of the caller, and may change by a ruling without a new request.

## 7. TLS reports (TLS-RPT)

Appendix A has "8460 M (send)". Sending reports needs counts for each domain kept for a day, a report format, and a mail or a POST to a stranger's address. *Recommendation:* defer past the first install (*judgment*). *Cost:* a domain that runs `testing` mode learns nothing from us. Receiving reports (B5.4) is not touched.

## The text that the spec would gain

**B3.1**, the row of `edge-out`, third column: "25 out, 443 out (MTA-STS policies only), DNS, `wg0`".

**B5.4**, under the TLS decision table:

> `edge-out` fetches MTA-STS policies itself. It connects only to public unicast addresses that it looked up and checked, follows no redirect, and holds policies in memory, at most 30 days. A policy that cannot be fetched and is not cached counts as no policy, and is counted. Outgoing mail speaks TLS 1.2 or 1.3; the link between edge and vault speaks TLS 1.3 only, set in code. A certificate is checked against the MX host name only where this table requires a proof of identity. Version 1 asks no TLSA question: every host counts as having no TLSA records.

**Appendix A**, the line "Transport security": behind it, "In version 1, 7672 and 6698 are not met, and no TLS report is sent."

**B1.1, FR-5**: behind it, "In version 1, outbound mail uses MTA-STS; DANE follows."

## Tests the cards must carry

1. A redirect, a status other than 200, another content type, a body of 64 KiB and one byte, headers over 8 KiB, and a server that stops sending: each gives "could not be fetched", within 60 s on a paused clock.
2. Every refused range, one address in it and the public address beside it, for port 443 and port 25; IPv4-mapped forms; the edge's own address.
3. A fake resolver that answers a public address first and `127.0.0.1` to the next question: the connection goes to the checked address, and the resolver is asked once.
4. `inv_7`: no domain, address or policy text in an error, a log or a `Debug` text.
5. A cached policy outlives a failed refresh; it ends at `min(max_age, 30 days)`; the 1,001st domain drops one; no second fetch within 5 minutes.
6. The three policy states reach `tls_requirement` as `true`, `false`, `false`, and the third is counted.
7. With the features as cargo resolves them, `rustls` has `tls12` and not `logging`; **each configuration of the link, of `edge-keyd` and of every listener refuses a TLS 1.2 peer**. This replaces test 16 of T15g3b.
8. A self-signed, an expired and a wrong-name certificate: delivered under "opportunistic" and "unauthenticated", refused under PKIX. A bad handshake signature fails in all of them.
9. No TLSA query is made (the fake's list of questions).

## What this does not change

The rows of the TLS table, the retry schedule, the queue (SCR-005), the dialogue (SCR-098), `REQUIRETLS` (not honoured in version 1, SCR-098), inbound TLS and the link's version.

## Effects elsewhere

- `plan/tasks/T23.md`: cards T23b2 to T23b4 follow this request. T23b1 does not depend on it.
- `plan/tasks/T15.md`: T15g3b, test 16 and ruling L-7, and T15b1's "without `tls12`", if decision 3 is B. T15g3b is not released; its release must say which.
- `plan/tasks/T24.md`: T24f passes the waits, and brings the sandbox row of decision 1.
- `deny.toml`, `supply-chain/`: the crate lines of the HTTP client (G3).
- `docs/`: the operator's firewall rule, with the runbook of the edge.
- SCR-041 stays right for the day DANE comes.

## Questions for the CEO, in plain words

1. When another mail server proves nothing about who it is, may we still send to it encrypted, without checking its certificate? **Recommended: yes.** The alternative is that mail to servers with a broken or home-made certificate never arrives. Either way, a server that offers no encryption at all still gets the message unencrypted, as the accepted rule says, and someone between us and it can fake that.
2. May the first release leave out DANE, a second way for a domain to demand a checked connection? **Recommended: yes**, MTA-STS stays. The CTO decides whether this is his under the delegation.
3. May we test, from the edge server, how many receiving mail servers understand only the older TLS 1.2? **Recommended: yes**, before the first real mail.
4. May the released images carry the public list of certificate authorities under its licence, once that licence is looked up? **Recommended: yes.**

## Not checked

- No resolver, HTTP client or TLS client was built or run. What `hyper`'s client feature adds beyond `want`, and what the DNSSEC features add, was not worked out.
- The list of refused address ranges, RFC 7435, RFC 7672, RFC 6698 and the licence of the list of authorities are recalled or unread.
- Whether the edge host allows outbound port 25 and 443.
- How many receiving servers offer only TLS 1.2, only DANE, or a certificate that does not check.
- No Fable or Opus check of this request yet.
