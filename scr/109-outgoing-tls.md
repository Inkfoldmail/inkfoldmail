# SCR-109: Outgoing TLS: the policy fetch, TLS versions, names, DANE, limits

- Status: **Accepted by the CTO under the CEO's delegation**, 2026-12-31, with amendments A1 to A19 of the Fable 5.2 check and the CTO's rulings ("Amendments at acceptance", below). Ruled by the CTO on 2026-12-30: decisions 1 (option A, `hyper`; no crate is granted by this), 2, 3 (option B) and 7. Not reviewed by a human cryptographer. The CEO answered questions 1 and 2 on 2026-12-31, in his words "yes to both questions on outgoing mail": a certificate is not checked where the table asks for no proof, and version 1 leaves out DANE while MTA-STS stays. Questions 3 and 4: answered by the CEO on 2026-12-31: yes ("Questions for the CEO" has his word and what it was the answer to)
- Author: drafted by an agent (Sonnet 5.6) for the CTO
- Spec sections changed: B3.1 (the row of `edge-out`), B5.4 (under the TLS decision table), Appendix A (the line "Transport security"), and for version 1 without DANE: B1.1 (FR-5), B2 (threat row A6, `spec/SPEC.md:234`), B4 (the row of `inkfold-mta`, `:362`), milestone M3 (`:1210`); and, for TLS 1.2 on outgoing mail, threat row A6 (`spec/SPEC.md:234`, "TLS 1.3")
- Accepted requests changed: SCR-041, change 2, in version 1 (decision 5 says which of its rules hold). SCR-005, SCR-028 and SCR-098 are not changed
- Protected parts touched (B0.9): "the outbound TLS decision table (B5.4)". No row changes; a sentence under it says that version 1 never meets a TLSA condition: rows 2 and 3 of B5.4, the two rows of SCR-028 and the row of SCR-041
- Invariants: INV-5 and INV-7 are served. INV-9 is touched by decision 3 only (the link stays TLS 1.3)
- Cryptography: only what rustls already brings. **Not reviewed by a cryptographer**
- Sources: card T23; `plan/status/T23a.md`, `T24b.md`; SCR-005, 041, 074, 098, 102; RFC 7672 in `vectors/third-party/dane/` (pull request 257, merged; "rfc7672, N" is section N); the two address registries in `vectors/third-party/addresses/`; `vectors/third-party/mta-sts/rfc8461.txt` ("rfc8461:N" is line N); `vectors/third-party/smtp/rfc5321.txt`; `docs/company/decisions.md`; `Cargo.lock`, `cargo metadata`, the manifests in the local cargo registry

*Observed*: read in the named file. *Judgment*: an opinion. *Recalled*: from memory, not checked against any text.

## Summary

The TLS table says what a receiving server must give. Nothing says who fetches an MTA-STS policy, with which limits, which TLS versions we speak, which name a certificate must carry, or whether version 1 does DANE. This request proposes: `edge-out` fetches the policy itself, to checked public addresses only; a policy that cannot be had is "no policy", and counted; TLS 1.2 and 1.3 for outgoing mail with the link held to 1.3 by its configured versions; a certificate is checked only where the table demands it; DANE after the first install; working limits; TLS reports later.

## Amendments at acceptance (2026-12-31)

From the Fable 5.2 check of the text of 2026-12-30:

- A1: the CEO's answers to questions 1 and 2 are written in.
- A2: TLS 1.2 for outgoing mail is named as a departure from threat row A6. It is the CTO's ruling (option B of section 3), told to the CEO, not asked of him.
- A3: one ClientHello with both versions, never a second connection after a failed handshake.
- A4: the policy state of the domain is settled before any connection on port 25.
- A5: what a failed refresh is, and what replaces a cached policy.
- A6: the marks of failed fetches have their own list; which policy is pushed out first.
- A7: a CNAME at the policy host is followed.
- A8: the request and the answer of the fetch, exactly.
- A9: the resolver reads no file of the host.
- A10: the firewall refuses the ranges on ports 25 and 443 only.
- A11: the rules for the file of roots.
- A12: a host whose addresses are all dropped counts as a host without address records.
- A13: null MX, our own name or address, a local domain, an address literal.
- A14: the order and the counting of the limits.
- A15: a bound of time on the lookups of one attempt.
- A16: the conditions of `NotAsked`.
- A17: SCR-041's condition on a validating resolver.
- A18: more tests, and which card owns each.
- A19: stale lines corrected.

The CTO's rulings:

- A12: the message bounces if every host is such a host.
- A15: 3 minutes, a working value; at its end, and at the end of the 10 minutes, the attempt is "not sent, try again" and counts.
- The file of roots: a file in the image, read once before confinement, with A11. Its byte bound is card T23b4's.
- A truncated DNS answer is asked again over TCP.
- TXT records at `_mta-sts` count against the 4 KiB too.
- How many attempts, fetches and connections run at once is card T24f2's.
- Decisions 4, 5 and 6 and the file of roots are no longer proposals.

## 1. Who fetches the MTA-STS policy, and how

**Now** (`spec/SPEC.md:310`): "| `edge-out` | read-write `/var/spool/inkfoldmail-out` (ciphertext) | 25 out, DNS, `wg0` | no files outside its spool |". The policy is at `https://mta-sts.<domain>/.well-known/mta-sts.txt` (rfc8461:356). So row 1 of the table cannot be reached.

| Option | Cost |
|---|---|
| **A. `edge-out` gains 443 out (ruled by the CTO)** | A second parser of a stranger's bytes (HTTP) in the process that holds outgoing mail in the clear in RAM and may ask `edge-keyd` to sign. It already reads a stranger's TLS and SMTP replies |
| B. A new process that only fetches | Keeps HTTP away from the mail. Costs a binary (B4), a UID, a sandbox, a new frame format between the two, and several cards |
| C. `edge-public` fetches | The process that faces the internet on 443 gains an outbound path and a say in how mail is sent |
| D. The vault fetches | **Rejected.** The vault stores only ciphertext of a submission (B5.4); asking it would tell it the recipients' domains |
| E. No MTA-STS in version 1 | Row 1 never holds; nothing then stops a forged MX answer. Appendix A has "8461 M" |

**Ruled by the CTO:** A, with `hyper`. *What would change it:* a review finding that the HTTP client's size or history is unfit for the process; then B.

**The fetch.**

- `GET` on port 443 of the fixed path, SNI and certificate name `mta-sts.<domain>` (rfc8461:521, 742), chain checked against the roots below. Status 200 only. **No redirect is followed** (rfc8461:521 on), no HTTP cache, no cookie, no proxy, no request body.
- `Content-Type` must be `text/plain`, parameters ignored (rfc8461:356 on, a SHOULD).
- HTTP/1.1 only; `Host: mta-sts.<domain>`; no `Accept-Encoding`, and a body with a `Content-Encoding` is a failed fetch; a missing `Content-Type` is a failed fetch; the media type compares without case; the connection is closed after the answer. An international domain is asked for by its A-label.
- TLS 1.2 or 1.3, as for mail (decision 3). A failed fetch means "no policy", so a narrower choice here removes protection without a word.
- At most 64 KiB of body and 8 KiB of headers, 60 s for the whole fetch with the lookup (the RFC's suggested values).
- **Addresses.** `edge-out` looks the name up itself, drops every address that is not a public unicast address, and connects **to the address it checked**, never to the name again. One lookup, so a second answer cannot move the connection (DNS rebinding). The same check guards every connection on port 25. A CNAME at `mta-sts.<domain>` is followed, 8 at most (rfc8461, 8.2, names it as the way to delegate). The certificate name and SNI stay `mta-sts.<domain>`. Up to 4 addresses are kept and tried in order inside the one bound of 60 s.
- **A host all of whose addresses were dropped** as not public counts as a host without address records (SCR-041, "MX lookup"): it is skipped, counted without a name, and if every host is such a host the message bounces. A dropped address is never a lookup error.
- **The resolver** of `edge-out` is configured in code from the signed configuration (the address of the DNS server). It reads no resolver file and no hosts file of the host, and its feature that reads the system's configuration is not used. The check of public addresses does not apply to the connection to the DNS server.
- Refused (*observed* in the two pinned files, `vectors/third-party/addresses/`): an address in a block of those registries unless the registry says "Globally Reachable" is True (an empty cell or `N/A` is not True); multicast, which the registries do not list; IPv6 outside `2000::/3`; and the edge's own addresses, from the configuration. As a list: IPv4 `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`. IPv6: allowed is `2000::/3` only, without `2001::/23` (with Teredo, `2001::/32`), `2001:db8::/32`, `2002::/16` and `3fff::/20`; so loopback, link-local, unique-local, multicast and IPv4-mapped forms are all refused. Also refused: the edge's own public addresses, from the configuration. "`2000::/3` only" also refuses NAT64 (`64:ff9b::/96`, which the registry calls globally reachable), so an edge host with IPv6 alone would reach no IPv4 server.
- **Ruled by the CTO (2026-12-31), refused: nine blocks that the registries call globally reachable inside a block that they do not:** `192.0.0.9/32` and `192.0.0.10/32` in `192.0.0.0/24`; `2001:1::1/128`, `2001:1::2/128`, `2001:1::3/128`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28` in `2001::/23`. The list above stands and they are refused: no mail server and no policy host is expected there, and a refusal costs a delay or a bounce, never a disclosure. The footnotes of the registries are not in the pinned files.

**The sandbox and the firewall.** The profile of `edge-out` allows TCP connect to 25, 443 and the DNS port. It gains no right to read a file: the roots are read before confinement (below). `crates/edge-out/src/sandbox.rs` says today "Not written yet: this process runs unconfined" (*observed*); the card that writes it takes this. A port rule limits no address, and holds only from the kernel versions of SCR-102, so the host's firewall must also allow the UID of `edge-out` outbound 25, 443 and DNS only and refuse the ranges above on ports 25 and 443. The DNS server, the link and the local sockets of `edge-out` are not held to public addresses. There is no `deploy/` yet; the firewall is host work (G5).

**The cache.** In memory only: a list on disk names the domains that members write to. At most 1,000 domains; when one must go, an expired policy goes first, then one of mode `none`, then `testing`, and an `enforce` policy last (within one of these, the longest unused); each `enforce` policy pushed out is counted. A policy lives `min(max_age, 30 days)` (`spec/SPEC.md:555`). A failed refresh of a cached policy whose mode is not `none` is counted, without the domain (rfc8461, 3.3 and 10.2, ask to alert the administrator). It is fetched again when the TXT record's `id` differs, and at its next use once it is a day old; a failed fetch keeps the old policy until it expires (rfc8461:573 on). After a failed fetch, no new one for the same domain and `id` for 5 minutes (rfc8461:521 on). The 5-minute marks of failed fetches are kept in a list of their own, at most 1,000, and never push a policy out. A refresh fails when the fetch fails or when the body is not a valid policy (`read_policy` gives an error): the cached policy stays, and it is counted. A valid fetched policy replaces the cached one whatever its mode, `none` included (rfc8461, 8.3). A cached policy that has not expired applies also when the TXT record is absent, is not exactly one, or its lookup fails (rfc8461:343-346, 573-579). `max_age` 0 is a policy that is used for the attempt that fetched it and not kept. *Departure:* rfc8461 says SHOULD refresh ahead of expiry; this refreshes on use. *Cost of memory only:* rfc8461, 10.2, makes the cache the defence against a blocked discovery, so after each restart of `edge-out` every domain is a first contact again, and someone who can block the fetch removes the protection until it succeeds. The alternative, a list of recipients' domains on the edge's disk, is worse (*judgment*).

**The HTTP client** is a crate decision for G3. Candidates in `Cargo.lock` (*observed*; this request adds none):

| Candidate | Fact |
|---|---|
| `hyper` 1.13.1, MIT (ruled by the CTO; the packages are under "For the CTO") | Built today with `http1` and `server` only. Its `client` feature asks for `want`, which `Cargo.lock` does not have (*observed*), so at least that package comes new |
| `httparse` 1.10.1 and a hand-written GET | No new package. Status, headers, length and chunked bodies are then our parser, on a stranger's bytes |

`reqwest` and `ureq` are not in `Cargo.lock`.

**Trusted roots** for this connection and for decision 4 are a list of public certificate authorities. **Ruled by the CTO:** a file in the image, read once before confinement; the options are under "For the CTO". The text of that ruling is marked **[roots]**:

**[roots]** The released image carries the list as a file. `edge-out` reads it once at start, together with the signed configuration and before it confines itself (the start order of SCR-074), with the PEM reader of `rustls-pki-types` 1.16.0, which is in `Cargo.lock`. After that it opens no file outside its spool. So the sentence of B3.1, "no files outside its spool", becomes false as it stands and is amended. **Why:** the list must come from somewhere, the spool is written by `edge-out` itself and so cannot vouch for it, and no parent process exists to hand it in. The roots are as old as the image; `doctor` should warn of an old list. **The licence of that file must be looked up** (*recalled*: the common list comes from Mozilla under MPL-2.0, which the CEO allowed for three crates by name only). The path is fixed in the image; the file belongs to root and the UID of `edge-out` cannot write it. `edge-out` reads at most a bounded number of bytes of it (the number is card T23b4's), and refuses to start when the file is missing, cannot be read, or gives no certificate; certificates that cannot be read are counted. The file is not configuration in the sense of INV-8: the image that carries it is what the update check (INV-15) covers.

Revocation is not checked (MAY, rfc8461:644 on).

## 2. A policy that cannot be fetched and is not cached

| Option | Cost |
|---|---|
| **Treat it as no policy, and count it (ruled by the CTO)** | Someone on the path who blocks the first fetch turns the protection off for that domain |
| Delay the message | Departs from a MUST: "senders MUST continue with delivery as though the domain has not implemented MTA-STS" (rfc8461:573 on). A broken policy host stops the mail for 5 days, then it bounces |

*What would change it:* nothing short of departing from the RFC. The same holds when the TXT lookup itself fails and nothing is cached. With a cached policy that has not expired, it applies.

**The order in one attempt.** The policy state of the domain is settled first: the TXT lookup, and where a fetch is due, the fetch, to its end or its 60 s. No connection on port 25 for that domain is opened before. The state is taken anew at each attempt.

**`tls_requirement` keeps its `bool`.** The caller holds the state as a type of its own with three cases, "enforce applies", "no enforce", "could not be fetched", and turns it into the `bool` by a `match` without a catch-all. The third case is counted, without the domain. This answers the note in `plan/status/T23a.md` ("must not fold that into `false` before it is ruled") once this request is accepted.

Under `enforce`, an MX name that no `mx` pattern matches is not used; if none is left the message waits, the TXT record is asked again before any bounce (rfc8461:653 on), and it bounces at 5 days like any other. Mode `testing` delivers as if there were no policy.

## 3. TLS versions of outgoing mail

The decisions log, 2026-12-30: "**Outgoing mail does not fall back to plain text when a server offers TLS and the handshake fails.** The CTO's reading: `edge-out` never retries in plain text after a refused `STARTTLS` or a failed handshake." So a server that we cannot shake hands with gets nothing. That row does not reach a server that offers no `STARTTLS`: there the table and SCR-098 still send in plain text where TLS is not required.

**Ruled by the CTO:** outgoing mail may use TLS 1.2 where the receiving server offers no 1.3 (option B). **The link between edge and vault stays TLS 1.3 only, and what enforces that is the protocol versions its configurations name at run time.** It is not the absence of a cargo feature: cargo unifies features across the workspace, so `tls12` turned on for `edge-out` is compiled into the link's programs too.

**One hello.** Each outgoing configuration offers TLS 1.3 and 1.2 in one ClientHello. `edge-out` never connects again to a host with another list of versions, groups or suites after a failed handshake. The two-step handshake of "Measurement owed" is for the measurement only.

**A departure from the threat table.** Row A6 says "TLS 1.3". TLS 1.2 for outgoing mail departs from it. Neither answer of the CEO covers it; it is the CTO's ruling, told to the CEO, not asked of him.

| Option | Cost |
|---|---|
| A. TLS 1.3 only | No change to the build. Mail to a server that offers TLS 1.2 and not 1.3 is never delivered: it returns to the member after 5 days. **Nobody here has measured how many receiving servers that is** |
| **B. `tls12` of rustls on; every configuration names its versions (ruled)** | TLS 1.2 code is in the link's programs (the feature brings no new crate, *observed*: `tls12 = []`). Every configuration must name its versions, and a test must hold it |
| C. Build `edge-out` apart, so that the feature stays off elsewhere | Depends on how the build command is typed; one `cargo build` of two packages joins them again |

*Observed:* the two configurations of the link already name TLS 1.3 alone (`crates/inkfold-evp/src/pinned.rs`, `with_protocol_versions(&[&TLS13])`), and the hand-made TLS 1.2 hello of its tests then tests our pin and not only the missing feature. rfc8461:773 asks for "TLS 1.2 ... or TLS 1.3". Nothing below 1.2 is possible with rustls (*recalled*).

**Key exchange.** Appendix A says "prefer X25519MLKEM768". Each outgoing configuration (mail and policy fetch) names its groups in code, X25519MLKEM768 first, and then the provider's classical groups. No cargo feature sets the preference (`prefer-post-quantum` would join into the link's programs like `tls12`). The group applies to TLS 1.3 only. `rustls` 0.23.49 with `aws_lc_rs` has it (*observed*).

**Measurement owed**, before the first real mail: for a list of receiving domains, from a host with port 25 out, one `STARTTLS` handshake offering TLS 1.3 alone and, where it fails, one offering 1.2 and 1.3. The counts go into the repository: how many MX hosts took 1.3, only 1.2, neither, no `STARTTLS`. The list itself stays private. It touches other people's servers and the CEO's host, so it is his to allow.

## 4. Names and certificate checks

SNI is the MX host name in every case (rfc8461:742 on).

| The table says | Chain and dates | Name | Without STARTTLS, or a failed handshake |
|---|---|---|---|
| PKIX (MTA-STS `enforce`) | checked, to the roots of decision 1 | a DNS name of the certificate's SAN matches the MX name (rfc8461, 4.2, lines 644 to 651, which points to RFC 6125, whose text was not found to read); a `*` is the whole first label only, and only a DNS name counts, never the CN | next host; delayed |
| DANE, DANE and PKIX | decision 5 | | |
| Unauthenticated (unusable TLSA, SCR-028) | not checked | not checked | next host; delayed |
| Opportunistic (no MTA-STS `enforce`, no DANE) | **not checked** (the CEO's question 1, answered) | not checked | no STARTTLS: plain text (SCR-098). Failed handshake: delayed (the row above) |

In all of them the handshake signature is verified against the key of the certificate shown; "not checked" is about who the certificate belongs to, never about whether the server holds its key.

Why not check in the last row: with no plain-text retry, a server with an expired or self-signed certificate would then get no mail at all. rfc7672, 2.2, asks for the same where records are all unusable ("Any connection to the MTA MUST be made via TLS, but authentication is not required"), and where there are none says a connection "SHOULD be made using (pre-DANE) opportunistic TLS" and "MAY retry in cleartext"; not retrying is within it. With DANE, SNI is the TLSA base domain (rfc7672, 8.1), which is the MX name while SCR-041 follows no alias. *The price:* someone on the path can stand in the middle of such a connection and read the message.

## 5. DANE

DANE needs answers proved by DNSSEC. `hickory-resolver` 0.26.4 is in `Cargo.lock`, and as resolved today it has the features `default`, `system-config`, `tokio` (*observed*): **its DNSSEC validation is not compiled in.** It has the features `dnssec-aws-lc-rs` and `dnssec-ring`; what they add to `Cargo.lock` and whether it tells "proved", "proved absent", "not signed" and "failed" apart was not checked.

| Option | Cost |
|---|---|
| **A. After the first install (ruled; the CEO's question 2, answered)** | A domain that publishes TLSA records is treated like any other: opportunistic TLS, which someone on the path can strip. Departs for version 1 from FR-5, from the five rows with a TLSA condition and from "7672 and 6698 M" |
| B. In version 1 | Needs a G3 ruling on the validating features, the texts of RFC 6698, 7671 and 7672 in `vectors/third-party/dane/` (pull request 257), TLSA and DNSSEC in `FakeDns` (T07, OP-6), the reader and verifier (card T23b2), and SCR-041's test 16 on recorded signed messages |

**Ruled:** A (*judgment*). *What would change it:* a correspondent of the household that relies on DANE alone, or the G3 check showing that B is a small job.

Under A, `edge-out` sends **no TLSA query**. It must not pass `ProvedNone`, which `crates/inkfold-mta/src/tls.rs` and `plan/status/T23a.md` keep for an answer that was proved. `TlsaRecords` gains a value of its own, **`NotAsked`**: with `enforce` the result is PKIX, without it Opportunistic, the same as for `ProvedNone`. **Card T23b3 makes the change**, in `tls.rs` and in the rules of the handoff. The day DANE comes, the value goes. `NotAsked` is passed for every host while the program makes no TLSA query at all, and for no other reason: never for a query that was made, failed, timed out or was skipped for one host. Its documentation says so. The pull request that adds the first TLSA query removes the value in the same change, so that every caller stops compiling. No delivery is logged or counted as checked by DANE or as "secure to the domain" in version 1; the only delivery that may be called authenticated is one under PKIX with an `enforce` policy. No code reads the AD bit or any other DNSSEC mark of an answer.

**SCR-041, change 2, in version 1.** Not in force: the validating resolver ("States", "answer without proof"), everything about TLSA lookups and records ("Unusable is not an error", the TLSA half of "Addresses first", "Insecure MX records"), and so its row, which never applies. In force, and card T23b3 builds them: **Aliases** (no CNAME is followed at an MX host name; skipped, and counted), **MX lookup** (an error delays; no such domain bounces), **Hosts** (no MX means the domain itself), **Delay**, the meaning of a lookup **error** (timeout, unreadable reply, SERVFAIL, too long a CNAME chain), and: an error on the A or the AAAA lookup skips the host.

SCR-041's status says "Not used for real mail before gate G3 has chosen a resolver that validates DNSSEC itself". Under option A that condition is lifted for the rules kept in force here, which need no validation; it stays for the row and for every rule on TLSA.

**Also in force**, from the texts and not from SCR-041:

- (a) A null MX (RFC 7505: one MX record, preference 0, the root as its name) bounces at once; a root name beside other MX records is dropped and the others are used.
- (b) An MX target is always looked up as a name and never read as an address.
- (c) After sorting, if a host carries one of the names of this edge (from the signed configuration), or one of its addresses is an address of this edge, that host and every host of the same or a worse preference are removed; if none is left the message bounces (rfc5321, 5.1). This is done on the whole list, before the filter of an `enforce` policy.
- (d) A domain of this install never reaches these lookups: the caller hands it to the inbound path (B5.4, E-11).
- (e) A recipient domain that is an address literal is refused before any lookup.

**A dropped address** (section 1): a host all of whose addresses were dropped as not public counts as a host without address records; if every host is such a host the message bounces.

## 6. Limits (working values)

| What | Value | Reason |
|---|---|---|
| MX records kept, sorted by preference | 16 | Real domains have a few (*judgment*); bounds the work a stranger sets |
| MX hosts tried in one attempt | 5 | Above the "at least two addresses" of RFC 5321, 5.1 |
| Addresses kept for one host | 4 | Both families, twice |
| Addresses connected to in one attempt | 8 | Ends an attempt on a domain of dead addresses |
| One DNS question | 5 s, tried twice | *Judgment* |
| Bytes of one DNS answer | the protocol's 65,535 | Whether the resolver lets a smaller bound be set was not checked |
| CNAME chain, for the MX lookup of a domain and for the TXT lookup at `_mta-sts` (which must be followed, rfc8461, 3.1) | 8 | *Judgment*; a loop ends. None is followed at an MX host name (SCR-041). At the policy host it is followed, 8 at most |
| TXT records of `_mta-sts`, joined | 4 KiB in all | A record is short: `v` and an `id` of 32. The records are counted against it too |
| Policy body, headers, time | 64 KiB, 8 KiB, 60 s | rfc8461:521 on suggests 64 kilobytes and one minute |
| Policies cached | 1,000 | A household writes to far fewer (*judgment*) |
| TCP connect | 30 s | *Judgment* |
| All lookups and the policy fetch of one attempt, before the first connect | 3 minutes | A working value. At its end the attempt ends as "not sent, try again", and it counts as an attempt |
| Finding a host in one attempt: from the first connect until a host has answered `EHLO` over the connection that will be used | 10 minutes, all hosts together | Without it, 8 addresses at 30 s and a greeting wait of 5 minutes each pass the first retry waits. No bound on the transaction after that (SCR-098, O-9). At its end the attempt ends as "not sent, try again", and it counts as an attempt |
| One reply from another server (T24b's two budgets) | 64 KiB and 100 lines | A line is at most 512 bytes (T08b); 100 is far above a real `EHLO` answer (*judgment*) |
| One block of the message as written (T24b) | 64 KiB | With 3 minutes for each (*judgment*) |
| TLS handshake | 60 s | *Judgment* |
| SMTP waits (T24b takes them as arguments) | greeting 5 min, `EHLO` 5, `STARTTLS` 2, `MAIL` 5, `RCPT` 5, `DATA` 2, block 3, `QUIT` 30 s | RFC 5321, 4.5.3.2, where it names one; `EHLO`, `STARTTLS` and `QUIT` are *judgment*. The final dot's 10 minutes is SCR-005's |
| TLSA records for one host | 16 | For card T23b2 |

Each is a constant of one place or a value of the caller, and may change by a ruling without a new request.

**Order and counting.** The MX answer is sorted, and the 16 best are kept; more than 16 is not an error. Steps in order: remove our own name and what ranks behind it (section 5, (c)); then walk the list in order. A host that an `enforce` policy does not allow, an alias, a host in lookup error and a host without addresses are passed over and do not count as tried; under `enforce` a host that the policy does not allow is passed over like an unreachable one (rfc8461, 8.4) and so delays and never bounces. Addresses are asked for when the walk reaches a host, not for all 16 first. A host is "tried" when a connect to one of its addresses was started. The walk ends at 5 hosts tried, 8 addresses connected, the end of the list, or the bound of time.

A truncated DNS answer is asked again over TCP by the resolver; the sandbox line already allows TCP to the DNS port. How many attempts, fetches and connections run at once is not this request's: it is card T24f2's.

## 7. TLS reports (TLS-RPT)

Appendix A has "8460 M (send)". Sending reports needs counts for each domain kept for a day, a report format, and a mail or a POST to a stranger's address. **Ruled by the CTO:** deferred. This departs from "8460 M (send)". *Cost:* a domain that runs `testing` mode learns nothing from us. Receiving reports (B5.4) is not touched.

## The text that the spec would gain

**B3.1**, the row of `edge-out`:

- third column: "25 out, 443 out (MTA-STS policies only), DNS, `wg0`";
- **[roots]** second column: "read-write `/var/spool/inkfoldmail-out` (ciphertext); reads the list of public certificate authorities once, before it confines itself";
- **[roots]** fourth column: "no files outside its spool once confined; before that, the signed configuration and that list".

**B5.4**, under the TLS decision table:

> `edge-out` fetches MTA-STS policies itself. It connects only to public unicast addresses that it looked up and checked, follows no redirect, and holds policies in memory only, at most 30 days; so after a restart every domain is a first contact again. A policy that cannot be fetched and is not cached counts as no policy, and is counted. Outgoing mail speaks TLS 1.3, or 1.2 where the receiving server offers no 1.3. The link between edge and vault speaks TLS 1.3 only, by the protocol versions that its configurations name. A certificate is checked against the MX host name only where this table requires a proof of identity. Version 1 asks no TLSA question and meets no TLSA condition.

**B2**, threat row A6: the mitigation reads "TLS 1.3 on the link between edge and vault; TLS 1.3 or 1.2 for outgoing mail". The residual gains: "outgoing mail to a domain without a cached `enforce` policy can be read or stripped of TLS by someone on the path; after each restart of `edge-out` every domain is in that state until its policy is fetched again".

**Appendix A**, the line "Transport security": behind it, "In version 1, 7672 and 6698 are not met, and no TLS report is sent."

**B1.1, FR-5**: behind it, "In version 1, outbound mail uses MTA-STS; DANE follows." The same words go behind "DANE" in threat row A6, in the B4 row of `inkfold-mta` and in milestone M3.

## Tests the cards must carry

1. A redirect, a status other than 200, another content type, a body of 64 KiB and one byte, headers over 8 KiB, and a server that stops sending: each gives "could not be fetched", within 60 s on a paused clock. Also: a policy host whose certificate has the wrong name, is expired or chains to no root; no `Content-Type`; a 200 with a body that is no policy, with and without a cached policy.
2. Every refused range, one address in it and the public address beside it, for port 443 and port 25; IPv4-mapped forms; the edge's own address.
3. A fake resolver that answers a public address first and `127.0.0.1` to the next question: the connection goes to the checked address, and the resolver is asked once.
4. `inv_7`: no domain, address or policy text in an error, a log or a `Debug` text.
5. A cached policy outlives a failed refresh; it ends at `min(max_age, 30 days)`; the 1,001st domain drops one; no second fetch within 5 minutes.
6. The three policy states reach `tls_requirement` as `true`, `false`, `false`, and the third is counted.
7. **Card T23b4 owns it**, in the pull request that adds `tls12` to its manifest: with the features as cargo resolves them, `rustls` has `tls12` and not `logging`, and **each configuration of the link refuses a TLS 1.2 peer**, as does every other configuration on `main` that day. (`edge-keyd` has none: it only signs.) It changes test 16 of T15g3b.
8. A self-signed, an expired and a wrong-name certificate: delivered under "opportunistic" and "unauthenticated", refused under PKIX. A bad handshake signature fails in all of them.
9. No TLSA query is made (the fake's list of questions).
10. One ClientHello with both versions, and no second connection after a failed handshake (A3).
11. No connection on port 25 before the policy state is settled (A4).
12. A delegated policy host behind a CNAME (A7).
13. An `enforce` policy is not pushed out by 1,000 failure marks (A6).
14. All addresses of a host dropped (A12).
15. A null MX, our own name at each preference, our own address (A13).
16. The order of A14, each limit at and one above.

**Owners.** Card T23b3: 2, 3 (the resolver half), 9, 12 (the lookup half), 14, 15, 16. Card T23b4: 1, 3 (the connection half), 5 to 8, 10, 11, 12 (the fetch), 13. Test 4 is in both cards, for what each owns.

## What this does not change

The rows of the TLS table, the retry schedule, the queue (SCR-005), the dialogue (SCR-098), `REQUIRETLS` (not honoured in version 1, SCR-098), inbound TLS and the link's version.

## Effects elsewhere

- `plan/tasks/T23.md`: cards T23b2 to T23b4 follow this request. T23b1 does not depend on it.
- `plan/tasks/T15.md`: test 16 of T15g3b, ruling L-7, test 7 of T15b1, and `tls12` in the "Forbidden" lists of T15b1, T15b3 and T15g3b. Pull request 255 releases T15g3b with test 16 as "neither `tls12` nor `logging`"; changing that test later needs a ruling of its own.
- `plan/tasks/T24.md`: T24f2 passes the waits, and brings the sandbox row of decision 1.
- `deny.toml`, `supply-chain/`: the crate lines of the HTTP client (G3).
- `docs/`: the operator's firewall rule, with the runbook of the edge.
- SCR-041 stays right for the day DANE comes.

## Questions for the CEO, in plain words

Questions 1 and 2: the CEO answered on 2026-12-31, "yes to both questions on outgoing mail". Questions 3 and 4: answered by the CEO on 2026-12-31: yes. The CTO asked him: "Do you say yes to the handshake-only TLS probe from the edge host once it is deployed, and yes to MPL-2.0 for the CA list file in a released image?" He answered: "yes". The CTO's reading is that the one word covers both, and no more than was asked:

- **Question 3, answered by the CEO on 2026-12-31: yes.** The probe connects to mail servers and does the TLS handshake only. It sends no mail, and it runs only after the edge is deployed. The measurement is still owed before real mail.
- **Question 4, answered by the CEO on 2026-12-31: yes.** MPL-2.0 is allowed for the list of certificate authorities as a file in a released image, shipped unchanged with its notice. MPL-2.0 is the licence as the question named it; this request has it as recalled ("Not checked"), and it is read from the file's own notice before a release carries the file. The sentence on licences in `CLAUDE.md` is the CEO's to change; a proposed sentence is in the decisions log (2026-12-31).

1. When another mail server proves nothing about who it is, may we still send to it encrypted, without checking its certificate? **Recommended: yes.** The alternative is that mail to servers with a broken or home-made certificate never arrives. Either way, a server that offers no encryption at all still gets the message unencrypted, as the accepted rule says, and someone between us and it can fake that.
2. May the first release leave out DANE, a second way for a domain to demand a checked connection? **Recommended: yes**, MTA-STS stays. It is yours to decide, because the requirement FR-5 and the threat table name DANE.
3. May we test, from the edge server, how many receiving mail servers understand only the older TLS 1.2? **Recommended: yes**, before the first real mail.
4. May the released images carry the public list of certificate authorities under its licence, once that licence is looked up? **Recommended: yes.**

## For the CTO

**The file of roots (ruled: the first option, with A11).**

| Option | Cost |
|---|---|
| **The amendment above: a file in the image, read once before confinement (ruled)** | B3.1's sentence changes. The image carries a list under its own licence (question 4) |
| Compiled in | No file is read. The list, or a crate of it, enters the repository or the build: `webpki-roots` 1.0.12 says `CDLA-Permissive-2.0` and is not in `Cargo.lock` (the CEO's, by crate name). A new list needs a release |
| Handed in at start by the parent | B3.1 stays. No parent process or hand-over exists; it is a new mechanism in the image and the start code |

`rustls-native-certs` 0.8.5 (`Apache-2.0 OR ISC OR MIT`, not in `Cargo.lock`) reads the same file as the first option and adds a crate for it.

**What `hyper` as a client would bring.** Not granted: the grant comes with the card's release, with each new crate's age and owner from crates.io (not looked up here).

| Package | Version, licence | State | Features |
|---|---|---|---|
| `hyper` | 1.13.1, MIT | in `Cargo.lock` | adds `client` to `http1`; default features off |
| `want` | 0.3.2, MIT | **new** | none |
| `try-lock` | 0.2.5, MIT | **new** (of `want`) | none |
| `pin-project-lite` 0.2.19, `smallvec` 1.16.7, `atomic-waker` 1.1.2, `futures-channel` 0.3.34, `futures-core`, `httparse` 1.10.1, `itoa` 1.0.19 | | in `Cargo.lock` | asked for by `client` and `http1` |

Versions of `want` and `try-lock` and both licences are *observed* in the local cargo registry; what cargo would in fact resolve was not run. Also needed at the release, and also not granted: the glue of `tokio` and `rustls` (`tokio-rustls` 0.26.6, `MIT OR Apache-2.0`, not in `Cargo.lock`, default features off; T51 asks to decide it once), an I/O adapter for `hyper` (our own, or `hyper-util`, not in `Cargo.lock`), `tls12` of `rustls`. `xtask/layers.txt` already has "allow edge-out inkfold-mta".

## Not checked

- No resolver, HTTP client or TLS client was built or run. What the DNSSEC features add was not worked out.
- The licence of the list of authorities is recalled. RFC 6698 and 7671 were not read for this request.
- Whether the edge host allows outbound port 25 and 443.
- How many receiving servers offer only TLS 1.2, only DANE, or a certificate that does not check.
- A Fable 5.2 review of the first text is on pull request 260. The text of 2026-12-30 had a Fable 5.2 check on 2026-12-31; its amendments, as written in here, have had none.
