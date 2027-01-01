# SCR-112: The key of `vault-core`'s listener for clients, in a test install

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30, for test installs only.** The CTO read it whole; the Fable 5.2 check of its text is on pull requests 277 and 282, and on 296 for the acceptance. Decision 5 rules the port that `vault-core` binds. Making the mapping of 443 on a real host is not accepted here: T45c and G5. Owed before real mail: O-31 (where the key lies in a release) and T38; and it is not reviewed by a human cryptographer. Nothing is built. **Disposable keys only, never real mail. Not reviewed by a human cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Sonnet 5.6)
- Spec sections changed: B3.1, one sentence under the table (decision 5); B5.11, one paragraph on tailnet mode
- Accepted requests changed: SCR-074 (part 2, rule 6, and its worked list), SCR-033 (the working list of fields, and the sentence on certificates outside the file), SCR-088 (the position of the Directory's key on standard input)
- Contract files: none
- Protected parts touched: the cryptographic design (B0.9) is taken as touched: this request names the key, its type and the TLS of one listener. INV-13 is kept: `edge-gate` still only splices. INV-3 is read as SCR-088, decision 5, reads it: a server key of the vault's own opens no member's mail. No invariant changes, and none is read in a new way
- Human review needed: the CTO. The CEO: nothing new. It rests on two readings that are marked as not the CEO's word: that a test-only build with throwaway keys is no plain-key fallback (SCR-074, header), and the reading of INV-3 in SCR-088, decision 5
- Sources: OP-36 of card T20 (on the branch `378-cards-vault-intake` at `e43f742e`, not on `main`) (on `main` since); SCR-003 (part a), 004 (part b), 033, 045, 055, 058, 059, 060, 070, 074, 079, 082, 083, 084, 088, 101 (on `main`); ADR-020 (proposed); cards T20, T28 (E-4), T31, T45, T51; `spec/SPEC.md` B1.2, B3, B3.1, B5.11, Appendix A; `spec/crypto.md`, K-43 and O-31; `crates/edge-keyd/src/unlock.rs` and `key.rs`, `crates/inkfold-config/src/fields.rs`, `crates/inkfold-evp/src/pinned.rs`, `crates/inkfold-testkit/src/install.rs` and `certificate.rs`

*Read* is in a file of this repository. *Worked out* is a step of logic. *Judgment* is an opinion. *Recalled* was not looked up. Nothing was run.

## Why

`vault-core` can be built as far as its start, and a client still cannot reach it over TLS. SCR-074, part 2, rule 6: "No key for clients is in this list: who makes it is open (O-31)". This is the one contract missing between "the vault starts" and "a client gets an answer over TLS" (OP-36).

**Ruled by the CTO, 2026-12-30** (given to the drafter; on no text of `main` before this one): for test installs only, under the feature `test-install`, a second item on standard input is the private key of the client listener, and its certificate stands in the signed configuration, as the link's key and certificate are handled today. A real install refuses to start until O-31 is settled, as before. *Refused:* all of it waits for O-31 and T38; then no test reaches a client before them.

## Decision 1: standard input of `vault-core`

The form is that of SCR-074, part 2, rule 6: each item is 4 bytes of length, big-endian, and then its bytes; then the end of the input. At most 16 items of at most 4,096 bytes, in one `Zeroizing` buffer.

| Item | What | Encoding | Size |
|---|---|---|---|
| 1 | the link's key, Ed25519 | PKCS#8, DER | 48 bytes as the harness writes it (*read*, `pkcs8`) |
| 2 | **the key for clients,** ECDSA P-256 (decision 4) | PKCS#8 (RFC 5958), DER, the curve named in the key's algorithm field (*recalled*) | not fixed; at most 4,096 |

- **Exactly two,** in this order, in both access modes, from the merge of card T20c5 on. Fewer or more is a wrong count. **Until T20c5 is merged `vault-core` takes one item, as today** (card T20, step 6). T20c5 brings the second (*ruled by the CTO, 2026-12-30*).
  - *2026-12-31, the CTO:* card T20c5 (pull request 348) builds the reading of two items (`unlock_both`) and does not wire it; the program takes one item until the joining card T20d3 calls it. So "from the merge of card T20c5 on" reads "from the merge of card T20d3 on".
- **The key that signs the Directory** (SCR-088), when T17d adds it, is the **third** item. SCR-088, decision 5, calls it "a second item"; that changes here.
- *Why before the Directory's:* this one is likely built first (*judgment*), and no program reads either yet.

## Decision 2: the field `client.certificate`

| Field | Form | Who reads it |
|---|---|---|
| `client.certificate` | a string of lower-case hex digits, an even number of them: one certificate in DER, 1 to 2,048 bytes. **Optional** in the table `client` | `vault-core` |

- **What `inkfold-config` checks:** the hex and the two bounds, else `Value`. The DER is not looked into, as for the two certificates of the link (*read*, `fields.rs`). `ed25519::usable` checks a raw Ed25519 public key and nothing about a certificate, so it is not used here. The crate gets no certificate parser and no TLS library: `edge-gate` links it.
- **The upper bound is new** (*judgment*, ruled by the CTO, 2026-12-30): the link's certificates have none but the file's. It is the certificate size that SCR-004 measures with.
- **Absent:** `load` accepts the file, with the field or the table `client` missing. The function of `vault-core` that takes its fields (step 2) returns `Value` in a test install. `edge-gate`, which reads the table `client` too, does nothing with the field. A release reads no certificate and refuses at step 6 as before, so a real install needs no certificate that nobody can make yet.
- **The card that adds the field is T27c4** ([T27c](../plan/tasks/T27c.md)).
- **The limits, recounted.** SCR-004, part b (accepted), measures the largest list with 7 `dkim` entries: 330 items and 250 pins of 6 each, **1,830**, in 52,459 bytes. This field adds a key and a value: **1,832 of 2,048**. SCR-003, part a (accepted, not built), raises `dkim` to 20 entries, 8 items each: 13 more are 104, so **1,936 of 2,048** (all *worked out*). Bytes: at 2,048 the field adds about 4,110, so about 56,600 of 65,536 with 7 entries. With 20 entries of the longest names, about 440 bytes each, it is about 62,300 (*estimate*, not measured). The reader on `main` still says 512 and 7 (*read*); the cards of SCR-004 and SCR-003 change them, not this request's.
- **This changes a ruling of SCR-033:** "Two certificates are left out: those of port 25 and of the vault's HTTPS, which a public authority renews." The certificate here is renewed by no authority: a client pins its key (decision 4; SCR-079, change 1). The sentence stays true for port 25 and for the web certificate of `web_name` (SCR-079).
- **The certificate of a test install** has the form of SCR-084, decision 4: version 3, no extension, a filler in the place of its signature, which no client of ours checks. What the harness's `certificate()` writes today names Ed25519 as the signature's algorithm whatever key it holds (*read*).

## Decision 3: the start, and what is refused

Each refusal is one constant line, a failure code, and no port opened (SCR-074: `listen` is step 8). No line, error or `Debug` has a byte of an item or of the key (INV-7). The order at step 6 is that of SCR-074, rule 7.

| Step | What is found | Line |
|---|---|---|
| 2 | no `client` table or no `certificate` in it; the field out of its form | that of `Value` |
| 6 | too many or too long items | "refusing to start: too many keys on standard input, or one that is too long" |
| 6 | a cut item | "refusing to start: the keys on standard input are cut off" |
| 6 | not two items, so also **a missing second item** | "refusing to start: not as many keys on standard input as the configuration needs" |
| 6 | an item that the library does not load, or a key of another kind for its place: item 1 is Ed25519, item 2 is ECDSA on P-256. P-384 is another kind, so the check is of the whole head of the `SubjectPublicKeyInfo`, not only of "ECDSA" | "refusing to start: a key on standard input is not of the kind for its place" |
| 6 | the link's key is not that of `link.vault_certificate` | "refusing to start: the key of the link is not that of the configured certificate" |
| 6 | **new:** the key for clients is not that of `client.certificate`, or the library cannot read the certificate. An answer "unknown" is a refusal too | "refusing to start: the key for clients is not that of the configured certificate" |

**Dates are not looked at,** neither `notBefore` nor `notAfter`: one rule, the link's (SCR-083, decision 2; *ruled by the CTO, 2026-12-30*). So an expired certificate is no refusal and has no row above.

**How the kind and the match are checked.** The `SubjectPublicKeyInfo` of the loaded key is 91 bytes and starts with `30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00`, then `04` and 64 bytes (*recalled*; the card checks it against RFC 5480, which is not in the repository). The key is matched to the certificate with the library's `keys_match`, as in `edge-keyd`'s `unlock.rs`. `Pin` of `inkfold-evp` takes Ed25519 only, so it is not used here and not widened.

**The key.** The bytes are read into the one `Zeroizing` buffer. The copy for the TLS library is made at its final size and given to it, as `edge-keyd` does; `edge-keyd`'s code says that the library wipes it (*read*, `key.rs`; not checked in the library). The loaded key lives in the library's memory and has no `Debug` of ours. **The program writes it to no file and no log.** Step 1 of SCR-074 gives `vault-core` no core file and no dump, and does not lock its memory, so the host's swap is not covered.

**A release** (no `test-install`) reads nothing and ends with "this version has no way to unlock its keys" (SCR-074, rule 1).

**The key serves nothing else.** SCR-055, condition 3: the link's keys are used for nothing else, "not `wg0:8443`". A P-256 key cannot be a link key, which is Ed25519 (*worked out*).

## Decision 4: the TLS of the listener

**Ruled by the CTO, 2026-12-30:** the key is ECDSA P-256 only; the ALPN list is `http/1.1` only; no session resumption.

| | |
|---|---|
| Version | **TLS 1.3 only** (`spec/SPEC.md:234`, A6; T51j, deliverable 1) |
| Provider | `rustls` with `aws-lc-rs`, as ruled for the workspace (T51j) |
| Key exchange | the provider's default groups, where X25519MLKEM768 stands first in `rustls` 0.23.49 (*read* by the review of pull request 277), so nothing is set. That the line "prefer X25519MLKEM768" (`spec/SPEC.md:1410`, on mail transport) binds this listener too is a reading. A test reads the group that our own client (T51j) negotiated |
| Signature | ECDSA P-256 with SHA-256 (**ruled**). B5.11 names ECDSA P-256 for device certificates, and SCR-079 takes it for the web key. It is the key of a test install; O-31 still sets the real type of K-43 |
| Resumption, early data | **none (ruled):** no tickets, no session cache, as on the link (SCR-055, condition 2); no early data |
| Client certificate | not asked for in tailnet mode. Who the caller is stays the token and proof of SCR-045 and SCR-060 |
| ALPN | **`http/1.1` only (ruled).** The refusals are in the table below |
| SNI | the vault does not look at it (**ruled**) |
| Key logging | off |

| The client offers | What the listener does |
|---|---|
| `http/1.1`, alone or among others | selects `http/1.1` |
| a list without `http/1.1` | the handshake fails with the alert `no_application_protocol`; no HTTP |
| no list | **the connection is closed after the handshake; no byte is read and none is answered.** `rustls` does not do this by itself (*recalled*), so the listener looks at what was negotiated |

Each ends that one connection and nothing else.

The handshake runs in the connection's own task and has a deadline (card T20, "The listener is handed in"; the number is T20c5's).

**Access mode.** In **tailnet** mode this listener is `client.listen`. In **public** mode B5.11 wants a device certificate "before it reads any HTTP byte", which needs T38. Until T38 is built, `vault-core` of a test install in public mode makes all the checks above and **does not open `client.listen`**; it logs one constant line: "the listener for clients is not opened: public mode needs a check of device certificates that this version does not have". It never serves a public client without that check (**ruled**). `access = "public"` keeps its meaning (B5.11, M-9): a certificate of the device before any HTTP byte. The web listener of SCR-082 (`client.web_listen`, `:8444`) has a key of its own (SCR-079) and is not part of this request.

**What a client pins.** `spki` is the SHA-256 of the DER `SubjectPublicKeyInfo` of the key in `client.certificate` (B5.10; SCR-070, decision 2; over the DER, **ruled**). The client refuses any other key and checks the handshake signature with that key. It trusts no name and no date (T51j, deliverable 1: "the names and dates of the certificate are not what is trusted"). In a test install the key is the fixed test key of "Tests owed". It stands in a public repository and not under `vectors/`, so it is not on the list that ADR-020 (proposed) has clients refuse. It protects nothing: a release refuses a test install's id and reads no key.

## Decision 5: the port

*Read:*

- B3.1, row `vault-core`: "tailnet 443 or `wg0:8443`". B5.11 says of tailnet mode only that the API listens "only on the private network", and names no port there.
- The deployment card T45c publishes 8443, 7443 and 8444 on the WireGuard address.
- `client.listen` is already a signed field with a port (SCR-033).
- The base address has no port when it is 443 (SCR-070, `base`), and card T20 makes `htu` from `client.api_name` alone. The invite of SCR-101's example has `port=443`.
- B3.1: `vault-core` has "no capabilities". SCR-074, step 3, binds a port below 1024 before the sandbox for edge processes only. T28, E-4: "settle it in T20d3's card".

| Option | Cost |
|---|---|
| **(a) (ruled) `vault-core` listens on what `client.listen` says, 8443 in our files. In tailnet mode the client dials 443, and the deployment maps the private network's 443 to that port** | No capability. The base address, `htu` and `port=443` stay. The mapping is work of the deployment, and T45c does not have it |
| (b) `vault-core` binds 443 itself | `NET_BIND` and step 3 of SCR-074 for `vault-core`, against B3.1's "no capabilities" |
| (c) Clients dial 8443 | The base address, the invite and `htu` carry `:8443`; `client.api_name` no longer gives the base address alone, and public mode dials 443 all the same |

**Ruled by the CTO, 2026-12-30: (a).** It answers T28's E-4 here and not in T20d3's card. A test install has no mapping: its client dials `client.listen` itself, `127.0.0.1:8444` in the harness.

## Text the spec gains

**B3.1, under the table:**

> `vault-core` binds no port below 1024. Where clients dial 443 on the private network, the host or the container maps it to the port of `client.listen`.

**B5.11, under "Tailnet mode":**

> The vault shows a certificate of its own, and a client trusts it by the pin of its key (B5.10), not by its name or dates. TLS 1.3 only, ALPN `http/1.1` only, without resumption. In a test install the key comes on standard input and its certificate is `client.certificate` of the signed configuration; a release refuses to start until the vault's keys at rest are settled.

## Changes to accepted requests

- **SCR-074, part 2, rule 6,** the row of `vault-core` becomes: "the link's key, then the key for clients, both PKCS#8. The key that signs the Directory joins with T17d (SCR-088) as the third." The sentence "No key for clients is in this list: who makes it is open (O-31)" is replaced for test installs; who makes it in a release stays open (O-31).
- **SCR-033,** the working list: the row of decision 2 here; and its sentence on the two certificates, as decision 2 says.
- **SCR-088,** decision 5: "a second item" is the third.

## Tests owed

**The key of the tests** is one fixed, disposable ECDSA P-256 key, its certificate and its `SubjectPublicKeyInfo`, written as bytes in test code (`vault-core`'s tests and `inkfold-testkit`), each marked "test key, never used elsewhere" (*ruled by the CTO, 2026-12-30*). No generator and no new dependency. It is an exception to the harness's rule that keys are new in each run (T31a1; the comment on `DisposableKeys`).

| Test | The fault it must notice |
|---|---|
| Configuration: `certificate` absent is good for `load`; upper case, an odd count, empty and 2,049 bytes are `Value`; the largest working list with it loads, once the reader takes 2,048 items | a field that is not checked, or a budget that breaks |
| One item, three items, the two swapped | a wrong count or order taken |
| Item 2 of Ed25519, P-384 or RSA | another key type served |
| Another P-256 key; a certificate of junk | a listener that shows a certificate which it cannot sign for |
| A right key with a certificate past its end still starts | a date check that nobody ruled |
| ALPN: a client with another list, and one with none, get no HTTP answer; one with `http/1.1` among others does | another protocol served |
| In each refusal: nothing listens on `client.listen`, and no byte of either key is in any output (markers planted) | a port before the keys; a key in a log |
| A right pin gets an answer over TLS; a wrong pin does not; a TLS 1.2 client does not; a second connection is a full handshake; the group is X25519MLKEM768 | the settings of decision 4 |
| Public mode: nothing listens on `client.listen` | a public client served without its certificate |
| The release build refuses at step 6 with anything on standard input | the test seam in a release |
| After the harness's run no file of the install holds either key | a key written to disk |

## Effects elsewhere: the cards

| Card | What |
|---|---|
| **T27c4** | the field `client.certificate` |
| **T20c5** (its card is in T20) | the TLS listener, the second item, the use of the field, and the harness's part, **in one pull request** (see the dated line in decision 1). So no test that starts `vault-core` needs a key for clients before T20c5 brings both. Its wait for T38 then holds for the public part only |
| T17d | the Directory's key is the third item |
| T20d1a, and card T20, step 6 | stay at "one item on standard input"; T20c5 makes it two (see the dated line in decision 1) |
| T31a2 | has a client of `vault-core` only after T20c5. Its stage, a sealed record from the spool to a row in the vault, needs none |
| **The harness** (`install.rs`, of the merged T31a1; T20c5 is granted it) | its configuration opens the listener: `access = "tailnet"`, `client.certificate` of the fixed test key; the ports stay as they are on `main` (`[client] listen = 127.0.0.1:8444`, `gate_listen = 127.0.0.1:8443`). The table `public` stays, for the programs that take it. It gives the key as the second item, and plants for its search the 32 bytes of the private number, their hex and the whole item. A test that needs a real `edge-gate` in public mode writes a configuration of its own: what `access = "public"` means does not change |
| T28e3 | the filter lets `vault-core` bind, listen and accept on `client.listen` |
| T51j | it offers ALPN `http/1.1`; and a test dials a loopback address while the base address stays `https://mail-api.example.org`: its file or its test needs the address to connect to |
| T45c | the mapping of decision 5, if (a) |

**SCR-111** (accepted by the CTO under the CEO's delegation on 2026-12-31; on `main`) adds sentences on the certificate file of **port 25** to the same passage of SCR-033. It leaves that certificate outside the signed file and says nothing of the vault's, so the two do not reword each other (*read*).

## For the CTO

**Ruled by the CTO, 2026-12-30, and written in above:** the key is ECDSA P-256 only; ALPN `http/1.1` only and SNI not looked at; no session resumption and no early data; dates not looked at; the port (a); no client listener in public mode before T38; `spki` over the DER `SubjectPublicKeyInfo`; T20c5 brings the second item (see the dated line in decision 1); the tests use a fixed key; the upper bound of `client.certificate`, 2,048 bytes (a judgment of size, ruled). **One question was open; it is ruled under it:**

1. **The TLS adapter for `vault-core`, at G3 (as it was asked; the ruling is below).** T20c5 needs `rustls` 0.23.49 (in `Cargo.lock`) and its lines in `xtask/layers.txt`. *a)* Grant `rustls` and `tokio-rustls` 0.26.6 (not in the lock file; T26 and T40 wait for it too) with T20c5. *b)* No new package: T20c5 writes the glue between `rustls` and `tokio` itself, which is more code of our own on the path of every client byte. **Recommendation: a**, high.

**Ruled by the CTO, 2026-12-30: a.** `tokio-rustls`, exactly `=0.26.6`, default features off, as ruled for `edge-smtpd` (card T12c2a) and for `edge-spool` (the decisions log, 2026-12-30, T15g3b). T20c5 uses it once it is in `Cargo.lock` through the pull request that brings it with the checks of B11.8 (cargo vet; that the crate is on crates.io, its age and its owner); if that pull request is not merged when T20c5 is built, T20c5 stops and asks: an engineer adds no dependency.

## What this does not decide

Where the key lies in a release, and who makes it (O-31); the public mode's device certificates (T38); the web certificate (SCR-079); the real login of a client (T22d4). Nothing here is for real mail.

With the change that accepts ADR-020, and not before, the fixed key's public half goes on its list of test keys under `vectors/`. This request writes nothing under `vectors/`: that path is human-owned, and the file there is written then, by whoever the decision that accepts ADR-020 names.

**Open, and not decided here (ruled by the CTO, 2026-12-30, as a thing to settle when ADR-020 is accepted, not before):** once the key is on that list, a client that follows ADR-020 refuses to pin it, and the pin test of this request could not pass as written. ADR-020 writes down rules of the CEO, so this request does not read it in a new way. Until ADR-020 is accepted the fixed key is on no list and the pin test stands as written; the change that accepts ADR-020 must say which build pins a listed key in a test and show that a release build refuses it. ADR-020, point 6, also derives every fixture key from a public seed; this key is written as bytes. That is settled with the same change, which names the card that owes the refusal in a released client.

## Not checked

Nothing was run. SCR-045, 058, 059, 060, 070, 082, 083 and 101 and ADR-020 were read in parts or through searches, not whole; of SCR-079 and 084 some long lines were read cut. Whether the TLS of each app platform takes a P-256 server key and offers ALPN `http/1.1`. No configuration of the largest size was written or measured. Whether `rustls` loads a P-256 key of each PKCS#8 form, gives the `SubjectPublicKeyInfo` of a loaded key, and accepts a certificate with a filler signature of another algorithm is not checked: T20c5 and T31a2 show it, and stop if it cannot. How a client on the private network reaches a port that is published on the WireGuard address was not looked at.
