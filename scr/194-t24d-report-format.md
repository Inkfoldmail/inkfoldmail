# SCR-194 — The content of a delay notice and bounce

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, after independent review
- Date: 2027-01-01
- Spec section affected: B5.4, including the explicit exception for terminal uncertainty in §1
- Protected parts and invariants changed: none proposed. The report is an RFC message body. No inkfold wire, journal, queue, or envelope format change is requested.
- Sources: [T24d](../plan/tasks/T24.md#t24d-bounces-notices-mail-inside-the-install), [SCR-005 §5 and E6](005-outbound.md), [T23c](../plan/status/T23c.md), [RFC 3464](../vectors/third-party/dsn/rfc3464.txt) §§2, 3, 4.3, and Appendix A, [RFC 6522](../vectors/third-party/dsn/rfc6522.txt) §3, [RFC 3463](../vectors/third-party/smtp/rfc3463.txt), [RFC 5322](../vectors/third-party/mail/rfc5322.txt).

## 1. The report and its source values

The report has constant English wording and includes no original headers or body, raw SMTP diagnostics, or remote host names. RFC 6522 §3 permits two parts and recommends returning content by default when no explicit return preference was supplied. B3 omits that content for confidentiality and bounded size. The journal's three-digit SMTP reply is distinct from the enhanced status. Use RFC 3463 values and omit optional `Diagnostic-Code`, since the current model lacks enough information for accurate attribution.

**Amendment to B5.4.** If any recipient in a reserved terminal report has an uncertain delivery outcome, send the original sender one plain-text notice with the outcome of every selected recipient in order. This replaces the DSN for the entire reserved report, including mixed reports containing definite failures or expiry. The notice contains no machine-readable DSN part or fields for any row. A terminal uncertain recipient is shown as unknown and never as failed. Use the existing bounce reservation, null reverse path and spool-before-settlement order. Other terminal reports and delay reports use the DSN format as before.

RFC 3464 §2.3 requires a per-recipient block for each recipient for whom a DSN is issued. This exception issues no DSN for any recipient in that report. A machine-only DSN consumer receives no failure record even for the definite rows in a mixed report. The sender reads all outcomes in one notice. RFC 3464 §2.3.3 has no terminal `unknown` action. `failed` with an extension can still be treated as definitive failure by generic clients, and `delayed` would promise another attempt. A mixed multipart report with only definite machine rows is another possible reading of the format. It creates different recipient sets for machine and human consumers and can hide terminal uncertainty from automated handling. Using plain text for the whole report makes the exception explicit and avoids a second report or a change to the reserved recipient set.

`edge-out` is the reporting MTA. T24f2b supplies the verified configured edge host name, the configured postmaster mailbox, the original submission's authorized non-null return mailbox from its envelope, the report preparation time in UTC, and a fresh report Message-ID token supplied by the caller for every rendering attempt. The caller checks that the return mailbox resolves through the accepted sender-account rule and that the header and recipient envelope point to that mailbox. A missing, null, or unresolved return mailbox is a caller error, with no report generated or routed to a substitute. The report envelope itself still has the null reverse path from SCR-004 part a. The caller generates a fresh 16-octet Message-ID token through its approved source for every attempt, including a retry. Changed inputs therefore never reuse a Message-ID. The separate reserved delivery id remains stable through all attempts and is the sole spool/journal deduplication key. It does not enter the report or the writer port. Same complete resolved input, including Message-ID token, gives identical bytes.

**Caller and deployment preconditions.** For deployed reports the verified reporting host must be a fully qualified domain name registered in DNS, and `postmaster@` that host must be a valid, operator-handled mailbox, as required by RFC 3461 §9.3. The configured `From` mailbox must be a valid responsible postmaster contact. Verify these conditions at the caller/deployment boundary before enabling report handling. A syntactically valid hostname or mailbox alone does not prove either condition. The writer checks only the resolved ASCII syntax and makes no DNS or mailbox probes. The `edge.example` and `example.test` values in the card are synthetic serialization fixtures. They do not establish deployment readiness and are never configuration defaults.

The writer accepts only report-wide resolved values and one of two closed input variants:

- `Delay(OneDay | ThreeDays, rows)` takes rows marked `Pending` or `PendingUncertain`.
- `Terminal(rows)` takes rows marked `Failed`, `Expired`, or `Uncertain`.

Each row is one validated envelope mailbox with its enum value. Each variant has a validated nonempty collection of at most 100 rows. The caller validates the selected places for count, uniqueness, range and eligibility before doing any mailbox lookup, then preserves their order and accepted mailbox case and spelling. Delay selects current `Queue::pending()`; terminal takes the exact `Report::Bounce` reservation. Duplicate mailbox strings for distinct valid places are preserved if the submission contract permits them. The writer validates its own field and row-count bounds, receives no place or arbitrary action/status string, and has no journal, original mail, or remote reply input.

## 2. Exact ASCII form

Each line shown has `CRLF`. An empty line consists of `CRLF` alone. Substitutions in braces are values from §1 and are never emitted literally. Use fixed order, case and spacing. One DSN block follows `Reporting-MTA` for each recipient, preceded by an empty line. Emit the uncertainty extension only for a pending uncertain delay row. A terminal report uses this layout only when every selected outcome is definite (`Failed` or `Expired`). The final `CRLF` of each part's content and the separator `CRLF` before the next delimiter are both present. There is no preamble, epilogue or third part. The boundary is a fixed ASCII token `inkfold-dsn-v1`: no user-controlled line can start with `--` because variable fields may contain no line breaks and always follow fixed headers or indentation. A fixed boundary is sufficient for the single, non-nested report.

```text
Date: {weekday}, {DD} {Mon} {YYYY} {HH}:{MM}:{SS} +0000
From: <{postmaster}>
To: <{return-mailbox}>
Message-ID: <dsn.{32 lowercase hexadecimal digits of fresh report token}@{edge-host}>
Subject: {subject}
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status;
 boundary="inkfold-dsn-v1"

--inkfold-dsn-v1
Content-Type: text/plain; charset=us-ascii
Content-Transfer-Encoding: 7bit

{intro}

  {recipient mailbox}
  {per-recipient sentence}

--inkfold-dsn-v1
Content-Type: message/delivery-status
Content-Transfer-Encoding: 7bit

Reporting-MTA: dns; {edge-host}

Final-Recipient: rfc822; {recipient mailbox}
Action: {action}
Status: {enhanced-status}
X-Inkfold-Delivery-Outcome: unknown

--inkfold-dsn-v1--
```

If any terminal row is `Uncertain`, keep the same outer header order through `MIME-Version`, with `Subject: Delivery attempts stopped with uncertainty`, then `Content-Type: text/plain; charset=us-ascii` and `Content-Transfer-Encoding: 7bit`. Follow those headers with one empty line and the normal terminal human content, with all selected rows in order and a final `CRLF`. Emit no MIME boundary, `report-type` or DSN fields for any row. In a mixed notice, definite rows still use their respective human sentences from the table. Only rows classified as definite failures use the sentence `Delivery failed.`

In the human part, repeat the two indented lines once per selected recipient in the given order, with no intervening blank lines. `Date` describes this report, with weekday computed from the same valid input and an English three-letter month. The report's `Message-ID` is its own identifier. No `Original-Envelope-Id` is invented from it or from the journal. `Original-Recipient` is omitted, per RFC 3464 §3; this design has no separately supplied original-recipient field.

| Report | Subject | Intro |
|---|---|---|
| One day | `Delivery delayed after one day` | `Delivery is still pending for the recipients listed below.` |
| Three days | `Delivery delayed after three days` | `Delivery is still pending for the recipients listed below.` |
| Bounce | `Delivery attempts stopped` | `This server will make no more attempts for the recipients listed below.` |

| Fixture input selected by the caller | Action | Status | Human sentence | Unknown field |
|---|---|---|---|---|
| One-day or three-day delay, no attempt or `Deferred(None/Some(451))`, no unanswered history | `delayed` | `4.0.0` | `This server will continue trying.` | Absent |
| One-day or three-day delay, unanswered history (including a newer `Deferred(Some(451))`) | `delayed` | `4.0.0` | `The recipient may have received the message. This server will continue trying.` | Present |
| Bounce, `Failed(None/Some(550))`, no unanswered history | `failed` | `5.0.0` | `Delivery failed.` | Absent |
| Bounce at queue expiry (including the early limit before the key ends), no attempt or `Deferred(None/Some(451))`, no unanswered history | `failed` | `4.4.7` | `The time allowed for delivery expired.` | Absent |
| Terminal, unanswered history, including `Unanswered`, later `Deferred(Some(451))`, or later `Failed(Some(550))` | Human only | Human only | `Delivery is uncertain. The recipient may have received the message.` | No DSN block |

`4.0.0` and `5.0.0` are the generic temporary and permanent classes. `4.4.7` reports the local queue time limit. A raw `451` or `550` never appears. Pending uncertainty can retain the accurate `delayed` action because retries continue. Only that case uses `X-Inkfold-Delivery-Outcome: unknown` as an optional per-recipient field. A machine reader that ignores that field still receives the correct retry state.

## 3. Bounds, international mailboxes and terminal behavior

The ASCII form admits one unbracketed `local@domain` with exactly one `@`. The local part is 1–64 ASCII octets. It consists of nonempty atoms joined by single dots. Each atom contains only ASCII letters, digits, or these characters: `! # $ % & ' * + - / = ? ^ _ { | } ~` and the backtick. The domain has at least two nonempty labels separated by single dots, each 1–63 octets, starting and ending with an ASCII letter or digit and containing only ASCII letters, digits and internal hyphens. There is no final dot. Apply this same DNS grammar to the reporting host, with a maximum of 253 octets. The total mailbox limit, including `@`, is 254 octets. Both forms preserve original case. Quoted local parts, address literals, display names, whitespace, control characters and non-ASCII bytes are outside this writer's ASCII subset. The caller must demonstrate that the admitted submission and return-mailbox shapes fit it, or the unsupported forms hold rollout. No field permits truncation, lossy substitution or embedding CR/LF.

The line cap is 998 octets before `CRLF`, and the size cap is 96 KiB including all headers and `CRLF`. At 100 recipients, each ASCII row with a 254-octet mailbox twice, the longest human sentence and the optional pending-only extension uses fewer than 700 octets. Bounded headers and part markers use fewer than 2 KiB. RFC 2045 §§2.7 and 6.4 and RFC 2046 §5.1.1 govern encoding and boundary placement; RFC 3461 §§9.1 and 9.3 register `rfc822` and `dns`. The writer returns the complete bytes or an error.

An international domain is representable in the ASCII form only if the admitted envelope already contains its A-label spelling and the local part matches this grammar. The renderer does no IDNA conversion. For a future accepted UTF-8 mailbox, propose RFC 6533 §4.1 `message/global-delivery-status` with `utf-8;` structured recipients and RFC 6532 UTF-8 headers where needed, with RFC 6533 §4.4 handling of `multipart/report` and transfer encoding. RFC 6533 also specifies 7-bit address forms. Select and verify the exact UTF-8 form and any downgrade against the consuming local path in a separately reviewed follow-up; no original-message part is used. The additional texts are pinned under [SCR-197](197-t24d-pin-more-dsn-texts.md). Until UTF-8 support is approved, the ASCII writer yields `UnsupportedMailbox` for such a form. Do not drop a recipient or substitute a surrogate address.

The caller leaves `Reserved` and `Stored` semantics unchanged. A repeated delay with no pending recipients is an obsolete no-op: no rendering attempt or Message-ID token, no DSN, spool call, or `Stored`. Normal `Queue::step` makes a notice only while at least one place is pending. If a caller's snapshot is stale, discard the work and re-evaluate from the current queue state. If an empty delay is returned with unchanged state, surface a caller invariant error without spinning. An empty bounce, out-of-range or repeated place, selected delivered recipient, invalid field, or incompatible kind/action is an error. No report advances to `Stored` after an error. The caller may use only existing wait and end rules. Never retry indefinitely in a tight loop, turn a writer refusal into a successful delivery, or add a new `Lost` cause. `End::Delivered` and `End::Undelivered` emit no new DSN. An existing `End::Lost` emits none because the evidence or material needed may be unavailable. The key-expiry ordering remains the queue's.
