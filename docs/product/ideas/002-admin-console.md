# Idea: the admin console, and several domains in one install

Date: 2026-12-30 · Drafted by an agent of the CTO at the CEO's direction of 2026-12-30, for the CPO's brainstorm.
Nothing here is decided. No code and no change request comes with it.

**In five lines, for the CEO**

1. One install can serve two domains. The design has it from the start; the parts that create a domain and an address are not written yet.
2. A first console can list accounts, invite, set a limit, suspend, give a role, show the domains and show the activity log.
3. It cannot be on the web page as decided today: administration works from an installed app or a command, not from a browser login.
4. Adding a domain, renaming the server or pairing the hosts can never be one button: the owner's key signs that, on a device of its own.
5. It will never show who wrote to whom, a message trace, or held mail to release. The server keeps that from administrators on purpose.

*Marks:* **measured** (our data), **observed** (read in the named text), **judgment** (an opinion, with a confidence).
Everything proposed here is *judgment*. "Pull request 125" and "230" are open; their texts are not on `main`.

## The problem

- **Who has it:** the person who runs the install for a household. The first install has two domains and at least two accounts.
- **In the CEO's words** (2026-12-30): "I want full fledged UI and supporting functionalities in the backend".
- **Today:** nobody can administer anything. `inkfoldmail-admin` has no command, and `vault-core` refuses to start
  (*observed*, `crates/inkfoldmail-admin/src/main.rs`, `crates/vault-core/src/main.rs`).
- **How often it hurts:** often in the first week, then rarely (*judgment*, medium). In a household the console is a set-up tool more than a daily one.

## Evidence

The CEO's prototype was read at commit `f6dc9db` of `Inkfoldmail/website`, folder `app-prototypes/`. It has two consoles:

- **C**, the current one (`console.js`; 26 of the 133 entries in the group "Installation");
- **E**, the earlier one (`admin/`), which its README keeps "for comparison".

C already leaves out most of what the design forbids. It says itself: "Administrators have no mailbox reader, personal device list or
message-level delivery log" (`console.js`). Most conflicts below come from E.

### 1. Every group of screens, and what the server has for it

**What "merged" means here:** the rule or the function is on `main` with tests. **No screen can reach any of it yet.** The handlers (T34b)
and the server's start (T20d) are missing.

| # | Screens (where) | What they show and do | State | The source, and what could be shown instead |
|---|---|---|---|---|
| 1 | Overview (C, E) | counts, mail flow, status, recent activity | Designed, not merged | Accounts, domains and the log come with T34b. For mail flow and status see 2 and 17 |
| 2 | Installation status (C) | edge, vault, link, backup: online or not | Designed, not merged | `inkfoldmail doctor` on each host (T44d; the request is in pull request 125). A command's report, not a live screen. `Install/get` answers `unknownMethod` for now ([SCR-073](../../../scr/073-admin-methods.md), change 1) |
| 3 | Pair the hosts, change the server's name (C, E) | a form and a button that "signs" | **Forbidden as shown** | "The configuration is signed by the owners' key (B5.9), so a method cannot change it" (SCR-073, change 1). Instead: the console prepares the change, the owner signs it on the owner's device (part 3) |
| 4 | Backup, test a restore (C, E) | run a backup, check it | Designed, not merged | Commands of T30, not released (pull request 125). C says so too: "Use the operator CLI" |
| 5 | Domains: the list and its state (C, E) | name, verified or not | Merged | `AdminScope::domains` (T32c3), the row `Domain/get` (T34a). The number of accounts for each domain is not there |
| 6 | Domains: add, verify, remove, make primary (C, E) | a form, then "verified" | Designed, not merged | `Domain/set` waits for SCR-003, which is not written. An owner's signature is proposed for it ([ADR-013](../../../adr/013-rerouting-by-compromised-vault.md), point 4). There is no "primary domain" in the design |
| 7 | DNS review (C, E) | MX, SPF, DKIM, DMARC: pass, unknown | Merged in part, as a command | `inkfoldmail doctor` checks MX, SPF, DMARC, reverse names and block lists for one domain a run (T44a). DKIM waits for T44c. Editing records at the DNS provider (E) is not planned: "a separate ADR" (B5.12) |
| 8 | Accounts: list, limit, suspend, restore (C, E) | name, address, state, limit | Merged | `AdminScope` (T32c3), `Account/get`, `/query`, `/set` (T34a). The server knows a **login**, not a full name |
| 9 | Invitations: make, withdraw, accept (C, E) | name, address, limit, then a link | Merged in part | `InviteScope::set_invites` (T32c5) and the wire form (T02h). The handler is in T37's card; `Invite/set` has no row in the table yet. The link is made in the inviter's app and never seen by the server ([SCR-070](../../../scr/070-invites-and-enrolment.md), decision 1). E's "resend" becomes "withdraw and make a new one" |
| 10 | Administrators: give and take the role (C, E) | list, assign, revoke | Merged, for the **whole install** | Roles owner, admin, member; only an owner gives them (T32c3, SCR-073, change 2) |
| 11 | Administrators limited to one domain (C, E) | the same, "applies only to the domain" | Nothing | See part 2b |
| 12 | Addresses: everybody's aliases, with "Disable" (C, E) | each alias in clear text beside its owner | **Forbidden as shown** | "the vault holds only an HMAC of an address: an administrator would see a list of numbers" (SCR-073, change 1), and INV-11. Instead: each member sees and stops the own aliases in the own app. An administrator can stop all of an account's addresses at once, by ending the account (T35a) |
| 13 | Create an alias for a member (C, E) | name, destination | Designed, not merged | `Address/set` (B5.10) waits for SCR-003. **Nothing on `main` can create an address today** |
| 14 | Alias request and owner approval (C) | a member asks, the owner approves | Nothing | No table, no method. ADR-013 (proposed) goes another way: the member claims a free alias alone, and the owner signs only in a domain that has, or had, a catch-all |
| 15 | Storage: limits (C) | a limit for each mailbox, sums by domain | Merged | `order_limit` (T32c3). Limits are shown, use never is. Sums by domain are not there |
| 16 | Security overview (C) | sign-in, link and sender protection | Designed, not merged | Partly fixed facts of the product, partly results of `doctor` (T44d) |
| 17 | Mail flow: totals for 24 hours, by domain (C, E) | a graph, received and sent | Nothing | Metrics are "on localhost … never with address labels" (B5.9) and keep no history. **In a household one domain is often one person,** so a total by domain is that person's activity, which INV-11 protects. Do not build it by domain |
| 18 | Mail queue and replay when the vault is away (C) | "3 waiting"; reconnect | Designed, not merged | The edge keeps mail for 14 days and hands it over by itself (FR-3; T15g3a and T15g3b). There is no replay button to build. The number waiting reaches nobody: no message from edge to vault carries it (`crates/inkfold-evp/src/frame.rs`) |
| 19 | Activity log (C, E) | who changed what | Merged | `AdminScope::log` (T32c3), `AuditLog/query` (T34a). It has actions on accounts only: no entry for a domain, a backup or a configuration. What a member does alone is left out on purpose ([SCR-072](../../../scr/072-system-db-intents-migrations.md), change 5) |
| 20 | Outgoing queue, message by message: hold, retry, remove (E) | subject, sender, recipient | **Forbidden as shown** | INV-11 and INV-7. A queued message is ciphertext to the vault. Instead: the sender sees each message's state in the own app |
| 21 | Delivery log, message trace, export (E) | search by address or id | **Forbidden as shown** | INV-7: "Logs never contain addresses, subjects, bodies, tokens or full IP addresses". Instead: the same as 20 for the sender |
| 22 | Quarantine: release or delete (E) | sender, recipient, score | **Forbidden as shown** | INV-11. The mail is sealed to the member, so nobody else can judge it. Instead: each member's own Junk folder; at score 15 the edge refuses the message (B5.1) |
| 23 | Forwarding, inside and outside (E) | redirect a mailbox, keep a copy | Nothing | No text has it, and C says: "External forwarding is unavailable in this design". The vault holds ciphertext and cannot forward readable mail |
| 24 | Administrators' sessions (E) | device and place, revoke | **Forbidden as shown** | INV-11 names devices, and there is "no member … for device ids … or for the last login" (SCR-073, change 3). Instead: suspend the account, or revoke a device whose id the member reads out (T35a) |
| 25 | Policy switches: optional TLS, two-step, spam filter (E) | on and off | **Forbidden as shown** | ""off" switches for the link, the pins, TLS or the sandbox do not exist" ([SCR-033](../../../scr/033-signed-configuration.md), working list). Instead: one page that says what is always on |
| 26 | Processor, memory and disk readings (E) | live samples | Nothing | `doctor` on the vault has lines for free space and the backup, and both still say "NOT CHECKED YET" (T44d1). No live readings are planned |
| 27 | Space used by each member; clean everybody's trash (E) | GB used, a cleanup button | **Forbidden as shown** | "There is no member for the storage used" (SCR-073, change 3). Instead: the limit; the member sees the own use |
| 28 | Settings, alerts, export of lists (E) | server name, a bell | Nothing | The spec asks for administrator alerts (B5.4: 60% of the sending limit; B3.3: certificates), but no text says where one appears. T33's card notes that the "vault alert" has no frame |

**The count, 28 groups:** merged 7 (5, 7, 8, 9, 10, 15, 19) · designed, not merged 7 (1, 2, 4, 6, 13, 16, 18) · nothing 6 (11, 14, 17, 23, 26, 28) ·
forbidden as shown 8 (3, 12, 20, 21, 22, 24, 25, 27).

**DMARC reports** were asked for and were not found in either console; the prototype shows only the DMARC record and a pass or fail mark.
The design: reports "arrive as sealed mail and are parsed by clients" (B5.4), so this is a screen in the mail app of the member who receives
them. The first DNS records proposed in pull request 125 ask for no reports.

The prototype's own notes agree with the last group: "Forbid admin access to mailbox contents, usage, keys and devices", and "Admin logs and
operational metrics must not expose addresses, bodies, message identifiers or individual recipient activity" (`SERVER-NOTES.md`).

### 2. Several domains in one install

**a. Two domains of one household. The design supports it; this part is on the path to the first install.**

What is there (*observed*):

- "One organisation per install, tested to 250 accounts and 20 domains" (spec, "Scope"; B0.3). Two domains of one household are one organisation.
- `domain` is a table, and each `address` belongs to a domain and to an account (B5.5). So one person can have addresses in both domains.
- The edge signs for several domains, each with its own keys (`edge-keyd`, T13e; SCR-057), and the signed configuration has a list
  of them (T27c2).
- The Directory, which tells the edge what to accept, lists 1 to 20 domains ([SCR-088](../../../scr/088-directory-bytes.md); its example has two).

What is missing, in the order in which it blocks:

| Missing | Why it matters for two domains | Where it stands |
|---|---|---|
| Anything that writes a domain or an address | "Until SCR-003 says how a route is made, no product code inserts a row in `domain` or `address`" (SCR-072, change 1) | **SCR-003, not written. The largest gap** |
| The Directory sent to the edge | Without it the edge accepts no recipient | T17d, T15k, T12c3a: outlines |
| The DKIM keys of each domain | One pair for each, then a new signed configuration | T13d2a, card written, not released |
| The state "active" for a domain | No accepted text on `main` says who sets it | An owner's audited call is proposed in pull request 125 |
| The edge's half of a new account | The edge must learn the first key of each member. "no real account before that half is built" (SCR-070, decision 10) | SCR-004, not written |
| How a login is spelled | A login is unique in the whole install. `anna@` in both domains cannot both log in as `anna` | Open (SCR-088, P9). Recommendation: the login is the full address |
| Which domain carries the server's names | There is one edge host, one `mail-api.` name, one web name and one postmaster for the install (SCR-033) | The CEO is asked about the edge's name (pull request 230) |

Two things to know: `doctor` checks one domain a run, so it runs twice. And the daily sending limit belongs to the install, not to a domain:
`min(50 + 20·N, 4,000)` (B5.4), so **90 messages a day for both domains together** with two accounts (*worked out*, N read as accounts).

**b. Domain administrators with a boundary between domains. Not needed for one household.**

Today a role holds for the whole install, and no rule asks for a domain (`Reach` in `crates/inkfold-admin-api/src/table.rs`). It would add:

- **A grant:** which administrator, which domain, given by an owner. *Proposed:* a table of its own, not a field of the account.
  An account's domain can be read from its primary address, so no field for it is needed either.
- **A check on every call,** inside the same transaction that reads the role: accounts, invites, limits, log, domains. Lists and totals are
  filtered on the server. An account with addresses in both domains needs a rule of its own (*proposed:* the primary address decides).
- **The end of a grant.** Every administration call already reads device, account state and role again (`AdminScope::caller`), so a grant that is
  taken away would stop the next call. There is no separate administrator session to end.
- **Entries in the log** for a grant given and taken, and a rule for old entries when an account changes its domain.

**Does "one organisation per install" allow it?** Yes, as a division of work inside one organisation (*judgment*, high). **It does not allow
two strangers to share an install:** "Hosted multi-tenancy" is a non-goal (B0.2), and an owner still stands above every domain. B5.10 is not in
the list of settled design (B0.9), so B0.9 is not reopened. It does need a change request, because it changes B5.10, the tables of B5.5 and
the words of INV-11 (*judgment*, high).

### 3. The console as a web page

**There are two ways in by design** (*observed*):

1. Administration calls from **an account's registered device**: FR-14, SCR-073. Each call carries a proof made with that device's key (INV-4).
2. **Commands on the server's own host**: FR-11. How such a command reaches the running vault is not written (T30f, pull request 125).

**A browser login is neither.** [SCR-082](../../../scr/082-web-login-and-public-access.md), 1.2, lists what the web page's port never serves, "the
methods of administration" among them: "An owner who uses the page is a plain member there." [SCR-066](../../../scr/066-browser-client.md) says the
same, and a web session may not make an invite (SCR-070, decision 9). SCR-073 had recommended to allow reading from the web; SCR-082 decided
against it. So a console in the browser needs a change to an accepted request.

**What a taken-over administrator login could do and not do,** wherever the console runs (with T34b, T35a and T37e built):

| It could | It could not |
|---|---|
| read the list of logins, roles, limits, and the log | read any mail, subject, contact or key |
| suspend members and lower limits | add a device, set a password or recover an account |
| end an account, which **cannot be undone** in V1 (SCR-073, change 4) | change the signed configuration |
| invite new members; an owner's login could also make administrators and owners | send as another member (by design; that check at the edge is not built, SCR-005) |

**A stolen web password alone is not enough:** "A right password alone gets no token" (SCR-082, 1.6); a trusted device confirms, or the
web words on paper. The risk of a browser is another one: its port faces the Internet and asks for no device certificate; a browser stays signed in
as long as it is used once in 30 days; and a bad extension or a shared computer can act in an open session (SCR-066). For the household, the
promise that nobody else reads the mail would hold. Being able to use the mail would not.

**What needs the owner's key and so cannot be a button:** the host names, the access mode, the DKIM entry of each domain, the pins of the link,
the edge's seal keys (SCR-033). Proposed in ADR-013 for the same key: new accounts, a domain, a catch-all, moving an address to another account.

| Way | What it is | Cost |
|---|---|---|
| **W1. In the installed app** | The same screens, shown only to an owner or administrator, over calls the design already has | No change to an accepted decision |
| W2. Read-only in the browser | Accounts, domains and log; changes only in the app | One change request on SCR-082. New risk: the list of members |
| W3. A page on the private network | A console of its own on the vault | A new listener and a new kind of login, both to design and to check |
| **P. "Prepare and sign"** (joins any way) | The console writes a file with the change in plain words. The owner's device shows it, signs it, and the file goes back | Waits for the CEO's answers on the owner's device (H21) and on files placed on a host (WB-09) |

## Options

### A. Commands only
- **Serves:** the first install's owner, at a terminal.
- **Riskiest assumption:** the household's operator is happy without screens.
- **Smallest version that tests it:** the command-line client of T51, on a registered device, gains: list accounts, invite, limit, suspend, log.
- **Effort:** S to M. No new change request for accounts and invites; one new client card. Reuses T32c3, T32c5, T34a, T34c, T02h.
- **In two weeks we'll know it works if:** the owner invites the second person and sets a limit on a test install without help.

### B. A small console in the installed app (W1)
- **Serves:** the household's owner, later an administrator.
- **Riskiest assumption:** there is an installed app to put it in. No app exists yet.
- **Smallest version that tests it:** five screens from the prototype against a mock: Accounts with invites, Administrators for the whole install, Domains (read only, with the records to publish and the `doctor` command to run), Activity log, "What is always on".
- **Effort:** M. No new change request; five client cards, on top of the server work of A.
- **In two weeks we'll know it works if:** a person who is not a programmer does the tasks of A on the mock without asking.

### C. B, and reading in the browser (W2)
- **Serves:** an owner away from the own devices.
- **Riskiest assumption:** that anybody looks at a household's account list from a strange computer.
- **Smallest version that tests it:** ask after the first month how often it was missed.
- **Effort:** one change request on SCR-082, two server cards, one client card. It waits for the web page itself.
- **In two weeks we'll know it works if:** not testable before the web page exists.

### D. The prototype's console with domain administrators
- **Serves:** an organisation whose domains have different administrators. The first install has none that we know of.
- **Riskiest assumption:** that such an organisation is a user in V1.
- **Smallest version that tests it:** one owner and two administrators, each limited to one domain, in a test with every method and every pair of domains.
- **Effort:** L. One change request (part 2b), about five server cards, three client cards. The groups marked forbidden stay out.
- **In two weeks we'll know it works if:** no call of one domain's administrator returns a byte of the other domain.

## Recommendation

*Judgment.* Sizes are outlines for the CTO to correct. There are no dates.

| Phase | What | New change requests | Waits for |
|---|---|---|---|
| **0, for the first install** | Part 2a, so that two domains work at all, and option A | SCR-003 and SCR-004, owed in any case | those two; T34b, T37e, T20d; T51 |
| **1, the first console** | Option B | none | phase 0; an installed app; T35a for "revoke a device" and "end an account" |
| **2, more to see and prepare** | Create an address; "prepare and sign"; one number for mail waiting at the edge | one, for facts from the edge. It touches the link's protocol, which B0.9 protects | SCR-003; H21; WB-09 |
| **3, only when somebody needs it** | C and D | one each | a real organisation that asks |

- **Why A, then B:** both use only what is accepted, and B reuses the prototype's screens. Neither puts administration on the open Internet.
- **Rank against the goal:** SCR-003 and the rest of part 2a move the goal most, because without them neither domain receives mail. Option A comes next.
  **The console itself does not move the goal:** the first install can run without it, as it can without the web page (the CEO, 2026-12-29).
- **Confidence:** high that the console is not on the path; high on W1 against the browser; medium on the five screens.
- **What would change it:** the first install's owner will not use a terminal (then B joins phase 0), or the two domains get different administrators (then D moves up).

## Questions for the CEO

1. **May the console live in the installed app and not on the web page?** Recommendation: yes. An open browser session, on a shared or infected computer, then cannot lock people out. The cost: no console until there is an installed app; until then, commands only.
2. **Is one owner for both domains enough for the first install?** Recommendation: yes. Administrators limited to one domain come later.
3. **Your earlier prototype has a message trace, a quarantine and space used by each person. May we drop them for administrators?** Recommendation: yes. They would show one household member what another receives.
4. **May a member make an own extra address without your approval?** Your prototype asks the owner each time. Recommendation: no approval, as long as the domain has no "catch every address" mailbox.
5. **May forwarding to outside mailboxes stay out?** Recommendation: yes. The server cannot read the mail that it would have to forward.

## Questions for the CTO

1. SCR-003 blocks both domains. Can its smallest part, one owner who makes a domain and a first address, be cut out and written first?
2. Is a login the full address? It should be settled before the first invite, because no method changes a login.
3. The configuration takes at most 7 DKIM entries (`MAX_DKIM`, T27c2), and the spec and the Directory have 20 domains. The list is a working list. Should it say 20, or should the product say 7?
4. B5.10 gives an administrator `Address/get`, while INV-11 forbids reading another account's metadata. Which addresses, if any, may an administrator see, for example those they made themselves?
5. In an install with two accounts any total tells one person about the other. Should totals (17, 18) stay hidden below a number of accounts?
6. Where does an administrator's alert appear, and which message carries it from the edge?
7. Should the log have entries for a domain, a new configuration and a backup? Its entry names an account, and a domain is none.

## Not checked

- No screen was run or looked at. The prototype was read as text: `console.js`, `build.py` and the notes whole or nearly so, `admin/` in the parts that make the screens and roles, `access.js` for the sign-in screens.
- No one was asked whether they want a console. There is no user evidence here beyond the CEO's words.
- SCR-003, SCR-093 and the owner's tool do not exist, so every size that rests on them is a guess.
- The texts of pull requests 125 and 230 may change before they are merged.
- No other mail server's console was compared.
- Whether an app framework can take the prototype's screens as they are.

## CEO's pick

Open.
