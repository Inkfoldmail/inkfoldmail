# Idea: the member's side beyond plain mail

Date: 2026-12-30 · Drafted by an agent of the CTO at the CEO's direction of 2026-12-30, for the CPO's brainstorm

**A draft. Nothing here is decided.** What is marked *proposed* or *judgment* is this document's own opinion. *Observed* means read in the
place named beside it. Calendar, contacts and the admin console have documents of their own.

**In short:**

- The prototype's mail features can nearly all be had. The server cannot read mail, so search, rules, blocking and Ori work on the member's
  own device, and only while the app is running there.
- Most of the server's part of the rest is designed. Little of it is built, and no app can call the server yet.
- Nine things in the prototype contradict the design, among them app passwords, six-digit login codes and resetting a password with a code. Each has a
  replacement below.
- New server work comes to six change requests (*proposed*). The first two, "drafts and sent mail on every device" and "settings on every
  device", serve the most screens.

## The problem

On 2026-12-30 the CEO said: "I want full fledged UI and supporting functionalities in the backend". The UI is the CEO's prototype. It is a
demo without a server: everything happens in one open page, which can read all its mail. Our server is built so that it cannot. A
feature that is easy in the demo may be impossible, limited or costly in the product, and the screen does not show which.

If nobody sorts this out first, the client gets built with buttons that do nothing, or that promise what the product cannot keep.

## Evidence

- **Who has the problem** (*judgment*): the members of the first install, and whoever builds the client. Nobody was interviewed.
- **How they solve it today, and what it costs them:** not researched.
- **What they complain about:** not researched.
- **What the prototype shows** (*observed*): repository `Inkfoldmail/website`, folder `app-prototypes/`, read at commit `f6dc9db0`. Its own
  `SERVER-NOTES.md` already says "App passwords and two-step alternatives need an explicit policy" and "Password reset alone cannot unlock
  historical mail".
- **What the server can do** (*observed*): this repository at commit `096d2eca`. "**No endpoint answers yet.**"
  (`docs/api/ui-endpoints.md`, top): the server program still refuses to start.

### How to read the table

Each row has one of five states:

| State | Meaning |
|---|---|
| **on the device only** | The app does it alone, because the server cannot read mail, or does not need to know. **App closed, nothing happens** |
| **the server has it (merged)** | The code of the calls the app would use is on `main`. No program serves them yet |
| **designed, not merged** | An accepted change request (SCR) says how. The calls are not on `main`, though parts below them may be |
| **needs new server work** | No accepted text covers it. The letter in brackets is the proposed request further down |
| **conflicts with the design as shown** | A text in force rules it out in this form. The row says what to show instead |

"T…" is a task card, in `plan/tasks/`. "No card" means that nobody has planned the app's part. The accepted SCRs are accepted by the CTO, most of
them for test keys only, and none is reviewed by a cryptographer.

### The table

| # | Feature | What the prototype shows | State | Where it runs, why, and what to know |
|---|---|---|---|---|
| | **(a) Mail** | | | |
| 1 | All inboxes in one | Two accounts and an "All inboxes" view | on the device only | The app logs in to each account by itself and mixes the lists. The server never links them: a login has one account (SCR-060). No text describes two accounts in one app; no card |
| 2 | Adding an account | A form with a name and an e-mail address | conflicts with the design as shown | An account begins with an invite, or reaches a new device by a link (SCR-070, SCR-071). Show "Scan an invite" and "Link this device". Accounts at other mail companies are not planned anywhere |
| 3 | Threads | "In this conversation", with the number of letters | designed, not merged | SCR-061 (`Thread/get`), T19. The app computes a scrambled hint and the server groups by it. How to compute the hint is open (O-27) |
| 4 | Drafts, on the device where they were begun | A Drafts folder | on the device only | "Drafts are on this device only" (`ui-endpoints.md`, 13). Lose the device, lose the draft. In the web page a draft is gone when the page closes |
| 5 | Drafts on all devices, and sent mail stored directly | Drafts and Sent everywhere after a transfer | needs new server work (A) | The server does not yet accept mail that an app encrypted: "sent copies, drafts and imports wait" (SCR-038, decision 11) |
| 6 | Sent folder, first form | A Sent folder | designed, not merged | SCR-061, 3.5: the app sends the member a copy. Costs one of the 100 recipients and does not show Bcc. Until the sealed check results have a form (T05d) the copy stays in the Inbox, unread |
| 7 | Attachments, also when forwarding | Add, remove, save, forward with files | the server has it (merged) | Upload and download, T20c3 (pull request 110), with the table of uploads, T16c5 (213). Tested over a stand-in store; T20d3 joins the two. Files are part of the encrypted message, whose limit is 64 MiB. App: T51g. How a message to be sent is sealed is open (O-23) |
| 8 | Labels | One coloured label for a letter; new labels | designed, not merged | SCR-061: "A label is a mailbox: its name is encrypted, and a message may be in several". So better than shown. At most 256 folders and labels together. T19; the key for the names is open (O-10) |
| 9 | Stars, read and unread | Star, filters All, Unread, Starred | designed, not merged | SCR-061, T16c2 (in review), T19. The server sees that a message is starred, not what it says |
| 10 | Archive, spam, trash | Folders and moves; "Not spam" | designed, not merged | SCR-061, T16c2, T19. Moving to spam teaches the filter nothing (ADR-020, proposed). **Emptying the trash is refused for now**, so deleting frees no space |
| 11 | Bulk actions | Select many; read, archive, trash; undo | designed, not merged | SCR-061: 256 messages in a call, more in several calls. Undo is a second move by the app |
| 12 | Blocking a sender | Blocked list; the sender's mail goes to Spam | on the device only | The app moves the letter when it next runs. Until then it is in the Inbox and the phone has already said "New message". A sender's address can be forged, so the app acts only after its check of the letter. No card |
| 13 | Blocked mail that never reaches the Inbox | Blocked letters land in Spam at once | needs new server work (E) | The VPS would have to know the list. The spec has "Per-sender edge screening" as "v1 or later" (B8) |
| 14 | Rules on sender, subject, text | Star, mark read, archive, trash, label; also on existing mail | on the device only | The app fetches and checks the whole letter first, then acts (SCR-061, 3.1). **With every device off, nothing is filed.** Two devices may both act, so a rule must be safe to run twice. No card |
| 15 | Search with operators | `from:`, `to:`, `subject:`, `label:`, `in:`, `is:`, `has:attachment` and a form | on the device only | "Server-side search or decryption" is a non-goal (spec, B0.2). It finds only what this device has downloaded and indexed. No card |
| 16 | Undo send | A button for 10 seconds, which also takes back a delivered letter | designed, not merged | SCR-061 (`holdUntil`), T25a. The server waits before sending. **After that nothing can be taken back** |
| 17 | Sending later, up to 7 days ahead | A date and time; "Send now"; "Cancel send" | designed, not merged | As above: "At most 604,800 s, 7 days". Goes out with every device off. The phrase "Keep this demo open until delivery" goes. "Send now" would be a cancel and a new sending (*judgment*) |
| 18 | Sending later, beyond 7 days | Any future date | needs new server work (none proposed) | The key that protects a waiting message lives 21 days (ADR-006, proposed). *Judgment:* limit the date picker to 7 days |
| 19 | Snooze on one device | 1 hour, tomorrow, or a chosen time | on the device only | The app hides the letter and brings it back when it runs. Other devices still show it. No card |
| 20 | Snooze on all devices | The same | needs new server work (B) | With B every app knows the time and shows the letter again when it is open. A signal to a closed phone needs more: the server would have to know the time |
| 21 | Signatures and rich text | A signature for each account; bold, lists, preview | on the device only | The app writes the letter. The server never sees its form. No card |
| 22 | The same settings on all devices | Signatures, rules, blocked list, label colours, moved by "Send demo" | needs new server work (B) | The server has no place for a member's settings. Until then each device has its own |
| 23 | My addresses: see, label, switch off | Primary address, "Receive only" addresses, "Disable" | designed, not merged | SCR-061 (`Alias/get`, `Alias/set`), T47c. The server cannot tell the app the address itself; the app keeps it in the encrypted label |
| 24 | My addresses: ask for a new one | "New alias", then "Sent for owner approval" | needs new server work (C) | "Until then a new alias comes from an administrator" (SCR-061). Sending from an alias is a right of its own: "Receiving does not imply sending" (ADR-018, proposed) |
| 25 | What became of my letter | Sent, scheduled; `SERVER-NOTES.md` asks for more states | designed, not merged | SCR-061 and SCR-005, T25a: waiting, on its way, delivered, failed, cancelled, and `unknown`, with "send again" and a warning that it may arrive twice. "Send again" needs a device that still has the letter |
| 26 | The same for each recipient | Asked for in `SERVER-NOTES.md`; no screen | needs new server work (D) | Today the state is for the whole letter, and a returned mail names who did not get it. The app can read that mail and show it |
| | **(b) Account security** | | | |
| 27 | Login by name and password | Mailbox name and password | conflicts with the design as shown | "It names a registered device and no login name" (SCR-060): in an app the member types only the password. In a new browser: name, password **and** a confirmation in an app (SCR-082) |
| 28 | Two-step verification | A switch, and a six-digit authenticator code | conflicts with the design as shown | Every login already needs a second thing, a known device: "Every state-changing call is bound to a registered, non-revoked device key" (spec, INV-4). No text has authenticator codes. Show "Your password and a trusted device", without a switch |
| 29 | Browser sessions: list and sign out | "Sessions", "Sign out" | designed, not merged | SCR-082 (`GET /web/sessions`, `POST /web/end`): begin, last use, remembered or not |
| 30 | Devices: list, rename, revoke | "Trusted devices", "Revoke" | designed, not merged | SCR-061 and SCR-081, T47b. There is no "last used" for an app. A lost device can be blocked; it cannot be wiped from afar |
| 31 | App passwords | Create one for a device name, revoke it | conflicts with the design as shown | They are for other mail programs, and "IMAP, POP3" are non-goals (spec, B0.2). The server could only hand such a program mail it cannot open. Show the device list instead |
| 32 | Locking the mailbox | "Lock mailbox", "Unlock on trusted device" | on the device only | The app closes itself and drops the opened keys from memory. How keys rest on a device is open (O-08), so do not promise more than a screen lock yet. No card |
| 33 | Linking a device | Name it, tick "The code matches on both demo devices" | designed, not merged | SCR-071, T37f, T51o. The old device shows a picture, the new one scans it and shows six digits, **which are typed into the old one**. A tick box is not enough. At most 16 devices |
| 34 | Recovery with a recovery kit | "Use a recovery kit"; other devices must be linked again | designed, not merged | SCR-071, T37g, T51p: the 24 words and the recovery sheet, in an app. "No real account before it is merged" (`docs/plan.md`). **Lose every device and the words, and the mail is gone** |
| 35 | Password reset with a code | Mailbox name, six digits, a new password | conflicts with the design as shown | "A password alone cannot unlock historical mail or enroll a trusted device" (directive, R-06). No code by mail or from an administrator. Show "Use the app and your 24 recovery words" |
| 36 | Joining with an invitation | An invitation text, then "ready" | designed, not merged | SCR-070, T37e, T51n: scan or paste the invite, choose a password, write down 24 words and type them again. In an app or the command-line client, not in the browser |
| 37 | Choosing the mailbox name; a code to verify it | The member types a name, then six digits | conflicts with the design as shown | Whoever invites fixes the name: "a login is reserved from the start" (SCR-070). And: "No code for an invite in tailnet mode", that is, on the private network. Show the name, not a field. Codes for the public mode come later |
| | **(c) Ori** | | | |
| 38 | Finding and ranking by a question | Results with a reason for each | on the device only | As for search: only what this device has. The prototype's small method needs no model. No card |
| 39 | Recaps and summaries | The first sentence of the four best letters; a summary of one | on the device only | Letters are what strangers wrote: their text must never act as a command. No card |
| 40 | Drafts and polish, with an optional model | "Draft with Ori", "Polish with Ori"; a model in the browser, off at first | on the device only | The member reads and sends; Ori never sends. *Proposed rule:* no letter goes to a model outside the device. Which devices have such a model was not checked. No card |
| | **(d) The rest** | | | |
| 41 | Notices while the app is open | An alerts panel with a preview | on the device only | The app opens the letter, so it can show the sender. Its signal from the server is the WebSocket (T20c4), or asking again |
| 42 | Notices with the app closed: iPhone, Mac, Windows | A system notice | designed, not merged | SCR-076 and SCR-077; T26b, T26c1, T26c2, T40. It says "New message" and no more, for new mail in the Inbox only. Needs accounts at Apple and, for Windows, at Microsoft, which are the CEO's. Windows is only an outline (T40f): "not built until an app in the tray has been tried with members" |
| 43 | The same on Android, and in a closed browser | A system notice | needs new server work (F) | For Google the text "stays a proposal" (SCR-076) and its card T40e is held. The browser is "Not in the first version" (SCR-066). While the app runs, row 41 holds |
| 44 | Reading offline in an app | "Offline access" | on the device only | An encrypted store in the app (SCR-066, table i, row 16). Changes made offline wait for the next connection. Search and Ori build on the same store. No card |
| 45 | Offline in the browser | The page's files are kept for offline use | conflicts with the design as shown | A remembered browser stores "No mail, no subject and no search index", and no service worker (SCR-066). Leave the switch out of the page |
| 46 | Moving a snapshot between tabs | "Devices & sync": send, accept, "Replace demo" | conflicts with the design as shown | The server is the meeting point, so nothing is copied by hand. The tabs of a remembered browser share one login (SCR-066). For a new device: row 33 |
| 47 | Security badges: SPF, DKIM, DMARC | "Pass" or "Unknown" | designed, not merged | The VPS makes the checks (code merged with T10). Their place in the sealed letter is open (T05d, O-16). Shown only in an opened, checked letter, never in the list |
| 48 | Security badge: TLS | "Mail transport TLS 1.3" | needs new server work (D) | No text was found that tells the app how a letter travelled to us. Leave the badge out until then |
| 49 | "Sealed body" demo | Encrypt a letter's text in the tab and open it | conflicts with the design as shown | All stored mail is sealed already, so a switch misleads. And: "The product is never described as universal end-to-end encryption" (ADR-020, proposed). Show one line: "Stored encrypted. Opened on this device" |
| 50 | Look and feel | Paper, themes, large text, density, hidden previews, animations | on the device only | Each device has its own until B. An animation must not say "delivered" before the server does |

### The count

| State | Rows |
|---|---|
| on the device only | 14 |
| the server has it (merged) | 1 |
| designed, not merged | 17 |
| needs new server work | 9 |
| conflicts with the design as shown | 9 |
| **Total** | **50** |

## The new server work: six proposed requests

Everything here is *proposed*: names, tables and calls are sketches for whoever writes the request. The number of cards is *judgment*, low
confidence, and counts server and client library together, without screens.

| | Request | Rows | Crates, table and call | Invariants it touches | What the server would newly learn | Cards |
|---|---|---|---|---|---|---|
| **A** | **Mail that an app encrypted:** drafts, sent copies, later import. It belongs in SCR-006, which `scr/README.md` reserves for the store and lists as "Not written" | 5 | `inkfold-store`, `inkfold-jmap`, `vault-core`, `inkfold-client`. Table `email`: say who made the row, and allow one without the VPS's seal. Call: `EncryptedEmail/import`, whose name and outline exist (SCR-061, 3.5). Waits for O-20: how an app signs such a letter, so that nobody passes it off as received mail | INV-3, INV-11 | That a letter is a draft or a sent copy, when it was saved and roughly how large it is | 4 |
| **B** | **A member's settings, encrypted:** signatures, rules, blocked list, label colours, snooze times, look | 20, 22 | `inkfold-store`, `inkfold-jmap`, `vault-core`, `inkfold-client`. A new table in the account's own database: an id, encrypted bytes, a version. Calls such as `Setting/get`, `/set`, `/changes`, with a size limit. Waits for O-10, the key for small encrypted texts | INV-3, INV-7, INV-11 | How many settings there are, their size, and when they change. Not what they say. A change at the moment of a snooze can hint at one | 3 |
| **C** | **Asking for an address.** The making of addresses itself belongs to SCR-003, also "Not written" | 24 | `inkfold-tenancy`, `inkfold-jmap`, `inkfold-admin-api`, `vault-core`. A table of requests in `system.db`: member, address wanted, state. Calls: `Alias/set` with `create`, and an owner's answer. Needs the signed grant of ADR-013 (proposed) | INV-4, INV-11. A member would write to the shared database in a **sixth** case; `CLAUDE.md` allows five, so this needs the CEO | The address wanted, before it exists, readable for the owner | 4, after SCR-003 |
| **D** | **Better answers about sending and arriving:** a result for each recipient, a signal when a state changes, and how a letter travelled to us | 26, 48 | `edge-out`, `edge-smtpd`, `inkfold-evp`, `inkfold-envelope`, `inkfold-store`, `vault-core`. A longer `OutStatus`, more columns in `submission`, one more line in the sealed check results | INV-7, INV-10 | The vault: how many recipients failed, and their places in the list. No address. (The VPS notes this already, SCR-005.) The travel line is sealed, so nothing from that | 4 |
| **E** | **Blocking at the VPS** | 13 | `edge-smtpd`, `inkfold-classify`, `inkfold-wire`, `vault-core`. A list of scrambled sender addresses in the directory that the vault signs for the VPS | INV-7, and the review of what the VPS may keep | The VPS would keep whom each member blocks. Whoever takes it over could test guessed addresses against the list | 4 |
| **F** | **Notices on Android and in a closed browser** | 43 | `inkfold-relay`, `inkfold-relay-proto`, `inkfold-pushsvc`. T40e as a start, which waits for a ruling on the signature that Google asks for (RS256); for the browser a guard on where the vault may send (SCR-066) | INV-14 | The vault: nothing for Android, a browser's notice address for the browser. Google or the browser's maker would see when a device gets mail, not what it says | 3 |

**Not proposed as requests:** sending later than 7 days ahead (row 18), and emptying the trash, which waits for the ruling on shredding and is
already known.

## What only the app does, and its limits

Rows 1, 4, 12, 14, 15, 19, 21, 32, 38, 39, 40, 41, 44 and 50. **Free for the server, but not free:** the card of the client library excludes "a mail cache, search"
and "reading MIME for display" (`plan/tasks/T51.md`), so nobody has planned them. What the CEO should know:

1. **Search and Ori know only the mail on this device.** It has to be downloaded, opened and indexed there first. A new phone finds little at first.
2. **The web page knows less than an app.** By SCR-066 it stores no mail and no index, so its search covers what it has loaded since it
   was opened.
3. **Rules, blocking and snooze act only while an app runs.** With all devices off, letters wait in the Inbox. A phone does not let an app run in the background for
   long (`ui-endpoints.md`, 16.4), so a computer that stays on is the best place for rules.
4. **The phone may announce a letter that a rule then files away,** because the server sends the notice before any rule can look.
5. **Drafts, signatures and rules are lost with the device** until A and B are built.
6. **Ori's better writing help depends on a model on the device.** Without one, the simple ranking and the first-sentence recap still work.

## Options

Effort is a count of requests and cards. There are no dates, because none can be derived from what was read.

### A. Mail first, then the cheap parts, then the rest
- **Serves:** the first install, the goal in `CLAUDE.md`.
- **Riskiest assumption:** members accept drafts on one device and no search across everything at the start.
- **Smallest version that tests it:** step 1 below, with two accounts.
- **Effort:** no new request for steps 1 and 2; the cards that exist, plus client cards that are not written.
- **In two weeks we'll know it works if:** *(two weeks after step 1 is installed)* both members use it for their daily mail, and we have a list of what they missed.

### B. The whole prototype before the first install
- **Serves:** the CEO's wish for a full UI, literally.
- **Riskiest assumption:** that the open questions (aliases, notices, blocking) do not hold up plain mail.
- **Smallest version that tests it:** none; that is its weakness.
- **Effort:** the same, plus all six requests and about 22 cards, before anyone gets a letter.
- **In two weeks we'll know it works if:** we would not know; nothing would be in use.

### C. Every screen now, against a mock server
- **Serves:** the CEO's view of the product, early.
- **Riskiest assumption:** that the mock behaves like the server. `ui-endpoints.md`, 15, lists what can be built that way.
- **Smallest version that tests it:** inbox, reading, compose, and the states "failed its check" and "revoked".
- **Effort:** client work only. Screens for the nine conflicts are drawn new.
- **In two weeks we'll know it works if:** the CEO can click through the corrected screens and the mock refuses what the server will refuse.

## Recommendation

**A, with C running beside it** (*judgment*, medium confidence). Screens do not have to wait for the server, but nothing should be promised in them that this
document marks as a conflict. What would change it: members of the first install who say that they cannot start without search over all mail, or without
drafts on two devices.

### The proposed order (*judgment*)

| Step | What | Rows | Waits for |
|---|---|---|---|
| **1. Mail end to end** | Join, log in, link, recover; list, read, threads; folders, labels, stars, bulk; attachments; send, undo, state of a letter; plain drafts on the device; device list; checks of the sender | 3, 4, 6 to 11, 16, 25, 27, 28, 30, 33 to 37, 47 | T19, T25, T37e to T37g, T47b, T51, T05d, and the open questions O-10, O-13, O-15, O-16, O-23, O-24, O-27. Also the cards that let the servers start (T20c5, T20d3, T22d3b, T22d4) and, before real mail, T24e and T25d. Not a full list: see `docs/plan.md` |
| **2. Cheap, in the app** | Rich text and signatures, sending later up to 7 days, screen lock, notices while open, look, own addresses | 17, 21, 23, 32, 41, 50 | Step 1; T47c for the addresses; T20c4 for live notices |
| **3. The store on the device** | Offline, search, Ori's ranking and recap, rules, blocking, snooze on one device | 12, 14, 15, 19, 38, 39, 44 | Step 1; a card for the encrypted store; O-08, how keys rest on a device |
| **4. The same on all devices** | Requests A and B | 5, 20, 22 | O-20 and O-10 |
| **5. Reach** | The web page and its sessions; notices with the app closed; several accounts in one app; request D | 1, 2, 26, 29, 42, 45, 46, 48 | The cards of SCR-082; the relay T40; the accounts at Apple and Microsoft, the CEO's |
| **6. Late or perhaps never** | Asking for an address (C), blocking at the VPS (E), Android and browser notices (F), Ori with a model, more than 7 days ahead | 13, 18, 24, 40, 43 | SCR-003; the CEO's answers; proof that somebody misses them |

Row 31, app passwords, waits for question 1 below. Row 49, the demo, is dropped and not built. **Expensive or risky** (*judgment*): the encrypted store on the device, because six other features stand on it; A, because a mistake there lets
somebody pass off a forged letter; E, because the VPS is the machine we trust least.

## Questions for the CEO

1. **May we drop "app passwords"?** They would let other mail programs in, and those cannot open our encrypted mail. *Recommendation: yes. Show the list of devices instead.*
2. **May "password and a trusted device" replace the six-digit login code?** It asks for two things at every login already. *Recommendation: yes, and no switch to turn it off.*
3. **Is it all right that rules, blocking and snooze work only while one of your devices is on?** The other way would be to tell the server more.
   *Recommendation: yes, and say so on the screen.*
4. **Is it all right that drafts and signatures stay on one device in the first version?** *Recommendation: yes; requests A and B come next.*
5. **Should members be able to ask for a new address in the app?** It would let a member's own action write to the server's shared database in a sixth case; you allowed five.
   *Recommendation: not yet. In a household the owner makes it.*

6. **Do you want notices on a closed Windows computer, and later on Android?** They need accounts at Microsoft and Google. *Recommendation: not now. An app that stays in the
   Windows tray can show notices without them. For a closed iPhone nothing else is dependable (SCR-076), so Apple's account comes first.*

## Questions for the CTO

1. Two accounts in one app: two separate logins and stores side by side (*recommended*), or something the library knows about?
2. The encrypted store on the device: who writes its card, and does the first version of rules and blocking wait for it?
3. Snooze: may the server ever know the time, so that it can wake a phone? *Recommendation: no; it would also be a new act without a logged-in user, against INV-11's present exceptions.*
4. Does A go into SCR-006 as one request, or drafts and sent copies first? *Recommendation: these two first, import later.*
5. Two devices run the same rule at once: is "the last move wins" enough? *Recommendation: yes, with only moves, stars and labels as actions.*
6. The texts disagree in places: `plan/tasks/T51.md` calls SCR-005, SCR-066 and SCR-082 proposed, and `CLAUDE.md` calls SCR-070 to SCR-072 proposed, while the files say accepted. This document
   follows the files. `docs/api/ui-endpoints.md`, 16, says "no plan yet" for notices on Windows and Android, while T40e and T40f exist.

## Not checked

- The prototype was read, not run. `console.js` was read in part; its member tools were looked up by name.
- No user was asked, and no other mail product was looked at.
- How long a browser keeps what a page stores, which devices have a model for Ori, and what phones allow in the background: only what our own texts say.
- SCR-005, SCR-066, SCR-076, SCR-082 and the ADRs were read in the parts quoted, not whole.
- The card for T19 is in an open pull request (232) and was not read. The CEO's answers of 2026-12-30 are in pull request 230, also open.
- "No text was found" (rows 1, 28 and 48) rests on a word search of the repository.
- The number of cards for each request is a guess from the size of similar cards.

## CEO's pick

*Open.*
