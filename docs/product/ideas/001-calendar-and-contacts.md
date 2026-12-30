# Idea: Calendar and contacts that the server cannot read

Date: 2026-12-30 · drafted by an agent of the CTO at the CEO's direction of 2026-12-30, for the CPO's brainstorm. Revised the same day after the CEO's answers

Nothing here is decided. It releases no card and changes no specification. "Proposed" marks a suggestion.

**In short.** The app shows a calendar and an address book. The server keeps them as locked boxes, as it does with mail. We recommend one
simple store for locked boxes. Mail end to end comes first, because everything else rests on it; then contacts, calendar and invitations. Reminders are set on the phone itself, because a
server that rings at the right minute must know when your appointments are.

| Mark | Meaning |
|---|---|
| *observed* | Read in the place that is named. "Prototype" is `app-prototypes/` in the public repository `Inkfoldmail/website`, commit `f6dc9db` |
| *worked out* | A sum or a step of logic from something observed |
| *judgment* | An opinion |
| *recalled* | From general knowledge. No text in this repository was checked |

## The problem

A member who moves their mail here leaves two things behind: the calendar that invitations land in, and the address book that completes a
name. Today they would keep both at another provider, which can then read who they know and where they are.

## Evidence

- **Who has the problem:** the CEO, who asked for it on 2026-12-30: "I want full fledged UI and supporting functionalities in the backend"
  (*observed*, in chat). The prototype shows both parts (*observed*). No other user has been asked.
- **How they solve it today, and what it costs them:** not known. The CPO asks the first household.
- **What they complain about:** not known.
- **Is it in scope?** Yes, by the words above. The goal has no date: "Our goal is to built this end to end product as early as possible" (the CEO,
  2026-12-30, *observed*, in chat). So the only question is the order. `CLAUDE.md` still has the older wording of the goal.
- **What binds the screens:** the CEO wants everything from the prototype used, "including fonts, style colors, illustrations, animations everything
  pixel to pixel as is" (2026-12-30, *observed*, in chat). **Where this text wants something that a prototype screen does not show, it is a question
  in section 6 and not a change.**
- **Platforms:** the screens are built in the browser first, and the Mac app follows directly. The installed apps stay (the CEO, 2026-12-30: "keep with your original spec for security").

## 1. What the user gets

The prototype's catalogue (`build.py`) has 133 screens: 11 under Calendar and 7 under Contacts (*observed*).

| Screen in the catalogue | What the member can do |
|---|---|
| Calendar | See a week with hours, events side by side when they overlap. Click an hour to add an event. Go to today, or back and forth. Search by title, calendar or person. On a phone: a list for the day |
| Month view | See a month; choose a day |
| Free day | A picture and "A free day" when nothing is planned |
| New event, Event | Set title, date, start, length (15 to 120 minutes, from a list), one other person, and which calendar. Save or delete |
| Meeting | On a letter that suggests a time: "Add to calendar", with the form filled in. Later the letter says "On your calendar" |
| Recurrence | Repeat daily, weekly or monthly, 2 to 36 times; tick "Send demo invitation to guest" |
| Edit series | Delete one occurrence or the whole series |
| Invitation, RSVP | A letter with an invitation shows a card with Yes, Maybe and No. Yes and Maybe put it on the calendar |
| Ori · Calendar | "Plan my day" and "Find free time", from the member's own events |
| Contacts, Favorites | The list, with search, a star for favourites, and a count |
| Person | Name, address, phone, role, recent letters, upcoming events; buttons Email and Schedule |
| New contact, Edit contact | Name and address (both required), phone, role. Delete, with undo |
| Import & export | Paste rows or choose a CSV file under 1 MB, at most 1,000 rows. A known address is skipped. Export everything as CSV |
| Ori · Contacts | "Catch me up": the last letters and events with this person |

Neighbours: the address field of a new letter completes from the contacts, and Settings links to Contacts.

**Where the prototype is simpler than a real calendar** (*observed* in `workspace.js` and `client.js`):

- A repeat is up to 36 separate copies, so it always ends. One occurrence can be edited; the whole series can only be deleted.
- **Yes, Maybe and No tell nobody.** They change the member's own calendar and send no answer.
- There are no reminders, time zones, all-day events, places or notes, and at most one guest.
- "My calendars" are the labels of the mail.
- Its own Protocols screen says "Calendar & contacts · This device · Local". The prototype never promised that a server keeps them.

**First version:** all 18 screens as they are drawn. A real calendar also needs things that no screen shows: time zones, all-day events,
a reminder for each event, a repeat that can be changed as a whole, and an answer to the organiser. **Whether and how they appear is asked in section 6.**
What is stored inside the box has room for them from the start, so that a yes later moves no data (proposed).

**Left for later** (*judgment*): a calendar shared by the household; seeing when another member is free; several guests; places and notes if
they cost more than a field; importing a calendar file; calendars from other providers; sync with the phone's own calendar app.
CalDAV and CardDAV, which such apps use, are not "later": the spec says they "MUST NOT be implemented" (B0.2).

## 2. The hard constraint

**The server keeps boxes it cannot open.** Titles, times, names, addresses, stars and repeat rules are locked on the device before they
leave it. INV-3 keeps the member's keys off the server (the request for the new key must say that INV-3 covers it too), and B0.2 forbids "server-side search or decryption".

One limit, the same as for mail: the web page's own code comes from the server. Whoever runs the server could send a page that takes a member's key
(ADR-020, point 4). An installed app that somebody else built does not have this weakness towards the operator.

### What the server still sees (for the recommended option)

| It sees | Why it must | What that tells a curious person with the server |
|---|---|---|
| A number for each item, and how many there are | To store, fetch and delete | Roughly how large the address book and calendar are together |
| The size, rounded up to a few steps (proposed) | Quota, limits | Very little. Without rounding: which item is a contact and which a long event |
| A counter that rises with each change, and a line for each change, deletions included | To tell the other devices what is new | How often the member edits, which item changes often, and that something was deleted. The log has no times, but a server that watches, or two backups compared, gives them |
| Which device wrote | INV-4 binds each call to a device | Which device is used, and when. Mail shows this already |
| The order of events around it | It handles both | A save just after reading a letter, then an outgoing letter, looks like an accepted invitation |

It does **not** see whether an item is a contact or an event (proposed: that word goes inside the box), when an event is, how long it
lasts, whether it repeats, or with whom. It can guess sometimes: a thousand new items within a minute look like an imported address book.

### What must therefore happen on the device

| Job | On the device | Consequence |
|---|---|---|
| Search, name completion | Yes | An installed app keeps a locked copy of everything, open only while the app is. **The web page keeps none:** a remembered browser stores "No mail, no subject and no search index" (SCR-066). It fetches and opens all items at each visit and holds them in memory |
| Free time | Yes, for the member's own events | **Nobody can see another member's free time.** INV-11 allows no access to another account's data. It would need a sharing design |
| Working out repeats | Yes | With a hard limit on how many are worked out: "caps on every list" (B9) |
| Reading an invitation from a letter | Yes | A stranger wrote it, so the reader has strict limits (INV-5) |
| Merging the edits of two devices | Yes | The server can only say "somebody changed something first" |

**Missing today:** the locked store that an app keeps on a device has no design. The client's plan lists it as open too, and search and Ori in mail wait for the same one.

### Reminders when the app is closed: the honest answer

| Way | Works with a closed app? | What it reveals |
|---|---|---|
| **A. The app hands the phone or computer its next alarms (recommended)** | **Native apps: yes,** for every event that this device has already fetched. **Web page: no.** An event added on the laptop rings on the phone only after the phone's app has synced | Nothing to our server or the push relay |
| B. As A, and the server also wakes the other devices when an item changes | Better. How surely each system wakes a closed app is not checked | The relay sees a time for each edit. SCR-077 (accepted) says that only new Inbox mail wakes a device, so it must change |
| C. The server rings at the right time | Yes, on native apps | **The server learns the time of every event with a reminder.** It would also act for a member who is logged out: a further exception to INV-11, which only the CEO can allow |
| D. Nothing | – | Nothing. A calendar without reminders is hardly one |

Two limits of A. How many waiting alarms each system takes is not checked; if there is a limit, the app hands over
the nearest ones. The web page has no part that runs while it is closed, and push for browsers is put off to a later version (SCR-066, point h).
So a member who uses only the web page gets reminders **only while the page is open**, and has to be told so. The Mac app, which follows the web page directly, closes that gap on a Mac.

A new **invitation** arrives as ordinary mail, so once push is built it wakes the phone as any new letter in the Inbox does. The notice says "New message" and no more.
While the app is closed, an invitation, a new time or a cancellation changes no event and no alarm. That needs the member to open the app and tap.

## 3. Options for the server side

### A. One store of locked items (recommended)

One new table in the member's own database: a number and the locked bytes. One type for the interface, called `Item` here, with `get`,
`changes` and `set` in the shape of `Mailbox` (SCR-061, section 2). Contact, event or anything later is written inside the box.

**This is one request together with idea 003** (*ruled by the CTO, 2026-12-30*). Its request B, a member's encrypted settings (signatures, rules, blocked
senders, snooze times), is the same store: a setting is one more kind of item. So the closed list of types gains **one** entry, once. This document owns
the store, and idea 003 refers to it. What settings add: a snooze changes an item at the moment of the snooze, which the server can notice.

- **Serves:** every member with two devices, or who does not want to lose the address book with the phone.
- **Riskiest assumption:** that a device can hold and search everything itself. If a contact takes 1 KiB (an assumption), 1,000 of them are about 1 MB.
- **Smallest version that tests it:** contacts only, on two devices, with import and export.
- **Effort:** section 5.
- **In two weeks we'll know it works if:** (two weeks of use, not a build time) one member uses it on two devices, no contact is lost or
  doubled, and a search of the server's disk for a planted name finds nothing.

| Question | Answer |
|---|---|
| The server learns | The table in section 2, and nothing else |
| Crates, in outline | `inkfold-store`: table, `/set`, reading, recount of the quota. `inkfold-wire`: type, id form, `StateChange`. `inkfold-jmap` and `vault-core`: three methods and their rows in the authorisation table. `inkfold-crypto`: locking one item. `inkfold-client`: sync, merge, what is inside the box, invitations |
| Reuses | The way a `/set` runs, merged with T16c1 (`plan/tasks/T16.md`, "How a `/set` runs"): one transaction, and each entry is done or refused by name. The change log. Deletions are its lines of kind 3, so no other marker is needed |
| Two devices at once | Proposed: the existing `ifInState` becomes **required** for this type. The second writer is refused, fetches the changes and tries again by itself. If both changed the **same** item, the app keeps the one the server already has and keeps its own as a "conflict copy"; it never drops one in silence. No prototype screen shows such a copy (section 6). Cost: unrelated edits collide too, which one person rarely causes (*judgment*). It also makes a repeat after a lost answer safe: the second try is refused instead of adding a double |
| Changing the key after a theft | Proposed: the box starts with the number of its key. The app locks every item again under the new key, at most 256 in a call, and can stop and resume. The thief keeps what was already copied. **Not designed today, for mail either** (O-12 in `spec/crypto.md`) |
| Backup and restore | It lies in the account's database, so the backup already covers it. SCR-078 (accepted, for test keys only) says what follows a restore: every device is closed, and each member returns with the 24 words. By its rule R5 "an app that enrols again starts with an empty store", and no old state can arrive, so numbers given a second time confuse nobody; that holds for a third type too (*worked out*). **The price: what changed after the backup is lost,** also when a device still had it, and items deleted since come back. Still open: whether an app may keep its old copy aside and offer the missing items (CTO question 7), and SCR-006, which is not written |
| A dishonest server | It cannot read or forge an item, but it can hold one back or show an old one. Only a device that has seen the newer version can notice. The locked account keys have the same limit ("No rollback protection", `spec/crypto.md`, 4.1) |
| Quota | The stored size counts, in the same transaction as the save. Proposed: also a limit on size and number; the figures belong in the change request |
| The change log only grows | Each edit leaves a line for ever, because nothing is trimmed today (SCR-038, decision 4: about 17 bytes a line, *measured* there on new entries). *Worked out:* ten edits a day are about 62 KB in a year. Small, but it does not count in the quota, and a member's own program could fill it (CTO question 6) |
| Invariants | INV-3: only locked bytes. INV-4: device proof on each call. INV-5: limits before reading. INV-7: nothing of it in a log. INV-11: only `MessageStore::account(auth)`, **no new exception**. INV-12: not touched |

**The points that the prototype's `SERVER-NOTES.md` asks to define** (all proposed):

| Point | Where it is answered |
|---|---|
| Event ids | A random id inside the box, made by the device. The server's own number is only for storage |
| Time zones | Inside the box: the local time and the name of the zone, so that 9:00 stays 9:00 when the clocks change |
| Versioning | On the server: no version for each item, only the counter for the whole type (CTO question 4). Inside the box: a number for the format, and one that rises with each edit, so that a device can notice an old copy |
| Single-event exceptions | One item holds the repeat rule and its exceptions. "Only this one" and "the whole series" change the same item |
| Checking an RSVP | Section 4, rules 1 to 5 |
| Conflict copies | "Two devices at once", above |
| Tombstones (the trace that says "this was deleted") | The deletion lines of the change log. Nothing is removed from the log today (SCR-038, decision 4), so a device that was away for long still hears of them |
| Changing keys | "Changing the key after a theft", above |

*A variant:* a table with a readable collection number and a version for each item. It lets a slow device fetch contacts first and avoids needless
refusals. It tells the server how many contacts and how many events there are, and adds two columns and a rule. Not proposed at first (CTO questions 2 and 4).

**What stands in the way,** each a change request:

- **There is no key for it yet.** O-10 is open: no key, method or label is given for the small encrypted fields, mailbox names included.
  The answer should serve both. This is cryptography, so "not reviewed by a cryptographer" applies until B6.9 is met.
  The key that seals incoming mail headers does not fit: whoever knows its public half can make something that opens (SCR-061, 3.1). The key must be a secret one.
- **The list of types is closed at two.** The change log (SCR-038, decision 1) and the notice to open apps (SCR-053) know mailboxes and mail only.
  The `/changes` design is protected (B0.9), and readers refuse any other type today (SCR-053).
- **The table** changes `spec/account.sql` and its line in `contracts.lock`, and once a real install exists it needs a migration.

### B. Real calendar and contact tables, some fields readable

The server gets columns such as start, end and "repeats", so it can send only one month, or ring a reminder.

- **Serves:** members with very large calendars; reminders on a closed app.
- **Riskiest assumption:** that members accept a server which knows when they are busy.
- **Smallest version that tests it:** option A plus one readable column, "wake at this hour".
- **Effort:** larger than A: two types, two sets of rules, and a new migration for each new field.
- **In two weeks we'll know it works if:** reminders ring on a phone whose app was never opened that day.

| Question | Answer |
|---|---|
| The server learns | When the member is busy, for how long, how regularly, and how many contacts there are |
| Conflicts, key change, backup, quota | As A. The readable columns stay readable in every backup |
| Invariants | None forbids a readable start time by its words. But it widens the list of what the server may read (B2.3), and `SERVER-NOTES.md` asks to avoid "server-side plaintext indexing". Ringing without a logged-in member needs a new exception to INV-11 |

Not recommended: it gives away the most private part of a calendar for a speed that a household does not need (*judgment*).

### C. Nothing new: events and contacts as special letters to oneself

- **Serves:** nobody better than A. It would save server work.
- **Riskiest assumption:** that mail can be edited. It cannot: each change is a new letter and a deletion of the old one.
- **Smallest version that tests it:** none today, for the reasons below.
- **Effort:** little on the server, much in every app, which must hide these letters and sort out doubles.
- **In two weeks we'll know it works if:** it cannot be tried now.

**Blocked today, twice.** The server does not store mail that a device has locked itself (SCR-038, decision 11; SCR-061, 3.5), and it refuses to
destroy mail (SCR-061, "waits for the ruling on shredding"). The detour used for sent mail, a copy sent to oneself, goes through the edge,
**which would then hold every contact and event in readable form for a moment**.

| Question | Answer |
|---|---|
| The server learns | An hour and a rough size for each edit, and which letters are special if they have a folder of their own |
| Conflicts | Two devices make two letters. Nothing refuses the second |
| Key change | As for mail: not designed (O-12) |
| Backup, quota | As mail. Mail bodies are padded to at least 4 KiB (B5.2), for each edit until the old one can be destroyed |
| Invariants | INV-10 and INV-11 hold. The detour widens what the edge sees in passing |

### D. On the device only, as the prototype says today

- **Serves:** a member with one device who wants to try it.
- **Riskiest assumption:** that nobody loses the phone. Asked whether "lost phone means a new account" is acceptable for the first install, the CEO said: "yes and how data recovery will work?" (`docs/company/decisions.md`, 2026-12-30). The second half is an open question, and for this option the answer would be: not at all.
- **Smallest version that tests it:** contacts on one device, with CSV export.
- **Effort:** no server work. The screens and the format inside the box are the same as in A, so little is thrown away.
- **In two weeks we'll know it works if:** the member still uses it, and asks for it on the second device.

The server learns nothing. There is no sync, no conflict, no quota and **no backup**. All invariants hold.

## 4. Invitations between people

An invitation is a letter with a small calendar file in it, in the common iCalendar format (*recalled*: RFC 5545, 5546 and 6047; none is in this repository).

| Case | Who can read it |
|---|---|
| **To somebody outside** | Title, time and guest are readable by our edge for a moment, then by the guest and **by the guest's mail provider**, like any mail. The member should be told; the prototype's form has no such line (section 6) |
| **To another member of the same install** | It takes the same road, through the edge, because no action may touch two members' databases at once (B5.5, cross-database rule 1). It is readable in the edge's memory for a moment and locked at rest. A road that skips the edge is described in ADR-011 (Proposed) and not planned for version 1 |
| **The answer (Yes, Maybe, No)** | An ordinary letter to the organiser, with the same readers. It tells them that the address is in use |

Only what the guest needs goes into the letter: never the member's own notes, reminder, calendar name or other events.

**Rules for safety** (proposed; the words and dialogs they need are not in the prototype, see section 6):

1. The card, "Add to calendar" and "save as contact" appear only after the letter has passed its check. SCR-061, 3.1: "Nothing is done with an unchecked field: … no contact".
2. **Nothing enters the calendar without a tap.** Otherwise any spammer can write in it.
3. No answer is sent without a tap. An automatic answer confirms the address to a stranger.
4. An answer, a new time or a cancellation changes an event only if it names an event the member has **and** comes from a person on it. The app
   shows what would change and asks. A sender's name can be forged. How a sealed letter carries the result of the sender check is still open (O-16 in `spec/crypto.md`), so until then the app says "not confirmed".
5. An invitation with a repeat rule we do not support is shown as text, with "cannot be added", and never as a wrong date.

## 5. What it costs

*Estimate* (*judgment*, low confidence; no dates):

| Part | Rough size |
|---|---|
| Change requests | 4: the store and its methods, for the settings of idea 003 too; the key and the locked bytes; what is inside an item, with merge, repeats and time zones; the subset of invitations. The product scope (B0.1, B1.1) also needs its line, with the first of them |
| Server cards | 4 to 6 |
| Cards for locking and the shared client library, on all platforms at once | 6 to 9, the invitation reader with its fuzz test included |
| Screens | 18 catalogue entries, about 8 real screens and dialogs, built for the web page first, then the Mac app, then the others |

If a ready-made reader for calendar files or a time-zone table is wanted, that is a new dependency: a change request, and gate G3.

**Does it wait for the mail path?** Building does; designing does not.

- *The longest gap comes first for everybody:* how a domain and an address are made (SCR-003), and how the edge learns a new account (SCR-004). Neither is
  accepted; the drafts have been started. Without them nobody has an account that receives mail. Ideas 002 and 003 stand on the same two.
- *Everything rests on mail:* calendar and contacts need the first real handlers (T19, which has no released card), sign-in and enrolment, and the open
  key question. Mail needs the same, so building it first builds their ground. Invitations also need sending (T25) and reading a letter in the client.
- *Settled now:* the design, and above all the key question (O-10). Mailbox names need it before the first real mailbox (SCR-061, section 2).
- *Meanwhile:* the screens are built in the browser against sample data, clearly marked as such, so that they are ready when the store is.
- *What could overlap:* contacts do not touch the edge. Once the handlers stand, they can start while the last parts of mail are finished (*judgment*).
- *Beside the other plans:* the client's plan has mail in phase 1, search and settings in phase 3, the administrator's console in phase 4, and contacts, calendar and invitations in phase 5.
  This document keeps that order. The store itself may come earlier, with the settings, and contacts may move up if hands are free.

## Recommendation

**Option A, in this order:** mail end to end first, because everything else rests on it; then contacts, then the calendar with reminders in the installed
app, then invitations. Settle the design and the key request now, so that nothing waits for them later. *Judgment*: confidence high on A over B and C, medium on the order.

**What would change the call:**

- The first household says it cannot switch without a calendar: then contacts and calendar start as soon as the handlers stand, beside the rest of mail.
- A test shows that a phone or the web page cannot hold a realistic calendar: then a coarse, readable time window (option B in small) is discussed with the CEO.
- The CEO wants to use the screens before the store exists: then D, for one device, with a plain warning that a lost device loses it all.
- The CEO wants a shared family calendar in the first version: then sharing keys between members is designed first, and A alone is not enough.

## 6. Questions

**For the CEO:**

1. **Is this the right order: mail end to end, then the administrator's console, then contacts, calendar and invitations?** *Recommendation: yes.* All of it is built. The order only decides what is usable first. The console comes before contacts because it brings the other members and the second domain in.
2. **Do you want a calendar that the whole household shares?** No screen of the prototype has one; each member sees only their own. *Recommendation: keep to the prototype, and tell us now if it matters,* because it is a larger design.
3. **Is it acceptable that reminders ring from the installed app, and that the web page reminds only while it is open?** *Recommendation: yes.* The other way tells the server when your appointments are.
4. **When you tap Yes, Maybe or No, should the organiser get an answer by mail?** In the prototype nobody is told. *Recommendation: yes, with a "don't send an answer" choice.* The organiser's mail provider can read it.
5. **May the event form get a few things that the prototype does not show:** a reminder, "all day", a time zone, and "change the whole series"? *Recommendation: yes, drawn in the prototype's own style and shown to you first.* Without a yes the form stays exactly as drawn, and there are no reminders.
6. **May these texts and dialogs be added, which the prototype does not show?** *Recommendation: yes to all, drawn in its own style and shown to you first.* They keep people from being misled and from losing an edit.

   | | Where it appears | What it says or asks |
   |---|---|---|
   | a | New event, beside "Send demo invitation to guest" | The guest's mail provider can read the invitation |
   | b | Invitation and RSVP card | This sender is not confirmed |
   | c | A letter that answers, moves or cancels an event | A dialog: what would change, and "Change it?" with yes and no |
   | d | Invitation card, for a repeat we cannot show | "Cannot be added to the calendar", with the invitation as text |
   | e | Event, and Edit contact | Two devices changed the same one: both versions, and which to keep |
   | f | Event form on the web page, beside the reminder | This page reminds you only while it is open |

   The choice "don't send an answer" (question 4) and the new fields (question 5) come on top. f is needed only with a yes to question 5.
7. **Are "My calendars" the same list as your mail labels, as the prototype shows?** *Recommendation: keep it as drawn, one list.* The other way is a list of its own, so that deleting a label never touches an event.

**For the CTO:**

1. The key (O-10): one secret key for items and names, or two? Wrapped under the account key like the others (this changes `keyset` and enrolment), or derived from it? A browser never holds the account key (SCR-082), so the new key must be among those that an app hands to it.
2. One hidden kind, as proposed, or a readable collection number? Readable allows "contacts first" on a slow line, and tells the server the two counts.
3. How is a box tied to its place, given that the server chooses the item's number after the device has locked it? Proposed: a random id inside the box; the readers go by that.
4. `ifInState` for the whole type, as proposed, or a check for each item, as `ifUnchanged` does for keys?
5. Does a third type break an older app? *Worked out:* no, if the server names only the types an app asked for. But SCR-061, 1.3, says that a new value in a closed list needs its own request.
6. Steps for rounding sizes, the largest item, the largest number of items, and a limit or a trimming rule for the change log.
7. After a restore an app starts empty (SCR-078, R5). May it keep its old copy aside and offer the items that the server lacks, matched by the random id? Without that, everything changed since the backup is lost. With it, a deleted item can come back, and the member must be asked, which is one more dialog that the prototype does not show.
8. If calendars and mail labels stay one list (question 7 to the CEO): a label is a mailbox (SCR-061, section 3). What does an event keep when its label is deleted? Proposed: the mailbox number and the name, both inside the box, so that the event survives.

**For the CPO:** places, notes and more than one guest are not in the prototype either. Are they worth asking the CEO about? They cost the server nothing.

## Not checked

- No code was written or run, and the prototype was read and not opened in a browser. No sizes or speeds were measured.
- No user was asked, and no other product was looked at.
- The iCalendar standards are *recalled*. Alarms and wakes of a closed app were not checked on any platform.
- Whether the way a `/set` runs takes a third type without changes was read in the card and not tried in the code.
- Which laws apply to keeping other people's contact details was not looked at.
- The cryptography is only outlined. **Not reviewed by a cryptographer.**

## CEO's pick

Open.
