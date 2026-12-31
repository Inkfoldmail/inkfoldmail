# SCR-087: The edge remembers how far the vault had come

- Status: **proposed; working reading of the CTO, 2026-12-30.** Not accepted and no authority: nothing is built on it. It is accepted only after the CTO's whole read and a Fable 5.2 check. **Not reviewed by a human cryptographer.**
- Date: 2026-12-30
- Author: drafter for the CTO (Sonnet 5.6)
- Spec sections changed: B5.3 (EVP frames), B5.9 (the actions of the vault's audit entry), B3.1 (a folder of `edge-spool`), B5.5 (a command of the root tool and its marks)
- Accepted requests changed: SCR-078 (decision 5 becomes this; lines quoted in Change 1), SCR-072 (change 5, the actions of an administrator only)
- Protected parts touched: EVP (B5.3; B0.9). INV-11 is applied to what an administrator can read; no invariant gains words
- Human review needed: the CTO. The CEO only for what is not taken here (an audit entry for what a member does alone; `CLAUDE.md`, the `system.db` rule) and for WC-11, which is proposed here
- Sources: SCR-036, 055, 072, 073, 078, 104 (accepted); SCR-003, part a (accepted); `docs/company/directives/2026-12-28-architecture-decision.md`; `docs/company/decisions.md`, 2026-12-30. **No authority:** ADR-007 and design C (proposed)

*Ruled* is the CTO's ruling of 2026-12-30, a working reading. *Judgment* is the drafter's opinion. *Read* is in a file of this repository. Nothing was run.

## Summary

SCR-078 closes everything after a restore by the project's tool. A volume that is put back by hand carries no mark, and old permissions come back with nobody noticing. Here the edge keeps the newest head of the vault's audit chain and shows it to the vault. A head that the vault's own chain does not hold stops the vault from serving until a person runs a command that closes it as after a restore.

## The rule the CEO gave for an outage

`docs/company/directives/2026-12-28-architecture-decision.md:25`, whole:

> **During an outage.** Accept only previously authorized destinations. Suspend new user submissions, device enrollment and route changes when current authority cannot be established. Apply known revocations immediately. If a revocation cannot reach the edge, it may continue accepting mail for the old route until its receiving authority expires. Defer mail for expired or uncertain routes and alert the operator independently of the vault. Reconcile before reassigning any address. Never redirect queued mail to a new owner.

The same file, `:47`, demonstration 4:

> 4. Restore an old backup after revoking a device and retiring an address. Detect the older state using an independent trusted record. If freshness cannot be established, restrict sensitive actions and defer uncertain routes until trust is restored.

*Ruled* (a working reading): this request proposes the answer to WC-11 (may the vault serve members while the edge is out of reach). **Members read; submissions, enrolment and route changes wait.** Revocations are applied at once. It is neither "serve nobody" (design C's recommendation) nor "serve and compare later". WC-11 is the CEO's (SCR-078). This request proposes; that point waits for his answer.

*Readings* (*judgment*): "enrolment" covers a first device, a link and a recovery; "route changes" covers a Directory, an alias and an address.

## Changes

### Change 1: SCR-078, decision 5 and what leans on it

| Line of `scr/078` | Now (quoted) | What happens |
|---|---|---|
| `:105` | "SCR-087 may later spare members the words when nothing had changed." | **Withdrawn for this request.** A later request may reopen it only with a sign that neither the edge nor `vault-core` can forge |
| `:190` | "\| The vault's own head \| Goes on. If `closing` is there, only the tokens go: nothing had changed since the backup \|" | **Struck.** "Goes on." stays; the second sentence goes. A matching head never spares the closing |
| `:186` | "The vault sends it after each change of a permission (revocation, suspension, password, address, invite)." | **Amended:** after each entry of the audit chain (Change 2). A password change, and what a member does alone, make none |
| `:191` | "\| A head the vault does not know, or a fork \| Closes as in decision 3 \|" | **Amended:** the vault serves nobody (Change 4) |
| `:192` | "\| None (new edge) \| Reports it. With `closing` it closes \|" | **Amended:** "Reports it." stays; a closing does not depend on the edge |
| `:193` | "\| The edge is out of reach \| **WC-11, the CEO's.** Design C recommends that the vault then serves nobody \|" | **Struck,** replaced by the rule above, once the CEO has answered |
| `:195` | "It needs the audit entries of T27d." | **Struck:** the vault's entry and start are SCR-072's, and this request takes the list of events and who keeps the head |
| `:13` | "SCR-087 will meet WC-11, which is the CEO's (ADR-007, point 8 (b), proposed)" | **Proposed to be met** by the rule above; the answer is the CEO's |
| `:127` | "`<name of the set> <seconds since 1970>\n`" (the content of `/data/restored`) | **Amended** by Change 5: a mark made without a set |

Why a matching head spares nothing (*ruled*):
- `scr/078:170` rules the principle for the mark that was not taken: a sign that whoever serves can forge may not spare the closing. Here the comparison is `vault-core`'s and the passwords are `vault-auth`'s: to spare them, a taken-over `vault-core` would only have to say "skip".
- The edge is not trusted (B2), has seen every earlier head, and can show the one that matches an old volume.
- A head speaks of `system.db` alone. An old `auth.db` beside a matching head is the case it cannot see.
- The cost of closing is accepted already (`scr/078:3`).

**The head detects; it never permits.**

### Change 2: which changes move the head (B5.9; SCR-072, change 5)

The head is that of the vault's audit chain, `{seq, hash}`. Actions 1 to 9 are SCR-072's and 10 and 11 SCR-003's; "The next free number is 12" (`scr/003:190`). **No number is assigned here:** the new actions take theirs from 12 upward when the request is completed.

*Ruled* (the CTO, 2026-12-30, narrowing his ruling of the same day): **this request takes no new audit entry for anything a member does alone.** `CLAUDE.md` says that a member-action write that SCR-070, 071 and 072 do not name "is not covered", and `scr/072:128` says "What a member does alone is not in this log". Every such entry is the CEO's question. New actions only for administration.

| Event | In the chain |
|---|---|
| A member stops an alias | **none** (the CEO's question) |
| A member blocks a device | **none** (the CEO's question). Action 5 stays an administrator's act |
| A first device; a further device approved; a recovery | **none** (the CEO's question) |
| An administrator retires or moves an address | **new**, when a request makes such a call. None is accepted today: `Address/set` is `unknownMethod` until part c of SCR-003 (`scr/073:27`; `scr/003:207`), which is not written. What retires an address today is the member's own kill of an alias (the first row, which makes no entry) and an offboarding, which kills every address and is action 7 (`scr/073:114`): demonstration 4 uses an offboarding, and an administrator's revocation of a device |
| A member's own password change; web access turned on or off; a cancelled message | **none.** An entry would be a write to `system.db` outside the five cases, which is the CEO's to allow |

The entry is written in the transaction of the change it tells of (SCR-072, change 5).

**Not part of this request.** An entry for each of a member's own acts (an alias stopped, a device blocked, a first or further device, a recovery) is the option that the CEO would be saying yes to: `CLAUDE.md` does not cover the write, and `scr/072:128` would have to be reworded. Without it a member's own act moves no head.

### Change 3: frames, the comparison, the edge's file (proposals)

None of this is ruled. *Judgment* throughout.

- **Frames.** `AuditHead {seq: u64, hash: [u8; 32]}` is `0x05`, edge to vault only (SCR-036). Two facts need to travel: vault to edge "keep this", edge to vault "here is what I keep"; and a third, "replace what you keep" (Change 4). Their type numbers are taken by this request when it is completed, and are not minted here. `Hello` and `Welcome` carry `proto` and nothing else (SCR-055), so the head goes in a frame after `Welcome`. Whether `proto` changes (B7) is open.
- **The comparison,** made by `vault-core`: it looks up its own row at the edge's `seq`. No row because the edge is higher: the vault is older. Another hash: a fork. The same hash: good. An edge that is lower is an edge that missed a send. `Head::compare` alone does not do this: "ahead" proves nothing (`inkfold-audit`, *read*).
- **A new install** has no entry (`seq` 0, 32 zero bytes, SCR-072); **a new edge** holds nothing and takes what it is given.
- **When it is sent:** after each commit that appended, and at each new link. A change does not wait for the edge. *The window:* a change made while the edge is out of reach, and lost with a volume before the link is back, is not noticed.
- **The edge's file:** in a folder of its own under `/var/lib/inkfoldmail`, written by `edge-spool` as the spool writes (sync, rename, sync). B3.1 gives `edge-spool` "read-write `/var/spool/inkfoldmail`" (`spec/SPEC.md:309`), so its row and its sandbox view gain the folder.

### Change 4: what the vault does

1. **No link yet, or the link is down:** the rule of the outage above. Members read stored mail. Submissions, enrolment and route changes wait.
2. **The edge's head is one that the vault's chain holds:** the vault goes on.
3. **It is not** (the vault is older, or the chain forked), **and `routes-unconfirmed` is not there: the vault is stale and serves nobody.** It says so in its log and health, with the command of Change 5.
4. **It is not, and `routes-unconfirmed` is there:** a restore or the command has closed the vault, and the chain has forked by that. The fork is tolerated only while the mark is there. *Judgment:* what is served then is what SCR-078 gives a restored vault (recovery with the words, an owner's confirmation, no Directory until it, nothing relayed). Both ways out stand on the directive's "suspend" list, so this needs a ruling (point 9).
5. **The owner confirms the addresses** (SCR-078, R3): the vault tells the edge to replace the head it keeps, and only then is the mark removed (*judgment*: the order, so that a lost frame leaves the mark).

*Ruled and not taken:* a frame on the socket of SCR-064, "close everything". A taken-over `vault-core` could send it, a lying edge could set it off, and it would widen the conversation that SCR-104 leaves open (`scr/104:300`).

### Change 5: a command for a stale vault (B5.5; adds to SCR-078, decision 3)

*Ruled:* a command of the root tool, with the vault stopped, which writes the four marks on the folder as it stands and replaces nothing. A folder put back by hand may have no set and no hash, so "run `restore`" is not enough. It writes `data/restoring` first and removes it last (SCR-078, decision 3: while it is there `vault-core` does not start, and `vault-auth` needs no look at it: "alone it serves nobody"). It takes both locks (S1), writes no SQL, and each process closes its own database at its next start (card T30g). Its name is open.

The marks, in `<vault>` as SCR-104 lays it out: `auth/closing`, `data/restored`, `data/closing`, `data/routes-unconfirmed`. *Judgment:* written in that order, between the writing and the removal of `data/restoring`, each synced, **`routes-unconfirmed` last**, so that the fork is tolerated only when all the others are there; a run that was killed is run again. `restored` holds a name and a time; with no set the name is a fixed word, which is open.

**It does not make a restore by hand supported** (`docs/company/decisions.md`, the restore row of 2026-12-30). It is the way out of a state that the project does not support, and its output says so, with what SCR-078 makes `restore` say (the words are needed; an owner must confirm the addresses; in public mode nobody can come back, SCR-101, point 10).

## What a lying edge costs

- **It shows a head that is not the vault's:** the vault serves nobody until a person acts. The command then closes every password and device, every member needs the 24 words, and the owner's confirmation replaces the edge's head. An edge that lies again after the confirmation stops the vault again. Nobody has a way to say "the edge is wrong": design C's signed lift is not built. *Ruled: accepted for test installs and the pilot.* It can stop all mail anyway (`scr/078:195`).
- **It forgets, or shows an old head that matches:** a volume put back by hand goes unnoticed, as it does today.

## What this does not see

1. **A part put back alone** (`scr/104:302`: "whole or in part"). Only `auth` put back: the head matches and nothing notices; old passwords and tokens work again. Only `data` put back: the head shows it. **A head proves `system.db` and nothing else.**
2. **A folder put back from inside the window** between a closing and the owner's confirmation carries `routes-unconfirmed`, so its fork is tolerated, and the confirmation then makes that state the right one.
3. **A change with no entry** (a password, web access, a cancelled message, and everything a member does alone: a stopped alias, a blocked device, a device enrolled or recovered): a folder whose only later change was one of these matches.
4. **Until the edge answers,** members read from whatever volume is there: a device revoked before a volume was put back by hand can read stored mail until the link is up. That follows from the rule of the outage.
5. The person who holds root on the vault (SCR-072, "What the chain does not prove").

## What this does not change

SCR-078's decisions 1 to 4; "there is no option to skip the marks" (`scr/078:132`); the vault's entry bytes and its start; `Hello` and `Welcome`; INV-1 to INV-16.

## Effects elsewhere

Cards: T30d (cut after acceptance), T30g (the closing that the command relies on), T17d2 (no Directory while stale or unconfirmed), T25c3 (nothing relayed while stale), T28 (the view of `edge-spool`), T35 (an administrator's new entries, once a request makes such a call). No card has the owner's confirmation of the addresses: T34a to T34c are merged without it. `spec/SPEC.md` is not edited here.

## Open questions

1. **An audit entry for what a member does alone** (Change 2): the CEO's. Without it, a volume put back after only such a change is not noticed.
2. **Open sessions** when the edge shows a head that makes the vault stale after members were already reading: ended at once, or at their next request? Recommendation (*judgment*): every token is refused from that moment.
3. **Mail from the edge while stale:** taken, as for a suspended member (`scr/078:119`; H33), or refused with a "try later"? Recommendation (*judgment*): taken.
4. **Is the closing itself an entry?** Without one, two closings from the same set give the same head. It would be a new action, written by `close_all` (card T30c). Recommendation (*judgment*): yes.
5. **How long without a link is "current authority cannot be established"?** The directive gives no figure. Recommendation (*judgment*): the link of SCR-055 is down, with no grace of its own.
6. **What `data/restoring` holds** when this command writes it (SCR-078 gives the lines that `restore` and `rollback` write; a second `restore` reads them). **The fixed word** in `restored`, the **name** of the command, the frame numbers, `proto`.
7. **The models** (turmoil, Kani) that the frames and the comparison owe.
8. **A second write at the confirmation,** if the frame "replace" is lost after the mark is removed: Change 4, point 5, orders it; an acknowledgment frame may be needed.

9. **The way out against the outage rule.** A recovery is an enrolment and the confirmation is a route change, and the rule suspends both "when current authority cannot be established". **Not ruled by the CTO, because it is a reading of the CEO's directive: the CEO's.** The CTO recommends: the owner's confirmation and a member's own recovery are the acts that establish authority again, so they are not what the directive suspends; everything else it names waits.

## Where the five points the first sheet missed are answered

| Point | Here |
|---|---|
| A part put back alone | "What this does not see", 1 |
| "Closed, waiting for the owner" against "stale" | Change 4, points 3 and 4; "What this does not see", 2 |
| A stale vault with no set and no hash | Change 5 |
| Out of reach and serving, then a newer head (open sessions) | Change 4, point 1; open question 2 |
| The closing itself as an entry | open question 4 |

## Owed, not written here

- **A request on `fsck`** (its own number): who opens every account database while the vault is not starting, and how often (B5.5 says weekly, `spec/SPEC.md:670`); what "check" in the fourth exception to INV-11 covers (`scr/078:147`; `scr/038:415`); report or repair for each of the five checks; the budget at 250 accounts; what an operator is shown. It needs the CEO's sentence on INV-11 before any code, and blocks only the third part of T30e.
- **SCR-093,** the admin socket of `vault-core`: peer id 47203 only; two commands, `web-certificate account` and `web-certificate order` (SCR-079, change 3); the pair's folder, owner and mode as SCR-059 has them for its own; the frames, their limits and time limits; which commands need the vault stopped and which running; what a command gets while the vault is starting or degraded. It blocks T48a2.
- **The request of T38a,** certificates of devices (no number): how a new device reaches the vault in public mode, first; then the profile (a frozen contract, B11.4), issuing, the handshake, renewal and what it does to a pinned key, and the CA certificate's own life. Where a live CA key rests is O-31, the CEO's; the build with disposable keys waits for nothing on it. It blocks T20c5 and public mode, and is last.

## Tests that the cards must carry

1. Demonstration 4 whole, with the revocation and the retiring done by an administrator (actions 5 and 7; a member's own act moves no head): revoke a device, retire an address, put the old volume back without the tool, start: the vault serves nobody and sends no Directory. After the command and a start, the old device gets nothing and the address keeps the edge's route until the owner confirms.
2. A matching head with `closing` there: everything is closed all the same.
3. A vault that cannot reach the edge: a member reads; a submission, an enrolment and an alias change are refused; a revocation works.
4. A fork with `routes-unconfirmed`: tolerated. The same without it: stale.
5. The command killed after each mark, then run again, ends the same; a start between two runs serves nobody.
6. An entry for each event of Change 2 that has one, in the transaction of its change, at every crash step.
