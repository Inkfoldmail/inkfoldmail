# SCR-030: What the spool does at a start, and what its byte limit counts

- Status: accepted by the CEO on 2026-12-28, option 1 ("yes accept SCR-030 and SCR-032"). Being built in card T14a (pull request 25). `spec/SPEC.md` is not edited here: the sentences below are the text B5.3 gains. SCR-042, accepted by the CTO under the CEO's delegation on 2026-12-28, replaces the `inflight` half of both sentences and names the crash model
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: B5.3, two added sentences
- Protected parts touched: the spool and EVP (B0.9)
- Human review needed: CEO only
- Sources: the draft of task card T14 (`plan/tasks/T14.md`, on that branch), open points OP-3 and OP-4

## Summary

B5.3 gives the order in which a spool file is written and says the edge replies `250` only after it.
It does not say what a start does with files left in `tmp` and `inflight`, nor what the byte limit
counts. Card T14a builds both, so it needs them.

## Proposed text for B5.3

> - At a start the spool deletes every file in `tmp` and moves every file in `inflight` back to `ready`.
> - The byte limit counts the lengths of all files in `tmp`, `ready` and `inflight`, files that are still
>   being written included.

## Why

- A file in `tmp` was never answered with `250` (B5.3: "only then reply `250`"), so the sender still holds
  the message and sends it again. Deleting it loses nothing.
- A file in `inflight` has no `Ack` yet. Moving it back delivers it again with the same delivery id.
  B5.3 promises "at-least-once delivery", and the vault removes that second copy by its delivery id.
- Counting files that are being written bounds how far many writers at once can pass the limit
  together. It does not prevent it: only a reservation taken before writing would.

## What it costs

- A file in `inflight` whose `Ack` was lost is delivered twice, and the vault's check must catch it.
- A file system uses more space for a file than its length. The reserve for the difference is an open
  number of ADR-008, point 3. It is not set here.

## Open after the Fable 5.2 review of pull request 20 (SCR-042)

The review walked a crash at each point of the write order and found no loss of an accepted message, under
conditions this text does not state. SCR-042 states them. It was accepted by the CTO under the CEO's delegation on
2026-12-28, and it does this to the two sentences above:

- It replaces "and moves every file in `inflight` back to `ready`" in the first sentence. A record stays in
  `ready` until its `Ack`, and there is no `inflight`.
- It changes one word of the first sentence: "every file in `tmp`" becomes "every record in `tmp`". Anything else
  there is left, counted and reported.
- It takes `inflight` out of what the byte limit counts, in the second sentence.
- It names the crash model: after a power cut each name is, on its own, in any state it had since its
  directory was last synced. This replaces the model under "Not measured". Under it, the move to `inflight`
  can lose an accepted message.

The rest stays: a start deletes the records in `tmp`, and files that are being written count. SCR-042 also says
what "at a start" means, that the directory synced is `ready`, and that a message whose `250` did not reach the
sender can be delivered twice.

## Not measured

Nothing was run. The crash model behind the first sentence (a rename is there as a whole or not at all)
is *recalled* for ext4, XFS and Btrfs and is checked against their documentation before card T12c.

## Options

1. Accept both sentences (recommended, *judgment*, high confidence). What would change it: a decision
   that the edge keeps partial messages across a restart.
2. Keep `tmp` files at a start for inspection. They are sealed, so this exposes nothing; it uses space
   that nothing frees.
3. Count only `ready` and `inflight`. Writers in progress can then pass the limit.

## The split of T14

T14a (the write order, the three directories, recovery at a start and the byte limit, over opaque bytes)
is built now. T14b (the `VSP1` format, the header, the trailer) and T14c (one commit per message, the
caps, the 14 days, staging) wait for SCR-003, SCR-004 and the format. No binary may answer `250` on
T14a alone.
