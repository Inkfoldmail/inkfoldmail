# SCR-130: `doctor` asks the kernel for its Landlock ABI

- Status: **proposed; working reading of the CTO, 2026-12-30.** Nothing changes until it is accepted
- Date: 2026-12-30
- Author: drafted by an agent for the CTO
- Spec sections changed: B4, the sentence on the binaries
- Accepted requests changed: [SCR-075](075-sandbox.md), decision 1. It answers [SCR-099](099-landlock-floor-for-renames.md), O4
- Protected parts touched: none found (B3.1 and B4 are not in B0.9). No invariant changes
- Human review needed: the CTO
- Sources: SCR-075, SCR-086, SCR-099, SCR-102 (accepted); `spec/SPEC.md` B4; `Cargo.lock`, `supply-chain/config.toml`. **Nothing was run**

## What is open

SCR-099, decision 4 (`scr/099-landlock-floor-for-renames.md:66`): "`doctor` names each program of its host that would not start on this kernel, with the verdict FAIL. How it learns that is open (O4)." SCR-102, decision 2, adds a `WARN` where ports are not limited. Both need the kernel's Landlock ABI. Comparing versions is out: "No program compares a kernel's version number" (SCR-099, decision 1, `:53`). Asking the kernel ourselves needs `unsafe`.

## Decision

`doctor` asks through `landlock` 0.4.8, and restricts nothing: for each ABI it needs to know (1, 2, 4 for TCP ports, 10 for UDP ports) it asks for a right of that ABI as a hard requirement. No ruleset is made in the kernel and nothing is restricted. An error means "below that ABI". The hard requirement is the wall that SCR-099, decision 1, already rests on.

- `inkfoldmail` links `landlock` under `cfg(target_os = "linux")` only, with default features off.
- On another system, or when the question fails for any reason (no Landlock, or a container that blocks the call): **FAIL**. Closed, not open. The port report, which is advice, says `WARN` then.
- `doctor` has its own table of the floors (ABI 2 for `edge-spool`, `edge-out`, `vault-core`; ABI 1 for the other five), and a test holds it equal to the constants that the programs have (test 4).
- `doctor` builds no view and confines nothing.

## Changes

### Change 1: SCR-075, decision 1 (`scr/075-sandbox.md:23`)

- **Now:** "**Two crates for all 8 processes (*ruled* in principle, 2026-12-29): `landlock` 0.4.8 and `seccompiler` 0.5.0,** default features off, and `libc` for the numbers of the system calls."
- **Proposed:** the same, and: "`inkfoldmail` links `landlock` too, on Linux, only to ask the kernel which ABI it has (SCR-130). It is none of the 8 processes and confines itself with nothing."
- **Why:** SCR-099, O4: the sentence (`:162`) gives the crate "to the eight processes only".

### Change 2: B4 (`spec/SPEC.md:370`)

- **Now:** "Binaries, each a thin `main` plus `sandbox.rs`: `edge-smtpd`, … `inkfoldmail` (init and doctor), `inkfold-relay`." B4 gives the binaries no crate of their own, and `scr/075-sandbox.md:36` notes "No shared crate: B4 has none".
- **Proposed, one sentence under it:** "`inkfoldmail` links `landlock` to ask the kernel for its ABI, and for nothing else."
- With it: `allow inkfoldmail landlock` in `xtask/layers.txt`.

## Options

| Way | What | Cost |
|---|---|---|
| (a) | `doctor` confines itself and reads what the restriction returns | `doctor` cannot then do its other work without a second process |
| (b) | a child of `doctor` confines itself and reports | one more process and a protocol; needs `landlock` |
| (c) | `inkfoldmail` gets `landlock` and asks | needs a way to ask: (d) is one |
| **(d), ruled as the working reading** | a right asked for under the hard requirement; no ruleset is made | needs `landlock` |
| (e) | each program gets a "check my floor" command line | a new interface in eight programs |

**What would change it:** a measurement that the answer of (d) differs from the ABI that a confined process gets back; or a card that makes `doctor` confine itself, which gives the ABI without this question.

## Dependency (G3)

`landlock` 0.4.8 is in `Cargo.lock`, with a vet exemption (`supply-chain/config.toml:771`): no new package, a new edge. The pull request carries the B11.8 checks.

## Tests the card (T44d4d) must carry

1. In the `musl` job, on both processors: the answer of the question equals the ABI that a confined test child gets back.
2. After the question nothing is restricted: a file that no rule names is still opened.
3. A fake answer below each floor gives FAIL with the program's name; below 4 and below 10 give the `WARN` of the port report.
4. The table equals the constant `FLOOR` of each program that has one, read from that program's `src/sandbox/linux.rs` as text (`inkfoldmail` cannot link a program); a program without the file is named in the status file.
5. On a system that is not Linux: FAIL.

**Read, not run:** `landlock` 0.4.8 has a right of ABI 10 (`AccessNet::ConnectSendUdp`, `src/net.rs`). That the question behaves as described for each of the four was not run.

**Not shown by these:** a kernel below ABI 2 (SCR-099, O5). On the vault `doctor` asks from its own container; that it gets the answer that `vault-core` gets is *judgment*.

## Text the spec gains

The sentence of change 2.

## Row for the decisions log (draft, on acceptance)

```
| 2026-12-xx | SCR-130 accepted: `doctor` asks the kernel for its Landlock ABI through `landlock`, restricts nothing, and reports FAIL where it cannot ask. `inkfoldmail` links `landlock` on Linux | CTO | SCR-099, O4; nothing else learns the ABI without `unsafe`, a second process or a new interface | ways (a), (b), (e) | Nothing was run |
```

## What this does not decide

Which set the port report joins before real mail (SCR-086, "Open questions").
