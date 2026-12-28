# Decisions

Newest first. One entry per decision that someone could later disagree with.

When a leader disagreed and the CEO decided otherwise, the Dissent column names who, what they
proposed and the evidence. Reopen a decision only with new evidence.

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-28 | The product and every identifier that carries its name are renamed from infoldmail to inkfoldmail (spec M-18). The repo is `Inkfoldmail/inkfoldmail`; the morning's older setup repo is kept as `inkfoldmail-old-setup`. | CEO | The CEO's choice. Nothing was built, so the rename cost nothing. | Rename only the repo; rename only the repo and the brand. | — |
| 2026-12-28 | The spec's step-0 review (B11.3) runs in the Fable 5.2 setup session and lands as one PR for the CEO. | CEO | The spec gives the architect role to Fable 5.2, and no leader session existed yet. | The CEO starts the leaders first. | — |
| 2026-12-28 | Engineers run at high effort; review subagents keep the CTO's default. | CEO | Spec B11.1. | Medium for everyone (the factory default); high for both. | — |
| 2026-12-28 | The repo follows the spec's layout: root `spec/`, `adr/`, `plan/`, `scr/`, `vectors/`, `crates/`; `docs/` for product, marketing and company files; `AGENTS.md` is a symlink to `CLAUDE.md`. | CEO | The spec's CI checks and code ownership key on those paths. | The factory layout under `docs/`. | — |
| 2026-12-28 | The grant overrides the spec's human gates: the CTO may merge a PR that crosses G1–G6 when its evidence proves it works, and the CEO reviews after the fact. | CEO | The CEO's choice. | Keep all six gates as holds on the merge. | The setup session (Fable 5.2) recommended keeping the gates. Evidence, *observed* in the spec: B0.6 calls the human reviews mandatory because AI-written crypto and parser code can hide subtle bugs, and B11.8 makes human-only dependency approval the defence against invented or typosquatted crates. *Judgment*, medium confidence. New evidence that would reopen it: a merged PR that adds a crate nobody vetted, or a crypto change that lands without the B6.9 review. |
| 2026-12-28 | Models: engineers build on Opus 5.6 in parallel, one worktree per PR, at most 6 at once; every PR is reviewed on Fable 5.2. | CEO | CEO directive given with `/factory-init`. | The spec's fresh-context Opus 5.6 PR reviewer (B11.1). | — |
| 2026-12-28 | Grant: agents push their own branches and open PRs; the CTO may merge any PR when the evidence proves it works. Money: free tiers only, a monthly cap of 0 dollars on paid services. Goal: 1 real install with at least 2 accounts sending and receiving real mail by 2027-06-28. | CEO | Answers given in `/factory-init`. | Narrower grants; a paid cap; an audited release (M6) by 2027-08-23 as the goal. | — |
