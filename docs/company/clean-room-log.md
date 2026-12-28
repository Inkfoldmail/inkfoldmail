# Clean-room log

**The rule** (`CLAUDE.md`, spec B9): Stalwart's documentation, blog, release notes, advisories and audit
reports may be read. Stalwart server source is never opened or pasted. The reason is licence: copied
AGPL code would make this project's binaries derivative works.

**The process** (CEO decision AF-26, 2026-12-28,
`docs/company/directives/2026-12-28-architecture-decision.md`):

1. **Who reads.** Only the architect and the CTO, or a research agent one of them briefs, open an
   authorised report. Engineers never do. Engineers have no web tools at all.
2. **Excerpts are skipped.** Some reports quote source. The reader skips the quoted code, does not copy
   it, and does not describe it line by line.
3. **Provenance is recorded.** Each reading gets a row below: the document, who read it, whether it
   quoted source, and what was taken from it.
4. **Implementers get requirements and tests, nothing else.** What leaves a report is a lesson in our
   own words: a requirement id, a test case, a limit. Task cards cite the requirement, never the report.
5. **Exposure is recorded, including by accident.** If a reader meets source text, a row says so on the
   same day.

One addition proposed by the architect, not in the CEO's decision: an agent that met source text does
not go on to write code. In practice this already holds, because readers are research agents and each
engineer starts with a fresh context that contains only its task card and the cited specs.

## Readings

| Date | Reader | Document | Quoted source? | What was done | What was taken |
|---|---|---|---|---|---|
| 2026-12-28 | A fact-check agent (Opus 5.6), briefed by the setup session for step 0 | The 2025 Radically Open Security audit report of Stalwart, and one issue it cites. `spec/facts.md`, D12 | Yes, short excerpts in both | Met while reading, before this process existed. Nothing was copied into the repository or into any brief. The agent's context ended with its task. | Facts only: the number, severity and status of the findings, and that both high findings are unbounded memory use (D12). |
| 2026-12-28 | The same agent | The 2023 audit report | Not recorded | Read for the finding counts. | Finding counts (D12). |
| 2026-12-28 | Fact-check agents (Opus 5.6) | Stalwart documentation, release notes and the advisory for CVE-2026-81036. `spec/facts.md`, D1 | None reported | Read. | Whether a fix is stated, and the affected version range (D1). |
| 2026-12-28 | Fact-check agents (Opus 5.6) | Stalwart's release list, changelog and published advisories. `spec/facts.md`, D2 | Not recorded | Read. This row was added later, from the facts file. | The current version, the withdrawn releases and the count of advisories (D2). |

Every row above is what the agents reported. Their transcripts were not audited line by line.
