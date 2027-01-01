# SCR-182: The idle window in the merged 250-account measurement

- Status: reserved for T20d3c by the CTO, 2027-01-01. Acceptance pending.
- Spec sections changed: none
- Protected parts touched: none
- Invariants changed: none
- Source: [T20d3c](../plan/tasks/T20.md#t20d3c-measure-the-idle-vault-at-250-accounts)

The ignored test `start::tests::with_keys::measure_250_accounts` keeps its name, ignore marker and existing checks. Add Linux-only samples of its own child after startup and the first sweep. Health checks bracket the idle window. No performance value determines whether the test passes.

The existing nonroot `musl` sandbox step runs the test explicitly on both architectures and checks that the
measurement prints all requested figures. The new checks impose no thresholds on those figures.
