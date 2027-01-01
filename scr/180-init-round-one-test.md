# SCR-180 · Keep the T44a init process witness when round one ships

Status: accepted by the CTO under the CEO's delegation on 2027-01-01 at `a6050499`, after the independent Astra review and the CTO's read. No spec text or protected part changes.

T44a deliverable 7 established the placeholder for bare `inkfoldmail init`.
T44e2a implements the first DNS round on a blank host. The original
`init_is_not_built_yet` test name remains while the rest of init awaits T44e2b.

The process test still asserts exit 1 and compares both streams byte for byte.
In an empty temporary working directory with closed stdin, stdout is the first
question followed by LF and stderr is the input-ended error followed by LF.
The test also checks that the working directory stays empty. This replaces the
placeholder text assertions and preserves all three process checks. The test
runs in the CI gates job on a blank host.
