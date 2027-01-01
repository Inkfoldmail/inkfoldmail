# SCR-237: T31a4 fixture and repository checks

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, for the fixture and repository check only.
- Source: [T31a4](../plan/tasks/T31.md#t31a4-fixture-and-repository-check-correction), pull request #449.
- Spec sections changed: none.
- Protected parts touched: none.
- Invariants changed: none.

The repository source check rejects `include!` in the install test target. Declare the login helper
as a normal module under the inline `tests` module. Relocate `crates/inkfold-testkit/tests/install/login.rs` to
`crates/inkfold-testkit/tests/tests/login.rs`. An explicit relative path lets rustc and rustfmt locate the same file. The test declaration stays in
`crates/inkfold-testkit/tests/install.rs` so the existing CI invocation keeps the same name.

Cargo can append a dependency-kind heading to the feature output when dev edges are selected, so the
feature assertion can read the heading as part of the final feature name. Use `cargo tree --prefix none`
in the feature-list helper so the existing checks compare feature names. Check both dependency
selections as before.

The fixture behavior, test names, ignored status, assertions, CI step, dependencies and production
sources remain unchanged.

## Train 29 join

The #457 helper at `crates/inkfold-testkit/tests/install/enrol.rs` moves to
`crates/inkfold-testkit/tests/tests/login/enrol.rs` and is declared as a child of the login module.
The join retains the existing enrolment test declaration and assertions.
