# SCR-238 · Whole-second expiry for the receipt fixture

- Scope: local disposable T31a3 and the same fixture setup used by T31a7.
- Spec, signed format, product clock handling, daemon code and CI guards changed: none.

Three ARM Linux musl receipt runs at `08a97548` failed with `ExpiresNotWhole` during fixture
setup. The fixture passed the fractional part of a UTC clock reading to the KeyBundle writer,
which requires whole seconds. Convert that sample to whole UTC seconds using `Duration::as_secs`
and `Duration::from_secs`, then add the existing 24-hour lifetime. Keep the Directory timestamp
and all other clock handling unchanged.

Add one portable regression using the shared fixture writer, a fractional UTC sample, and the
actual KeyBundle reader. Preserve all existing test assertions and execution guards.

The receipt module at `crates/inkfold-testkit/tests/tests/receipt.rs` keeps its existing tests and uses an explicit relative path from the install test target.
