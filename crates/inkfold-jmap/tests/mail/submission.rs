//! `EmailSubmission` (card T25a): the structure half of INV-11. The behaviour is tested in
//! `src/submission/tests.rs`, which has a vault of its own: the shared one has no upload and does not name the
//! submission capability.

use std::fs;
use std::path::Path;

#[test]
fn inv_11_no_submission_handler_opens_an_account() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/submission.rs");
    let source = fs::read_to_string(file).unwrap();
    for name in [
        "AuthContext",
        "MessageStore",
        "AccountStore",
        "AccountUuid",
        "made_by_vault_core",
    ] {
        assert!(!source.contains(name), "{name}");
    }
}
