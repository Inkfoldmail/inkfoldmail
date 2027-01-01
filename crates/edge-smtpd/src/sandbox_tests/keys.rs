//! Card T33c, test 11 (SCR-004, part b, test 10): inside the sandbox the program reads the files of the folder of the
//! key bundles, and `check` and the certificate's parser run. That it cannot make, rename, remove or list anything there
//! is in `attempts.rs`, and by Landlock alone here.

use super::*;
use crate::keys::tests::{look_up_both, open_store, write_bundles};
use crate::ports::{Account, Recipient};

/// The program's side, in the order of `main`: the folder, the sandbox, the log, and then the thread that checks.
pub fn check_confined(root: &Path) {
    let folder = root.join(KEYS);
    let store = open_store(&folder);
    confine(root, 53);
    inkfold_obs::log_to_stderr("edge-smtpd").unwrap();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    let (alice, bob) = runtime.block_on(look_up_both(store));
    assert!(
        matches!(alice, Recipient::Accepted(Account(_))),
        "{alice:?}"
    );
    assert_eq!(bob, Recipient::NoKey);
    // The line of the alert is written by the log's own thread.
    assert!(inkfold_obs::log_written_within(
        std::time::Duration::from_secs(5)
    ));
    println!("\nresult: checked");
}

#[test]
fn the_key_bundles_are_read_and_checked_inside() {
    let place = Place::new();
    write_bundles(&place.root().join(KEYS));
    let output = place.program("the key bundles").output().unwrap();
    assert_eq!(result(&output), "checked");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("cause=\"BadCertificate\""), "{said}");
}
