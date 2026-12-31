#![forbid(unsafe_code)]
//! Signed configuration (spec B4, SCR-033): [`load`] checks a file and gives what it says, and touches no file, clock,
//! network or log. [`installed`] is what a program calls: it reads the files of the host, and it raises the program's
//! mark before it gives a setting out. Also the guard on the feature `test-install` (SCR-074).
//!
//! Not reviewed by a cryptographer. For disposable test keys only.

mod fields;
mod files;
mod load;
mod reader;
#[cfg(test)]
mod testing;

pub use fields::{Access, Client, Dkim, Edge, HostName, Link, Pin, Public, Vault};
pub use files::{Program, installed};
#[cfg(feature = "fuzzing")]
pub use load::parse_unsigned;
pub use load::{Error, Verified, load};

#[cfg(all(feature = "test-install", not(debug_assertions)))]
compile_error!("SCR-074: the feature test-install must not be in a release");

/// What every program of a test install contains, and no released one.
#[cfg(feature = "test-install")]
pub const TEST_MARKER: Option<&str> =
    Some("inkfoldmail test-install: disposable keys, never real mail");
/// What every program of a test install contains, and no released one.
#[cfg(not(feature = "test-install"))]
pub const TEST_MARKER: Option<&str> = None;

#[cfg(test)]
mod tests {
    use super::TEST_MARKER;

    #[test]
    fn only_a_test_install_has_the_marker_of_58_bytes() {
        // In two pieces: a test in xtask holds that this file has the whole text once.
        let marker = concat!(
            "inkfoldmail test-install: ",
            "disposable keys, never real mail"
        );
        assert_eq!(marker.len(), 58);
        assert_eq!(
            TEST_MARKER,
            cfg!(feature = "test-install").then_some(marker)
        );
    }
}
