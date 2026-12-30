#![forbid(unsafe_code)]
//! Signed configuration (spec B4). Until its task card it has only the guard on the feature `test-install` (SCR-074).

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
