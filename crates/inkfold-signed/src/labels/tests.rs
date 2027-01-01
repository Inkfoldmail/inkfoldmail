use super::*;

/// Every constant of the registry beside its string, written out a second time.
const REGISTRY: [(&str, &str); 30] = [
    (ENVELOPE, "inkfoldmail/v1/envelope"),
    (SUBMISSION, "inkfoldmail/v1/submission"),
    (EDGE_SEAL, "inkfoldmail/v1/edge-seal"),
    (THREAD_HMAC, "inkfoldmail/v1/thread-hmac"),
    (ARK_WRAP.0, "inkfoldmail/v1/ark-wrap"),
    (RECOVERY_WRAP, "inkfoldmail/v1/recovery/wrap"),
    (RECOVERY_SIG, "inkfoldmail/v1/recovery/sig"),
    (RECOVERY_RESET, "inkfoldmail/v1/recovery/reset"),
    (ARK_KEY.0, "inkfoldmail/v1/ark-key"),
    (ARK_KEY_OPENPGP, "inkfoldmail/v1/ark-key/openpgp"),
    (ARK_KEY_MEK, "inkfoldmail/v1/ark-key/mek"),
    (ARK_KEY_THREAD_HMAC, "inkfoldmail/v1/ark-key/thread-hmac"),
    (ARK_KEY_AIK, "inkfoldmail/v1/ark-key/aik"),
    (KEYBUNDLE.0, "inkfoldmail/v1/sig/keybundle"),
    (DEVICE_LIST.0, "inkfoldmail/v1/sig/device-list"),
    (EDGE_SEAL_SIG.0, "inkfoldmail/v1/sig/edge-seal"),
    (DIRECTORY.0, "inkfoldmail/v1/sig/directory"),
    (DIR_HMAC.0, "inkfoldmail/v1/dir-hmac"),
    (CONFIG.0, "inkfoldmail/v1/sig/config"),
    (INVITE_SIG, "inkfoldmail/v1/invite/sig"),
    (ENROLMENT_BINDING.0, "inkfoldmail/v1/sig/enrolment-binding"),
    (
        INSTALL_DESCRIPTOR.0,
        "inkfoldmail/v1/sig/install-descriptor",
    ),
    (LINK_SIG, "inkfoldmail/v1/link/sig"),
    (LINK_HANDOVER, "inkfoldmail/v1/link/handover"),
    (LINK_COMMIT.0, "inkfoldmail/v1/link/commit"),
    (LINK_CODE.0, "inkfoldmail/v1/link/code"),
    (LINK_HANDOVER_SIG.0, "inkfoldmail/v1/sig/link-handover"),
    (LINK_APPROVAL.0, "inkfoldmail/v1/sig/link-approval"),
    (SUBMISSION_SIG.0, "inkfoldmail/v1/sig/submission"),
    (SUBMISSION_KEY_SIG.0, "inkfoldmail/v1/sig/submission-key"),
];

/// Two labels for the tests of `fields`. In the product neither stands before fields.
impl Label {
    pub(crate) const ENVELOPE: Self = Self(ENVELOPE);
    pub(crate) const SUBMISSION: Self = Self(SUBMISSION);
}

/// Every pair in which the first label is the start of the second.
const STARTS_OF_ANOTHER: [(&str, &str); 5] = [
    ("inkfoldmail/v1/ark-key", "inkfoldmail/v1/ark-key/openpgp"),
    ("inkfoldmail/v1/ark-key", "inkfoldmail/v1/ark-key/mek"),
    (
        "inkfoldmail/v1/ark-key",
        "inkfoldmail/v1/ark-key/thread-hmac",
    ),
    ("inkfoldmail/v1/ark-key", "inkfoldmail/v1/ark-key/aik"),
    (
        "inkfoldmail/v1/sig/submission",
        "inkfoldmail/v1/sig/submission-key",
    ),
];

/// The five labels that SCR-007, Change 6, withdraws, and the one of the device wrap, which is not accepted.
const NOT_IN_THE_CODE: [&str; 6] = [
    "inkfoldmail/v1/ark-wrap/opaque",
    "inkfoldmail/v1/ark-wrap/prf",
    "inkfoldmail/v1/ark-wrap/recovery",
    "inkfoldmail/v1/ark-wrap/org",
    "inkfoldmail/v1/prf-salt",
    "inkfoldmail/v1/ark-wrap/device",
];

/// The one known label outside the registry. It stays in `inkfold-authsvc`.
const OUTSIDE: &str = "inkfoldmail/opaque/v1";

/// Every ordered pair of two different entries.
fn pairs() -> impl Iterator<Item = (&'static str, &'static str)> {
    REGISTRY.iter().enumerate().flat_map(|(i, (a, _))| {
        REGISTRY
            .iter()
            .enumerate()
            .filter(move |(j, _)| i != *j)
            .map(move |(_, (b, _))| (*a, *b))
    })
}

#[test]
fn every_label_has_exactly_the_listed_string() {
    for (label, listed) in REGISTRY {
        assert_eq!(label, listed);
    }
}

#[test]
fn no_two_labels_are_equal() {
    for (a, b) in pairs() {
        assert_ne!(a, b);
    }
}

#[test]
fn every_byte_is_printable_ascii() {
    for (label, _) in REGISTRY {
        assert!(
            label.bytes().all(|b| (b'!'..=b'~').contains(&b)),
            "{label:?}"
        );
    }
}

#[test]
fn the_labels_that_start_another_are_exactly_the_listed_pairs() {
    let found: Vec<_> = pairs().filter(|(a, b)| b.starts_with(a)).collect();
    assert_eq!(found, STARTS_OF_ANOTHER);
}

#[test]
fn no_label_in_the_source_is_left_out_of_this_test() {
    let source = include_str!("../labels.rs");
    assert_eq!(source.matches("\"inkfoldmail/").count(), REGISTRY.len());
    // Also counts a label written with an escape, under another beginning, or as another's name.
    assert_eq!(source.matches("const ").count(), REGISTRY.len());
}

#[test]
fn the_one_label_outside_the_registry_is_not_in_it() {
    for (label, _) in REGISTRY {
        assert_ne!(label, OUTSIDE);
    }
}

#[test]
fn inv_3_no_withdrawn_label_and_no_device_label_is_in_the_registry() {
    for (label, _) in REGISTRY {
        assert!(!NOT_IN_THE_CODE.contains(&label), "{label}");
    }
}

/// Whoever signs something else with the owner's key must not have signed a configuration with it (SCR-033, decision 3).
#[test]
fn inv_8_no_other_label_is_that_of_the_configuration_or_starts_it_or_starts_with_it() {
    let config = "inkfoldmail/v1/sig/config";
    let others: Vec<_> = REGISTRY.iter().filter(|(l, _)| *l != config).collect();
    assert_eq!(others.len(), REGISTRY.len() - 1);
    for (label, _) in others {
        assert!(!label.starts_with(config), "{label}");
        assert!(!config.starts_with(label), "{label}");
    }
}
