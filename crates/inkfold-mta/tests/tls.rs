#![forbid(unsafe_code)]
//! The TLS decision table of spec B5.4, with the two rows of SCR-028.

use inkfold_mta::{TlsRequirement, TlsaRecords, tls_requirement};

const NO_ENFORCE: bool = false;
const ENFORCE: bool = true;

#[test]
fn every_combination_gives_what_the_table_says() {
    let table = [
        (ENFORCE, TlsaRecords::ProvedNone, TlsRequirement::Pkix),
        (ENFORCE, TlsaRecords::Unusable, TlsRequirement::Pkix),
        (ENFORCE, TlsaRecords::NotAsked, TlsRequirement::Pkix),
        (ENFORCE, TlsaRecords::Usable, TlsRequirement::DaneAndPkix),
        (NO_ENFORCE, TlsaRecords::Usable, TlsRequirement::Dane),
        (
            NO_ENFORCE,
            TlsaRecords::Unusable,
            TlsRequirement::Unauthenticated,
        ),
        (
            NO_ENFORCE,
            TlsaRecords::ProvedNone,
            TlsRequirement::Opportunistic,
        ),
        (
            NO_ENFORCE,
            TlsaRecords::NotAsked,
            TlsRequirement::Opportunistic,
        ),
    ];
    for (enforce, tlsa, expected) in table {
        assert_eq!(
            tls_requirement(enforce, tlsa),
            expected,
            "enforce: {enforce}, TLSA records: {tlsa:?}"
        );
    }
}

/// The lesson of spec B9: another server did not check the certificate in this case.
#[test]
fn enforce_with_unusable_tlsa_records_still_checks_the_certificate() {
    assert_eq!(
        tls_requirement(ENFORCE, TlsaRecords::Unusable),
        TlsRequirement::Pkix
    );
}

#[test]
fn enforce_never_gives_opportunistic_starttls() {
    for tlsa in [
        TlsaRecords::ProvedNone,
        TlsaRecords::Usable,
        TlsaRecords::Unusable,
        TlsaRecords::NotAsked,
    ] {
        assert_ne!(
            tls_requirement(ENFORCE, tlsa),
            TlsRequirement::Opportunistic,
            "TLSA records: {tlsa:?}"
        );
    }
}
