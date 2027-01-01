//! The outbound TLS decision table: spec B5.4, with SCR-028 and SCR-041.

/// What the caller knows about the TLSA records of one MX host.
///
/// A lookup error has no value here. An answer whose DNSSEC state cannot be proved is a lookup error too,
/// and so are missing signatures without proof that the zone is unsigned. The caller must not pass
/// [`TlsaRecords::ProvedNone`] in its place: that would remove DANE. It opens no connection to that host and
/// tries the next one, or delays the message if none is left (SCR-041).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsaRecords {
    /// The answer was proved insecure, or the records were proved absent.
    ///
    /// Never map a failed lookup to this value, nor an empty one whose absence of records was not proved.
    ///
    /// If both address answers of the host (A and AAAA) are insecure, the caller makes no TLSA query and
    /// passes this value. If only one is insecure, it does make the query. SCR-041, "Addresses first": "If
    /// the address answers are insecure, `edge-out` does not ask for TLSA records, and the host counts as
    /// having none. If only one of the two is insecure, it does ask."
    ProvedNone,
    /// No TLSA query was made, because the program makes none at all yet. It gives the results of
    /// [`TlsaRecords::ProvedNone`].
    ///
    /// It is passed for every host while the program makes no TLSA query at all, and for no other reason:
    /// never for a query that was made, failed, timed out or was skipped for one host. The pull request that
    /// adds the first TLSA query removes this value in the same change (SCR-109, A16).
    NotAsked,
    /// The answer is secure, and at least one record is usable in the sense of RFC 6698 section 4.1.
    Usable,
    /// The answer is secure and has records, and all of them are unusable.
    Unusable,
}

/// What a connection to one MX host must give before the message is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum TlsRequirement {
    /// TLS with a certificate that is valid under PKIX (`WebPKI`).
    Pkix,
    /// TLS with a server that DANE authenticates.
    Dane,
    /// Both checks must pass. One of them alone is not enough.
    DaneAndPkix,
    /// TLS is required, and the certificate is not checked. No TLS means no delivery to this host.
    Unauthenticated,
    /// Opportunistic STARTTLS: TLS is used if the server offers it.
    Opportunistic,
}

/// Decides what is required of one MX host.
///
/// `mta_sts_enforce` says that an MTA-STS policy in `enforce` mode applies. No policy, and a policy in
/// any other mode, are both `false`.
///
/// `REQUIRETLS` is not an input yet: nothing carries it to this crate (card T23, open point 5).
pub const fn tls_requirement(mta_sts_enforce: bool, tlsa: TlsaRecords) -> TlsRequirement {
    // Every combination is written out, so that a new input does not compile until somebody decides it.
    match (mta_sts_enforce, tlsa) {
        (true, TlsaRecords::ProvedNone | TlsaRecords::NotAsked | TlsaRecords::Unusable) => {
            TlsRequirement::Pkix
        }
        (true, TlsaRecords::Usable) => TlsRequirement::DaneAndPkix,
        (false, TlsaRecords::Usable) => TlsRequirement::Dane,
        (false, TlsaRecords::Unusable) => TlsRequirement::Unauthenticated,
        (false, TlsaRecords::ProvedNone | TlsaRecords::NotAsked) => TlsRequirement::Opportunistic,
    }
}
