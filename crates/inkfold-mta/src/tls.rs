//! The outbound TLS decision table: spec B5.4, with SCR-028 and SCR-041.

/// What the caller knows about the TLSA records of one MX host.
///
/// A lookup error has no value here. An answer whose DNSSEC state cannot be proved is a lookup error too,
/// and so are missing signatures without proof that the zone is unsigned. The caller must not pass
/// [`TlsaRecords::None`] in its place: that would remove DANE. It opens no connection to that host and
/// tries the next one, or delays the message if none is left (SCR-041).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsaRecords {
    /// The answer was proved insecure, or the records were proved absent.
    ///
    /// Also a host whose address answers are insecure: the caller then makes no TLSA query, and the host
    /// counts as having none (SCR-041, "Addresses first").
    None,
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
        (true, TlsaRecords::None | TlsaRecords::Unusable) => TlsRequirement::Pkix,
        (true, TlsaRecords::Usable) => TlsRequirement::DaneAndPkix,
        (false, TlsaRecords::Usable) => TlsRequirement::Dane,
        (false, TlsaRecords::Unusable) => TlsRequirement::Unauthenticated,
        (false, TlsaRecords::None) => TlsRequirement::Opportunistic,
    }
}
