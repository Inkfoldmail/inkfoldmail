use ed25519_dalek::{Signer, SigningKey};

/// `AlgorithmIdentifier` for Ed25519 (RFC 8410).
const ED25519: &[u8] = &[0x30, 5, 6, 3, 0x2b, 0x65, 0x70];

/// An X.509 v3 certificate in DER (RFC 5280, 4.1) as both ends of the link show it (SCR-084, decision 4): no
/// extension, and 64 bytes of zero in the place of its own signature.
///
/// `spki` is the whole `SubjectPublicKeyInfo`. `validity` has the first and the last moment: `YYMMDDHHMMSSZ`, or
/// `YYYYMMDDHHMMSSZ` from the year 2050 on. Nothing is checked here: wrong parts make a wrong certificate.
#[must_use]
pub fn certificate(spki: &[u8], validity: [&str; 2]) -> Vec<u8> {
    // One attribute, the common name (2.5.4.3) "test". It is the issuer and the subject.
    let common_name = [&[0x06, 3, 0x55, 4, 3][..], &der(0x0c, b"test")].concat();
    let name = der(0x30, &der(0x31, &der(0x30, &common_name)));
    let to_sign = to_be_signed(&name, validity, &name, spki, &[]);
    // A bit string starts with the number of its unused bits.
    let filler = der(0x03, &[0; 65]);
    der(0x30, &[&to_sign, ED25519, &filler].concat())
}

/// What [`signed_certificate`] writes. Plain bytes in, so that a test needs no signing crate of its own.
#[derive(Clone, Copy)]
pub struct Signed<'a> {
    /// The common names. The issuer's is what the subject of its certificate says.
    pub subject: &'a str,
    pub issuer: &'a str,
    /// The whole `SubjectPublicKeyInfo`.
    pub spki: &'a [u8],
    /// The Ed25519 secret key of the issuer.
    pub issuer_seed: &'a [u8; 32],
    /// As in [`certificate`].
    pub validity: [&'a str; 2],
    /// The subject alternative name. With neither, there is no such extension.
    pub dns_names: &'a [&'a str],
    pub addresses: &'a [[u8; 4]],
    /// The basic constraints: whether it may sign certificates.
    pub ca: bool,
}

/// The same certificate with a subject alternative name, basic constraints, and a real Ed25519 signature
/// (card T23b4b). Nothing is checked here either.
#[must_use]
pub fn signed_certificate(parts: &Signed<'_>) -> Vec<u8> {
    let name = |common: &str| {
        let attribute = [&[0x06, 3, 0x55, 4, 3][..], &der(0x0c, common.as_bytes())].concat();
        der(0x30, &der(0x31, &der(0x30, &attribute)))
    };
    // An extension of `id-ce` (2.5.29): its number, whether it is critical, and its value in an octet string.
    let extension = |number: u8, critical: bool, value: &[u8]| {
        let critical: &[u8] = if critical { &[0x01, 1, 0xff] } else { &[] };
        let parts = [
            &[0x06, 3, 0x55, 0x1d, number][..],
            critical,
            &der(0x04, value),
        ];
        der(0x30, &parts.concat())
    };
    let constraints: &[u8] = if parts.ca { &[0x01, 1, 0xff] } else { &[] };
    let mut extensions = extension(19, true, &der(0x30, constraints));
    let dns = parts.dns_names.iter().map(|dns| der(0x82, dns.as_bytes()));
    let addresses = parts.addresses.iter().map(|address| der(0x87, address));
    let names: Vec<u8> = dns.chain(addresses).flatten().collect();
    if !names.is_empty() {
        extensions.extend(extension(17, false, &der(0x30, &names)));
    }
    let to_sign = to_be_signed(
        &name(parts.issuer),
        parts.validity,
        &name(parts.subject),
        parts.spki,
        &der(0xa3, &der(0x30, &extensions)),
    );
    let signature = SigningKey::from_bytes(parts.issuer_seed).sign(&to_sign);
    // A bit string starts with the number of its unused bits.
    let signature = der(0x03, &[&[0][..], &signature.to_bytes()].concat());
    der(0x30, &[&to_sign, ED25519, &signature].concat())
}

/// The part of RFC 5280, 4.1 that the signature is over.
fn to_be_signed(
    issuer: &[u8],
    validity: [&str; 2],
    subject: &[u8],
    spki: &[u8],
    extensions: &[u8],
) -> Vec<u8> {
    let validity =
        validity.map(|time| der(if time.len() == 13 { 0x17 } else { 0x18 }, time.as_bytes()));
    let parts = [
        // Version 3 and the serial number 1.
        &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
        ED25519,
        issuer,
        &der(0x30, &validity.concat()),
        subject,
        spki,
        extensions,
    ];
    der(0x30, &parts.concat())
}

/// shortcut: a length of at most two bytes, so 65,535; longer content needs the longer forms.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let [.., high, low] = content.len().to_be_bytes();
    let head = match (high, low) {
        (0, 0..=0x7f) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head, content].concat()
}
