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
    let validity =
        validity.map(|time| der(if time.len() == 13 { 0x17 } else { 0x18 }, time.as_bytes()));
    let to_sign = [
        // Version 3 and the serial number 1.
        &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
        ED25519,
        &name,
        &der(0x30, &validity.concat()),
        &name,
        spki,
    ];
    // A bit string starts with the number of its unused bits.
    let filler = der(0x03, &[0; 65]);
    der(
        0x30,
        &[&der(0x30, &to_sign.concat()), ED25519, &filler].concat(),
    )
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
