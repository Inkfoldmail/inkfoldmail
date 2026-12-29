/// A small self-signed X.509 v3 certificate in DER (RFC 5280, 4.1), without extensions, for a test's own
/// disposable key.
///
/// `spki` is the whole `SubjectPublicKeyInfo` and `algorithm` the whole `AlgorithmIdentifier` of the signature.
/// `validity` has the first and the last moment: `YYMMDDHHMMSSZ`, or `YYYYMMDDHHMMSSZ` from the year 2050 on.
/// `sign` signs the bytes that it is given. Nothing is checked here: wrong parts make a wrong certificate.
pub fn certificate(
    spki: &[u8],
    algorithm: &[u8],
    validity: [&str; 2],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    // One attribute, the common name (2.5.4.3) "test". It is the issuer and the subject.
    let common_name = [&[0x06, 3, 0x55, 4, 3][..], &der(0x0c, b"test")].concat();
    let name = der(0x30, &der(0x31, &der(0x30, &common_name)));
    let validity =
        validity.map(|time| der(if time.len() == 13 { 0x17 } else { 0x18 }, time.as_bytes()));
    let signed = [
        // Version 3 and the serial number 1.
        &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
        algorithm,
        &name,
        &der(0x30, &validity.concat()),
        &name,
        spki,
    ];
    let signed = der(0x30, &signed.concat());
    // A bit string starts with the number of its unused bits.
    let signature = der(0x03, &[&[0][..], &sign(&signed)].concat());
    der(0x30, &[&signed, algorithm, &signature].concat())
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
