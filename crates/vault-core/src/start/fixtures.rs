//! A disposable key of the link and its certificate, for the tests of the start. The certificate has the form of the link
//! (SCR-084, decision 4). The public half was worked out from the seed with another library. Published, and never used
//! outside a test.

/// The seed of the link's key. It is text, so that it is found if any output has it.
pub const SEED: &[u8; 32] = b"T20d1a-planted-marker-link-key!!";

/// The seed of the key of the Directory.
pub const DIRECTORY_SEED: &[u8; 32] = b"T17d2-planted-marker-dir-key!!!!";

/// The public half of that key, in hex.
const PUBLIC: &str = "a186b06137782fa3d7561e192859cb3a09f6331d2bff92c24d158651a8a9cc81";
/// A certificate of the link up to the public key, and after it up to the 64 bytes `00` in the place of a signature.
const START: &str =
    "3081c9307da003020102020101300506032b6570300f310d300b06035504030c0474657374301e170d";
const MIDDLE: &str =
    "170d3231303130313030303030305a300f310d300b06035504030c0474657374302a300506032b6570032100";
const END: &str = "300506032b6570034100";

/// The certificate of that key, in hex, as the configuration has it.
pub fn certificate() -> String {
    // "200101000000Z", the first date.
    let from = "3230303130313030303030305a";
    let zeros = "00".repeat(64);
    [START, from, MIDDLE, PUBLIC, END, &zeros].concat()
}

pub fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap())
        .collect()
}

/// The key in PKCS#8.
pub fn pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let header = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    [&header[..], seed].concat()
}

/// Standard input of a start: each item with its length before it (SCR-074, part 2, rule 6).
pub fn input(items: &[&[u8]]) -> Vec<u8> {
    let mut input = Vec::new();
    for item in items {
        input.extend(u32::try_from(item.len()).unwrap().to_be_bytes());
        input.extend(*item);
    }
    input
}
