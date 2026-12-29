//! The two keys of the tests, and the layout of SCR-046 written out by hand.

use inkfold_crypto::hpke::{Secret, Suite};
use inkfold_envelope::{Budget, Error, RoutingBytes, open, seal};

const RFC_9180: &str = include_str!("../../../../vectors/third-party/hpke/rfc9180-A2-1.txt");
const HPKE_PQ_05: &str = include_str!("../../../../vectors/third-party/hpke/hpke-pq-05-A5.txt");

pub const ROUTING: RoutingBytes<'static> = RoutingBytes(b"routing");
pub const PLAINTEXT: &[u8] = b"plaintext";

/// The key pair of a published test vector, and what an envelope to it looks like.
pub struct Key {
    pub suite: Suite,
    pub private: Vec<u8>,
    pub public: Vec<u8>,
    pub header: [u8; 7],
    pub enc_len: usize,
}

pub fn keys() -> [Key; 2] {
    let key = |suite, file, header, enc_len| Key {
        suite,
        private: value(file, "skRm: "),
        public: value(file, "pkRm: "),
        header,
        enc_len,
    };
    [
        key(
            Suite::X25519,
            RFC_9180,
            [0x56, 0x45, 0x01, 0x00, 0x01, 0x00, 0x20],
            32,
        ),
        key(
            Suite::XWing,
            HPKE_PQ_05,
            [0x56, 0x45, 0x01, 0x00, 0x02, 0x04, 0x60],
            1120,
        ),
    ]
}

/// The first value with this name, hex-decoded.
fn value(file: &str, name: &str) -> Vec<u8> {
    let hex = file.lines().find_map(|line| line.strip_prefix(name));
    let hex = hex.unwrap().trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

impl Key {
    pub fn seal(&self) -> Vec<u8> {
        seal(self.suite, &self.public, ROUTING, PLAINTEXT).unwrap()
    }

    pub fn open(&self, routing: RoutingBytes, container: &[u8]) -> Result<Secret, Error> {
        let mut budget = Budget { bytes: usize::MAX };
        open(self.suite, &self.private, routing, container, &mut budget)
    }

    pub fn refusal(&self, container: &[u8]) -> Error {
        self.open(ROUTING, container).unwrap_err()
    }
}
