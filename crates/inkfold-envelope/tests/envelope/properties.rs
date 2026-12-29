use inkfold_envelope::{RoutingBytes, seal};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::support::{ROUTING, keys};

proptest! {
    #[test]
    fn any_plaintext_comes_back_beside_its_routing_bytes(
        plaintext in vec(any::<u8>(), 0..2048),
        routing in vec(any::<u8>(), 0..256),
    ) {
        for key in keys() {
            let routing = RoutingBytes(&routing);
            let container = seal(key.suite, &key.public, routing, &plaintext).unwrap();
            prop_assert_eq!(&*key.open(routing, &container).unwrap(), &plaintext[..]);
        }
    }

    /// Alone, and behind a valid header, where they reach HPKE.
    #[test]
    fn arbitrary_bytes_never_open(bytes in vec(any::<u8>(), 0..2048)) {
        for key in keys() {
            prop_assert!(key.open(ROUTING, &bytes).is_err());
            prop_assert!(key.open(ROUTING, &[&key.header[..], &bytes].concat()).is_err());
        }
    }
}
