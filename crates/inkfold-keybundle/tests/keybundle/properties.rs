use core::time::Duration;

use inkfold_crypto::hpke::Suite;
use proptest::collection::vec;
use proptest::prelude::*;

use crate::support::{LABEL, Said, read, signed_again, signed_part};

fn any_said() -> impl Strategy<Value = Said> {
    let key = prop_oneof![
        (Just(Suite::X25519), vec(any::<u8>(), 32)),
        (Just(Suite::XWing), vec(any::<u8>(), 1216)),
    ];
    let numbers = (any::<u64>(), any::<u64>());
    let ids = (any::<[u8; 16]>(), any::<[u8; 16]>(), any::<[u8; 32]>());
    (ids, numbers, vec(any::<u8>(), 1..2048), key).prop_map(
        |((account, install, device_list_hash), (version, expires), cert, (suite, key))| Said {
            account,
            version,
            cert,
            suite,
            key,
            push_pubs: [],
            device_list_hash,
            expires: Duration::from_secs(expires),
            install,
        },
    )
}

proptest! {
    #[test]
    fn what_is_written_is_read_back(said in any_said()) {
        prop_assert_eq!(read(&said.write()), Ok(said));
    }

    /// Alone, behind the label, and there with a good signature, so that they reach the fields.
    #[test]
    fn arbitrary_bytes_are_never_accepted(bytes in vec(any::<u8>(), 0..2048)) {
        prop_assert!(read(&bytes).is_err());
        prop_assert!(read(&[LABEL, &bytes[..]].concat()).is_err());
        prop_assert!(read(&signed_again(&bytes)).is_err());
    }

    /// Only the signed part is compared: a key can sign the same bytes in more than one way.
    #[test]
    fn what_is_accepted_is_written_again_as_the_same_signed_part(
        offset in LABEL.len()..227,
        value in any::<u8>(),
    ) {
        let mut part = signed_part();
        part[offset] = value;
        let bytes = signed_again(&part[LABEL.len()..]);
        if let Ok(said) = read(&bytes) {
            prop_assert_eq!(&said.write()[..227], &part[..]);
        }
    }
}
