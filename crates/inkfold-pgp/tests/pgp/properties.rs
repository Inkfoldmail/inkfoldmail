use inkfold_pgp::{Certificate, SecretKey, open_message, split_pkesk};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::support::{account, budget, open, seal, secret};

proptest! {
    #[test]
    fn split_then_join_is_the_identity(text in vec(any::<u8>(), 0..70_000), compat: bool) {
        let (pkesk, seipd) = seal(&text, compat);
        let message = [pkesk, seipd].concat();
        let (pkesk, seipd) = split_pkesk(&message, &mut budget()).unwrap();
        prop_assert!([pkesk, seipd].concat() == message);
        prop_assert!(open(pkesk, seipd, &secret(account())).unwrap() == text);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in vec(any::<u8>(), 0..2_000), cut in 0..2_000_usize) {
        let _ignored = split_pkesk(&bytes, &mut budget());
        let _ignored = Certificate::from_bytes(&bytes, &mut budget());
        let _ignored = SecretKey::from_bytes(&bytes, &mut budget());
        let (pkesk, seipd) = bytes.split_at(cut.min(bytes.len()));
        let key = secret(account());
        let _ignored = open_message(pkesk, seipd, &key, &mut Vec::new(), &mut budget());
    }

    /// Bytes that look like packets get further than random ones.
    #[test]
    fn a_damaged_message_never_panics(
        at in any::<prop::sample::Index>(),
        patch in vec(any::<u8>(), 1..8),
    ) {
        let (pkesk, seipd) = seal(b"text", true);
        let mut message = [pkesk, seipd].concat();
        let at = at.index(message.len());
        for (byte, new) in message[at..].iter_mut().zip(patch) {
            *byte = new;
        }
        if let Ok((pkesk, seipd)) = split_pkesk(&message, &mut budget()) {
            let _ignored = open(pkesk, seipd, &secret(account()));
        }
    }
}
