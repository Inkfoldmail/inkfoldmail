use inkfold_smtp_codec::{Budget, Codec, Command, Event};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use crate::reader::{expected, run};

/// Rule 5 of the card and the dot. 242 bytes are the longest local part that can have a row.
const LOCAL: &str = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,242}";
/// What SCR-088 allows as a domain, in any case, and names with `xn--` too: up to 253 bytes, and no limit for a
/// label.
const DOMAIN: &str =
    "[A-Za-z0-9-]{1,253}|[A-Za-z0-9-]{1,63}(\\.[A-Za-z0-9-]{1,62}){0,3}|[a-z](\\.[a-z]){0,126}";

/// `"local"@domain`, with a backslash before each byte that `escape` picks.
fn quoted(local: &[u8], domain: &[u8], escape: impl Fn(u8) -> bool) -> Vec<u8> {
    let mut path = vec![b'"'];
    for byte in local {
        if escape(*byte) {
            path.push(b'\\');
        }
        path.push(*byte);
    }
    [&path, &b"\"@"[..], domain].concat()
}

fn must_escape(byte: u8) -> bool {
    b"\"\\".contains(&byte)
}

/// Any bytes, and paths that are nearly right.
fn path() -> impl Strategy<Value = Vec<u8>> {
    let near = || vec(select(&b"aZ9.-+@\"\\[]:> _\x7f"[..]), 0..8);
    prop_oneof![
        vec(any::<u8>(), 0..600),
        near(),
        (near(), near()).prop_map(|(local, domain)| [&local[..], b"@", &domain].concat()),
        (near(), near()).prop_map(|(local, domain)| quoted(&local, &domain, must_escape)),
        (near(), DOMAIN).prop_map(|(local, domain)| quoted(&local, domain.as_bytes(), |_| false)),
    ]
}

/// The path that the framer finds in `RCPT TO:<path>`.
fn framed(path: &[u8]) -> Option<Vec<u8>> {
    let line = [b"RCPT TO:<", path, b">\r\n"].concat();
    match Codec::new(Budget::new(0)).next(&mut &line[..]) {
        Ok(Some(Event::Command(Command::Rcpt(envelope)))) => Some(envelope.path.to_vec()),
        _ => None,
    }
}

proptest! {
    #[test]
    fn one_local_part_however_it_is_written(
        local in "[ -~]{0,120}",
        domain in DOMAIN,
    ) {
        let (local, domain) = (local.as_bytes(), domain.as_bytes());
        let halves = Ok((local.to_vec(), domain.to_vec()));
        for path in [quoted(local, domain, must_escape), quoted(local, domain, |_| true)] {
            prop_assert_eq!(&run(&path), &halves);
            // The framer finds the same end of the path.
            prop_assert_eq!(framed(&path), Some(path));
        }
    }

    /// Never stricter than whoever makes a row in the Directory (SCR-088, decision 2).
    #[test]
    fn every_address_that_can_have_a_row(
        local in LOCAL,
        domain in DOMAIN,
    ) {
        let path = format!("{local}@{domain}");
        let halves = Ok((local.into_bytes(), domain.into_bytes()));
        prop_assert_eq!(&run(path.as_bytes()), &halves);
        let (local, domain) = path.split_once('@').unwrap_or_default();
        let path = quoted(local.as_bytes(), domain.as_bytes(), |_| false);
        prop_assert_eq!(&run(&path), &halves);
    }

    #[test]
    fn any_bytes(path in path()) {
        let result = run(&path);
        prop_assert_eq!(&result, &expected(&path));
        if let Ok((local, domain)) = result {
            // Written again it reads the same.
            let again = quoted(&local, &domain, must_escape);
            if again.len() <= 512 {
                prop_assert_eq!(run(&again), Ok((local, domain)));
            }
            // The framer agrees on where the quotes are.
            if path.len() <= 500 {
                prop_assert_eq!(framed(&path), Some(path));
            }
        }
    }
}
