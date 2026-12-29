//! What holds for any bytes on the socket.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;

/// The answers that `bytes` are owed, read a second time from a slice.
fn owed(mut bytes: &[u8]) -> Vec<Reply> {
    let mut replies = Vec::new();
    while let [high, low, rest @ ..] = bytes {
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        if length + 2 > BUDGET || length < 3 || rest.len() < length || rest[0] != 1 {
            break;
        }
        let good = rest[1..3] == [4, 3] && [35, 51].contains(&length);
        replies.push(if good {
            Reply::Signature(FAKE_SIGNATURE.to_vec())
        } else {
            WRONG_VALUE
        });
        bytes = &rest[length..];
    }
    replies.push(Reply::Closed);
    replies
}

fn piece() -> impl Strategy<Value = Vec<u8>> {
    let length = select(&[0, 1, 31, 32, 33, 47, 48, 49][..]);
    let whole = (select(&[SCHEME, SCHEME, SCHEME, 0x0807][..]), length)
        .prop_map(|(scheme, length)| frame(scheme, &vec![9; length]));
    prop_oneof![6 => whole, 1 => vec(any::<u8>(), 0..60), 1 => vec(0..5_u8, 0..60)]
}

#[test]
fn inv_5_any_bytes_get_what_they_are_owed_and_the_next_caller_is_served() {
    let running = start_with(
        TestFrames,
        TlsKey::with(Box::new(FakeSigner::default())),
        FakeAudit::default(),
        |_| {},
    );
    proptest!(|(pieces in vec(piece(), 0..6))| {
        let bytes = pieces.concat();
        let mut client = running.connect();
        client.send(&bytes);
        client.0.shutdown(std::net::Shutdown::Write).ok();
        for reply in owed(&bytes) {
            prop_assert_eq!(client.reply(), reply);
        }
        prop_assert!(running.connect().signs());
    });
}
