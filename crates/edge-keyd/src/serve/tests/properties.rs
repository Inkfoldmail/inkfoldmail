//! What holds for any bytes on the socket.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;

/// The answers that `bytes` are owed. `inkfold-evp` says what is a frame.
fn owed(mut bytes: &[u8]) -> Vec<Reply> {
    let mut replies = Vec::new();
    loop {
        let mut budget = inkfold_evp::Budget::new(SessionToKeyd::LARGEST_FRAME);
        let Ok(Some((request, used))) = SessionToKeyd::read(bytes, &mut budget) else {
            break;
        };
        replies.push(match request {
            SessionToKeyd::SignTls(SignTls {
                scheme: SCHEME,
                transcript_hash,
            }) if [32, 48].contains(&transcript_hash.len()) => {
                Reply::Signature(FAKE_SIGNATURE.to_vec())
            }
            SessionToKeyd::SignSeal(SignSeal {
                seal_epoch: EPOCH,
                digest,
            }) => seal_of(&digest),
            _ => WRONG_VALUE,
        });
        bytes = &bytes[used..];
    }
    replies.push(Reply::Closed);
    replies
}

fn piece() -> impl Strategy<Value = Vec<u8>> {
    let length = select(&[31, 32, 33, 47, 48][..]);
    let tls = (select(&[SCHEME, SCHEME, SCHEME, 0x0807][..]), length)
        .prop_map(|(scheme, length)| frame(scheme, &vec![9; length]));
    let seal = select(&[EPOCH, EPOCH, EPOCH + 1, u32::MAX][..]).prop_map(seal_frame);
    // One byte of a whole frame is another one, so most of these break behind the header.
    let spoilt = (0..37_usize, any::<u8>()).prop_map(|(at, byte)| {
        let mut bytes = frame(SCHEME, &HASH);
        bytes[at] = byte;
        bytes
    });
    let any_bytes = vec(any::<u8>(), 0..60);
    prop_oneof![6 => tls, 3 => seal, 1 => spoilt, 1 => any_bytes, 1 => vec(0..5_u8, 0..60)]
}

#[test]
fn inv_5_any_bytes_get_what_they_are_owed_and_the_next_caller_is_served() {
    let running = start_with(
        IpcFrames,
        TlsKey::with(Box::new(FakeSigner::default())),
        FakeAudit::default(),
        |_| {},
    );
    proptest!(|(pieces in vec(piece(), 0..6), cut in 1..80_usize)| {
        let bytes = pieces.concat();
        let mut client = running.connect();
        for part in bytes.chunks(cut) {
            client.send(part);
        }
        client.0.shutdown(std::net::Shutdown::Write).ok();
        for reply in owed(&bytes) {
            prop_assert_eq!(client.reply(), reply);
        }
        prop_assert!(running.connect().signs());
    });
}
