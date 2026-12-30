//! The connection ends at every byte.

use super::*;

const TWO: [[u32; 4]; 2] = [[3, 4, 5, 2], [1, 0, 2, 1]];
/// The parts of the first record are asked for twice each, and of the second three are. Each has a signature.
const ASKED: usize = 9 + 8;

fn message(hook: &Hook) -> Vec<Fake> {
    TWO.map(|lens| record(lens).with(hook)).into()
}

/// The length of a frame that begins a small record.
const RECORD: usize = 5 + 32 + 1 + ROUTING.len() + 1 + 4;

/// What the session has sent when it asks for the `asked`th time.
fn sent_at(asked: usize) -> usize {
    match asked {
        1..9 => RECORD,
        9 => RECORD + 6 + 14,
        10..17 => RECORD + 6 + 14 + 69 + RECORD,
        _ => RECORD + 6 + 14 + 69 + RECORD + 6 + 4,
    }
}

const ALL: usize = 2 * (RECORD + 6 + 69) + 14 + 4 + 5;

/// Between two frames the stand-in takes `bytes` bytes and closes.
#[test]
fn a_cut_before_commit_is_not_stored() {
    for asked in 1..=ASKED {
        for bytes in 0..=sent_at(asked) {
            let place = Arc::new(Place::new());
            let spool = Arc::clone(&place);
            let hook = at(asked, move || {
                spool
                    .accept()
                    .read_exact(&mut vec![0; bytes])
                    .expect("that many bytes");
            });
            let result = paused(place.hand_over(2, message(&hook)));
            assert_eq!(result, HandedOver::NotStored, "{asked} {bytes}");
        }
    }
}

/// The last signature and `Commit` go out with no wait between them, so here `Commit` was sent, whatever was read of it.
#[test]
fn a_cut_after_commit_was_sent_may_be_stored() {
    for bytes in sent_at(ASKED)..=ALL {
        let result = paused(async {
            let place = Place::new();
            let stand_in = async {
                let mut stream = place.accepted().await;
                stream.read_exact(&mut vec![0; bytes]).await.unwrap();
            };
            let records = TWO.map(record).into();
            join!(place.hand_over(2, records), stand_in).0
        });
        assert_eq!(result, HandedOver::MayBeStored, "{bytes}");
    }
}

#[test]
fn a_dropped_future_closes_the_connection_without_a_commit() {
    paused(async {
        let place = Arc::new(Place::new());
        let mut waits = record([3, 4, 5, 2]);
        waits.parts[2] = Box::new(Never);
        // A task of its own, as a session is: the future has to be `Send`.
        let session = tokio::spawn({
            let place = Arc::clone(&place);
            async move { place.hand_over(1, vec![waits]).await }
        });
        let mut stream = place.accepted().await;
        let mut seen = vec![0; RECORD];
        stream.read_exact(&mut seen).await.unwrap();
        session.abort();
        assert_eq!(stream.read_to_end(&mut seen).await.unwrap(), 0);
        assert_eq!(frames(&seen).0, "R");
    });
}
