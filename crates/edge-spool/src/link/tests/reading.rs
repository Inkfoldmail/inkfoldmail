//! What comes in: the pieces, the time for a frame, and what is refused.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use inkfold_evp::{
    Directory, FrameError, KeyBundle, OutDone, Submit, SubmitPiece, Uuid, VaultToEdge,
};
use tokio::io::{self, AsyncRead, DuplexStream, ReadBuf, join};
use tokio::time::{Instant, advance, sleep};

use super::fakes::{FakePort, TICK, Vault, WAIT, ack, bytes, link, paused, pong, seconds, start};
use crate::link::{End, Ended};

const PIPE: usize = 8192;
/// Not yet the deadline.
const ALMOST: Duration = WAIT.saturating_sub(TICK).saturating_sub(TICK);

fn quietly(why: End) -> Ended {
    Ended {
        why,
        not_in_flight: 0,
    }
}

#[test]
fn two_answers_in_one_write_and_one_in_37() {
    paused(async {
        let mut vault = start([1, 2, 3], PIPE);
        assert_eq!(vault.records(3).await, [1, 2, 3]);
        vault.say(&[ack(1), ack(2)].concat()).await;
        let frame = ack(3);
        assert_eq!(frame.len(), 37);
        for byte in frame {
            vault.say(&[byte]).await;
            sleep(TICK).await;
        }
        assert_eq!(vault.port.delivered(), [1, 2, 3]);
        assert_eq!(vault.close().await.1, quietly(End::Closed));
    });
}

#[test]
fn a_key_bundle_goes_to_the_port_as_it_is() {
    paused(async {
        let mut vault = start([], PIPE);
        let large = vec![7; 1_048_572];
        for signed in [&b"abc"[..], &[], &large] {
            vault
                .say(&bytes(VaultToEdge::KeyBundle(KeyBundle { signed })))
                .await;
        }
        sleep(TICK).await;
        assert_eq!(vault.port.bundles(), [b"abc".to_vec(), vec![], large]);
        assert_eq!(vault.close().await.1, quietly(End::Closed));
    });
}

#[test]
fn inv_5_a_frame_that_stalls_ends_the_link_at_its_deadline() {
    for sent in [1, 4, 5, 36] {
        for one_more in [false, true] {
            if sent == 36 && one_more {
                continue; // It would be whole.
            }
            paused(async {
                let mut vault = start([1], PIPE);
                vault.record().await;
                // The time does not run before the frame begins.
                sleep(WAIT * 3).await;
                let frame = ack(1);
                let began = Instant::now();
                vault.say(&frame[..sent]).await;
                if one_more {
                    sleep(ALMOST).await;
                    vault.say(&frame[sent..=sent]).await;
                }
                let (_, ended) = vault.ended().await;
                assert_eq!(ended, quietly(End::Stalled), "{sent}");
                let took = began.elapsed();
                assert!((WAIT..WAIT + TICK).contains(&took), "{sent} {took:?}");
                assert_eq!(vault.port.delivered(), []);
            });
        }
    }
}

/// The clock passes the deadline while the bytes lie in the pipe.
#[test]
fn a_frame_that_came_in_time_and_is_read_late_counts() {
    paused(async {
        let mut vault = start([1], PIPE);
        vault.record().await;
        let frame = ack(1);
        vault.say(&frame[..5]).await;
        sleep(ALMOST).await;
        vault.say(&frame[5..]).await;
        advance(WAIT).await;
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1]);
        assert_eq!(vault.close().await.1, quietly(End::Closed));
    });
}

/// During a migration the vault withholds its answers (B5.3), and a quiet link is not a stalled frame.
#[test]
fn four_records_without_an_answer_for_three_days_do_not_end_the_link() {
    paused(async {
        let mut vault = start(1..=5, PIPE);
        assert_eq!(vault.records(4).await, [1, 2, 3, 4]);
        vault.say(&pong()).await;
        sleep(seconds(3 * 86_400)).await;
        for record in 1..=4 {
            vault.ack(record).await;
        }
        assert_eq!(vault.record().await, 5);
        assert_eq!(vault.port.delivered(), [1, 2, 3, 4]);
        assert_eq!(vault.close().await.1, quietly(End::Closed));
    });
}

/// Counts the bytes that the link takes from the stream.
pub struct Counted(pub DuplexStream, pub Arc<AtomicUsize>);

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let read = Pin::new(&mut self.0).poll_read(context, buffer);
        self.1
            .fetch_add(buffer.filled().len() - before, Ordering::Relaxed);
        read
    }
}

#[test]
fn inv_5_a_refused_frame_ends_the_link_and_what_is_behind_it_stays_unread() {
    for (frame, error) in [
        (&[0, 0, 0, 34, 0x82][..], FrameError::Length),
        (&[0, 0, 0, 33, 0x81], FrameError::Length),
        (&[0, 0, 0, 33, 0x86], FrameError::UnknownType),
        (&[0, 0, 0, 1, 0x06], FrameError::WrongDirection),
        // One byte behind an empty `signed`.
        (&[0, 0, 0, 3, 0x85, 0, 0xaa], FrameError::Body),
    ] {
        paused(async {
            // The pipe holds all of it, so only the size of a read limits what is taken.
            let stream = [frame, &vec![0; 1 << 20]].concat();
            let port = Arc::new(FakePort::default());
            let taken = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&taken);
            let stream_of = |input, output| join(Counted(input, counter), output);
            let mut vault = Vault::connect_over(link(), &port, stream.len(), stream_of);
            vault.say(&stream).await;
            assert_eq!(vault.ended().await.1, quietly(End::Refused(error)));
            let taken = taken.load(Ordering::Relaxed);
            assert!((frame.len()..=4096).contains(&taken), "{taken}");
        });
    }
}

/// In an order that the pipe takes. Nobody is connected, so the `Submit` is answered by the pipe and what comes
/// behind it is dropped there; each still reaches the port as it came.
#[test]
fn a_frame_of_outgoing_mail_reaches_the_port_and_the_link_stays() {
    paused(async {
        let (submission_id, account) = ([1; 16], Uuid([2; 16]));
        let piece = vec![4; 65_536];
        let frames = [
            VaultToEdge::Submit(Submit {
                ask: 1,
                submission_id,
                account,
                key_id: [3; 32],
                size: 65_537,
            }),
            VaultToEdge::SubmitPiece(SubmitPiece { bytes: &piece }),
            VaultToEdge::SubmitStop,
            VaultToEdge::OutDone(OutDone {
                submission_id,
                account,
            }),
        ]
        .map(bytes);
        let mut vault = start([], 1 << 17);
        for frame in &frames {
            vault.say(frame).await;
        }
        vault.say(&pong()).await;
        sleep(TICK).await;
        assert_eq!(vault.port.outgoing(), frames);
        assert_eq!(vault.close().await.1, quietly(End::Closed));
    });
}

/// The link hands the container on as it came and reads on; the check and the store are the port's (card T15k).
#[test]
fn a_directory_reaches_the_port_and_the_link_stays() {
    paused(async {
        let mut vault = start([], PIPE);
        // Every byte value, and more than one read of the link holds.
        let signed: Vec<u8> = (0..10_000_u32).map(|at| at.to_le_bytes()[0]).collect();
        let frame = VaultToEdge::Directory(Directory { signed: &signed });
        vault.say(&bytes(frame)).await;
        // What comes behind it is still read, and the link is up.
        vault.say(&pong()).await;
        sleep(TICK).await;
        assert_eq!(vault.port.directories(), [signed]);
        let port = vault.port.clone();
        assert_eq!(vault.close().await.1, quietly(End::Closed));
        assert_eq!(port.directories().len(), 1);
    });
}

#[test]
fn a_vault_that_closes_ends_the_link_between_two_frames_and_inside_one() {
    for sent in [0, 1, 5, 36, 37] {
        paused(async {
            let mut vault = start([1], PIPE);
            vault.record().await;
            vault.say(&ack(1)[..sent]).await;
            let port = vault.port.clone();
            assert_eq!(vault.close().await.1, quietly(End::Closed));
            assert_eq!(port.delivered().len(), usize::from(sent == 37));
        });
    }
}
