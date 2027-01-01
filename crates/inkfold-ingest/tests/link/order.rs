use std::pin::Pin;
use std::task::{Context, Poll};

use inkfold_evp::{FrameError, Hello, OutCode, OutStatus, OutStore, SubmissionKey};
use tokio::io::{self, ReadBuf};
use tokio::time::Instant;

use super::*;

const LENS: [u32; 4] = [3, 4, 5, 2];

#[test]
fn a_ping_gets_its_pong_and_the_next_record_its_ack_while_a_commit_hangs() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, _link) = vault.link();
        edge.say(&record(1, LENS).concat()).await;
        let first = call(&calls, 1).await;
        edge.only_pong().await;
        edge.say(&[record(2, LENS).concat(), PING.to_vec()].concat())
            .await;
        assert_eq!(edge.hear().await, Said::Pong);
        call(&calls, 2).await.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(2));
        first.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
    });
}

#[test]
fn answers_and_pong_go_out_while_a_piece_waits_for_the_disk() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, _link) = vault.link();
        edge.say(&record(1, LENS).concat()).await;
        let first = call(&calls, 1).await;
        // A `Ping` in front of the piece that has to wait: the second one.
        let held = record(2, [3, 4, 200_000, 0]);
        edge.say(&held[..2].concat()).await;
        let second = call(&calls, 2).await;
        edge.say(&[&PING[..], &held[2..].concat()].concat()).await;
        assert_eq!(edge.hear().await, Said::Pong);
        sleep(seconds(1)).await;
        first.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(1));
        second.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(2));
    });
}

#[test]
fn a_fifth_deliver_ends_the_link_at_its_fifth_byte() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link();
        let mut four = Vec::new();
        for id in 1..=4 {
            edge.say(&record(id, LENS).concat()).await;
            four.push(call(&calls, id).await);
        }
        edge.only_pong().await;
        let refused = Instant::now();
        edge.say(&record(5, LENS)[0][..5]).await;
        // What came whole is answered, for 120 s at most. A `Ping` is not read any more.
        sleep(seconds(100)).await;
        edge.say(&PING).await;
        four[2].reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(3));
        assert_eq!(edge.hear_or_end().await, None);
        assert_eq!(refused.elapsed().as_secs(), 120);
        assert_eq!(end(link).await, End::Refused(FrameError::Order));
    });
}

/// The flush behind a write returns only after the edge has sent something again. The flag says that one waits.
struct SlowFlush(DuplexStream, bool);

impl AsyncRead for SlowFlush {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.0).poll_read(context, buffer);
        self.1 &= read.is_pending();
        read
    }
}

impl AsyncWrite for SlowFlush {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.1 = true;
        Pin::new(&mut self.0).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.1 {
            // The read wakes the link, too.
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }
}

#[test]
fn the_next_deliver_in_the_instant_of_an_answer_keeps_the_link() {
    paused(async {
        let (vault, calls) = hangs();
        let (edge, stream) = duplex(PIPE);
        let mut edge = Edge::new(edge);
        let link = tokio::spawn(vault.serve(SlowFlush(stream, false), REAL));
        let mut three = Vec::new();
        for id in 1..=3 {
            edge.say(&record(id, LENS).concat()).await;
            three.push(call(&calls, id).await);
        }
        // The fourth is answered at once, each time.
        let fourth = deliver(ids(4), &[], [0; 4]);
        for _ in 0..10_000 {
            edge.say(&fourth).await;
            assert_eq!(edge.hear().await, Said::Nack(4, 6));
        }
        assert!(!link.is_finished());
    });
}

#[test]
fn inv_5_ten_thousand_pings_of_a_peer_that_does_not_read_are_not_counted() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, _link) = vault.link_over(64, REAL);
        for _ in 0..10_000 {
            edge.say(&PING).await;
        }
        let mut pongs = 0;
        while let Ok(said) = tokio::time::timeout(seconds(1), edge.hear_or_end()).await {
            assert_eq!(said, Some(Said::Pong));
            pongs += 1;
        }
        // 12 are in the pipe, one is being written, one is owed; the last `Ping`s may still be unread, and ask again.
        assert!(pongs <= 20, "{pongs}");
    });
}

#[test]
fn what_came_whole_before_a_refused_frame_is_answered_and_nothing_behind_it_is_read() {
    let hello = bytes(&EdgeToVault::Hello(Hello { proto: 1 }));
    let unknown = End::Refused(FrameError::UnknownType);
    for (bad, why) in [(vec![0, 0, 0, 1, 0x0a], unknown), (hello, End::SecondHello)] {
        paused(async {
            let (vault, calls) = hangs();
            let (mut edge, link) = vault.link();
            edge.say(&record(1, LENS).concat()).await;
            let first = call(&calls, 1).await;
            // The second is not whole.
            edge.say(&record(2, LENS)[0]).await;
            edge.say(&bad).await;
            edge.say(&[&PING[..], &record(3, LENS).concat()].concat())
                .await;
            sleep(seconds(1)).await;
            assert!(!link.is_finished());
            first.reads_and_says(Outcome::Stored);
            assert_eq!(edge.hear().await, Said::Ack(1));
            assert_eq!(patiently(edge.hear_or_end()).await, None);
            assert_eq!(end(link).await, why);
            assert!(calls.try_recv().is_err(), "the store was called");
            vault.idle().await;
        });
    }
}

/// The holder of [`OwnLink::heard`] judges them.
#[test]
fn a_frame_of_outgoing_mail_is_passed_on() {
    let store = EdgeToVault::OutStore(OutStore {
        store: [1; 16],
        accepted: 1,
    });
    let status = EdgeToVault::OutStatus(OutStatus {
        submission_id: [1; 16],
        account: Uuid([2; 16]),
        code: OutCode::Send(1),
    });
    for frame in [store, status] {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (mut edge, link) = vault.link();
            edge.say(&bytes(&frame)).await;
            edge.only_pong().await;
            assert!(!link.is_finished());
            assert_eq!(vault.own.state.lock().unwrap().heard, 1);
        });
    }
}

#[test]
fn the_other_frames_go_to_the_port_also_inside_a_record() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, _link) = vault.link();
        let frames = record(1, LENS);
        edge.say(&frames[0]).await;
        let key = SubmissionKey { signed: &[1, 2, 3] };
        edge.say(&bytes(&EdgeToVault::SubmissionKey(key))).await;
        let head = AuditHead {
            seq: 9,
            hash: [4; 32],
        };
        edge.say(&bytes(&EdgeToVault::AuditHead(head))).await;
        edge.say(&frames[1]).await;
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(*vault.port.keys.lock().unwrap(), [[1, 2, 3]]);
        assert_eq!(*vault.port.heads.lock().unwrap(), [9]);
    });
}
