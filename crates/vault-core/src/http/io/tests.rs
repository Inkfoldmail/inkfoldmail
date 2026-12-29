//! What a loopback socket hides: it has nothing to flush, and it rarely loses an answer to a reset.

use std::future::poll_fn;

use hyper::rt::Write;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream, duplex};

use super::*;

fn run(work: impl Future<Output = ()>) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap().block_on(work);
}

fn pair(bytes: usize) -> (Io<DuplexStream>, DuplexStream) {
    let (here, there) = duplex(bytes);
    (
        Io::new(here, Duration::from_mins(1), Duration::from_mins(1)),
        there,
    )
}

/// One poll: whether the end was there at once.
async fn shutdown_at_once(io: &mut Io<DuplexStream>) -> bool {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *io).poll_shutdown(cx).is_ready())).await
}

#[test]
fn a_flush_reaches_the_stream() {
    run(async {
        let (here, mut there) = duplex(16);
        let mut io = Io::new(
            BufWriter::new(here),
            Duration::from_mins(1),
            Duration::from_mins(1),
        );
        let written = poll_fn(|cx| Pin::new(&mut io).poll_write(cx, b"abc")).await;
        assert_eq!(written.unwrap(), 3);
        poll_fn(|cx| Pin::new(&mut io).poll_flush(cx))
            .await
            .unwrap();
        let mut got = [0; 3];
        there.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"abc");
    });
}

/// A stream that buffers can wait in a flush and in a shutdown, where plain TCP never does.
#[test]
fn a_flush_and_a_shutdown_that_cannot_go_on_end() {
    run(async {
        let short = Duration::from_millis(50);
        for shuts in [false, true] {
            let (here, _there) = duplex(1);
            let mut io = Io::new(BufWriter::new(here), short, Duration::from_mins(1));
            let written = poll_fn(|cx| Pin::new(&mut io).poll_write(cx, b"abc")).await;
            assert_eq!(written.unwrap(), 3);
            let start = Instant::now();
            let ended = poll_fn(|cx| {
                if shuts {
                    Pin::new(&mut io).poll_shutdown(cx)
                } else {
                    Pin::new(&mut io).poll_flush(cx)
                }
            });
            let ended = tokio::time::timeout(Duration::from_secs(10), ended).await;
            assert_eq!(ended.unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
            assert!(start.elapsed() >= short, "{shuts}");
        }
    });
}

#[test]
fn a_read_takes_no_more_than_there_is_room_for() {
    run(async {
        let (mut io, mut there) = pair(64);
        there.write_all(b"0123456789").await.unwrap();
        let mut room = [0; 4];
        let mut room = rt::ReadBuf::new(&mut room);
        poll_fn(|cx| rt::Read::poll_read(Pin::new(&mut io), cx, room.unfilled()))
            .await
            .unwrap();
        assert_eq!(room.filled(), b"0123");
        let mut rest = [0; 6];
        io.stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"456789");
    });
}

#[test]
fn the_writing_side_is_shut_while_the_peer_can_still_write() {
    run(async {
        let (mut io, mut there) = pair(16);
        assert!(!shutdown_at_once(&mut io).await);
        assert_eq!(there.read(&mut [0]).await.unwrap(), 0);
        there.write_all(b"late").await.unwrap();
        // It is read and dropped, and the wait goes on.
        assert!(!shutdown_at_once(&mut io).await);
        // The peer goes, and so does the wait.
        drop(there);
        assert!(shutdown_at_once(&mut io).await);
    });
}

#[test]
fn it_reads_on_for_65536_bytes_and_no_more() {
    for (sent, left) in [
        (65_535, None),
        (65_536, Some(0)),
        (65_537, Some(1)),
        (70_000, Some(4_464)),
    ] {
        run(async {
            let (mut io, mut there) = pair(100_000);
            there.write_all(&vec![0; sent]).await.unwrap();
            assert_eq!(shutdown_at_once(&mut io).await, left.is_some(), "{sent}");
            drop(there);
            let mut rest = Vec::new();
            io.stream.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest.len(), left.unwrap_or(0), "{sent}");
        });
    }
}

#[test]
fn it_reads_on_for_a_second() {
    run(async {
        let (mut io, _there) = pair(16);
        let start = Instant::now();
        poll_fn(|cx| Pin::new(&mut io).poll_shutdown(cx))
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(1));
    });
}
