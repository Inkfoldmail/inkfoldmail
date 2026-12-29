//! An `Ack` that is there the moment the last byte is out, and every way that leaves before a deletion.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, ReadBuf};

use super::*;

/// A vault inside the stream: it stores a record and has its `Ack` ready in the same poll that took the last byte.
struct AtOnce {
    world: Arc<World>,
    records: Records,
    input: Vec<u8>,
    open: Option<(Key, Whole)>,
    answers: Vec<u8>,
    reader: Option<Waker>,
}

impl AtOnce {
    fn new(world: &Arc<World>) -> Self {
        Self {
            world: Arc::clone(world),
            records: Records::new(),
            input: Vec::new(),
            open: None,
            answers: Vec::new(),
            reader: None,
        }
    }

    fn take_frames(&mut self) {
        loop {
            let mut budget = FrameBudget::new(LARGEST_FRAME);
            let Some(counted) = self.records.read(&self.input, &mut budget).unwrap() else {
                return;
            };
            match counted.frame {
                EdgeToVault::Deliver(deliver) => {
                    let key = Key {
                        delivery_id: deliver.delivery_id,
                        account: deliver.account.0,
                    };
                    let header = VspHeader {
                        delivery_id: deliver.delivery_id,
                        account: deliver.account.0,
                        routing: deliver.routing.to_vec(),
                        seal_epoch: deliver.seal_epoch,
                        lens: deliver.lens,
                    };
                    self.open = Some((key, (header, Vec::new())));
                }
                EdgeToVault::DeliverPiece(piece) => {
                    let (_, (_, parts)) = self.open.as_mut().unwrap();
                    parts.extend(piece.bytes);
                }
                EdgeToVault::Ping => self.answers.extend(pong()),
                _ => panic!("another frame"),
            }
            if counted.whole {
                let (key, whole) = self.open.take().unwrap();
                assert!(self.world.commit(key, &whole), "it was sent twice");
                self.answers.extend(ack(key));
            }
            let taken = counted.taken;
            self.input.drain(..taken);
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
        }
    }
}

impl AsyncWrite for AtOnce {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.input.extend(bytes);
        self.take_frames();
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for AtOnce {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.answers.is_empty() {
            self.reader = Some(context.waker().clone());
            return Poll::Pending;
        }
        let len = self.answers.len().min(buffer.remaining());
        buffer.put_slice(&self.answers[..len]);
        self.answers.drain(..len);
        Poll::Ready(Ok(()))
    }
}

/// Such an `Ack` for a record that still counts as being written would end a good link and mark the record. So
/// `deliver` waits for nothing after its last write.
#[test]
fn an_ack_at_the_last_byte_keeps_the_link_and_frees_the_record() {
    let edge = Edge::start(World::new());
    // Without a piece, with one, with a full last one, and with more.
    let sizes = [0, 1, 65_536, 131_073];
    edge.store((0..40).map(|record| (key(record, 1), sizes[usize::from(record) % 4])));
    paused(edge.beside_work(async {
        let mut link = new_link();
        select! {
            ended = link.serve(AtOnce::new(&edge.world), &edge.port, &|_| ()) => panic!("{ended:?}"),
            () = until(|| edge.world.is_done()) => {}
        }
        until(|| edge.port.shared.book().owed.is_empty()).await;
    }));
    assert!(edge.port.shared.book().offered.is_empty());
    assert_eq!(edge.notices(), []);
}

/// Takes so many bytes and then fails, or sets the flag that the vault has refused the record.
struct Until<'a> {
    left: usize,
    refuses: Option<&'a AtomicBool>,
}

impl AsyncWrite for Until<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.left == 0 && self.refuses.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let taken = bytes.len().min(self.left.max(1));
        self.left = self.left.saturating_sub(taken);
        if let Some(stop) = self.refuses.filter(|_| self.left == 0) {
            stop.store(true, Ordering::Relaxed);
            // Everything behind it fails: the first thing is the stop.
            self.refuses = None;
        }
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Every return of `deliver` but the last: no right to delete comes out, the file stays, nothing is owed, and the
/// record can be read again at once.
#[test]
fn no_early_return_of_deliver_leads_to_a_deletion() {
    const DELIVER: usize = 4 + 1 + 32 + 6 + 1 + 6 + 64;
    const PIECE: usize = 65_544;
    #[derive(Clone, Copy, Debug)]
    enum First {
        Nothing,
        Refused,
        Damage,
        SpoolStops,
    }
    let stream = Err(NotWhole::Stream);
    let rows = [
        (
            "refused before the first byte",
            First::Refused,
            usize::MAX,
            false,
            Ok(false),
        ),
        ("the `Deliver` fails", First::Nothing, 10, false, stream),
        (
            "the first piece fails",
            First::Nothing,
            DELIVER,
            false,
            stream,
        ),
        (
            "the last byte fails",
            First::Nothing,
            DELIVER + 2 * PIECE - 1,
            false,
            stream,
        ),
        (
            "the second read fails",
            First::Damage,
            usize::MAX,
            false,
            Ok(false),
        ),
        (
            "the stop after it fails",
            First::Damage,
            DELIVER + PIECE,
            false,
            stream,
        ),
        (
            "the stop after a refusal fails",
            First::Nothing,
            DELIVER,
            true,
            stream,
        ),
        (
            "the spool stops",
            First::SpoolStops,
            usize::MAX,
            false,
            Err(NotWhole::Spool),
        ),
    ];
    for (row, first, left, refuses, expected) in rows {
        let edge = Edge::start(World::new());
        let one = key(1, 1);
        edge.commit([(one, 2 * 65_536)]);
        paused(async {
            let record = edge.port.read(one).await.unwrap();
            assert_eq!(record.deliver.len(), DELIVER, "{row}");
            let stop = AtomicBool::new(matches!(first, First::Refused));
            match first {
                First::Damage => {
                    edge.world.dir.damage(one);
                }
                First::SpoolStops => stop_the_spool(&edge),
                First::Nothing | First::Refused => {}
            }
            let mut out = Until {
                left,
                refuses: refuses.then_some(&stop),
            };
            let sent = edge.port.deliver(record, &stop, &mut out).await;
            assert_eq!(sent.map(|sent| sent.is_some()), expected, "{row}");
            assert!(edge.world.dir.file(one).exists(), "{row}");
            {
                let book = edge.port.shared.book();
                assert!(book.deletions.is_empty() && book.owed.is_empty(), "{row}");
            }
            if matches!(first, First::Nothing | First::Refused) {
                assert!(edge.port.read(one).await.is_ok(), "{row}");
            }
        });
        edge.world.check();
    }
}

/// The ends of `Taken::remove` that stop the spool. That the unlink fails and the file stays is a test in `errors`;
/// that the file cannot be seen, one in `stops`.
#[test]
fn a_deletion_that_meets_a_stop_or_cannot_be_synced_ends_the_work() {
    for spool_has_stopped in [true, false] {
        let edge = Edge::start(World::new());
        let one = key(1, 1);
        edge.store([(one, 9)]);
        paused(edge.beside_work(async {
            let vault = async |mut vault: Vault| {
                assert!(vault.record().await.unwrap() == one);
                assert!(vault.commit(one));
                edge.works.store(false, Ordering::SeqCst);
                vault.ack(one).await;
                until(|| edge.port.shared.book().deletions.len() == 1).await;
                if spool_has_stopped {
                    stop_the_spool(&edge);
                } else {
                    // The unlink needs the right to write, and the sync that to read.
                    let mode = Permissions::from_mode(0o300);
                    fs::set_permissions(edge.world.dir.ready(), mode).unwrap();
                }
                edge.works.store(true, Ordering::SeqCst);
                until(|| edge.stop.is_raised()).await;
            };
            let (ended, ()) = edge.connect(&mut new_link(), PIPE, vault).await;
            assert_eq!(ended.why, End::SpoolStopped);
        }));
        // Without an unlink the file is there for the next start. After one, only the vault has the record.
        assert_eq!(edge.world.dir.file(one).exists(), spool_has_stopped);
        assert!(edge.port.shared.book().owed.contains_key(&one));
        assert_eq!(edge.notices(), []);
        edge.world.check();
    }
}
