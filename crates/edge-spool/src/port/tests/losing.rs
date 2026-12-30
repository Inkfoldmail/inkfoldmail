//! Crashes, lost links and lost or wrong answers. A crash here: everything is dropped at that point, the directory is
//! copied as it is, and a new spool, port, window and link start on the copy. What a power cut leaves of an unsynced
//! directory is T14a's test; both of its outcomes, file there and file gone, are run here.

use super::*;

/// Where the crash or the cut comes, with four records on their way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    BeforeAPass,
    BeforeTheFirstRead,
    InTheFirstRead,
    /// The vault has read so many frames of the first record. The pipe is so narrow that no other frame went out.
    Frames(usize),
    /// All four are at the vault and not stored.
    Whole,
    /// Stored, and no `Ack` went out.
    Stored,
    HalfAnAck,
    /// The link has taken the `Ack`, and the deletion has not begun.
    AckTaken,
    /// The same, and the removal reached the disk.
    Unlinked,
    /// The deletion failed, and the file is there.
    NotUnlinked,
    Deleted,
    Refused,
    /// The edge has stopped a record, and it had no answer yet.
    StoppedInTheMiddle,
}

const EVERY: [At; 17] = [
    At::BeforeAPass,
    At::BeforeTheFirstRead,
    At::InTheFirstRead,
    At::Frames(0),
    At::Frames(1),
    At::Frames(2),
    At::Frames(3),
    At::Frames(4),
    At::Whole,
    At::Stored,
    At::HalfAnAck,
    At::AckTaken,
    At::Unlinked,
    At::NotUnlinked,
    At::Deleted,
    At::Refused,
    At::StoppedInTheMiddle,
];

/// Each has four pieces.
const SIZE: usize = 3 * 65_536 + 100;

fn four() -> [Key; 4] {
    [1, 2, 3, 4].map(|record| key(record, 1))
}

/// What must be let go before the edge can go on.
#[derive(Default)]
struct Held {
    permit: Option<OwnedSemaphorePermit>,
    read: Option<Hold>,
    /// The file that is damaged, and what it was.
    damaged: Option<(Key, Vec<u8>)>,
}

impl Held {
    fn let_go(&mut self, edge: &Edge) {
        self.permit = None;
        self.read = None;
        edge.world.dir.may_delete(true);
        edge.works.store(true, Ordering::SeqCst);
        if let Some((key, whole)) = self.damaged.take() {
            fs::write(edge.world.dir.file(key), whole).unwrap();
        }
    }
}

/// Before the link comes up.
fn prepare(edge: &Edge, at: At) -> Held {
    let mut held = Held::default();
    match at {
        At::BeforeAPass => edge.works.store(false, Ordering::SeqCst),
        At::BeforeTheFirstRead => {
            let permit = Arc::clone(&edge.port.one_reading).try_acquire_owned();
            held.permit = Some(permit.unwrap());
        }
        At::InTheFirstRead => held.read = Some(hold_reads(edge)),
        _ => {}
    }
    held
}

/// Brings the link to that point. Gives the record that it is about.
async fn reach(edge: &Edge, vault: &mut Vault, at: At, held: &mut Held) -> Option<Key> {
    let given = || {
        let book = edge.port.shared.book();
        book.offered.len() == 4 && book.fresh.is_empty()
    };
    match at {
        At::BeforeAPass => {
            sleep(seconds(5)).await;
            assert!(edge.port.shared.book().offered.is_empty());
            return None;
        }
        At::BeforeTheFirstRead => {
            until(given).await;
            sleep(seconds(1)).await;
            assert_eq!(edge.running(), 0);
            return None;
        }
        At::InTheFirstRead => {
            spin(|| given() && edge.running() == 1).await;
            return None;
        }
        At::Frames(0) => {
            until(given).await;
            // Part of the first `Deliver` is in the pipe.
            sleep(seconds(1)).await;
            return None;
        }
        At::Frames(frames) => {
            for _ in 0..frames {
                assert!(matches!(
                    vault.frame().await,
                    Some(Got::Deliver(_, false) | Got::Piece(false))
                ));
            }
            return None;
        }
        At::StoppedInTheMiddle => {
            let Some(Got::Deliver(key, false)) = vault.frame().await else {
                panic!("no record");
            };
            held.damaged = Some((key, edge.world.dir.damage(key)));
            vault.stopped().await;
            return Some(key);
        }
        _ => {}
    }
    let mut keys = Vec::new();
    while keys.len() < 4 {
        keys.push(vault.record().await.unwrap());
    }
    let first = keys[0];
    if at == At::Whole {
        return Some(first);
    }
    if at == At::Refused {
        vault.nack(first).await;
        until(|| edge.port.shared.returned().len() == 1).await;
        return Some(first);
    }
    for key in keys {
        assert!(vault.commit(key));
    }
    match at {
        At::HalfAnAck => {
            vault.say(&ack(first)[..20]).await;
            sleep(seconds(1)).await;
        }
        At::AckTaken | At::Unlinked => {
            edge.works.store(false, Ordering::SeqCst);
            vault.ack(first).await;
            until(|| edge.port.shared.book().deletions.len() == 1).await;
            assert!(edge.world.dir.file(first).exists());
        }
        At::NotUnlinked => {
            edge.world.dir.may_delete(false);
            vault.ack(first).await;
            until(|| edge.notices() == [Notice::NotDeleted]).await;
            assert!(edge.world.dir.file(first).exists());
        }
        At::Deleted => {
            vault.ack(first).await;
            until(|| !edge.world.dir.file(first).exists()).await;
        }
        _ => {}
    }
    Some(first)
}

fn four_stored() -> Edge {
    let edge = Edge::start(World::new());
    edge.store(four().map(|key| (key, SIZE)));
    edge
}

/// Nobody has seen a record but in whole, and a stored one is not stored again.
fn all_delivered(edge: &Edge) {
    assert!(edge.world.is_done());
    let book = edge.port.shared.book();
    assert!(book.offered.is_empty() && book.owed.is_empty() && book.told.is_empty());
    assert_eq!(edge.spool.used_bytes().unwrap(), 0);
}

#[test]
fn fr_2_a_crash_at_every_step_loses_nothing() {
    for at in EVERY {
        let edge = four_stored();
        let mut after = None;
        paused(async {
            let mut held = prepare(&edge, at);
            let (stream, end) = duplex(NARROW);
            let mut vault = Vault::new(end, &edge.world);
            let mut link = new_link();
            edge.beside_work(async {
                let key = select! {
                    _ = link.serve(stream, &edge.port, &|_| ()) => panic!("{at:?}: the link ended"),
                    key = soon(reach(&edge, &mut vault, at, &mut held)) => key,
                };
                if at == At::StoppedInTheMiddle {
                    held.let_go(&edge);
                }
                after = Some(edge.world.after_a_crash(key.filter(|_| at == At::Unlinked)));
            })
            .await;
            held.let_go(&edge);
        });
        let edge = Edge::start(after.unwrap());
        paused(edge.beside_work(edge.deliver_all(&mut new_link())));
        all_delivered(&edge);
        assert_eq!(edge.notices(), [], "{at:?}");
    }
}

#[test]
fn fr_2_a_cut_at_every_step_loses_nothing() {
    for at in EVERY {
        // A removal without its sync is over before anybody sees a cut.
        if at == At::Unlinked {
            continue;
        }
        let edge = four_stored();
        // Before `work` has its first turn.
        let mut held = prepare(&edge, at);
        paused(edge.beside_work(async {
            let mut link = new_link();
            let (ended, key) = edge
                .connect(&mut link, NARROW, async |mut vault| {
                    reach(&edge, &mut vault, at, &mut held).await
                })
                .await;
            assert_eq!(ended.why, End::Closed, "{at:?}");
            if at == At::InTheFirstRead {
                // The next link does not begin a second read while the old one hangs.
                let hanging = async |_vault: Vault| {
                    for _ in 0..1000 {
                        yield_now().await;
                        assert_eq!(edge.running(), 1);
                    }
                };
                edge.connect(&mut link, PIPE, hanging).await;
            }
            held.let_go(&edge);
            if at == At::AckTaken {
                // The deletion is the port's, and needs no link.
                let file = edge.world.dir.file(key.unwrap());
                until(|| !file.exists()).await;
            }
            edge.deliver_all(&mut link).await;
            until(|| edge.port.shared.book().owed.is_empty()).await;
        }));
        all_delivered(&edge);
    }
}

#[test]
fn fr_2_a_second_delivery_is_harmless() {
    let edge = four_stored();
    let mut after = None;
    let lost_answers = async |mut vault: Vault, new: bool| {
        for _ in 0..4 {
            let key = vault.record().await.unwrap();
            assert_eq!(vault.commit(key), new);
        }
    };
    paused(edge.beside_work(async {
        let mut link = new_link();
        for new in [true, false, false] {
            edge.connect(&mut link, PIPE, |vault| lost_answers(vault, new))
                .await;
        }
        after = Some(edge.world.after_a_crash(None));
    }));
    let edge = Edge::start(after.unwrap());
    paused(edge.beside_work(async {
        let mut link = new_link();
        edge.connect(&mut link, PIPE, |vault| lost_answers(vault, false))
            .await;
        assert_eq!(fs::read_dir(edge.world.dir.ready()).unwrap().count(), 4);
        edge.deliver_all(&mut link).await;
        until(|| edge.port.shared.book().owed.is_empty()).await;
    }));
    all_delivered(&edge);
}

#[test]
fn fr_2_without_a_true_ack_no_file_is_deleted() {
    let edge = four_stored();
    let here = || fs::read_dir(edge.world.dir.ready()).unwrap().count();
    paused(edge.beside_work(async {
        let mut link = new_link();
        // It refuses everything for a day, and says that it has records which it never got.
        let refuses = async |mut vault: Vault| {
            let day = sleep(seconds(86_400));
            select! {
                () = async {
                    while let Some(got) = vault.frame().await {
                        match got {
                            Got::Deliver(key, _) => {
                                vault.nack(key).await;
                                // A late one for a record that waits again, and one for an unknown record.
                                vault.ack(self::key(77, 1)).await;
                                vault.nack(self::key(78, 1)).await;
                            }
                            Got::Ping => vault.say(&pong()).await,
                            Got::Piece(_) | Got::Stop => {}
                        }
                    }
                } => panic!("the link ended"),
                () = day => {}
            }
        };
        let (ended, ()) = edge.connect(&mut link, PIPE, refuses).await;
        assert!(ended.not_in_flight > 100);
        assert_eq!(here(), 4);

        // It takes everything and says nothing for three days.
        let silent = async |mut vault: Vault| {
            select! {
                () = async { while vault.record().await.is_some() {} } => panic!("the link ended"),
                () = sleep(seconds(3 * 86_400)) => {}
            }
        };
        edge.connect(&mut link, PIPE, silent).await;
        assert_eq!(here(), 4);

        // On a new link it says that it has them, before it gets them.
        let early = async |mut vault: Vault| {
            for key in four() {
                vault.ack(key).await;
            }
            sleep(seconds(1)).await;
        };
        edge.connect(&mut link, NARROW, early).await;
        assert_eq!(here(), 4);
        edge.deliver_all(&mut link).await;
        until(|| edge.port.shared.book().owed.is_empty()).await;
    }));
    all_delivered(&edge);
}
