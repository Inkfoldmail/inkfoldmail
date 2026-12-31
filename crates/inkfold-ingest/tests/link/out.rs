//! The frames of outgoing mail through a link (card T25c1). Expected bytes are those of SCR-005, section 3, with
//! the `ask` of SCR-126, change 6, written out here and not by the codec.

use std::collections::VecDeque;
use std::fmt::Debug;
use std::marker::PhantomData;

use inkfold_evp::{OutCode, OutStatus, OutStore};
use inkfold_ingest::{OutSaid, OutSaidCode, OwnFrame};
use inkfold_wire::{AccountId, SubmissionId};
use tokio::time::{Instant, timeout};

use super::*;

/// The ids of the example, `00` to `0f` and `a0` to `af`.
const ID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const ACCOUNT: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const KEY: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];

/// A frame to say, as test-local data: [`OwnFrame`] cannot be cloned.
#[derive(Clone)]
enum Give {
    KeyBundle(Vec<u8>),
    Submit(u32, u64),
    Piece(Vec<u8>),
    Stop,
    Done,
}

/// What was heard, as test-local data: [`OutSaid`] has no `Debug`.
#[derive(Debug, PartialEq)]
enum Heard {
    Store([u8; 16], u64),
    Status([u8; 16], [u8; 16], &'static str, u64),
}

fn heard_as(said: &OutSaid) -> Heard {
    match *said {
        OutSaid::Store { store, accepted } => Heard::Store(store, accepted),
        OutSaid::Status { id, account, code } => {
            let (name, value) = match code {
                OutSaidCode::Send(ask) => ("Send", ask),
                OutSaidCode::Later(seconds) => ("Later", seconds),
                OutSaidCode::NotYet(seconds) => ("NotYet", seconds),
                OutSaidCode::Accepted(number) => ("Accepted", number),
                OutSaidCode::Delivered => ("Delivered", 0),
                OutSaidCode::Undelivered => ("Undelivered", 0),
                OutSaidCode::KeyExpired => ("KeyExpired", 0),
                OutSaidCode::Lost => ("Lost", 0),
                OutSaidCode::Refused => ("Refused", 0),
            };
            Heard::Status(id.0, account.0, name, value)
        }
    }
}

/// An object with a queue of frames to say and a log of what it heard.
#[derive(Default)]
struct Sender {
    give: Mutex<VecDeque<Give>>,
    given: Notify,
    heard: Mutex<Vec<Heard>>,
    written: Mutex<usize>,
    /// How many `heard` answer `true` before one answers `false`.
    room: Mutex<Option<usize>>,
}

#[cfg(test)]
impl Sender {
    fn says(&self, give: Give) {
        self.give.lock().unwrap().push_back(give);
        self.given.notify_one();
    }

    fn heard(&self) -> std::sync::MutexGuard<'_, Vec<Heard>> {
        self.heard.lock().unwrap()
    }
}

#[cfg(test)]
impl OwnLink for Sender {
    async fn ready(&self) {
        while self.give.lock().unwrap().is_empty() {
            self.given.notified().await;
        }
    }

    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        let give = self.give.lock().unwrap().front().cloned();
        let (id, account) = (SubmissionId(ID), AccountId(ACCOUNT));
        std::future::ready(give.map(|give| match give {
            Give::KeyBundle(signed) => OwnFrame::KeyBundle(signed),
            Give::Submit(size, ask) => OwnFrame::Submit {
                id,
                account,
                key_id: KEY,
                size,
                ask,
            },
            Give::Piece(bytes) => OwnFrame::Piece(bytes),
            Give::Stop => OwnFrame::Stop,
            Give::Done => OwnFrame::Done { id, account },
        }))
    }

    fn heard(&self, said: OutSaid) -> bool {
        self.heard.lock().unwrap().push(heard_as(&said));
        match self.room.lock().unwrap().as_mut() {
            None => true,
            Some(0) => false,
            Some(room) => {
                *room -= 1;
                true
            }
        }
    }

    fn written(&self) {
        self.give.lock().unwrap().pop_front();
        *self.written.lock().unwrap() += 1;
    }
}

/// A link whose object is a [`Sender`].
#[cfg(test)]
fn link() -> (Vault<Shelf>, Arc<Sender>, Edge, JoinHandle<End>) {
    link_over(PIPE)
}

#[cfg(test)]
fn link_over(pipe: usize) -> (Vault<Shelf>, Arc<Sender>, Edge, JoinHandle<End>) {
    let vault = Vault::new(Arc::new(Shelf::default()));
    let own = Arc::new(Sender::default());
    let (edge, stream) = duplex(pipe);
    let (work, take) = (Arc::clone(&vault.work), Arc::clone(&vault.take));
    let (port, notices) = (Arc::clone(&vault.port), Arc::clone(&vault.notices));
    let migration = vault.migration.subscribe();
    let object = Arc::clone(&own);
    let link = tokio::spawn(async move {
        let notice = |notice| notices.lock().unwrap().push(notice);
        serve(
            stream, &work, &take, &*port, &*object, &notice, migration, REAL,
        )
        .await
    });
    (vault, own, Edge::new(edge), link)
}

/// A head of bytes, then the parts.
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn status(code: OutCode) -> Vec<u8> {
    bytes(&EdgeToVault::OutStatus(OutStatus {
        submission_id: ID,
        account: Uuid(ACCOUNT),
        code,
    }))
}

fn store(name: u8, accepted: u64) -> Vec<u8> {
    bytes(&EdgeToVault::OutStore(OutStore {
        store: [name; 16],
        accepted,
    }))
}

async fn read(edge: &mut Edge, count: usize) -> Vec<u8> {
    let mut read = vec![0; count];
    patiently(edge.stream.read_exact(&mut read)).await.unwrap();
    read
}

#[test]
fn each_frame_of_the_vault_goes_out_byte_for_byte_and_is_written_once() {
    let bundle = vec![7; 3];
    let piece = vec![0xcc; 65_536];
    let id_account = cat(&[&ID, &ACCOUNT]);
    let size = [0xf0, 0xa2, 0x04];
    let cases = [
        (
            Give::KeyBundle(bundle),
            cat(&[&[0, 0, 0, 5, 0x85, 3, 7, 7, 7]]),
        ),
        (
            Give::Submit(70_000, 1),
            cat(&[&[0, 0, 0, 0x45, 0x87], &id_account, &KEY, &size, &[1]]),
        ),
        (
            Give::Submit(70_000, 300),
            cat(&[&[0, 0, 0, 0x46, 0x87], &id_account, &KEY, &size, &[0xac, 2]]),
        ),
        (
            Give::Piece(piece.clone()),
            cat(&[&[0, 1, 0, 4, 0x89, 0x80, 0x80, 4], &piece]),
        ),
        (Give::Stop, vec![0, 0, 0, 1, 0x8a]),
        (Give::Done, cat(&[&[0, 0, 0, 0x21, 0x8b], &id_account])),
    ];
    for (give, expected) in cases {
        paused(async {
            let (_vault, own, mut edge, _link) = link();
            own.says(give);
            assert_eq!(read(&mut edge, expected.len()).await, expected);
            until(|| *own.written.lock().unwrap() == 1).await;
            edge.only_pong().await;
        });
    }
}

/// The first four are the bytes of the example: `OutStore`, `Send` (SCR-126, change 6), `Accepted` and `Later`.
#[test]
fn a_store_and_every_status_are_heard_with_their_values_in_the_order_they_came() {
    paused(async {
        let (_vault, own, mut edge, link) = link();
        let id_account = cat(&[&ID, &ACCOUNT]);
        let name: Vec<u8> = (0xe0..=0xef).collect();
        let mut said = cat(&[&[0, 0, 0, 0x13, 9], &name, &[0xac, 2]]);
        for end in [&[1, 1][..], &[4, 0xad, 2], &[2, 0xd8, 4]] {
            let len = u8::try_from(0x21 + end.len()).unwrap();
            said.extend(cat(&[&[0, 0, 0, len, 3], &id_account, end]));
        }
        for code in [
            OutCode::Send(u64::MAX),
            OutCode::NotYet(5),
            OutCode::Delivered,
            OutCode::Undelivered,
            OutCode::KeyExpired,
            OutCode::Lost,
            OutCode::Refused(16),
            OutCode::Refused(31),
        ] {
            said.extend(status(code));
        }
        // A second store on the same link (SCR-005, test 14, its frames).
        said.extend(store(0xf0, 299));
        edge.say(&said).await;
        edge.only_pong().await;
        let status = |name, value| Heard::Status(ID, ACCOUNT, name, value);
        assert_eq!(
            *own.heard(),
            [
                Heard::Store(name.try_into().unwrap(), 300),
                status("Send", 1),
                status("Accepted", 301),
                status("Later", 600),
                status("Send", u64::MAX),
                status("NotYet", 5),
                status("Delivered", 0),
                status("Undelivered", 0),
                status("KeyExpired", 0),
                status("Lost", 0),
                status("Refused", 0),
                status("Refused", 0),
                Heard::Store([0xf0; 16], 299),
            ]
        );
        assert!(!link.is_finished());
    });
}

/// A status before any store is passed on as it comes.
#[test]
fn a_false_from_heard_ends_the_link_and_nothing_behind_it_is_heard() {
    let cases = [
        vec![store(1, 1), store(2, 2)],
        vec![status(OutCode::Lost), status(OutCode::Delivered)],
    ];
    for frames in cases {
        paused(async {
            let (_vault, own, mut edge, link) = link();
            *own.room.lock().unwrap() = Some(1);
            edge.say(&[frames.concat(), store(3, 3)].concat()).await;
            assert_eq!(end(link).await, End::TooManyStores);
            assert_eq!(own.heard().len(), 2);
        });
    }
}

#[test]
fn a_status_between_two_pieces_of_a_deliver_leaves_the_record_whole() {
    paused(async {
        let (vault, own, mut edge, _link) = link();
        let frames = record(1, [3, 4, 200_000, 2]);
        edge.say(&frames[..2].concat()).await;
        edge.say(&status(OutCode::Delivered)).await;
        edge.say(&store(1, 1)).await;
        edge.say(&frames[2..].concat()).await;
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(vault.take.stored(), [1]);
        assert_eq!(own.heard().len(), 2);
    });
}

/// As the port's frames, they are passed on also while a migration runs.
#[test]
fn during_a_migration_they_are_heard_too() {
    paused(async {
        let (vault, own, mut edge, _link) = link();
        vault.migration.send_replace(true);
        edge.say(&store(1, 1)).await;
        edge.only_pong().await;
        assert_eq!(*own.heard(), [Heard::Store([1; 16], 1)]);
    });
}

#[test]
fn a_frame_that_cannot_be_written_writes_no_byte_and_leaves_the_link() {
    for give in [
        Give::Piece(Vec::new()),
        Give::Piece(vec![0; 65_537]),
        Give::Submit(0, 1),
        Give::Submit(75_497_473, 1),
        Give::Submit(1, 0),
    ] {
        paused(async {
            let (vault, own, mut edge, link) = link();
            own.says(give);
            until(|| vault.notices().len() > 2).await;
            edge.only_pong().await;
            assert!(vault.notices().iter().all(|n| *n == Notice::OwnUnsendable));
            assert_eq!(*own.written.lock().unwrap(), 0);
            assert!(!link.is_finished());
        });
    }
}

/// The one limit of 5 s holds for a piece too (ruled by the CTO, 2026-12-31).
#[test]
fn a_piece_that_is_not_taken_in_5_s_ends_the_link() {
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let own = Arc::new(Sender::default());
        own.says(Give::Piece(vec![0xcc; 65_536]));
        let (_edge, stream) = duplex(8);
        let port = Arc::clone(&vault.port);
        let notice = |_| {};
        let migration = vault.migration.subscribe();
        let link = serve(
            stream,
            &vault.work,
            &vault.take,
            &*port,
            &*own,
            &notice,
            migration,
            REAL,
        );
        assert_eq!(link.await, End::OwnLate);
        assert_eq!(*own.written.lock().unwrap(), 0);
    });
}

/// The new types have no `Debug`, so only the end of a link and its notices can show anything.
#[test]
fn inv_7_the_end_of_a_link_and_its_notices_show_no_id() {
    paused(async {
        let (vault, own, mut edge, link) = link();
        *own.room.lock().unwrap() = Some(0);
        edge.say(&status(OutCode::Send(9))).await;
        let ended = end(link).await;
        assert_eq!(format!("{ended:?}"), "TooManyStores");
        assert_eq!(vault.notices(), []);
        assert!(timeout(seconds(1), edge.hear_or_end()).await.is_ok());
    });
}

/// The `Ack` is in hand and the edge takes none of it. A link that answered what came whole first would wait for the
/// silent time.
#[test]
fn a_refused_store_ends_the_link_at_once_with_an_ack_that_is_not_taken() {
    paused(async {
        let (vault, own, mut edge, link) = link_over(8);
        edge.say(&record(1, [3, 4, 5, 2]).concat()).await;
        until(|| !vault.take.stored().is_empty()).await;
        vault.idle().await;
        sleep(seconds(1)).await;
        *own.room.lock().unwrap() = Some(0);
        let said = Instant::now();
        edge.say(&store(1, 1)).await;
        assert_eq!(link.await.unwrap(), End::TooManyStores);
        assert_eq!(said.elapsed(), Duration::ZERO);
    });
}

/// The frame and the length of its bytes, for each of the four that card T25c1 added.
#[cfg(test)]
fn added() -> [(Give, usize); 4] {
    [
        (Give::Submit(70_000, 1), 4 + 0x45),
        (Give::Piece(vec![0xcc; 65_536]), 4 + 0x1_0004),
        (Give::Stop, 4 + 1),
        (Give::Done, 4 + 0x21),
    ]
}

/// The one limit of 5 s holds for every frame (ruled by the CTO, 2026-12-31): the edge takes the last byte 4.9 s or
/// 5.1 s after the question, or nothing at all.
#[test]
fn each_added_frame_has_5_s_from_its_question() {
    for (give, len) in added() {
        for (after, in_time) in [(4_900, true), (5_100, false)] {
            paused(async {
                let (_vault, own, mut edge, link) = link_over(len - 1);
                own.says(give.clone());
                sleep(Duration::from_millis(after)).await;
                assert_eq!(link.is_finished(), !in_time, "{len} bytes, {after} ms");
                if in_time {
                    read(&mut edge, len).await;
                    until(|| *own.written.lock().unwrap() == 1).await;
                } else {
                    assert_eq!(end(link).await, End::OwnLate);
                    assert_eq!(*own.written.lock().unwrap(), 0);
                }
            });
        }
        paused(async {
            let (_vault, own, _edge, link) = link_over(len - 1);
            own.says(give.clone());
            let asked = Instant::now();
            assert_eq!(link.await.unwrap(), End::OwnLate);
            assert_eq!(asked.elapsed().as_secs(), 5, "{len} bytes");
            assert_eq!(*own.written.lock().unwrap(), 0);
        });
    }
}

/// `DEBUG` of a `Probe<T>` is the inherent constant if `T` has `Debug`, and else that of [`NoDebug`].
struct Probe<T>(PhantomData<T>);

trait NoDebug {
    const DEBUG: bool = false;
}

impl<T> NoDebug for Probe<T> {}

#[cfg(test)]
impl<T: Debug> Probe<T> {
    const DEBUG: bool = true;
}

/// They hold ids, a size and bytes of a member. `End` is the control: the probe sees a `Debug`.
#[test]
fn inv_7_no_type_of_outgoing_mail_has_debug() {
    let debug = [
        Probe::<OwnFrame>::DEBUG,
        Probe::<OutSaid>::DEBUG,
        Probe::<OutSaidCode>::DEBUG,
        Probe::<End>::DEBUG,
    ];
    assert_eq!(debug, [false, false, false, true]);
}

#[test]
fn during_a_migration_a_status_is_heard_too() {
    paused(async {
        let (vault, own, mut edge, _link) = link();
        vault.migration.send_replace(true);
        edge.say(&status(OutCode::Accepted(7))).await;
        edge.only_pong().await;
        assert_eq!(*own.heard(), [Heard::Status(ID, ACCOUNT, "Accepted", 7)]);
    });
}
