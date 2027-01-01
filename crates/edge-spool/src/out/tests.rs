//! Card T15i: the real link and the real pipe, between a fake vault and a fake `edge-out`, on tokio's paused clock.
//! Only accept, the UID and the directory need a real socket.

use std::fs::{self, Permissions};
use std::future::Future;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use inkfold_evp::{
    EdgeToVault, FRAME, FrameError, OutCode, OutDone, OutStatus, OutStore, Submit, SubmitPiece,
    Uuid, VaultToEdge,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex, join};
use tokio::net::UnixStream;
use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, timeout};

use super::*;
use crate::link::tests::fakes::{
    Body, FakePort, Reading, SMALL, TICK, Vault, ack, bytes, link, paused, pong, seconds, soon,
};
use crate::link::{End, Link, Times};
use crate::socket;

const ID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const ACCOUNT: Uuid = Uuid([0xaa; 16]);
const PIECE: usize = 65_536;
const ROOMY: usize = 1 << 17;

/// No `Ping`; a frame of the vault has 20 s, and the link may be silent for 120 s.
const TIMES: Times = Times {
    frame: Duration::from_secs(20),
    ping_every: Duration::MAX,
    silent: Duration::from_secs(120),
};

fn to_vault(frame: &EdgeToVault<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    frame.write(&mut out).unwrap();
    out
}

fn store() -> Vec<u8> {
    to_vault(&EdgeToVault::OutStore(OutStore {
        store: [0xe0; 16],
        accepted: 300,
    }))
}

fn status(code: OutCode) -> Vec<u8> {
    status_of(ID, code)
}

fn status_of(submission_id: [u8; 16], code: OutCode) -> Vec<u8> {
    to_vault(&EdgeToVault::OutStatus(OutStatus {
        submission_id,
        account: ACCOUNT,
        code,
    }))
}

fn submit(size: u32) -> Vec<u8> {
    bytes(VaultToEdge::Submit(Submit {
        submission_id: ID,
        account: ACCOUNT,
        key_id: [3; 32],
        size,
        ask: 9,
    }))
}

fn piece(length: usize) -> Vec<u8> {
    bytes(VaultToEdge::SubmitPiece(SubmitPiece {
        bytes: &vec![7; length],
    }))
}

fn done(number: u8) -> Vec<u8> {
    bytes(VaultToEdge::OutDone(OutDone {
        submission_id: [number; 16],
        account: ACCOUNT,
    }))
}

/// A link with these records, up.
async fn up(times: Times, records: &[u8], pipe: usize) -> Vault {
    let port = Arc::new(FakePort::default());
    port.add(records.iter().copied());
    let vault = Vault::connect(Link::new(64, 7, times), &port, pipe);
    sleep(TICK).await;
    vault
}

/// The other end of the one connection of `edge-out`.
struct Caller {
    stream: DuplexStream,
    served: JoinHandle<Why>,
}

impl Caller {
    fn connect(pipe: &Pipe, room: usize) -> Self {
        let (stream, far) = duplex(room);
        let claim = pipe.claim().expect("no place");
        let served = tokio::spawn(claim.converse(far, FRAME));
        Self { stream, served }
    }

    async fn say(&mut self, bytes: &[u8]) {
        soon(self.stream.write_all(bytes)).await.unwrap();
    }

    /// Says its `OutStore`, and the vault reads it.
    async fn said(pipe: &Pipe, vault: &mut Vault, room: usize) -> Self {
        let mut caller = Self::connect(pipe, room);
        caller.say(&store()).await;
        hears(&mut vault.from_edge, &store()).await;
        caller
    }

    async fn why(self) -> Why {
        soon(self.served).await.unwrap()
    }

    fn stands(&self) -> bool {
        !self.served.is_finished()
    }
}

/// The next bytes are these.
async fn hears(input: &mut (impl AsyncReadExt + Unpin), expected: &[u8]) {
    let mut heard = vec![0; expected.len()];
    soon(input.read_exact(&mut heard)).await.unwrap();
    assert!(heard == expected, "{:02x?}", &heard[..heard.len().min(64)]);
}

async fn nothing_comes(input: &mut (impl AsyncReadExt + Unpin)) {
    let read = timeout(seconds(5), input.read_u8()).await;
    assert!(!matches!(read, Ok(Ok(_))), "a byte came");
}

async fn ends_with(vault: Vault, end: End) {
    assert_eq!(vault.close().await.1.why, end);
}

/// The head of a frame as section 3 writes it: `len`, the type, and for most the id and the account.
fn example(head: [u8; 5], tail: &[u8]) -> Vec<u8> {
    let account: [u8; 16] = std::array::from_fn(|at| 0xa0 + u8::try_from(at).unwrap());
    [&head[..], &ID, &account, tail].concat()
}

#[test]
fn the_bytes_on_the_socket_are_the_bytes_on_the_link() {
    let key: Vec<u8> = (0x40..0x60).collect();
    let store = [
        &[0, 0, 0, 0x13, 0x09][..],
        &std::array::from_fn::<u8, 16, _>(|at| 0xe0 + u8::try_from(at).unwrap()),
        &[0xac, 2],
    ]
    .concat();
    // With SCR-126's `ask` and the value of `Send`.
    let submit = example(
        [0, 0, 0, 0x45, 0x87],
        &[&key[..], &[0xf0, 0xa2, 4, 1]].concat(),
    );
    let send = example([0, 0, 0, 0x23, 0x03], &[1, 1]);
    let first = [&[0, 1, 0, 4, 0x89, 0x80, 0x80, 4][..], &vec![0x5a; PIECE]].concat();
    let second = [
        &[0, 0, 0x11, 0x73, 0x89, 0xf0, 0x22][..],
        &vec![0x5b; 4_464],
    ]
    .concat();
    let accepted = example([0, 0, 0, 0x24, 0x03], &[4, 0xad, 2]);
    let delivered = example([0, 0, 0, 0x23, 0x03], &[5, 0]);
    let out_done = example([0, 0, 0, 0x21, 0x8b], &[]);
    let stop = [0, 0, 0, 1, 0x8a];
    let later = example([0, 0, 0, 0x24, 0x03], &[2, 0xd8, 4]);
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::connect(&pipe, ROOMY);
        caller.say(&store).await;
        hears(&mut vault.from_edge, &store).await;
        vault.say(&submit).await;
        hears(&mut caller.stream, &submit).await;
        caller.say(&send).await;
        hears(&mut vault.from_edge, &send).await;
        for frame in [&first, &second] {
            vault.say(frame).await;
            hears(&mut caller.stream, frame).await;
        }
        for frame in [&accepted, &delivered, &later] {
            caller.say(frame).await;
            hears(&mut vault.from_edge, frame).await;
        }
        vault.say(&out_done).await;
        hears(&mut caller.stream, &out_done).await;
        vault.say(&submit).await;
        vault.say(&stop).await;
        hears(&mut caller.stream, &[&submit[..], &stop].concat()).await;
        ends_with(vault, End::Closed).await;
    });
}

/// SCR-126, test 8.
#[test]
fn frames_pass_in_the_order_in_which_they_came() {
    paused(async {
        let mut vault = up(TIMES, &[1, 2], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        vault.records(2).await;
        let mut caller = Caller::said(&pipe, &mut vault, 10).await;
        let frames = [
            submit(65_537),
            piece(PIECE),
            piece(1),
            done(1),
            submit(1),
            piece(1),
        ];
        let mut stream = Vec::new();
        for (at, frame) in frames.iter().enumerate() {
            stream.extend_from_slice(frame);
            if at == 0 || at == 3 {
                stream.extend_from_slice(&ack(u8::from(at == 3) + 1));
            }
        }
        let expected = frames.concat();
        let reading = async { hears(&mut caller.stream, &expected).await };
        tokio::join!(reading, async {
            vault.say(&stream).await;
        });
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1, 2]);
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_caller_that_takes_nothing_loses_its_socket_after_60_s_and_the_link_lives() {
    paused(async {
        let mut vault = up(TIMES, &[1], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        vault.record().await;
        let caller = Caller::said(&pipe, &mut vault, 39).await;
        // Behind the held frame: a piece, an answer, and the start of a frame that stays unfinished for the pause.
        let pong = pong();
        vault
            .say(&[submit(1), piece(1), ack(1), pong[..3].to_vec()].concat())
            .await;
        sleep(Duration::from_millis(59_999)).await;
        assert!(caller.stands());
        assert_eq!(vault.port.delivered(), [] as [u8; 0]);
        sleep(TICK).await;
        assert_eq!(caller.why().await, Why::TookNothing);
        assert_eq!(vault.port.delivered(), [1]);
        vault.say(&pong[3..]).await;
        sleep(TICK).await;
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_caller_that_takes_one_byte_every_59_s_loses_its_socket_60_s_after_the_hand_over() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, 39).await;
        // Room for one more byte only as one is taken.
        vault.say(&submit(1)).await;
        sleep(seconds(59)).await;
        caller.stream.read_u8().await.unwrap();
        sleep(Duration::from_millis(999)).await;
        assert!(caller.stands());
        sleep(TICK).await;
        assert!(!caller.stands(), "the wait started again");
        assert_eq!(caller.why().await, Why::TookNothing);
    });
}

#[test]
fn three_held_frames_of_one_read_do_not_end_the_link() {
    paused(async {
        let mut vault = up(TIMES, &[1], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        vault.record().await;
        let mut caller = Caller::said(&pipe, &mut vault, 10).await;
        vault
            .say(&[done(1), done(2), done(3), ack(1)].concat())
            .await;
        for number in 1..=3 {
            sleep(seconds(59)).await;
            assert!(vault.port.delivered().is_empty(), "before {number}");
            hears(&mut caller.stream, &done(number)).await;
        }
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1]);
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn the_link_reads_nothing_while_a_frame_is_held() {
    paused(async {
        let mut vault = up(TIMES, &[1], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        vault.record().await;
        let mut caller = Caller::said(&pipe, &mut vault, 10).await;
        vault.say(&done(1)).await;
        sleep(TICK).await;
        // Said once the frame is held, so that only an open read arm would take them.
        vault.say(&ack(1)).await;
        vault.say(&done(2)).await;
        sleep(seconds(30)).await;
        assert_eq!(vault.port.delivered(), [] as [u8; 0]);
        assert_eq!(vault.port.outgoing(), [done(1)]);
        hears(&mut caller.stream, &done(1)).await;
        hears(&mut caller.stream, &done(2)).await;
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1]);
        ends_with(vault, End::Closed).await;
    });
}

/// A frame that starts behind a held one has its time from the end of the pause.
#[test]
fn the_time_of_a_frame_behind_a_held_one_does_not_run_while_the_link_waits() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, 10).await;
        let pong = pong();
        vault.say(&[done(1), pong[..3].to_vec()].concat()).await;
        // Longer than the 20 s of a frame.
        sleep(seconds(30)).await;
        hears(&mut caller.stream, &done(1)).await;
        sleep(TICK).await;
        vault.say(&pong[3..]).await;
        sleep(TICK).await;
        ends_with(vault, End::Closed).await;
    });
}

/// The frame of `edge-out` keeps its place until the link has flushed it, so the next one stays unread.
#[test]
fn a_second_frame_is_not_read_before_the_first_is_written_to_the_link() {
    paused(async {
        // The link can write 4 bytes and no more until the vault reads.
        let mut vault = up(TIMES, &[], 4).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::connect(&pipe, 1);
        caller.say(&store()).await;
        let next = status(OutCode::Delivered);
        {
            let mut second = std::pin::pin!(caller.say(&next));
            assert!(timeout(seconds(5), &mut second).await.is_err());
            hears(&mut vault.from_edge, &store()).await;
            second.await;
        }
        hears(&mut vault.from_edge, &next).await;
    });
}

#[test]
fn incoming_records_keep_moving_beside_a_large_body() {
    paused(async {
        let mut vault = up(TIMES, &[], PIECE).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, PIECE).await;
        let frame = piece(PIECE);
        let total = submit(inkfold_evp::LARGEST_SUBMISSION).len() + 1_152 * frame.len();
        let reader = tokio::spawn(async move {
            let mut left = total;
            let mut buffer = vec![0; PIECE];
            while left > 0 {
                let most = left.min(PIECE);
                left -= caller.stream.read(&mut buffer[..most]).await.unwrap();
            }
            caller
        });
        vault.say(&submit(inkfold_evp::LARGEST_SUBMISSION)).await;
        for at in 0..1_152 {
            vault.say(&frame).await;
            if at % 128 == 0 {
                vault.port.add([u8::try_from(at / 128).unwrap()]);
                let record = vault.record().await;
                vault.ack(record).await;
            }
        }
        let caller = soon(reader).await.unwrap();
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), (0..9).collect::<Vec<u8>>());
        assert!(caller.stands());
    });
}

#[test]
fn edge_out_starts_again_inside_a_body() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        vault
            .say(&[submit(3 * 65_536), piece(PIECE)].concat())
            .await;
        hears(&mut caller.stream, &submit(3 * 65_536)).await;
        hears(&mut caller.stream, &piece(PIECE)).await;
        let Caller { stream, served } = caller;
        drop(stream);
        assert_eq!(soon(served).await.unwrap(), Why::Closed);
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        vault.say(&[piece(PIECE), piece(PIECE)].concat()).await;
        vault.say(&[submit(1), piece(1)].concat()).await;
        hears(&mut caller.stream, &[submit(1), piece(1)].concat()).await;
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_new_link_closes_the_connection() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        let caller = Caller::connect(&pipe, ROOMY);
        sleep(TICK).await;
        pipe.link(true);
        assert_eq!(caller.why().await, Why::NewLink);
    });
}

#[test]
fn the_end_of_a_link_closes_the_connection() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        ends_with(vault, End::Closed).await;
        assert_eq!(caller.why().await, Why::LinkEnded);
    });
}

#[test]
fn without_a_link_nobody_is_let_in() {
    paused(async {
        let pipe = Pipe::default();
        assert!(pipe.claim().is_none());
        pipe.link(true);
        assert!(pipe.claim().is_some());
        pipe.link(false);
        assert!(pipe.claim().is_none());
    });
}

/// A link that is dropped, not ended, is down too.
#[test]
fn a_dropped_link_is_down() {
    paused(async {
        let port = FakePort::default();
        let (ours, _theirs) = duplex(8);
        let mut link = link();
        let served = link.serve_unheard(ours, &port);
        assert!(timeout(seconds(1), served).await.is_err());
        assert!(port.pipe.claim().is_none());
    });
}

#[test]
fn a_held_frame_is_not_sent_on_the_next_connection() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        // Nothing takes the frames for the vault, and the caller reads nothing.
        let mut old = Caller::connect(&pipe, 10);
        old.say(&store()).await;
        sleep(TICK).await;
        pipe.frame(&VaultToEdge::OutDone(OutDone {
            submission_id: ID,
            account: ACCOUNT,
        }))
        .unwrap();
        sleep(TICK).await;
        pipe.link(false);
        pipe.link(true);
        assert!(
            timeout(seconds(5), pipe.next()).await.is_err(),
            "for the vault"
        );
        timeout(TICK, pipe.room()).await.expect("for edge-out");
        let mut new = Caller::connect(&pipe, ROOMY);
        nothing_comes(&mut new.stream).await;
    });
}

#[test]
fn an_out_store_is_never_repeated() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        let mut caller = Caller::connect(&pipe, ROOMY);
        caller.say(&store()).await;
        assert_eq!(soon(pipe.next()).await.bytes(), store());
        for up in [true, false, true] {
            pipe.link(up);
            assert!(timeout(seconds(5), pipe.next()).await.is_err());
        }
    });
}

/// SCR-005, test 17.
#[test]
fn pieces_without_an_open_body_are_dropped_and_the_next_submit_works() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        let stop = bytes(VaultToEdge::SubmitStop);
        vault
            .say(&[piece(3), stop.clone(), submit(2), stop.clone(), piece(9)].concat())
            .await;
        vault
            .say(&[submit(1), piece(1), piece(1), stop].concat())
            .await;
        let passed = [
            submit(2),
            bytes(VaultToEdge::SubmitStop),
            submit(1),
            piece(1),
        ]
        .concat();
        hears(&mut caller.stream, &passed).await;
        nothing_comes(&mut caller.stream).await;
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_piece_of_the_wrong_length_ends_the_link() {
    for (size, pieces) in [
        (70_000, &[PIECE - 1][..]),
        (70_000, &[PIECE, 4_463]),
        (70_000, &[PIECE, 4_465]),
        (1, &[2]),
    ] {
        paused(async {
            let mut vault = up(TIMES, &[], ROOMY).await;
            let pipe = vault.port.pipe.clone();
            let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
            vault.say(&submit(size)).await;
            hears(&mut caller.stream, &submit(size)).await;
            let (last, before) = pieces.split_last().unwrap();
            for length in before {
                vault.say(&piece(*length)).await;
                hears(&mut caller.stream, &piece(*length)).await;
            }
            vault.say(&piece(*last)).await;
            let ended = vault.ended().await.1;
            assert_eq!(ended.why, End::Refused(FrameError::Length), "{pieces:?}");
            assert_eq!(caller.why().await, Why::LinkEnded);
        });
    }
}

#[test]
fn without_a_caller_each_submit_gets_later_60_with_its_account_and_id_and_no_ask() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        for number in [1, 2] {
            let account = Uuid([number + 10; 16]);
            vault
                .say(&bytes(VaultToEdge::Submit(Submit {
                    submission_id: [number; 16],
                    account,
                    key_id: [3; 32],
                    size: 1,
                    ask: 77,
                })))
                .await;
            let later = [
                &[0, 0, 0, 0x23, 0x03][..],
                &[number; 16],
                &account.0,
                &[2, 60],
            ]
            .concat();
            hears(&mut vault.from_edge, &later).await;
            vault.say(&[piece(1), done(1)].concat()).await;
        }
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_later_for_which_there_is_no_place_is_not_said() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        let submit = |submission_id| {
            VaultToEdge::Submit(Submit {
                submission_id,
                account: ACCOUNT,
                key_id: [3; 32],
                size: 1,
                ask: 9,
            })
        };
        pipe.frame(&submit(ID)).unwrap();
        pipe.frame(&submit([2; 16])).unwrap();
        let writing = soon(pipe.next()).await;
        assert_eq!(writing.bytes(), status_of(ID, OutCode::Later(60)));
        pipe.frame(&submit([3; 16])).unwrap();
        assert!(timeout(seconds(5), pipe.next()).await.is_err());
        drop(writing);
        assert!(timeout(seconds(5), pipe.next()).await.is_err());
    });
}

#[test]
fn a_submit_before_the_out_store_gets_later() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::connect(&pipe, ROOMY);
        vault.say(&submit(1)).await;
        hears(&mut vault.from_edge, &status(OutCode::Later(60))).await;
        nothing_comes(&mut caller.stream).await;
        assert!(caller.stands());
    });
}

#[test]
fn a_frame_that_belongs_to_the_other_side_closes_the_right_end_only() {
    // The header of the smallest `Deliver`: 103 bytes of body are above one frame of `edge-out`.
    let deliver = vec![0, 0, 0, 103, 0x02];
    for wrong in [deliver, to_vault(&EdgeToVault::Ping), submit(1)] {
        paused(async {
            let mut vault = up(TIMES, &[], ROOMY).await;
            let pipe = vault.port.pipe.clone();
            let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
            caller.say(&wrong).await;
            assert_eq!(caller.why().await, Why::Fault);
            vault.say(&pong()).await;
            ends_with(vault, End::Closed).await;
        });
    }
    // A fault of the vault ends the link; the socket closes because the link ended.
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        vault.say(&status(OutCode::Delivered)).await;
        let ended = vault.ended().await.1;
        assert_eq!(ended.why, End::Refused(FrameError::WrongDirection));
        nothing_comes(&mut caller.stream).await;
        assert_eq!(caller.why().await, Why::LinkEnded);
    });
}

/// A connection that says these bytes, on a link that is up.
fn closed_for(said: &[Vec<u8>]) {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let mut caller = Caller::connect(&vault.port.pipe, ROOMY);
        for (at, bytes) in said.iter().enumerate() {
            caller.say(bytes).await;
            if at == 0 && *bytes == store() {
                hears(&mut vault.from_edge, bytes).await;
            }
        }
        let why = timeout(TICK, caller.served).await.expect("it stands");
        assert_eq!(why.unwrap(), Why::Fault);
        ends_with(vault, End::Closed).await;
    });
}

#[test]
fn a_second_out_store_closes_the_socket() {
    closed_for(&[store(), store()]);
}

#[test]
fn a_first_frame_that_is_no_out_store_closes_the_socket() {
    closed_for(&[status(OutCode::Delivered)]);
}

#[test]
fn a_broken_frame_closes_the_socket() {
    // A code that no `OutStatus` has.
    let mut broken = status(OutCode::Delivered);
    broken[37] = 9;
    closed_for(&[store(), broken]);
}

#[test]
fn an_out_status_of_48_bytes_passes_whole() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        let accepted = status(OutCode::Accepted(u64::MAX));
        assert_eq!(accepted.len(), 48);
        caller.say(&accepted).await;
        hears(&mut vault.from_edge, &accepted).await;
        assert!(caller.stands());
    });
}

#[test]
fn an_old_claim_and_writer_cannot_release_the_new_place() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        let old = pipe.claim().unwrap();
        let old_frame = {
            let old_store = store();
            let old_write = old.say(&old_store);
            tokio::pin!(old_write);
            assert!(timeout(TICK, &mut old_write).await.is_err());
            soon(pipe.next()).await
        };

        pipe.link(true);
        let new = pipe.claim().unwrap();
        let new_store = store();
        let new_write = new.say(&new_store);
        tokio::pin!(new_write);
        assert!(timeout(TICK, &mut new_write).await.is_err());
        let new_frame = soon(pipe.next()).await;
        drop(old_frame);
        assert!(timeout(TICK, &mut new_write).await.is_err());
        drop(old);
        assert!(pipe.claim().is_none());
        assert!(timeout(TICK, &mut new_write).await.is_err());
        drop(new_frame);
        assert_eq!(soon(new_write).await, Ok(()));
    });
}

#[test]
fn simultaneous_socket_and_link_closure_is_reported_as_link_ended() {
    paused(async {
        let pipe = Pipe::default();
        pipe.link(true);
        let (near, far) = duplex(48);
        let claim = pipe.claim().unwrap();
        drop(near);
        pipe.link(false);
        assert_eq!(soon(claim.converse(far, FRAME)).await, Why::LinkEnded);
    });
}

/// Only the header is said: a `SubmissionKey`, whose type allows the length, and 49 bytes in all.
#[test]
fn a_frame_of_49_bytes_closes_the_socket_before_its_body_is_read() {
    closed_for(&[vec![0, 0, 0, 45, 0x04]]);
}

#[test]
fn a_frame_of_edge_out_has_60_s_from_its_first_byte() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::connect(&pipe, ROOMY);
        // Silent between two frames for as long as it likes.
        sleep(seconds(100)).await;
        vault.say(&pong()).await;
        caller.say(&store()[..1]).await;
        sleep(Duration::from_millis(59_999)).await;
        assert!(caller.stands());
        sleep(TICK).await;
        assert_eq!(caller.why().await, Why::Fault);
    });
}

#[test]
fn a_status_goes_out_between_two_records_and_before_the_next() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let slow = Body {
            takes: seconds(5),
            ..SMALL
        };
        port.body(1, slow);
        port.add([1, 2]);
        let mut vault = Vault::connect(link(), &port, ROOMY);
        let (_, size) = vault.beginning().await;
        let mut caller = Caller::connect(&port.pipe, ROOMY);
        caller.say(&store()).await;
        let mut rest = vec![0; size - 1];
        soon(vault.from_edge.read_exact(&mut rest)).await.unwrap();
        hears(&mut vault.from_edge, &store()).await;
        assert_eq!(vault.record().await, 2);
    });
}

#[test]
fn a_ping_goes_first() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let slow = Body {
            takes: seconds(15),
            ..SMALL
        };
        port.body(1, slow);
        port.add([1]);
        let times = Times {
            ping_every: seconds(10),
            ..TIMES
        };
        let mut vault = Vault::connect(Link::new(64, 7, times), &port, ROOMY);
        let (_, size) = vault.beginning().await;
        let mut caller = Caller::connect(&port.pipe, ROOMY);
        caller.say(&store()).await;
        let mut rest = vec![0; size - 1];
        soon(vault.from_edge.read_exact(&mut rest)).await.unwrap();
        vault.ping().await;
        hears(&mut vault.from_edge, &store()).await;
    });
}

/// Each flush waits for a byte on another pipe after its bytes reached the vault.
struct FlushGate {
    output: DuplexStream,
    gate: DuplexStream,
}

impl AsyncWrite for FlushGate {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().output).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut permit = [0];
        let mut bytes = ReadBuf::new(&mut permit);
        Pin::new(&mut self.get_mut().gate).poll_read(cx, &mut bytes)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().output).poll_shutdown(cx)
    }
}

#[test]
fn a_due_ping_then_the_waiting_pipe_frame_go_before_a_ready_record() {
    paused(async {
        let port = Arc::new(FakePort::default());
        port.reading(
            1,
            Reading {
                takes: seconds(8),
                ..Reading::default()
            },
        );
        port.add([1]);
        let times = Times {
            ping_every: seconds(5),
            ..TIMES
        };
        let (mut permit, gate) = duplex(8);
        let mut vault =
            Vault::connect_over(Link::new(64, 7, times), &port, ROOMY, |input, output| {
                join(input, FlushGate { output, gate })
            });
        // Block the first Ping in flush while the record finishes reading and a pipe frame arrives.
        vault.ping().await;
        let mut caller = Caller::connect(&port.pipe, ROOMY);
        caller.say(&store()).await;
        sleep(seconds(6)).await;
        assert_eq!(port.held(), 1, "the record was not ready");
        assert!(matches!(port.pipe.state().to_vault, Place::Held(..)));
        permit.write_all(&[1]).await.unwrap();
        vault.ping().await;
        permit.write_all(&[1]).await.unwrap();
        hears(&mut vault.from_edge, &store()).await;
        permit.write_all(&[1]).await.unwrap();
        assert_eq!(vault.record().await, 1);
    });
}

#[test]
fn the_pipe_place_stays_taken_until_flush_completes() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let (mut permit, gate) = duplex(8);
        let mut vault = Vault::connect_over(link(), &port, ROOMY, |input, output| {
            join(input, FlushGate { output, gate })
        });
        sleep(TICK).await;
        let mut caller = Caller::said(&port.pipe, &mut vault, ROOMY).await;
        assert!(matches!(port.pipe.state().to_vault, Place::Taken(_)));
        let delivered = status(OutCode::Delivered);
        caller.say(&delivered).await;
        sleep(TICK).await;
        assert!(matches!(port.pipe.state().to_vault, Place::Taken(_)));
        permit.write_all(&[1]).await.unwrap();
        hears(&mut vault.from_edge, &delivered).await;
    });
}

/// A status that the connection takes does not keep alive a link whose vault says nothing.
#[test]
fn a_status_is_no_progress_of_a_record() {
    paused(async {
        let mut vault = up(TIMES, &[], ROOMY).await;
        let pipe = vault.port.pipe.clone();
        let mut caller = Caller::said(&pipe, &mut vault, ROOMY).await;
        sleep(seconds(100)).await;
        caller.say(&status(OutCode::Delivered)).await;
        hears(&mut vault.from_edge, &status(OutCode::Delivered)).await;
        let ended = timeout(seconds(21), vault.ended()).await.expect("still up");
        assert_eq!(ended.1.why, End::Silent);
    });
}

/// A number for each `OutDone`, in the order in which the vault sends them.
fn number(frame: &[u8]) -> u8 {
    frame[5]
}

/// Every script of five events, without I/O: the pipe holds at most one frame each way, and `edge-out` gets
/// what the vault sent in its order, never twice and never one from before a close.
#[test]
fn every_short_script_keeps_one_frame_each_way_and_the_order() {
    const EVENTS: u32 = 7;
    for script in 0..EVENTS.pow(5) {
        let pipe = Pipe::default();
        let (mut sent, mut got, mut dropped_to) = (0_u8, 0_u8, 0_u8);
        let mut claim = None;
        for step in 0..5 {
            match script / EVENTS.pow(step) % EVENTS {
                0 => pipe.link(true),
                1 => pipe.link(false),
                2 => claim = claim.or_else(|| pipe.claim()),
                // `edge-out` says its `OutStore`, if it has not.
                3 => {
                    if pipe.state().caller.is_some() {
                        pipe.state().turn.said = true;
                    }
                }
                // The link hands a frame on only when the pipe has room.
                4 => {
                    if matches!(pipe.state().to_caller, Place::Empty) {
                        sent += 1;
                        let frame = OutDone {
                            submission_id: [sent; 16],
                            account: ACCOUNT,
                        };
                        pipe.frame(&VaultToEdge::OutDone(frame)).unwrap();
                    }
                }
                5 => {
                    let taken = pipe.state().take(|state| &mut state.to_caller);
                    if let Some((frame, _, place)) = taken {
                        assert!(number(&frame) > got.max(dropped_to), "script {script}");
                        got = number(&frame);
                        pipe.state().written(|state| &mut state.to_caller, place);
                    }
                }
                _ => claim = None,
            }
            if pipe.state().caller.is_none() {
                claim = None;
                dropped_to = sent;
                assert!(matches!(pipe.state().to_caller, Place::Empty), "{script}");
            }
        }
        drop(claim);
    }
}

// Over a real socket.

/// A directory of the mode that `bind` asks for, with the UID and GID of its owner.
fn directory(name: &str) -> (PathBuf, u32, u32) {
    let path = std::env::temp_dir().join(format!("t15i-{}-{name}", std::process::id()));
    fs::remove_dir_all(&path).ok();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o710)).unwrap();
    let made = fs::metadata(&path).unwrap();
    (path, made.uid(), made.gid())
}

fn on_a_socket<F: Future>(name: &str, uid_off: u32, work: impl FnOnce(Pipe, PathBuf) -> F) {
    let (path, uid, gid) = directory(name);
    let listener = socket::bind(&path, uid, gid).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_all().build().unwrap();
    runtime.block_on(async {
        let listener = UnixListener::from_std(listener).unwrap();
        let pipe = Pipe::default();
        tokio::spawn(serve(listener, pipe.clone(), uid + uid_off, FRAME));
        work(pipe, path.join("socket")).await;
    });
    fs::remove_dir_all(path).unwrap();
}

/// The end of the stream, without a byte before it.
async fn closed(stream: &mut UnixStream) {
    let read = timeout(seconds(10), stream.read_u8()).await;
    assert!(read.expect("it stands").is_err(), "a byte came");
}

async fn let_in(path: &PathBuf, pipe: &Pipe) -> UnixStream {
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream.write_all(&store()).await.unwrap();
    let frame = timeout(seconds(10), pipe.next()).await.expect("not served");
    assert_eq!(frame.bytes(), store());
    stream
}

#[test]
fn a_caller_is_served_only_while_a_link_is_up() {
    on_a_socket("link", 0, |pipe, path| async move {
        closed(&mut UnixStream::connect(&path).await.unwrap()).await;
        pipe.link(true);
        let mut stream = let_in(&path, &pipe).await;
        pipe.link(false);
        closed(&mut stream).await;
    });
}

#[test]
fn a_second_caller_is_closed_and_the_first_stays() {
    on_a_socket("second", 0, |pipe, path| async move {
        pipe.link(true);
        let mut first = let_in(&path, &pipe).await;
        closed(&mut UnixStream::connect(&path).await.unwrap()).await;
        first.write_all(&status(OutCode::Delivered)).await.unwrap();
        let frame = timeout(seconds(10), pipe.next()).await.expect("not served");
        assert_eq!(frame.bytes(), status(OutCode::Delivered));
        // Once it is gone another one is let in.
        drop(first);
        drop(frame);
        while pipe.state().caller.is_some() {
            sleep(TICK).await;
        }
        let_in(&path, &pipe).await;
    });
}

/// The peer is this user, and another one is asked for. It says nothing, so a check behind the first read
/// would leave it open.
#[test]
fn another_uid_gets_no_byte() {
    on_a_socket("uid", 1, |pipe, path| async move {
        pipe.link(true);
        closed(&mut UnixStream::connect(&path).await.unwrap()).await;
        assert!(pipe.state().caller.is_none());
    });
}

/// The same check as for the first socket: SCR-059, tests 1 to 5, are those of `socket`.
#[test]
fn the_directory_is_checked_as_the_first_one_is() {
    let (path, uid, gid) = directory("directory");
    for mode in [0o700, 0o750, 0o711, 0o2710] {
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        assert!(socket::bind(&path, uid, gid).is_err(), "{mode:o}");
    }
    fs::set_permissions(&path, Permissions::from_mode(0o710)).unwrap();
    assert!(socket::bind(&path, uid + 1, gid).is_err());
    assert!(socket::bind(&path, uid, gid + 1).is_err());
    assert!(socket::bind(&path.join("missing"), uid, gid).is_err());
    socket::bind(&path, uid, gid).unwrap();
    let made = fs::metadata(path.join("socket")).unwrap();
    assert_eq!(made.mode() & 0o7777, 0o666);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn connection_events_log_once_per_second_and_count_the_rest() {
    const CHILD: &str = "T15I_LOG_CHILD";
    if std::env::var_os(CHILD).is_some() {
        inkfold_obs::log_to_stderr("edge-spool").unwrap();
        let (path, uid, _) = directory("log");
        let listener = std::os::unix::net::UnixListener::bind(path.join("socket")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let at = path.join("socket");
            let pipe = Pipe::default();
            pipe.link(true);
            let refused = tokio::spawn(serve(
                UnixListener::from_std(listener).unwrap(),
                pipe.clone(),
                uid + 1,
                FRAME,
            ));
            for _ in 0..3 {
                closed(&mut UnixStream::connect(&at).await.unwrap()).await;
            }
            advance(seconds(1)).await;
            closed(&mut UnixStream::connect(&at).await.unwrap()).await;
            refused.abort();
            refused.await.unwrap_err();
            fs::remove_file(&at).unwrap();

            let listener = UnixListener::bind(&at).unwrap();
            tokio::spawn(serve(listener, pipe.clone(), uid, FRAME));
            for n in 0..4 {
                if n == 3 {
                    advance(seconds(1)).await;
                }
                let stream = let_in(&at, &pipe).await;
                drop(stream);
                pipe.until(|state| state.caller.is_none().then_some(()))
                    .await;
                // The listener reaps the completed caller before accepting this silent probe.
                pipe.link(false);
                closed(&mut UnixStream::connect(&at).await.unwrap()).await;
                pipe.link(true);
            }
        });
        fs::remove_dir_all(path).unwrap();
        assert!(inkfold_obs::log_written_within(seconds(10)));
        return;
    }
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::connection_events_log_once_per_second_and_count_the_rest");
    let output = Command::new(std::env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}\n{log}");
    let passed = format!("test {test} ... ok");
    assert!(stdout.lines().any(|line| line == passed), "{stdout}");
    // The directory's owner is this user, which need not own the source checkout.
    let (path, uid, _) = directory("log-owner");
    fs::remove_dir_all(path).unwrap();
    let expected = [
        format!("\"refused\" uid=\"{uid}\" reason=\"unknown caller\" left_out=\"0\""),
        format!("\"refused\" uid=\"{uid}\" reason=\"unknown caller\" left_out=\"2\""),
        r#""edge-out is connected" left_out="0""#.into(),
        r#""the connection of edge-out is closed" reason="it closed" left_out="0""#.into(),
        r#""edge-out is connected" left_out="2""#.into(),
        r#""the connection of edge-out is closed" reason="it closed" left_out="2""#.into(),
    ];
    let actual: Vec<_> = log
        .lines()
        .filter_map(|line| line.split_once(" message=").map(|(_, message)| message))
        .collect();
    assert_eq!(actual, expected, "{log}");
}
