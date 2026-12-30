//! What the spool says and when, and what the session makes of it.

use super::*;

const SMALL: [u32; 4] = [3, 4, 5, 2];
/// How often [`SMALL`] is asked for something: each part for its bytes and for its end, then the signature.
const ASKED: usize = 9;

/// A small message to a stand-in that reads all of it, says `answer` and closes.
fn answered(answer: &[u8]) -> HandedOver {
    paused(async {
        let place = Place::new();
        let stand_in = async {
            let mut stream = place.accepted().await;
            read_message(&mut stream).await;
            stream.write_all(answer).await.unwrap();
        };
        let (result, ()) = join!(place.hand_over(1, vec![record(SMALL)]), stand_in);
        assert!(place.is_left_alone(), "a second try");
        result
    })
}

#[test]
fn each_answer_behind_commit() {
    assert_eq!(answered(&STORED), HandedOver::Stored);
    assert_eq!(answered(&refused(1)), HandedOver::NoRoom);
    assert_eq!(answered(&refused(2)), HandedOver::NotStored);
    assert_eq!(answered(&refused(3)), HandedOver::MayBeStored);
    assert_eq!(answered(&refused(4)), HandedOver::NotStored);
}

#[test]
fn a_close_or_a_broken_frame_behind_commit_may_be_stored() {
    for answer in [
        &[][..],
        &STORED[..1],
        &STORED[..4],
        &refused(1)[..5],
        &refused(0),
        &refused(5),
        &refused(255),
        // A length of 0, one that is too large, one in the wrong order, and `Stored` with a byte in it.
        &[0, 0, 0, 0, 0xa1],
        &[0, 0, 0, 3, 0xaf, 1, 1],
        &[1, 0, 0, 0, 0xa1],
        &[0, 0, 0, 2, 0xa1, 0],
        // An unknown type, and a frame of the session's own.
        &[0, 0, 0, 1, 0xa2],
        &COMMIT,
        b"250 OK\r\n",
    ] {
        assert_eq!(answered(answer), HandedOver::MayBeStored, "{answer:?}");
    }
}

#[test]
fn the_result_for_every_answer_and_every_state_of_commit() {
    use HandedOver::{MayBeStored, NoRoom, NotStored, Stored};
    let refusal = |code| Some(SpoolToSession::Refused(code));
    for (said, expected) in [
        (
            Some(SpoolToSession::Stored),
            [NotStored, MayBeStored, Stored],
        ),
        (None, [NotStored, MayBeStored, MayBeStored]),
        (refusal(SpoolRefusal::NoRoom), [NoRoom; 3]),
        (refusal(SpoolRefusal::NameInUse), [NotStored; 3]),
        (refusal(SpoolRefusal::Failed), [MayBeStored; 3]),
        (refusal(SpoolRefusal::BadRecord), [NotStored; 3]),
    ] {
        let states = [Commit::NotSent, Commit::Begun, Commit::Sent];
        assert_eq!(states.map(|commit| result(said, commit)), expected);
    }
}

/// `early` arrives in the last moment before `Commit`, when the runtime cannot have heard of it, and `late` after it.
/// Gives the frames too.
fn said_right_before_commit(early: Vec<u8>, late: &[u8]) -> (HandedOver, String) {
    paused(async {
        let place = Arc::new(Place::new());
        let stream = Arc::new(Mutex::new(None));
        let (spool, slot) = (Arc::clone(&place), Arc::clone(&stream));
        let hook = at(ASKED, move || {
            let mut stream = spool.accept();
            stream.write_all(&early).unwrap();
            *slot.lock().unwrap() = Some(stream);
        });
        let rest = async {
            sleep(Duration::from_secs(1)).await;
            let mut stream = stream.lock().unwrap();
            stream.as_mut().unwrap().write_all(late).ok();
        };
        let records = vec![record(SMALL).with(&hook)];
        let (result, ()) = join!(place.hand_over(1, records), rest);
        let stream = stream.lock().unwrap().take().unwrap();
        (result, left(&stream))
    })
}

#[test]
fn stored_before_commit_is_never_stored_and_commit_does_not_go_out() {
    for cut in 1..=STORED.len() {
        let (early, late) = STORED.split_at(cut);
        let (result, frames) = said_right_before_commit(early.to_vec(), late);
        assert_eq!(result, HandedOver::NotStored, "{cut}");
        assert_eq!(frames, "RPS", "{cut}");
    }
}

#[test]
fn a_refusal_right_before_commit_keeps_its_meaning() {
    for (code, expected) in [
        (1, HandedOver::NoRoom),
        (2, HandedOver::NotStored),
        (3, HandedOver::MayBeStored),
        (4, HandedOver::NotStored),
    ] {
        let answer = refused(code);
        let whole = said_right_before_commit(answer.to_vec(), &[]);
        assert_eq!(whole, (expected, "RPS".to_owned()));
        let (early, late) = answer.split_at(5);
        let halves = said_right_before_commit(early.to_vec(), late);
        assert_eq!(halves, (expected, "RPS".to_owned()));
    }
}

#[test]
fn stored_at_the_very_start_is_not_stored() {
    let result = paused(async {
        let place = Place::new();
        let stand_in = async {
            let mut stream = place.accepted().await;
            stream.write_all(&STORED).await.unwrap();
            stream
        };
        // The record waits, so the answer comes first.
        let mut waits = record(SMALL);
        waits.parts[0] = Box::new(Never);
        let (result, mut stream) = join!(place.hand_over(1, vec![waits]), stand_in);
        let mut seen = Vec::new();
        stream.read_to_end(&mut seen).await.ok();
        assert_eq!(frames(&seen).0, "R");
        result
    });
    assert_eq!(result, HandedOver::NotStored);
}

/// The stand-in reads the first bytes of a large record and answers. Then it reads nothing more, and keeps the
/// connection open or closes it with bytes unread, as the spool does after a stop.
fn refused_while_writing(code: u8, stays: bool) -> HandedOver {
    paused(async {
        let place = Place::new();
        let began = Instant::now();
        let stand_in = async {
            let mut stream = place.accepted().await;
            stream.read_exact(&mut [0; 40]).await.unwrap();
            // Until the session waits for room.
            sleep(Duration::from_secs(1)).await;
            stream.write_all(&refused(code)).await.unwrap();
            stays.then_some(stream)
        };
        let records = vec![record([3, 4, 8 << 20, 2])];
        let (result, _stream) = join!(place.hand_over(1, records), stand_in);
        assert_eq!(began.elapsed().as_secs(), 1, "it was not seen at once");
        result
    })
}

#[test]
fn a_refusal_is_seen_while_the_session_waits_for_room() {
    for stays in [true, false] {
        assert_eq!(refused_while_writing(1, stays), HandedOver::NoRoom);
        assert_eq!(refused_while_writing(2, stays), HandedOver::NotStored);
        assert_eq!(refused_while_writing(3, stays), HandedOver::MayBeStored);
        assert_eq!(refused_while_writing(4, stays), HandedOver::NotStored);
    }
}

#[test]
fn an_answer_that_waits_behind_a_failed_write_is_read() {
    for (code, expected) in [
        (1, HandedOver::NoRoom),
        (3, HandedOver::MayBeStored),
        (4, HandedOver::NotStored),
    ] {
        let place = Arc::new(Place::new());
        let spool = Arc::clone(&place);
        // Between two frames the stand-in answers and is gone, so the next write fails.
        let hook = at(2, move || {
            spool.accept().write_all(&refused(code)).unwrap();
        });
        let records = vec![record(SMALL).with(&hook)];
        assert_eq!(paused(place.hand_over(1, records)), expected);
    }
}

/// The stand-in reads the whole message, waits, and then says `answer`. Gives the time too.
fn answered_after(wait: Duration, answer: &[u8]) -> (HandedOver, Duration) {
    paused(async {
        let place = Place::new();
        let began = Instant::now();
        let session = async {
            let result = place.hand_over(1, vec![record(SMALL)]).await;
            (result, began.elapsed())
        };
        let stand_in = async {
            let mut stream = place.accepted().await;
            read_message(&mut stream).await;
            sleep(wait).await;
            stream.write_all(answer).await.ok();
            // The session has to end by itself.
            sleep(ANSWER * 2).await;
        };
        join!(session, stand_in).0
    })
}

const MS: Duration = Duration::from_millis(1);

#[test]
fn the_wait_for_an_answer_ends_at_its_deadline() {
    let in_time = answered_after(ANSWER.saturating_sub(MS), &STORED).0;
    assert_eq!(in_time, HandedOver::Stored);
    for (wait, answer) in [(ANSWER + MS * 2, &STORED[..]), (MS, &STORED[..4])] {
        let (result, took) = answered_after(wait, answer);
        assert_eq!(result, HandedOver::MayBeStored);
        assert!((ANSWER..=ANSWER + MS).contains(&took), "{took:?}");
    }
}

#[test]
fn a_spool_that_stops_reading_ends_the_session_at_the_deadline() {
    let given = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&given);
    let hook: Hook = Arc::new(Mutex::new(move || {
        count.fetch_add(1, SeqCst);
    }));
    paused(async {
        let place = Place::new();
        let began = Instant::now();
        let records = vec![record([3, 4, 64 << 20, 2]).with(&hook)];
        let result = place.hand_over(1, records).await;
        assert_eq!(result, HandedOver::NotStored);
        let took = began.elapsed();
        assert!((ROOM..=ROOM + MS).contains(&took), "{took:?}");
    });
    // The body is asked for as there is room, and not read ahead: a small part of the 1,024 pieces.
    assert!(given.load(SeqCst) < 64, "{given:?}");
}

/// The connection has room for `room` bytes and nobody reads.
fn commit_with_room_for(room: usize) -> (Commit, bool) {
    paused(async {
        let (stream, _reader) = duplex(room);
        let mut order = Order::new();
        for frame in [
            SessionToSpool::Record(record([0; 4]).record()),
            SessionToSpool::EdgeSig(sig()),
        ] {
            assert!(order.next(&frame) == Verdict::GoOn);
        }
        let mut out = Out {
            stream,
            room: ROOM,
            order,
            frame: Vec::new(),
        };
        let mut commit = Commit::NotSent;
        let sent = out.commit(&mut commit).await.is_ok();
        (commit, sent)
    })
}

#[test]
fn a_part_of_commit_that_was_taken_counts() {
    for room in 1..COMMIT.len() {
        let (commit, sent) = commit_with_room_for(room);
        assert_eq!((commit, sent), (Commit::Begun, false), "{room}");
        assert_eq!(result(None, commit), HandedOver::MayBeStored);
    }
    assert_eq!(commit_with_room_for(COMMIT.len()), (Commit::Sent, true));
}

/// The stand-in reads nothing, so the connection fills up. In some of these messages its end comes right between the
/// last signature and `Commit`.
///
/// macOS counts bytes, 8,192 of them, so there the length of one piece finds that place. Linux counts the memory of
/// each write, some 700 to 1,000 bytes for a small one, against `net.core.wmem_default`, 212,992 as a rule. There the
/// number of small frames finds it, between 200 and 300.
#[test]
fn not_stored_is_said_only_if_no_byte_of_commit_was_taken() {
    // `Record` with small lengths; a signature.
    let (begin, end) = (43 + ROUTING.len(), 69);
    let by_length = (7_980..8_080).map(|len| {
        // The length has two bytes, in `Record` and in the piece.
        let before = (begin + 1) + (6 + 1 + len as usize) + end;
        (vec![[0, 0, len, 0]], before)
    });
    let by_number = (0..=100).map(|pieces| {
        let lens = (0..100).map(|number| [u32::from(number < pieces), 0, 0, 0]);
        (lens.collect(), 100 * (begin + end) + pieces * (6 + 1))
    });
    let (mut may_be_stored, mut commit_alone_had_no_room) = (0, 0);
    for (lens, before) in by_length.chain(by_number) {
        let place = Place::new();
        let records: Vec<Fake> = lens.into_iter().map(record).collect();
        let result = paused(place.hand_over(records.len(), records));
        let taken = drain(&place.accept()).0.len();
        let expected = if taken > before {
            may_be_stored += 1;
            HandedOver::MayBeStored
        } else {
            commit_alone_had_no_room += usize::from(taken == before);
            HandedOver::NotStored
        };
        assert_eq!(result, expected, "{taken} of {before}");
    }
    assert!(may_be_stored > 0, "no message had room");
    assert!(
        commit_alone_had_no_room > 0,
        "the end of the room was not met"
    );
}

#[test]
fn a_spool_that_is_absent_is_not_stored() {
    let place = Place::new();
    let hand_over = |path: PathBuf| {
        let uid = place.uid();
        paused(async move {
            let spool = Spool { path: &path, uid };
            hand_over(spool, 1, [record(SMALL)], DEADLINES).await
        })
    };
    let missing = place.directory.join("nothing");
    assert_eq!(hand_over(missing), HandedOver::NotStored);
    // A socket that a crash left.
    let dead = place.directory.join("dead");
    drop(UnixListener::bind(&dead).unwrap());
    assert_eq!(hand_over(dead), HandedOver::NotStored);
}
