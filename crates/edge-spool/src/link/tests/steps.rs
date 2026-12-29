//! The first read as a step of its own, the answers by the state of the record they name, and the two notices
//! (card T15d2; SCR-054, decisions 4 and 5; SCR-043, the edge's duty 5).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::time::{Instant, sleep};

use super::fakes::{
    Body, FakePort, ONLY_FRAMES, REAL, Reading, SMALL, TICK, Vault, link, paused, pong, seconds,
    soon, start, start_real,
};
use crate::attempts::Notice;
use crate::link::{End, Link, NotRead, NotWhole, Times};

const PIPE: usize = 8192;
/// One frame of [`FRAMES`] fills it.
const NARROW: usize = 4;
/// Three frames.
const FRAMES: Body = Body {
    size: 12,
    piece: 4,
    ..SMALL
};
const FAILS: Reading = Reading {
    takes: Duration::ZERO,
    fails: Some(NotRead::Record),
};

/// When each try to read `record` began, in whole seconds since `begin`.
fn tries(port: &FakePort, record: u8, begin: Instant) -> Vec<u64> {
    let tries = port.tries().into_iter();
    let of_it = tries.filter(|(tried, _)| *tried == record);
    of_it
        .map(|(_, at)| {
            let at = at - begin;
            assert!(at.subsec_millis() < 100, "{at:?}");
            at.as_secs()
        })
        .collect()
}

#[test]
fn a_first_read_of_300_s_lets_the_pings_out_and_the_record_goes_behind_the_last() {
    paused(async {
        let begin = Instant::now();
        let mut vault = start_real([], PIPE);
        let takes = seconds(300);
        vault.port.reading(1, Reading { takes, fails: None });
        vault.port.add([1]);
        for count in 1..=10 {
            vault.ping().await;
            let at = begin.elapsed();
            let due = seconds(30 * count);
            assert!((due..due + TICK).contains(&at), "{at:?}");
            vault.say(&pong()).await;
        }
        assert_eq!(vault.record().await, 1);
        assert!(begin.elapsed() < takes + TICK * 2);
        assert_eq!(tries(&vault.port, 1, begin), [0]);
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1]);
        assert_eq!(vault.close().await.1.why, End::Closed);
    });
}

/// The case of 0 bytes of `after_an_unfinished_record_the_link_ends_at_once_and_no_byte_follows`: since SCR-054
/// the link stays.
#[test]
fn a_record_that_cannot_be_read_takes_its_steps_and_good_ones_pass() {
    paused(async {
        let begin = Instant::now();
        let mut vault = start([], PIPE);
        let port = Arc::clone(&vault.port);
        port.reading(1, FAILS);
        port.add([1, 2, 3]);
        assert_eq!(vault.records(2).await, [2, 3]);
        assert!(begin.elapsed() < TICK);
        for good in 4..=40 {
            sleep(seconds(60)).await;
            port.add([good]);
            let added = Instant::now();
            assert_eq!(vault.record().await, good);
            assert!(added.elapsed() < TICK);
            vault.ack(good).await;
        }
        let steps = [0, 5, 15, 35, 75, 155, 315, 635, 1235, 1835];
        assert_eq!(tries(&port, 1, begin), steps);
        assert!(!port.delivered().contains(&1));
        // Not one byte of it: every byte was read as another record's.
        assert_eq!(port.begun(), 0);
        let (_, ended) = vault.close().await;
        assert_eq!((ended.why, ended.not_in_flight), (End::Closed, 0));
    });
}

#[test]
fn an_hour_in_which_every_read_fails_ends_no_link_and_loses_no_record() {
    paused(async {
        let begin = Instant::now();
        let mut vault = start([], PIPE);
        let port = Arc::clone(&vault.port);
        for record in 1..=64 {
            port.reading(record, FAILS);
        }
        port.add(1..=64);
        sleep(seconds(3600)).await;
        assert_eq!(port.begun(), 0);
        for record in 1..=64 {
            let tries = tries(&port, record, begin);
            assert!(tries.len() >= 10);
            assert!(tries.windows(2).all(|two| two[1] - two[0] >= 5));
            port.reading(record, Reading::default());
        }
        for _ in 1..=64 {
            let record = vault.record().await;
            vault.ack(record).await;
        }
        assert!(begin.elapsed() < seconds(3600 + 600) + TICK);
        sleep(TICK).await;
        let mut delivered = port.delivered();
        delivered.sort_unstable();
        assert!(delivered.into_iter().eq(1..=64));
        assert_eq!(vault.close().await.1.why, End::Closed);
    });
}

/// Where record 1 stands: the rows of the card's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// Never offered.
    Unknown,
    Waiting,
    Reading,
    /// Read, and a `Ping` has the writer.
    Read,
    Writing,
    /// Being written, and it had its `Nack`.
    Refused,
    /// It had its `Nack` during its last frame, and was finished.
    RefusedWhole,
    /// It had its `Nack` before its last frame, and was stopped.
    RefusedStopped,
    Whole,
    Stopped,
}

const EVERYWHERE: [At; 10] = [
    At::Unknown,
    At::Waiting,
    At::Reading,
    At::Read,
    At::Writing,
    At::Refused,
    At::RefusedWhole,
    At::RefusedStopped,
    At::Whole,
    At::Stopped,
];

/// A link on which record 1 stands there.
async fn stands(at: At) -> Vault {
    let port = Arc::new(FakePort::default());
    let body = match at {
        At::RefusedWhole => Body { size: 8, ..FRAMES },
        At::Stopped => Body {
            breaks: Some((4, None)),
            ..FRAMES
        },
        _ => FRAMES,
    };
    port.body(1, body);
    if matches!(at, At::Reading | At::Read) {
        let takes = seconds(20);
        port.reading(1, Reading { takes, fails: None });
    }
    if at != At::Unknown {
        port.add([1]);
    }
    let ping_every = match at {
        At::Read => seconds(10),
        _ => Duration::MAX,
    };
    let times = Times {
        ping_every,
        ..ONLY_FRAMES
    };
    let mut vault = Vault::connect(Link::new(64, 7, times), &port, NARROW);
    match at {
        At::Unknown | At::Reading | At::Writing => {}
        At::Read => sleep(seconds(21)).await,
        At::Waiting => {
            assert_eq!(vault.record().await, 1);
            vault.nack(1, 0).await;
        }
        At::Refused => vault.nack(1, 0).await,
        At::RefusedWhole | At::RefusedStopped => {
            vault.nack(1, 0).await;
            sleep(TICK).await;
            soon(vault.from_edge.read_exact(&mut [0; 8])).await.unwrap();
        }
        At::Whole => assert_eq!(vault.record().await, 1),
        At::Stopped => {
            soon(vault.from_edge.read_exact(&mut [0; 4])).await.unwrap();
        }
    }
    sleep(TICK).await;
    assert_eq!(
        port.stops().len(),
        usize::from(matches!(at, At::RefusedStopped | At::Stopped))
    );
    let held = matches!(at, At::Read | At::Writing | At::Refused | At::Whole);
    assert_eq!(port.held(), usize::from(held), "{at:?}");
    assert_eq!(port.delivered(), []);
    vault
}

/// Record 1 goes whole over a new link, and is deleted once.
async fn arrives(link: Link, port: &Arc<FakePort>) {
    port.forget_begun();
    port.body(1, SMALL);
    port.reading(1, Reading::default());
    let mut vault = Vault::connect(link, port, PIPE);
    assert_eq!(vault.record().await, 1);
    vault.ack(1).await;
    sleep(TICK).await;
    assert_eq!(port.delivered(), [1]);
    assert_eq!(port.held(), 0);
    let (_, ended) = vault.close().await;
    assert_eq!((ended.why, ended.not_in_flight), (End::Closed, 0));
}

/// A record that the window lost without a deletion would never go again, so each case ends with its delivery.
#[test]
fn only_an_ack_for_a_whole_record_without_an_answer_deletes_it() {
    for at in EVERYWHERE {
        paused(async {
            let mut vault = stands(at).await;
            let port = Arc::clone(&vault.port);
            vault.ack(1).await;
            sleep(TICK).await;
            if at == At::Whole {
                assert_eq!(port.delivered(), [1]);
                assert_eq!(port.held(), 0);
                assert_eq!(vault.close().await.1.not_in_flight, 0);
                return;
            }
            assert_eq!(port.delivered(), [], "{at:?}");
            let early = matches!(at, At::Writing | At::Refused | At::Stopped);
            let (link, ended) = if early {
                vault.ended().await
            } else {
                vault.close().await
            };
            let why = if early { End::EarlyAnswer } else { End::Closed };
            assert_eq!(ended.why, why, "{at:?}");
            assert_eq!(ended.not_in_flight, u64::from(!early), "{at:?}");
            assert_eq!(port.held(), 0);
            if at == At::Unknown {
                port.add([1]);
            }
            arrives(link, &port).await;
        });
    }
}

#[test]
fn a_nack_deletes_nothing_and_counts_only_for_a_record_without_an_answer() {
    for at in EVERYWHERE {
        paused(async {
            let mut vault = stands(at).await;
            let port = Arc::clone(&vault.port);
            vault.nack(1, 0).await;
            // And an `Ack` behind it, where that does not end the link.
            let first = matches!(at, At::Writing | At::Whole | At::Stopped);
            let written = matches!(at, At::Writing | At::Refused);
            if !written {
                vault.ack(1).await;
            }
            sleep(TICK).await;
            let held = matches!(at, At::Read) || written;
            assert_eq!(port.held(), usize::from(held), "{at:?}");
            let (link, ended) = vault.close().await;
            assert_eq!(ended.why, End::Closed, "{at:?}");
            let counted = u64::from(!first) + u64::from(!written);
            assert_eq!(ended.not_in_flight, counted, "{at:?}");
            assert_eq!(port.delivered(), [], "{at:?}");
            if at == At::Unknown {
                port.add([1]);
            }
            arrives(link, &port).await;
        });
    }
}

/// The window counts it as in flight already, so it must not hear of the answer.
#[test]
fn an_answer_during_the_first_read_leaves_the_record_as_it_is() {
    for at in [At::Reading, At::Read] {
        for ack in [true, false] {
            paused(async {
                let mut vault = stands(at).await;
                let port = Arc::clone(&vault.port);
                if ack {
                    vault.ack(1).await;
                } else {
                    vault.nack(1, 900).await;
                }
                let answered = Instant::now();
                if at == At::Read {
                    // The one that has the writer, and the one that fell due meanwhile.
                    vault.ping().await;
                    vault.ping().await;
                }
                assert_eq!(vault.record().await, 1);
                assert!(answered.elapsed() <= seconds(20));
                vault.ack(1).await;
                sleep(TICK).await;
                assert_eq!(port.delivered(), [1]);
                assert_eq!(vault.close().await.1.not_in_flight, 1);
            });
        }
    }
}

/// SCR-042: "own the taken records for each connection, and drop them when the connection ends".
#[test]
fn a_cut_in_every_state_drops_what_the_link_held_and_the_record_arrives_once() {
    for at in EVERYWHERE {
        paused(async {
            let vault = stands(at).await;
            let port = Arc::clone(&vault.port);
            let (link, _) = vault.close().await;
            assert_eq!(port.held(), 0, "{at:?}");
            if at == At::Unknown {
                port.add([1]);
            }
            arrives(link, &port).await;
        });
    }
}

#[test]
fn a_nack_stops_the_record_at_its_next_frame_and_the_next_record_goes() {
    // The frame that was begun is the second of three, or the last of two.
    for (size, stops) in [(12, &[(1, 8)][..]), (8, &[])] {
        for (retry_after_s, waits) in [(0, 5), (60, 60)] {
            paused(async {
                let port = Arc::new(FakePort::default());
                port.body(1, Body { size, ..FRAMES });
                port.add([1, 2]);
                let mut vault = Vault::connect(link(), &port, NARROW);
                sleep(TICK).await;
                vault.nack(1, retry_after_s).await;
                sleep(TICK).await;
                let refused = Instant::now();
                soon(vault.from_edge.read_exact(&mut [0; 8])).await.unwrap();
                sleep(TICK).await;
                assert_eq!(port.next_begun().0, 1);
                assert_eq!(port.stops(), stops);
                assert_eq!(vault.record().await, 2);
                assert!(refused.elapsed() < TICK * 3);
                vault.ack(2).await;

                port.body(1, SMALL);
                assert_eq!(vault.record().await, 1);
                let waited = refused.elapsed() + TICK * 2;
                let expected = seconds(waits)..seconds(waits) + TICK * 3;
                assert!(expected.contains(&waited), "{waited:?}");
                vault.ack(1).await;
                sleep(TICK).await;
                assert_eq!(port.delivered(), [2, 1]);
                assert_eq!(vault.close().await.1.not_in_flight, 0);
            });
        }
    }
}

/// The flag that stopped one record must not stop the next, nor the same one when it goes again.
#[test]
fn a_record_that_the_port_stopped_waits_its_step_and_the_others_are_not_sent_again() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let breaks = Some((4, None));
        port.body(2, Body { breaks, ..FRAMES });
        port.add(1..=4);
        let mut vault = Vault::connect(link(), &port, PIPE);
        assert_eq!(vault.record().await, 1);
        assert_eq!(vault.beginning().await.0, 2);
        vault.from_edge.read_exact(&mut [0; 3]).await.unwrap();
        assert_eq!(vault.records(2).await, [3, 4]);
        assert_eq!(port.stops(), [(2, 4)]);

        // It holds one of the four places until its `Nack`.
        port.add([5]);
        sleep(seconds(60)).await;
        assert_eq!(port.begun(), 0);
        port.body(2, FRAMES);
        vault.nack(2, 0).await;
        let refused = Instant::now();
        assert_eq!(vault.record().await, 5);
        for record in [1, 3, 4] {
            vault.ack(record).await;
        }
        assert_eq!(vault.record().await, 2);
        let waited = refused.elapsed();
        assert!((seconds(5)..seconds(5) + TICK).contains(&waited));
        vault.ack(2).await;
        vault.ack(5).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [1, 3, 4, 2, 5]);
        assert_eq!(vault.close().await.1.not_in_flight, 0);
    });
}

/// What the port says ends the link too, before [`crate::link::Port::stopped`] does.
#[test]
fn a_read_or_a_record_that_meets_a_stopped_spool_ends_the_link() {
    for in_the_read in [true, false] {
        paused(async {
            let mut vault = start([], PIPE);
            let port = Arc::clone(&vault.port);
            if in_the_read {
                let fails = Some(NotRead::Spool);
                port.reading(1, Reading { fails, ..FAILS });
            } else {
                let breaks = Some((4, Some(NotWhole::Spool)));
                port.body(1, Body { breaks, ..FRAMES });
            }
            port.add([1, 2]);
            assert_eq!(vault.ended().await.1.why, End::SpoolStopped);
            let mut got = Vec::new();
            vault.from_edge.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), if in_the_read { 0 } else { 4 });
            assert_eq!(port.stops(), []);
            assert_eq!(port.held(), 0);
        });
    }
}

#[test]
fn an_hour_with_four_places_without_an_answer_is_told_once_until_an_answer_comes() {
    // Also if one of the four was stopped: it holds its place all the same.
    for breaks in [None, Some((4, None))] {
        paused(async {
            let port = Arc::new(FakePort::default());
            port.body(4, Body { breaks, ..FRAMES });
            port.add(1..=3);
            let mut vault = Vault::connect(link(), &port, PIPE);
            assert_eq!(vault.records(3).await, [1, 2, 3]);
            // Three are not four.
            sleep(seconds(5000)).await;
            port.add([4, 5]);
            sleep(seconds(3599)).await;
            // It is not in flight, so it is no answer.
            vault.ack(9).await;
            assert_eq!(port.notices(), []);
            sleep(seconds(1) + TICK).await;
            assert_eq!(port.notices(), [Notice::NoAnswer]);
            sleep(seconds(86_400)).await;
            assert_eq!(port.notices(), [Notice::NoAnswer]);

            vault.ack(1).await;
            sleep(seconds(3599)).await;
            assert_eq!(port.notices(), [Notice::NoAnswer]);
            sleep(seconds(1) + TICK).await;
            assert_eq!(port.notices(), [Notice::NoAnswer; 2]);
            let (_, ended) = vault.close().await;
            assert_eq!((ended.why, ended.not_in_flight), (End::Closed, 1));
        });
    }
}

#[test]
fn an_answer_in_the_last_second_puts_the_notice_off() {
    paused(async {
        let mut vault = start(1..=4, PIPE);
        assert_eq!(vault.records(4).await, [1, 2, 3, 4]);
        sleep(seconds(3599)).await;
        vault.nack(1, 7200).await;
        sleep(seconds(7000)).await;
        assert_eq!(vault.port.notices(), []);
    });
}

#[test]
fn a_record_at_its_eighth_step_is_told_at_the_next_ack_and_once() {
    paused(async {
        let mut vault = start([1], PIPE);
        let port = Arc::clone(&vault.port);
        let deliver = async |vault: &mut Vault, record| {
            port.add([record]);
            assert_eq!(vault.record().await, record);
            vault.ack(record).await;
            sleep(TICK).await;
        };
        for step in 1..=8 {
            assert_eq!(vault.record().await, 1);
            vault.nack(1, 0).await;
            if step == 7 {
                deliver(&mut vault, 2).await;
            }
        }
        sleep(seconds(1)).await;
        // Nothing was delivered meanwhile, so the link may be what is bad.
        assert_eq!(port.notices(), []);
        deliver(&mut vault, 3).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1)]);
        deliver(&mut vault, 4).await;
        // Nor over a new link.
        let (link, _) = vault.close().await;
        let mut vault = Vault::connect(link, &port, PIPE);
        deliver(&mut vault, 5).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1)]);

        // It arrives after all. The next bad one is another, and is told.
        assert_eq!(vault.record().await, 1);
        vault.ack(1).await;
        port.add([6]);
        for _ in 1..=8 {
            assert_eq!(vault.record().await, 6);
            vault.nack(6, 0).await;
        }
        deliver(&mut vault, 7).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1); 2]);
    });
}

/// One leaves the count and one joins it, so the number is the same at both `Ack`s.
#[test]
fn a_second_bad_record_is_told_when_the_first_one_arrives() {
    paused(async {
        let mut vault = start([1], PIPE);
        let port = Arc::clone(&vault.port);
        for _ in 1..=8 {
            assert_eq!(vault.record().await, 1);
            vault.nack(1, 0).await;
        }
        port.add([3]);
        assert_eq!(vault.record().await, 3);
        vault.ack(3).await;
        sleep(TICK).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1)]);

        // It is sent, and has no answer while record 2 takes its steps.
        assert_eq!(vault.record().await, 1);
        port.add([2]);
        for _ in 1..=8 {
            assert_eq!(vault.record().await, 2);
            vault.nack(2, 0).await;
        }
        sleep(TICK).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1)]);
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(port.notices(), [Notice::MayBeBad(1); 2]);
    });
}

/// With the times of SCR-055 a first read has no limit of its own either.
#[test]
fn a_first_read_on_a_link_that_nobody_answers_ends_as_silent_and_the_record_goes_again() {
    paused(async {
        let mut vault = start_real([], PIPE);
        let port = Arc::clone(&vault.port);
        let takes = seconds(300);
        port.reading(1, Reading { takes, fails: None });
        port.add([1]);
        let begin = Instant::now();
        let (link, ended) = vault.ended().await;
        assert_eq!(ended.why, End::Silent);
        assert!((REAL.silent..REAL.silent + TICK).contains(&begin.elapsed()));
        arrives(link, &port).await;
    });
}
