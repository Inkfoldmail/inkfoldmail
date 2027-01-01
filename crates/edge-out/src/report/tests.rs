use super::{Date, Error, Header, Pending, Report, Terminal, render};
use inkfold_mta::DelayNotice;
use inkfold_mta::queue::{
    End, Fact, MAX_RECIPIENTS, Outcome, Queue, QueueStep, Report as QueuedReport,
};
use std::time::Duration;

const FIRST: &str = "First@example.test";
const SECOND: &str = "Second@example.test";
const THIRD: &str = "Third@example.test";
const ADDRESSES: [&str; 3] = [FIRST, SECOND, THIRD];
const RESERVATION: [u8; 16] = [222; 16];

fn header() -> Header<'static> {
    Header {
        host: "edge.example",
        postmaster: "postmaster@edge.example",
        return_to: "Sender@example.test",
        date: Date {
            year: 2027,
            month: 1,
            day: 1,
            hour: 12,
            minute: 0,
            second: 0,
        },
        message_id: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    }
}

#[test]
fn exact_ascii_reports() {
    let cases = [
        (
            Report::Delay(
                DelayNotice::OneDay,
                &[(FIRST, Pending::Waiting), (SECOND, Pending::Waiting)],
            ),
            include_str!("fixtures/one.txt"),
        ),
        (
            Report::Delay(
                DelayNotice::ThreeDays,
                &[(FIRST, Pending::Uncertain), (SECOND, Pending::Waiting)],
            ),
            include_str!("fixtures/three.txt"),
        ),
        (
            Report::Terminal(&[(FIRST, Terminal::Failed), (SECOND, Terminal::Failed)]),
            include_str!("fixtures/failed.txt"),
        ),
        (
            Report::Terminal(&[(FIRST, Terminal::Expired), (SECOND, Terminal::Expired)]),
            include_str!("fixtures/expired.txt"),
        ),
        (
            Report::Terminal(&[
                (FIRST, Terminal::Uncertain),
                (SECOND, Terminal::Failed),
                (THIRD, Terminal::Uncertain),
            ]),
            include_str!("fixtures/mixed.txt"),
        ),
        (
            Report::Terminal(&[(FIRST, Terminal::Uncertain), (SECOND, Terminal::Uncertain)]),
            include_str!("fixtures/unknown.txt"),
        ),
    ];
    for (report, expected) in cases {
        assert_eq!(
            render(&header(), report).unwrap(),
            expected.replace('\n', "\r\n").as_bytes()
        );
    }
}

#[test]
fn terminal_uncertainty_in_the_last_row_removes_the_entire_machine_part() {
    let rows = [(FIRST, Terminal::Failed), (SECOND, Terminal::Uncertain)];
    let report = String::from_utf8(render(&header(), Report::Terminal(&rows)).unwrap()).unwrap();
    assert!(!report.contains("multipart/report"));
    assert!(!report.contains("Final-Recipient"));
    assert!(report.contains("  First@example.test\r\n  Delivery failed.\r\n"));
    assert!(report.ends_with("  Second@example.test\r\n  Delivery is uncertain. The recipient may have received the message.\r\n"));
}

#[test]
fn rejects_invalid_mailboxes_host_and_date_without_output() {
    for address in [
        "@example.test",
        "a..b@example.test",
        "a@example.test.",
        "a@-example.test",
        "a@a.-test",
        "a@[127.0.0.1]",
        "á@example.test",
        "a@a.test@b.test",
        "\"a\"@example.test",
        "name <a@example.test>",
        "a@example.test\r\n--inkfold-dsn-v1",
    ] {
        assert_eq!(
            render(&header(), Report::Terminal(&[(address, Terminal::Failed)])),
            Err(Error::UnsupportedMailbox),
            "{address:?}"
        );
    }
    let mut inputs = header();
    inputs.host = "edge.example\n";
    assert_eq!(
        render(&inputs, Report::Terminal(&[(FIRST, Terminal::Failed)])),
        Err(Error::Host)
    );
    let mut inputs = header();
    inputs.return_to = "a@edge.example\r";
    assert_eq!(
        render(&inputs, Report::Terminal(&[(FIRST, Terminal::Failed)])),
        Err(Error::UnsupportedMailbox)
    );
    let mut inputs = header();
    inputs.date = Date {
        year: 2100,
        month: 2,
        day: 29,
        ..inputs.date
    };
    assert_eq!(
        render(&inputs, Report::Terminal(&[(FIRST, Terminal::Failed)])),
        Err(Error::Date)
    );
    inputs.date.year = 2000;
    assert!(
        render(&inputs, Report::Terminal(&[(FIRST, Terminal::Failed)]))
            .unwrap()
            .starts_with(b"Date: Tue, 29 Feb 2000 ")
    );
}

#[test]
fn bound_and_ascii_subset() {
    let longest = format!(
        "{}@{}.{}.{}",
        "a".repeat(64),
        "X".repeat(63),
        "x".repeat(62),
        "z".repeat(62)
    );
    assert_eq!(longest.len(), 254);
    let rows = vec![(longest.as_str(), Pending::Uncertain); 100];
    let wire =
        String::from_utf8(render(&header(), Report::Delay(DelayNotice::OneDay, &rows)).unwrap())
            .unwrap();
    assert!(wire.len() <= super::MAX_BYTES);
    assert!(wire.split("\r\n").all(|line| line.len() <= 998));
    assert_eq!(
        wire.matches(&format!("Final-Recipient: rfc822; {longest}"))
            .count(),
        100
    );
    assert!(
        render(
            &header(),
            Report::Terminal(&[("!#$%&'*+-/=?^_`{|}~@xn--bcher-kva.test", Terminal::Failed)])
        )
        .is_ok()
    );
    assert_eq!(
        render(&header(), Report::Delay(DelayNotice::OneDay, &[])),
        Err(Error::Recipients)
    );
    assert_eq!(
        render(&header(), Report::Terminal(&[])),
        Err(Error::Recipients)
    );
    let rows = vec![(longest.as_str(), Pending::Waiting); 101];
    assert_eq!(
        render(&header(), Report::Delay(DelayNotice::OneDay, &rows)),
        Err(Error::Recipients)
    );
}

// A fixture caller uses the queue's selected places and recorded outcomes.
// Ownership checks and the eventual store transaction remain at the T24f2b seam.
fn from_queue(
    queue: &Queue,
    step: &QueueStep,
    addresses: &[&str],
    inputs: impl FnOnce() -> Header<'static>,
) -> Result<Option<Vec<u8>>, Error> {
    let QueueStep::Report { report, .. } = step else {
        return Ok(None);
    };
    let pending;
    let places = match report {
        QueuedReport::Delay(_) => {
            pending = queue.pending();
            if pending.is_empty() {
                return Ok(None);
            }
            &pending
        }
        QueuedReport::Bounce(places) => places,
    };
    if !(1..=usize::from(MAX_RECIPIENTS)).contains(&places.len())
        || places.iter().enumerate().any(|(index, &place)| {
            usize::from(place) >= addresses.len()
                || places[..index].contains(&place)
                || matches!(queue.last_outcome(place), Some(Outcome::Delivered(_)))
        })
    {
        return Err(Error::Recipients);
    }
    match report {
        QueuedReport::Delay(notice) => {
            let rows: Vec<_> = places
                .iter()
                .map(|&place| {
                    let disposition = if queue.went_unanswered(place) {
                        Pending::Uncertain
                    } else {
                        Pending::Waiting
                    };
                    (addresses[usize::from(place)], disposition)
                })
                .collect();
            render(&inputs(), Report::Delay(*notice, &rows)).map(Some)
        }
        QueuedReport::Bounce(_) => {
            let rows: Vec<_> = places
                .iter()
                .map(|&place| {
                    let disposition = if queue.went_unanswered(place) {
                        Terminal::Uncertain
                    } else if matches!(queue.last_outcome(place), Some(Outcome::Failed(_))) {
                        Terminal::Failed
                    } else {
                        Terminal::Expired
                    };
                    (addresses[usize::from(place)], disposition)
                })
                .collect();
            render(&inputs(), Report::Terminal(&rows)).map(Some)
        }
    }
}

fn attempt(ended: u64, results: &[(u8, Outcome)]) -> Fact {
    Fact::Attempted {
        ended: Duration::from_secs(ended),
        results: results.to_vec(),
    }
}

#[test]
fn delay_replay_uses_pending_places_and_noops_when_obsolete() {
    let mut queue = Queue::new(2, Duration::from_hours(24 * 7)).unwrap();
    let day = Duration::from_hours(24);
    queue
        .apply(&attempt(
            day.as_secs() - 10,
            &[
                (0, Outcome::Deferred(Some(451))),
                (1, Outcome::Deferred(None)),
            ],
        ))
        .unwrap();
    let QueueStep::Reserve(report) = queue.step(day) else {
        panic!("due delay")
    };
    queue
        .apply(&Fact::Reserved {
            id: RESERVATION,
            report,
        })
        .unwrap();
    let step = queue.step(day);
    assert_eq!(
        from_queue(&queue, &step, &ADDRESSES[..2], header)
            .unwrap()
            .unwrap(),
        include_str!("fixtures/one.txt")
            .replace('\n', "\r\n")
            .as_bytes()
    );
    queue
        .apply(&attempt(day.as_secs(), &[(0, Outcome::Delivered(250))]))
        .unwrap();
    let reduced = from_queue(&queue, &step, &ADDRESSES[..2], || Header {
        message_id: [1; 16],
        ..header()
    })
    .unwrap()
    .unwrap();
    let reduced = String::from_utf8(reduced).unwrap();
    assert!(!reduced.contains(FIRST));
    assert!(reduced.contains(SECOND));
    assert!(reduced.contains("Message-ID: <dsn.01010101010101010101010101010101@edge.example>"));
    queue
        .apply(&attempt(day.as_secs(), &[(1, Outcome::Delivered(250))]))
        .unwrap();
    assert_eq!(
        from_queue(&queue, &step, &ADDRESSES[..2], || panic!(
            "allocated a token for obsolete delay"
        )),
        Ok(None)
    );
    queue.apply(&Fact::Ended(End::Delivered)).unwrap();
    assert_eq!(
        from_queue(&queue, &queue.step(day), &ADDRESSES[..2], || panic!(
            "allocated a token after end"
        )),
        Ok(None)
    );
}

#[test]
fn bounce_replay_keeps_places_and_ids_but_never_claims_uncertain_delivery_failed() {
    let mut queue = Queue::new(3, Duration::from_hours(24 * 7)).unwrap();
    let last = attempt(
        60,
        &[
            (0, Outcome::Failed(Some(550))),
            (1, Outcome::Failed(Some(550))),
        ],
    );
    let first = attempt(
        1,
        &[
            (0, Outcome::Unanswered),
            (1, Outcome::Deferred(None)),
            (2, Outcome::Unanswered),
        ],
    );
    let reserved = Fact::Reserved {
        id: RESERVATION,
        report: QueuedReport::Bounce(vec![0, 1, 2]),
    };
    for fact in [&first, &last, &reserved] {
        queue.apply(fact).unwrap();
    }
    let end = Duration::from_hours(24 * 5);
    let step = queue.step(end);
    assert_eq!(
        step,
        QueueStep::Report {
            id: RESERVATION,
            report: QueuedReport::Bounce(vec![0, 1, 2])
        }
    );
    let original = from_queue(&queue, &step, &ADDRESSES, header)
        .unwrap()
        .unwrap();
    assert_eq!(
        original,
        include_str!("fixtures/mixed.txt")
            .replace('\n', "\r\n")
            .as_bytes()
    );
    let mut replay = Queue::new(3, Duration::from_hours(24 * 7)).unwrap();
    for fact in [&first, &last, &reserved] {
        replay.apply(fact).unwrap();
    }
    assert_eq!(replay.step(end), step);
    assert_eq!(
        from_queue(&replay, &step, &ADDRESSES, header).unwrap(),
        Some(original.clone())
    );
    let changed = from_queue(&replay, &step, &ADDRESSES, || Header {
        message_id: [3; 16],
        ..header()
    })
    .unwrap()
    .unwrap();
    assert_ne!(original, changed);
    assert_eq!(replay.step(end), step);
    for places in [vec![], vec![1, 1], vec![3]] {
        let invalid = QueueStep::Report {
            id: RESERVATION,
            report: QueuedReport::Bounce(places),
        };
        assert_eq!(
            from_queue(&replay, &invalid, &ADDRESSES, || panic!(
                "called writer with invalid places"
            )),
            Err(Error::Recipients)
        );
    }
    replay.apply(&Fact::Stored(RESERVATION)).unwrap();
    replay.apply(&Fact::Ended(End::Undelivered)).unwrap();
    assert_eq!(
        from_queue(&replay, &replay.step(end), &ADDRESSES, || panic!(
            "allocated a token after settlement"
        )),
        Ok(None)
    );
}
