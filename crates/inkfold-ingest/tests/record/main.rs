#![forbid(unsafe_code)]
//! One record in work (card T17b2), through the public interface only. The `Take` here is a stand-in: these tests are
//! about places and bytes, and say nothing on storage.

// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
mod check;
#[cfg(test)]
mod parts;
#[cfg(test)]
mod places;

use std::io::Read;
use std::pin::pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use inkfold_evp::{Deliver, Uuid};
use inkfold_ingest::{Begun, Checked, Ending, Outcome, Parts, Take, Why, Work};

const D: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const A: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
/// Record 1 of SCR-047, copied by hand.
#[rustfmt::skip]
const RECORD_1: [u8; 39] = [
    0x01,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0x00,
    0x00, 0x07, 0x8a, 0x20,
    0x02,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const TRY_AGAIN: Outcome = Outcome::Refused(Why::TryAgain);

/// A `Take` made of a function.
struct Does<F>(F);

impl<F> Take for Does<F>
where
    F: Fn(&Checked, &[u8], &[u8], &mut dyn Read) -> Outcome + Send + Sync + 'static,
{
    fn take(
        &self,
        record: &Checked,
        pkesk: &[u8],
        envelope: &[u8],
        body: &mut dyn Read,
    ) -> Outcome {
        (self.0)(record, pkesk, envelope, body)
    }
}

/// Fails the test if it is called.
fn never() -> Arc<impl Take> {
    Arc::new(Does(|_: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read| {
        Outcome::Refused(Why::Failure)
    }))
}

/// The three values that a call got, the body read to its end or to its error.
#[derive(Debug, PartialEq)]
struct Got {
    pkesk: Vec<u8>,
    envelope: Vec<u8>,
    seipd: Vec<u8>,
    ended: bool,
}

/// Reads the body to its end and reports what it got. `Stored` only if the body had an end.
#[cfg(test)]
fn reads() -> (Arc<impl Take>, mpsc::Receiver<Got>) {
    let (report, got) = mpsc::channel();
    let take = Does(
        move |_: &Checked, pkesk: &[u8], envelope: &[u8], body: &mut dyn Read| {
            let mut seipd = Vec::new();
            let ended = body.read_to_end(&mut seipd).is_ok();
            let got = Got {
                pkesk: pkesk.to_vec(),
                envelope: envelope.to_vec(),
                seipd,
                ended,
            };
            report.send(got).unwrap();
            if ended { Outcome::Stored } else { TRY_AGAIN }
        },
    );
    (Arc::new(take), got)
}

/// A call that hangs until the test answers it. Then it reads its body, and a body with an error is `TryAgain`.
struct Hanging {
    delivery_id: [u8; 16],
    answer: mpsc::Sender<Outcome>,
}

#[cfg(test)]
fn hangs() -> (Arc<impl Take>, mpsc::Receiver<Hanging>) {
    let (report, calls) = mpsc::channel();
    let report = Mutex::new(report);
    let take = Does(
        move |record: &Checked, _: &[u8], _: &[u8], body: &mut dyn Read| {
            let (answer, answered) = mpsc::channel();
            let hanging = Hanging {
                delivery_id: record.delivery_id(),
                answer,
            };
            // A test that has ended waits for nobody.
            report.lock().unwrap().send(hanging).ok();
            let Ok(outcome) = answered.recv() else {
                return TRY_AGAIN;
            };
            match body.read_to_end(&mut Vec::new()) {
                Ok(_) => outcome,
                Err(_) => TRY_AGAIN,
            }
        },
    );
    (Arc::new(take), calls)
}

/// The `Deliver` of record 1 with these lengths.
fn deliver(lens: [u32; 4]) -> Deliver<'static> {
    Deliver {
        delivery_id: D,
        account: Uuid(A),
        routing: &RECORD_1,
        seal_epoch: 16_909_060,
        lens,
        edge_sig: [[0x55; 32]; 2],
    }
}

/// Begins a record with these ids, both inside `routing` and beside it.
fn begin_as(
    work: &Arc<Work>,
    take: &Arc<impl Take>,
    delivery_id: [u8; 16],
    account: [u8; 16],
    lens: [u32; 4],
) -> Result<Begun, Why> {
    let mut routing = RECORD_1;
    routing[1..17].copy_from_slice(&account);
    routing[23..].copy_from_slice(&delivery_id);
    let deliver = Deliver {
        delivery_id,
        account: Uuid(account),
        routing: &routing,
        ..deliver(lens)
    };
    work.begin(take, &deliver, false)
}

/// Begins a record that must be the first with its ids.
#[cfg(test)]
#[track_caller]
fn first(begun: Result<Begun, Why>) -> (Parts, Ending) {
    let begun = begun.ok().expect("a place");
    (begun.parts.expect("no copy"), begun.ending)
}

/// Begins a record that must be a copy.
#[cfg(test)]
#[track_caller]
fn copy(begun: Result<Begun, Why>) -> Ending {
    let begun = begun.ok().expect("no refusal");
    assert!(begun.parts.is_none(), "a copy takes no place");
    begun.ending
}

/// Runs a future to its end, and fails the test after 30 s.
#[cfg(test)]
#[track_caller]
fn wait<T>(future: impl Future<Output = T>) -> T {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    let late = Instant::now() + Duration::from_secs(30);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        assert!(Instant::now() < late, "nothing came");
        thread::park_timeout(Duration::from_secs(1));
    }
}

/// Polls a future once and drops it.
fn now<T>(future: impl Future<Output = T>) -> Option<T> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// The next report of a stand-in, at the latest after 30 s.
#[cfg(test)]
#[track_caller]
fn next<T>(reports: &mpsc::Receiver<T>) -> T {
    reports.recv_timeout(Duration::from_secs(30)).unwrap()
}
