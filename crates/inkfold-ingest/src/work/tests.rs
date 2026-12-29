//! What the public interface cannot show: a thread that cannot start, and the length of the table.

use std::pin::pin;
use std::sync::mpsc;
use std::task::{Context, Waker};

use inkfold_evp::Uuid;

use super::*;

/// Reports every call. No test here may see one.
struct Never(mpsc::Sender<()>);

fn never() -> (Arc<Never>, mpsc::Receiver<()>) {
    let (report, calls) = mpsc::channel();
    (Arc::new(Never(report)), calls)
}

impl Take for Never {
    fn take(&self, _: &Checked, _: &[u8], _: &[u8], _: &mut dyn Read) -> Outcome {
        self.0.send(()).ok();
        Outcome::Refused(Why::Failure)
    }
}

fn no_thread(_: Job) -> io::Result<()> {
    Err(io::ErrorKind::WouldBlock.into())
}

/// Begins the record with this delivery id, and one byte in each of its four parts.
fn begin(work: &Arc<Work>, take: &Arc<Never>, id: u8) -> Result<Begun, Why> {
    // Record 1 of SCR-047 with other ids: account 7, and the delivery id at its end.
    let mut routing = [7; 39];
    routing[0] = 1;
    routing[17..23].copy_from_slice(&[0, 0, 7, 0x8a, 0x20, 2]);
    routing[23..].fill(id);
    let deliver = Deliver {
        delivery_id: [id; 16],
        account: Uuid([7; 16]),
        routing: &routing,
        seal_epoch: 1,
        lens: [1; 4],
        edge_sig: [[0; 32]; 2],
    };
    work.begin(take, &deliver, false)
}

/// Polls once. Nothing in these tests has to wait.
fn now<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        std::task::Poll::Ready(value) => Some(value),
        std::task::Poll::Pending => None,
    }
}

#[test]
fn a_thread_that_cannot_start_is_try_again_and_gives_the_place_back() {
    let (take, calls) = never();
    let work = Arc::new(Work {
        spawn: no_thread,
        ..Work::default()
    });
    let mut begun = begin(&work, &take, 1).ok().unwrap();
    let mut parts = begun.parts.take().unwrap();
    assert_eq!(now(begun.ending.outcome()), None);
    assert_eq!(now(parts.piece(&[0; 2])), Some(()));
    let again = Some(Outcome::Refused(Why::TryAgain));
    assert_eq!(now(begun.ending.outcome()), again);
    assert!(work.places().is_empty());
    // The rest of the record still comes, and is dropped.
    assert_eq!(now(parts.piece(&[0; 2])), Some(()));
    assert!(begin(&work, &take, 1).ok().unwrap().parts.is_some());
    drop(take);
    // Every thread has dropped its `Take` before this ends.
    assert!(calls.recv().is_err(), "the store was called");
}

#[test]
fn inv_5_copies_and_refused_records_leave_nothing_in_the_table() {
    let (take, calls) = never();
    let work = Arc::new(Work::default());
    let four: Vec<_> = (0..4)
        .map(|id| begin(&work, &take, id).ok().unwrap())
        .collect();
    for link in 0..1_000_u32 {
        let id = link.to_be_bytes()[3];
        assert!(begin(&work, &take, id % 4).ok().unwrap().parts.is_none());
        assert_eq!(begin(&work, &take, id | 4).err(), Some(Why::TryAgain));
        assert_eq!(work.places().len(), 4);
    }
    drop(four);
    assert!(work.places().is_empty());
    drop(take);
    // Every thread has dropped its `Take` before this ends.
    assert!(calls.recv().is_err(), "the store was called");
}
