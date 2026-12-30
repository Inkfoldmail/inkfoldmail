use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

use super::*;
use crate::testing::{poll, run};

#[derive(Default)]
struct Calls(AtomicUsize);

impl Wake for Calls {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn record(store: &MemoryStore) -> Option<Vec<u8>> {
    run(store.read()).unwrap().map(|record| record.to_vec())
}

#[test]
fn a_record_is_replaced_whole_and_nothing_outlives_the_store() {
    let store = MemoryStore::default();
    assert_eq!(record(&store), None);
    let mut hold = run(store.hold()).unwrap();
    run(hold.replace(b"a long record")).unwrap();
    // The holder reads what it wrote.
    assert_eq!(record(&store).unwrap(), b"a long record");
    run(hold.replace(b"short")).unwrap();
    drop(hold);
    assert_eq!(record(&store).unwrap(), b"short");
    assert_eq!(record(&MemoryStore::default()), None);
}

#[test]
fn the_second_of_two_tasks_waits_and_is_woken_once() {
    let store = MemoryStore::default();
    let first = run(store.hold()).unwrap();
    let calls = Arc::new(Calls::default());
    let waker = Waker::from(Arc::clone(&calls));
    let mut context = Context::from_waker(&waker);
    let mut second = pin!(store.hold());
    assert!(second.as_mut().poll(&mut context).is_pending());
    assert!(second.as_mut().poll(&mut context).is_pending());
    assert_eq!(calls.0.load(Ordering::Relaxed), 0);
    drop(first);
    assert_eq!(calls.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(_second)) = second.as_mut().poll(&mut context) else {
        panic!("the store is free");
    };
    assert!(poll(pin!(store.hold())).is_pending());
}

#[test]
fn a_task_that_gives_up_while_it_waits_blocks_nobody() {
    let store = MemoryStore::default();
    let first = run(store.hold()).unwrap();
    {
        let second = pin!(store.hold());
        assert!(poll(second).is_pending());
    }
    drop(first);
    assert!(run(store.hold()).is_ok());
}
