//! The inbox and the slot alone.

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::task::{Context, Wake};
use std::time::Instant;

use super::*;

const STORE: [u8; 16] = [7; 16];

fn status(n: u8) -> OutSaid {
    OutSaid::Status {
        id: SubmissionId([n; 16]),
        account: AccountId([1; 16]),
        code: OutSaidCode::Delivered,
    }
}

fn store(accepted: u64) -> OutSaid {
    OutSaid::Store {
        store: STORE,
        accepted,
    }
}

/// One letter for each item.
fn shape(batch: &Batch) -> String {
    batch
        .items
        .iter()
        .map(|item| match item {
            Item::Store { .. } => 'S',
            Item::Status { .. } => 's',
            Item::Key(_) => 'k',
            Item::Written { .. } => 'w',
        })
        .collect()
}

#[test]
fn one_status_over_128_is_dropped_and_counted_and_the_link_stays() {
    let handle = Handle::default();
    let link = handle.start(0);
    assert!(link.heard(store(1)));
    for n in 0..100 {
        assert!(link.heard(status(n)));
    }
    assert!(link.heard(store(2)));
    for n in 100..129 {
        assert!(link.heard(status(n)));
    }
    let batch = handle.take();
    assert!(batch.dropped.frames == 1 && batch.dropped.too_often == 0);
    assert_eq!(
        shape(&batch),
        format!("S{}S{}", "s".repeat(100), "s".repeat(28))
    );
    // The bound is of what waits: after the sender took them there is room again.
    assert!(link.heard(status(1)));
    assert_eq!(shape(&handle.take()), "s");
}

#[test]
fn a_ninth_out_store_ends_its_link_and_none_are_joined() {
    let handle = Handle::default();
    let link = handle.start(0);
    assert!((0..8).all(|n| link.heard(store(n))));
    assert!(!link.heard(store(8)));
    let batch = handle.take();
    assert_eq!(batch.dropped.too_often, 1);
    assert_eq!(shape(&batch), "SSSSSSSS");
}

#[test]
fn a_newer_key_takes_the_place_of_a_waiting_one_but_not_across_an_out_store() {
    let handle = Handle::default();
    // No link is up.
    handle.submission_key(b"nobody's");
    assert_eq!(handle.take().dropped.frames, 1);
    let link = handle.start(0);
    handle.submission_key(b"one");
    assert!(link.heard(status(1)));
    handle.submission_key(b"two");
    assert!(link.heard(store(1)));
    handle.submission_key(b"three");
    let batch = handle.take();
    assert_eq!(shape(&batch), "ksSk");
    let keys: Vec<&[u8]> = batch
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Key(key) => Some(key.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(keys, [b"two".as_slice(), b"three"]);
}

#[test]
fn a_link_that_ends_leaves_only_its_out_stores() {
    let handle = Handle::default();
    let link = handle.start(0);
    assert!(link.heard(store(1)));
    assert!(link.heard(status(1)));
    handle.submission_key(b"key");
    handle.fill(1, Frame::Stop);
    drop(link);
    assert!(handle.slot_is_free());
    let batch = handle.take();
    assert!(batch.live.is_none() && batch.dropped.frames == 2);
    assert_eq!(shape(&batch), "S");
}

#[test]
fn a_replaced_link_says_and_gets_nothing_more() {
    let handle = Handle::default();
    let old = handle.start(0);
    let new = handle.start(0);
    handle.fill(1, Frame::Stop);
    assert!(handle.slot_is_free(), "a frame for the old link");
    handle.fill(2, Frame::Stop);
    assert!(poll(old.ask()).unwrap().is_none());
    old.written();
    assert!(old.heard(status(1)));
    assert!(poll(new.ask()).unwrap().is_some());
    let batch = handle.take();
    assert!(batch.live == Some(2) && batch.items.is_empty() && batch.dropped.frames == 1);
    // Its end does not end the new one.
    drop(old);
    assert!(poll(new.ask()).unwrap().is_some());
    new.written();
    assert_eq!(shape(&handle.take()), "w");
    new.written();
    assert!(handle.take().items.is_empty(), "written twice");
}

#[test]
fn another_edge_gets_a_link_that_drops_everything() {
    let handle = Handle::default();
    let first = handle.start(0);
    let other = handle.start(1);
    handle.fill(1, Frame::Stop);
    assert!(poll(other.ask()).unwrap().is_none());
    assert!((0..20).all(|n| other.heard(store(n))));
    other.written();
    let batch = handle.take();
    assert!(batch.live == Some(1) && batch.items.is_empty() && batch.dropped.frames == 20);
    drop(other);
    assert!(poll(first.ask()).unwrap().is_some(), "its end ends nothing");
}

#[test]
fn an_audit_head_is_counted_and_not_kept() {
    let handle = Handle::default();
    let head = AuditHead {
        seq: 1,
        hash: [0; 32],
    };
    handle.audit_head(head);
    let batch = handle.take();
    assert!(batch.items.is_empty() && batch.dropped.audit_heads == 1);
}

/// Counts its wakes.
#[derive(Default)]
struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

fn poll<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut context = Context::from_waker(std::task::Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

#[test]
fn ready_wakes_when_the_slot_is_filled_and_waits_after_a_written() {
    let handle = Handle::default();
    let link = handle.start(0);
    let woken = Arc::new(Woken::default());
    let waker = Arc::clone(&woken).into();
    let mut context = Context::from_waker(&waker);
    let mut ready = pin!(link.ready());
    assert!(ready.as_mut().poll(&mut context).is_pending());
    assert_eq!(woken.0.load(SeqCst), 0);
    handle.fill(1, Frame::Stop);
    assert_eq!(woken.0.load(SeqCst), 1);
    assert!(ready.as_mut().poll(&mut context).is_ready());
    // A frame that the link gave up is offered again.
    assert!(poll(link.ask()).unwrap().is_some());
    assert!(poll(link.ready()).is_some());
    link.written();
    assert!(poll(link.ready()).is_none());
    assert!(poll(link.ask()).unwrap().is_none());
    // The slot is full until the sender has heard it.
    assert!(!handle.slot_is_free());
    handle.free();
    assert!(handle.slot_is_free());
}

#[test]
fn a_wait_ends_with_news_and_not_only_after_its_time() {
    let handle = Handle::default();
    let started = Instant::now();
    handle.wait(Duration::from_millis(20));
    assert!(started.elapsed() >= Duration::from_millis(20));
    assert!(!handle.has_news());
    handle.woken(AccountId([1; 16]));
    assert!(handle.has_news());
    let started = Instant::now();
    handle.wait(Duration::from_secs(60));
    assert!(started.elapsed() < Duration::from_secs(30));
}

/// The old link's `ready`, polled late, does not take the place of the live link's waker.
#[test]
fn a_replaced_link_s_ready_keeps_no_waker() {
    let handle = Handle::default();
    let old = handle.start(0);
    let new = handle.start(0);
    let woken = Arc::new(Woken(AtomicUsize::new(0)));
    let waker = Arc::clone(&woken).into();
    let mut context = Context::from_waker(&waker);
    let mut ready = pin!(new.ready());
    assert!(ready.as_mut().poll(&mut context).is_pending());
    assert!(poll(old.ready()).is_none());
    handle.fill(2, Frame::Stop);
    assert_eq!(woken.0.load(SeqCst), 1);
}
