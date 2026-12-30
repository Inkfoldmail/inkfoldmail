use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use super::*;
use crate::fakes::{Call, FakeDoor, FakeStore, MINE, NEW_BLOB, OTHER, named};

/// 72 MiB, written out.
const LIMIT: u64 = 75_497_472;

/// Counts the calls and is empty.
#[derive(Default)]
struct Untouched(usize);

impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0 += 1;
        Ok(0)
    }
}

struct Failing(&'static str);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other(self.0))
    }
}

struct Panicking;

impl Read for Panicking {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("the reader panics")
    }
}

/// Says that the store reads it, and ends when the other side of `leave` is dropped.
struct Gate {
    entered: Sender<()>,
    leave: Receiver<()>,
}

impl Read for Gate {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.entered.send(()).unwrap();
        assert!(self.leave.recv().is_err());
        Ok(0)
    }
}

fn stored(size: u64) -> Stored {
    let blob = NEW_BLOB;
    Stored { blob, size }
}

fn empty_upload(
    places: &Places<AccountId>,
    store: &FakeStore,
    account: AccountId,
) -> Result<Stored, Refusal> {
    let door = FakeDoor::of(account);
    upload(&door, places, store, named(account), None, &mut io::empty())
}

fn assert_one_place_is_free(places: &Places<AccountId>) {
    let last = places.take(MINE);
    assert!(last.is_some(), "no place is free");
    assert!(places.take(MINE).is_none(), "more than one place is free");
}

/// Each case also gives every later step a reason to refuse, so the answer shows which step came first.
#[test]
fn the_door_then_the_length_then_a_place_and_only_then_the_body() {
    let over = Some(LIMIT + 1);
    for (door, name, declared, refusal) in [
        (FakeDoor::without_device(), MINE, over, Refusal::NoDevice),
        (FakeDoor::of(MINE), OTHER, over, Refusal::NotYourAccount),
        (FakeDoor::of(MINE), MINE, over, Refusal::TooLarge),
        (FakeDoor::of(MINE), MINE, None, Refusal::TooManyUploads),
    ] {
        let (places, store) = (Places::new(PER_ACCOUNT), FakeStore::default());
        // Under both names of an account: a place taken before the door answered could only use the other one.
        let accounts = [MINE, OTHER, named(MINE), named(OTHER)];
        let _all = accounts.map(|account| [account; 4].map(|a| places.take(a).unwrap()));
        let mut body = Untouched::default();
        let answer = upload(&door, &places, &store, named(name), declared, &mut body);
        assert_eq!(answer, Err(refusal));
        assert_eq!(door.asked(), [named(name)]);
        assert_eq!(body.0, 0, "{refusal}");
        assert_eq!(store.calls(), [], "{refusal}");
    }
}

#[test]
fn the_store_gets_the_account_that_the_door_gave() {
    let store = FakeStore::default();
    assert_eq!(
        empty_upload(&Places::new(PER_ACCOUNT), &store, MINE),
        Ok(stored(0))
    );
    assert_eq!(store.calls(), [Call::Put(MINE)]);
}

#[test]
fn a_place_is_counted_for_the_account_that_the_door_gave() {
    let (places, store) = (Places::new(PER_ACCOUNT), FakeStore::default());
    let full = [MINE; 4].map(|account| places.take(account).unwrap());
    let too_many = Err(Refusal::TooManyUploads);
    assert_eq!(empty_upload(&places, &store, MINE), too_many);
    drop(full);
    let _under_the_name = [named(MINE); 4].map(|account| places.take(account).unwrap());
    assert_eq!(empty_upload(&places, &store, MINE), Ok(stored(0)));
}

#[test]
fn a_declared_length_may_reach_the_limit_and_not_pass_it() {
    for (declared, reads, expected) in [
        (LIMIT - 1, 1, Ok(stored(0))),
        (LIMIT, 1, Ok(stored(0))),
        (LIMIT + 1, 0, Err(Refusal::TooLarge)),
        (u64::MAX, 0, Err(Refusal::TooLarge)),
    ] {
        let (door, places, store) = (
            FakeDoor::of(MINE),
            Places::new(PER_ACCOUNT),
            FakeStore::default(),
        );
        let mut body = Untouched::default();
        let name = named(MINE);
        let answer = upload(&door, &places, &store, name, Some(declared), &mut body);
        assert_eq!(answer, expected, "{declared}");
        assert_eq!(body.0, reads, "{declared}");
    }
}

#[test]
fn the_body_may_reach_the_limit_and_not_pass_it_whatever_was_declared() {
    for declared in [None, Some(0), Some(1)] {
        for (size, expected) in [
            (LIMIT, Ok(stored(LIMIT))),
            (LIMIT + 1, Err(Refusal::TooLarge)),
        ] {
            let (door, places, store) = (
                FakeDoor::of(MINE),
                Places::new(PER_ACCOUNT),
                FakeStore::default(),
            );
            let mut body = io::repeat(7).take(size);
            let answer = upload(&door, &places, &store, named(MINE), declared, &mut body);
            assert_eq!(answer, expected, "{size} bytes, declared {declared:?}");
        }
    }
}

#[test]
fn four_uploads_run_and_a_fifth_is_refused_until_one_ends() {
    for first_to_end in 0..4 {
        let (door, places, store) = (
            FakeDoor::of(MINE),
            Places::new(PER_ACCOUNT),
            FakeStore::default(),
        );
        thread::scope(|scope| {
            let (entered, inside) = mpsc::channel();
            let start = || {
                let (end, leave) = mpsc::channel();
                let entered = entered.clone();
                let mut body = Gate { entered, leave };
                let (door, places, store) = (&door, &places, &store);
                let running =
                    scope.spawn(move || upload(door, places, store, named(MINE), None, &mut body));
                inside.recv_timeout(Duration::from_secs(10)).unwrap();
                (end, running)
            };
            let too_many = Err(Refusal::TooManyUploads);
            let mut running = vec![start(), start(), start(), start()];
            assert_eq!(empty_upload(&places, &store, MINE), too_many);
            assert_eq!(empty_upload(&places, &store, OTHER), Ok(stored(0)));

            let (end, ended) = running.remove(first_to_end);
            drop(end);
            assert_eq!(ended.join().unwrap(), Ok(stored(0)));
            running.push(start());
            assert_eq!(empty_upload(&places, &store, MINE), too_many);
        });
        assert!(places.running().is_empty(), "nothing is kept of an account");
    }
}

#[test]
fn many_threads_never_have_more_than_four_uploads_at_once() {
    let most = Arc::new(AtomicUsize::new(0));
    let (now, seen) = (AtomicUsize::new(0), Arc::clone(&most));
    let store = FakeStore {
        then: Box::new(move || {
            seen.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            thread::yield_now();
            now.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        }),
        ..FakeStore::default()
    };
    let places = Places::new(PER_ACCOUNT);
    thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                for _ in 0..200 {
                    let answer = empty_upload(&places, &store, MINE);
                    assert!(answer == Ok(stored(0)) || answer == Err(Refusal::TooManyUploads));
                }
            });
        }
    });
    assert!((1..=4).contains(&most.load(Ordering::SeqCst)));
    assert!(places.running().is_empty());
}

#[test]
fn an_upload_that_ends_badly_gives_its_place_back() {
    for refusal in [
        Refusal::TooLarge,
        Refusal::OverQuota,
        Refusal::NoSpace,
        Refusal::BodyFailed,
        Refusal::StoreFailed,
    ] {
        let places = Places::new(PER_ACCOUNT);
        let store = FakeStore {
            then: Box::new(move || Err(refusal)),
            ..FakeStore::default()
        };
        assert_eq!(empty_upload(&places, &store, MINE), Err(refusal));
        assert!(places.running().is_empty(), "{refusal}");
    }
}

#[test]
fn a_panic_in_the_store_gives_the_place_back() {
    let places = Places::new(PER_ACCOUNT);
    let store = FakeStore {
        then: Box::new(|| panic!("the store panics")),
        ..FakeStore::default()
    };
    let _three = [MINE; 3].map(|account| places.take(account).unwrap());
    let ended = catch_unwind(AssertUnwindSafe(|| empty_upload(&places, &store, MINE)));
    assert!(ended.is_err());
    assert_one_place_is_free(&places);
    assert_eq!(
        empty_upload(&places, &FakeStore::default(), MINE),
        Ok(stored(0))
    );
}

#[test]
fn a_panic_in_the_reader_gives_the_place_back() {
    let (door, places, store) = (
        FakeDoor::of(MINE),
        Places::new(PER_ACCOUNT),
        FakeStore::default(),
    );
    let _three = [MINE; 3].map(|account| places.take(account).unwrap());
    let ended = catch_unwind(AssertUnwindSafe(|| {
        upload(&door, &places, &store, named(MINE), None, &mut Panicking)
    }));
    assert!(ended.is_err());
    assert_eq!(store.calls(), [Call::Put(MINE)]);
    assert_one_place_is_free(&places);
}

#[test]
fn a_panic_with_the_table_in_hand_does_not_close_the_uploads() {
    let places = Places::new(PER_ACCOUNT);
    let three = [MINE; 3].map(|account| places.take(account).unwrap());
    let ended = catch_unwind(AssertUnwindSafe(|| {
        let _table = places.running();
        panic!("the table is locked");
    }));
    assert!(ended.is_err());
    assert!(places.running.is_poisoned());
    assert_one_place_is_free(&places);
    let store = FakeStore::default();
    assert_eq!(empty_upload(&places, &store, MINE), Ok(stored(0)));
    drop(three);
    assert!(places.running().is_empty());
}

#[test]
fn a_body_that_fails_gives_no_id_and_its_place_back() {
    for bytes in [0, 50_000, 100_000] {
        let (door, places, store) = (
            FakeDoor::of(MINE),
            Places::new(PER_ACCOUNT),
            FakeStore::default(),
        );
        let mut body = io::repeat(7).take(bytes).chain(Failing("cut off"));
        let declared = Some(100_000);
        let answer = upload(&door, &places, &store, named(MINE), declared, &mut body);
        assert_eq!(answer, Err(Refusal::BodyFailed), "after {bytes} bytes");
        assert!(places.running().is_empty(), "after {bytes} bytes");
    }
}

#[test]
fn inv_7_a_refusal_shows_nothing_of_the_reader_s_error() {
    let (door, places, store) = (
        FakeDoor::of(MINE),
        Places::new(PER_ACCOUNT),
        FakeStore::default(),
    );
    let mut body = Failing("canary-7f3a");
    let refusal = upload(&door, &places, &store, named(MINE), None, &mut body).unwrap_err();
    assert_eq!(refusal.to_string(), "the body failed");
    assert_eq!(format!("{refusal:?}"), "BodyFailed");
}

/// What the Session says and what the store is told are one number.
#[test]
fn the_most_bytes_are_those_of_the_session() {
    assert_eq!(
        usize::try_from(MOST_BYTES),
        Ok(inkfold_jmap::MAX_SIZE_UPLOAD)
    );
}
