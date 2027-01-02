//! Connected disposable fixtures for the vault writer's SCR-215 offer.

use super::*;
use inkfold_evp::{DeviceList, KeyBundle};
use std::future::pending;
use std::sync::atomic::AtomicUsize;
use tokio::time::timeout;

const LIST: [u8; 247] = [7; 247];
const BUNDLE: [u8; 68] = [8; 68];

struct Flight {
    allow: bool,
    bundle_size: usize,
    stale_first: bool,
    asked: AtomicUsize,
    written: AtomicUsize,
}

impl OwnLink for Flight {
    async fn ready(&self) {
        if self.asked.load(Ordering::Relaxed) > usize::from(self.stale_first) {
            pending::<()>().await;
        }
    }

    async fn ask(&self) -> Option<OwnFrame> {
        let attempt = self.asked.fetch_add(1, Ordering::Relaxed);
        if self.stale_first {
            if attempt > 0 {
                return None;
            }
            sleep(seconds(5)).await;
        }
        self.allow.then(|| OwnFrame::DevicePair {
            list: LIST.to_vec(),
            bundle: vec![8; self.bundle_size],
        })
    }

    fn heard(&self, _: OutSaid) -> bool {
        true
    }

    fn written(&self) {
        self.written.fetch_add(1, Ordering::Relaxed);
    }
}

fn start_flight(
    pipe: usize,
    allow: bool,
    bundle_size: usize,
    stale_first: bool,
) -> (DuplexStream, Arc<Flight>, JoinHandle<End>) {
    let (edge, stream) = duplex(pipe);
    let flight = Arc::new(Flight {
        allow,
        bundle_size,
        stale_first,
        asked: AtomicUsize::new(0),
        written: AtomicUsize::new(0),
    });
    let own = Arc::clone(&flight);
    let task = tokio::spawn(async move {
        let vault = Vault::new(Arc::new(Shelf::default()));
        serve(
            stream,
            &vault.work,
            &vault.take,
            &*vault.port,
            &*own,
            &|_| {},
            vault.migration.subscribe(),
            REAL,
        )
        .await
    });
    (edge, flight, task)
}

fn frames() -> (Vec<u8>, Vec<u8>) {
    let mut list = Vec::new();
    let mut bundle = Vec::new();
    VaultToEdge::DeviceList(DeviceList { signed: &LIST })
        .write(&mut list)
        .unwrap();
    VaultToEdge::KeyBundle(KeyBundle { signed: &BUNDLE })
        .write(&mut bundle)
        .unwrap();
    (list, bundle)
}

#[test]
fn pair_flight_is_adjacent_and_completed_only_after_both_frames() {
    paused(async {
        let (list, bundle) = frames();
        let (mut edge, flight, _task) = start_flight(list.len(), true, BUNDLE.len(), false);
        let mut first = [0];
        edge.read_exact(&mut first).await.unwrap();
        edge.write_all(&PING).await.unwrap();
        assert_eq!(flight.written.load(Ordering::Relaxed), 0);
        let mut rest = vec![0; list.len() + bundle.len() - 1 + PING.len()];
        edge.read_exact(&mut rest).await.unwrap();
        assert_eq!(first[0], list[0]);
        let expected = [&list[1..], &bundle, &[0, 0, 0, 1, 0x88]].concat();
        assert_eq!(rest, expected);
        assert_eq!(flight.asked.load(Ordering::Relaxed), 1);
        assert_eq!(flight.written.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn pair_flight_deadline_does_not_restart_after_the_first_frame() {
    paused(async {
        let (list, _) = frames();
        let (mut edge, flight, task) = start_flight(list.len(), true, BUNDLE.len(), false);
        assert_eq!(task.await.unwrap(), End::OwnLate);
        assert_eq!(flight.written.load(Ordering::Relaxed), 0);
        let mut arrived = Vec::new();
        edge.read_to_end(&mut arrived).await.unwrap();
        assert_eq!(arrived, list);
    });
}

#[test]
fn denied_or_out_of_bounds_pair_flight_offers_neither_frame() {
    for (allow, size) in [(false, BUNDLE.len()), (true, 67), (true, 16_385)] {
        paused(async {
            let (mut edge, flight, _task) = start_flight(64, allow, size, false);
            let mut byte = [0];
            assert!(
                timeout(seconds(1), edge.read_exact(&mut byte))
                    .await
                    .is_err()
            );
            assert_eq!(flight.asked.load(Ordering::Relaxed), 1);
            assert_eq!(flight.written.load(Ordering::Relaxed), 0);
        });
    }
}

#[test]
fn stale_unstarted_pair_flight_requires_a_fresh_answer() {
    paused(async {
        let (mut edge, flight, _task) = start_flight(512, true, BUNDLE.len(), true);
        let mut byte = [0];
        assert!(
            timeout(seconds(6), edge.read_exact(&mut byte))
                .await
                .is_err()
        );
        assert_eq!(flight.asked.load(Ordering::Relaxed), 2);
        assert_eq!(flight.written.load(Ordering::Relaxed), 0);
    });
}
