//! Connected disposable fixtures for SCR-215 receive adjacency.

use std::future::{Future, pending, ready};
use std::sync::Mutex;

use inkfold_evp::{DeviceList, KeyBundle};
use tokio::io::{AsyncWriteExt, duplex};
use tokio::join;

use super::*;

#[derive(Debug, PartialEq, Eq)]
enum Received {
    Bundle(Vec<u8>),
    Pair(Vec<u8>, Vec<u8>),
}

#[derive(Default)]
struct Witness(Mutex<Vec<Received>>);

impl Port for Witness {
    type Record = ();
    type Sent = ();

    async fn next(&self) -> Key {
        pending().await
    }
    fn read(&self, _: Key) -> impl Future<Output = Result<(), NotRead>> + Send {
        ready(Err(NotRead::Record))
    }
    fn deliver(
        &self,
        (): (),
        _: &AtomicBool,
        _: &mut (impl AsyncWrite + Unpin + Send),
    ) -> impl Future<Output = Result<Option<()>, NotWhole>> + Send {
        ready(Err(NotWhole::Record))
    }
    fn delivered(&self, (): ()) {
        panic!("unexpected delivery acknowledgment")
    }
    async fn stopped(&self) {
        pending::<()>().await;
    }
    fn key_bundle(&self, signed: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push(Received::Bundle(signed.to_vec()));
    }
    fn device_pair(&self, list: &[u8], bundle: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push(Received::Pair(list.to_vec(), bundle.to_vec()));
    }
    fn directory(&self, _: &[u8]) {}
    fn out_link(&self, _: bool) {}
    fn out_frame(&self, _: &VaultToEdge<'_>) -> Result<(), FrameError> {
        panic!("unexpected submission frame")
    }
    async fn out_room(&self) {}
    async fn out_next(&self) -> OutFrame {
        pending().await
    }
}

async fn exchange(link: &mut Link, witness: &Witness, frames: &[VaultToEdge<'_>]) -> End {
    let (mut fixture, spool) = duplex(8192);
    let mut bytes = Vec::new();
    for frame in frames {
        frame.write(&mut bytes).unwrap();
    }
    let ((), ended) = join!(
        async move {
            fixture.write_all(&bytes).await.unwrap();
        },
        link.serve(spool, witness, &|_| {})
    );
    ended.why
}

fn new_link() -> Link {
    Link::new(
        16,
        7,
        Times {
            frame: Duration::from_secs(5),
            ping_every: Duration::from_secs(120),
            silent: Duration::from_secs(120),
        },
    )
}

#[tokio::test]
async fn device_flight_receives_only_the_immediately_preceding_list_and_drops_it_on_reconnect() {
    let mut link = new_link();
    let witness = Witness::default();
    let first = [1; 247];
    let second = [2; 247];
    let signed = [3; 68];
    let first_list = VaultToEdge::DeviceList(DeviceList { signed: &first });
    let second_list = VaultToEdge::DeviceList(DeviceList { signed: &second });
    let bundle = VaultToEdge::KeyBundle(KeyBundle { signed: &signed });
    assert_eq!(
        exchange(
            &mut link,
            &witness,
            &[
                first_list,
                second_list,
                bundle,
                first_list,
                VaultToEdge::Pong,
                bundle,
                first_list
            ]
        )
        .await,
        End::Closed
    );
    assert_eq!(
        exchange(&mut link, &witness, &[bundle, first_list, bundle]).await,
        End::Closed
    );
    assert_eq!(
        *witness.0.lock().unwrap(),
        [
            Received::Pair(second.to_vec(), signed.to_vec()),
            Received::Bundle(signed.to_vec()),
            Received::Bundle(signed.to_vec()),
            Received::Pair(first.to_vec(), signed.to_vec())
        ]
    );
}

#[tokio::test]
async fn device_flight_refuses_an_out_of_bounds_paired_bundle_but_not_a_bare_bundle() {
    let mut link = new_link();
    let witness = Witness::default();
    let list = VaultToEdge::DeviceList(DeviceList { signed: &[1; 247] });
    let bare = VaultToEdge::KeyBundle(KeyBundle { signed: &[2; 67] });
    assert_eq!(
        exchange(&mut link, &witness, &[list, bare]).await,
        End::Refused(FrameError::Length)
    );
    assert!(witness.0.lock().unwrap().is_empty());
    assert_eq!(exchange(&mut link, &witness, &[bare]).await, End::Closed);
    assert_eq!(*witness.0.lock().unwrap(), [Received::Bundle(vec![2; 67])]);
}
