//! Card T15m, test 10: a `KeyBundle` beside the records, over the real port and link.

use std::sync::Arc;

use inkfold_evp::KeyBundle;

use super::*;
use crate::keys::tests::{ANN, Folder, NOW, bundle, says};
use crate::keys::work;
use crate::routes::{HOST, Host};

/// While a write hangs, the link reads on, a record goes to the vault, is answered and deleted, and a `Pong` passes.
/// The runtime has one thread, so a write on it would stop all of this.
#[test]
fn records_pass_while_the_write_of_a_key_bundle_hangs() {
    static HELD: AtomicBool = AtomicBool::new(true);
    static WRITING: AtomicBool = AtomicBool::new(false);
    paused(async {
        let folder = Folder::new();
        let held = Host {
            clock: || Some(seconds(NOW)),
            write: |file, bytes| {
                WRITING.store(true, Ordering::SeqCst);
                let began = std::time::Instant::now();
                while HELD.load(Ordering::SeqCst) && began.elapsed() < seconds(60) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                (HOST.write)(file, bytes)
            },
            ..HOST
        };
        let edge = Edge::start(World::new());
        edge.store([(key(1, 1), 1000)]);
        let keys = Arc::new(folder.keys(held));
        let worker = tokio::spawn(work(Arc::clone(&keys)));
        let edge = edge.sealing_to(keys);
        let new = bundle(says(ANN, 1));
        let mut link = new_link();
        let run = edge.connect(&mut link, PIPE, async |mut vault| {
            vault
                .say(&bytes(VaultToEdge::KeyBundle(KeyBundle { signed: &new })))
                .await;
            spin(|| WRITING.load(Ordering::SeqCst)).await;
            vault.say(&pong()).await;
            let record = vault.record().await.unwrap();
            vault.commit(record);
            vault.ack(record).await;
            spin(|| edge.world.dir.is_empty()).await;
            assert_eq!(folder.stored(ANN), None, "it is still held up");
            HELD.store(false, Ordering::SeqCst);
            spin(|| folder.stored(ANN) == Some(new.clone())).await;
        });
        let (ended, ()) = edge.beside_work(run).await;
        assert_eq!(ended.why, End::Closed);
        worker.abort();
    });
}
