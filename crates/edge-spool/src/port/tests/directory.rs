//! Card T15k: the Directory beside the records, over the real port and link.

use std::sync::Arc;

use inkfold_evp::Directory;

use super::*;
use crate::routes::tests::{Folder, NOW, container, says};
use crate::routes::{HOST, Host, work};

/// Test 10, the link's half: while the worker is held up in a check, the link reads on, a record goes to the vault,
/// is answered and deleted, and a `Pong` passes. Nothing of the Directory runs on the task of the link.
#[test]
fn records_pass_while_the_worker_is_held_up() {
    static HELD: AtomicBool = AtomicBool::new(true);
    static ASKED: AtomicBool = AtomicBool::new(false);
    paused(async {
        let folder = Folder::new();
        let held = Host {
            clock: || {
                ASKED.store(true, Ordering::SeqCst);
                let began = std::time::Instant::now();
                while HELD.load(Ordering::SeqCst) && began.elapsed() < seconds(60) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Some(seconds(NOW))
            },
            ..HOST
        };
        let edge = Edge::start(World::new());
        edge.store([(key(1, 1), 1000)]);
        let routes = Arc::new(folder.routes(held));
        let worker = tokio::spawn(work(routes, edge.port.directories()));
        let mut link = new_link();
        let run = edge.connect(&mut link, PIPE, async |mut vault| {
            let say = |version| {
                bytes(VaultToEdge::Directory(Directory {
                    signed: &container(says(version)),
                }))
            };
            vault.say(&say(NOW - 1)).await;
            spin(|| ASKED.load(Ordering::SeqCst)).await;
            vault.say(&say(NOW)).await;
            vault.say(&pong()).await;
            let record = vault.record().await.unwrap();
            vault.commit(record);
            vault.ack(record).await;
            spin(|| edge.world.dir.is_empty()).await;
            assert_eq!(folder.stored(), None, "it is still held up");
            HELD.store(false, Ordering::SeqCst);
            spin(|| folder.stored() == Some(container(says(NOW)))).await;
        });
        let (ended, ()) = edge.beside_work(run).await;
        assert_eq!(ended.why, End::Closed);
        worker.abort();
    });
}
