//! On a real Tokio runtime with its real clock (owed by card T10).

use std::sync::OnceLock;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

use super::*;

/// Runs one session to its end and gives the moment of its last `250`.
async fn session(edge: &'static Edge<&'static FakeDns, &'static FakeDns>) -> (Instant, Results) {
    let (mut client, server) = duplex(4096);
    let mut layer = edge.layer();
    let world = edge.world.clone();
    // A task of its own, so its future is `Send`.
    let task = tokio::spawn(async move {
        serve(
            &settings(),
            PEER,
            server,
            &mut FakeRecipients(world),
            &mut layer,
            &mut NoTls(PhantomData),
        )
        .await;
    });
    let commands = OPEN.join("\r\n");
    let message = signed();
    let chunk = format!("{commands}\r\nBDAT {} LAST\r\n{message}", message.len());
    client.write_all(chunk.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    while !got.ends_with(b"250 2.6.0\r\n") {
        got.push(client.read_u8().await.unwrap());
    }
    let stored = Instant::now();
    drop(client);
    task.await.unwrap();
    (stored, edge.results())
}

/// A task needs an edge that lives as long as the process, as the product's will.
type Lasting = (
    OnceLock<FakeDns>,
    OnceLock<Edge<&'static FakeDns, &'static FakeDns>>,
);
static LATE: Lasting = (OnceLock::new(), OnceLock::new());
static QUICK: Lasting = (OnceLock::new(), OnceLock::new());

#[test]
fn a_late_resolver_holds_up_only_its_own_session() {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    let runtime = builder.enable_time().build().unwrap();
    runtime.block_on(async {
        let late = LATE.1.get_or_init(|| {
            let late = Duration::from_millis(50);
            Edge::new(LATE.0.get_or_init(|| FakeDns { late, ..football() }))
        });
        let quick = QUICK
            .1
            .get_or_init(|| Edge::new(QUICK.0.get_or_init(football)));
        let started = Instant::now();
        let both = async { (tokio::spawn(session(late)), tokio::spawn(session(quick))) };
        let (late, quick) = both.await;
        let limit = Duration::from_secs(30);
        let (late, late_results) = timeout(limit, late).await.unwrap().unwrap();
        let (quick, quick_results) = timeout(limit, quick).await.unwrap().unwrap();
        assert!(quick < late);
        assert!(late - started >= Duration::from_millis(250), "five answers");
        for results in [late_results, quick_results] {
            assert_eq!(results.spf.result, SpfResult::Pass);
            assert_eq!(results.dmarc.result, DmarcResult::Pass);
        }
    });
}
