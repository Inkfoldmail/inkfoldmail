use inkfold_ingest::{LinksNotice, Notice, Why};

use crate::tools::*;

/// More than a link reads in one turn.
const FLOOD: usize = 1 << 22;

/// The edge does nothing, and the last open connection is closed.
async fn closes_after_120_s(vault: &Vault, begin: Instant) {
    while vault.open() == 1 {
        assert!(begin.elapsed() < seconds(200), "it never ends");
        sleep(Duration::from_millis(1)).await;
    }
    let took = begin.elapsed();
    assert!((seconds(120)..seconds(121)).contains(&took), "{took:?}");
}

#[test]
fn a_newer_link_ends_the_older_one_before_its_welcome() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.disk.hang();
        let mut old = vault.link(0).await;
        old.say(&record(1)).await;
        vault.disk.hanging(1).await;
        let mut new = vault.link(0).await;

        let log = vault.log();
        let closed = log.iter().position(|did| *did == (0, Did::Closed));
        let welcome = log.iter().position(|did| *did == (1, Did::Wrote));
        assert!(closed.unwrap() < welcome.unwrap(), "{log:?}");
        // A TLS stream would write in its shutdown.
        assert!(!vault.did(0).contains(&Did::Shut));

        // The copy waits for the commit of the first, and the old link hears nothing of it.
        new.say(&record(1)).await;
        new.only_pong().await;
        vault.disk.go_on();
        assert_eq!(new.hear().await, Said::Ack(1));
        new.only_pong().await;
        patiently(old.nothing_more()).await;
        assert_eq!(vault.disk.stored(), [1]);
        assert_eq!(vault.disk.most(), 1);
    });
}

/// Older is what the socket gave first, whenever its `Hello` comes.
#[test]
fn a_late_hello_on_an_older_connection_leaves_the_live_link() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut older = vault.connect(0);
        let mut slow = vault.connect_over(PIPE, Some(0), seconds(5));
        let mut live = vault.link(0).await;
        older.say(&HELLO).await;
        patiently(older.nothing_more()).await;
        slow.say(&HELLO).await;
        slow.nothing_more().await;
        for number in [0, 1] {
            assert!(!vault.did(number).contains(&Did::Wrote));
        }
        live.only_pong().await;
        assert_eq!(vault.notices(), []);
    });
}

/// The card closes it only for a later link that "is up already".
#[test]
fn an_older_connection_comes_up_when_the_later_link_has_ended() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut older = vault.connect(0);
        drop(vault.link(0).await);
        until(|| vault.open() == 1).await;
        older.greet().await;
        older.only_pong().await;
    });
}

/// It counts as up from its `Hello` on, although its `Welcome` is not taken yet.
#[test]
fn a_late_hello_leaves_a_link_that_still_writes_its_welcome() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut older = vault.connect(0);
        let mut live = vault.connect_over(1, Some(0), Duration::ZERO);
        live.say(&HELLO).await;
        sleep(seconds(1)).await;
        older.say(&HELLO).await;
        patiently(older.nothing_more()).await;
        live.welcome().await;
        live.only_pong().await;
    });
}

#[test]
fn a_peer_that_does_not_take_its_welcome_is_stuck_after_120_s() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut edge = vault.connect_over(1, Some(0), Duration::ZERO);
        edge.say(&HELLO).await;
        closes_after_120_s(&vault, Instant::now()).await;
    });
}

#[test]
fn a_link_replaced_within_30_s_of_its_last_byte_is_told() {
    for (quiet, told) in [
        (Duration::ZERO, true),
        (Duration::from_millis(29_900), true),
        (seconds(30), true),
        (Duration::from_millis(30_100), false),
    ] {
        paused(async {
            let mut vault = Vault::new(1, REAL);
            let mut old = vault.link(0).await;
            sleep(seconds(50)).await;
            old.only_pong().await;
            sleep(quiet).await;
            vault.link(0).await.only_pong().await;
            let expected = [LinksNotice::Replaced];
            assert_eq!(vault.notices(), expected[..usize::from(told)]);
        });
    }
}

/// Two hosts with one key close each other's link before the first `Ping`, which comes after 30 s. The last byte is
/// then that of the `Hello`.
#[test]
fn a_link_replaced_before_any_byte_follows_its_hello_is_told() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let _old = vault.link(0).await;
        let _new = vault.link(0).await;
        assert_eq!(vault.notices(), [LinksNotice::Replaced]);
    });
}

#[test]
fn a_link_that_the_edge_closed_is_not_replaced() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        drop(vault.link(0).await);
        until(|| vault.open() == 0).await;
        vault.link(0).await.only_pong().await;
        assert_eq!(vault.notices(), []);
    });
}

/// The answers to what came whole go out, then the stream is shut and not only dropped.
#[test]
fn a_link_that_ends_by_itself_is_shut_down() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.disk.hang();
        let mut edge = vault.link(0).await;
        edge.say(&record(1)).await;
        vault.disk.hanging(1).await;
        // A second `Hello`.
        edge.say(&HELLO).await;
        vault.disk.go_on();
        assert_eq!(edge.hear().await, Said::Ack(1));
        patiently(edge.nothing_more()).await;
        until(|| vault.open() == 0).await;
        assert_eq!(vault.did(0).last_chunk(), Some(&[Did::Shut, Did::Closed]));
    });
}

/// The time for it is that of a write that is stuck. A link that is stuck already does not get it again.
#[test]
fn a_shutdown_that_hangs_ends_after_120_s_and_holds_up_no_newer_link() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.shutdown_hangs = true;
        let mut ended = vault.link(0).await;
        ended.say(&HELLO).await;
        until(|| vault.did(0).contains(&Did::Shut)).await;
        assert_eq!(vault.open(), 1);
        let mut new = vault.link(0).await;
        new.only_pong().await;
        assert_eq!(vault.open(), 1);
        // The older one had ended by itself.
        assert_eq!(vault.notices(), []);

        let begin = Instant::now();
        new.say(&HELLO).await;
        closes_after_120_s(&vault, begin).await;

        let mut stuck = vault.connect_over(6, Some(0), Duration::ZERO);
        stuck.greet().await;
        let begin = Instant::now();
        for _ in 0..3 {
            stuck.say(&PING).await;
        }
        closes_after_120_s(&vault, begin).await;
        assert!(!vault.did(2).contains(&Did::Shut));
    });
}

#[test]
fn two_edges_have_four_places_each_and_neither_ends_the_others_link() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        vault.disk.hang();
        let mut one = vault.link(0).await;
        let mut two = vault.link(1).await;
        for id in 1..=4 {
            one.say(&record(id)).await;
            two.say(&record(10 + id)).await;
        }
        vault.disk.hanging(8).await;
        one.only_pong().await;
        // The places of the first edge are full on its next link too, and the second has not lost its own.
        let mut one = vault.link(0).await;
        one.say(&record(5)).await;
        assert_eq!(one.hear().await, Said::Nack(5, 5));
        two.only_pong().await;
        vault.disk.go_on();
        let mut acks = Vec::new();
        for _ in 0..4 {
            acks.push(two.hear().await);
        }
        acks.sort_unstable();
        assert_eq!(acks, [11, 12, 13, 14].map(Said::Ack));
        let told = [
            LinksNotice::Replaced,
            LinksNotice::Link(Notice::Refused(Why::TryAgain)),
        ];
        assert_eq!(vault.notices(), told);
    });
}

/// Tokio gives one task a bounded number of reads for a turn. An edge that always has something to read must not take
/// them from the others, whichever of them came first.
#[test]
fn an_edge_that_sends_without_end_does_not_silence_another() {
    for flooding in [0, 1] {
        paused(async {
            let mut vault = Vault::new(3, REAL);
            let mut links = Vec::new();
            for edge in [0, 1] {
                let mut link = vault.connect_over(FLOOD, Some(edge), Duration::ZERO);
                link.greet().await;
                links.push(link);
            }
            let flood = links.remove(flooding);
            let mut other = links.remove(0);
            let (mut heard, mut say) = tokio::io::split(flood.stream);
            tokio::spawn(async move {
                let pings = PING.repeat(FLOOD / 5);
                while say.write_all(&pings).await.is_ok() {}
            });
            tokio::spawn(async move {
                let mut pongs = vec![0; FLOOD];
                while heard.read(&mut pongs).await.is_ok_and(|read| read > 0) {}
            });
            for _ in 0..20 {
                other.only_pong().await;
            }
            // A new link comes up too.
            vault.link(2).await.only_pong().await;
        });
    }
}

#[test]
fn everything_is_closed_when_the_caller_drops_it() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.disk.hang();
        let mut link = vault.link(0).await;
        link.say(&record(1)).await;
        vault.disk.hanging(1).await;
        let mut start = vault.connect(0);
        sleep(seconds(1)).await;
        vault.running.abort();
        patiently(link.nothing_more()).await;
        patiently(start.nothing_more()).await;
        assert_eq!(vault.open(), 0);
        // A commit goes on.
        vault.disk.go_on();
        until(|| vault.disk.stored() == [1]).await;
    });
}
