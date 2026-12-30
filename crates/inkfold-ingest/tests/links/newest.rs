use inkfold_ingest::{LinksNotice, Notice, Why};

use crate::tools::*;

#[test]
fn a_newer_link_ends_the_older_one_before_its_welcome() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.disk.hang();
        let mut old = vault.link(0).await;
        old.say(&record(1).concat()).await;
        vault.disk.hanging(1).await;
        let mut new = vault.link(0).await;

        let log = vault.log();
        let closed = log.iter().position(|did| *did == (0, Did::Closed));
        let welcome = log.iter().position(|did| *did == (1, Did::Wrote));
        assert!(closed.unwrap() < welcome.unwrap(), "{log:?}");
        // A TLS stream would write in its shutdown.
        assert!(!vault.did(0).contains(&Did::Shut));

        // The copy waits for the commit of the first, and the old link hears nothing of it.
        new.say(&record(1).concat()).await;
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
        let begin = Instant::now();
        let mut edge = vault.connect_over(1, Some(0), Duration::ZERO);
        edge.say(&HELLO).await;
        while vault.open() == 1 {
            sleep(Duration::from_millis(1)).await;
        }
        let took = begin.elapsed();
        assert!((seconds(120)..seconds(121)).contains(&took), "{took:?}");
    });
}

#[test]
fn a_link_replaced_within_30_s_of_its_last_byte_is_told() {
    for (quiet, told) in [
        (Duration::ZERO, true),
        (Duration::from_millis(29_900), true),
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
        edge.say(&record(1).concat()).await;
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

#[test]
fn two_edges_have_four_places_each_and_neither_ends_the_others_link() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        vault.disk.hang();
        let mut one = vault.link(0).await;
        let mut two = vault.link(1).await;
        for id in 1..=4 {
            one.say(&record(id).concat()).await;
            two.say(&record(10 + id).concat()).await;
        }
        vault.disk.hanging(8).await;
        one.only_pong().await;
        // The places of the first edge are full on its next link too, and the second has not lost its own.
        let mut one = vault.link(0).await;
        one.say(&record(5).concat()).await;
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
            let (mut one, mut two) = (vault.link(0).await, vault.link(1).await);
            let (flood, other) = if flooding == 0 {
                (one, &mut two)
            } else {
                (two, &mut one)
            };
            let _flood = tokio::spawn(async move {
                let (mut heard, mut say) = tokio::io::split(flood.stream);
                let pings = PING.repeat(1000);
                let mut buffer = vec![0; PIPE];
                loop {
                    tokio::select! {
                        written = tokio::io::AsyncWriteExt::write(&mut say, &pings) => {
                            written.unwrap();
                        }
                        read = heard.read(&mut buffer) => assert!(read.unwrap() > 0),
                    }
                }
            });
            for _ in 0..100 {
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
        link.say(&record(1).concat()).await;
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
