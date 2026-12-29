//! What goes out, and when.

use std::collections::BTreeSet;
use std::sync::Arc;

use inkfold_evp::{Key, Uuid};
use tokio::io::{AsyncReadExt, BufWriter, join};
use tokio::time::{Instant, sleep};

use super::fakes::{
    Body, FakePort, ONLY_FRAMES, SMALL, TICK, Vault, ack, key, link, paused, pong, seconds, soon,
    start,
};
use crate::link::{End, Link};

const PIPE: usize = 8192;

#[test]
fn a_fifth_record_waits_for_an_answer_and_a_refused_one_for_its_time() {
    paused(async {
        let mut vault = start(1..=5, PIPE);
        assert_eq!(vault.records(4).await, [1, 2, 3, 4]);
        sleep(seconds(3600)).await;
        assert_eq!(vault.port.begun(), 0);
        vault.ack(1).await;
        assert_eq!(vault.record().await, 5);

        for (record, retry_after_s, waits) in [(2, 0, seconds(5)), (3, 60, seconds(60))] {
            let refused = Instant::now();
            vault.nack(record, retry_after_s).await;
            assert_eq!(vault.record().await, record);
            let waited = refused.elapsed();
            assert!((waits..waits + TICK).contains(&waited), "{waited:?}");
        }
        assert_eq!(vault.port.delivered(), [1]);
        assert_eq!(vault.close().await.1.not_in_flight, 0);
    });
}

/// The vault writes more than the pipe holds while the edge does the same. Each has to read meanwhile.
#[test]
fn a_long_body_and_many_frames_do_not_block_each_other() {
    paused(async {
        let mut vault = start([], 64);
        let size = 1 << 20;
        vault.port.body(2, Body { size, ..SMALL });
        vault.port.add([1, 2]);
        assert_eq!(vault.record().await, 1);
        vault.say(&pong().repeat(100)).await;
        vault.ack(1).await;
        assert_eq!(vault.record().await, 2);
        vault.ack(2).await;
        sleep(TICK).await;
        assert_eq!(vault.port.delivered(), [1, 2]);
        assert_eq!(vault.close().await.1.not_in_flight, 0);
    });
}

/// A stream that buffers, as TLS may, would keep the end of a record back.
#[test]
fn a_record_is_flushed_out_of_a_stream_that_buffers() {
    paused(async {
        let port = Arc::new(FakePort::default());
        port.add([1]);
        let buffered = |input, output| join(input, BufWriter::new(output));
        let mut vault = Vault::connect_over(link(), &port, PIPE, buffered);
        assert_eq!(vault.record().await, 1);
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [1]);
    });
}

/// SCR-042, open point 1: the deletion after the `Ack` failed, so the port gives the record again.
#[test]
fn a_record_whose_deletion_failed_goes_again() {
    paused(async {
        let mut vault = start([1, 2], PIPE);
        let port = Arc::clone(&vault.port);
        assert_eq!(vault.records(2).await, [1, 2]);
        vault.ack(1).await;
        sleep(seconds(60)).await;
        port.add([1]);
        assert_eq!(vault.record().await, 1);
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [1, 1]);

        // And over the next connection, where 2 was lost and waits its step.
        let (link, ended) = vault.close().await;
        assert_eq!(ended.not_in_flight, 0);
        port.add([1]);
        let mut vault = Vault::connect(link, &port, PIPE);
        assert_eq!(vault.records(2).await, [1, 2]);
        vault.ack(1).await;
        vault.ack(2).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [1, 1, 1, 2]);
        assert_eq!(vault.close().await.1.not_in_flight, 0);
    });
}

/// The port is asked for records while one is being written, and only for as many as there is room for.
#[test]
fn records_are_taken_from_the_port_while_there_is_room() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let takes = seconds(100);
        port.body(1, Body { takes, ..SMALL });
        // The second 1 is there already, and changes nothing.
        port.add([1, 1, 2, 3, 4]);
        let mut vault = Vault::connect(Link::new(3, 7, ONLY_FRAMES), &port, PIPE);
        vault.beginning().await;
        sleep(TICK).await;
        assert_eq!(port.waiting(), 1);

        let mut rest = [0; 7];
        soon(vault.from_edge.read_exact(&mut rest)).await.unwrap();
        assert_eq!(vault.records(2).await, [2, 3]);
        sleep(TICK).await;
        assert_eq!(port.waiting(), 1);
        vault.ack(2).await;
        assert_eq!(vault.record().await, 4);
        assert_eq!(port.waiting(), 0);
    });
}

/// `Full` cannot be had from outside: it takes a system without memory. So the kept record is put there.
#[test]
fn a_record_that_did_not_fit_is_kept_over_a_connection_and_offered_again() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let mut link = Link::new(1, 7, ONLY_FRAMES);
        link.offer(key(1));
        link.offer(key(2));
        assert!(link.kept == Some(key(2)));

        let mut vault = Vault::connect(link, &port, PIPE);
        assert_eq!(vault.record().await, 1);
        let (link, _) = vault.close().await;
        assert!(link.kept == Some(key(2)));

        // Room for more, but the kept one comes first.
        port.add([3]);
        let mut vault = Vault::connect(link, &port, PIPE);
        for record in [1, 2, 3] {
            assert_eq!(vault.record().await, record);
            assert_eq!(port.waiting(), usize::from(record < 3));
            vault.ack(record).await;
        }
    });
}

/// SCR-043, sentence 3: 600 s from the last byte of the first one, not from its first.
#[test]
fn a_second_marked_record_waits_for_600_s_after_the_body_of_the_first() {
    paused(async {
        let port = Arc::new(FakePort::default());
        port.add([1]);
        let mut vault = Vault::connect(link(), &port, PIPE);
        assert_eq!(vault.record().await, 1);
        let (link, _) = vault.close().await;
        // Alone in flight when the link is lost, so it is marked too.
        port.add([2]);
        let mut vault = Vault::connect(link, &port, PIPE);
        assert_eq!(vault.record().await, 2);
        let (link, _) = vault.close().await;

        let takes = seconds(100);
        port.body(1, Body { takes, ..SMALL });
        port.body(2, Body { takes, ..SMALL });
        let mut vault = Vault::connect(link, &port, PIPE);
        let begin = Instant::now();
        let first = vault.record().await;
        assert!(begin.elapsed() >= takes);
        let sent = Instant::now();
        let (second, _) = vault.beginning().await;
        let waited = sent.elapsed();
        assert_eq!(first + second, 3);
        let expected = seconds(600)..seconds(600) + TICK;
        assert!(expected.contains(&waited), "{waited:?}");
    });
}

#[test]
fn an_answer_for_a_record_that_is_not_in_flight_is_counted_and_deletes_nothing() {
    paused(async {
        let port = Arc::new(FakePort::default());
        let takes = seconds(100);
        port.body(2, Body { takes, ..SMALL });
        port.add([1, 2, 3]);
        let mut vault = Vault::connect(link(), &port, PIPE);
        assert_eq!(vault.record().await, 1);
        // 2 is being written, so 3 has not one byte on the stream yet.
        vault.beginning().await;
        vault.ack(3).await;
        vault.nack(3, 900).await;
        vault.ack(99).await;
        // The right delivery for another account.
        let Key { delivery_id, .. } = key(1);
        let other = inkfold_evp::Ack {
            delivery_id,
            account: Uuid([0; 16]),
        };
        let other = super::fakes::bytes(inkfold_evp::VaultToEdge::Ack(other));
        vault.say(&other).await;
        // Refused, so it waits again, and an `Ack` comes too late.
        vault.nack(1, 900).await;
        vault.ack(1).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), []);

        soon(vault.from_edge.read_exact(&mut [0; 7])).await.unwrap();
        assert_eq!(vault.record().await, 3);
        vault.say(&[ack(3), ack(3)].concat()).await;
        sleep(TICK).await;
        assert_eq!(port.delivered(), [3]);
        assert_eq!(vault.close().await.1.not_in_flight, 6);
    });
}

/// At least once to the vault, and exactly once to the port.
#[test]
fn fifty_records_arrive_over_connections_that_break_everywhere() {
    paused(async {
        let port = Arc::new(FakePort::default());
        for record in 1..=50 {
            port.body(record, Body { size: 100, ..SMALL });
        }
        port.add(1..=50);
        let mut link = link();
        let mut stored = BTreeSet::new();
        let mut connections = 0;
        while port.delivered().len() < 50 {
            connections += 1;
            assert!(connections < 1000);
            // Smaller than a body, so that one can break off in the middle.
            let mut vault = Vault::connect(link, &port, 64);
            for _ in 0..connections % 3 {
                if port.delivered().len() < 50 {
                    let record = vault.record().await;
                    stored.insert(record);
                    vault.ack(record).await;
                    // The port has heard of it before the vault asks whether there is more.
                    sleep(TICK).await;
                }
            }
            if port.delivered().len() == 50 {
                break;
            }
            match connections % 5 {
                0 => {}
                // Inside a body.
                1 => drop(vault.beginning().await),
                // Behind a body, without an answer.
                2 => drop(stored.insert(vault.record().await)),
                // Inside an answer, and right behind one.
                cut => {
                    let record = vault.record().await;
                    stored.insert(record);
                    let end = if cut == 3 { 20 } else { 37 };
                    vault.say(&ack(record)[..end]).await;
                }
            }
            let ended;
            (link, ended) = vault.close().await;
            assert_eq!(ended.why, End::Closed);
            port.forget_begun();
        }
        assert!(connections > 15, "{connections}");
        assert_eq!(stored.len(), 50);
        let mut delivered = port.delivered();
        delivered.sort_unstable();
        assert!(delivered.into_iter().eq(1..=50));
    });
}
