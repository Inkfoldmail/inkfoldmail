use inkfold_ingest::LinksNotice;

use crate::tools::*;

/// A timer is late by 1 ms at most.
fn assert_at(since: Instant, expected: Duration) {
    let took = since.elapsed();
    let tick = Duration::from_millis(2);
    assert!((expected..expected + tick).contains(&took), "{took:?}");
}

#[test]
fn an_accepted_hello_gets_its_welcome_and_the_next_frame_is_the_links() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut edge = vault.connect(0);
        edge.say(&[&HELLO[..], &record(1)].concat()).await;
        edge.welcome().await;
        assert_eq!(edge.hear().await, Said::Ack(1));
        assert_eq!(vault.notices(), []);
    });
}

#[test]
fn inv_9_nothing_is_read_before_tls_has_said_who_it_is() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut edge = vault.connect_over(PIPE, Some(0), seconds(10));
        edge.say(&HELLO).await;
        sleep(seconds(9)).await;
        assert_eq!(vault.log(), []);
        sleep(seconds(2)).await;
        edge.welcome().await;

        // No pinned edge, and one that is not in the list.
        for refused in [None, Some(1)] {
            let mut edge = vault.connect_over(PIPE, refused, Duration::ZERO);
            edge.say(&HELLO).await;
            patiently(edge.nothing_more()).await;
        }
        // The live link does not notice.
        edge.only_pong().await;
        assert_eq!(vault.did(1), [Did::Closed]);
        assert_eq!(vault.did(2), [Did::Closed]);
    });
}

/// The first frames that SCR-055 lists under "Vectors and tests", some that are cut by a close, and none at all.
#[test]
fn a_wrong_first_frame_closes_without_a_byte_and_leaves_the_link() {
    let wrong: [&[u8]; 17] = [
        &[0, 0, 0, 0],
        &[2, 0, 0, 0, 1],
        &[0, 0, 0, 1, 1],
        &[0, 0, 0, 5, 1],
        &[0, 0, 0, 2, 3],
        &[0, 0, 0, 2, 0],
        &[0, 0, 0, 2, 0x81],
        &PING,
        // 1 MiB of a `Deliver`: refused at the fifth byte.
        &[0, 0x10, 0, 0, 4],
        &[0, 0, 0, 3, 1, 0x80, 0],
        &[0, 0, 0, 3, 1, 0x81, 0],
        &[0, 0, 0, 4, 1, 0x81, 0x80, 0],
        &[0, 0, 0, 4, 1, 0x80, 0x80, 4],
        &[0, 0, 0, 3, 1, 1, 0],
        &[0, 0, 0, 2, 1, 0x80],
        &[0, 0, 0, 4, 1, 0xff, 0xff, 0xff],
        &HELLO[..5],
    ];
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut live = vault.link(0).await;
        for (index, first) in wrong.into_iter().enumerate() {
            let mut edge = vault.connect(0);
            edge.say(first).await;
            if index == wrong.len() - 1 {
                // This one is no fault until the edge goes.
                live.only_pong().await;
                assert_eq!(vault.open(), 2);
                drop(edge);
                until(|| vault.open() == 1).await;
            } else {
                patiently(edge.nothing_more()).await;
            }
            assert!(!vault.did(index + 1).contains(&Did::Wrote));
        }
        live.only_pong().await;
        assert_eq!(vault.notices(), []);
    });
}

/// SCR-055, section 2: which numbers fit, and the vault's own number for one that does not.
#[test]
fn a_version_that_does_not_fit_gets_the_vaults_and_a_close() {
    for (ours, offered, fits) in [
        (1, 0, false),
        (1, 1, true),
        (1, 2, false),
        (2, 0, false),
        (2, 1, true),
        (2, 2, true),
        (2, 3, false),
    ] {
        paused(async {
            let proto = u16::from(ours);
            let mut vault = Vault::new(1, Terms { proto, ..REAL });
            let mut live = vault.connect(0);
            live.say(&HELLO).await;
            live.welcome().await;
            let mut edge = vault.connect(0);
            edge.say(&[0, 0, 0, 2, 1, offered]).await;
            if fits {
                let mut welcome = [0; 6];
                patiently(edge.stream.read_exact(&mut welcome))
                    .await
                    .unwrap();
                assert_eq!(welcome, [0, 0, 0, 2, 0x81, offered]);
                edge.only_pong().await;
                return;
            }
            assert_eq!(patiently(edge.rest()).await, [0, 0, 0, 2, 0x81, ours]);
            until(|| vault.open() == 1).await;
            assert_eq!(vault.did(1).last_chunk(), Some(&[Did::Shut, Did::Closed]));
            live.only_pong().await;
            let edge = u16::from(offered);
            let told = LinksNotice::OtherVersion { ours: proto, edge };
            assert_eq!(vault.notices(), [told]);
        });
    }
}

#[test]
fn a_start_has_30_s_with_tls_and_to_the_last_byte_of_hello() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        let begin = Instant::now();
        let mut in_time = vault.connect_over(PIPE, Some(0), seconds(20));
        let mut late = vault.connect_over(PIPE, Some(1), seconds(20));
        let mut securing = vault.connect_over(PIPE, Some(1), seconds(31));
        for edge in [&mut in_time, &mut late] {
            edge.say(&HELLO[..5]).await;
        }
        sleep(Duration::from_millis(29_900)).await;
        in_time.say(&HELLO[5..]).await;
        in_time.welcome().await;
        late.nothing_more().await;
        assert_at(begin, seconds(30));
        securing.nothing_more().await;
        assert_at(begin, seconds(30));
        // Its time for the start is no longer looked at.
        in_time.only_pong().await;
    });
}

/// The vault gets the first turn at 30 s, and the last byte comes in the same instant.
#[test]
fn a_hello_that_is_whole_at_30_s_is_taken_and_one_after_that_is_not() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        let begin = Instant::now();
        let mut in_time = vault.connect(0);
        let mut late = vault.connect(1);
        for edge in [&mut in_time, &mut late] {
            edge.say(&HELLO[..5]).await;
        }
        sleep(seconds(30)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(begin.elapsed(), seconds(30));
        in_time.say(&HELLO[5..]).await;
        in_time.welcome().await;
        sleep(Duration::from_millis(2)).await;
        // It is closed already.
        assert!(late.stream.write_all(&HELLO[5..]).await.is_err());
        late.nothing_more().await;
        in_time.only_pong().await;
    });
}

/// The refusal of a version is a part of the start: a peer that does not take it holds a place for 30 s at most.
#[test]
fn a_peer_that_does_not_take_the_refusal_of_its_version_is_closed_at_30_s() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let begin = Instant::now();
        let mut edge = vault.connect_over(1, Some(0), Duration::ZERO);
        edge.say(&[0, 0, 0, 2, 1, 9]).await;
        while vault.open() == 1 {
            assert!(begin.elapsed() < seconds(200), "it never ends");
            sleep(Duration::from_millis(1)).await;
        }
        // The loop above sees it one step of 1 ms late at most.
        assert_at(begin + Duration::from_millis(1), seconds(30));
    });
}

#[test]
fn a_fifth_unfinished_start_closes_the_oldest() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        let mut live = vault.link(0).await;
        // The oldest is still in its TLS, and two edges share the four places.
        let mut four = vec![vault.connect_over(PIPE, Some(0), seconds(20))];
        for edge in [1, 0, 1] {
            four.push(vault.connect(edge));
        }
        sleep(seconds(1)).await;
        assert_eq!(vault.open(), 5);
        let mut fifth = vault.connect(1);
        patiently(four[0].nothing_more()).await;
        until(|| vault.open() == 5).await;
        live.only_pong().await;
        // A start that has ended leaves its place to the next.
        fifth.greet().await;
        let _sixth = vault.connect(0);
        sleep(seconds(1)).await;
        assert_eq!(vault.did(2), []);
        assert_eq!(vault.open(), 6);
        live.only_pong().await;
        fifth.only_pong().await;
        assert_eq!(vault.notices(), []);
    });
}
