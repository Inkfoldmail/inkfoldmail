use inkfold_ingest::{LinksNotice, Notice, Why};

use crate::tools::*;

const NO_PLACE: LinksNotice = LinksNotice::Link(Notice::NoPlace);
const TRY_AGAIN: LinksNotice = LinksNotice::Link(Notice::Refused(Why::TryAgain));

/// All that was told but the replaced links and the `Nack`s.
fn no_place(vault: &Vault) -> usize {
    let notices = vault.notices();
    notices.iter().filter(|told| **told == NO_PLACE).count()
}

async fn four_hang(vault: &mut Vault) -> Edge {
    vault.disk.hang();
    let mut link = vault.link(0).await;
    for id in 1..=4 {
        link.say(&record(id).concat()).await;
    }
    vault.disk.hanging(4).await;
    link.only_pong().await;
    link
}

/// 1,000 links, each with four records: new ones, copies, and some that are cut in the middle.
#[test]
fn a_flapping_link_while_commits_hang_never_has_more_than_four_calls() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.disk.hang();
        // Two hang, and a third is cut again and again: it gives its place back each time.
        for round in 0..50 {
            let mut link = vault.link(0).await;
            for id in [1, 2] {
                link.say(&record(id).concat()).await;
            }
            vault.disk.running(2).await;
            let [deliver, piece] = record(3000 + round);
            link.say(&[&deliver, &piece[..10_000]].concat()).await;
            vault.disk.running(3).await;
        }
        let mut link = vault.link(0).await;
        for id in [3, 4] {
            // Until the place of the last one that was cut is free.
            loop {
                link.say(&record(id).concat()).await;
                link.say(&PING).await;
                match link.hear().await {
                    Said::Pong => break,
                    said => assert_eq!(said, Said::Nack(id, 5)),
                }
                assert_eq!(link.hear().await, Said::Pong);
            }
        }
        vault.disk.hanging(4).await;

        for round in 0..949 {
            link = vault.link(0).await;
            let new = 100 + round;
            link.say(&record(1 + round % 4).concat()).await;
            link.say(&record(new).concat()).await;
            assert_eq!(link.hear().await, Said::Nack(new, 5));
            link.say(&record(1 + (round + 1) % 4).concat()).await;
            let [deliver, piece] = record(2000 + round);
            link.say(&[&deliver, &piece[..10_000]].concat()).await;
            assert_eq!(link.hear().await, Said::Nack(2000 + round, 5));
            // The ended links are gone.
            assert_eq!(vault.open(), 1);
        }
        assert_eq!(vault.disk.most(), 4);
        assert_eq!(vault.disk.stored(), [0; 0]);

        let mut link = vault.link(0).await;
        for id in 1..=4 {
            link.say(&record(id).concat()).await;
        }
        link.only_pong().await;
        vault.disk.go_on();
        let mut acks = Vec::new();
        for _ in 0..4 {
            acks.push(link.hear().await);
        }
        acks.sort_unstable();
        assert_eq!(acks, [1, 2, 3, 4].map(Said::Ack));
        link.say(&record(100).concat()).await;
        assert_eq!(link.hear().await, Said::Ack(100));
        assert_eq!(vault.disk.stored(), [1, 2, 3, 4, 100]);
        assert_eq!(vault.disk.most(), 4);
    });
}

#[test]
fn a_flapping_link_during_a_migration_keeps_nothing_and_after_it_all_are_stored() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.migration.send_replace(true);
        let mut last = None;
        for round in 0..1000 {
            let mut link = vault.link(0).await;
            for id in [1, 2, 100 + round] {
                link.say(&record(id).concat()).await;
            }
            // The `Pong` would come behind an answer.
            link.only_pong().await;
            let [deliver, piece] = record(3);
            link.say(&[&deliver, &piece[..10_000]].concat()).await;
            last = Some(link);
            assert_eq!(vault.open(), 1);
        }
        assert_eq!(vault.disk.most(), 0);
        // It closes once, and the edge sends again.
        vault.migration.send_replace(false);
        patiently(last.unwrap().nothing_more()).await;
        let mut link = vault.link(0).await;
        for id in 1..=4 {
            link.say(&record(id).concat()).await;
            assert_eq!(link.hear().await, Said::Ack(id));
        }
        assert_eq!(vault.disk.stored(), [1, 2, 3, 4]);
        link.only_pong().await;
    });
}

/// A link counts its own hour, which a replaced one would begin again.
#[test]
fn the_hour_of_a_disk_that_hangs_survives_a_replaced_link() {
    paused(async {
        let mut vault = Vault::new(1, ENDLESS);
        let mut link = four_hang(&mut vault).await;
        for _ in 0..5 {
            link.only_pong().await;
            sleep(seconds(700)).await;
            link = vault.link(0).await;
        }
        sleep(seconds(99)).await;
        assert_eq!(vault.notices(), []);
        sleep(seconds(2)).await;
        assert_eq!(vault.notices(), [NO_PLACE]);
        // Once: neither the link that stands for an hour nor a new one tells it again.
        sleep(seconds(10_000)).await;
        link = vault.link(0).await;
        link.only_pong().await;
        sleep(seconds(10_000)).await;
        assert_eq!(vault.notices(), [NO_PLACE]);

        // A place was free, so the hour begins again.
        vault.disk.let_one_go();
        vault.disk.hanging(3).await;
        // The place comes back just after the call has returned; until then the record is refused.
        loop {
            link.say(&record(5).concat()).await;
            link.say(&PING).await;
            match link.hear().await {
                Said::Pong => break,
                said => assert_eq!(said, Said::Nack(5, 5)),
            }
            assert_eq!(link.hear().await, Said::Pong);
        }
        vault.disk.hanging(4).await;
        sleep(seconds(3599)).await;
        assert_eq!(no_place(&vault), 1);
        sleep(seconds(2)).await;
        assert_eq!(no_place(&vault), 2);
        assert!(
            vault
                .notices()
                .iter()
                .all(|told| [NO_PLACE, TRY_AGAIN].contains(told))
        );
    });
}

#[test]
fn a_disk_that_hangs_is_told_also_while_no_link_is_up() {
    paused(async {
        let mut vault = Vault::new(2, REAL);
        drop(four_hang(&mut vault).await);
        sleep(seconds(3599)).await;
        assert_eq!(vault.notices(), []);
        sleep(seconds(2)).await;
        assert_eq!(vault.notices(), [NO_PLACE]);
    });
}

#[test]
fn a_place_given_back_while_no_link_is_up_ends_the_hour() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        drop(four_hang(&mut vault).await);
        sleep(seconds(1800)).await;
        vault.disk.let_one_go();
        until(|| vault.disk.stored().len() == 1).await;
        // The thread gives its place back a moment later.
        std::thread::sleep(Duration::from_millis(100));
        sleep(seconds(10_000)).await;
        assert_eq!(vault.notices(), []);
    });
}
