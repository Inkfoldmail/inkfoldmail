//! Which records are offered, and when the directory is listed.

use super::*;

/// How many of an account are offered and have no `Ack`.
fn offered(edge: &Edge, account: u8) -> usize {
    let book = edge.port.shared.book();
    let of = book.offered.iter().filter(|key| key.account[0] == account);
    of.count()
}

#[test]
fn one_full_mailbox_does_not_stop_the_others() {
    let edge = Edge::start(World::new());
    for part in 0..3 {
        edge.commit((0..100).map(|record| (key(part * 100 + record, 1), 1)));
    }
    edge.store((0..10).map(|record| (key(1000 + record, 2), 1)));
    paused(edge.beside_work(async {
        let vault = async |mut vault: Vault| {
            let mut others = 0;
            while others < 10 {
                let key = vault.record().await.unwrap();
                assert!(offered(&edge, 1) <= 32);
                if key.account[0] == 1 {
                    vault.nack(key).await;
                } else {
                    vault.commit(key);
                    vault.ack(key).await;
                    others += 1;
                }
            }
            assert_eq!(offered(&edge, 1), 32);
        };
        let mut link = new_link();
        edge.connect(&mut link, PIPE, vault).await;
        edge.deliver_all(&mut link).await;
    }));
}

#[test]
fn a_thousand_records_in_bursts_arrive_and_never_more_than_256_are_offered() {
    let edge = Edge::start(World::new());
    let burst = |part: u16| {
        (0..100).map(move |record| {
            (
                key(part * 100 + record, u8::try_from(record % 20).unwrap()),
                1,
            )
        })
    };
    for part in 0..7 {
        edge.commit(burst(part));
    }
    paused(edge.beside_work(async {
        let most = AtomicUsize::new(0);
        let vault = async |mut vault: Vault| {
            for received in 1..=900 {
                let key = vault.record().await.unwrap();
                most.fetch_max(edge.port.shared.book().offered.len(), Ordering::Relaxed);
                vault.commit(key);
                vault.ack(key).await;
                if received == 100 || received == 300 {
                    edge.store(burst(6 + received / 100 - received / 300));
                }
            }
            until(|| edge.world.is_done()).await;
            // Nobody says that these are stored.
            edge.commit(burst(9));
            let stored = Instant::now();
            for _ in 0..100 {
                let key = vault.record().await.unwrap();
                vault.commit(key);
                vault.ack(key).await;
            }
            assert!(stored.elapsed() <= seconds(65), "{:?}", stored.elapsed());
            until(|| edge.world.is_done()).await;
        };
        edge.connect(&mut new_link(), PIPE, vault).await;
        assert_eq!(most.load(Ordering::Relaxed), 256);
    }));
    assert_eq!(edge.notices(), []);
}

/// Counts the passes by what they leave: each one clears the word of a store.
#[test]
fn two_passes_are_a_second_apart_and_an_idle_one_comes_after_a_minute() {
    let edge = Edge::start(World::new());
    let known = |record| edge.port.shared.book().offered.contains(&key(record, 1));
    paused(edge.beside_work(async {
        until(|| edge.running() == 0 && !edge.port.shared.book().stored).await;
        sleep(seconds(2)).await;
        // At once, because the last one is long over.
        let began = Instant::now();
        edge.store([(key(1, 1), 1)]);
        until(|| known(1)).await;
        assert!(began.elapsed() < Duration::from_millis(900));
        // A second later, however often it is asked for.
        for _ in 0..5 {
            edge.port.stored();
        }
        let began = Instant::now();
        edge.store([(key(2, 1), 1)]);
        until(|| known(2)).await;
        let took = began.elapsed();
        assert!(
            took >= Duration::from_millis(400) && took <= seconds(2),
            "{took:?}"
        );
        // Nobody says it.
        let began = Instant::now();
        edge.commit([(key(3, 1), 1)]);
        until(|| known(3)).await;
        let took = began.elapsed();
        assert!(took >= seconds(55) && took <= seconds(61), "{took:?}");
    }));
}

#[test]
fn a_full_mailbox_does_not_make_the_passes_go_on_for_ever() {
    let edge = Edge::start(World::new());
    edge.store((0..40).map(|record| (key(record, 1), 1)));
    paused(edge.beside_work(async {
        until(|| offered(&edge, 1) == 32).await;
        assert!(edge.port.shared.book().left);
        assert!(!edge.port.shared.book().wants_a_pass());
        // One place becomes free, and one more record is offered.
        let gone = edge.port.next().await;
        let record = edge.port.read(gone).await.unwrap();
        let never = AtomicBool::new(false);
        let sent = edge.port.deliver(record, &never, &mut Vec::new()).await;
        edge.world.vault.lock().unwrap().insert(gone);
        edge.port.delivered(sent.unwrap().unwrap());
        assert_eq!(offered(&edge, 1), 31);
        let began = Instant::now();
        until(|| offered(&edge, 1) == 32).await;
        assert!(began.elapsed() <= seconds(2));
    }));
}

#[test]
fn a_listing_that_fails_is_told_once_and_tried_at_its_steps() {
    let edge = Edge::start(World::new());
    let ready = edge.world.dir.ready();
    let away = edge.world.dir.0.join("away");
    edge.commit([(key(1, 1), 1)]);
    fs::rename(&ready, &away).unwrap();
    paused(edge.beside_work(async {
        // Tries after 5, 10, 20 and 40 s: 5, 15, 35 and 75 s from the first.
        sleep(seconds(40)).await;
        assert_eq!(edge.notices(), [Notice::NotListed]);
        fs::rename(&away, &ready).unwrap();
        let began = Instant::now();
        until(|| offered(&edge, 1) == 1).await;
        let took = began.elapsed();
        assert!(took >= seconds(33) && took <= seconds(37), "{took:?}");
        assert_eq!(edge.notices(), [Notice::NotListed]);
        assert!(!edge.stop.is_raised());
    }));
}

/// Without a disk: the places alone.
#[test]
fn nothing_new_is_offered_while_4096_deletions_are_owed() {
    let mut book = Book::default();
    let now = Instant::now();
    for record in 0..4096 {
        assert!(book.owe(key(record, 1), now));
    }
    assert!(book.place(key(1, 1)) == Place::Known);
    assert!(book.place(key(5000, 2)) == Place::Full);
    book.left = true;
    assert!(!book.wants_a_pass());
    book.forget(key(0, 1));
    assert!(book.wants_a_pass());
    assert!(book.place(key(5000, 2)) == Place::New);
    // What is owed takes none of the 256 places, nor of the 32 of its account.
    for record in 5001..5256 {
        assert!(book.place(key(record, u8::try_from(record % 100).unwrap())) == Place::New);
    }
    assert!(book.place(key(6000, 200)) == Place::Full);
    // Nothing goes again before its time, and new mail goes first.
    assert_eq!(book.offer_again(now), (false, Some(now + seconds(5))));
    assert_eq!(book.offer_again(now + seconds(5)), (true, None));
    assert_eq!(book.offer_again(now + seconds(5)), (false, None));
    assert_eq!(book.again.len(), 4095);
    for _ in 0..256 {
        assert!(book.next().unwrap().delivery_id[..2] >= 5000_u16.to_be_bytes()[..]);
    }
    assert!(book.next().unwrap() == key(1, 1));
}
