//! What each error of the spool means, a damaged file, a file that cannot be deleted, and what the operator hears.

use std::io;

use super::*;

#[test]
fn a_stop_wins_over_every_other_error() {
    let rows: [(fn() -> Error, Meaning); 12] = [
        (|| Error::Stopped, Meaning::Stopped),
        (|| Error::Damaged, Meaning::Damaged),
        (|| Error::UnknownVersion, Meaning::Damaged),
        (|| Error::NoRoom, Meaning::Disk),
        (|| Error::Io(io::Error::other("disk")), Meaning::Disk),
        (|| Error::NotFound, Meaning::Missing),
        (|| Error::OverBudget, Meaning::Fault),
        (|| Error::BadRecord, Meaning::Fault),
        (|| Error::BadName, Meaning::Fault),
        (|| Error::NameTaken, Meaning::Fault),
        (|| Error::Locked, Meaning::Fault),
        (|| Error::BadDirectory, Meaning::Fault),
    ];
    for (error, expected) in rows {
        assert_eq!(meaning(&error(), false), expected);
        assert_eq!(meaning(&error(), true), Meaning::Stopped);
    }
}

/// How each meaning reaches the operator and the link, with errors made by hand.
#[test]
fn each_meaning_is_told_as_often_as_it_should_be() {
    let edge = Edge::start(World::new());
    let fails = async |record: u16, error: fn() -> Error| {
        let step = edge
            .port
            .step(Some(key(record, 1)), move |_| Err::<(), _>(error()));
        step.await.unwrap_err()
    };
    paused(async {
        assert_eq!(fails(1, || Error::Damaged).await, Meaning::Damaged);
        fails(1, || Error::UnknownVersion).await;
        fails(2, || Error::UnknownVersion).await;
        fails(3, || Error::NotFound).await;
        fails(4, || Error::OverBudget).await;
        let io = || Error::Io(io::Error::other("disk"));
        fails(5, io).await;
        fails(6, io).await;
        fails(6, || Error::NoRoom).await;
        let expected = [
            Notice::Damaged,
            Notice::Damaged,
            Notice::Missing,
            Notice::Unsendable,
            Notice::NotRead,
        ];
        assert_eq!(edge.notices(), expected);

        // A first read that succeeds lets the disk be told of again.
        edge.commit([(key(7, 1), 9)]);
        drop(edge.port.read(key(7, 1)).await.unwrap());
        fails(5, io).await;
        assert_eq!(edge.notices().len(), 6);
        assert!(!edge.stop.is_raised());

        // A panic leaves the spool in an unknown state.
        let step = edge
            .port
            .step(None, |_| -> Result<(), Error> { panic!("a fault") });
        assert_eq!(step.await, Err(Meaning::Stopped));
        assert!(edge.stop.is_raised());
        assert_eq!(edge.notices().len(), 6);
    });
}

#[test]
fn a_notice_that_panics_raises_the_stop() {
    let mut edge = Edge::start(World::new());
    let calls = Arc::clone(&edge.calls);
    edge.port = SpoolPort::new(edge.spool, edge.stop.clone(), calls, |_| panic!("a fault"));
    let bad = key(1, 1);
    edge.commit([(bad, 9)]);
    edge.world.dir.damage(bad);
    paused(async {
        let read = edge.port.read(bad).await;
        assert!(matches!(read, Err(NotRead::Spool)));
    });
    assert!(edge.stop.is_raised());
    assert!(edge.world.dir.file(bad).exists());
}

#[test]
fn a_damaged_file_sends_no_byte_and_stays_and_other_mail_passes() {
    let edge = Edge::start(World::new());
    let bad = key(1, 1);
    edge.commit([(bad, 9)]);
    let whole = edge.world.dir.damage(bad);
    paused(edge.beside_work(async {
        let vault = async |mut vault: Vault| {
            for record in 2..20 {
                edge.store([(key(record, 1), 9)]);
                let come = vault.record().await.unwrap();
                assert!(come == key(record, 1), "the damaged one came");
                vault.commit(come);
                vault.ack(come).await;
                select! {
                    _ = vault.record() => panic!("the damaged one came"),
                    () = sleep(seconds(600)) => {}
                }
            }
            assert_eq!(edge.notices(), [Notice::Damaged]);
            assert!(edge.world.dir.file(bad).exists());
            // It is still tried, at the longest step.
            fs::write(edge.world.dir.file(bad), &whole).unwrap();
            let repaired = Instant::now();
            assert!(vault.record().await.unwrap() == bad);
            assert!(repaired.elapsed() <= seconds(601));
        };
        // The same link for three hours.
        let mut link = new_link();
        assert_eq!(
            edge.connect(&mut link, PIPE, vault).await.0.why,
            End::Closed
        );
        edge.deliver_all(&mut link).await;
    }));
}

#[test]
fn a_file_that_is_damaged_after_its_deliver_is_stopped_before_its_last_piece() {
    let edge = Edge::start(World::new());
    edge.store((1..=3).map(|record| (key(record, 1), 9)));
    let bad = key(4, 1);
    paused(edge.beside_work(async {
        let vault = async |mut vault: Vault| {
            let mut others = Vec::new();
            for _ in 0..3 {
                others.push(vault.record().await.unwrap());
            }
            edge.store([(bad, 4 * 65_536 + 1)]);
            assert!(matches!(vault.frame().await, Some(Got::Deliver(_, false))));
            let whole = edge.world.dir.damage(bad);
            vault.stopped().await;
            assert_eq!(edge.notices(), [Notice::Damaged]);
            fs::write(edge.world.dir.file(bad), whole).unwrap();
            vault.nack(bad).await;
            // The next that comes is the same one, whole, and none of the other three.
            let began = Instant::now();
            assert!(vault.record().await.unwrap() == bad);
            assert!(began.elapsed() >= seconds(5));
            for key in others.into_iter().chain([bad]) {
                assert!(vault.commit(key));
                vault.ack(key).await;
            }
            until(|| edge.world.is_done()).await;
        };
        let (ended, ()) = edge.connect(&mut new_link(), NARROW, vault).await;
        assert_eq!(ended.why, End::Closed);
        assert_eq!(ended.not_in_flight, 0);
    }));
}

/// SCR-042, open point 1, as ruled.
#[test]
fn fr_2_a_record_whose_deletion_fails_goes_again_after_its_steps() {
    let edge = Edge::start(World::new());
    let stuck = key(1, 1);
    edge.store([(stuck, 9)]);
    paused(edge.beside_work(async {
        let vault = async |mut vault: Vault| {
            assert!(vault.record().await.unwrap() == stuck);
            assert!(vault.commit(stuck));
            edge.world.dir.may_delete(false);
            let mut waits = Vec::new();
            for _ in 0..9 {
                vault.ack(stuck).await;
                let acknowledged = Instant::now();
                assert!(vault.record().await.unwrap() == stuck);
                waits.push(acknowledged.elapsed().as_secs());
                // The same id, so no second copy.
                assert!(!vault.commit(stuck));
            }
            assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 600, 600]);
            assert_eq!(edge.notices(), [Notice::NotDeleted]);

            // Other mail passes, and goes first.
            edge.world.dir.may_delete(true);
            edge.store([(key(2, 1), 9)]);
            assert!(vault.record().await.unwrap() == key(2, 1));
            assert!(vault.commit(key(2, 1)));
            assert!(edge.world.dir.file(stuck).exists());
            vault.ack(stuck).await;
            vault.ack(key(2, 1)).await;
            until(|| edge.world.is_done()).await;
        };
        edge.connect(&mut new_link(), PIPE, vault).await;
        until(|| edge.port.shared.book().owed.is_empty()).await;
    }));
}

#[test]
fn inv_7_no_notice_holds_anything() {
    let every = [
        (Notice::Damaged, "Damaged"),
        (Notice::Missing, "Missing"),
        (Notice::Unsendable, "Unsendable"),
        (Notice::NotRead, "NotRead"),
        (Notice::NotListed, "NotListed"),
        (Notice::NotDeleted, "NotDeleted"),
    ];
    for (notice, name) in every {
        assert_eq!(format!("{notice:?}"), name);
    }
}
