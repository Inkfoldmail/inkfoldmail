use super::*;

const LENS: [u32; 4] = [3, 4, 5, 2];
/// `pkesk` and `envelope` are whole with the first of its four pieces.
const LONG: [u32; 4] = [3, 4, 200_000, 2];

#[test]
fn a_record_is_acknowledged_once_it_is_stored() {
    // Many times, because a real thread is in it.
    for _ in 0..200 {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (mut edge, link) = vault.link();
            edge.say(&record(1, LENS).concat()).await;
            assert_eq!(edge.hear().await, Said::Ack(1));
            // Nothing at all but `Deliver`: whole with its only frame.
            edge.say(&record(2, [0; 4]).concat()).await;
            assert_eq!(edge.hear().await, Said::Ack(2));
            edge.only_pong().await;
            assert_eq!(vault.take.stored(), [1, 2]);
            assert_eq!(vault.notices(), []);
            drop(edge);
            assert_eq!(end(link).await, End::Closed);
        });
    }
}

/// SCR-085, "Worked bytes".
#[test]
fn the_nack_of_a_record_with_another_id_inside_has_the_bytes_of_scr_085() {
    #[rustfmt::skip]
    const NACK: [u8; 39] = [
        0x00, 0x00, 0x00, 0x23, 0x83,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0x00, 0x06,
    ];
    paused(async {
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, _link) = vault.link();
        let outer = (
            NACK[5..21].try_into().unwrap(),
            NACK[21..37].try_into().unwrap(),
        );
        edge.say(&deliver(outer, &routing([7; 16], outer.1), LENS))
            .await;
        let mut nack = [0; 39];
        patiently(edge.stream.read_exact(&mut nack)).await.unwrap();
        assert_eq!(nack, NACK);
    });
}

/// Finishes the record or stops it, and then sends a good one. No second answer may come, and never an `Ack` for it.
async fn goes_on(edge: &mut Edge, refused: &[Vec<u8>], stops: bool) {
    if stops {
        edge.say(&STOP).await;
    } else {
        edge.say(&refused[2..].concat()).await;
    }
    edge.only_pong().await;
}

#[test]
fn each_refusal_of_the_store_is_one_nack_while_the_body_is_still_going() {
    let refusals = [
        (Outcome::Refused(Why::VaultFull), Why::VaultFull, 1),
        (Outcome::Refused(Why::MailboxFull), Why::MailboxFull, 2),
        (Outcome::Refused(Why::NoSuchAccount), Why::NoSuchAccount, 3),
        (Outcome::Refused(Why::NotReady), Why::NotReady, 4),
        // A file that *create* did not finish is no migration.
        (Outcome::NotMigrated, Why::NotReady, 4),
        (Outcome::Refused(Why::TryAgain), Why::TryAgain, 5),
        (Outcome::Refused(Why::BadRecord), Why::BadRecord, 6),
        (Outcome::Refused(Why::Failure), Why::Failure, 7),
    ];
    for (outcome, why, code) in refusals {
        for stops in [false, true] {
            paused(async {
                let (vault, calls) = hangs();
                let (mut edge, _link) = vault.link();
                let refused = record(1, LONG);
                edge.say(&refused[..2].concat()).await;
                call(&calls, 1).await.says(outcome);
                assert_eq!(edge.hear().await, Said::Nack(1, code));
                goes_on(&mut edge, &refused, stops).await;
                assert_eq!(vault.notices(), [Notice::Refused(why)]);

                edge.say(&record(2, LENS).concat()).await;
                call(&calls, 2).await.reads_and_says(Outcome::Stored);
                assert_eq!(edge.hear().await, Said::Ack(2));
            });
        }
    }
}

#[test]
fn a_record_that_the_check_refuses_never_gets_an_ack() {
    let (one, inside) = (ids(1), routing(ids(1).0, ids(1).1));
    // One byte over the limits; `routing` cannot be read; it names another account.
    let refused = [
        (inside.to_vec(), [1_048_573, 4, 5, 2]),
        (vec![], LONG),
        (routing(one.0, [9; 16]).to_vec(), LONG),
    ];
    for (routing, lens) in refused {
        for stops in [false, true] {
            paused(async {
                let vault = Vault::new(Arc::new(Shelf::default()));
                let (mut edge, _link) = vault.link();
                let mut frames = record(1, lens);
                frames[0] = deliver(one, &routing, lens);
                // At its earliest moment: with the `Deliver`.
                edge.say(&frames[0]).await;
                assert_eq!(edge.hear().await, Said::Nack(1, 6));
                edge.say(&frames[1]).await;
                goes_on(&mut edge, &frames, stops).await;
                assert_eq!(vault.notices(), [Notice::Refused(Why::BadRecord)]);
                assert_eq!(vault.work.taken(), 0);

                edge.say(&record(2, LENS).concat()).await;
                assert_eq!(edge.hear().await, Said::Ack(2));
                assert_eq!(vault.take.stored(), [2]);
            });
        }
    }
}

#[test]
fn a_fifth_record_beside_four_of_an_ended_link_is_told_to_try_again() {
    paused(async {
        let (vault, calls) = hangs();
        let (mut edge, link) = vault.link();
        let mut four = Vec::new();
        for id in 1..=4 {
            edge.say(&record(id, LENS).concat()).await;
            four.push(call(&calls, id).await);
        }
        assert_eq!(vault.work.taken(), 4);
        drop(edge);
        assert_eq!(end(link).await, End::Closed);
        assert_eq!(vault.work.taken(), 4);

        let (mut edge, _link) = vault.link();
        let fifth = record(5, LONG);
        edge.say(&fifth[0]).await;
        assert_eq!(edge.hear().await, Said::Nack(5, 5));
        edge.say(&fifth[1..].concat()).await;
        edge.only_pong().await;
        four.remove(0).reads_and_says(Outcome::Stored);
        until(|| vault.work.taken() == 3).await;
        // The answer of the old link does not come on this one.
        edge.only_pong().await;
        edge.say(&fifth.concat()).await;
        call(&calls, 5).await.reads_and_says(Outcome::Stored);
        assert_eq!(edge.hear().await, Said::Ack(5));
    });
}

/// E4 of SCR-054 and its shorter forms, followed by a good record.
#[test]
fn a_record_stopped_after_any_frame_gets_one_nack_and_the_next_one_its_ack() {
    let stopped = record(1, [3, 4, 131_070, 0]);
    for frames in 1..stopped.len() {
        paused(async {
            let vault = Vault::new(Arc::new(Shelf::default()));
            let (mut edge, _link) = vault.link();
            // Its call ends with the stop, and not with the next record.
            edge.say(&stopped[..frames].concat()).await;
            edge.say(&STOP).await;
            assert_eq!(edge.hear().await, Said::Nack(1, 5));
            vault.idle().await;

            edge.say(&stopped[..frames].concat()).await;
            edge.say(&STOP).await;
            edge.say(&record(2, LENS).concat()).await;
            assert_eq!(edge.hear().await, Said::Nack(1, 5));
            assert_eq!(edge.hear().await, Said::Ack(2));
            edge.only_pong().await;
            assert_eq!(vault.take.stored(), [2]);
            assert_eq!(vault.notices(), [Notice::Refused(Why::TryAgain); 2]);
            vault.idle().await;
        });
    }
}

#[test]
fn a_record_cut_by_a_lost_link_is_stored_once_when_it_comes_again() {
    for previews in [0, 70_000] {
        let frames = record(1, [3, 4, 131_070, previews]);
        for cut in 1..=frames.len() {
            paused(async {
                let vault = Vault::new(Arc::new(Shelf::default()));
                let (mut edge, link) = vault.link();
                edge.say(&frames[..cut].concat()).await;
                drop(edge);
                assert_eq!(end(link).await, End::Closed);
                vault.idle().await;
                // Whole, but its `Ack` was lost.
                let whole = cut == frames.len();
                assert_eq!(vault.take.stored().len(), usize::from(whole));

                // A mailbox that is full now is none of its business if it is stored.
                vault.take.full.store(whole, Ordering::SeqCst);
                let (mut edge, _link) = vault.link();
                edge.say(&frames.concat()).await;
                assert_eq!(edge.hear().await, Said::Ack(1));
                edge.only_pong().await;
                assert_eq!(vault.take.stored(), [1]);
            });
        }
    }
}

/// An answer with the ids of another record makes the edge delete mail that is not stored.
#[test]
fn every_answer_carries_the_ids_of_its_own_record_in_all_orders() {
    let refusals = [Why::VaultFull, Why::MailboxFull, Why::Failure];
    let mut orders = 0;
    for order in (0..=255_u8).map(|n| [n & 3, (n >> 2) & 3, (n >> 4) & 3, n >> 6]) {
        if (0..4).any(|id| !order.contains(&id)) {
            continue;
        }
        orders += 1;
        for stored in 0..4 {
            paused(async {
                let (vault, calls) = hangs();
                let (mut edge, _link) = vault.link();
                let mut four = Vec::new();
                for id in 0..4 {
                    edge.say(&record(id, LENS).concat()).await;
                    four.push(call(&calls, id).await);
                }
                let mut refusals = refusals.iter();
                for id in order {
                    let call = &four[usize::from(id)];
                    if id == stored {
                        call.reads_and_says(Outcome::Stored);
                        assert_eq!(edge.hear().await, Said::Ack(id));
                    } else {
                        let why = *refusals.next().unwrap();
                        call.reads_and_says(Outcome::Refused(why));
                        assert_eq!(edge.hear().await, Said::Nack(id, why.code()));
                    }
                }
                edge.only_pong().await;
            });
        }
    }
    assert_eq!(orders, 24);
}

#[test]
fn a_copy_waits_for_its_own_last_byte_and_a_stopped_one_gets_no_ack() {
    let frames = record(1, LENS);
    for stops in [false, true] {
        paused(async {
            let (vault, calls) = hangs();
            let (mut old, _old_link) = vault.link();
            old.say(&frames.concat()).await;
            let first = call(&calls, 1).await;
            let (mut edge, _link) = vault.link();
            edge.say(&frames[0]).await;
            edge.only_pong().await;
            first.reads_and_says(Outcome::Stored);
            assert_eq!(old.hear().await, Said::Ack(1));
            edge.only_pong().await;
            if stops {
                edge.say(&STOP).await;
                assert_eq!(edge.hear().await, Said::Nack(1, 5));
            } else {
                edge.say(&frames[1]).await;
                assert_eq!(edge.hear().await, Said::Ack(1));
            }
            edge.only_pong().await;
        });
    }
}

/// `Stored` for a known id can come before the last byte, also on the link of the first.
#[test]
fn a_known_id_is_acknowledged_after_its_last_byte_and_not_after_a_stop() {
    let frames = record(1, LONG);
    for stops in [false, true] {
        paused(async {
            let (vault, calls) = hangs();
            let (mut edge, _link) = vault.link();
            edge.say(&frames[..2].concat()).await;
            call(&calls, 1).await.says(Outcome::Stored);
            vault.idle().await;
            edge.only_pong().await;
            if stops {
                edge.say(&STOP).await;
                assert_eq!(edge.hear().await, Said::Nack(1, 5));
            } else {
                edge.say(&frames[2..].concat()).await;
                assert_eq!(edge.hear().await, Said::Ack(1));
            }
            edge.only_pong().await;
        });
    }
}

#[test]
fn inv_7_no_notice_and_no_end_shows_an_id() {
    paused(async {
        // 171 is the id in the first record, 4242 its length.
        let vault = Vault::new(Arc::new(Shelf::default()));
        let (mut edge, link) = vault.link();
        let marked = deliver(([171; 16], [171; 16]), &[171; 9], [0, 0, 4242, 0]);
        edge.say(&marked).await;
        assert_eq!(edge.hear().await, Said::Nack(171, 6));
        edge.say(&[&STOP[..], &STOP[..]].concat()).await;
        let shown = format!("{:?} {:?}", vault.notices(), end(link).await);
        assert_eq!(shown, "[Refused(BadRecord)] Refused(Order)");
    });
}
