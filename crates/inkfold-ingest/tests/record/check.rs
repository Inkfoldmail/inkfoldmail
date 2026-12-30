use inkfold_wire::Mailbox;

use super::*;

/// The refusal of a `Deliver`, by the check alone and by [`Work::begin`].
#[track_caller]
fn refused(deliver: &Deliver, over_limits: bool) {
    assert_eq!(
        Checked::new(deliver, over_limits).err(),
        Some(Why::BadRecord)
    );
    let work = Arc::new(Work::default());
    let (take, got) = reads();
    let begun = work.begin(&take, deliver, over_limits);
    assert_eq!(begun.err(), Some(Why::BadRecord));
    drop(take);
    // The stand-in is gone, so no thread has it, and it reported nothing.
    assert!(got.recv().is_err(), "the store was called");
}

#[test]
fn record_1_passes_and_each_byte_of_an_id_that_differs_is_a_bad_record() {
    let good = deliver([3, 4, 5, 0]);
    assert!(Checked::new(&good, false).is_ok());
    for at in 0..16 {
        for inside in [1 + at, 23 + at] {
            let mut routing = RECORD_1;
            routing[inside] ^= 0x01;
            refused(
                &Deliver {
                    routing: &routing,
                    ..good
                },
                false,
            );
        }
        let mut beside = good;
        beside.account.0[at] ^= 0x80;
        refused(&beside, false);
        let mut beside = good;
        beside.delivery_id[at] ^= 0x80;
        refused(&beside, false);
    }
}

#[test]
fn a_routing_that_cannot_be_read_is_a_bad_record() {
    let changed = |at: usize, value| {
        let mut routing = RECORD_1.to_vec();
        routing[at] = value;
        routing
    };
    let cases = [
        ("empty", Vec::new()),
        ("cut short", RECORD_1[..38].to_vec()),
        ("left over", [&RECORD_1[..], &[0]].concat()),
        ("the largest", [&RECORD_1[..], &vec![0; 65_379]].concat()),
        ("version", changed(0, 2)),
        ("mailbox", changed(17, 2)),
        ("bucket", changed(22, 8)),
    ];
    for (name, routing) in &cases {
        println!("{name}");
        refused(
            &Deliver {
                routing,
                ..deliver([3, 4, 5, 0])
            },
            false,
        );
    }
}

#[test]
fn a_record_over_the_limits_is_a_bad_record() {
    use inkfold_evp::{Budget, EdgeToVault, LARGEST_FRAME, Records};
    let largest = u32::MAX;
    // The first is within both limits, exactly.
    for (lens, over) in [
        ([1_048_575, 1, 74_448_895, 1], false),
        ([1_048_576, 1, 0, 0], true),
        ([0, 0, 75_497_472, 1], true),
        ([largest; 4], true),
    ] {
        let mut bytes = Vec::new();
        let frame = EdgeToVault::Deliver(deliver(lens));
        frame.write(&mut bytes).unwrap();
        let mut budget = Budget::new(LARGEST_FRAME);
        let counted = Records::new().read(&bytes, &mut budget).unwrap().unwrap();
        let EdgeToVault::Deliver(read) = counted.frame else {
            panic!("another frame");
        };
        assert_eq!(counted.over_limits, over, "{lens:?}");
        if over {
            refused(&read, true);
        } else {
            assert!(Checked::new(&read, false).is_ok());
        }
    }
}

#[test]
fn a_checked_record_gives_out_each_field_as_it_was_sent() {
    let mut second = RECORD_1;
    second[17..23].copy_from_slice(&[0x01, 0xff, 0xff, 0xff, 0xff, 0x07]);
    for (routing, mailbox, hour, bucket) in [
        (RECORD_1, Mailbox::Inbox, 494_112, 2),
        (second, Mailbox::Junk, 4_294_967_295, 7),
    ] {
        let sent = Deliver {
            routing: &routing,
            seal_epoch: 0x0102_0304,
            edge_sig: [[0x11; 32], [0x22; 32]],
            ..deliver([3, 4, 5, 2])
        };
        let checked = Checked::new(&sent, false).ok().unwrap();
        assert_eq!(checked.delivery_id(), D);
        assert_eq!(checked.account(), A);
        assert_eq!(checked.routing(), routing);
        assert_eq!(checked.mailbox(), mailbox);
        assert_eq!(checked.received_hour(), hour);
        assert_eq!(checked.size_bucket().number(), bucket);
        assert_eq!(checked.seipd_len(), 5);
        assert_eq!(checked.edge_sig()[..32], [0x11; 32]);
        assert_eq!(checked.edge_sig()[32..], [0x22; 32]);
        assert_eq!(checked.seal_epoch(), 0x0102_0304);
    }
}

#[test]
fn each_reason_has_its_code() {
    let codes = [
        (Why::VaultFull, 1),
        (Why::MailboxFull, 2),
        (Why::NoSuchAccount, 3),
        (Why::NotReady, 4),
        (Why::TryAgain, 5),
        (Why::BadRecord, 6),
        (Why::Failure, 7),
    ];
    for (why, code) in codes {
        assert_eq!(why.code(), code);
    }
}
