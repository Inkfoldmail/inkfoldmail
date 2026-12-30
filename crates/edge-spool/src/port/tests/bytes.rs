//! The frames of a record, against the bytes of SCR-054, copied from it by hand.

use super::*;

/// Writes one record into the spool and gives what the port sends for it.
fn sent(header: &VspHeader, parts: &[u8]) -> Vec<u8> {
    let edge = Edge::start(World::new());
    let writer = edge.spool.message().create(header).unwrap();
    let message = writer.write(parts).unwrap().finish(&SIG).unwrap();
    message.commit().unwrap();
    let mut out = Vec::new();
    paused(async {
        let record = edge.port.read(key_of(&header.name())).await.unwrap();
        let sent = edge
            .port
            .deliver(record, &AtomicBool::new(false), &mut out)
            .await
            .unwrap();
        assert!(sent.is_some());
    });
    out
}

const E1_PARTS: [u8; 12] = [
    0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23, 0x24, 0x25,
];

fn header(routing: &[u8], seal_epoch: u32, lens: [u32; 4]) -> VspHeader {
    VspHeader {
        delivery_id: std::array::from_fn(|at| u8::try_from(at).unwrap()),
        account: std::array::from_fn(|at| 0xa0 + u8::try_from(at).unwrap()),
        routing: routing.to_vec(),
        seal_epoch,
        lens,
    }
}

const ROUTING: [u8; 5] = [0xc1, 0xc2, 0xc3, 0xc4, 0xc5];

const IDS: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

#[test]
fn the_frames_are_those_of_scr_054() {
    // E1.
    let expected = [
        &[0x00, 0x00, 0x00, 0x6f, 0x02][..],
        &IDS,
        &[0x05, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[0x84, 0x86, 0x88, 0x08],
        &[0x03, 0x04, 0x05, 0x00],
        &[0x55; 64],
        &[0x00, 0x00, 0x00, 0x0e, 0x07, 0x0c],
        &[
            0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23, 0x24, 0x25,
        ],
    ]
    .concat();
    assert_eq!(expected.len(), 133);
    let e1 = header(&ROUTING, 16_909_060, [3, 4, 5, 0]);
    assert_eq!(sent(&e1, &E1_PARTS), expected);

    // E2: no part, no piece.
    let expected = [
        &[0x00, 0x00, 0x00, 0x6a, 0x02][..],
        &IDS,
        &[0x00, 0x84, 0x86, 0x88, 0x08, 0x00, 0x00, 0x00, 0x00],
        &[0x55; 64],
    ]
    .concat();
    assert_eq!(sent(&header(&[], 16_909_060, [0; 4]), &[]), expected);

    // E3: the parts cross the pieces.
    let parts = [&[0x11; 3][..], &[0x31; 4], &vec![0x21; 131_070]].concat();
    let expected = [
        &[0x00, 0x00, 0x00, 0x6e, 0x02][..],
        &IDS,
        &[0x05, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0x01],
        &[0x03, 0x04, 0xfe, 0xff, 0x07, 0x00],
        &[0x55; 64],
        &[0x00, 0x01, 0x00, 0x04, 0x07, 0x80, 0x80, 0x04],
        &[0x11, 0x11, 0x11, 0x31, 0x31, 0x31, 0x31],
        &vec![0x21; 65_529],
        &[0x00, 0x01, 0x00, 0x04, 0x07, 0x80, 0x80, 0x04],
        &vec![0x21; 65_536],
        &[0x00, 0x00, 0x00, 0x07, 0x07, 0x05],
        &[0x21; 5],
    ]
    .concat();
    assert_eq!(expected.len(), 114 + 65_544 + 65_544 + 11);
    // Not `assert_eq`: nobody reads so many bytes.
    assert!(sent(&header(&ROUTING, 1, [3, 4, 131_070, 0]), &parts) == expected);

    // E5: four different lengths.
    let expected = [
        &[0x00, 0x00, 0x00, 0x6f, 0x02][..],
        &IDS,
        &[0x05, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[0x84, 0x86, 0x88, 0x08],
        &[0x03, 0x04, 0x05, 0x02],
        &[0x55; 64],
        &[0x00, 0x00, 0x00, 0x10, 0x07, 0x0e],
        &[
            0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23, 0x24, 0x25, 0x41, 0x42,
        ],
    ]
    .concat();
    assert_eq!(expected.len(), 135);
    let e5 = header(&ROUTING, 16_909_060, [3, 4, 5, 2]);
    assert_eq!(
        sent(&e5, &[&E1_PARTS[..], &[0x41, 0x42]].concat()),
        expected
    );
}

/// The counter of `inkfold-evp` refuses a piece of any other length, and `World::commit` other bytes.
#[test]
fn records_at_the_borders_of_a_piece_arrive_as_they_were_written() {
    let edge = Edge::start(World::new());
    let sizes = [1, 65_535, 65_536, 65_537, 131_072];
    edge.store((0..).map(|at| key(at, 1)).zip(sizes));
    paused(edge.beside_work(edge.deliver_all(&mut new_link())));
    assert_eq!(edge.notices(), []);
}

#[test]
fn inv_5_the_largest_record_of_the_spool_fits_the_budget_and_arrives() {
    let edge = Edge::start(World::new());
    edge.store([(key(1, 1), 75_497_472)]);
    paused(async {
        let large = async {
            let done = until(|| edge.world.is_done());
            let mut link = new_link();
            edge.connect(&mut link, 1 << 20, |vault| vault.honest_until(done))
                .await;
        };
        edge.beside_work(large).await;
    });
    assert_eq!(edge.notices(), []);
}

/// What the port writes when something happens once its first frames are out, and what it says then.
fn interrupted(happens: impl FnOnce(&Edge, &AtomicBool)) -> (Vec<Got>, Result<bool, NotWhole>) {
    let edge = Edge::start(World::new());
    edge.store([(key(1, 1), 3 * 65_536)]);
    let mut got = Vec::new();
    let mut said = Ok(true);
    paused(async {
        let record = edge.port.read(key(1, 1)).await.unwrap();
        let (mut out, end) = duplex(NARROW);
        let mut vault = Vault::new(end, &edge.world);
        let stop = AtomicBool::new(false);
        let deliver = async {
            let sent = edge.port.deliver(record, &stop, &mut out).await;
            drop(out);
            sent.map(|sent| sent.is_some())
        };
        let read = async {
            assert!(matches!(vault.frame().await, Some(Got::Deliver(_, false))));
            assert!(matches!(vault.frame().await, Some(Got::Piece(false))));
            happens(&edge, &stop);
            while let Some(frame) = vault.frame().await {
                got.push(frame);
            }
        };
        (said, ()) = tokio::join!(deliver, read);
    });
    edge.world.check();
    (got, said)
}

#[test]
fn a_record_that_is_refused_between_two_pieces_is_stopped() {
    let (got, said) = interrupted(|_, stop| stop.store(true, Ordering::Relaxed));
    // The next piece may have been read already.
    assert!(matches!(
        got[..],
        [Got::Stop] | [Got::Piece(false), Got::Stop]
    ));
    assert_eq!(said, Ok(false));
}

#[test]
fn after_a_stop_of_the_spool_no_record_is_stopped() {
    let (got, said) = interrupted(|edge, _| stop_the_spool(edge));
    assert!(matches!(got[..], [] | [Got::Piece(false)]));
    assert_eq!(said, Err(NotWhole::Spool));
}

#[test]
fn a_record_that_is_refused_before_its_first_byte_sends_none() {
    let edge = Edge::start(World::new());
    edge.store([(key(1, 1), 10)]);
    let mut out = Vec::new();
    paused(async {
        let record = edge.port.read(key(1, 1)).await.unwrap();
        let refused = AtomicBool::new(true);
        let sent = edge.port.deliver(record, &refused, &mut out);
        assert!(sent.await.unwrap().is_none());
    });
    assert_eq!(out, []);
}
