//! The bytes, from the socket to the file.

use super::failures::shared;
use super::*;

/// The Part 3 example of SCR-051, by hand. The last length and the piece differ between file 1 and file 3.
fn example(previews_len: u8, piece: &[u8]) -> Vec<u8> {
    [
        &[0, 0, 0, 0x2f, 0x21][..],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        &ACCOUNT,
        &[5, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[0x84, 0x86, 0x88, 0x08],
        &[3, 4, 5, previews_len],
        piece,
        &[0, 0, 0, 0x41, 0x23],
        &[0x55; 64],
        &[0, 0, 0, 1, 0x24],
    ]
    .concat()
}

/// A file of SCR-056, by hand.
fn file(previews_len: u8, previews: &[u8], trailer: [u8; 32]) -> Vec<u8> {
    [
        &[0x56, 0x53, 0x50, 0x31, 0, 0x3a, 1][..],
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        &ACCOUNT,
        &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        &[1, 2, 3, 4],
        &[0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, previews_len],
        &[0x11, 0x12, 0x13],
        &[0x31, 0x32, 0x33, 0x34],
        &[0x21, 0x22, 0x23, 0x24, 0x25],
        previews,
        &[0x55; 64],
        &trailer,
    ]
    .concat()
}

async fn stored(message: &[u8]) -> Vec<u8> {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    assert_eq!(running.hand_over(&[message.to_vec()]).await, STORED);
    assert_eq!(running.quit().await, Ended::Quit);
    dir.stored()
}

#[tokio::test(start_paused = true)]
async fn the_example_becomes_file_1_and_with_previews_file_3() {
    let message = example(
        0,
        &[
            0, 0, 0, 0x0e, 0x22, 0x0c, 0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23,
            0x24, 0x25,
        ],
    );
    assert_eq!(message.len(), 143);
    let trailer = [
        0x03, 0xa2, 0x2e, 0x15, 0x31, 0xff, 0xab, 0xd0, 0x47, 0xd3, 0x5c, 0x44, 0x05, 0x12, 0x74,
        0xa2, 0x4c, 0xd7, 0xb7, 0x71, 0x37, 0x03, 0xb9, 0xef, 0xd0, 0xf7, 0x9d, 0xc6, 0xbe, 0xc0,
        0xd0, 0x7d,
    ];
    let file_1 = stored(&message).await;
    assert_eq!(file_1.len(), 172);
    assert_eq!(file_1, file(0, &[], trailer));

    let message = example(
        2,
        &[
            0, 0, 0, 0x10, 0x22, 0x0e, 0x11, 0x12, 0x13, 0x31, 0x32, 0x33, 0x34, 0x21, 0x22, 0x23,
            0x24, 0x25, 0x41, 0x42,
        ],
    );
    let trailer = [
        0xb7, 0xe7, 0xca, 0x2d, 0x9a, 0x06, 0xb2, 0x47, 0xff, 0xee, 0x77, 0x2f, 0x1e, 0x34, 0x9f,
        0xa8, 0x62, 0xb4, 0x25, 0x0b, 0xad, 0xce, 0x95, 0xdb, 0x8d, 0x8f, 0xbf, 0x96, 0x8a, 0x20,
        0xa8, 0x93,
    ];
    assert_eq!(stored(&message).await, file(2, &[0x41, 0x42], trailer));
}

/// The parts of the stored file, by its fixed sizes: 59 bytes and `routing` in front, 64 and 32 behind.
fn parts(file: &[u8]) -> &[u8] {
    &file[59 + ROUTING.len()..file.len() - 96]
}

#[tokio::test(start_paused = true)]
async fn a_record_without_bytes_and_one_of_three_pieces() {
    for lens in [[0; 4], [1, 65_536, 65_535, 1]] {
        let frames = [record(1, lens), vec![commit()]].concat();
        let sum: u32 = lens.iter().sum();
        assert_eq!(frames.len(), 3 + (sum as usize).div_ceil(LARGEST_PIECE));
        let file = stored(&frames.concat()).await;
        assert_eq!(parts(&file).len(), sum as usize);
        let expected = |(at, byte): (usize, &u8)| *byte == at.to_le_bytes()[0] ^ 0x5a;
        assert!(parts(&file).iter().enumerate().all(expected));
    }
}

#[tokio::test(start_paused = true)]
async fn a_message_of_100_records() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let mut frames: Vec<_> = (0..100).flat_map(|n| record(n, [1, 1, 1, 1])).collect();
    frames.push(commit());
    assert_eq!(running.hand_over(&frames).await, STORED);
    assert_eq!(dir.count(), (0, 100));
}

#[tokio::test(start_paused = true)]
async fn bytes_behind_commit_change_nothing() {
    let more = [record(9, [1, 1, 1, 1]).concat(), commit()].concat();
    for behind in [more, vec![0xff; 1 << 20]] {
        let dir = Dir::new();
        let running = Running::new(&Faulty::new(&dir));
        let mut client = running.connect();
        client.send(&two_records(1).concat()).await;
        client.send(&behind).await;
        assert_eq!(client.answer().await, STORED);
        client.waited_for().await;
        client.end().await;
        assert_eq!(dir.count(), (0, 2));
    }
}

#[tokio::test(start_paused = true)]
async fn one_message_is_stored_while_another_is_held() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let running = Running::new(&store);
    let (act, mut hand) = hold(Act::HoldBefore);
    store.plan(1, act);
    let mut held = running.connect();
    held.send(&two_records(1).concat()).await;
    hand.arrived().await;
    assert_eq!(running.hand_over(&two_records(3)).await, STORED);
    assert_eq!(dir.count(), (1, 2));
    drop(hand);
    assert_eq!(held.answer().await, STORED);
    assert_eq!(dir.count(), (0, 4));
}

/// The buffer grows only for a header that was accepted, and never past the largest frame.
#[tokio::test(start_paused = true)]
async fn inv_5_a_refused_header_makes_no_buffer() {
    // 65,541 is above the largest `len`. The second has an unknown type, the third is too long for its type.
    let refused: [&[u8]; 3] = [&[0, 1, 0, 5], &[0, 1, 0, 4, 0x20], &[0, 1, 0, 4, 0x21]];
    for header in refused {
        let mut reader = Reader::new();
        let (mut client, mut stream) = Client::new(1 << 20);
        client.send(header).await;
        assert!(matches!(busy(reader.next(&mut stream)).await, Read::Close));
        assert!(reader.frame.capacity() <= 8);

        let dir = Dir::new();
        let running = Running::new(&Faulty::new(&dir));
        let mut client = running.connect();
        client.send(header).await;
        assert_eq!(client.answer().await, NOTHING);
    }

    let mut reader = Reader::new();
    let (mut client, mut stream) = Client::new(1 << 20);
    let frames = record(1, [0, 0, 65_536, 1]);
    client.send(&frames.concat()).await;
    for frame in &frames {
        assert!(matches!(
            busy(reader.next(&mut stream)).await,
            Read::Step(_)
        ));
        assert_eq!(reader.frame, *frame);
        assert!(reader.frame.capacity() <= SessionToSpool::LARGEST_FRAME);
    }
}

/// One `Budget` for the whole connection (SCR-051, section 11): each byte of each frame is paid from it once, and the
/// message ends when it is used up, at whatever frame.
#[tokio::test(start_paused = true)]
async fn inv_5_all_frames_of_a_connection_share_one_budget() {
    let frames = two_records(1);
    let whole = frames.concat().len();
    let last = frames.last().unwrap().len();
    // Up to the first byte that is missing: in the last frame, and in the one before it.
    for (bytes, kept) in [(whole, 2), (whole - 1, 0), (whole - last - 1, 0)] {
        let dir = Dir::new();
        let (shared, place) = shared(&dir, on_a_thread);
        let (mut client, mut stream) = Client::new(1 << 20);
        client.send(&frames.concat()).await;
        let mut reader = Reader::new();
        assert_eq!(reader.budget.remaining(), CONNECTION_BUDGET);
        reader.budget = Budget::new(bytes);
        let quitting = watch::Sender::new(false);
        let taken = receive(&shared, &mut stream, reader, quitting.subscribe(), &place);
        let answer = busy(taken).await;
        let stored = (kept > 0).then_some(SpoolToSession::Stored);
        assert!(answer == stored, "{bytes}");
        assert_eq!(dir.count(), (0, kept), "{bytes}");
    }
}
