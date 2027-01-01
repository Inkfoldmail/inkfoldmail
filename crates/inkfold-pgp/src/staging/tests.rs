use super::*;

use std::cell::Cell;
use std::fmt::Write as _;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use proptest::prelude::*;
use sha2::{Digest, Sha256};

const MAX: usize = 52_428_800;

fn secrets() -> (Secret, Secret) {
    let mut key = Secret::default();
    let mut salt = Secret::default();
    for (i, (k, s)) in (0u8..).zip(key.iter_mut().zip(salt.iter_mut())) {
        *k = i;
        *s = i + 32;
    }
    (key, salt)
}

fn fixed() -> StagingWriter {
    let (key, salt) = secrets();
    StagingWriter::with(key, salt).unwrap()
}

/// Runs `work`, which calls the writer or the reader on `input` bytes, and fails if it does not end.
/// A loop without end stands inside one call, so no count of the calls would see it: the limit is a
/// time, worked out from the input's length. The thread of a call that did not end is left behind.
fn limited<T: Send + 'static>(input: usize, work: impl FnOnce() -> T + Send + 'static) -> T {
    thread_local!(static STUCK: Cell<bool> = const { Cell::new(false) });
    // So that a proptest does not wait again for each step of its shrinking.
    assert!(!STUCK.get(), "an earlier call had no end");
    let limit = Duration::from_secs(30) + Duration::from_micros(2 * input as u64);
    let (done, waits) = mpsc::channel();
    let worker = std::thread::spawn(move || done.send(work()));
    match waits.recv_timeout(limit) {
        Ok(value) => value,
        Err(RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(worker.join().unwrap_err())
        }
        Err(RecvTimeoutError::Timeout) => {
            STUCK.set(true);
            panic!("no end within {limit:?} for {input} bytes");
        }
    }
}

/// A second value for the same message, for a thread to own.
fn copy(message: &StagedMessage) -> StagedMessage {
    StagedMessage {
        key: message.key.clone(),
        salt: message.salt.clone(),
        length: message.length,
    }
}

fn stage_with(writer: StagingWriter, pieces: &[&[u8]]) -> (Vec<u8>, StagedMessage) {
    let pieces: Vec<Vec<u8>> = pieces.iter().map(|piece| piece.to_vec()).collect();
    limited(pieces.iter().map(Vec::len).sum(), move || {
        let mut staged = Vec::new();
        let mut writer = writer;
        for piece in &pieces {
            writer = writer.write(piece, &mut staged).unwrap();
        }
        let message = writer.finish(&mut staged).unwrap();
        (staged, message)
    })
}

fn stage(text: &[u8]) -> (Vec<u8>, StagedMessage) {
    stage_with(fixed(), &[text])
}

fn budget(bytes: u64) -> Budget {
    Budget {
        bytes,
        packets: 0,
        depth: 0,
    }
}

/// One read of the pieces: what it gave, and how it ended.
fn read_pieces(message: &StagedMessage, pieces: &[&[u8]]) -> (Vec<u8>, Result<(), Error>) {
    let message = copy(message);
    let pieces: Vec<Vec<u8>> = pieces.iter().map(|piece| piece.to_vec()).collect();
    let length = pieces.iter().map(Vec::len).sum();
    limited(length, move || {
        let mut text = Zeroizing::new(Vec::new());
        let mut reader = message.reader();
        let mut budget = budget(length as u64);
        for piece in &pieces {
            reader = match reader.read(piece, &mut text, &mut budget) {
                Ok(reader) => reader,
                Err(error) => return (text.to_vec(), Err(error)),
            };
        }
        (text.to_vec(), reader.finish())
    })
}

/// One read in pieces of `size`.
fn read(message: &StagedMessage, staged: &[u8], size: usize) -> (Vec<u8>, Result<(), Error>) {
    read_pieces(message, &staged.chunks(size).collect::<Vec<_>>())
}

/// A text that has a different byte in each place of a chunk and of its neighbour.
fn varied(length: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(length).collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

#[test]
fn the_staged_bytes_are_those_of_a_second_implementation() {
    let (one, message) = stage(b"a");
    assert_eq!(
        hex(&one),
        "c38ec52eb2cb74615065b8159c1a124f65af2ae218d0c1efe0ce8c854390512a76"
    );
    assert_eq!(message.staged_length(), 33);
    for (length, staged_length, hash) in [
        (
            65_535,
            65_567,
            "ff885f625b32340fd94e80a79567009216b076de90fd1357297afb97e87d6550",
        ),
        (
            65_536,
            65_568,
            "20bea4a10732f7b4976705187cf7102d681cf052bdc2fba5990f4bd9cd5dfc64",
        ),
        (
            65_537,
            65_585,
            "68c5beff9ee458f53db8211f0b5e2628a696043592c7623cd7fdf25e99d16bf3",
        ),
        (
            MAX,
            52_441_616,
            "3c0e42d2787c1b00d97826d615fc18f7f0fedc893b534af3f78a8e0f2622d21b",
        ),
    ] {
        let text = vec![b'a'; length];
        let (staged, message) = stage(&text);
        assert_eq!(staged.len(), staged_length, "{length}");
        assert_eq!(message.staged_length(), staged_length as u64);
        assert_eq!(message.length(), length as u64);
        assert_eq!(hex(&Sha256::digest(&staged)), hash, "{length}");
        let (back, end) = read(&message, &staged, SEALED - 9);
        assert_eq!(end, Ok(()), "{length}");
        assert_eq!(back, text);
    }
}

/// Test 2: the files that a stock reader opens. `STOCK_DIR=<dir> cargo test -p inkfold-pgp -- --ignored`
/// writes, for each length, the text, and two whole `OpenPGP` messages: the packet header, the version
/// and algorithm bytes and the salt in front of the staged bytes, of the text and of a literal packet
/// that holds it. The session key is `00 01 … 1f`: a published key, for test files only. Under it the
/// literal packets of 65,524 and 131,060 bytes of text end exactly on a chunk.
#[test]
#[ignore = "writes the files for test 2 of card T06b"]
fn writes_the_files_for_a_stock_reader() {
    let directory = std::path::PathBuf::from(std::env::var_os("STOCK_DIR").unwrap());
    let salt = secrets().1;
    // A new-format header with a five-byte length.
    let packet = |tag: u8, body: &[u8]| {
        let mut packet = vec![0xc0 | tag, 0xff];
        packet.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        packet.extend_from_slice(body);
        packet
    };
    for length in [1, 65_524, 65_535, 65_536, 65_537, 131_060, MAX] {
        let text = vec![b'a'; length];
        // Binary format, no file name, no date.
        let mut literal = vec![b'b', 0, 0, 0, 0, 0];
        literal.extend_from_slice(&text);
        for (name, plaintext) in [("raw", &text), ("literal", &packet(11, &literal))] {
            let mut body = vec![2, 9, 2, 10];
            body.extend_from_slice(salt.as_slice());
            body.extend(stage(plaintext).0);
            std::fs::write(
                directory.join(format!("{name}-{length}.pgp")),
                packet(18, &body),
            )
            .unwrap();
        }
        std::fs::write(directory.join(format!("text-{length}")), &text).unwrap();
    }
}

#[test]
fn pieces_of_the_border_sizes_give_the_same_bytes() {
    let text = varied(3 * PLAIN + 5);
    let (whole, message) = stage(&text);
    for size in [
        1,
        16,
        PLAIN - 1,
        PLAIN,
        PLAIN + 1,
        SEALED - 1,
        SEALED,
        SEALED + 1,
    ] {
        let mut pieces: Vec<&[u8]> = vec![b""];
        for piece in text.chunks(size) {
            pieces.push(piece);
            pieces.push(b"");
        }
        assert_eq!(stage_with(fixed(), &pieces).0, whole, "{size}");
        assert_eq!(
            read(&message, &whole, size),
            (text.clone(), Ok(())),
            "{size}"
        );
    }
}

fn near_a_border() -> impl Strategy<Value = usize> {
    (0..3usize, 0..40usize)
        .prop_map(|(chunks, around)| (chunks * PLAIN + around).saturating_sub(20).max(1))
}

fn cut<'t>(mut text: &'t [u8], sizes: &[usize]) -> Vec<&'t [u8]> {
    let mut pieces = Vec::new();
    for size in sizes {
        let (piece, rest) = text.split_at((*size).min(text.len()));
        pieces.push(piece);
        text = rest;
    }
    pieces.push(text);
    pieces
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn pieces_cut_anywhere_give_the_same_bytes(
        length in near_a_border(),
        writes in proptest::collection::vec(0..80_000usize, 0..8),
        reads in proptest::collection::vec(0..80_000usize, 0..8),
    ) {
        let text = varied(length);
        let (whole, _) = stage(&text);
        let (staged, message) = stage_with(fixed(), &cut(&text, &writes));
        prop_assert_eq!(&staged, &whole);

        let (back, end) = read_pieces(&message, &cut(&staged, &reads));
        prop_assert_eq!(end, Ok(()));
        prop_assert_eq!(&back, &text);
    }
}

#[test]
fn a_staged_length_of_whole_sealed_chunks_is_read_and_checked() {
    for (length, chunks) in [(65_520, 1), (131_056, 2), (196_592, 3)] {
        let text = varied(length);
        let (staged, message) = stage(&text);
        assert_eq!(staged.len(), chunks * SEALED, "{length}");
        for size in [1000, SEALED, staged.len()] {
            assert_eq!(read(&message, &staged, size), (text.clone(), Ok(())));
            let mut changed = staged.clone();
            changed[staged.len() - 1] ^= 1;
            assert_eq!(read(&message, &changed, size).1, Err(Error::Damaged));
            let cut = &staged[..staged.len() - TAG];
            assert_eq!(read(&message, cut, size).1, Err(Error::Damaged));
        }
    }
}

#[test]
fn every_read_gives_the_message() {
    let text = varied(PLAIN + 100);
    let (staged, message) = stage(&text);
    for _ in 0..101 {
        assert_eq!(read(&message, &staged, 40_000), (text.clone(), Ok(())));
    }
}

/// The read fails, and what it gave is whole chunks from the front, at most the `front` chunks that
/// stand before the fault: nothing of the failed chunk and nothing behind it. (Card: a fault in chunk
/// `k`, counted from 1, after at most `k - 1` chunks.)
fn assert_fault(message: &StagedMessage, staged: &[u8], text: &[u8], front: usize) {
    for size in [1000, staged.len()] {
        let (given, end) = read(message, staged, size);
        assert_eq!(end, Err(Error::Damaged));
        assert!(given.len() <= (front * PLAIN).min(text.len()), "{front}");
        assert!(text.starts_with(&given));
        assert_eq!(given.len() % PLAIN, 0);
    }
}

#[test]
fn inv_1_nothing_of_a_changed_chunk_is_given() {
    let text = varied(3 * PLAIN + 100);
    let (staged, message) = stage(&text);
    let flip = |at: usize| {
        let mut changed = staged.clone();
        changed[at] ^= 1;
        changed
    };
    // The text and the tag of each chunk.
    for (chunk, text_at, tag_at) in [
        (0, 0, PLAIN),
        (1, SEALED + 5, SEALED + PLAIN + 3),
        (2, 2 * SEALED, 2 * SEALED + PLAIN),
        (3, 3 * SEALED, 3 * SEALED + 100),
    ] {
        assert_fault(&message, &flip(text_at), &text, chunk);
        assert_fault(&message, &flip(tag_at), &text, chunk);
    }
    // The final tag stands behind four chunks.
    assert_fault(&message, &flip(staged.len() - 1), &text, 4);

    let (first, rest) = staged.split_at(SEALED);
    let (second, end) = rest.split_at(SEALED);
    // Swapped, repeated, left out, and bytes of another message.
    assert_fault(&message, &[second, first, end].concat(), &text, 0);
    assert_fault(&message, &[first, first, end].concat(), &text, 1);
    assert_fault(&message, &[first, end].concat(), &text, 1);
    let (other, _) = stage_with(StagingWriter::new().unwrap(), &[&text]);
    assert_fault(&message, &other, &text, 0);

    // Cut at each chunk's end, with and without the final tag.
    let tag = &staged[staged.len() - TAG..];
    for chunks in 0..4 {
        let cut = &staged[..chunks * SEALED];
        let (given, end) = read(&message, cut, 1000);
        assert_eq!(end, Err(Error::Damaged));
        assert!(given.len() <= chunks.saturating_sub(1) * PLAIN && text.starts_with(&given));
        assert_fault(&message, &[cut, tag].concat(), &text, chunks);
    }
    // Bytes added.
    for size in [1000, staged.len() + 1] {
        let (given, end) = read(&message, &[&staged[..], b"x"].concat(), size);
        assert_eq!(end, Err(Error::Damaged));
        assert!(text.starts_with(&given));
    }
    // A length one more and one less.
    for length in [message.length - 1, message.length + 1] {
        let (key, salt) = secrets();
        let wrong = StagedMessage { key, salt, length };
        let (given, end) = read(&wrong, &staged, 1000);
        assert_eq!(end, Err(Error::Damaged));
        assert!(given.len() <= 2 * PLAIN && text.starts_with(&given));
    }
}

/// HMAC-SHA256 with a key of at most one block, for the test below only.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0; 64];
    block[..key.len()].copy_from_slice(key);
    let inner = Sha256::new()
        .chain_update(block.map(|byte| byte ^ 0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(block.map(|byte| byte ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// The five bytes of R1's `info`.
const INFO: [u8; 5] = [0xd2, 2, 9, 2, 10];

/// R1's sealing written out by hand, for tests only: `plaintext` and its tag, with the key derived from
/// `derived_from`, the number `index` in the nonce and `info`, then `length` if there is one, as the
/// associated data. **Not reviewed by a cryptographer.**
fn seal(
    derived_from: [u8; 5],
    info: [u8; 5],
    index: u64,
    length: Option<u64>,
    plaintext: &[u8],
) -> Vec<u8> {
    let (key, salt) = secrets();
    let prk = hmac(salt.as_slice(), key.as_slice());
    let first = hmac(&prk, &[&derived_from[..], &[1]].concat());
    let second = hmac(&prk, &[&first[..], &derived_from, &[2]].concat());
    let derived = [first, second].concat();
    let nonce = [&derived[32..39], &index.to_be_bytes()].concat();
    let mut data = info.to_vec();
    if let Some(length) = length {
        data.extend(length.to_be_bytes());
    }
    // The buffer is of the type of a crate that this one does not name.
    #[allow(clippy::default_trait_access)]
    let mut buffer = Default::default();
    Extend::extend(&mut buffer, plaintext.iter().copied());
    MODE.encrypt_in_place(&CIPHER, &derived[..32], &nonce, &data, &mut buffer)
        .unwrap();
    buffer.to_vec()
}

/// The tag over nothing with the number `index`, as the final tag is made if `length` is there.
fn tag_over_nothing(index: u64, length: Option<u64>) -> Vec<u8> {
    seal(INFO, INFO, index, length, b"")
}

/// A message of one chunk, so that nothing of it may be given if it is refused. The hand-written
/// sealing makes the writer's own bytes for it: a forgery differs in the one thing that it names.
fn one_chunk() -> (Vec<u8>, StagedMessage, Vec<u8>) {
    let text = varied(300);
    let (staged, message) = stage(&text);
    let length = text.len() as u64;
    let by_hand = [
        seal(INFO, INFO, 0, None, &text),
        tag_over_nothing(1, Some(length)),
    ]
    .concat();
    assert_eq!(by_hand, staged);
    (staged, message, text)
}

fn assert_refused(message: &StagedMessage, forged: &[u8], what: &str) {
    for size in [1, 100, forged.len()] {
        let (given, end) = read(message, forged, size);
        assert_eq!(end, Err(Error::Damaged), "{what}, pieces of {size}");
        assert!(given.is_empty(), "{what}, pieces of {size}");
    }
}

#[test]
fn inv_1_a_chunk_under_another_number_is_refused() {
    let (staged, message, text) = one_chunk();
    let tag = &staged[staged.len() - TAG..];
    for index in [1, 2, u64::MAX] {
        let chunk = seal(INFO, INFO, index, None, &text);
        assert_refused(
            &message,
            &[&chunk, tag].concat(),
            &format!("number {index}"),
        );
    }
}

#[test]
fn inv_1_a_changed_info_is_refused() {
    let (staged, message, text) = one_chunk();
    let length = text.len() as u64;
    let (chunk, tag) = staged.split_at(staged.len() - TAG);
    for byte in 0..INFO.len() {
        let mut info = INFO;
        info[byte] ^= 1;
        let other_chunk = seal(INFO, info, 0, None, &text);
        let other_tag = seal(INFO, info, 1, Some(length), b"");
        let all_other = [
            seal(info, info, 0, None, &text),
            seal(info, info, 1, Some(length), b""),
        ]
        .concat();
        for (what, forged) in [
            ("the chunk", [&other_chunk, tag].concat()),
            ("the final tag", [chunk, &other_tag].concat()),
            ("the key and both", all_other),
        ] {
            assert_refused(&message, &forged, &format!("byte {byte}, {what}"));
        }
    }
}

#[test]
fn inv_1_a_wrong_final_tag_is_refused() {
    let (staged, message, text) = one_chunk();
    let length = text.len() as u64;
    let chunk = &staged[..staged.len() - TAG];
    for (what, index, counted) in [
        ("the number of the last chunk", 0, Some(length)),
        ("a number too high", 2, Some(length)),
        ("a length one less", 1, Some(length - 1)),
        ("a length one more", 1, Some(length + 1)),
        ("the staged length", 1, Some(staged.len() as u64)),
        ("no length", 1, None),
    ] {
        let tag = tag_over_nothing(index, counted);
        assert_refused(&message, &[chunk, &tag].concat(), what);
    }
}

#[test]
fn inv_1_an_empty_chunk_behind_a_full_last_one_is_refused() {
    let text = varied(PLAIN);
    let (staged, message) = stage(&text);
    let length = Some(PLAIN as u64);
    // The hand-written derivation is that of the writer: it makes the same final tag.
    assert_eq!(tag_over_nothing(1, length), staged[SEALED..]);

    let forged = [
        &staged[..SEALED],
        &tag_over_nothing(1, None),
        &tag_over_nothing(2, length),
    ]
    .concat();
    assert_fault(&message, &forged, &text, 1);
    // The same bytes, read by a reader that has no more than the empty chunk's tag to go by: the
    // empty chunk's tag does not pass for the final one.
    assert_fault(&message, &forged[..staged.len()], &text, 1);
}

#[test]
fn an_end_without_the_final_tag_is_no_end() {
    let text = varied(2 * PLAIN + 7);
    let (staged, message) = stage(&text);
    for came in [0, SEALED, 2 * SEALED, staged.len() - TAG, staged.len() - 1] {
        assert_eq!(
            read(&message, &staged[..came], 9_999).1,
            Err(Error::Damaged),
            "{came}"
        );
    }
}

#[test]
fn inv_5_the_reader_takes_its_length_and_no_byte_more() {
    limited(4 * SEALED, || {
        let (staged, message) = stage(&varied(PLAIN + 1));
        let mut text = Zeroizing::new(Vec::new());
        let longer = [&staged[..], &[0]].concat();
        let mut spare = budget(longer.len() as u64);
        assert_eq!(
            message.reader().read(&longer, &mut text, &mut spare).err(),
            Some(Error::Damaged)
        );
        // The byte behind the end, in a call of its own.
        let reader = message
            .reader()
            .read(&staged, &mut text, &mut spare)
            .unwrap();
        assert_eq!(
            reader.read(&[0], &mut text, &mut spare).err(),
            Some(Error::Damaged)
        );

        text.clear();
        let mut short = budget(staged.len() as u64 - 1);
        assert_eq!(
            message.reader().read(&staged, &mut text, &mut short).err(),
            Some(Error::BytesSpent)
        );
        assert!(text.is_empty());
        assert_eq!(short.bytes, staged.len() as u64 - 1);

        let mut fits = budget(staged.len() as u64);
        let reader = message
            .reader()
            .read(&staged, &mut text, &mut fits)
            .unwrap();
        assert_eq!(reader.finish(), Ok(()));
        assert_eq!(fits.bytes, 0);
    });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn inv_5_any_bytes_are_refused(
        length in near_a_border(),
        bytes in proptest::collection::vec(any::<u8>(), 0..3000),
        size in 1..70_000usize,
        repeat in any::<bool>(),
    ) {
        let (staged, message) = stage(&varied(length));
        // As long as the real one, or whatever came.
        let bytes: Vec<u8> = if repeat && !bytes.is_empty() {
            bytes.iter().copied().cycle().take(staged.len()).collect()
        } else {
            bytes
        };
        prop_assume!(bytes != staged);
        let (given, end) = read(&message, &bytes, size);
        prop_assert!(end.is_err());
        prop_assert!(given.is_empty());
    }
}

#[test]
fn inv_5_one_chunk_is_held() {
    limited(MAX, || {
        let piece = vec![b'x'; 40_000];
        let mut staged = Vec::new();
        let mut staged_pieces = 0;
        let mut writer = fixed();
        let (mut taken, mut written_held) = (0usize, 0);
        while taken < MAX {
            let now = &piece[..piece.len().min(MAX - taken)];
            writer = writer.write(now, &mut staged).unwrap();
            taken += now.len();
            staged_pieces += 1;
            written_held = written_held.max(taken - staged.len() / SEALED * PLAIN);
            assert_eq!(staged.len() % SEALED, 0);
        }
        assert!(staged_pieces > 1000);
        let message = writer.finish(&mut staged).unwrap();

        let mut reader = message.reader();
        let mut text = Zeroizing::new(Vec::with_capacity(2 * PLAIN));
        let mut spare = budget(staged.len() as u64);
        let (mut came, mut given, mut read_held) = (0usize, 0, 0);
        for piece in staged.chunks(1009) {
            reader = reader.read(piece, &mut text, &mut spare).unwrap();
            came += piece.len();
            given += text.len();
            text.clear();
            read_held = read_held.max(came - given - given.div_ceil(PLAIN) * TAG);
        }
        reader.finish().unwrap();
        assert_eq!(given, MAX);
        println!("held: {written_held} writing, {read_held} reading");
        assert!(written_held < PLAIN);
        assert!(read_held < HELD);
    });
}

#[test]
fn inv_1_no_piece_of_the_text_is_staged() {
    let marker = b"marker-of-the-plaintext";
    let text: Vec<u8> = marker.iter().copied().cycle().take(3 * PLAIN).collect();
    let (staged, _) = stage(&text);
    let (key, salt) = secrets();
    for needle in [&marker[..8], &key[..8], &salt[..8]] {
        assert!(!staged.windows(needle.len()).any(|window| window == needle));
    }
}

#[test]
fn two_writers_share_nothing() {
    let text = varied(2 * PLAIN + 1);
    let (first, one) = stage_with(StagingWriter::new().unwrap(), &[&text]);
    let (second, two) = stage_with(StagingWriter::new().unwrap(), &[&text]);
    assert_ne!(*one.key, *two.key);
    assert_ne!(*one.salt, *two.salt);
    assert_ne!(*one.key, *one.salt);
    for (a, b) in first.chunks(SEALED).zip(second.chunks(SEALED)) {
        assert_ne!(a, b);
    }
    assert_eq!(read(&one, &first, 5000), (text.clone(), Ok(())));
    assert_eq!(read(&two, &second, 5000), (text.clone(), Ok(())));
    assert_eq!(read(&one, &second, 5000).1, Err(Error::Damaged));
    assert_eq!(read(&two, &first, 5000).1, Err(Error::Damaged));
}

struct NoRandomness(u32);

impl TryRng for NoRandomness {
    type Error = std::io::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::io::Error::other("none"))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::io::Error::other("none"))
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        self.0 = self
            .0
            .checked_sub(1)
            .ok_or_else(|| std::io::Error::other("none"))?;
        Ok(())
    }
}

#[test]
fn no_random_bytes_no_writer() {
    // No key, or a key and no salt.
    for draws in [0, 1] {
        assert_eq!(
            StagingWriter::drawn(&mut NoRandomness(draws)).err(),
            Some(Error::RandomSource)
        );
    }
}

#[test]
fn inv_7_a_failure_shows_nothing() {
    for (error, words) in [
        (Error::EmptyMessage, "an empty message is not staged"),
        (
            Error::RandomSource,
            "the operating system gave no randomness",
        ),
        (Error::Encrypt, "encryption failed"),
        (
            Error::BytesSpent,
            "the input is longer than the budget allows",
        ),
        (Error::Damaged, "the input is malformed, cut off or changed"),
    ] {
        assert_eq!(error.to_string(), words);
    }
    assert_eq!(format!("{:?}", Error::EmptyMessage), "EmptyMessage");

    <StagingWriter as NoDebug<_>>::check();
    <StagedMessage as NoDebug<_>>::check();
    <StagingReader<'static> as NoDebug<_>>::check();

    send::<StagingWriter>();
    send::<StagedMessage>();
    send::<StagingReader<'static>>();
}

/// A call of `check` does not compile if the type is `Debug`: it then has two answers.
trait NoDebug<A> {
    fn check() {}
}
impl<T> NoDebug<()> for T {}
impl<T: std::fmt::Debug> NoDebug<u8> for T {}

fn send<T: Send>() {}

#[test]
fn an_empty_message_is_refused() {
    limited(0, || {
        for before in [Vec::new(), b"here already".to_vec()] {
            let mut staged = before.clone();
            assert_eq!(fixed().finish(&mut staged).err(), Some(Error::EmptyMessage));
            let mut writer = fixed();
            for _ in 0..3 {
                writer = writer.write(b"", &mut staged).unwrap();
            }
            assert_eq!(writer.finish(&mut staged).err(), Some(Error::EmptyMessage));
            assert_eq!(staged, before);
        }
    });
}
