//! The bytes of a record (SCR-044, SCR-056): what the writer gives, and what the reader refuses.

use std::io::ErrorKind;

use proptest::collection::vec;
use proptest::prelude::*;

use super::crash::check_every_fault;
use super::rules::EXAMPLE;
use super::*;
use crate::fake::Fault;
use crate::{Budget, Record, VspHeader};

const MAX_PARTS: u32 = 75_497_472;
const AMPLE: usize = 75_563_007;

/// File 1 of SCR-056, "Example files", copied by hand.
fn file_1() -> Vec<u8> {
    [
        b"\x56\x53\x50\x31".as_slice(),
        b"\x00\x3a",
        b"\x01",
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
        b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf",
        b"\xc1\xc2\xc3\xc4\xc5",
        b"\x01\x02\x03\x04",
        b"\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00\x00\x00",
        b"\x11\x12\x13",
        b"\x31\x32\x33\x34",
        b"\x21\x22\x23\x24\x25",
        &SIG,
        b"\x03\xa2\x2e\x15\x31\xff\xab\xd0\x47\xd3\x5c\x44\x05\x12\x74\xa2",
        b"\x4c\xd7\xb7\x71\x37\x03\xb9\xef\xd0\xf7\x9d\xc6\xbe\xc0\xd0\x7d",
    ]
    .concat()
}

/// File 2, with an empty `routing` and four empty parts.
fn file_2() -> Vec<u8> {
    [
        b"\x56\x53\x50\x31\x00\x35\x01".as_slice(),
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
        b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf",
        b"\x01\x02\x03\x04",
        &[0; 16],
        &SIG,
        b"\xe8\xd9\x2f\x16\xad\x4f\x0d\x32\xb0\xf0\x38\x30\x5c\x2d\x12\x10",
        b"\x3d\x60\x94\x8d\xc8\x95\x6d\x0d\x60\xfe\x36\xce\x8c\x5f\x64\x31",
    ]
    .concat()
}

/// File 3: file 1 with two bytes of `previews`, so that all four parts are there.
fn file_3() -> Vec<u8> {
    let mut bytes = file_1();
    bytes.truncate(PARTS_AT + PARTS_1.len());
    bytes[63] = 2;
    bytes.extend(b"\x41\x42");
    bytes.extend(SIG);
    bytes.extend(b"\xb7\xe7\xca\x2d\x9a\x06\xb2\x47\xff\xee\x77\x2f\x1e\x34\x9f\xa8");
    bytes.extend(b"\x62\xb4\x25\x0b\xad\xce\x95\xdb\x8d\x8f\xbf\x96\x8a\x20\xa8\x93");
    bytes
}

const SIG: [u8; 64] = [0x55; 64];
const PARTS_1: &[u8] = b"\x11\x12\x13\x31\x32\x33\x34\x21\x22\x23\x24\x25";
/// Where the parts of file 1 begin, and where its trailer does.
const PARTS_AT: usize = 64;
const TRAILER_AT: usize = 140;

fn header_1() -> VspHeader {
    VspHeader {
        delivery_id: *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
        account: *b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf",
        routing: b"\xc1\xc2\xc3\xc4\xc5".to_vec(),
        seal_epoch: 16_909_060,
        lens: [3, 4, 5, 0],
    }
}

fn header_2() -> VspHeader {
    VspHeader {
        routing: Vec::new(),
        lens: [0; 4],
        ..header_1()
    }
}

const PARTS_3: &[u8] = b"\x11\x12\x13\x31\x32\x33\x34\x21\x22\x23\x24\x25\x41\x42";

fn header_3() -> VspHeader {
    VspHeader {
        lens: [3, 4, 5, 2],
        ..header_1()
    }
}

fn example() -> Name {
    Name::new(EXAMPLE).unwrap()
}

/// A spool that finds these bytes under the name of the two example files.
fn spool_with(bytes: &[u8]) -> (FakeFs, Spool) {
    let left = Disk::from([((Dir::Ready, EXAMPLE.to_owned()), Node::File(bytes.to_vec()))]);
    let fs = FakeFs::new(&left);
    let (spool, _) = open(&fs, PLENTY).unwrap();
    (fs, spool)
}

fn write_record(spool: &Spool, header: &VspHeader, pieces: &[&[u8]]) -> Result<(), Error> {
    write_signed(spool, header, pieces, &SIG)
}

fn write_signed(
    spool: &Spool,
    header: &VspHeader,
    pieces: &[&[u8]],
    sig: &[u8; 64],
) -> Result<(), Error> {
    let writer = spool.create(header)?;
    let writer = pieces
        .iter()
        .try_fold(writer, |writer, piece| writer.write(piece))?;
    writer.commit(sig)
}

/// Reads the parts with a buffer of this size, up to the end or the first error.
fn send(record: &Record<'_>, buffer: usize) -> (Vec<u8>, Result<(), Error>) {
    let mut parts = match record.parts() {
        Ok(parts) => parts,
        Err(error) => return (Vec::new(), Err(error)),
    };
    let mut sent = Vec::new();
    let mut buffer = vec![0; buffer];
    loop {
        match parts.read(&mut buffer) {
            Ok(0) => return (sent, Ok(())),
            Ok(read) => sent.extend(&buffer[..read]),
            Err(error) => return (sent, Err(error)),
        }
    }
}

/// Checks these bytes as a stored record. Whatever comes of it, the file stays as it is.
fn check_file(bytes: &[u8], budget: &mut Budget) -> Result<(), Error> {
    let (fs, spool) = spool_with(bytes);
    let before = live(&fs);
    let result = spool.take(&example()).unwrap().check(budget).map(|_| ());
    assert_eq!(live(&fs), before);
    assert_eq!(listed(&spool), [example()].into());
    result
}

fn is_damaged(bytes: &[u8]) -> bool {
    let result = check_file(bytes, &mut Budget::new(AMPLE));
    matches!(result, Err(Error::Damaged))
}

fn is_unknown_version(bytes: &[u8]) -> bool {
    let result = check_file(bytes, &mut Budget::new(AMPLE));
    matches!(result, Err(Error::UnknownVersion))
}

/// Puts the right trailer behind these bytes.
fn sealed(mut bytes: Vec<u8>) -> Vec<u8> {
    let trailer = blake3::hash(&bytes);
    bytes.extend(trailer.as_bytes());
    bytes
}

/// File 1 with these bytes at this place and its trailer computed again.
fn file_1_with(at: usize, new: &[u8]) -> Vec<u8> {
    let mut bytes = file_1();
    bytes.truncate(TRAILER_AT);
    bytes[at..at + new.len()].copy_from_slice(new);
    sealed(bytes)
}

#[test]
fn the_writer_gives_the_bytes_of_the_request() {
    for (header, parts, expected) in [
        (header_1(), PARTS_1, file_1()),
        (header_2(), &[], file_2()),
        (header_3(), PARTS_3, file_3()),
    ] {
        let (fs, spool) = empty_spool(PLENTY);
        write_record(&spool, &header, &[parts]).unwrap();
        let (_, bytes) = live(&fs).pop_first().unwrap();
        assert_eq!(bytes, Node::File(expected.clone()));
        // The header and the trailer count towards the limit.
        assert_eq!(spool.used_bytes().unwrap(), expected.len() as u64);
        assert_eq!(listed(&spool), [example()].into());
    }
}

#[test]
fn the_reader_takes_the_bytes_of_the_request() {
    for (bytes, header, parts) in [
        (file_1(), header_1(), PARTS_1),
        (file_2(), header_2(), &[]),
        (file_3(), header_3(), PARTS_3),
    ] {
        let (_, spool) = spool_with(&bytes);
        let taken = spool.take(&example()).unwrap();
        let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
        assert_eq!(*record.header(), header);
        assert_eq!(*record.edge_sig(), SIG);
        for buffer in 1..=20 {
            let (sent, end) = send(&record, buffer);
            assert_eq!(sent, parts);
            end.unwrap();
        }
        drop(record);
        taken.remove().unwrap();
    }
}

#[test]
fn inv_5_every_cut_and_every_extra_byte_is_damage() {
    let whole = file_1();
    assert_eq!(whole.len(), 172);
    for len in 0..whole.len() {
        assert!(is_damaged(&whole[..len]), "{len} bytes");
    }
    assert!(is_damaged(&[whole.as_slice(), &[0]].concat()));
    // Also behind a right trailer.
    assert!(is_damaged(&sealed([&whole[..TRAILER_AT], &[0]].concat())));
    assert!(is_damaged(&sealed(whole[..TRAILER_AT - 1].to_vec())));
}

#[test]
fn every_changed_byte_is_refused() {
    let whole = file_1();
    for at in 0..whole.len() {
        for change in 1..=255 {
            let mut bytes = whole.clone();
            bytes[at] ^= change;
            if at == 6 {
                assert!(is_unknown_version(&bytes));
            } else {
                assert!(is_damaged(&bytes), "byte {at} xor {change}");
            }
        }
    }
}

#[test]
fn each_check_refuses_alone_behind_a_right_trailer() {
    check_file(&file_1_with(0, b""), &mut Budget::new(AMPLE)).unwrap();
    let damaged: [(&str, usize, &[u8]); 13] = [
        ("magic", 0, b"VSP2"),
        ("magic and ver", 0, b"VSP2\x00\x3a\x02"),
        ("hdr_len 1", 4, &[0, 1]),
        ("hdr_len 52", 4, &[0, 52]),
        ("hdr_len one too small", 4, &[0, 57]),
        ("hdr_len one too large", 4, &[0, 59]),
        ("hdr_len in a file too short for it", 4, &[255, 255]),
        ("delivery id, first bit", 7, &[0x80]),
        ("delivery id, last bit", 22, &[0x0e]),
        ("account, first bit", 23, &[0x20]),
        ("account, last bit", 38, &[0xae]),
        ("lens one too small", 48, &[0, 0, 0, 2]),
        ("lens one too large", 60, &[0, 0, 0, 1]),
    ];
    for (what, at, new) in damaged {
        assert!(is_damaged(&file_1_with(at, new)), "{what}");
    }
    assert!(is_damaged(&file_1_with(48, &[255; 16])));
    for ver in [0, 2, 255] {
        assert!(is_unknown_version(&file_1_with(6, &[ver])));
    }
    assert!(is_unknown_version(&file_1_with(4, &[0, 1, 2])));
    // A header that the file cannot hold is damage before it is charged.
    let result = check_file(&file_1_with(4, &[255, 255]), &mut Budget::new(0));
    assert!(matches!(result, Err(Error::Damaged)));
    // Room for the header, the signature and the trailer comes before the charge too.
    let result = check_file(&file_1()[..159], &mut Budget::new(0));
    assert!(matches!(result, Err(Error::Damaged)));
    let result = check_file(&file_1()[..160], &mut Budget::new(0));
    assert!(matches!(result, Err(Error::OverBudget)));
    // Seven bytes are enough to see the version, and six are not.
    assert!(is_unknown_version(b"VSP1\x00\x35\x02"));
    assert!(is_damaged(b"VSP1\x00\x35"));
}

/// The longest header, with parts of this length.
fn longest_header(parts: u32) -> VspHeader {
    VspHeader {
        routing: vec![7; 65_418],
        lens: [0, parts, 0, 0],
        ..header_1()
    }
}

#[test]
fn inv_5_the_budget_holds_at_the_byte() {
    let after = |bytes: &[u8], budget| {
        let mut budget = Budget::new(budget);
        let result = check_file(bytes, &mut budget);
        (result, budget.remaining())
    };
    // File 1: 58 bytes of header and 12 of parts.
    assert!(matches!(after(&file_1(), 70), (Ok(()), 0)));
    assert!(matches!(after(&file_1(), 76), (Ok(()), 6)));
    // The header was charged, and the piece that did not fit was not.
    let (result, left) = after(&file_1(), 69);
    assert!(matches!(result, Err(Error::OverBudget)));
    assert_eq!(left, 11);
    let (result, left) = after(&file_1(), 57);
    assert!(matches!(result, Err(Error::OverBudget)));
    assert_eq!(left, 57);
    assert!(matches!(after(&file_2(), 53), (Ok(()), 0)));
}

#[test]
fn inv_5_each_piece_is_charged_before_it_is_read() {
    let (fs, spool) = empty_spool(PLENTY);
    let header = VspHeader {
        lens: [0, 100_000, 0, 0],
        ..header_1()
    };
    write_record(&spool, &header, &[&vec![3; 100_000]]).unwrap();
    let taken = spool.take(&header.name()).unwrap();
    let reads = |budget: usize| {
        let mut budget = Budget::new(budget);
        let before = fs.operations();
        let result = taken.check(&mut budget).map(|_| ());
        (result, budget.remaining(), fs.operations() - before)
    };
    // Pieces of 65,536 and 34,464 bytes behind a header of 58.
    let (whole, left, all) = reads(100_058);
    whole.unwrap();
    assert_eq!(left, 0);
    let (result, left, one_piece) = reads(100_057);
    assert!(matches!(result, Err(Error::OverBudget)));
    assert_eq!(left, 34_463);
    let (result, left, no_piece) = reads(58 + 65_535);
    assert!(matches!(result, Err(Error::OverBudget)));
    assert_eq!(left, 65_535);
    assert_eq!(one_piece - no_piece, 65_536_usize.div_ceil(50));
    // The rest of the parts, two reads of `edge_sig`, and the trailer.
    assert_eq!(all - one_piece, 34_464_usize.div_ceil(50) + 2 + 1);
}

/// Operations are the opening and each read. A read gives at most 50 bytes.
#[test]
fn inv_5_a_refusal_ends_the_reading() {
    let operations = |bytes: &[u8]| {
        let (fs, spool) = spool_with(bytes);
        let taken = spool.take(&example()).unwrap();
        let before = fs.operations();
        assert!(taken.check(&mut Budget::new(AMPLE)).is_err());
        fs.operations() - before
    };
    // Too short for the seven bytes: refused by its length alone.
    assert_eq!(operations(b""), 1);
    assert_eq!(operations(b"VSP1\x00\x35"), 1);
    // After the seven bytes: the version, and a header that the file cannot hold.
    assert_eq!(operations(&file_1_with(6, &[2])), 2);
    assert_eq!(operations(&file_1_with(4, &[255, 255])), 2);
    // After the header, before a part: the last of its bytes says how long the file has to be. The ids,
    // `routing`, the epoch and four lengths.
    assert_eq!(operations(&file_1_with(60, &[0, 0, 0, 1])), 2 + 8);
    // The parts, two reads of `edge_sig`, and the trailer.
    assert_eq!(operations(&file_1_with(0, b"")[..171]), 2 + 8);
    let mut wrong_trailer = file_1();
    wrong_trailer[171] ^= 1;
    assert_eq!(operations(&wrong_trailer), 2 + 8 + 1 + 2 + 1);
}

#[test]
fn inv_5_a_header_is_charged_before_it_is_held() {
    let (fs, spool) = empty_spool(PLENTY);
    write_record(&spool, &longest_header(0), &[]).unwrap();
    assert_eq!(fs.bytes(), 65_573);
    let taken = spool.take(&example()).unwrap();
    let before = fs.operations();
    let mut budget = Budget::new(65_470);
    let result = taken.check(&mut budget);
    assert!(matches!(result, Err(Error::OverBudget)));
    assert_eq!(budget.remaining(), 65_470);
    // The opening, and the read of the first seven bytes.
    assert_eq!(fs.operations() - before, 2);
    taken.check(&mut Budget::new(65_471)).unwrap();
}

#[test]
fn a_failed_read_is_not_damage() {
    let check_and_send = |fs: &FakeFs, spool: &Spool| {
        let taken = spool.take(&example()).unwrap();
        let start = fs.operations();
        let checked = taken.check(&mut Budget::new(AMPLE));
        let (sent, end) = match &checked {
            Ok(record) => send(record, 5),
            Err(_) => (Vec::new(), Ok(())),
        };
        let failed = checked.err().or(end.err());
        (sent, failed, fs.operations() - start)
    };
    let (fs, spool) = spool_with(&file_1());
    let (sent, failed, operations) = check_and_send(&fs, &spool);
    assert!(sent == PARTS_1 && failed.is_none() && operations > 10);
    for operation in 1..=operations {
        // `take` looks at the file first.
        fs.fail(fs.operations() + operation, Fault::ErrorBefore);
        let (sent, failed, _) = check_and_send(&fs, &spool);
        assert!(matches!(failed, Some(Error::Io(_))), "{operation}");
        assert!(sent.len() < PARTS_1.len() && PARTS_1.starts_with(&sent));
        // The record can be taken again, and it is whole.
        let (sent, failed, _) = check_and_send(&fs, &spool);
        assert!(sent == PARTS_1 && failed.is_none());
    }
}

#[test]
fn a_read_that_a_signal_interrupts_is_tried_again() {
    let (fs, spool) = spool_with(&file_1());
    fs.set_error(ErrorKind::Interrupted);
    let taken = spool.take(&example()).unwrap();
    fs.fail(fs.operations() + 1, Fault::ErrorBefore);
    let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
    let mut parts = record.parts().unwrap();
    fs.fail(fs.operations(), Fault::ErrorBefore);
    assert_eq!(parts.read(&mut [0; 20]).unwrap(), PARTS_1.len());
}

#[test]
fn a_stopped_spool_checks_and_sends_nothing() {
    let (fs, spool) = spool_with(&file_1());
    let taken = spool.take(&example()).unwrap();
    let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
    let mut parts = record.parts().unwrap();
    let writer = spool.create_raw(name("a")).unwrap();
    fs.fail(fs.operations(), Fault::ErrorBefore);
    drop(writer);
    assert!(matches!(parts.read(&mut [0; 5]), Err(Error::Stopped)));
    assert!(matches!(record.parts().err(), Some(Error::Stopped)));
    let again = taken.check(&mut Budget::new(AMPLE));
    assert!(matches!(again, Err(Error::Stopped)));
}

#[test]
fn fr_3_a_byte_changed_between_the_check_and_the_sending_read_is_refused() {
    // Changes the file after the check, before or after the sending read has opened it.
    let send_changed = |opened: bool, size: usize, change: &dyn Fn(&mut Vec<u8>)| {
        let (fs, spool) = spool_with(&file_1());
        let taken = spool.take(&example()).unwrap();
        let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
        if !opened {
            fs.change(EXAMPLE, change);
        }
        let mut parts = record.parts().unwrap();
        if opened {
            fs.change(EXAMPLE, change);
        }
        let changed = live(&fs);
        let mut sent = Vec::new();
        let result = loop {
            let mut buffer = vec![0; size];
            match parts.read(&mut buffer) {
                Ok(0) => break Ok(()),
                Ok(read) => sent.extend(&buffer[..read]),
                Err(error) => {
                    // Nothing of the piece that stays back, and the same answer from now on.
                    assert_eq!(buffer, vec![0; size]);
                    for mut buffer in [vec![0; size], Vec::new()] {
                        assert!(matches!(parts.read(&mut buffer), Err(Error::Damaged)));
                    }
                    break Err(error);
                }
            }
        };
        assert_eq!(live(&fs), changed);
        (sent, result)
    };
    for opened in [false, true] {
        for size in [1, 20] {
            for at in 0..file_1().len() {
                let (sent, result) = send_changed(opened, size, &|bytes| bytes[at] ^= 1);
                if (PARTS_AT..PARTS_AT + PARTS_1.len()).contains(&at) {
                    assert!(matches!(result, Err(Error::Damaged)), "byte {at}");
                    // All pieces but the last.
                    assert_eq!(sent.len(), if size == 1 { 11 } else { 0 });
                } else {
                    result.unwrap();
                    assert_eq!(sent, PARTS_1);
                }
            }
            for len in 0..PARTS_AT + PARTS_1.len() {
                let (sent, result) = send_changed(opened, size, &|bytes| bytes.truncate(len));
                assert!(matches!(result, Err(Error::Damaged)), "{len} bytes");
                assert!(sent.len() < PARTS_1.len() && PARTS_1.starts_with(&sent));
            }
        }
    }
}

/// The length is taken with the record, and a file that has become shorter ends a read too early.
#[test]
fn a_file_cut_between_its_length_and_its_check_is_damaged() {
    for len in 0..172 {
        let (fs, spool) = spool_with(&file_1());
        let taken = spool.take(&example()).unwrap();
        fs.change(EXAMPLE, |bytes| bytes.truncate(len));
        let result = taken.check(&mut Budget::new(AMPLE));
        assert!(matches!(result, Err(Error::Damaged)), "{len} bytes");
    }
}

#[test]
fn fr_3_a_record_that_fails_the_check_stays_on_the_disk() {
    for bytes in [file_1_with(0, b"X"), file_1_with(6, &[2]), Vec::new()] {
        let (fs, spool) = spool_with(&bytes);
        let before = live(&fs);
        let changes = fs.syncs();
        for _ in 0..2 {
            let taken = spool.take(&example()).unwrap();
            assert!(taken.check(&mut Budget::new(AMPLE)).is_err());
            // Still held.
            assert!(matches!(spool.take(&example()), Err(Error::NotFound)));
        }
        assert_eq!(live(&fs), before);
        assert_eq!(fs.syncs(), changes);
        drop(spool);
        // A start checks no record.
        let (spool, found) = open(&fs, PLENTY).unwrap();
        assert_eq!(found, Recovered::default());
        assert_eq!(listed(&spool), [example()].into());
        assert_eq!(live(&fs), before);
    }
}

#[test]
fn parts_that_do_not_match_lens_store_nothing() {
    let (fs, spool) = empty_spool(PLENTY);
    let nothing_is_left = || {
        assert_eq!(live(&fs), Disk::new());
        assert_eq!(spool.used_bytes().unwrap(), 0);
    };
    let is_bad = |result| assert!(matches!(result, Err(Error::BadRecord)));
    is_bad(write_record(&spool, &header_1(), &[PARTS_1, b"x"]));
    nothing_is_left();
    is_bad(write_record(&spool, &header_2(), &[b"x"]));
    nothing_is_left();
    is_bad(write_record(&spool, &header_1(), &[&PARTS_1[1..]]));
    nothing_is_left();
    is_bad(write_record(&spool, &header_1(), &[]));
    nothing_is_left();
    drop(spool.create(&header_1()).unwrap().write(PARTS_1).unwrap());
    nothing_is_left();
    // More is refused before the piece is written: only the removal touches the disk.
    let writer = spool.create(&header_1()).unwrap();
    let before = fs.operations();
    is_bad(writer.write(&[0; 13]).map(|_| ()));
    assert_eq!(fs.operations() - before, 1);
    write_record(&spool, &header_1(), &[PARTS_1]).unwrap();
}

#[test]
fn inv_5_parts_larger_than_a_frame_are_refused_first() {
    let (fs, spool) = empty_spool(PLENTY);
    let before = fs.operations();
    for lens in [
        // The four together. The large part is `seipd`, or the second limit would refuse it first.
        [0, 0, MAX_PARTS, 1],
        [1, 1, MAX_PARTS, 0],
        // `pkesk` and `envelope` together (SCR-054, decision 3).
        [1_048_576, 1, 0, 0],
        [0, 1_048_577, 0, 0],
        [u32::MAX; 4],
    ] {
        let header = VspHeader { lens, ..header_1() };
        assert!(matches!(
            spool.create(&header).err(),
            Some(Error::BadRecord)
        ));
    }
    let mut header = longest_header(0);
    header.routing.push(7);
    assert!(matches!(
        spool.create(&header).err(),
        Some(Error::BadRecord)
    ));
    assert_eq!(fs.operations(), before);

    for lens in [[1, 1, MAX_PARTS - 3, 1], [1_048_575, 1, 0, 0]] {
        let largest = VspHeader {
            lens,
            ..longest_header(0)
        };
        drop(spool.create(&largest).unwrap());
    }
}

/// SCR-044 gives the reader no bound of 72 MiB, or a lower one could strand stored mail. All the bytes are
/// `pkesk`, so this shows the same for the writer's limit on that part (SCR-054, decision 3).
#[test]
fn the_reader_has_no_bound_of_its_own_on_the_parts() {
    let mut header = header_2().encode().unwrap();
    header[43..47].copy_from_slice(&(MAX_PARTS + 1).to_be_bytes());
    let mut hash = blake3::Hasher::new();
    let zeros = || std::io::Read::take(std::io::repeat(0), u64::from(MAX_PARTS) + 1);
    hash.update(&header);
    hash.update_reader(zeros()).unwrap();
    hash.update(&SIG);
    let trailer = hash.finalize();
    let len = header.len() as u64 + u64::from(MAX_PARTS) + 1 + 64 + 32;
    let end = [SIG.as_slice(), trailer.as_bytes()].concat();
    let file = header.chain(zeros()).chain(end.as_slice());
    let mut budget = Budget::new(53 + 75_497_473);
    crate::check(file, len, &example(), &mut budget).unwrap();
    assert_eq!(budget.remaining(), 0);
}

/// The writer takes at most 65,418 bytes of `routing`, and `hdr_len` could tell of 65,482.
#[test]
fn the_reader_has_no_bound_of_its_own_on_routing() {
    let ids = &file_1()[7..39];
    let routing = vec![7; 65_482];
    let bytes = [b"VSP1\xff\xff\x01", ids, &routing, &[0; 20], &SIG].concat();
    let mut budget = Budget::new(65_535);
    check_file(&sealed(bytes), &mut budget).unwrap();
    assert_eq!(budget.remaining(), 0);
}

/// The two files of SCR-044, whose signature stands in the header.
#[test]
fn fr_3_a_file_in_the_old_order_is_damage_and_is_kept() {
    let ids = &file_1()[7..39];
    let old_1 = [
        b"\x56\x53\x50\x31\x00\x7a\x01".as_slice(),
        ids,
        b"\xc1\xc2\xc3\xc4\xc5",
        &SIG,
        b"\x01\x02\x03\x04",
        b"\x00\x00\x00\x03\x00\x00\x00\x05\x00\x00\x00\x04\x00\x00\x00\x00",
        b"\x11\x12\x13\x21\x22\x23\x24\x25\x31\x32\x33\x34",
        b"\xe4\x35\xff\x5f\xf8\xb0\x60\x97\x60\xec\x7c\xdf\x09\x9c\x76\x6b",
        b"\x1f\x05\x64\xdb\x86\x92\x9a\xb3\x34\x41\xf3\xc7\x50\xac\x82\x71",
    ];
    let old_2 = [
        b"\x56\x53\x50\x31\x00\x75\x01".as_slice(),
        ids,
        &SIG,
        b"\x01\x02\x03\x04",
        &[0; 16],
        b"\xcc\x97\x28\x53\x38\xc7\xd3\x71\x68\x5a\xcb\xc2\x1a\x13\xf9\x16",
        b"\x1a\xb5\x1d\x5b\xe0\xc3\xf8\xa8\xef\x2b\x91\x34\xe8\xec\x9e\x29",
    ];
    // The helper also looks that the file is still there, unchanged.
    assert!(is_damaged(&old_1.concat()));
    assert!(is_damaged(&old_2.concat()));
}

#[test]
fn fr_3_every_record_a_crash_leaves_passes_the_check() {
    // Four operations write such a record: the header, the parts, the signature and the trailer.
    let header = VspHeader {
        lens: [0, 1, 0, 0],
        ..header_2()
    };
    let whole = sealed([header.encode().unwrap().as_slice(), b"p", &SIG].concat());
    let name = header.name();
    let run = |faults: &[(usize, Fault)]| {
        let (fs, spool) = empty_spool(PLENTY);
        let start = fs.operations();
        for (operation, fault) in faults {
            fs.fail(start + operation, *fault);
        }
        let mut expected = Expected::new();
        if let Ok(writer) = spool.create(&header).and_then(|writer| writer.write(b"p")) {
            let expect = match writer.commit(&SIG) {
                Ok(()) => Expect::Stored(whole.clone()),
                Err(_) => Expect::Maybe(whole.clone()),
            };
            expected.insert(name.clone(), expect);
        }
        if let Ok(taken) = spool.take(&name) {
            match taken.check(&mut Budget::new(AMPLE)) {
                Ok(record) => {
                    let (sent, end) = send(&record, 9);
                    assert!(matches!(end, Ok(()) | Err(Error::Io(_))));
                    assert_eq!(sent, if end.is_ok() { b"p".as_slice() } else { b"" });
                }
                Err(error) => assert!(matches!(error, Error::Io(_))),
            }
        }
        if let Ok(taken) = spool.take(&name) {
            let expect = match taken.remove() {
                Ok(()) => Expect::Gone,
                Err(_) => Expect::Maybe(whole.clone()),
            };
            expected.insert(name.clone(), expect);
        }
        let operations = fs.operations() - start;
        drop(spool);
        (fs, expected, operations)
    };
    let every_record_passes = |spool: &Spool| {
        for name in listed(spool) {
            let taken = spool.take(&name).unwrap();
            taken.check(&mut Budget::new(AMPLE)).unwrap();
        }
    };
    check_every_fault(run, every_record_passes);
}

#[test]
fn other_spellings_are_no_names() {
    let header = header_1();
    assert_eq!(header.name().as_str(), EXAMPLE);
    let [mut other_id, mut other_account] = [header_1(), header_1()];
    other_id.delivery_id[15] ^= 1;
    other_account.account[0] ^= 0x80;
    assert_eq!(
        other_id.name().as_str(),
        "000102030405060708090a0b0c0d0e0e-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsp"
    );
    assert_eq!(
        other_account.name().as_str(),
        "000102030405060708090a0b0c0d0e0f-20a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsp"
    );
    let is_no_name = |bad: &str| assert!(Name::new(bad).is_err(), "{bad:?}");
    is_no_name(&EXAMPLE.replace(|hex: char| hex.is_ascii_hexdigit(), "A"));
    for at in 0..EXAMPLE.len() - ".vsp".len() {
        let with = |new: &str| {
            let mut name = EXAMPLE.to_owned();
            name.replace_range(at..=at, new);
            is_no_name(&name);
        };
        // One character less, and one more.
        with("");
        with(&format!("{}0", &EXAMPLE[at..=at]));
        with("g");
        with(if &EXAMPLE[at..=at] == "-" { "0" } else { "-" });
    }
}

#[test]
fn names_of_t14a_are_left_alone_and_counted() {
    let mut left = Disk::new();
    for (dir, bytes) in [(Dir::Tmp, "12"), (Dir::Ready, "345")] {
        left.insert((dir, "a.vsp".to_owned()), Node::File(bytes.into()));
    }
    let fs = FakeFs::new(&left);
    let (spool, found) = open(&fs, PLENTY).unwrap();
    let expected = Recovered {
        removed: 0,
        foreign: 2,
        taken_back: 0,
        broken_lists: 0,
    };
    assert_eq!(found, expected);
    assert_eq!(spool.used_bytes().unwrap(), 5);
    assert!(listed(&spool).is_empty());
    assert_eq!(live(&fs), left);
}

#[test]
fn inv_7_no_text_shows_an_id_or_the_routing_bytes() {
    let header = VspHeader {
        delivery_id: *b"MARKER-DELIVERY!",
        account: *b"MARKER-ACCOUNT-!",
        routing: b"MARKER-ROUTING".to_vec(),
        ..header_2()
    };
    let (_, spool) = empty_spool(PLENTY);
    write_record(&spool, &header, &[]).unwrap();
    let taken = spool.take(&header.name()).unwrap();
    let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
    // The whole text, so that no form of a marker can hide in it.
    assert_eq!(format!("{header:?}"), "VspHeader(..)");
    assert_eq!(format!("{record:?}"), "Record(..)");
    assert_eq!(format!("{:?}", header.name()), "Name(..)");
    for (error, debug, text) in [
        (
            Error::BadRecord,
            "BadRecord",
            "the parts or the header do not fit a record",
        ),
        (Error::Damaged, "Damaged", "the record is damaged"),
        (
            Error::UnknownVersion,
            "UnknownVersion",
            "the record has an unknown version",
        ),
        (Error::OverBudget, "OverBudget", "the budget is used up"),
    ] {
        assert_eq!(format!("{error:?}"), debug);
        assert_eq!(error.to_string(), text);
    }
}

fn header() -> impl Strategy<Value = VspHeader> {
    let ids = (any::<[u8; 16]>(), any::<[u8; 16]>());
    (ids, vec(any::<u8>(), 0..300), any::<u32>()).prop_map(|(ids, routing, epoch)| VspHeader {
        delivery_id: ids.0,
        account: ids.1,
        routing,
        seal_epoch: epoch,
        lens: [0; 4],
    })
}

proptest! {
    #[test]
    fn any_record_comes_back_as_it_was_written(
        mut header in header(),
        sig in vec(any::<u8>(), 64),
        parts in [(); 4].map(|()| vec(any::<u8>(), 0..200)),
        cuts in vec(0_usize..80, 0..20),
        buffer in 1_usize..300,
    ) {
        header.lens = parts.each_ref().map(|part| part.len().try_into().unwrap());
        let parts = parts.concat();
        let mut pieces = Vec::new();
        let mut rest = parts.as_slice();
        for cut in cuts {
            let (piece, after) = rest.split_at(cut.min(rest.len()));
            pieces.push(piece);
            rest = after;
        }
        pieces.push(rest);
        let (_, spool) = empty_spool(PLENTY);
        let sig = sig.try_into().unwrap();
        write_signed(&spool, &header, &pieces, &sig).unwrap();
        let taken = spool.take(&header.name()).unwrap();
        let record = taken.check(&mut Budget::new(AMPLE)).unwrap();
        prop_assert_eq!(record.header(), &header);
        prop_assert_eq!(record.edge_sig(), &sig);
        let (sent, end) = send(&record, buffer);
        prop_assert!(end.is_ok());
        prop_assert_eq!(sent, parts);
    }

    #[test]
    fn one_pair_of_ids_has_one_name(
        one in any::<[[u8; 16]; 2]>(),
        other in any::<[[u8; 16]; 2]>(),
        bit in 0_usize..256,
    ) {
        let name = |[delivery_id, account]: [[u8; 16]; 2]| Name::of(delivery_id, account);
        // The name is accepted, and it holds every digit of both ids.
        prop_assert!(Name::new(name(one).as_str()).is_ok());
        let digits = name(one).as_str().replace(['-', '.'], "").replace("vsp", "");
        let ids = u128::from_str_radix(&digits[..32], 16).unwrap().to_be_bytes();
        let account = u128::from_str_radix(&digits[32..], 16).unwrap().to_be_bytes();
        prop_assert_eq!([ids, account], one);
        prop_assert_eq!(name(one) == name(other), one == other);
        let mut near = one;
        near[bit / 128][bit % 128 / 8] ^= 1 << (bit % 8);
        prop_assert!(name(one) != name(near));
    }
}
