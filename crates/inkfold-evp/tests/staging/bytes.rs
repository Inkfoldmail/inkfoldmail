//! What each frame looks like, at its limits too, and what the readers refuse.

use core::fmt::Debug;

use inkfold_evp::{
    Budget, EdgeToVault, FrameError, SessionToSpool, SpoolToSession, SpoolToStaging, Stage, Staged,
    StagingRefusal, StagingToSpool, VaultToEdge, begins_staging,
};

use crate::{READ_BACK, REFUSED, STAGE, STAGED, framed, from_session, from_spool, header};

fn sent(frame: StagingToSpool, bytes: &[u8]) {
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert!(written == bytes);
    assert!(from_session(bytes) == Ok(Some((frame, bytes.len()))));
}

fn answer(frame: SpoolToStaging, bytes: &[u8]) {
    let mut written = Vec::new();
    assert_eq!(frame.write(&mut written), Ok(()));
    assert!(written == bytes);
    assert!(from_spool(bytes) == Ok(Some((frame, bytes.len()))));
}

#[test]
fn the_bytes_of_each_frame() {
    sent(
        StagingToSpool::Stage(Stage { bytes: &[0xaa] }),
        &[0, 0, 0, 3, 0x25, 1, 0xaa],
    );
    sent(StagingToSpool::ReadBack, &[0, 0, 0, 1, 0x26]);
    answer(
        SpoolToStaging::Staged(Staged { bytes: &[0xaa] }),
        &[0, 0, 0, 3, 0xa2, 1, 0xaa],
    );
    answer(
        SpoolToStaging::Refused(StagingRefusal::NoRoom),
        &[0, 0, 0, 2, 0xaf, 1],
    );
    answer(
        SpoolToStaging::Refused(StagingRefusal::Failed),
        &[0, 0, 0, 2, 0xaf, 3],
    );
}

fn sent_error(input: &[u8]) -> Option<FrameError> {
    from_session(input).err()
}

fn answer_error(input: &[u8]) -> Option<FrameError> {
    from_spool(input).err()
}

#[test]
fn inv_5_each_limit_of_len() {
    // The buffer of a reader of `edge-spool` or of a session is sized from these.
    assert_eq!(StagingToSpool::LARGEST_FRAME, 65_544);
    assert_eq!(SpoolToStaging::LARGEST_FRAME, 65_544);

    // The largest `Stage` and `Staged`: 65,536 is `80 80 04`, and `len` is 65,540.
    let full = vec![0x55; 65_536];
    let frame = |kind| [header(65_540, kind), vec![0x80, 0x80, 4], full.clone()].concat();
    sent(StagingToSpool::Stage(Stage { bytes: &full }), &frame(STAGE));
    answer(
        SpoolToStaging::Staged(Staged { bytes: &full }),
        &frame(STAGED),
    );

    // Writing one byte below and one above appends nothing.
    for bytes in [&[][..], &vec![0x55; 65_537]] {
        let mut out = Vec::new();
        assert_eq!(
            StagingToSpool::Stage(Stage { bytes }).write(&mut out),
            Err(FrameError::Length)
        );
        assert_eq!(
            SpoolToStaging::Staged(Staged { bytes }).write(&mut out),
            Err(FrameError::Length)
        );
        assert_eq!(out, [] as [u8; 0]);
    }

    // Reading: `len` one below and one above, refused at the header.
    for (kind, below, above) in [(STAGE, 2, 65_541), (READ_BACK, 0, 2)] {
        assert_eq!(sent_error(&header(below, kind)), Some(FrameError::Length));
        assert_eq!(sent_error(&header(above, kind)), Some(FrameError::Length));
    }
    for (kind, below, above) in [(STAGED, 2, 65_541), (REFUSED, 1, 3)] {
        assert_eq!(answer_error(&header(below, kind)), Some(FrameError::Length));
        assert_eq!(answer_error(&header(above, kind)), Some(FrameError::Length));
    }
    // 0 and 65,541 show at four bytes.
    for len in [0_u32, 65_541] {
        assert_eq!(sent_error(&len.to_be_bytes()), Some(FrameError::Length));
        assert_eq!(answer_error(&len.to_be_bytes()), Some(FrameError::Length));
    }

    // A length that is written longer than needed, and a byte left over.
    for body in [&[0x81, 0, 0xaa][..], &[1, 0xaa, 0]] {
        assert_eq!(sent_error(&framed(STAGE, body)), Some(FrameError::Body));
        assert_eq!(answer_error(&framed(STAGED, body)), Some(FrameError::Body));
    }
    // Codes 2 and 4 are the hand-over's and not staging's.
    for code in [0, 2, 4, 5, 255] {
        assert_eq!(
            answer_error(&framed(REFUSED, &[code])),
            Some(FrameError::Body),
            "{code}"
        );
    }
}

#[test]
fn each_of_the_256_types_at_the_two_readers() {
    for kind in 0..=255_u8 {
        // `len` 1 is within the limits of `ReadBack` only, so a known type is told by its error.
        let input = header(1, kind);
        let sent = sent_error(&input);
        let answered = answer_error(&input);
        match kind {
            0x25 => assert_eq!(
                (sent, answered),
                (Some(FrameError::Length), Some(FrameError::WrongDirection))
            ),
            0x26 => assert_eq!((sent, answered), (None, Some(FrameError::WrongDirection))),
            0xa2 | 0xaf => assert_eq!(
                (sent, answered),
                (Some(FrameError::WrongDirection), Some(FrameError::Length))
            ),
            _ => assert_eq!(
                (sent, answered),
                (Some(FrameError::UnknownType), Some(FrameError::UnknownType)),
                "{kind:#x}"
            ),
        }
        assert_eq!(
            begins_staging([0, 0, 0, 3, kind]),
            kind == 0x25,
            "{kind:#x}"
        );
    }
    // The other readers of these sockets do not know the new types (R2.4: a close both ways).
    for kind in [STAGE, READ_BACK, STAGED] {
        // `len` 2, so that no reader refuses the length before it looks at the type.
        let input = header(2, kind);
        let budget = || Budget::new(65_544);
        for error in [
            SessionToSpool::read(&input, &mut budget()).err(),
            SpoolToSession::read(&input, &mut budget()).err(),
            EdgeToVault::read(&input, &mut budget()).err(),
            VaultToEdge::read(&input, &mut budget()).err(),
        ] {
            assert!(error == Some(FrameError::UnknownType), "{kind:#x}");
        }
    }
    // And the two staging readers do not know those of the hand-over.
    for kind in [0x21, 0x22, 0x23, 0x24, 0xa1] {
        assert_eq!(sent_error(&header(1, kind)), Some(FrameError::UnknownType));
    }
}

/// Compiles only for a type without a `Debug`: with one, both implementations fit and `_` has no one answer.
trait NoDebug<Marker> {
    fn has_none() {}
}
struct WithDebug;
impl<T> NoDebug<()> for T {}
impl<T: Debug> NoDebug<WithDebug> for T {}

/// INV-7: a frame cannot reach a log by accident.
#[test]
fn inv_7_no_frame_has_a_debug() {
    <StagingToSpool as NoDebug<_>>::has_none();
    <SpoolToStaging as NoDebug<_>>::has_none();
    <Stage as NoDebug<_>>::has_none();
    <Staged as NoDebug<_>>::has_none();
    <StagingRefusal as NoDebug<_>>::has_none();

    let error = answer_error(&framed(REFUSED, &[2])).unwrap();
    assert_eq!(format!("{error:?}"), "Body");
}
