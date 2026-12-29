use core::time::Duration;

use inkfold_keybundle::{WriteError, write};

use crate::support::{Said, said, test_1};

fn refusal(change: impl FnOnce(&mut Said)) -> Option<WriteError> {
    let mut said = said();
    change(&mut said);
    write(&said.contents(), &test_1()).err()
}

#[test]
fn the_writer_makes_nothing_that_the_reader_would_refuse() {
    assert_eq!(refusal(|_| {}), None);
    assert_eq!(
        refusal(|said| said.cert.clear()),
        Some(WriteError::EmptyCert)
    );
    for length in [0, 31, 33, 1216] {
        assert_eq!(
            refusal(|said| said.key = vec![0x40; length]),
            Some(WriteError::MekPubLength),
            "{length} bytes"
        );
    }
    assert_eq!(
        refusal(|said| said.cert = vec![0xC0; 16_099]),
        Some(WriteError::TooLarge)
    );
}

/// The format has whole seconds only, so the part would be lost.
#[test]
fn an_expiry_with_a_part_of_a_second_is_not_written() {
    assert_eq!(
        refusal(|said| said.expires += Duration::from_nanos(1)),
        Some(WriteError::ExpiresNotWhole)
    );
}

#[test]
fn every_error_of_the_writer_has_a_text_of_its_own() {
    let texts = [
        WriteError::EmptyCert,
        WriteError::MekPubLength,
        WriteError::ExpiresNotWhole,
        WriteError::TooLarge,
        WriteError::NotSigned,
    ]
    .map(|error| error.to_string());
    for (i, text) in texts.iter().enumerate() {
        assert_ne!(text, "");
        assert!(!texts[..i].contains(text), "{text}");
    }
}
