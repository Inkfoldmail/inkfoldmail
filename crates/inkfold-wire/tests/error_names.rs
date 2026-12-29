#![forbid(unsafe_code)]
//! The seven error names of spec B5.6, written out here and not taken from the enum.

use inkfold_wire::{Budget, Error, ErrorName, read, write};

const NAMES: [(ErrorName, &str); 7] = [
    (ErrorName::InvalidArguments, "invalidArguments"),
    (ErrorName::TooLarge, "tooLarge"),
    (ErrorName::OverQuota, "overQuota"),
    (ErrorName::StateMismatch, "stateMismatch"),
    (ErrorName::Forbidden, "forbidden"),
    (ErrorName::CannotCalculateChanges, "cannotCalculateChanges"),
    (
        ErrorName::DeviceRevoked,
        "urn:x-inkfoldmail:error:deviceRevoked",
    ),
];

fn read_name(input: &str) -> Result<ErrorName, Error> {
    let mut budget = Budget {
        bytes: 100,
        items: 10,
        depth: 10,
    };
    read(input.as_bytes(), &mut budget)
}

#[test]
fn each_name_is_written_to_and_read_from_its_string() {
    for (name, text) in NAMES {
        let json = format!("\"{text}\"");
        assert_eq!(write(&name).unwrap(), json.as_bytes());
        assert_eq!(read_name(&json), Ok(name));
    }
    assert_eq!(read_name(r#""\u0066orbidden""#), Ok(ErrorName::Forbidden));
}

#[test]
fn any_other_string_is_refused() {
    for text in [
        "",
        "serverFail",
        "Forbidden",
        "forbidden ",
        "InvalidArguments",
        "invalid_arguments",
        "deviceRevoked",
        "urn:x-inkfoldmail:error:forbidden",
        "URN:x-inkfoldmail:error:deviceRevoked",
    ] {
        assert_eq!(
            read_name(&format!("\"{text}\"")),
            Err(Error::WrongShape),
            "{text}"
        );
    }
}

#[test]
fn a_name_that_is_not_a_string_is_refused() {
    for input in ["0", "null", r#"["forbidden"]"#, r#"{"forbidden":null}"#] {
        assert_eq!(read_name(input), Err(Error::WrongShape), "{input}");
    }
}
