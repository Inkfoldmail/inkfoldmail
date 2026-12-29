//! The errors of one call and of one entry (SCR-061, 1.8 and section 7; SCR-060, decision 3). The names are
//! written out here and not taken from the enums.

use inkfold_wire::{MethodError, MethodErrorType, SetError, SetErrorName, SubmissionId, write};

use crate::support::{assert_error_hides, assert_refused, assert_same_text, read_as};

const METHOD: [(MethodErrorType, &str); 9] = [
    (MethodErrorType::UnknownMethod, "unknownMethod"),
    (MethodErrorType::RequestTooLarge, "requestTooLarge"),
    (MethodErrorType::InvalidArguments, "invalidArguments"),
    (MethodErrorType::StateMismatch, "stateMismatch"),
    (
        MethodErrorType::CannotCalculateChanges,
        "cannotCalculateChanges",
    ),
    (MethodErrorType::Forbidden, "forbidden"),
    (MethodErrorType::RateLimit, "rateLimit"),
    (MethodErrorType::ServerFail, "serverFail"),
    (MethodErrorType::ServerUnavailable, "serverUnavailable"),
];

const SET: [(SetErrorName, &str); 8] = [
    (SetErrorName::Forbidden, "forbidden"),
    (SetErrorName::OverQuota, "overQuota"),
    (SetErrorName::NotFound, "notFound"),
    (SetErrorName::WillDestroy, "willDestroy"),
    (SetErrorName::MailboxHasChild, "mailboxHasChild"),
    (SetErrorName::MailboxHasEmail, "mailboxHasEmail"),
    (SetErrorName::CannotUnsend, "cannotUnsend"),
    (SetErrorName::BlobNotFound, "blobNotFound"),
];

fn only(name: &str) -> String {
    format!(r#"{{"type":"{name}"}}"#)
}

#[test]
fn each_method_error_is_an_object_with_its_name() {
    for (kind, name) in METHOD {
        assert_eq!(write(&MethodError { kind }).unwrap(), only(name).as_bytes());
        assert_eq!(read_as(only(name)), Ok(MethodError { kind }));
    }
}

#[test]
fn each_set_error_without_a_second_member_is_an_object_with_its_name() {
    for (name, text) in SET {
        let error = SetError::Only(name);
        assert_eq!(write(&error).unwrap(), only(text).as_bytes());
        assert_eq!(read_as(only(text)), Ok(error));
    }
}

#[test]
fn two_set_errors_have_a_second_member() {
    let properties = r#"{"type":"invalidProperties","properties":["parentId"]}"#;
    let error = SetError::InvalidProperties {
        properties: vec!["parentId".to_owned()],
    };
    assert_same_text::<SetError>(properties);
    assert_eq!(read_as(properties), Ok(error));

    let exists = r#"{"type":"alreadyExists","existingId":"0707070707070707070707070707070f"}"#;
    let mut id = [7; 16];
    id[15] = 15;
    let error = SetError::AlreadyExists {
        existing_id: SubmissionId(id),
    };
    assert_same_text::<SetError>(exists);
    assert_eq!(read_as(exists), Ok(error));
}

#[test]
fn inv_7_the_debug_text_shows_no_property_and_no_id() {
    for (text, shown) in [
        (r#"{"type":"forbidden"}"#, "Forbidden"),
        (
            r#"{"type":"invalidProperties","properties":["MARKER"]}"#,
            "InvalidProperties",
        ),
        (
            r#"{"type":"alreadyExists","existingId":"07070707070707070707070707070707"}"#,
            "AlreadyExists",
        ),
    ] {
        assert_eq!(format!("{:?}", read_as::<SetError>(text).unwrap()), shown);
    }
}

/// The error of a closed list is its own. `read` drops it, so this looks at it through plain `serde_json`.
#[test]
fn inv_7_a_wrong_name_is_not_in_the_error_of_its_list() {
    assert_error_hides::<MethodErrorType>("MARKER");
    assert_error_hides::<SetErrorName>("MARKER");
}

#[test]
fn a_name_of_one_level_is_refused_at_the_other() {
    let set_only = SET.iter().filter(|(_, name)| *name != "forbidden");
    for (_, name) in set_only {
        assert_refused::<MethodError>(&[&only(name)]);
    }
    let method_only = METHOD.iter().filter(|(_, name)| *name != "forbidden");
    for (_, name) in method_only {
        assert_refused::<SetError>(&[&only(name)]);
    }
}

#[test]
fn a_name_that_no_method_gives_is_refused() {
    for name in [
        "",
        "Forbidden",
        "forbidden ",
        "tooLarge",
        "invalidPatch",
        "singleton",
        "accountNotFound",
        "urn:ietf:params:jmap:error:forbidden",
        "urn:x-inkfoldmail:error:deviceRevoked",
    ] {
        assert_refused::<MethodError>(&[&only(name)]);
        assert_refused::<SetError>(&[&only(name)]);
    }
}

#[test]
fn an_error_of_another_shape_is_refused() {
    let both = [
        "{}",
        "null",
        "[]",
        r#""forbidden""#,
        r#"["forbidden"]"#,
        r#"{"forbidden":null}"#,
        r#"{"type":null}"#,
        r#"{"type":{"forbidden":null}}"#,
        r#"{"type":["forbidden"]}"#,
        r#"{"type":"forbidden","description":"a"}"#,
        r#"{"type":"forbidden","properties":["role"]}"#,
    ];
    assert_refused::<MethodError>(&both);
    assert_refused::<SetError>(&both);
    assert_refused::<SetError>(&[
        r#"{"notFound":null}"#,
        r#"{"type":{"notFound":null}}"#,
        r#"{"type":"notFound","properties":[]}"#,
        r#"{"type":"notFound","properties":null}"#,
        r#"{"type":"notFound","existingId":null}"#,
        r#"{"type":"notFound","existingId":"07070707070707070707070707070707"}"#,
        r#"{"type":"invalidProperties"}"#,
        r#"{"type":"invalidProperties","properties":null}"#,
        r#"{"type":"invalidProperties","properties":"role"}"#,
        r#"{"type":"invalidProperties","existingId":"07070707070707070707070707070707"}"#,
        r#"{"type":"invalidProperties","properties":["id"],"existingId":"07070707070707070707070707070707"}"#,
        r#"{"type":"alreadyExists"}"#,
        r#"{"type":"alreadyExists","existingId":"m1"}"#,
        r#"{"type":"alreadyExists","properties":["id"]}"#,
        r#"{"type":"alreadyExists","properties":["id"],"existingId":"07070707070707070707070707070707"}"#,
        r#"["invalidProperties",["role"]]"#,
        r#"["notFound",null,null]"#,
    ]);
}
