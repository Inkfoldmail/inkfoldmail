//! The body of a refused request (SCR-060, decision 3; RFC 7807). The names are written out here and not taken
//! from the enums.

use inkfold_wire::{Error, LimitName, Problem, ProblemKind, ProblemName, write};
use proptest::collection::vec;
use proptest::prelude::*;

use crate::support::{assert_object_only, assert_refused, assert_same_text, read_as};

const NAMES: [(ProblemName, &str); 19] = [
    (
        ProblemName::UnknownCapability,
        "urn:ietf:params:jmap:error:unknownCapability",
    ),
    (ProblemName::NotJson, "urn:ietf:params:jmap:error:notJSON"),
    (
        ProblemName::NotRequest,
        "urn:ietf:params:jmap:error:notRequest",
    ),
    (ProblemName::NotFound, "urn:ietf:params:jmap:error:notFound"),
    (
        ProblemName::Forbidden,
        "urn:ietf:params:jmap:error:forbidden",
    ),
    (
        ProblemName::OverQuota,
        "urn:ietf:params:jmap:error:overQuota",
    ),
    (
        ProblemName::RateLimit,
        "urn:ietf:params:jmap:error:rateLimit",
    ),
    (
        ProblemName::ServerFail,
        "urn:ietf:params:jmap:error:serverFail",
    ),
    (
        ProblemName::ServerUnavailable,
        "urn:ietf:params:jmap:error:serverUnavailable",
    ),
    (
        ProblemName::DeviceRevoked,
        "urn:x-inkfoldmail:error:deviceRevoked",
    ),
    (
        ProblemName::AccountSuspended,
        "urn:x-inkfoldmail:error:accountSuspended",
    ),
    (
        ProblemName::LoginFailed,
        "urn:x-inkfoldmail:error:loginFailed",
    ),
    (
        ProblemName::PasswordLoginNeeded,
        "urn:x-inkfoldmail:error:passwordLoginNeeded",
    ),
    (
        ProblemName::InviteUsed,
        "urn:x-inkfoldmail:error:inviteUsed",
    ),
    (ProblemName::LinkUsed, "urn:x-inkfoldmail:error:linkUsed"),
    (
        ProblemName::DeviceExists,
        "urn:x-inkfoldmail:error:deviceExists",
    ),
    (
        ProblemName::TooManyDevices,
        "urn:x-inkfoldmail:error:tooManyDevices",
    ),
    (
        ProblemName::EdgeUnreachable,
        "urn:x-inkfoldmail:error:edgeUnreachable",
    ),
    (
        ProblemName::StateMismatch,
        "urn:ietf:params:jmap:error:stateMismatch",
    ),
];

const LIMITS: [(LimitName, &str); 6] = [
    (LimitName::MaxSizeRequest, "maxSizeRequest"),
    (LimitName::MaxCallsInRequest, "maxCallsInRequest"),
    (LimitName::MaxConcurrentRequests, "maxConcurrentRequests"),
    (LimitName::MaxSizeUpload, "maxSizeUpload"),
    (LimitName::MaxConcurrentUpload, "maxConcurrentUpload"),
    (LimitName::MaxLinks, "maxLinks"),
];

fn problem(kind: ProblemKind, status: i64) -> Result<Problem, Error> {
    let status = status.try_into()?;
    Ok(Problem { kind, status })
}

#[test]
fn each_name_stands_with_its_prefix_and_the_status() {
    for (name, text) in NAMES {
        let value = problem(ProblemKind::Only(name), 403).unwrap();
        let json = format!(r#"{{"type":"{text}","status":403}}"#);
        assert_eq!(write(&value).unwrap(), json.as_bytes());
        assert_eq!(read_as(json), Ok(value));
    }
}

#[test]
fn joining_state_mismatch_round_trips_as_a_409_problem() {
    let bytes = r#"{"type":"urn:ietf:params:jmap:error:stateMismatch","status":409}"#;
    let value = problem(ProblemKind::Only(ProblemName::StateMismatch), 409).unwrap();
    assert_eq!(write(&value).unwrap(), bytes.as_bytes());
    assert_eq!(read_as(bytes), Ok(value));
}

#[test]
fn the_type_limit_names_the_limit() {
    for (limit, text) in LIMITS {
        let value = problem(ProblemKind::Limit(limit), 429).unwrap();
        let json = format!(
            r#"{{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"{text}"}}"#
        );
        assert_eq!(write(&value).unwrap(), json.as_bytes());
        assert_eq!(read_as(json), Ok(value));
    }
}

/// The one body that SCR-060 writes out, under "A worked refresh".
#[test]
fn the_example_of_scr_060_is_written_byte_for_byte() {
    let example =
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}"#;
    let value = problem(ProblemKind::Limit(LimitName::MaxCallsInRequest), 400).unwrap();
    assert_eq!(write(&value).unwrap(), example.as_bytes());
    assert_object_only(
        &value,
        example,
        &[r#"["urn:ietf:params:jmap:error:limit",400,"maxCallsInRequest"]"#],
    );
}

#[test]
fn a_name_without_its_prefix_or_of_another_level_is_refused() {
    let refuse = |name: &str| {
        assert_refused::<Problem>(&[&format!(r#"{{"type":"{name}","status":400}}"#)]);
    };
    for (_, text) in NAMES {
        let (prefix, short) = text.rsplit_once(':').unwrap();
        refuse(short);
        refuse(&text.to_uppercase());
        let other = if prefix == "urn:x-inkfoldmail:error" {
            "urn:ietf:params:jmap:error"
        } else {
            "urn:x-inkfoldmail:error"
        };
        refuse(&format!("{other}:{short}"));
    }
    for name in [
        "",
        "about:blank",
        "urn:ietf:params:jmap:error:",
        "urn:ietf:params:jmap:error:tooLarge",
        "urn:ietf:params:jmap:error:unknownMethod",
        "urn:ietf:params:jmap:error:requestTooLarge",
        "urn:ietf:params:jmap:error:accountNotFound",
    ] {
        refuse(name);
    }
    assert_refused::<Problem>(&[r#"{"type":"limit","status":400,"limit":"maxSizeRequest"}"#]);
}

#[test]
fn the_member_limit_stands_beside_the_type_limit_and_no_other() {
    assert_refused::<Problem>(&[
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400}"#,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":null}"#,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":""}"#,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxObjectsInGet"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":{"maxSizeUpload":null}}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400,"limit":"maxSizeRequest"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400,"limit":"a"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400,"limit":null}"#,
    ]);
}

#[test]
fn a_problem_of_another_shape_is_refused() {
    assert_refused::<Problem>(&[
        "null",
        "{}",
        r#""urn:ietf:params:jmap:error:notFound""#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound"}"#,
        r#"{"status":404}"#,
        r#"{"type":null,"status":404}"#,
        r#"{"type":{"urn:ietf:params:jmap:error:notFound":null},"status":404}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":null}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":"404"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404.0}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404,"detail":"a"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404,"title":"a"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404,"instance":"a"}"#,
    ]);
}

#[test]
fn the_status_is_that_of_a_refusal() {
    let json =
        |status| format!(r#"{{"type":"urn:ietf:params:jmap:error:notFound","status":{status}}}"#);
    for status in [400, 599] {
        assert_same_text::<Problem>(&json(status));
    }
    for status in [-404, 0, 200, 399, 600] {
        assert_refused::<Problem>(&[&json(status)]);
    }
}

/// Read by `serde_json` itself, whose error [`inkfold_wire::read`] would replace.
#[test]
fn inv_7_no_error_quotes_the_input() {
    for json in [
        r#"{"type":"MARKER","status":400}"#,
        r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"MARKER"}"#,
        r#"{"type":"urn:ietf:params:jmap:error:notFound","status":400,"limit":"MARKER"}"#,
    ] {
        let error = serde_json::from_str::<Problem>(json).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("MARKER"), "{error}");
    }
}

proptest! {
    #[test]
    fn inv_5_arbitrary_bytes_never_panic_as_a_problem(bytes in vec(any::<u8>(), 0..200)) {
        let _ignored = read_as::<Problem>(&bytes).is_ok();
    }

    #[test]
    fn a_problem_written_and_read_again_is_the_same(at in 0..24_usize, status in 400..=599_i64) {
        let kind = NAMES.get(at).map_or_else(
            || ProblemKind::Limit(LIMITS[at - NAMES.len()].0),
            |(name, _)| ProblemKind::Only(*name),
        );
        let value = problem(kind, status).unwrap();
        prop_assert_eq!(read_as(write(&value).unwrap()), Ok(value));
    }
}
