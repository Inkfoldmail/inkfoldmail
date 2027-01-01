//! The values of the objects of SCR-061, Part 1: each closed list, each limit at both ends and one beyond.

use std::collections::BTreeMap;

use inkfold_wire::{
    AliasProperty, AliasState, Cancel, DeviceProperty, EmailFilter, EmailId, EmailObject,
    EmailPatch, EmailProperty, EmailQuery, EmailQueryAnswer, EmailSortProperty, EncName, KeyObject,
    KeyProperty, Keyword, Kill, MailboxObject, MailboxProperty, MailboxRole, MailboxSort,
    PushProperty, QuotaProperty, RecipientCount, SubmissionCreate, SubmissionFailure,
    SubmissionPatch, SubmissionProperty, SubmissionState, ThreadObject, ThreadProperty, Updated,
    write,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::support::{assert_error_hides, assert_refused, assert_same_text, read_as};

pub fn assert_names<T: Serialize + DeserializeOwned>(names: &[&str]) {
    for name in names {
        assert_same_text::<T>(&format!(r#""{name}""#));
        // A derived enum would take this one.
        assert_refused::<T>(&[&format!(r#"{{"{name}":null}}"#)]);
    }
    assert_refused::<T>(&[r#""""#, "null", "0", "[]", "{}", r#""$label""#, r#""name""#]);
    assert_error_hides::<T>("MARKER");
}

#[test]
fn a_closed_list_has_its_names_and_no_other() {
    let roles = ["inbox", "junk", "sent", "drafts", "trash", "archive"];
    assert_names::<MailboxRole>(&roles);
    assert_refused::<MailboxRole>(&[r#""Inbox""#, r#""spam""#, r#""all""#]);
    let keywords = ["$seen", "$flagged", "$answered", "$forwarded", "$draft"];
    assert_names::<Keyword>(&keywords);
    assert_refused::<Keyword>(&[r#""seen""#, r#""$Seen""#, r#""$junk""#]);
    let states = [
        "held",
        "queued",
        "sending",
        "delivered",
        "failed",
        "canceled",
        "unknown",
    ];
    assert_names::<SubmissionState>(&states);
    assert_refused::<SubmissionState>(&[r#""cancelled""#, r#""pending""#]);
    assert_names::<SubmissionFailure>(&["keyExpired", "refused", "undelivered"]);
    assert_names::<EmailSortProperty>(&["receivedHour"]);
    assert_refused::<EmailSortProperty>(&[r#""receivedAt""#, r#""sizeBucket""#, r#""id""#]);
}

/// What each name is in the code: two that changed places would still come back as they were.
#[test]
fn a_name_is_that_of_its_variant() {
    let role = |name: &str| read_as::<MailboxRole>(format!(r#""{name}""#));
    assert_eq!(role("inbox"), Ok(MailboxRole::Inbox));
    assert_eq!(role("junk"), Ok(MailboxRole::Junk));
    assert_eq!(role("sent"), Ok(MailboxRole::Sent));
    assert_eq!(role("drafts"), Ok(MailboxRole::Drafts));
    assert_eq!(role("trash"), Ok(MailboxRole::Trash));
    assert_eq!(role("archive"), Ok(MailboxRole::Archive));
    let keyword = |name: &str| read_as::<Keyword>(format!(r#""{name}""#));
    assert_eq!(keyword("$seen"), Ok(Keyword::Seen));
    assert_eq!(keyword("$flagged"), Ok(Keyword::Flagged));
    assert_eq!(keyword("$answered"), Ok(Keyword::Answered));
    assert_eq!(keyword("$forwarded"), Ok(Keyword::Forwarded));
    assert_eq!(keyword("$draft"), Ok(Keyword::Draft));
    let state = |name: &str| read_as::<SubmissionState>(format!(r#""{name}""#));
    assert_eq!(state("held"), Ok(SubmissionState::Held));
    assert_eq!(state("queued"), Ok(SubmissionState::Queued));
    assert_eq!(state("sending"), Ok(SubmissionState::Sending));
    assert_eq!(state("delivered"), Ok(SubmissionState::Delivered));
    assert_eq!(state("failed"), Ok(SubmissionState::Failed));
    assert_eq!(state("canceled"), Ok(SubmissionState::Canceled));
    assert_eq!(state("unknown"), Ok(SubmissionState::Unknown));
    let failure = |name: &str| read_as::<SubmissionFailure>(format!(r#""{name}""#));
    assert_eq!(failure("keyExpired"), Ok(SubmissionFailure::KeyExpired));
    assert_eq!(failure("refused"), Ok(SubmissionFailure::Refused));
    assert_eq!(failure("undelivered"), Ok(SubmissionFailure::Undelivered));
}

/// Each value beside its text, both ways.
macro_rules! assert_variants {
    ($($value:expr => $name:literal,)*) => {$(
        assert_eq!($value.as_str(), $name);
        assert_eq!(read_as(concat!('"', $name, '"')), Ok($value));
    )*};
}

/// A handler that is asked for `pkesk` must not see `Envelope`.
#[test]
fn a_property_is_that_of_its_variant() {
    assert_variants! {
        MailboxProperty::Id => "id",
        MailboxProperty::Role => "role",
        MailboxProperty::EncName => "encName",
        MailboxProperty::ParentId => "parentId",
        MailboxProperty::Sort => "sort",
        EmailProperty::Id => "id",
        EmailProperty::BlobId => "blobId",
        EmailProperty::Pkesk => "pkesk",
        EmailProperty::Envelope => "envelope",
        EmailProperty::Routing => "routing",
        EmailProperty::EdgeSig => "edgeSig",
        EmailProperty::SealEpoch => "sealEpoch",
        EmailProperty::MailboxIds => "mailboxIds",
        EmailProperty::Keywords => "keywords",
        EmailProperty::ReceivedHour => "receivedHour",
        EmailProperty::SizeBucket => "sizeBucket",
        EmailProperty::ThreadHint => "threadHint",
        ThreadProperty::Id => "id",
        ThreadProperty::EmailIds => "emailIds",
        SubmissionProperty::Id => "id",
        SubmissionProperty::RecipientCount => "recipientCount",
        SubmissionProperty::HoldUntil => "holdUntil",
        SubmissionProperty::State => "state",
        SubmissionProperty::Failure => "failure",
        SubmissionProperty::Updated => "updated",
        KeyProperty::Id => "id",
        KeyProperty::SubmissionKey => "submissionKey",
        KeyProperty::KeyBundle => "keyBundle",
        KeyProperty::SignedDeviceList => "signedDeviceList",
        KeyProperty::WrappedArks => "wrappedArks",
        KeyProperty::WrappedOpenpgp => "wrappedOpenpgp",
        KeyProperty::WrappedMek => "wrappedMek",
        KeyProperty::WrappedThreadHmac => "wrappedThreadHmac",
        KeyProperty::WrappedAik => "wrappedAik",
        QuotaProperty::Id => "id",
        QuotaProperty::Used => "used",
        QuotaProperty::HardLimit => "hardLimit",
        DeviceProperty::Id => "id",
        DeviceProperty::EncName => "encName",
        DeviceProperty::Created => "created",
        DeviceProperty::Revoked => "revoked",
        DeviceProperty::Cert => "cert",
        PushProperty::Id => "id",
        AliasProperty::Id => "id",
        AliasProperty::State => "state",
        AliasProperty::EncLabel => "encLabel",
    }
}

#[test]
fn a_value_gives_its_own_text() {
    assert_variants! {
        MailboxRole::Inbox => "inbox",
        MailboxRole::Junk => "junk",
        MailboxRole::Sent => "sent",
        MailboxRole::Drafts => "drafts",
        MailboxRole::Trash => "trash",
        MailboxRole::Archive => "archive",
        Keyword::Seen => "$seen",
        Keyword::Flagged => "$flagged",
        Keyword::Answered => "$answered",
        Keyword::Forwarded => "$forwarded",
        Keyword::Draft => "$draft",
        EmailSortProperty::ReceivedHour => "receivedHour",
        SubmissionState::Held => "held",
        SubmissionState::Queued => "queued",
        SubmissionState::Sending => "sending",
        SubmissionState::Delivered => "delivered",
        SubmissionState::Failed => "failed",
        SubmissionState::Canceled => "canceled",
        SubmissionState::Unknown => "unknown",
        SubmissionFailure::KeyExpired => "keyExpired",
        SubmissionFailure::Refused => "refused",
        SubmissionFailure::Undelivered => "undelivered",
        Cancel::Canceled => "canceled",
        AliasState::Active => "active",
        AliasState::Killed => "killed",
        Kill::Killed => "killed",
    }
}

#[test]
fn inv_7_a_wrong_property_is_not_in_the_error_of_its_list() {
    assert_error_hides::<MailboxProperty>("MARKER");
    assert_error_hides::<EmailProperty>("MARKER");
    assert_error_hides::<ThreadProperty>("MARKER");
    assert_error_hides::<SubmissionProperty>("MARKER");
    assert_error_hides::<KeyProperty>("MARKER");
    assert_error_hides::<Cancel>("MARKER");
}

#[test]
fn a_mailbox_keeps_its_limits() {
    for sort in ["0", "2147483647"] {
        assert_same_text::<MailboxSort>(sort);
    }
    assert_refused::<MailboxSort>(&["-1", "2147483648", "1.0", r#""1""#]);
    let name = |letters: usize| format!(r#""{}""#, "A".repeat(letters));
    // 2 letters are 1 byte, 1,366 are 1,024 and 1,367 are 1,025.
    for letters in [2, 1366] {
        assert_same_text::<EncName>(&name(letters));
    }
    assert_refused::<EncName>(&[&name(0), &name(1367)]);
}

#[test]
fn a_submission_keeps_its_limits() {
    for count in ["1", "100"] {
        assert_same_text::<RecipientCount>(count);
    }
    assert_refused::<RecipientCount>(&["0", "101", "-1", "null"]);
    let create = |hold: &str| {
        format!(
            r#"{{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","blobId":"b9f00102030405060708090a0b0c0d0e","keyId":"aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E","recipientCount":1,"holdUntil":{hold}}}"#
        )
    };
    for hold in ["0", "9007199254740991"] {
        assert_same_text::<SubmissionCreate>(&create(hold));
    }
    assert_refused::<SubmissionCreate>(&[&create("-1"), &create("9007199254740992")]);
}

#[test]
fn a_submission_can_only_be_cancelled() {
    for state in [
        "held",
        "queued",
        "sending",
        "delivered",
        "failed",
        "Canceled",
    ] {
        assert_refused::<SubmissionPatch>(&[&format!(r#"{{"state":"{state}"}}"#)]);
    }
    assert_refused::<SubmissionPatch>(&[
        "{}",
        r#"{"holdUntil":null}"#,
        r#"{"state":"canceled","holdUntil":null}"#,
    ]);
}

#[test]
fn a_submission_key_keeps_its_limits() {
    let key = |letters: usize| {
        let letters = "A".repeat(letters);
        format!(r#"{{"id":"singleton","submissionKey":"{letters}"}}"#)
    };
    // 1,048,572 bytes are 1,398,096 letters, more than the budget of `read_as`.
    let read = |letters| serde_json::from_str::<KeyObject>(&key(letters)).is_ok();
    assert!(read(2) && read(1_398_096));
    assert!(!read(0) && !read(1_398_098));
}

/// A message with this one member.
fn message(member: &str) -> String {
    format!(r#"{{"id":"e1",{member}}}"#)
}

#[test]
fn a_message_keeps_its_limits() {
    let bytes =
        |name: &str, letters: usize| message(&format!(r#""{name}":"{}""#, "A".repeat(letters)));
    // 39 bytes are 52 letters, 64 are 86 and 32 are 43.
    for (name, right, wrong) in [
        ("routing", 52, [51, 54]),
        ("edgeSig", 86, [84, 87]),
        ("threadHint", 43, [42, 44]),
    ] {
        assert_same_text::<EmailObject>(&bytes(name, right));
        for letters in wrong {
            assert_refused::<EmailObject>(&[&bytes(name, letters)]);
        }
    }
    for member in [
        r#""sealEpoch":0"#,
        r#""sealEpoch":4294967295"#,
        r#""sizeBucket":0"#,
        r#""sizeBucket":7"#,
        r#""receivedHour":0"#,
        r#""keywords":{}"#,
    ] {
        assert_same_text::<EmailObject>(&message(member));
    }
    for member in [
        r#""sealEpoch":4294967296"#,
        r#""sizeBucket":8"#,
        r#""receivedHour":9007199254740992"#,
        r#""mailboxIds":{}"#,
        r#""mailboxIds":{"m1":false}"#,
        r#""mailboxIds":{"m1":null}"#,
        r#""mailboxIds":{"e1":true}"#,
        r#""mailboxIds":{"m01":true}"#,
        r#""mailboxIds":["m1"]"#,
        r#""keywords":{"$label":true}"#,
        r#""keywords":{"$seen":false}"#,
        r#""keywords":["$seen"]"#,
    ] {
        assert_refused::<EmailObject>(&[&message(member)]);
    }
}

/// `eV` is 31 and `e10` is 32: by their texts they would stand the other way round.
#[test]
fn a_map_is_written_by_the_numbers_of_its_ids() {
    let read = read_as::<EmailObject>(message(r#""mailboxIds":{"m10":true,"mV":true}"#)).unwrap();
    let ids: Vec<_> = read
        .mailbox_ids
        .iter()
        .flatten()
        .map(|(id, _)| id.get())
        .collect();
    assert_eq!(ids, [31, 32]);
    assert_same_text::<EmailObject>(&message(r#""mailboxIds":{"mV":true,"m10":true}"#));
    let read = read_as::<BTreeMap<EmailId, Updated>>(r#"{"e10":null,"eV":null}"#).unwrap();
    assert_eq!(write(&read).unwrap(), br#"{"eV":null,"e10":null}"#);
}

#[test]
fn a_thread_has_the_id_of_its_hint() {
    let thread = |letters: usize| format!(r#"{{"id":"{}","emailIds":[]}}"#, "A".repeat(letters));
    assert_same_text::<ThreadObject>(&thread(43));
    assert_refused::<ThreadObject>(&[&thread(42), &thread(44), r#"{"id":"e1"}"#]);
}

#[test]
fn a_patch_of_a_message_has_no_other_key_and_no_other_value() {
    assert_same_text::<EmailPatch>("{}");
    for key in [
        "mailboxIds",
        "keywords",
        "mailboxIds/",
        "keywords/",
        "keywords/$label",
        "keywords/$seen/",
        "Keywords/$seen",
        "/keywords/$seen",
        "mailboxIds/x",
        "mailboxIds/m0",
        "mailboxIds/m01",
        "mailboxIds/m1/m2",
        "mailboxIds/e1",
        "mailboxIds~1m1",
        "threadHint/",
        "id",
        "",
    ] {
        for value in ["true", "null"] {
            assert_refused::<EmailPatch>(&[&format!(r#"{{"{key}":{value}}}"#)]);
        }
    }
    for key in ["keywords/$seen", "mailboxIds/m1", "threadHint"] {
        for value in ["false", "1", "[true]", r#""true""#, "{}", "[]"] {
            assert_refused::<EmailPatch>(&[&format!(r#"{{"{key}":{value}}}"#)]);
        }
    }
    assert_refused::<EmailPatch>(&["[]", "null", r#"[["keywords/$seen",true]]"#]);
}

/// [`inkfold_wire::read`] looks for both before the reader of the patch does: here it is alone.
#[test]
fn inv_7_the_reader_of_a_patch_quotes_no_key_and_takes_none_twice() {
    let refused = |text: &str| {
        let error = serde_json::from_str::<EmailPatch>(text).err();
        error.is_some_and(|error| !format!("{error} {error:?}").contains("MARKER"))
    };
    for text in [
        r#"{"MARKER":true}"#,
        r#"{"keywords/MARKER":true}"#,
        r#"{"mailboxIds/MARKER":true}"#,
        r#"{"threadHint":"MARKER"}"#,
        r#"{"keywords/$seen":true,"keywords/$seen":true}"#,
        r#"{"mailboxIds/m1":null,"mailboxIds/m1":null}"#,
        r#"{"threadHint":null,"threadHint":null}"#,
    ] {
        assert!(refused(text), "{text}");
    }
    let array = serde_json::from_str::<EmailPatch>("[]").err();
    assert!(array.is_some_and(|error| error.to_string().contains("a patch of a message")));
}

#[test]
fn a_query_keeps_its_limits() {
    let query =
        |rest: &str| format!(r#"{{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f",{rest}}}"#);
    for rest in [
        r#""limit":0"#,
        r#""limit":256"#,
        r#""limit":9007199254740991"#,
        r#""position":9007199254740991"#,
    ] {
        assert_same_text::<EmailQuery>(&query(rest));
    }
    for rest in [
        r#""sort":[]"#,
        r#""sort":[{"property":"receivedHour","isAscending":true},{"property":"receivedHour","isAscending":true}]"#,
        r#""sort":[{"property":"sizeBucket","isAscending":true}]"#,
        r#""sort":[{"property":"receivedHour"}]"#,
        r#""sort":[["receivedHour",true]]"#,
        r#""sort":{"property":"receivedHour","isAscending":true}"#,
        r#""position":-1"#,
        r#""limit":-1"#,
        r#""anchor":"e1""#,
        r#""anchorOffset":0"#,
        r#""collapseThreads":false"#,
        r#""filter":{"operator":"AND","conditions":[]}"#,
        r#""filter":{"hasKeyword":"$label"}"#,
        r#""filter":{"text":"a"}"#,
        r#""filter":[]"#,
    ] {
        assert_refused::<EmailQuery>(&[&query(rest)]);
    }
    assert_refused::<EmailFilter>(&[r#"{"afterHour":-1}"#, r#"{"inMailbox":"e1"}"#]);
    assert_refused::<EmailQueryAnswer>(&[&query(
        r#""queryState":"s1","canCalculateChanges":true,"position":0,"ids":[]"#,
    )]);
}

#[test]
fn an_updated_entry_is_null_and_nothing_else() {
    assert_same_text::<Updated>("null");
    assert_refused::<Updated>(&["{}", "[]", "true", "0", r#""""#]);
}

/// The names of the variants are the vault's own; ids and bytes are not shown.
#[test]
fn inv_7_the_debug_text_of_an_object_shows_no_id_and_no_bytes() {
    let mailbox = r#"{"id":"m3","role":"sent","encName":"AQID","parentId":null}"#;
    assert_eq!(
        format!("{:?}", read_as::<MailboxObject>(mailbox).unwrap()),
        "MailboxObject { id: MailboxId, role: Value(Sent), enc_name: Some(BytesBetween(Bytes)), \
         parent_id: Null, sort: None }"
    );
    let patch = r#"{"keywords/$seen":true,"mailboxIds/m1":null,"threadHint":null}"#;
    assert_eq!(
        format!("{:?}", read_as::<EmailPatch>(patch).unwrap()),
        "EmailPatch { keywords: {Seen: Some(Yes)}, mailbox_ids: {MailboxId: None}, thread_hint: Null }"
    );
}
