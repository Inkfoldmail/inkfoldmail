use inkfold_mime_guard::{Amounts, Budget, FileName, Leaf, Limits, Refusal, Resource, Structure};

use super::{Refused, guard, sorted};

/// The limits in use, written out so that a changed default of the guard changes nothing here.
const LIMITS: Limits = Limits {
    // Spec B5.1.
    message_bytes: 52_428_800,
    header_line_bytes: 4_096,
    header_fields: 1_000,
    depth: 10,
    parts: 500,
    // SCR-014.
    name_bytes: 1_024,
    decoding_bytes: 64_000_000,
};

fn guarded(message: impl AsRef<[u8]>) -> Result<Structure, Refused> {
    guard(message.as_ref(), &LIMITS, &mut Budget::for_limits(&LIMITS))
}

fn assert_blamed(message: impl AsRef<[u8]>, refusal: Refusal) {
    assert_eq!(guarded(message), Err(Refused::Message(refusal)));
}

/// The header block of a multipart.
fn multipart(boundary: &str) -> String {
    format!("Content-Type: multipart/mixed; boundary={boundary}\r\n\r\n")
}

/// One multipart with `children` parts in it, which makes `children + 1` parts.
fn flat(children: usize) -> String {
    multipart("b") + &"--b\r\n\r\nx\r\n".repeat(children) + "--b--\r\n"
}

/// `message/rfc822` parts, each inside the one before, with a plain message in the innermost.
fn nested(levels: usize) -> String {
    "Content-Type: message/rfc822\r\n\r\n".repeat(levels) + "Subject: x\r\n\r\nhi\r\n"
}

/// A header line of `bytes` bytes, its line ending not counted.
fn line(bytes: usize) -> String {
    format!("X: {}\r\n", "a".repeat(bytes - "X: ".len()))
}

#[test]
fn every_refusal_that_blames_the_message_is_sorted_so() {
    for refusal in [
        Refusal::MessageTooLong,
        Refusal::HeaderLineTooLong,
        Refusal::TooManyHeaderFields,
        Refusal::HeadersTooLarge,
        Refusal::DecodingTooLarge,
        Refusal::HeaderBlockMissing,
        Refusal::TooDeep,
        Refusal::TooManyParts,
        Refusal::BoundaryReused,
        Refusal::NameTooLong,
        Refusal::StructureUnreadable,
    ] {
        assert_eq!(sorted(refusal), Refused::Message(refusal));
    }
}

#[test]
fn a_budget_that_ran_out_is_ours() {
    for resource in [
        Resource::Bytes,
        Resource::Items,
        Resource::Depth,
        Resource::Steps,
    ] {
        let refusal = Refusal::BudgetSpent(resource);
        assert_eq!(sorted(refusal), Refused::Ours(refusal));
    }
}

#[test]
fn inv_5_message_length_is_bounded() {
    let mut message = b"Subject: x\r\n\r\n".to_vec();
    message.resize(52_428_800, b'a');
    assert_eq!(guarded(&message).map(|found| found.parts), Ok(1));
    message.push(b'a');
    assert_blamed(&message, Refusal::MessageTooLong);
}

#[test]
fn inv_5_header_lines_are_bounded() {
    assert!(guarded(line(4_096) + "\r\nx").is_ok());
    assert_blamed(line(4_097) + "\r\nx", Refusal::HeaderLineTooLong);
}

#[test]
fn inv_5_header_fields_are_bounded() {
    let fields = |count: usize| "X: a\r\n".repeat(count) + "\r\nx";
    assert!(guarded(fields(1_000)).is_ok());
    assert_blamed(fields(1_001), Refusal::TooManyHeaderFields);
}

#[test]
fn inv_5_a_header_block_is_bounded() {
    // 1,000 fields on full lines take 4,098,000 bytes. The last field is folded: 4,002 bytes, then the fold.
    let block = |fold: usize| {
        line(4_096).repeat(999) + &line(4_000) + &format!(" {}\r\n\r\n", "a".repeat(fold))
    };
    assert!(guarded(block(93)).is_ok());
    assert_blamed(block(94), Refusal::HeadersTooLarge);
}

#[test]
fn inv_5_the_memory_for_decoding_is_bounded() {
    // The guard counts 99 bytes for each byte of this field, and 99 x 646,464 is 63,999,936.
    let field = |counted: usize| {
        let mut field = String::from("Content-Transfer-Encoding: x");
        while field.len() < counted - 4_100 {
            field += "\r\n ";
            field += &"a".repeat(4_000);
        }
        field += "\r\n ";
        field += &"a".repeat(counted - 2 - field.len());
        field + "\r\n\r\nx"
    };
    assert!(guarded(field(646_464)).is_ok());
    assert_blamed(field(646_465), Refusal::DecodingTooLarge);
}

#[test]
fn inv_5_depth_is_bounded() {
    assert_eq!(guarded(nested(10)).map(|found| found.depth), Ok(10));
    assert_blamed(nested(11), Refusal::TooDeep);
}

#[test]
fn inv_5_parts_are_bounded() {
    assert_eq!(guarded(flat(499)).map(|found| found.parts), Ok(500));
    assert_blamed(flat(500), Refusal::TooManyParts);
}

#[test]
fn inv_5_names_are_bounded() {
    let kind = |bytes: usize| format!("Content-Type: text/{}\r\n\r\nx", "a".repeat(bytes - 5));
    let file = |bytes: usize| {
        let name = "a".repeat(bytes);
        format!("Content-Disposition: attachment; filename=\"{name}\"\r\n\r\nx")
    };
    assert!(guarded(kind(1_024)).is_ok());
    assert!(guarded(file(1_024)).is_ok());
    assert_blamed(kind(1_025), Refusal::NameTooLong);
    assert_blamed(file(1_025), Refusal::NameTooLong);
}

#[test]
fn a_message_without_a_header_block_is_refused() {
    assert_blamed("", Refusal::HeaderBlockMissing);
}

#[test]
fn a_reused_boundary_is_refused() {
    let inside = |boundary: &str| {
        let inner = format!("--{boundary}\r\n\r\nhi\r\n--{boundary}--\r\n");
        multipart("b") + "--b\r\n" + &multipart(boundary) + &inner + "--b--\r\n"
    };
    assert_eq!(guarded(inside("c")).map(|found| found.parts), Ok(3));
    assert_blamed(inside("b"), Refusal::BoundaryReused);
}

/// `at` is just within `limits` and `above` just beyond. The numbers of [`LIMITS`] accept both, so the refusal
/// comes from the limits that the caller passed.
fn assert_the_callers(limits: Limits, at: &str, above: &str, refusal: Refusal) {
    let with = |message: &str| {
        let mut budget = Budget::for_limits(&LIMITS);
        guard(message.as_bytes(), &limits, &mut budget)
    };
    assert!(guarded(above).is_ok());
    assert!(with(at).is_ok());
    assert_eq!(with(above), Err(Refused::Message(refusal)));
}

#[test]
fn inv_5_the_limit_on_the_message_is_the_callers() {
    let limits = Limits {
        message_bytes: 40,
        ..LIMITS
    };
    let of = |bytes: usize| format!("Subject: x\r\n\r\n{}", "a".repeat(bytes - 14));
    assert_the_callers(limits, &of(40), &of(41), Refusal::MessageTooLong);
}

#[test]
fn inv_5_the_limit_on_header_lines_is_the_callers() {
    let limits = Limits {
        header_line_bytes: 20,
        ..LIMITS
    };
    assert_the_callers(limits, &line(20), &line(21), Refusal::HeaderLineTooLong);
}

#[test]
fn inv_5_the_limit_on_header_fields_is_the_callers() {
    let limits = Limits {
        header_fields: 2,
        ..LIMITS
    };
    let of = |count: usize| line(4).repeat(count);
    assert_the_callers(limits, &of(2), &of(3), Refusal::TooManyHeaderFields);
}

#[test]
fn inv_5_the_limit_on_depth_is_the_callers() {
    let limits = Limits { depth: 1, ..LIMITS };
    assert_the_callers(limits, &nested(1), &nested(2), Refusal::TooDeep);
}

#[test]
fn inv_5_the_limit_on_parts_is_the_callers() {
    let limits = Limits { parts: 3, ..LIMITS };
    assert_the_callers(limits, &flat(2), &flat(3), Refusal::TooManyParts);
}

#[test]
fn inv_5_the_limit_on_names_is_the_callers() {
    let limits = Limits {
        name_bytes: 10,
        ..LIMITS
    };
    let (at, above) = (
        "Content-Type: text/aaaaa\r\n\r\nx",
        "Content-Type: text/aaaaaa\r\n\r\nx",
    );
    assert_the_callers(limits, at, above, Refusal::NameTooLong);
}

#[test]
fn inv_5_the_limit_on_decoding_is_the_callers() {
    // The guard counts 99 bytes for each byte of the field: 33 in the first message, 34 in the second.
    let limits = Limits {
        decoding_bytes: 99 * 33,
        ..LIMITS
    };
    let (at, above) = (
        "Content-Transfer-Encoding: 7bit\r\n\r\nx",
        "Content-Transfer-Encoding: 7bitx\r\n\r\nx",
    );
    assert_the_callers(limits, at, above, Refusal::DecodingTooLarge);
}

#[test]
fn inv_5_a_budget_that_is_too_small_is_spent_and_ours() {
    let message = nested(3);
    let run = |given: Amounts| {
        let mut budget = Budget::new(given);
        let outcome = guard(message.as_bytes(), &LIMITS, &mut budget);
        (outcome, budget.used())
    };
    let mut enough = Budget::for_limits(&LIMITS);
    assert!(guard(message.as_bytes(), &LIMITS, &mut enough).is_ok());
    let used = enough.used();
    // The work is charged to the caller's budget, so exactly what it used is enough.
    assert_eq!(run(used).0.map(|found| found.depth), Ok(3));

    let short = |resource| {
        let mut given = used;
        let counter = match resource {
            Resource::Bytes => &mut given.bytes,
            Resource::Items => &mut given.items,
            Resource::Depth => &mut given.depth,
            Resource::Steps => &mut given.steps,
        };
        *counter -= 1;
        run(given).0
    };
    for resource in [
        Resource::Bytes,
        Resource::Items,
        Resource::Depth,
        Resource::Steps,
    ] {
        let spent = Refused::Ours(Refusal::BudgetSpent(resource));
        assert_eq!(short(resource), Err(spent));
    }
}

#[test]
fn what_was_not_checked_or_is_not_known_keeps_its_name() {
    let leaves = |message: &str| guarded(message).expect("within the limits").leaves;
    let encoded =
        "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\nU3ViamVjdDogeQ==";
    assert!(matches!(leaves(encoded)[..], [Leaf::EncodedMessage(_)]));

    let unopened = "Content-Type: multipart/mixed\r\n\r\n--b\r\n\r\nx";
    assert!(matches!(leaves(unopened)[..], [Leaf::UnopenedMultipart(_)]));

    let name = |message: &str| match &leaves(message)[..] {
        [Leaf::Content(part)] => part.file_name.clone(),
        other => panic!("one part of content, not {other:?}"),
    };
    let undetermined = "Content-Disposition: filename=evil.exe\r\n\r\nx";
    assert_eq!(name(undetermined), FileName::Undetermined);
    assert_eq!(name("Subject: x\r\n\r\nx"), FileName::Absent);
}

#[test]
fn damage_to_the_structure_is_passed_on() {
    let damaged = |message: String| guarded(message).map(|found| found.damaged);
    assert_eq!(damaged(flat(1)), Ok(false));
    let unterminated = multipart("b") + "--b\r\n\r\nx\r\n";
    assert_eq!(damaged(unterminated), Ok(true));
}

#[test]
fn inv_7_neither_answer_shows_message_data() {
    let refused = guarded(format!("X-Canary: {}\r\n\r\n", "canary".repeat(1_000)));
    assert_eq!(format!("{refused:?}"), "Err(Message(HeaderLineTooLong))");

    let named = "Content-Type: canary/canary; name=canary.pdf\r\n\r\ncanary";
    let found = guarded(named).expect("within the limits");
    let [Leaf::Content(part)] = &found.leaves[..] else {
        panic!("one part of content");
    };
    assert_eq!(part.file_name, FileName::Named(b"canary.pdf".to_vec()));
    assert!(!format!("{found:?}").contains("canary"));
}
