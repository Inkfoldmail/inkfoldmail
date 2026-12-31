//! Each limit of spec B5.1, just below it and just above it. The numbers are written out here, so that
//! a changed default fails.

use crate::messages::{
    fields, flat, guard, in_a_nested_message, in_a_part, line, multipart, nested_messages,
    nested_multiparts,
};
use inkfold_mime_guard::{Amounts, Budget, Leaf, Limits, Refusal, Resource, Structure, check};

/// Checks `message` with the default limits, except that the library may take 4 GB to decode fields.
fn guard_with_room_to_decode(message: &str) -> Result<Structure, Refusal> {
    let limits = Limits {
        decoding_bytes: 4_000_000_000,
        ..Limits::default()
    };
    check(
        message.as_bytes(),
        &limits,
        &mut Budget::for_limits(&limits),
    )
}

/// The bytes that the check of `message` reserves, if the library may take `decoding_bytes` to decode.
fn reserved(message: &[u8], decoding_bytes: usize) -> Result<u64, Refusal> {
    let limits = Limits {
        decoding_bytes,
        ..Limits::default()
    };
    let mut budget = Budget::for_limits(&limits);
    check(message, &limits, &mut budget).map(|_| budget.used().bytes)
}

#[test]
fn inv_5_message_length_is_bounded() {
    let mut message = b"Subject: x\r\n\r\n".to_vec();
    message.resize(52_428_800, b'a');
    assert!(guard(&message).is_ok());
    message.push(b'a');
    assert_eq!(guard(&message), Err(Refusal::MessageTooLong));
}

#[test]
fn inv_5_header_line_is_bounded_in_every_block() {
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&line(4_096))).is_ok());
        assert_eq!(guard(block(&line(4_097))), Err(Refusal::HeaderLineTooLong));
    }
}

#[test]
fn a_header_line_is_measured_without_its_line_ending() {
    for ending in ["\n", "\r\n"] {
        let of = |bytes: usize| format!("X: {}{ending}{ending}", "a".repeat(bytes - 3));
        assert!(guard(of(4_096)).is_ok());
        assert_eq!(guard(of(4_097)), Err(Refusal::HeaderLineTooLong));
    }
}

#[test]
fn inv_5_header_fields_are_bounded_in_every_block() {
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&fields(1_000))).is_ok());
        assert_eq!(
            guard(block(&fields(1_001))),
            Err(Refusal::TooManyHeaderFields)
        );
    }
}

#[test]
fn a_folded_field_counts_once() {
    let folded = "X-Field: a\r\n b\r\n\tc\r\n";
    assert!(guard(folded.repeat(1_000) + "\r\n").is_ok());
    assert_eq!(
        guard(folded.repeat(1_001) + "\r\n"),
        Err(Refusal::TooManyHeaderFields)
    );
}

#[test]
fn inv_5_folding_does_not_make_a_header_block_endless() {
    // 1,000 lines of 4,098 bytes is the most that 1,000 fields on a line each can take.
    let folded =
        |lines: usize| line(4_096) + &format!(" {}\r\n", "a".repeat(4_095)).repeat(lines - 1);
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&folded(999))).is_ok());
        assert_eq!(guard(block(&folded(1_001))), Err(Refusal::HeadersTooLarge));
    }
}

#[test]
fn a_header_block_with_every_limit_reached_is_accepted() {
    let full = line(4_096).repeat(1_000);
    for block in [
        |b: &str| format!("{b}\r\nx"),
        in_a_part,
        in_a_nested_message,
    ] {
        assert!(guard(block(&full)).is_ok());
    }
}

#[test]
fn inv_5_a_header_block_is_bounded_to_the_byte() {
    // 999 full lines and one folded field, which take 4,098,000 bytes with 93 bytes in the fold.
    let block = |fold: usize| {
        line(4_096).repeat(999) + &line(4_000) + &format!(" {}\r\n\r\n", "a".repeat(fold))
    };
    assert!(guard(block(93)).is_ok());
    assert_eq!(guard(block(94)), Err(Refusal::HeadersTooLarge));

    // It is refused before the library runs, which is charged for every byte of the message.
    let limits = Limits::default();
    let mut budget = Budget::for_limits(&limits);
    let refused = check(block(94).as_bytes(), &limits, &mut budget);
    assert_eq!(refused, Err(Refusal::HeadersTooLarge));
    assert!(budget.used().steps < 4_098_003);
}

#[test]
fn inv_5_header_values_before_the_last_block_are_bounded() {
    // Each block is within the limits on lines and fields, and the parameters add up to 999,000. At
    // its own limit the library would leave out the content type of the part after them.
    let crowded = format!("Content-Type: a/b{}\r\n", ";a=b".repeat(1_000)).repeat(999);
    let one_more = multipart("b") + "--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n";
    // The default limit on decoding refuses both messages, so it is raised here.
    assert_eq!(
        guard_with_room_to_decode(&(crowded.clone() + &one_more)),
        Err(Refusal::HeadersTooLarge)
    );
    // The library compares its count with 500,000 before each block, so the last one comes on top.
    assert!(guard_with_room_to_decode(&(crowded + "\r\nx")).is_ok());
}

#[test]
fn inv_5_depth_is_bounded() {
    for nested in [nested_messages, nested_multiparts] {
        let deepest = guard(nested(10)).expect("10 levels are within the limit");
        assert_eq!((deepest.depth, deepest.parts), (10, 11));
        assert_eq!(guard(nested(11)), Err(Refusal::TooDeep));
    }
}

#[test]
fn inv_5_depth_counts_messages_and_multiparts_together() {
    let mixed = |multiparts| {
        "Content-Type: message/rfc822\r\n\r\n".repeat(5) + &nested_multiparts(multiparts)
    };
    assert_eq!(guard(mixed(5)).map(|found| found.depth), Ok(10));
    assert_eq!(guard(mixed(6)), Err(Refusal::TooDeep));
}

#[test]
fn inv_5_parts_are_bounded() {
    assert_eq!(guard(flat(499)).map(|found| found.parts), Ok(500));
    assert_eq!(guard(flat(500)), Err(Refusal::TooManyParts));
}

#[test]
fn inv_5_parts_are_counted_at_every_level_together() {
    // The root, two multiparts, and `each` parts in both.
    let two = |each: usize| {
        let inner = |name: &str| {
            format!("--b\r\n{}", multipart(name))
                + &format!("--{name}\r\n\r\nx\r\n").repeat(each)
                + &format!("--{name}--\r\n")
        };
        multipart("b") + &inner("one") + &inner("two") + "--b--\r\n"
    };
    assert_eq!(guard(two(248)).map(|found| found.parts), Ok(499));
    assert_eq!(guard(two(249)), Err(Refusal::TooManyParts));
}

#[test]
fn a_full_table_does_not_hide_which_limit_was_broken() {
    // 500 parts before the library stops at either limit.
    let around = |siblings: usize, inner: &str| {
        multipart("b") + &"--b\r\n\r\nx\r\n".repeat(siblings) + "--b\r\n" + inner + "--b--\r\n"
    };
    let too_deep = around(489, &nested_multiparts(11));
    assert_eq!(guard(too_deep), Err(Refusal::TooDeep));
    // Nine more containers and 491 parts at depth 10, the last of which is one too many.
    let level = |n: usize| multipart(&format!("c{n}")) + &format!("--c{n}\r\n");
    let opened: String = (0..9).map(level).collect();
    let too_many = around(0, &(opened + &"\r\nx\r\n--c8\r\n".repeat(491)));
    assert_eq!(guard(too_many), Err(Refusal::TooManyParts));
}

#[test]
fn inv_5_what_the_library_may_take_is_reserved_before_it_runs() {
    // Each byte of this field name is invalid, and the library puts three bytes in its place.
    let message = [&[0xff; 4_000][..], b": x\r\n"].concat().repeat(200);
    let message = [&message[..], b"\r\n"].concat();
    let limits = Limits::default();
    let mut budget = Budget::for_limits(&limits);
    check(&message, &limits, &mut budget).expect("within the limits");
    assert!(budget.used().bytes >= 3 * 800_000);

    let given = Amounts {
        bytes: 3 * 800_000,
        ..budget.used()
    };
    assert_eq!(
        check(&message, &limits, &mut Budget::new(given)),
        Err(Refusal::BudgetSpent(Resource::Bytes))
    );
}

/// 25 fields, 181 KB. Each has a parameter name of 4,080 invalid bytes and 1,042 `'`, and `;=a'b'` makes
/// the library store that name again for each `'`: 309 MB were measured.
const REUSED_NAME: &[u8] = include_bytes!("../../fuzz/seeds/mime_guard/reused_parameter_name");

#[test]
fn inv_5_a_parameter_name_that_the_library_copies_many_times_is_refused() {
    let message = &REUSED_NAME[6..];
    assert_eq!(message.len(), 180_878);
    assert_eq!(guard(message), Err(Refusal::DecodingTooLarge));
    // 3 x (33 x 7,235 bytes + 1,000 copies x (3 x 7,235 + 9)) for each field.
    let decoding = 25 * 3 * (33 * 7_235 + 1_000 * (3 * 7_235 + 9));
    assert!(reserved(message, 2_000_000_000).is_ok_and(|bytes| bytes >= decoding));
}

#[test]
fn inv_5_decoding_is_bounded_to_the_byte() {
    // 99 bytes for each of 646,464 are 63,999,936.
    let field = |counted: usize| {
        let mut field = b"Content-Transfer-Encoding: x".to_vec();
        while field.len() < counted - 4_100 {
            field.extend_from_slice(b"\r\n ");
            field.extend_from_slice(&[b'a'; 4_000]);
        }
        field.extend_from_slice(b"\r\n ");
        field.resize(counted - 2, b'a');
        [&field[..], b"\r\n\r\nx"].concat()
    };
    assert!(guard(field(646_464)).is_ok());
    assert_eq!(guard(field(646_465)), Err(Refusal::DecodingTooLarge));
    // An estimate of exactly the limit is accepted: 99 for each of 33.
    let message = b"Content-Transfer-Encoding: 7bit\r\n\r\nx";
    assert!(reserved(message, 99 * 33).is_ok());
    assert_eq!(
        reserved(message, 99 * 33 - 1),
        Err(Refusal::DecodingTooLarge)
    );
}

#[test]
fn inv_5_each_kind_of_decoded_field_is_reserved_for() {
    // Next to the same message with another field name, which the library does not decode.
    let more = |field: &str| {
        let of = |field: &str| {
            let message = format!("{field}\r\n\r\nx");
            reserved(message.as_bytes(), 64_000_000).expect("within the limits")
        };
        of(field) - of(&field.to_lowercase().replacen("content-", "xontent-", 1))
    };
    // 34, 36 and 33 bytes, the line end included. The guard keeps the type `a/b`, and
    // the second field has two `'`.
    assert_eq!(more("Content-Type: a/b; boundary=cccc"), 99 * 34 + 3);
    assert_eq!(
        more("CONTENT-DISPOSITION: a; name*=x''y"),
        99 * 36 + 3 * 2 * (3 * 36 + 9)
    );
    // Of 39 bytes, with three `'`. Only the last one is behind the `*`.
    assert_eq!(
        more("Content-Disposition: a; b='c'; d*=e'f"),
        99 * 39 + 3 * (3 * 39 + 9)
    );
    assert_eq!(more("content-transfer-encoding: 7bit"), 99 * 33);
    assert_eq!(more("Content-Description: a"), 0);
}

#[test]
fn a_page_that_names_a_decoded_field_inside_a_line_is_not_a_field() {
    // Indented lines would all belong to the field.
    let page = |name: &str| {
        let lines = "\t\t<td style='width: 100%'>it's a table cell</td>\r\n".repeat(700);
        format!("Subject: x\r\n\r\n<meta http-equiv=\"{name}\" content=\"text/html\">\r\n{lines}")
    };
    let without = reserved(page("Xontent-Type").as_bytes(), 0);
    assert!(without.is_ok());
    assert_eq!(guard(page("Content-Type")).map(|found| found.parts), Ok(1));
    assert_eq!(reserved(page("Content-Type").as_bytes(), 0), without);
}

/// An `OpenAPI` description of 300 paths as an attachment. It has a line that starts with
/// `Content-Type:`, and every line after that one is indented.
fn api_description(media_type: &str, paths: usize) -> String {
    let path = format!(
        "  '/v1/accounts/{{account}}/messages':\r\n    get:\r\n      operationId: 'listMessages'\r\n      \
         summary: 'Lists the messages of one account'\r\n      responses:\r\n        '200':\r\n          \
         description: 'One page of messages, newest first'\r\n          headers:\r\n            \
         Content-Type:\r\n              schema: {{ type: 'string', example: 'application/json' }}\r\n          \
         content:\r\n            '{media_type}':\r\n              schema: {{ type: 'object' }}\r\n"
    );
    let part = "--b\r\nContent-Type: text/yaml; name=\"api.yaml\"\r\n\
                Content-Transfer-Encoding: 7bit\r\n\r\nopenapi: '3.0.3'\r\npaths:\r\n";
    multipart("b") + part + &path.repeat(paths) + "--b--\r\n"
}

#[test]
fn text_with_a_line_like_a_field_and_many_apostrophes_is_accepted() {
    // The library copies a name for a `'` only behind a `*`, and this text has none.
    let yaml = api_description("application/json", 300);
    assert!((120_000..150_000).contains(&yaml.len()), "{}", yaml.len());
    assert_eq!(guard(&yaml).map(|found| found.parts), Ok(2));

    let frame = "\tat app.Handler.call('request', \"it's a frame of the trace\") line 12\r\n";
    let trace = format!(
        "Subject: x\r\n\r\nContent-Type: text/plain\r\n{}",
        frame.repeat(1_500)
    );
    assert!((95_000..115_000).contains(&trace.len()), "{}", trace.len());
    assert_eq!(guard(&trace).map(|found| found.parts), Ok(1));
}

/// What the limit on decoding costs: messages that are no attack and that the default refuses.
#[test]
fn inv_5_ordinary_messages_that_the_decoding_limit_refuses() {
    // One `*` in front of the `'` is enough for the library to copy a name.
    let yaml = api_description("*/*", 300);
    assert_eq!(guard(&yaml), Err(Refusal::DecodingTooLarge));
    // Where it starts: 30 paths (13.1 KB) are accepted, 31 (13.5 KB) are refused.
    assert!(guard(api_description("*/*", 30)).is_ok());
    let refused = api_description("*/*", 31);
    assert!(
        (13_000..14_000).contains(&refused.len()),
        "{}",
        refused.len()
    );
    assert_eq!(guard(&refused), Err(Refusal::DecodingTooLarge));

    // A mailbox file of 5,000 small messages, attached as text.
    let saved = format!(
        "From MAILER-DAEMON\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"=_part_0123456789abcdef\"\r\n\r\n\
         --=_part_0123456789abcdef\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n{text}\r\n\
         --=_part_0123456789abcdef\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n<p>{text}</p>\r\n--=_part_0123456789abcdef--\r\n\r\n",
        text = "A line of an ordinary message.\r\n".repeat(33)
    );
    let mailbox = |messages: usize| {
        let part = "--b\r\nContent-Type: text/plain; name=\"saved.mbox\"\r\n\
                    Content-Transfer-Encoding: 8bit\r\n\r\n";
        multipart("b") + part + &saved.repeat(messages) + "--b--\r\n"
    };
    assert!(guard(mailbox(2_500)).is_ok());
    assert_eq!(guard(mailbox(5_000)), Err(Refusal::DecodingTooLarge));
    assert!(reserved(mailbox(5_000).as_bytes(), 120_000_000).is_ok());

    // 450 attachments. The name of each has 900 bytes, in numbered sections of 60.
    let section = |number: usize, charset: &str| {
        let text = "%C3%A9".repeat(30);
        format!(";\r\n filename*{number}*={charset}{text}")
    };
    let mut name = String::from("Content-Disposition: attachment") + &section(0, "utf-8''");
    for number in 1..15 {
        name += &section(number, "");
    }
    let part = format!("--b\r\n{name}\r\n\r\nx\r\n");
    let attachments = multipart("b") + &part.repeat(450) + "--b--\r\n";
    assert_eq!(guard(&attachments), Err(Refusal::DecodingTooLarge));
    assert!(reserved(attachments.as_bytes(), 180_000_000).is_ok());
}

#[test]
fn inv_5_a_decoded_field_is_found_behind_blanks_at_the_start_of_a_line() {
    // The library takes all four blanks in front of a name, also after a line that is no field.
    for before in ["", " ", "\t", "\r", "\x0c", " \t\r\x0c ", "no field\n \t"] {
        let message = multipart("b") + "--b\r\n" + before + "Content-Type: a/b\r\n\r\nx";
        let found = guard(&message).expect("within the limits");
        let kind = found.leaves.first().map(|leaf| match leaf {
            Leaf::Content(part) => part.content_type.clone(),
            _ => None,
        });
        assert_eq!(kind, Some(Some(b"a/b".to_vec())), "{before:?}");
        // The fields of the multipart and of the part: 43 and 19 bytes.
        let limit = 99 * (43 + 19);
        assert!(reserved(message.as_bytes(), limit).is_ok());
        let refused = reserved(message.as_bytes(), limit - 1);
        assert_eq!(refused, Err(Refusal::DecodingTooLarge), "{before:?}");
    }
}

#[test]
fn inv_5_a_byte_that_is_not_ascii_reserves_more() {
    let of = |byte: u8| {
        let message = [&b"X: "[..], &[byte; 1_000], b"\r\n\r\nx"].concat();
        reserved(&message, 0).expect("within the limits")
    };
    assert_eq!(of(0xff), of(b'a') + 3 * 1_000);
}

#[test]
fn inv_5_names_are_bounded() {
    let file = |bytes: usize| {
        format!(
            "Content-Type: text/plain\r\nContent-Disposition: attachment; filename=\"{}\"\r\n\r\nx",
            "a".repeat(bytes)
        )
    };
    let kind = |bytes: usize| format!("Content-Type: text/{}\r\n\r\nx", "a".repeat(bytes - 5));
    for named in [&file as &dyn Fn(usize) -> String, &kind] {
        assert!(guard(named(1_024)).is_ok());
        assert_eq!(guard(named(1_025)), Err(Refusal::NameTooLong));
    }
}

#[test]
fn inv_5_every_counter_of_the_budget_fails_closed() {
    let message = nested_multiparts(3);
    let limits = Limits::default();
    let mut enough = Budget::for_limits(&limits);
    check(message.as_bytes(), &limits, &mut enough).expect("within the limits");
    let used = enough.used();
    assert!(check(message.as_bytes(), &limits, &mut Budget::new(used)).is_ok());

    let short = [
        (
            Resource::Bytes,
            Amounts {
                bytes: used.bytes - 1,
                ..used
            },
        ),
        (
            Resource::Items,
            Amounts {
                items: used.items - 1,
                ..used
            },
        ),
        (
            Resource::Depth,
            Amounts {
                depth: used.depth - 1,
                ..used
            },
        ),
        (
            Resource::Steps,
            Amounts {
                steps: used.steps - 1,
                ..used
            },
        ),
    ];
    for (resource, given) in short {
        assert_eq!(
            check(message.as_bytes(), &limits, &mut Budget::new(given)),
            Err(Refusal::BudgetSpent(resource))
        );
    }
}

#[test]
fn the_caller_sets_the_limits() {
    let limits = Limits {
        depth: 1,
        parts: 3,
        ..Limits::default()
    };
    let with = |message: String| {
        check(
            message.as_bytes(),
            &limits,
            &mut Budget::for_limits(&limits),
        )
        .map(|found| found.parts)
    };
    assert_eq!(with(flat(2)), Ok(3));
    assert_eq!(with(flat(3)), Err(Refusal::TooManyParts));
    assert_eq!(with(nested_multiparts(2)), Err(Refusal::TooDeep));
}

/// Two inputs of the fuzz target, whose first six bytes choose the limits. In both, a leaf inside nine
/// multiparts declares a boundary in bytes that are not valid text. The library makes three bytes of
/// each in the first, and nine in the second, where the parameter is an extended one in `tis-620`.
#[test]
fn inv_5_the_budget_for_the_limits_covers_a_boundary_that_grows_in_decoding() {
    let limits = Limits {
        message_bytes: 4_096,
        header_line_bytes: 255,
        header_fields: 15,
        depth: 11,
        parts: 31,
        name_bytes: 255,
        ..Limits::default()
    };
    let seeds: [&[u8]; 2] = [
        include_bytes!("../../fuzz/seeds/mime_guard/boundary_in_invalid_bytes"),
        include_bytes!("../../fuzz/seeds/mime_guard/extended_boundary_in_invalid_bytes"),
    ];
    for seed in seeds {
        let found = check(&seed[6..], &limits, &mut Budget::for_limits(&limits));
        assert_eq!(found.map(|found| (found.parts, found.depth)), Ok((10, 9)));
    }
}

#[test]
fn inv_5_a_boundary_is_charged_once_for_each_container_around_it() {
    let steps = |kind: &str| {
        let leaf = format!("Content-Type: {kind}/x; boundary=ccccc\r\n\r\nx\r\n");
        let message = nested_multiparts(3).replace("\r\nhi\r\n", &leaf);
        let limits = Limits::default();
        let mut budget = Budget::for_limits(&limits);
        check(message.as_bytes(), &limits, &mut budget).map(|_| budget.used().steps)
    };
    // The two messages differ in one letter, and only the first has a boundary to compare.
    let without = steps("multipars").expect("within the limits");
    assert_eq!(steps("multipart"), Ok(without + 3 * 5));
}

#[test]
fn messages_beyond_the_defaults_of_the_library_and_within_ours_are_accepted() {
    // 70,000 fields; the library stops at 65,536 by itself.
    let part = format!("--b\r\n{}\r\nx\r\n", "Date: a\r\n".repeat(1_000));
    let fields = multipart("b") + &part.repeat(70) + "--b--\r\n";
    assert_eq!(guard(fields).map(|found| found.parts), Ok(71));
    // 300,000 parameters before the last header block; the library stops at 262,144 by itself.
    // Their fields need more than the default limit on decoding, which is not what this is about.
    let crowded = format!("Content-Type: a/b{}\r\n", ";a=b".repeat(1_000)).repeat(300);
    let values = crowded + &multipart("b") + "--b\r\n\r\nx\r\n--b--\r\n";
    let found = guard_with_room_to_decode(&values);
    assert_eq!(found.map(|found| found.parts), Ok(2));
}

#[test]
fn inv_5_every_byte_is_charged_as_work() {
    let steps = |message: &str| {
        let limits = Limits::default();
        let mut budget = Budget::for_limits(&limits);
        check(message.as_bytes(), &limits, &mut budget).map(|_| budget.used().steps)
    };
    // 14 bytes of headers and twice all 19 before the library runs, the 19 for it, and the 14 again.
    assert_eq!(steps("Subject: x\r\n\r\nhello"), Ok(14 + 3 * 19 + 14));
    // The value ` a/b\r\n` is read once more for its parameters, and again for the word `name`.
    // The library may write 99 bytes for each of the 19 in `Content-Type: a/b\r\n`.
    assert_eq!(
        steps("Content-Type: a/b\r\n\r\n"),
        Ok(5 * 21 + 2 * 6 + 99 * 19)
    );
    // With a file name there is nothing to look for: the value ` a/b;name=c\r\n` is read once more.
    assert_eq!(
        steps("Content-Type: a/b;name=c\r\n\r\n"),
        Ok(5 * 28 + 13 + 99 * 26)
    );
}

#[test]
fn given_is_what_the_budget_was_made_with() {
    let given = Amounts {
        bytes: 1,
        items: 2,
        depth: 3,
        steps: 4,
    };
    let mut budget = Budget::new(given);
    assert_eq!(budget.given(), given);
    // A check charges `used` and leaves `given` as it was.
    let _refused = check(b"a: b\r\n\r\n", &Limits::default(), &mut budget);
    assert_eq!(budget.given(), given);
}
