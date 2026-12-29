use proptest::prelude::*;
use zeroize::Zeroizing;

use super::*;

const ENVELOPE: Label = Label::ENVELOPE;
const SUBMISSION: Label = Label::SUBMISSION;

const AMPLE: Budget = Budget {
    bytes: 1 << 20,
    fields: 1 << 10,
};

fn written(fields: &[Value<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    write(ENVELOPE, fields, &mut out);
    out
}

/// The envelope label, written out, and `rest` behind it.
fn labelled(rest: &[u8]) -> Vec<u8> {
    [b"inkfoldmail/v1/envelope", rest].concat()
}

/// What `read_as` refuses in the one field of an input, or what the framing refuses before it.
fn refusal<T>(
    rest: &[u8],
    read_as: impl FnOnce(Field<'_>, &mut Budget) -> Result<T, Refusal>,
) -> Option<Refusal> {
    let mut budget = AMPLE;
    read::<1>(ENVELOPE, &labelled(rest), &mut budget)
        .and_then(|[field]| read_as(field, &mut budget))
        .err()
}

// Known answers. The expected bytes are written out by hand from B6.12.

#[test]
fn a_label_with_no_fields_is_the_label_alone() {
    assert_eq!(written(&[]), b"inkfoldmail/v1/envelope");
}

#[test]
fn a_field_of_0_1_and_256_bytes() {
    assert_eq!(written(&[Value::Bytes(b"")]), labelled(&[0; 8]));
    assert_eq!(
        written(&[Value::Bytes(&[0xAB])]),
        labelled(&[0, 0, 0, 0, 0, 0, 0, 1, 0xAB])
    );
    let mut expected = vec![0, 0, 0, 0, 0, 0, 1, 0];
    expected.extend([0xCD; 256]);
    assert_eq!(written(&[Value::Bytes(&[0xCD; 256])]), labelled(&expected));
}

/// Writes one field, compares it with the bytes by hand, and gives those bytes back for reading.
fn known(value: Value<'_>, by_hand: &[u8]) -> Vec<u8> {
    let input = labelled(by_hand);
    assert_eq!(written(&[value]), input);
    input
}

fn only<'a>(input: &'a [u8], budget: &mut Budget) -> Field<'a> {
    let [field] = read(ENVELOPE, input, budget).unwrap();
    field
}

#[test]
fn an_id_is_its_16_bytes_in_the_order_of_its_text() {
    // 00112233-4455-6677-8899-aabbccddeeff
    let id = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0xFF,
    ];
    let input = known(
        Value::Id(&id),
        b"\0\0\0\0\0\0\0\x10\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF",
    );
    assert_eq!(only(&input, &mut AMPLE.clone()).array(), Ok(&id));
}

#[test]
fn an_unsigned_integer_is_big_endian_at_its_width() {
    let input = known(
        Value::U32(0x0102_0304),
        b"\0\0\0\0\0\0\0\x04\x01\x02\x03\x04",
    );
    assert_eq!(only(&input, &mut AMPLE.clone()).u32(), Ok(0x0102_0304));

    let input = known(
        Value::U64(0x0102_0304_0506_0708),
        b"\0\0\0\0\0\0\0\x08\x01\x02\x03\x04\x05\x06\x07\x08",
    );
    assert_eq!(
        only(&input, &mut AMPLE.clone()).u64(),
        Ok(0x0102_0304_0506_0708)
    );
}

#[test]
fn text_is_utf8_without_a_terminator_and_is_not_normalised() {
    // The same letter twice: composed (C3 A9), then `e` and a combining accent (65 CC 81).
    let input = known(
        Value::Text("\u{e9}e\u{301}"),
        b"\0\0\0\0\0\0\0\x05\xC3\xA9\x65\xCC\x81",
    );
    assert_eq!(
        only(&input, &mut AMPLE.clone()).text(),
        Ok("\u{e9}e\u{301}")
    );
}

#[test]
fn a_name_out_of_a_fixed_set_is_its_text() {
    let input = known(Value::Text("device"), b"\0\0\0\0\0\0\0\x06device");
    let field = only(&input, &mut AMPLE.clone());
    assert_eq!(field.name(&["recovery", "device"]), Ok("device"));
}

#[test]
fn a_file_is_its_bytes() {
    let input = known(Value::Bytes(b"a = 1\r\n"), b"\0\0\0\0\0\0\0\x07a = 1\r\n");
    assert_eq!(only(&input, &mut AMPLE.clone()).bytes(), b"a = 1\r\n");
}

#[test]
fn a_field_that_may_be_absent_has_its_marker_inside_its_prefix() {
    let input = known(Value::Optional(None), b"\0\0\0\0\0\0\0\x01\x00");
    assert!(matches!(
        only(&input, &mut AMPLE.clone()).optional(),
        Ok(None)
    ));

    let input = known(
        Value::Optional(Some(&Value::U32(7))),
        b"\0\0\0\0\0\0\0\x05\x01\x00\x00\x00\x07",
    );
    let inside = only(&input, &mut AMPLE.clone()).optional().unwrap();
    assert_eq!(inside.unwrap().u32(), Ok(7));

    // Present and empty is not absent.
    let input = known(
        Value::Optional(Some(&Value::Bytes(b""))),
        b"\0\0\0\0\0\0\0\x01\x01",
    );
    let inside = only(&input, &mut AMPLE.clone()).optional().unwrap();
    assert_eq!(inside.unwrap().bytes(), b"");
}

#[test]
fn a_list_has_a_prefix_for_each_item_and_one_around_it() {
    let input = known(
        Value::List(&[Value::Bytes(b"b"), Value::Bytes(b""), Value::Bytes(b"a")]),
        b"\0\0\0\0\0\0\0\x1A\0\0\0\0\0\0\0\x01b\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01a",
    );
    let mut budget = AMPLE;
    let items = only(&input, &mut budget).list(&mut budget).unwrap();
    let items: Vec<_> = items.into_iter().map(Field::bytes).collect();
    assert_eq!(items, [&b"b"[..], b"", b"a"]);
}

#[test]
fn an_empty_list_is_eight_zero_bytes() {
    let input = known(Value::List(&[]), &[0; 8]);
    let mut budget = AMPLE;
    let items = only(&input, &mut budget).list(&mut budget).unwrap();
    assert!(items.is_empty());
}

#[test]
fn a_nested_structure_has_a_prefix_for_each_field_one_around_it_and_no_label() {
    let input = known(
        Value::Structure(&[Value::Text("k"), Value::U32(9)]),
        b"\0\0\0\0\0\0\0\x15\0\0\0\0\0\0\0\x01k\0\0\0\0\0\0\0\x04\0\0\0\x09",
    );
    let mut budget = AMPLE;
    let [name, number] = only(&input, &mut budget).structure(&mut budget).unwrap();
    assert_eq!((name.text(), number.u32()), (Ok("k"), Ok(9)));
}

#[test]
fn fields_keep_their_order_and_their_borders() {
    assert_eq!(
        written(&[Value::Bytes(b"ab"), Value::Bytes(b"c")]),
        labelled(b"\0\0\0\0\0\0\0\x02ab\0\0\0\0\0\0\0\x01c")
    );
    // Finding AF-14: a byte moved to the neighbour.
    assert_eq!(
        written(&[Value::Bytes(b"a"), Value::Bytes(b"bc")]),
        labelled(b"\0\0\0\0\0\0\0\x01a\0\0\0\0\0\0\0\x02bc")
    );
}

#[test]
fn the_writer_appends_to_the_buffer_of_the_caller_and_takes_the_room_at_once() {
    let mut out = Zeroizing::new(b"x".to_vec());
    write(ENVELOPE, &[Value::Bytes(b"y")], &mut out);
    assert_eq!(*out, b"xinkfoldmail/v1/envelope\0\0\0\0\0\0\0\x01y");

    // A buffer that is large enough never moves, so it leaves no copy of a secret behind.
    let mut out = Zeroizing::new(Vec::with_capacity(32));
    let before = out.as_ptr();
    write(ENVELOPE, &[Value::Bytes(b"y")], &mut out);
    assert_eq!((out.len(), out.as_ptr()), (32, before));

    // An empty one grows once, to what is needed. Growing on the way would leave more room than that.
    let mut out = Vec::new();
    write(ENVELOPE, &[Value::Bytes(b"y")], &mut out);
    assert_eq!((out.len(), out.capacity()), (32, 32));
}

// Refusals.

#[test]
fn another_label_is_refused_before_anything_else() {
    let read = |input: &[u8], mut budget: Budget| read::<1>(ENVELOPE, input, &mut budget).err();
    let nothing = Budget {
        bytes: 0,
        fields: 0,
    };
    let mut other = Vec::new();
    write(SUBMISSION, &[Value::Bytes(b"a")], &mut other);
    // The last one is cut off. All of them are over the budget too.
    for input in [
        &other[..],
        b"",
        b"\0\0\0\0\0\0\0\0",
        b"inkfoldmail/v1/envelop",
    ] {
        assert_eq!(read(input, nothing.clone()), Some(Refusal::WrongLabel));
    }
}

#[test]
fn a_longer_label_is_not_read_as_a_shorter_one_with_fields() {
    let longer = labelled(b"/more\0\0\0\0\0\0\0\x01a");
    let refused = read::<1>(ENVELOPE, &longer, &mut AMPLE.clone()).err();
    assert_eq!(refused, Some(Refusal::PastEnd));
}

#[test]
fn a_length_past_the_end_is_refused() {
    let as_bytes = |field: Field<'_>, _: &mut Budget| Ok(field.bytes().len());
    for rest in [
        &b"\0\0\0\0\0\0\0\x02a"[..],
        // Cut off to 32 bits, these two would be 1 and 0.
        b"\0\0\0\x01\0\0\0\x01a",
        b"\x80\0\0\0\0\0\0\0",
        b"\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFFa",
        // The prefix itself is cut off.
        b"\0\0\0\0\0\0\0",
        b"\0",
    ] {
        assert_eq!(refusal(rest, as_bytes), Some(Refusal::PastEnd));
    }
}

#[test]
fn a_length_past_the_end_is_refused_inside_a_list_and_a_structure() {
    let rest = b"\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\0\x02a";
    assert_eq!(
        refusal(rest, |f, b| f.list(b).map(|_| ())),
        Some(Refusal::PastEnd)
    );
    assert_eq!(
        refusal(rest, |f, b| f.structure::<1>(b).map(|_| ())),
        Some(Refusal::PastEnd)
    );
}

#[test]
fn a_wrong_width_is_refused() {
    for rest in [
        &b"\0\0\0\0\0\0\0\0"[..],
        b"\0\0\0\0\0\0\0\x03abc",
        b"\0\0\0\0\0\0\0\x05abcde",
    ] {
        let wrong = Some(Refusal::WrongWidth);
        assert_eq!(refusal(rest, |f, _| f.u32()), wrong);
        assert_eq!(refusal(rest, |f, _| f.u64()), wrong);
        assert_eq!(refusal(rest, |f, _| f.array::<16>().copied()), wrong);
    }
}

#[test]
fn a_missing_field_is_refused() {
    let input = labelled(b"\0\0\0\0\0\0\0\x01a");
    let refused = read::<2>(ENVELOPE, &input, &mut AMPLE.clone()).err();
    assert_eq!(refused, Some(Refusal::MissingField));

    let one_inside = b"\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\0\x01a";
    assert_eq!(
        refusal(one_inside, |f, b| f.structure::<2>(b).map(|_| ())),
        Some(Refusal::MissingField)
    );
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    let rest = b"\0\0\0\0\0\0\0\x02\xC3\x28";
    let wrong = Some(Refusal::NotUtf8);
    assert_eq!(refusal(rest, |f, _| f.text().map(str::len)), wrong);
    assert_eq!(refusal(rest, |f, _| f.name(&["device"])), wrong);
}

#[test]
fn a_name_outside_the_set_is_refused() {
    let read_as = |field: Field<'_>, _: &mut Budget| field.name(&["recovery", "device"]);
    for rest in [
        &b"\0\0\0\0\0\0\0\x06Device"[..],
        b"\0\0\0\0\0\0\0\x07device\0",
        b"\0\0\0\0\0\0\0\0",
    ] {
        assert_eq!(refusal(rest, read_as), Some(Refusal::UnknownValue));
    }
}

#[test]
fn a_marker_that_is_not_0_or_1_is_refused() {
    let read_as = |field: Field<'_>, _: &mut Budget| field.optional().map(|_| ());
    for rest in [b"\0\0\0\0\0\0\0\x01\x02", b"\0\0\0\0\0\0\0\x01\xFF"] {
        assert_eq!(refusal(rest, read_as), Some(Refusal::UnknownValue));
    }
    // No marker at all.
    assert_eq!(refusal(&[0; 8], read_as), Some(Refusal::WrongWidth));
}

#[test]
fn bytes_left_over_are_refused() {
    let left = Some(Refusal::LeftOver);
    let after_the_last_field = b"\0\0\0\0\0\0\0\x01ab";
    assert_eq!(refusal(after_the_last_field, |_, _| Ok(())), left);

    let after_the_marker = b"\0\0\0\0\0\0\0\x02\0a";
    assert_eq!(
        refusal(after_the_marker, |f, _| f.optional().map(|_| ())),
        left
    );

    let inside_a_structure = b"\0\0\0\0\0\0\0\x0A\0\0\0\0\0\0\0\x01ab";
    assert_eq!(
        refusal(inside_a_structure, |f, b| f.structure::<1>(b).map(|_| ())),
        left
    );
}

// The budget.

#[test]
fn the_budget_in_bytes_covers_the_whole_input_or_nothing_is_read() {
    let input = labelled(b"\0\0\0\0\0\0\0\x01a");
    assert_eq!(input.len(), 32);
    let mut exact = Budget {
        bytes: 32,
        fields: 1,
    };
    assert!(read::<1>(ENVELOPE, &input, &mut exact).is_ok());
    assert_eq!((exact.bytes, exact.fields), (0, 0));

    let mut short = Budget {
        bytes: 31,
        fields: 1,
    };
    let refused = read::<1>(ENVELOPE, &input, &mut short).err();
    assert_eq!(refused, Some(Refusal::OverBudget));
    assert_eq!((short.bytes, short.fields), (31, 1));
}

#[test]
fn the_budget_in_fields_pays_for_each_prefix_at_every_level() {
    let value = [Value::List(&[
        Value::Structure(&[Value::U32(1), Value::U32(2)]),
        Value::Structure(&[Value::U32(3), Value::U32(4)]),
    ])];
    let input = written(&value);
    let sum = |mut budget: Budget| {
        let [list] = read(ENVELOPE, &input, &mut budget)?;
        let mut sum = 0;
        for item in list.list(&mut budget)? {
            let [a, b] = item.structure(&mut budget)?;
            sum += a.u32()? + b.u32()?;
        }
        Ok((sum, budget))
    };
    // The list, its two items, and two fields in each.
    let with = |fields| Budget {
        bytes: input.len(),
        fields,
    };
    assert_eq!(sum(with(7)), Ok((10, with(0).without_bytes())));
    for fields in 0..7 {
        assert_eq!(sum(with(fields)), Err(Refusal::OverBudget));
    }
}

impl Budget {
    fn without_bytes(self) -> Self {
        Self { bytes: 0, ..self }
    }
}

#[test]
fn a_list_of_many_empty_items_stops_at_the_budget() {
    let input = written(&[Value::List(&[const { Value::Bytes(b"") }; 100])]);
    let mut budget = Budget {
        bytes: input.len(),
        fields: 100,
    };
    let list = only(&input, &mut budget);
    assert_eq!(list.list(&mut budget).err(), Some(Refusal::OverBudget));
}

#[test]
fn every_refusal_has_its_own_words() {
    let all = [
        Refusal::WrongLabel,
        Refusal::OverBudget,
        Refusal::PastEnd,
        Refusal::WrongWidth,
        Refusal::MissingField,
        Refusal::NotUtf8,
        Refusal::UnknownValue,
        Refusal::LeftOver,
    ];
    let words: std::collections::BTreeSet<_> = all.iter().map(ToString::to_string).collect();
    assert_eq!(words.len(), all.len());
    assert!(!words.contains(""));
}

// Properties, over an object with every kind of field.

#[derive(Clone, Debug, PartialEq, Eq)]
struct Object {
    bytes: Vec<u8>,
    id: [u8; 16],
    short: u32,
    long: u64,
    text: String,
    optional: Option<Vec<u8>>,
    list: Vec<(String, u32)>,
}

fn write_object(object: &Object) -> Vec<u8> {
    let pairs: Vec<_> = object
        .list
        .iter()
        .map(|(name, number)| [Value::Text(name), Value::U32(*number)])
        .collect();
    let items: Vec<_> = pairs.iter().map(|pair| Value::Structure(pair)).collect();
    let inside = object.optional.as_deref().map(Value::Bytes);
    written(&[
        Value::Bytes(&object.bytes),
        Value::Id(&object.id),
        Value::U32(object.short),
        Value::U64(object.long),
        Value::Text(&object.text),
        Value::Optional(inside.as_ref()),
        Value::List(&items),
    ])
}

fn read_object(input: &[u8]) -> Result<Object, Refusal> {
    let budget = &mut AMPLE.clone();
    let [bytes, id, short, long, text, optional, list] = read(ENVELOPE, input, budget)?;
    Ok(Object {
        bytes: bytes.bytes().to_vec(),
        id: *id.array()?,
        short: short.u32()?,
        long: long.u64()?,
        text: text.text()?.to_owned(),
        optional: optional.optional()?.map(|field| field.bytes().to_vec()),
        list: list
            .list(budget)?
            .into_iter()
            .map(|item| {
                let [name, number] = item.structure(budget)?;
                Ok((name.text()?.to_owned(), number.u32()?))
            })
            .collect::<Result<_, _>>()?,
    })
}

fn object() -> impl Strategy<Value = Object> {
    (
        any::<Vec<u8>>(),
        any::<[u8; 16]>(),
        any::<u32>(),
        any::<u64>(),
        any::<String>(),
        any::<Option<Vec<u8>>>(),
        proptest::collection::vec(any::<(String, u32)>(), 0..5),
    )
        .prop_map(|(bytes, id, short, long, text, optional, list)| Object {
            bytes,
            id,
            short,
            long,
            text,
            optional,
            list,
        })
}

proptest! {
    #[test]
    fn what_is_written_is_read_back(object in object()) {
        prop_assert_eq!(read_object(&write_object(&object)), Ok(object));
    }

    #[test]
    fn arbitrary_bytes_never_panic(rest in any::<Vec<u8>>()) {
        prop_assert!(read_object(&rest).is_err());
        prop_assert!(read_object(&labelled(&rest)).is_err());
    }

    /// Mostly zeros, so that many of these are a list or a structure.
    #[test]
    fn a_piece_that_is_accepted_is_written_again_as_the_same_bytes(
        rest in proptest::collection::vec(prop_oneof![9 => Just(0), 1 => 0..4_u8], 0..40),
    ) {
        let again = |value: &Value<'_>| {
            let mut out = Vec::new();
            value.write(&mut out);
            out
        };
        let field = Field(&rest);
        if let Ok(items) = field.list(&mut AMPLE.clone()) {
            let items: Vec<_> = items.into_iter().map(|item| Value::Bytes(item.bytes())).collect();
            prop_assert_eq!(&again(&Value::List(&items)), &rest);
        }
        if let Ok([a, b]) = field.structure(&mut AMPLE.clone()) {
            let fields = [Value::Bytes(a.bytes()), Value::Bytes(b.bytes())];
            prop_assert_eq!(&again(&Value::Structure(&fields)), &rest);
        }
        if let Ok(inside) = field.optional() {
            let inside = inside.map(|field| Value::Bytes(field.bytes()));
            prop_assert_eq!(&again(&Value::Optional(inside.as_ref())), &rest);
        }
    }

    /// One value has one form: a changed byte is refused, or it reads as an object with exactly these bytes.
    #[test]
    fn what_is_accepted_is_written_again_as_the_same_bytes(
        object in object(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut input = write_object(&object);
        let at = at.index(input.len());
        input[at] = byte;
        if let Ok(read) = read_object(&input) {
            prop_assert_eq!(write_object(&read), input);
        }
    }
}
