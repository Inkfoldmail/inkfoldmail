//! The request, its arguments that wait for their type, and the response (SCR-060, decision 3; RFC 8620, 3.2
//! to 3.4).

use std::collections::BTreeMap;
use std::fmt::{Debug, Display};
use std::marker::PhantomData;

use inkfold_wire::{
    AccountId, Answer, Arguments, Budget, Call, ChangesArgs, EmailId, Error, FixedBytes, Get,
    Given, MethodError, MethodErrorType, Request, Response, SetError, True, UnsignedInt, read,
};
use proptest::collection::vec;
use proptest::prelude::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::support::{AMPLE, assert_refused, read_as};

/// The example of B5.6, with an account id in the form of SCR-053.
const EXAMPLE: &str = r#"{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],
 "methodCalls":[["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q"],
   "properties":["blobId","envelope","pkesk","mailboxIds","keywords","receivedHour","sizeBucket","edgeSig"]},"c0"]]}"#;

/// The arguments of one call, as the reader of a whole request leaves them.
fn arguments(text: &str) -> Result<Arguments, Error> {
    let request = format!(r#"{{"using":[],"methodCalls":[["a",{text},"b"]]}}"#);
    let mut request = read_as::<Request>(request)?;
    Ok(request.method_calls.remove(0).1)
}

#[test]
fn the_example_of_the_spec_is_read() {
    let mut request = read_as::<Request>(EXAMPLE).ok().unwrap();
    let using = ["urn:ietf:params:jmap:core", "urn:x-inkfoldmail:crypto"];
    assert_eq!(request.using, using);
    assert_eq!(request.method_calls.len(), 1);
    let Call(name, arguments, id) = request.method_calls.remove(0);
    assert_eq!((name.as_str(), id.as_str()), ("EncryptedEmail/get", "c0"));

    let account = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    assert_eq!(arguments.text("accountId"), Some(account));
    assert_eq!(arguments.count("ids"), 1);
    assert_eq!(arguments.count("properties"), 8);
    let get: Get<Vec<EmailId>, String> = arguments.into_type().unwrap();
    assert_eq!(get.ids, [EmailId::try_from(250).unwrap()]);
    assert!(matches!(get.properties, Given::Value(names) if names.len() == 8));
}

#[test]
fn a_request_may_be_empty() {
    let empty = read_as::<Request>(r#"{"using":[],"methodCalls":[]}"#);
    let empty = empty.ok().unwrap();
    assert!(empty.using.is_empty() && empty.method_calls.is_empty());
}

#[test]
fn a_request_of_another_shape_is_refused() {
    assert_refused::<Request>(&[
        r#"{"using":[],"methodCalls":[],"createdIds":{}}"#,
        r#"{"using":[],"methodCalls":[],"createdIds":null}"#,
        r#"{"using":[],"methodCalls":[],"more":1}"#,
        r#"{"using":[],"method_calls":[]}"#,
        r#"{"methodCalls":[]}"#,
        r#"{"using":[]}"#,
        r#"{"using":null,"methodCalls":[]}"#,
        r#"{"using":[],"methodCalls":null}"#,
        r#"{"using":{},"methodCalls":[]}"#,
        r#"{"using":[1],"methodCalls":[]}"#,
        r#"{"using":[],"methodCalls":{}}"#,
        "[[],[]]",
        "[]",
        "null",
        r#""a""#,
    ]);
}

#[test]
fn a_call_is_an_array_of_a_name_an_object_and_an_id() {
    let request = |call: &str| format!(r#"{{"using":[],"methodCalls":[{call}]}}"#);
    assert!(read_as::<Request>(request(r#"["a",{},"b"]"#)).is_ok());
    for call in [
        "[]",
        r#"["a",{}]"#,
        r#"["a",{},"b","c"]"#,
        r#"["a",{},"b",null]"#,
        r#"{"name":"a","arguments":{},"id":"b"}"#,
        r#"{"0":"a","1":{},"2":"b"}"#,
        r#"["a",null,"b"]"#,
        r#"["a",[],"b"]"#,
        r#"["a",[["x",1]],"b"]"#,
        r#"["a","{}","b"]"#,
        r#"["a",1,"b"]"#,
        r#"["a",{},1]"#,
        r#"["a",{},null]"#,
        r#"[1,{},"b"]"#,
        r#"[null,{},"b"]"#,
        "null",
        r#""a""#,
    ] {
        assert_refused::<Request>(&[&request(call)]);
    }
}

#[test]
fn a_key_given_twice_in_the_arguments_is_refused_before_their_type_is_known() {
    for text in [
        r#"{"a":1,"a":1}"#,
        r#"{"a":1,"\u0061":1}"#,
        r#"{"a":{"m1":true,"m1":null}}"#,
        r#"{"a":[{"b":[{"m1":true,"\u006d1":true}]}]}"#,
    ] {
        assert_eq!(arguments(text).err(), Some(Error::DuplicateKey), "{text}");
    }
}

#[test]
fn a_member_is_looked_at_before_the_type_is_known() {
    let text = r#"{"s":"x","n":null,"i":7,"b":true,"l":[1,1,[2,3]],"o":{"a":{"b":1},"c":2},"e":[],"z":""}"#;
    let arguments = arguments(text).ok().unwrap();
    assert_eq!(arguments.text("s"), Some("x"));
    assert_eq!(arguments.text("z"), Some(""));
    for name in ["n", "i", "b", "l", "o", "e", "missing"] {
        assert_eq!(arguments.text(name), None, "{name}");
    }
    assert_eq!(arguments.count("l"), 3);
    assert_eq!(arguments.count("o"), 2);
    for name in ["s", "n", "i", "b", "e", "z", "missing"] {
        assert_eq!(arguments.count(name), 0, "{name}");
    }
}

/// Every shape a wire type is made of.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "camelCase")]
struct Shapes {
    small: u32,
    signed: i32,
    unsigned: Option<UnsignedInt>,
    inner: Option<Box<Shapes>>,
    list: Vec<Shapes>,
    by_id: BTreeMap<EmailId, Option<True>>,
    by_number: BTreeMap<u8, u8>,
    pair: Option<(u8, String)>,
    choice: Option<Choice>,
    error: Option<SetError>,
    given: Given<Vec<EmailId>>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
enum Choice {
    Unit,
    New(u8),
    Pair(u8, u8),
    Struct { x: u8 },
}

#[test]
fn a_type_is_read_through_the_request_as_it_is_read_alone() {
    let accepted = [
        "{}",
        r#"{"small":4294967295,"signed":-1,"unsigned":9007199254740991}"#,
        r#"{"inner":{"small":1},"list":[{},{"list":[{}]}]}"#,
        r#"{"inner":null,"unsigned":null}"#,
        r#"{"byId":{"e10":true,"eV":null}}"#,
        r#"{"byNumber":{"7":1,"10":2}}"#,
        r#"{"pair":[1,"a"]}"#,
        r#"{"choice":"Unit"}"#,
        r#"{"choice":{"Unit":null}}"#,
        r#"{"choice":{"New":1}}"#,
        r#"{"choice":{"Pair":[1,2]}}"#,
        r#"{"choice":{"Struct":{"x":1}}}"#,
        r#"{"error":{"type":"invalidProperties","properties":["\u0061\ud83d\ude00"]}}"#,
        r#"{"given":null}"#,
        r#"{"given":["e1"]}"#,
    ];
    let refused = [
        r#"{"small":1.0}"#,
        r#"{"small":1e0}"#,
        r#"{"small":-0}"#,
        r#"{"signed":-0}"#,
        r#"{"small":4294967296}"#,
        r#"{"small":null}"#,
        r#"{"unsigned":9007199254740992}"#,
        r#"{"unsigned":18446744073709551616}"#,
        r#"{"unsigned":-0}"#,
        r#"{"unsigned":1.0}"#,
        r#"{"more":1}"#,
        r#"{"inner":[1]}"#,
        r#"{"inner":[]}"#,
        r#"{"list":[[1]]}"#,
        r#"{"list":{}}"#,
        r#"{"list":[{"inner":{"more":1}}]}"#,
        r#"{"byId":{"e01":true}}"#,
        r#"{"byId":{"m1":true}}"#,
        r#"{"byId":{"e1":false}}"#,
        r#"{"byId":[["e1",true]]}"#,
        r#"{"byNumber":{"07":1}}"#,
        r#"{"byNumber":{"-0":1}}"#,
        r#"{"byNumber":{" 7":1}}"#,
        r#"{"byNumber":{"256":1}}"#,
        r#"{"byNumber":{"":1}}"#,
        r#"{"pair":[1]}"#,
        r#"{"pair":[1,"a",2]}"#,
        r#"{"choice":"New"}"#,
        r#"{"choice":{"Unit":1}}"#,
        r#"{"choice":{"New":1,"Unit":null}}"#,
        r#"{"choice":{}}"#,
        r#"{"choice":{"Pair":[1,2,3]}}"#,
        r#"{"choice":{"Struct":[1]}}"#,
        r#"{"choice":{"Struct":{"x":1,"y":1}}}"#,
        r#"{"error":["forbidden",null,null]}"#,
        r#"{"given":["e0"]}"#,
    ];
    let both = |text: &str| {
        let alone = read_as::<Shapes>(text);
        let through = arguments(text).and_then(Arguments::into_type::<Shapes>);
        assert_eq!(alone, through, "{text}");
        alone
    };
    for text in accepted {
        assert!(both(text).is_ok(), "{text}");
    }
    for text in refused {
        assert_eq!(both(text), Err(Error::WrongShape), "{text}");
    }
    // An array for the struct at the top: alone it is the type that refuses it, and in a call the call.
    for text in ["[]", "[1]", "null"] {
        assert_eq!(both(text), Err(Error::WrongShape), "{text}");
    }
}

/// `{}` around it keeps the arguments an object, so that only the wrapper of SCR-048 can refuse the array.
#[test]
fn an_array_for_a_struct_is_refused_in_stored_arguments() {
    type Map = BTreeMap<String, ChangesArgs>;
    let array = r#"{"a":["00010203-0405-0607-0809-0a0b0c0d0e0f","s0",1]}"#;
    let read = arguments(array).and_then(Arguments::into_type::<Map>);
    assert_eq!(read, Err(Error::WrongShape));
}

fn state() -> FixedBytes<32> {
    FixedBytes([0; 32])
}

/// 32 zero bytes are 43 letters `A`.
const END: &str = r#"],"sessionState":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;

/// `cfg(test)` is always on here. Clippy allows `unwrap` in a helper only where it sees that.
#[cfg(test)]
fn finished(response: Response) -> String {
    String::from_utf8(response.finish(&state()).unwrap()).unwrap()
}

#[derive(Serialize)]
struct One {
    a: u8,
}

#[test]
fn a_response_without_a_call_is_whole() {
    let response = Response::default();
    assert_eq!(response.written(), 0);
    assert_eq!(finished(response), format!(r#"{{"methodResponses":[{END}"#));
}

#[test]
fn a_response_keeps_the_order_of_its_answers() {
    let one = r#"["Mailbox/get",{"a":1},"c0"]"#;
    let error = r#"["error",{"type":"unknownMethod"},"c\"1\\"]"#;
    let mut response = Response::default();
    let answer = Answer::of(&One { a: 1 }).unwrap();
    response.push("Mailbox/get", &answer, "c0").unwrap();
    assert_eq!(response.written(), one.len());
    let kind = MethodErrorType::UnknownMethod;
    let refused = Answer::of(&MethodError { kind }).unwrap();
    response.push("error", &refused, r#"c"1\"#).unwrap();
    assert_eq!(response.written(), one.len() + 1 + error.len());
    response.push("Mailbox/get", &answer, "c0").unwrap();
    let whole = format!(r#"{{"methodResponses":[{one},{error},{one}{END}"#);
    assert_eq!(finished(response), whole);
}

#[test]
fn a_response_with_one_answer() {
    let mut response = Response::default();
    let answer = Answer::of(&BTreeMap::<String, u8>::new()).unwrap();
    response.push("", &answer, "").unwrap();
    let whole = format!(r#"{{"methodResponses":[["",{{}},""]{END}"#);
    assert_eq!(finished(response), whole);
}

/// SCR-060, decision 2, counts the bytes of the answers, not the room of a vector that doubles.
#[test]
fn a_response_takes_no_more_room_than_it_has_bytes() {
    let answer = Answer::of(&BTreeMap::from([("a", "x".repeat(10_000))])).unwrap();
    assert_eq!(answer.written(), r#"{"a":""}"#.len() + 10_000);
    let mut response = Response::default();
    for _ in 0..3 {
        response.push("Mailbox/get", &answer, "c0").unwrap();
    }
    let body = response.finish(&state()).unwrap();
    assert_eq!(body.capacity(), body.len());
}

/// RFC 8620, 3.2: the second element of an answer is an object.
#[test]
fn an_answer_that_is_no_object_is_not_made() {
    assert_eq!(Answer::of(&[1]).err(), Some(Error::Unwritable));
    assert_eq!(Answer::of("a").err(), Some(Error::Unwritable));
    assert_eq!(Answer::of(&None::<u8>).err(), Some(Error::Unwritable));
    let no_key = BTreeMap::from([((1, 2), 3)]);
    assert_eq!(Answer::of(&no_key).err(), Some(Error::Unwritable));
}

/// The budget pays for the whole request once. The arguments take none, so nothing is charged later.
#[test]
fn inv_5_a_type_made_from_arguments_costs_nothing_more() {
    // Members and elements: 2 of the request, 2 names, 1 call with 3 parts, 3 arguments, 1 id, 8 properties.
    let exact = Budget {
        bytes: EXAMPLE.len(),
        items: 20,
        depth: 5,
    };
    let mut budget = exact;
    let mut request = read::<Request>(EXAMPLE.as_bytes(), &mut budget)
        .ok()
        .unwrap();
    assert_eq!((budget.bytes, budget.items), (0, 0));
    let arguments = request.method_calls.remove(0).1;
    let get = arguments.into_type::<Get<Vec<EmailId>, String>>();
    assert!(get.is_ok());

    for (short, error) in [
        (
            Budget {
                bytes: exact.bytes - 1,
                ..exact
            },
            Error::BytesSpent,
        ),
        (Budget { items: 19, ..exact }, Error::ItemsSpent),
        (Budget { depth: 4, ..exact }, Error::DepthSpent),
    ] {
        let refused = read::<Request>(EXAMPLE.as_bytes(), &mut short.clone());
        assert_eq!(refused.err(), Some(error));
    }
}

#[test]
fn inv_7_no_error_shows_the_input() {
    fn shown<T>(result: Result<T, Error>) -> String {
        fn text(error: impl Debug + Display) -> String {
            format!("{error} {error:?}")
        }
        text(result.err().unwrap())
    }
    let mut texts = vec![
        shown(read_as::<Request>(
            r#"{"using":[],"methodCalls":[["MARKER",{},"MARKER",1]]}"#,
        )),
        shown(read_as::<Request>(r#"{"using":[],"MARKER":[]}"#)),
        shown(arguments(r#"{"MARKER":1,"MARKER":1}"#)),
    ];
    for text in [
        r#"{"MARKER":1}"#,
        r#"{"small":"MARKER"}"#,
        r#"{"choice":"MARKER"}"#,
        r#"{"byId":{"MARKER":true}}"#,
        r#"{"error":{"type":"MARKER"}}"#,
        r#"{"given":["MARKER"]}"#,
    ] {
        let stored = arguments(text).ok().unwrap();
        texts.push(shown(stored.into_type::<Shapes>()));
    }
    for text in texts {
        assert!(!text.contains("MARKER"), "{text}");
    }
}

/// Of the two constants the one in the `impl` for the type wins, where its bound holds.
#[test]
fn inv_7_what_holds_the_input_has_no_debug_text() {
    struct Shown<T>(PhantomData<T>);
    impl<T: Debug> Shown<T> {
        const DEBUG: bool = true;
    }
    trait Otherwise {
        const DEBUG: bool = false;
    }
    impl<T> Otherwise for Shown<T> {}

    let shown = [
        Shown::<AccountId>::DEBUG,
        Shown::<Arguments>::DEBUG,
        Shown::<Call>::DEBUG,
        Shown::<Request>::DEBUG,
    ];
    assert_eq!(shown, [true, false, false, false]);
}

/// An answer read back by the reader itself.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReadBack {
    method_responses: Vec<(String, SetError, String)>,
    session_state: FixedBytes<32>,
}

fn into_types(arguments: impl Fn() -> Option<Arguments>) {
    fn one<T: DeserializeOwned>(arguments: Option<Arguments>) {
        let _ignored = arguments.map(Arguments::into_type::<T>);
    }
    one::<Shapes>(arguments());
    one::<ChangesArgs>(arguments());
    one::<Get<Option<Vec<EmailId>>, String>>(arguments());
}

proptest! {
    #[test]
    fn inv_5_arbitrary_bytes_never_panic(bytes in vec(any::<u8>(), 0..200)) {
        let _ignored = read_as::<Request>(&bytes).is_ok();
    }

    #[test]
    fn inv_5_arbitrary_arguments_never_panic(
        text in r#"\{("(small|byId|given|ids|error|type)":([\[\]{}:,0-9e.-]|"e1"|null|true){0,8},?){0,4}\}"#,
    ) {
        into_types(|| arguments(&text).ok());
    }

    #[test]
    fn a_response_written_and_read_again_is_the_same(
        calls in vec((any::<String>(), vec(any::<String>(), 0..3), any::<String>()), 0..5),
        state in any::<[u8; 32]>(),
    ) {
        let calls: Vec<_> = calls
            .into_iter()
            .map(|(name, properties, id)| (name, SetError::InvalidProperties { properties }, id))
            .collect();
        let session_state = FixedBytes(state);
        let mut response = Response::default();
        for (name, error, id) in &calls {
            response.push(name, &Answer::of(error).unwrap(), id).unwrap();
        }
        let bytes = response.finish(&session_state).unwrap();
        let back = read::<ReadBack>(&bytes, &mut AMPLE.clone());
        prop_assert_eq!(back, Ok(ReadBack { method_responses: calls, session_state }));
    }
}
