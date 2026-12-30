use std::cell::Cell;
use std::collections::BTreeMap;
use std::future::ready;
use std::pin::pin;

use inkfold_wire::{Budget, MailboxCreate, MailboxSet, read};

use super::*;
use crate::memory::{MemoryKey, MemoryStore};
use crate::testing::{
    BASE, DeviceClock, NOW, Next, OddKey, TOKEN, Vault, challenge, date_of, poll, published_key,
    response, run,
};
use crate::{Name, NoSignature, Request as Sending, Response};

const ACCOUNT: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const STATE: &str = "_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI";

const SCR_060: &str = include_str!("../../../../scr/060-http-binding.md");
const SCR_061: &str = include_str!("../../../../scr/061-jmap-methods.md");

fn budget() -> Budget {
    Budget {
        bytes: 65_536,
        items: 4096,
        depth: 16,
    }
}

fn parsed<T: DeserializeOwned>(json: &str) -> T {
    read(json.as_bytes(), &mut budget()).unwrap()
}

/// The JSON blocks of a text, each on one line.
pub(crate) fn blocks(text: &str) -> Vec<String> {
    let mut parts = text.split("\n```json\n");
    parts.next();
    parts
        .map(|part| {
            let (block, _) = part.split_once("```").unwrap();
            block.lines().map(str::trim).collect()
        })
        .collect()
}

/// The marks of a store.
fn open_marks(store: &MemoryStore) -> Vec<(Mark, Vec<Reread>)> {
    run(under_way(store)).unwrap()
}

/// A store that cannot be written.
struct Broken;

impl Store for Broken {
    type Hold<'a> = BrokenHold;

    fn read(&self) -> impl Future<Output = Result<Option<Zeroizing<Vec<u8>>>, StoreFailed>> {
        ready(Ok(None))
    }

    fn hold(&self) -> impl Future<Output = Result<BrokenHold, StoreFailed>> {
        ready(Ok(BrokenHold))
    }
}

struct BrokenHold;

impl Hold for BrokenHold {
    fn replace(&mut self, _: &[u8]) -> impl Future<Output = Result<(), StoreFailed>> {
        ready(Err(StoreFailed))
    }
}

fn account() -> AccountId {
    parsed(&format!("\"{ACCOUNT}\""))
}

fn answer(responses: &str) -> Vec<u8> {
    format!(r#"{{"methodResponses":[{responses}],"sessionState":"{STATE}"}}"#).into_bytes()
}

fn mailbox_set(state: &str) -> IfInState<MailboxSet> {
    let create: MailboxCreate = parsed(r#"{"role":"sent","encName":"BwgJ","sort":2}"#);
    IfInState {
        set: MailboxSet {
            account_id: account(),
            if_in_state: Given::Absent,
            create: Some(BTreeMap::from([(parsed("\"k1\""), create)])),
            update: None,
            destroy: None,
        },
        state: parsed(&format!("\"{state}\"")),
    }
}

fn get_mailboxes() -> Fetch<Option<Vec<MailboxId>>, MailboxProperty> {
    Fetch {
        account_id: account(),
        ids: None,
        properties: vec![MailboxProperty::Role],
    }
}

fn exchange<T: Transport>(transport: T) -> Exchange<T, MemoryKey, DeviceClock> {
    let clock = DeviceClock::at(NOW);
    Exchange::new(BASE.into(), transport, published_key(), clock)
}

fn vault() -> Vault {
    Vault::new(DeviceClock::at(NOW), published_key().public())
}

/// The arguments of the one call that `method` writes.
fn written<M: ApiMethod>(method: M) -> String {
    let mut request = ApiRequest::default();
    request.add(method).unwrap();
    String::from_utf8(request.calls[0].arguments.to_vec()).unwrap()
}

/// Reads the arguments of an example as the wire's type, writes them by `make`, and compares.
fn same<G: DeserializeOwned, M: ApiMethod>(example: &str, make: impl FnOnce(G) -> M) {
    let inkfold_wire::Call(_, arguments, id) = parsed(example);
    let start = example.find(',').unwrap() + 1;
    let end = example.len() - id.len() - 4;
    let mut expected = example[start..end].to_owned();
    // `properties` is always sent, also where the example leaves it out.
    let written = written(make(arguments.into_type().unwrap()));
    if written.ends_with(r#","properties":[]}"#) && !expected.contains("properties") {
        expected.insert_str(expected.len() - 1, r#","properties":[]"#);
    }
    assert_eq!(written, expected);
}

fn fetch<L, P>(get: Get<L, P>) -> Fetch<L, P> {
    let properties = match get.properties {
        Given::Value(properties) => properties,
        _ => Vec::new(),
    };
    Fetch {
        account_id: get.account_id,
        ids: get.ids,
        properties,
    }
}

fn guarded_mailbox(set: MailboxSet) -> IfInState<MailboxSet> {
    let Given::Value(state) = set.if_in_state else {
        panic!("the example has a state");
    };
    IfInState { set, state }
}

/// Takes the answer of an example through a request that has its method.
fn taken<M: ApiMethod>(method: M, example: &str) {
    let mut request = ApiRequest::default();
    let call = request.add(method).unwrap();
    let start = example.rfind(",\"c").unwrap();
    let body = answer(&format!("{},\"c0\"]", &example[..start]));
    let mut answers = request.read_answer(&body).unwrap();
    assert!(answers.take(&call).unwrap().is_ok(), "{example}");
}

/// Every example of SCR-061 that is a call or its answer, in order: of one name the first is the call.
/// One arm for each method.
#[allow(clippy::too_many_lines)]
#[test]
fn each_example_of_061_is_written_and_read() {
    let examples = blocks(SCR_061);
    let mut calls: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for example in examples.iter().filter(|block| block.starts_with("[\"")) {
        let name = example[2..].split('"').next().unwrap();
        calls.entry(name.to_owned()).or_default().push(example);
    }
    let mut seen = 0;
    for (name, list) in &calls {
        // The text has the call of `EncryptedEmail/get` as a whole request, tested below.
        for (index, example) in list.iter().enumerate() {
            let is_call = index % 2 == 0 && name != "EncryptedEmail/get";
            macro_rules! both {
                ($wire:ty, $make:expr) => {
                    if is_call {
                        same::<$wire, _>(example, $make);
                    } else {
                        // The call before it, or any call of the method.
                        let source = list[index.saturating_sub(1)];
                        let inkfold_wire::Call(_, arguments, _) = parsed(source);
                        let make = $make;
                        taken(make(arguments.into_type::<$wire>().unwrap()), example);
                    }
                };
            }
            match name.as_str() {
                "Mailbox/get" => {
                    both!(MailboxGet, fetch);
                }
                "Mailbox/changes" => {
                    both!(ChangesArgs, MailboxChanges);
                }
                "Mailbox/set" => {
                    both!(MailboxSet, guarded_mailbox);
                }
                "EncryptedEmail/get" => taken(
                    Fetch {
                        account_id: account(),
                        ids: vec![],
                        properties: Vec::<EmailProperty>::new(),
                    },
                    example,
                ),
                "EncryptedEmail/query" => {
                    both!(EmailQuery, std::convert::identity);
                }
                "EncryptedEmail/changes" => {
                    both!(ChangesArgs, EmailChanges);
                }
                "EncryptedEmail/set" => {
                    // The example has no `ifInState`, which this client always sends.
                    let call = |set: EmailSet| IfInState {
                        set,
                        state: parsed("\"s4K2\""),
                    };
                    if is_call {
                        let inkfold_wire::Call(_, arguments, _) = parsed(example);
                        let sent = written(call(arguments.into_type().unwrap()));
                        let start = example.find(r#","update""#).unwrap();
                        let end = example.len() - r#","c0"]"#.len();
                        assert!(sent.contains(r#""ifInState":"s4K2""#));
                        assert!(sent.ends_with(&example[start..end]));
                    } else {
                        let inkfold_wire::Call(_, arguments, _) = parsed(list[0]);
                        taken(call(arguments.into_type().unwrap()), example);
                    }
                }
                "Thread/get" => {
                    if is_call {
                        same::<ThreadGet, _>(example, |mut get| {
                            get.properties = Given::Value(vec![]);
                            fetch(get)
                        });
                    } else {
                        let inkfold_wire::Call(_, arguments, _) = parsed(list[0]);
                        taken(fetch(arguments.into_type::<ThreadGet>().unwrap()), example);
                    }
                }
                "EmailSubmission/get" => {
                    both!(SubmissionGet, fetch);
                }
                "EmailSubmission/set" => {
                    both!(SubmissionSet, std::convert::identity);
                }
                "Key/get" => {
                    both!(KeyGet, fetch);
                }
                "Key/set" => {
                    both!(KeySet, std::convert::identity);
                }
                "Device/get" => {
                    both!(DeviceGet, fetch);
                }
                "Device/set" => {
                    both!(DeviceSet, std::convert::identity);
                }
                "Device/revoke" => {
                    both!(DeviceRevoke, std::convert::identity);
                }
                "Device/renewCert" => {
                    both!(DeviceRenewCert, std::convert::identity);
                }
                "PushSubscription/get" => {
                    both!(PushGet, fetch);
                }
                "PushSubscription/set" => {
                    both!(PushSet, std::convert::identity);
                }
                "Quota/get" => {
                    both!(QuotaGet, fetch);
                }
                "Alias/get" => {
                    both!(AliasGet, fetch);
                }
                "Alias/set" => {
                    both!(AliasSet, std::convert::identity);
                }
                "KeyLookup/query" => {
                    both!(KeyLookupQuery, std::convert::identity);
                }
                // No type: it answers `unknownMethod`.
                "EncryptedEmail/import" | "error" => continue,
                other => panic!("an example of {other} has no test"),
            }
            seen += 1;
        }
    }
    assert_eq!(seen, 45);
}

#[test]
fn the_whole_request_of_061_is_written_byte_for_byte() {
    let examples = blocks(SCR_061);
    let example = examples
        .iter()
        .find(|block| block.starts_with(r#"{"using""#))
        .unwrap();
    let whole: inkfold_wire::Request = parsed(example);
    let inkfold_wire::Call(_, arguments, _) = whole.method_calls.into_iter().next().unwrap();
    let get: EmailGet = arguments.into_type().unwrap();
    let mut request = ApiRequest::default();
    request.add(fetch(get)).unwrap();
    assert_eq!(
        String::from_utf8(request.body().to_vec()).unwrap(),
        *example
    );
}

#[test]
fn an_error_of_a_call_of_060_is_read_and_an_unknown_one_is_server_fail() {
    let mut request = ApiRequest::default();
    let call = request.add(get_mailboxes()).unwrap();
    let example = blocks(SCR_060)
        .into_iter()
        .find(|block| block.starts_with(r#"{"methodResponses""#))
        .unwrap();
    let mut answers = request.read_answer(example.as_bytes()).unwrap();
    let got = answers.take(&call).unwrap();
    assert_eq!(got.err(), Some(MethodErrorType::Forbidden));
    // It is there once.
    assert!(answers.take(&call).is_err());

    let body = answer(r#"["error",{"type":"accountOnFire","since":1},"c0"]"#);
    let mut answers = request.read_answer(&body).unwrap();
    let got = answers.take(&call).unwrap();
    assert_eq!(got.err(), Some(MethodErrorType::ServerFail));
}

#[test]
fn a_member_that_is_not_known_beside_the_answers_is_passed_over() {
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    let mut body = answer(r#"["error",{"type":"forbidden"},"c0"]"#);
    body.pop();
    body.extend_from_slice(br#","createdIds":{},"later":[1]}"#);
    assert!(request.read_answer(&body).is_ok());
}

#[test]
fn an_unknown_set_error_is_server_fail_and_the_known_ones_are_read() {
    let mut request = ApiRequest::default();
    let call = request.add(mailbox_set("s2")).unwrap();
    let body = answer(
        r#"["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s2","newState":"s2","created":{},
        "notCreated":{"k1":{"type":"tooLarge","limit":5}},"updated":{},"notUpdated":{"m1":{"type":"invalidProperties","properties":["sort"]},
        "m2":{"type":"alreadyExists"},"m3":{"type":"mailboxHasChild"}},"destroyed":[],"notDestroyed":{}},"c0"]"#,
    );
    let mut answers = request.read_answer(&body).unwrap();
    let set = answers.take(&call).unwrap().unwrap();
    assert!(
        set.not_created
            .values()
            .all(|e| *e == EntryError::ServerFail)
    );
    let errors: Vec<_> = set.not_updated.into_values().collect();
    let properties = vec!["sort".to_owned()];
    assert_eq!(
        errors,
        [
            EntryError::Known(inkfold_wire::SetError::InvalidProperties { properties }),
            EntryError::ServerFail,
            EntryError::Known(inkfold_wire::SetError::Only(
                inkfold_wire::SetErrorName::MailboxHasChild
            )),
        ]
    );
}

/// What belongs to another name may have any form under an unknown one.
#[test]
fn an_unknown_set_error_with_members_of_another_form_is_server_fail() {
    for text in [
        r#"{"type":"later","properties":{"a":1}}"#,
        r#"{"type":"later","existingId":7}"#,
        r#"{"type":"invalidProperties","properties":"sort"}"#,
    ] {
        assert_eq!(parsed::<EntryError>(text), EntryError::ServerFail, "{text}");
    }
}

#[test]
fn a_set_has_at_most_256_entries_in_all() {
    let with = |destroyed: usize| {
        // One create, and the rest destroyed.
        let mut set = mailbox_set("s2");
        set.set.destroy = Some(vec![parsed("\"m1\""); destroyed]);
        ApiRequest::default().add(set).map(drop)
    };
    assert_eq!(with(255), Ok(()));
    assert_eq!(with(256), Err(Unfit::TooManyEntries));
}

/// The fuzz target `client_answer` builds its request from these.
#[test]
fn the_arguments_of_the_fuzz_target_are_read() {
    let account = format!(r#"{{"accountId":"{ACCOUNT}"}}"#);
    parsed::<EmailSet>(&account);
    parsed::<ChangesArgs>(&format!(r#"{{"accountId":"{ACCOUNT}","sinceState":"s0"}}"#));
}

/// The objects inside are strict: a member that was not asked for is a fault.
#[test]
fn an_unknown_member_of_an_object_is_a_fault() {
    let mut request = ApiRequest::default();
    let call = request.add(get_mailboxes()).unwrap();
    let body = answer(
        r#"["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s2","list":[{"id":"m1","colour":1}],"notFound":[]},"c0"]"#,
    );
    let mut answers = request.read_answer(&body).unwrap();
    assert!(answers.take(&call).is_err());
}

#[test]
fn a_call_id_that_is_missing_doubled_or_not_asked_for_is_a_fault() {
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    request.add(get_mailboxes()).unwrap();
    let ok = |id: &str| format!(r#"["error",{{"type":"forbidden"}},"{id}"]"#);
    let both = |a: &str, b: &str| answer(&format!("{},{}", ok(a), ok(b)));
    assert!(request.read_answer(&both("c1", "c0")).is_ok());
    for body in [
        answer(&ok("c0")),
        both("c0", "c0"),
        both("c0", "c2"),
        answer(&format!("{},{},{}", ok("c0"), ok("c1"), ok("c2"))),
        // An answer of another method under our id.
        answer(&format!(r#"["Thread/get",{{}},"c0"],{}"#, ok("c1"))),
        b"{}".to_vec(),
    ] {
        assert!(request.read_answer(&body).is_err());
    }
}

#[test]
fn the_limits_of_a_request() {
    let ids = |count: usize| Fetch {
        account_id: account(),
        ids: vec![parsed::<EmailId>("\"e7Q\""); count],
        properties: Vec::<EmailProperty>::new(),
    };
    let mut request = ApiRequest::default();
    request.add(ids(256)).unwrap();
    assert_eq!(request.add(ids(257)).err(), Some(Unfit::TooManyEntries));
    assert_eq!(request.calls.len(), 1);

    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    assert_eq!(
        request.add(mailbox_set("s3")).err(),
        Some(Unfit::SecondGuarded)
    );
    assert_eq!(request.writes(), [Reread::Mailbox]);
}

/// 1,048,576 bytes go, one more does not.
#[test]
fn a_request_has_at_most_1_048_576_bytes() {
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let before = request.body().len();
    request.add(get_mailboxes()).unwrap();
    let added = request.body().len() - before;
    // Only a test can stretch the arguments of a call so far.
    let room = MAX_REQUEST - request.body().len() + request.calls[0].arguments.len();
    for (more, fits) in [(0, true), (1, false)] {
        request.calls.truncate(1);
        request.calls[0].arguments = Zeroizing::new(vec![b' '; room + more]);
        assert_eq!(request.body().len(), MAX_REQUEST - added + more);
        let got = request.add(get_mailboxes()).map(drop);
        assert_eq!(got, if fits { Ok(()) } else { Err(Unfit::TooLarge) });
        assert_eq!(request.calls.len(), if fits { 2 } else { 1 });
    }
}

/// The vault of the other tests checks the proof, with its cache of proofs, and this reads the body as strictly as the
/// server does. It holds mailboxes.
struct Strict {
    vault: Vault,
    state: Cell<u32>,
    mailboxes: Cell<u32>,
    /// The answer to the next request is lost, after the work.
    lose: Cell<bool>,
}

impl Transport for &Strict {
    async fn send(&self, request: Sending<'_>) -> Result<Response, crate::NoAnswer> {
        let body = request.body.unwrap().to_vec();
        let mut answered = (&self.vault).send(request).await?;
        if answered.status != 200 {
            return Ok(answered);
        }
        let Ok(whole) = read::<inkfold_wire::Request>(&body, &mut budget()) else {
            return Ok(refused());
        };
        let mut responses = Vec::new();
        for inkfold_wire::Call(name, arguments, id) in whole.method_calls {
            assert_eq!(name, "Mailbox/set");
            let Ok(set) = arguments.into_type::<MailboxSet>() else {
                return Ok(refused());
            };
            let now = self.state.get();
            if set.if_in_state != Given::Value(parsed(&format!("\"s{now}\""))) {
                responses.push(format!(r#"["error",{{"type":"stateMismatch"}},"{id}"]"#));
                continue;
            }
            let made = u32::try_from(set.create.unwrap_or_default().len()).unwrap();
            self.mailboxes.set(self.mailboxes.get() + made);
            self.state.set(now + 1);
            responses.push(format!(
                r#"["Mailbox/set",{{"accountId":"{ACCOUNT}","oldState":"s{now}","newState":"s{}","created":{{}},"notCreated":{{}},"updated":{{}},"notUpdated":{{}},"destroyed":[],"notDestroyed":{{}}}},"{id}"]"#,
                now + 1
            ));
        }
        if self.lose.take() {
            return Err(crate::NoAnswer);
        }
        answered.body = Zeroizing::new(answer(&responses.join(",")));
        Ok(answered)
    }
}

/// As the server answers a body that it does not take.
fn refused() -> Response {
    let body = br#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400}"#;
    response(400, vec![], body)
}

/// UI 15: the fake refuses what the server would.
#[test]
fn the_strict_fake_refuses_an_unknown_member() {
    let strict = Strict {
        vault: vault(),
        state: Cell::new(2),
        mailboxes: Cell::new(0),
        lose: Cell::new(false),
    };
    let marks = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    request.calls[0].arguments = Zeroizing::new(br#"{"colour":1}"#.to_vec());
    let sent = run(send(&exchange(&strict), &marks, TOKEN, &request, None));
    let Ok(Sent::Refused(refusal)) = sent else {
        panic!("refused");
    };
    assert_eq!(refusal.status, 400);
    assert_eq!(strict.mailboxes.get(), 0);
}

#[test]
fn after_a_lost_mailbox_set_that_had_run_there_is_one_mailbox() {
    let strict = Strict {
        vault: vault(),
        state: Cell::new(2),
        mailboxes: Cell::new(0),
        lose: Cell::new(true),
    };
    let exchange = exchange(&strict);
    let marks = MemoryStore::default();
    let mut request = ApiRequest::default();
    let call = request.add(mailbox_set("s2")).unwrap();

    let Ok(Sent::NotKnown(lost)) = run(send(&exchange, &marks, TOKEN, &request, None)) else {
        panic!("the answer was lost");
    };
    assert_eq!(lost.reread, [Reread::Mailbox]);
    // The first went without a nonce (R9). Nothing else is repeated by itself.
    assert_eq!(strict.vault.seen.borrow().len(), 2);
    assert_eq!(open_marks(&marks).len(), 1);

    let sent = run(send(&exchange, &marks, TOKEN, &request, Some(&lost)));
    let Ok(Sent::Answered(mut answers)) = sent else {
        panic!("the repeat is answered");
    };
    let got = answers.take(&call).unwrap();
    assert_eq!(got.err(), Some(MethodErrorType::StateMismatch));
    assert_eq!(strict.mailboxes.get(), 1);
    assert_eq!(open_marks(&marks).len(), 0);
}

#[test]
fn a_lost_answer_to_each_method_that_writes() {
    let email_set: EmailSet = parsed(&format!(r#"{{"accountId":"{ACCOUNT}","destroy":["e8"]}}"#));
    let cases: [(Add, Reread); 9] = [
        (&|r| drop(r.add(mailbox_set("s2"))), Reread::Mailbox),
        (
            &|r| {
                let set = email_set.clone();
                let state = parsed("\"s4\"");
                drop(r.add(IfInState { set, state }));
            },
            Reread::EncryptedEmail,
        ),
        (
            &|r| drop(r.add(example::<SubmissionSet>("EmailSubmission/set"))),
            Reread::Submission,
        ),
        (&|r| drop(r.add(example::<KeySet>("Key/set"))), Reread::Key),
        (
            &|r| drop(r.add(example::<DeviceSet>("Device/set"))),
            Reread::Device,
        ),
        (
            &|r| drop(r.add(example::<DeviceRevoke>("Device/revoke"))),
            Reread::Device,
        ),
        (
            &|r| drop(r.add(example::<DeviceRenewCert>("Device/renewCert"))),
            Reread::Device,
        ),
        (
            &|r| drop(r.add(example::<AliasSet>("Alias/set"))),
            Reread::Alias,
        ),
        (
            &|r| drop(r.add(example::<PushSet>("PushSubscription/set"))),
            Reread::Push,
        ),
    ];
    for (add, reread) in cases {
        for lost_answer in [true, false] {
            let vault = vault();
            vault.plans([if lost_answer {
                Next::NoAnswer
            } else {
                Next::Give(response(500, vec![], b""))
            }]);
            let marks = MemoryStore::default();
            let mut request = ApiRequest::default();
            add(&mut request);
            let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
            let Ok(Sent::NotKnown(lost)) = sent else {
                panic!("{reread:?}");
            };
            assert_eq!(lost.reread, [reread]);
            assert_eq!(vault.seen.borrow().len(), 1);
            assert_eq!(open_marks(&marks), [(Mark(0), vec![reread])]);
        }
    }
}

/// Adds a call to a request.
type Add<'a> = &'a dyn Fn(&mut ApiRequest);

/// The arguments of the first example of a method.
fn example<T: DeserializeOwned>(name: &str) -> T {
    let start = format!("[\"{name}\",");
    let block = blocks(SCR_061)
        .into_iter()
        .find(|block| block.starts_with(&start))
        .unwrap();
    let inkfold_wire::Call(_, arguments, _) = parsed(&block);
    arguments.into_type().unwrap()
}

#[test]
fn a_call_that_only_reads_leaves_no_mark() {
    let vault = vault();
    vault.plans([Next::NoAnswer]);
    let marks = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
    let Ok(Sent::NotKnown(lost)) = sent else {
        panic!("no answer");
    };
    assert!(lost.reread.is_empty() && lost.mark.is_none());
    assert!(open_marks(&marks).is_empty() && run(marks.read()).unwrap().is_none());
    let seen = vault.seen.borrow();
    assert_eq!(seen[0].url, format!("{BASE}/jmap"));
    assert_eq!(seen[0].field("Content-Type"), Some("application/json"));
}

#[test]
fn a_refusal_settles_a_first_try_and_not_a_repeat() {
    let unknown = br#"{"type":"urn:ietf:params:jmap:error:onFire","status":418,"why":"x"}"#;
    let refuse = || Next::Give(response(418, vec![], unknown));
    let proof = || Next::Give(response(401, vec![challenge("invalid_dpop_proof")], b""));
    let token = || Next::Give(response(401, vec![challenge("invalid_token")], b""));
    let vault = vault();
    let exchange = exchange(&vault);
    let marks = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let send = |repeat| run(send(&exchange, &marks, TOKEN, &request, repeat));

    vault.plans([refuse()]);
    let Ok(Sent::Refused(refusal)) = send(None) else {
        panic!("refused");
    };
    let server_fail = inkfold_wire::ProblemKind::Only(inkfold_wire::ProblemName::ServerFail);
    assert_eq!(refusal.status, 418);
    assert_eq!(refusal.name, Name::Problem(server_fail));
    assert_eq!(open_marks(&marks).len(), 0);

    vault.plans([token()]);
    assert!(matches!(send(None), Ok(Sent::InvalidToken { .. })));
    assert_eq!(open_marks(&marks).len(), 0);

    vault.plans([Next::NoAnswer]);
    let Ok(Sent::NotKnown(lost)) = send(None) else {
        panic!("no answer");
    };
    for next in [refuse(), token()] {
        vault.plans([next]);
        assert!(send(Some(&lost)).is_ok());
        assert_eq!(open_marks(&marks).len(), 1);
    }
    // R13: a refused proof does not show that the first try did nothing.
    let before = vault.seen.borrow().len();
    vault.plans([proof()]);
    assert!(matches!(send(Some(&lost)), Ok(Sent::NotKnown(_))));
    assert_eq!(vault.seen.borrow().len(), before + 1);
    assert_eq!(open_marks(&marks).len(), 1);
}

#[test]
fn nothing_leaves_without_its_mark() {
    let vault = vault();
    let marks = Broken;
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
    assert_eq!(sent.err(), Some(NotBegun::Store(StoreFailed)));
    assert!(vault.seen.borrow().is_empty());
}

#[test]
fn an_answer_of_16_777_216_bytes_is_read_and_one_more_is_not_known() {
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    let body = |length: usize| {
        let mut body = answer(r#"["error",{"type":"forbidden"},"c0"]"#);
        body.resize(length, b' ');
        body
    };
    for (length, answered) in [(MAX_ANSWER, true), (MAX_ANSWER + 1, false)] {
        let vault = vault();
        vault.plans([Next::Give(response(200, vec![], &body(length)))]);
        let marks = MemoryStore::default();
        let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None)).unwrap();
        assert_eq!(matches!(sent, Sent::Answered(_)), answered);
        assert_eq!(matches!(sent, Sent::NotKnown(_)), !answered);
    }
}

#[test]
fn an_answer_that_cannot_be_read_keeps_the_mark() {
    let vault = vault();
    vault.plans([Next::Give(response(200, vec![], b"{}"))]);
    let marks = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
    assert!(matches!(sent, Ok(Sent::Fault(_))));
    assert_eq!(open_marks(&marks).len(), 1);
}

#[test]
fn inv_7_no_text_of_an_answer_is_in_an_error() {
    let mut request = ApiRequest::default();
    let call = request.add(mailbox_set("s2")).unwrap();
    let body = answer(r#"["Mailbox/set",{"secretText":"leak"},"c0"]"#);
    let mut answers = request.read_answer(&body).unwrap();
    let fault = answers.take(&call).err().unwrap();
    assert_eq!(format!("{fault:?}"), "Fault");
    let text: EntryError = parsed(r#"{"type":"invalidProperties","properties":["leak"]}"#);
    assert!(!format!("{text:?}").contains("leak"));
    let text: EntryError = parsed(r#"{"type":"leak"}"#);
    assert!(!format!("{text:?}").contains("leak"));
}

/// Must not make a fault of a write that ran.
#[test]
fn a_member_that_a_later_server_adds_to_a_set_answer_is_passed_over() {
    let mut request = ApiRequest::default();
    let set = request.add(mailbox_set("s2")).unwrap();
    let revoke = request
        .add(example::<DeviceRevoke>("Device/revoke"))
        .unwrap();
    let body = answer(
        r#"["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s2","newState":"s3","created":{},"later":1},"c0"],
        ["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","revoked":[],"notRevoked":{},"later":[]},"c1"]"#,
    );
    let mut answers = request.read_answer(&body).unwrap();
    assert!(answers.take(&set).unwrap().is_ok());
    assert!(answers.take(&revoke).unwrap().is_ok());
}

#[test]
fn a_request_has_at_most_16_calls() {
    let mut request = ApiRequest::default();
    for _ in 0..16 {
        request.add(get_mailboxes()).unwrap();
    }
    assert_eq!(
        request.add(get_mailboxes()).err(),
        Some(Unfit::TooManyCalls)
    );
}

#[test]
fn a_dropped_future_leaves_a_mark_that_is_found_and_ended() {
    let vault = vault();
    vault.plans([Next::Hang]);
    let store = MemoryStore::default();
    let exchange = exchange(&vault);
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    {
        let mut future = pin!(send(&exchange, &store, TOKEN, &request, None));
        assert!(poll(future.as_mut()).is_pending());
    }
    // Sent, then given up. A new start finds it in the store.
    assert_eq!(vault.seen.borrow().len(), 1);
    let marks = open_marks(&store);
    assert_eq!(marks, [(Mark(0), vec![Reread::Mailbox])]);
    run(end(&store, marks[0].0)).unwrap();
    assert_eq!(open_marks(&store).len(), 0);
}

#[test]
fn two_writes_have_two_marks_and_a_number_is_not_given_twice() {
    let store = MemoryStore::default();
    let first = run(begin(&store, &[Reread::Key])).unwrap();
    let second = run(begin(&store, &[Reread::Key])).unwrap();
    run(end(&store, first)).unwrap();
    let third = run(begin(&store, &[Reread::Alias])).unwrap();
    let left: Vec<_> = open_marks(&store)
        .into_iter()
        .map(|(mark, _)| mark)
        .collect();
    assert_eq!(left, [second, third]);
    assert!(third != first && third != second);
}

#[test]
fn a_record_that_cannot_be_read_is_not_overwritten() {
    let store = MemoryStore::default();
    run(async { store.hold().await.unwrap().replace(b"{\"later\":1}").await }).unwrap();
    let failed = Err(NotBegun::Store(StoreFailed));
    assert_eq!(run(begin(&store, &[Reread::Key])), failed);
    assert_eq!(
        run(store.read()).unwrap().unwrap().as_slice(),
        b"{\"later\":1}"
    );
}

/// 502 and 504 may come from something in between, after the vault had run the call.
#[test]
fn a_refusal_without_a_name_does_not_settle_a_write() {
    for status in [502, 504] {
        let vault = vault();
        vault.plans([
            Next::Give(response(status, vec![], b"")),
            Next::Give(response(status, vec![], b"")),
        ]);
        let exchange = exchange(&vault);
        let store = MemoryStore::default();
        let mut writing = ApiRequest::default();
        writing.add(mailbox_set("s2")).unwrap();
        let sent = run(send(&exchange, &store, TOKEN, &writing, None));
        assert!(matches!(sent, Ok(Sent::NotKnown(_))));
        assert_eq!(open_marks(&store).len(), 1);
        let mut reading = ApiRequest::default();
        reading.add(get_mailboxes()).unwrap();
        let sent = run(send(&exchange, &store, TOKEN, &reading, None));
        assert!(matches!(sent, Ok(Sent::Refused(_))));
    }
}

#[test]
fn a_request_that_is_not_the_one_that_was_lost_is_not_a_repeat() {
    let vault = vault();
    let store = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let other = Lost {
        reread: vec![Reread::Key],
        mark: Some(Mark(0)),
    };
    let sent = run(send(
        &exchange(&vault),
        &store,
        TOKEN,
        &request,
        Some(&other),
    ));
    assert_eq!(sent.err(), Some(NotBegun::NotARepeat));
    assert!(vault.seen.borrow().is_empty());
}

/// A request that no proof can be made for.
#[test]
fn a_request_that_did_not_leave_ends_a_first_mark_and_keeps_that_of_a_repeat() {
    let vault = vault();
    let clock = DeviceClock::at(NOW);
    let key = OddKey(Err(NoSignature));
    let exchange = Exchange::new(BASE.into(), &vault, key, clock);
    let store = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();

    let sent = run(send(&exchange, &store, TOKEN, &request, None));
    assert!(matches!(sent, Err(NotBegun::Proof(_))));
    assert_eq!(open_marks(&store).len(), 0);

    let mark = run(begin(&store, &[Reread::Mailbox])).unwrap();
    let lost = Lost {
        reread: vec![Reread::Mailbox],
        mark: Some(mark),
    };
    let sent = run(send(&exchange, &store, TOKEN, &request, Some(&lost)));
    assert!(matches!(sent, Err(NotBegun::Proof(_))));
    assert_eq!(open_marks(&store).len(), 1);
}

#[test]
fn a_repeat_that_cannot_be_read_keeps_the_first_mark() {
    let vault = vault();
    vault.plans([Next::NoAnswer, Next::Give(response(200, vec![], b"{}"))]);
    let exchange = exchange(&vault);
    let store = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let Ok(Sent::NotKnown(lost)) = run(send(&exchange, &store, TOKEN, &request, None)) else {
        panic!("no answer");
    };
    let sent = run(send(&exchange, &store, TOKEN, &request, Some(&lost)));
    let Ok(Sent::Fault(again)) = sent else {
        panic!("a fault");
    };
    assert_eq!(again.mark, lost.mark);
    assert_eq!(open_marks(&store).len(), 1);
}

/// A repeat of a request that only reads signs again after a refused proof: nothing can have been done twice.
#[test]
fn a_repeat_of_a_read_still_corrects_its_clock() {
    let vault = vault();
    let date = ("Date".to_owned(), date_of(NOW + 3600));
    vault.plans([Next::Give(response(
        401,
        vec![challenge("invalid_dpop_proof"), date],
        b"",
    ))]);
    let store = MemoryStore::default();
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    let lost = Lost {
        reread: vec![],
        mark: None,
    };
    run(send(
        &exchange(&vault),
        &store,
        TOKEN,
        &request,
        Some(&lost),
    ))
    .unwrap();
    assert!(vault.seen.borrow().len() > 1);
}

/// A problem-details body may be a gateway's, not the vault's.
#[test]
fn a_502_or_a_504_with_a_readable_body_does_not_settle_a_write() {
    let blank = br#"{"type":"about:blank","title":"Bad Gateway","status":502}"#;
    let fail = br#"{"type":"urn:ietf:params:jmap:error:serverFail","status":504}"#;
    for (status, body) in [502, 504]
        .into_iter()
        .flat_map(|status| [(status, &blank[..]), (status, &fail[..])])
    {
        let vault = vault();
        vault.plans([Next::Give(response(status, vec![], body))]);
        let store = MemoryStore::default();
        let mut request = ApiRequest::default();
        request.add(mailbox_set("s2")).unwrap();
        let sent = run(send(&exchange(&vault), &store, TOKEN, &request, None));
        assert!(matches!(sent, Ok(Sent::NotKnown(_))), "{status}");
        assert_eq!(open_marks(&store).len(), 1, "{status}");
    }
}

#[test]
fn a_server_fail_of_a_call_ends_the_mark() {
    let vault = vault();
    let body = answer(r#"["error",{"type":"serverFail"},"c0"]"#);
    vault.plans([Next::Give(response(200, vec![], &body))]);
    let store = MemoryStore::default();
    let mut request = ApiRequest::default();
    let call = request.add(mailbox_set("s2")).unwrap();
    let sent = run(send(&exchange(&vault), &store, TOKEN, &request, None));
    let Ok(Sent::Answered(mut answers)) = sent else {
        panic!("answered");
    };
    let got = answers.take(&call).unwrap();
    assert_eq!(got.err(), Some(MethodErrorType::ServerFail));
    // A mark was written, and is gone.
    assert!(run(store.read()).unwrap().is_some());
    assert_eq!(open_marks(&store).len(), 0);
}

/// Only a damaged record has the last number.
#[test]
fn a_record_with_no_number_left_is_refused_and_kept() {
    let store = MemoryStore::default();
    let damaged = br#"{"next":18446744073709551615,"writes":[]}"#;
    run(async { store.hold().await.unwrap().replace(damaged).await }).unwrap();
    let failed = Err(NotBegun::Store(StoreFailed));
    assert_eq!(run(begin(&store, &[Reread::Key])), failed);
    assert_eq!(run(store.read()).unwrap().unwrap().as_slice(), damaged);
}

/// A record of `marks` writes, put in the store as `change` writes it, and whether its reader takes it.
fn filled(store: &MemoryStore, marks: u64) -> bool {
    let writes = (0..marks)
        .map(|mark| Pending {
            mark: Mark(mark),
            reread: vec![Reread::Key],
        })
        .collect();
    let next = marks;
    let bytes = Zeroizing::new(write(&Record { next, writes }).unwrap());
    let takes = parse(Some(bytes.clone())).is_ok();
    run(async { store.hold().await.unwrap().replace(&bytes).await }).unwrap();
    takes
}

#[test]
fn the_record_is_never_written_larger_than_its_reader_takes() {
    let store = MemoryStore::default();
    // The most marks of one type that the reader takes.
    let (mut most, mut over) = (0, 65_536);
    while over - most > 1 {
        let half = u64::midpoint(most, over);
        if filled(&store, half) {
            most = half;
        } else {
            over = half;
        }
    }
    assert!(filled(&store, most - 1));
    // At the limit: the last one that fits is written, and read.
    let last = run(begin(&store, &[Reread::Key])).unwrap();
    assert_eq!(open_marks(&store).len() as u64, most);

    // One over: nothing is written and nothing leaves.
    let vault = vault();
    let before = run(store.read()).unwrap();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let sent = run(send(&exchange(&vault), &store, TOKEN, &request, None));
    assert_eq!(sent.err(), Some(NotBegun::RecordFull));
    assert!(vault.seen.borrow().is_empty());
    assert_eq!(run(store.read()).unwrap(), before);

    // The way back.
    run(end(&store, last)).unwrap();
    assert_eq!(open_marks(&store).len() as u64, most - 1);
    run(begin(&store, &[Reread::Key])).unwrap();
}
