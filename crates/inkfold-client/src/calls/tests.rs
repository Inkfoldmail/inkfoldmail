use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::ready;

use inkfold_wire::{Budget, MailboxCreate, MailboxSet, read};

use super::*;
use crate::memory::MemoryKey;
use crate::testing::{
    BASE, DeviceClock, NOW, Next, TOKEN, Vault, challenge, published_key, response, run,
};
use crate::{Name, Request as Sending, Response};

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

/// Marks in memory.
#[derive(Default)]
struct Marks {
    open: RefCell<BTreeMap<u32, Vec<Reread>>>,
    next: Cell<u32>,
    broken: Cell<bool>,
}

impl Writes for Marks {
    type Mark = u32;

    fn begin(&self, types: &[Reread]) -> impl Future<Output = Result<u32, StoreFailed>> {
        ready(if self.broken.get() {
            Err(StoreFailed)
        } else {
            let mark = self.next.replace(self.next.get() + 1);
            self.open.borrow_mut().insert(mark, types.to_vec());
            Ok(mark)
        })
    }

    fn end(&self, mark: &u32) -> impl Future<Output = Result<(), StoreFailed>> {
        self.open.borrow_mut().remove(mark);
        ready(Ok(()))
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
        let whole: inkfold_wire::Request = read(&body, &mut budget()).unwrap();
        let mut responses = Vec::new();
        for inkfold_wire::Call(name, arguments, id) in whole.method_calls {
            assert_eq!(name, "Mailbox/set");
            let set: MailboxSet = arguments.into_type().unwrap();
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

#[test]
fn after_a_lost_mailbox_set_that_had_run_there_is_one_mailbox() {
    let strict = Strict {
        vault: vault(),
        state: Cell::new(2),
        mailboxes: Cell::new(0),
        lose: Cell::new(true),
    };
    let exchange = exchange(&strict);
    let marks = Marks::default();
    let mut request = ApiRequest::default();
    let call = request.add(mailbox_set("s2")).unwrap();

    let Ok(Sent::NotKnown(lost)) = run(send(&exchange, &marks, TOKEN, &request, None)) else {
        panic!("the answer was lost");
    };
    assert_eq!(lost.reread, [Reread::Mailbox]);
    // The first went without a nonce (R9). Nothing else is repeated by itself.
    assert_eq!(strict.vault.seen.borrow().len(), 2);
    assert_eq!(marks.open.borrow().len(), 1);

    let sent = run(send(&exchange, &marks, TOKEN, &request, Some(&lost)));
    let Ok(Sent::Answered(mut answers)) = sent else {
        panic!("the repeat is answered");
    };
    let got = answers.take(&call).unwrap();
    assert_eq!(got.err(), Some(MethodErrorType::StateMismatch));
    assert_eq!(strict.mailboxes.get(), 1);
    assert!(marks.open.borrow().is_empty());
    assert_eq!(
        marks.next.get(),
        1,
        "a repeat has the mark of the first try"
    );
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
            let marks = Marks::default();
            let mut request = ApiRequest::default();
            add(&mut request);
            let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
            let Ok(Sent::NotKnown(lost)) = sent else {
                panic!("{reread:?}");
            };
            assert_eq!(lost.reread, [reread]);
            assert_eq!(vault.seen.borrow().len(), 1);
            assert_eq!(*marks.open.borrow(), BTreeMap::from([(0, vec![reread])]));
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
    let marks = Marks::default();
    let mut request = ApiRequest::default();
    request.add(get_mailboxes()).unwrap();
    let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
    let Ok(Sent::NotKnown(lost)) = sent else {
        panic!("no answer");
    };
    assert!(lost.reread.is_empty() && lost.mark.is_none());
    assert_eq!(marks.next.get(), 0);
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
    let marks = Marks::default();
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
    assert!(marks.open.borrow().is_empty());

    vault.plans([token()]);
    assert!(matches!(send(None), Ok(Sent::InvalidToken { .. })));
    assert!(marks.open.borrow().is_empty());

    vault.plans([Next::NoAnswer]);
    let Ok(Sent::NotKnown(lost)) = send(None) else {
        panic!("no answer");
    };
    for next in [refuse(), token()] {
        vault.plans([next]);
        assert!(send(Some(&lost)).is_ok());
        assert_eq!(marks.open.borrow().len(), 1);
    }
    // R13: a refused proof does not show that the first try did nothing.
    let before = vault.seen.borrow().len();
    vault.plans([proof()]);
    assert!(matches!(send(Some(&lost)), Ok(Sent::NotKnown(_))));
    assert_eq!(vault.seen.borrow().len(), before + 1);
    assert_eq!(marks.open.borrow().len(), 1);
}

#[test]
fn nothing_leaves_without_its_mark() {
    let vault = vault();
    let marks = Marks::default();
    marks.broken.set(true);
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
        let marks = Marks::default();
        let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None)).unwrap();
        assert_eq!(matches!(sent, Sent::Answered(_)), answered);
        assert_eq!(matches!(sent, Sent::NotKnown(_)), !answered);
    }
}

#[test]
fn an_answer_that_cannot_be_read_keeps_the_mark() {
    let vault = vault();
    vault.plans([Next::Give(response(200, vec![], b"{}"))]);
    let marks = Marks::default();
    let mut request = ApiRequest::default();
    request.add(mailbox_set("s2")).unwrap();
    let sent = run(send(&exchange(&vault), &marks, TOKEN, &request, None));
    assert!(matches!(sent, Ok(Sent::Fault(_))));
    assert_eq!(marks.open.borrow().len(), 1);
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
