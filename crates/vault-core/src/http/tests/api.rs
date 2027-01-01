//! The API call and the Session over HTTP (card T18b2b). The checks of the caller, the login names and the handlers are
//! fakes.

use std::collections::BTreeMap;
use std::sync::Mutex;

use inkfold_jmap::{
    AdminCall, AllowedCall, Capability, Handlers, Method, RequestRefusal, Role, Served,
};
use inkfold_wire::{
    AccountId, Answer, Arguments, Budget, ChangesArgs, DeviceId, Error, MethodErrorType,
};
use tokio::net::TcpSocket;

use super::bodies::{
    DONE, announced, chunked, endings, fault, is_second_step, of, problem, unavailable,
};
use super::fakes::{Accepted, ME, World};
use super::limits::logged;
use super::*;
use crate::http::answer::Refusal;
use crate::http::api::{Api, Logins, Member, Methods, NoLogin, once_begun};

/// The caller of the examples in SCR-060, and the state of the Session that `alice` has there.
const ACCOUNT: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const STATE: &str = "_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI";
/// The account of an owner. Every other one is a member's.
const OWNER: &str = "0e0e0e0e-0e0e-0e0e-0e0e-0e0e0e0e0e0e";
const NAMES: [&str; 5] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:submission",
    "urn:ietf:params:jmap:websocket",
    "urn:x-inkfoldmail:crypto",
    "urn:x-inkfoldmail:admin",
];
/// Those besides core, in the order of [`NAMES`].
const BESIDES: [Capability; 4] = [
    Capability::Submission,
    Capability::WebSocket,
    Capability::Crypto,
    Capability::Admin,
];
const LARGEST: usize = 1_048_576;
/// More than the sockets of a connection take.
const LONG: usize = 16_000_000;

impl Member for Accepted {
    fn account(&self) -> AccountId {
        let mut budget = Budget {
            bytes: 36,
            items: 0,
            depth: 0,
        };
        AccountId::from_text(&self.0, &mut budget).unwrap()
    }

    fn role(&self) -> Role {
        if self.0 == OWNER {
            Role::Owner
        } else {
            Role::Member
        }
    }

    fn device(&self) -> DeviceId {
        DeviceId([0xd1; 16])
    }
}

/// The login names and the handlers. It notes every call.
struct Behind {
    /// Everybody's. `None`: it cannot be read.
    login: Mutex<Option<String>>,
    /// The length of the text in the answer to `Quota/get`.
    long: Mutex<usize>,
    /// The same for `Key/get`, which answers `{}` while it is 0.
    later: Mutex<usize>,
    calls: Mutex<Vec<String>>,
}

impl Behind {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            login: Mutex::new(Some("alice".into())),
            long: Mutex::default(),
            later: Mutex::default(),
            calls: Mutex::default(),
        })
    }

    fn note(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    /// The calls since the last look.
    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn named(&self, login: Option<&str>) {
        *self.login.lock().unwrap() = login.map(str::to_owned);
    }

    fn long(&self, bytes: usize) {
        *self.long.lock().unwrap() = bytes;
    }

    fn later(&self, bytes: usize) {
        *self.later.lock().unwrap() = bytes;
    }

    async fn vault(self: &Arc<Self>) -> Vault {
        self.serving(&BESIDES, Limits::START).await
    }

    async fn serving(self: &Arc<Self>, besides: &[Capability], limits: Limits) -> Vault {
        let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = bound.local_addr().unwrap();
        let world = Arc::new(World::default());
        let api = Api::new(
            base(),
            Served::new(besides),
            Arc::clone(self),
            Arc::clone(self),
        );
        let settings = Settings::new(base(), limits).unwrap();
        let store = Arc::clone(&world);
        tokio::spawn(listen(bound, settings, Arc::clone(&world), api, store));
        Vault { address, world }
    }
}

impl Logins for Arc<Behind> {
    fn login(&self, account: AccountId) -> Result<String, NoLogin> {
        self.note(format!("login {}", account.to_text()));
        self.login.lock().unwrap().clone().ok_or(NoLogin)
    }
}

impl Methods for Arc<Behind> {
    type Caller = Accepted;
    type OfOne = OfOne;

    fn of(&self, caller: &Accepted) -> OfOne {
        OfOne(Arc::clone(self), caller.0.clone())
    }
}

/// The handlers for one request of this account.
struct OfOne(Arc<Behind>, String);

impl Handlers for OfOne {
    /// `Mailbox/changes` judges its arguments, and then finds that no state is kept.
    fn handle(
        &mut self,
        call: AllowedCall<'_>,
        arguments: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        assert_eq!(call.account(), self.1);
        if call.method() == Method::MailboxChanges {
            let read = arguments.into_type::<ChangesArgs>();
            read.map_err(|_| MethodErrorType::InvalidArguments)?;
            return Err(MethodErrorType::CannotCalculateChanges);
        }
        self.0.note(format!("{:?} {}", call.method(), self.1));
        let mut answer = BTreeMap::new();
        if call.method() == Method::QuotaGet {
            answer.insert("x", "a".repeat(*self.0.long.lock().unwrap()));
        }
        let later = *self.0.later.lock().unwrap();
        if call.method() == Method::KeyGet && later > 0 {
            answer.insert("x", "a".repeat(later));
        }
        Answer::of(&answer).map_err(|_| MethodErrorType::ServerFail)
    }

    fn administers(&self, name: &str) -> bool {
        name == "Account/get"
    }

    fn administer(&mut self, call: AdminCall<'_>, _: Arguments) -> Result<Answer, MethodErrorType> {
        self.0
            .note(format!("install {:?} {}", call.role(), call.account()));
        Answer::of(&BTreeMap::<String, String>::new()).map_err(|_| MethodErrorType::ServerFail)
    }
}

/// `POST /jmap` with this body, from this account.
fn post_as(account: &str, body: &str) -> Vec<u8> {
    let mut bytes = announced(of(account, api()), body.len());
    bytes.extend(body.bytes());
    bytes
}

fn post(body: &str) -> Vec<u8> {
    post_as(ACCOUNT, body)
}

fn get_session() -> Vec<u8> {
    of(ACCOUNT, Request::new("GET", "/.well-known/jmap")).bytes()
}

/// A body that uses all five capabilities.
fn asking(calls: &[&str]) -> String {
    let calls = calls.join(",");
    format!(r#"{{"using":{NAMES:?},"methodCalls":[{calls}]}}"#)
}

/// A call with the id `c0`. `more` is what stands behind the account, with its comma.
fn call(name: &str, account: &str, more: &str) -> String {
    format!(r#"["{name}",{{"accountId":"{account}"{more}}},"c0"]"#)
}

fn ok(body: &str) -> Reply {
    Reply::ours("200 OK", DONE, body)
}

/// The answer to alice with these entries.
fn answered(entries: &str) -> Reply {
    ok(&format!(
        r#"{{"methodResponses":[{entries}],"sessionState":"{STATE}"}}"#
    ))
}

fn error(kind: &str) -> String {
    format!(r#"["error",{{"type":"{kind}"}},"c0"]"#)
}

fn limit(name: &str) -> Reply {
    let body =
        format!(r#"{{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"{name}"}}"#);
    problem("400 Bad Request", &body)
}

fn refused(name: &str) -> Reply {
    let body = format!(r#"{{"type":"urn:ietf:params:jmap:error:{name}","status":400}}"#);
    problem("400 Bad Request", &body)
}

/// Its client has read one byte of a long answer, so the account's one share is taken.
async fn stuck(vault: &Vault) -> Client {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(65_536).unwrap();
    let mut client = Client(socket.connect(vault.address).await.unwrap());
    client
        .send(post(&asking(&[&call("Quota/get", ACCOUNT, "")])))
        .await;
    assert_eq!(client.0.read_u8().await.unwrap(), b'H');
    client
}

#[test]
fn the_example_of_scr_060_byte_for_byte() {
    // As it stands in decision 2, without the line breaks and what is in front of a line.
    let session: String = r#"{"capabilities":{
        "urn:ietf:params:jmap:core":{"maxSizeUpload":75497472,"maxConcurrentUpload":4,"maxSizeRequest":1048576,"maxConcurrentRequests":4,
          "maxCallsInRequest":16,"maxObjectsInGet":256,"maxObjectsInSet":256,"collationAlgorithms":[]},
        "urn:ietf:params:jmap:submission":{},
        "urn:ietf:params:jmap:websocket":{"url":"wss://vault.example.org/jmap/ws","supportsPush":true},
        "urn:x-inkfoldmail:crypto":{},
        "urn:x-inkfoldmail:admin":{}},
      "accounts":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"name":"alice","isPersonal":true,"isReadOnly":false,
        "accountCapabilities":{"urn:ietf:params:jmap:submission":{"maxDelayedSend":604800,"submissionExtensions":{}},
          "urn:x-inkfoldmail:crypto":{}}}},
      "primaryAccounts":{"urn:ietf:params:jmap:submission":"00010203-0405-0607-0809-0a0b0c0d0e0f",
        "urn:x-inkfoldmail:crypto":"00010203-0405-0607-0809-0a0b0c0d0e0f"},
      "username":"alice",
      "apiUrl":"https://vault.example.org/jmap",
      "downloadUrl":"https://vault.example.org/jmap/download/{accountId}/{blobId}/{type}/{name}",
      "uploadUrl":"https://vault.example.org/jmap/upload/{accountId}",
      "state":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}"#
        .lines()
        .map(str::trim_start)
        .collect();
    on_loopback(async {
        let vault = Behind::new().vault().await;
        // The fields of decision 4. The value of `Date` is the time.
        let fields = [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
            ("date", ""),
            ("dpop-nonce", "example-nonce-2"),
        ];
        let example = r#"{"methodResponses":[],"sessionState":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}"#;
        for (request, body) in [
            (post(r#"{"using":[],"methodCalls":[]}"#), example),
            (get_session(), &session),
        ] {
            let expected = Reply::exactly("200 OK", &fields, body)
                .with("content-length", &body.len().to_string());
            assert_eq!(vault.ask_bytes(&request).await, expected);
        }
    });
}

#[test]
fn each_refusal_of_a_request_has_its_bytes() {
    let quota = call("Quota/get", ACCOUNT, "");
    let calls = |count| asking(&vec![quota.as_str(); count]);
    // The request, its calls, the call and its arguments are four levels.
    let deep = |levels: usize| {
        let (open, close) = ("[".repeat(levels - 4), "]".repeat(levels - 4));
        let more = format!(r#","x":{open}{close}"#);
        asking(&[&call("Quota/get", ACCOUNT, &more)])
    };
    let ran = r#"["Quota/get",{"x":""},"c0"]"#;
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        for (body, reply) in [
            (String::new(), refused("notJSON")),
            ("{".into(), refused("notJSON")),
            (format!("{} 1", calls(1)), refused("notJSON")),
            (
                r#"{"using":[],"using":[],"methodCalls":[]}"#.into(),
                refused("notJSON"),
            ),
            (
                asking(&[&call("Quota/get", ACCOUNT, r#","a":1,"a":1"#)]),
                refused("notJSON"),
            ),
            (
                r#"{"using":[],"methodCalls":[],"createdIds":{}}"#.into(),
                refused("notRequest"),
            ),
            (
                r#"{"using":[],"methodCalls":[],"more":1}"#.into(),
                refused("notRequest"),
            ),
            (r#"{"using":[]}"#.into(), refused("notRequest")),
            ("[[],[]]".into(), refused("notRequest")),
            (calls(17), limit("maxCallsInRequest")),
            (
                r#"{"using":["urn:other"],"methodCalls":[]}"#.into(),
                refused("unknownCapability"),
            ),
            (deep(17), limit("maxSizeRequest")),
        ] {
            assert_eq!(vault.ask_bytes(&post(&body)).await, reply, "{body}");
            assert_eq!(behind.calls(), [""; 0], "{body}");
        }
        for (body, count) in [(calls(16), 16), (deep(16), 1)] {
            let reply = answered(&vec![ran; count].join(","));
            assert_eq!(vault.ask_bytes(&post(&body)).await, reply, "{body}");
            // The login name, and the calls.
            assert_eq!(behind.calls().len(), 1 + count);
        }
    });
}

/// Those too that no client can cause.
#[test]
fn every_refusal_of_a_request_has_an_answer() {
    for (refusal, answer) in [
        (RequestRefusal::RevokedDevice, Refusal::Revoked),
        (RequestRefusal::UnprovenDevice, Refusal::ProofNotValid),
        (RequestRefusal::Json(Error::Malformed), Refusal::NotJson),
        (RequestRefusal::Json(Error::DuplicateKey), Refusal::NotJson),
        (
            RequestRefusal::Json(Error::BytesSpent),
            Refusal::RequestTooLong,
        ),
        (
            RequestRefusal::Json(Error::ItemsSpent),
            Refusal::RequestTooLong,
        ),
        (
            RequestRefusal::Json(Error::DepthSpent),
            Refusal::RequestTooLong,
        ),
        (RequestRefusal::Json(Error::WrongShape), Refusal::NotRequest),
        (RequestRefusal::Json(Error::Unwritable), Refusal::Fault),
        (RequestRefusal::TooManyCalls, Refusal::TooManyCalls),
        (
            RequestRefusal::UnknownCapability,
            Refusal::UnknownCapability,
        ),
    ] {
        assert_eq!(Refusal::from(refusal), answer, "{refusal:?}");
    }
}

/// Whatever the writer of a response may say one day: calls have run, so it is no `400`.
#[test]
fn once_a_call_may_have_run_only_the_device_is_refused() {
    for (refusal, answer) in [
        (RequestRefusal::RevokedDevice, Refusal::Revoked),
        (RequestRefusal::UnprovenDevice, Refusal::ProofNotValid),
        (RequestRefusal::Json(Error::BytesSpent), Refusal::Fault),
        (RequestRefusal::Json(Error::ItemsSpent), Refusal::Fault),
        (RequestRefusal::Json(Error::DepthSpent), Refusal::Fault),
        (RequestRefusal::Json(Error::DuplicateKey), Refusal::Fault),
        (RequestRefusal::Json(Error::Malformed), Refusal::Fault),
        (RequestRefusal::Json(Error::WrongShape), Refusal::Fault),
        (RequestRefusal::Json(Error::Unwritable), Refusal::Fault),
        (RequestRefusal::TooManyCalls, Refusal::Fault),
        (RequestRefusal::UnknownCapability, Refusal::Fault),
    ] {
        assert_eq!(once_begun(refusal), answer, "{refusal:?}");
    }
}

/// SCR-092, test 8.
#[test]
fn a_body_with_65_537_items_is_a_limit() {
    // Besides the list: two members of the request, the call, its three parts, and two members of the arguments.
    let body = |items: usize| {
        let list = vec!["1"; items - 8].join(",");
        let more = format!(r#","x":[{list}]"#);
        let call = call("Quota/get", ACCOUNT, &more);
        format!(r#"{{"using":[],"methodCalls":[{call}]}}"#)
    };
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        let reply = vault.ask_bytes(&post(&body(65_537))).await;
        assert_eq!(reply, limit("maxSizeRequest"));
        assert_eq!(behind.calls(), [""; 0]);
        // `using` is empty, so no method is known.
        let reply = vault.ask_bytes(&post(&body(65_536))).await;
        assert_eq!(reply, answered(&error("unknownMethod")));
    });
}

/// SCR-092, test 2, with the real reader.
#[test]
fn no_json_is_read_before_the_share_is_there() {
    on_loopback(async {
        let behind = Behind::new();
        behind.long(LONG);
        let limits = Limits {
            share: Duration::from_millis(300),
            ..Limits::START
        };
        let vault = behind.serving(&BESIDES, limits).await;
        let first = stuck(&vault).await;
        assert_eq!(vault.ask_bytes(&post("{")).await, unavailable());
        drop(first);
        loop {
            let reply = vault.ask_bytes(&post("{")).await;
            if reply != unavailable() {
                assert_eq!(reply, refused("notJSON"));
                return;
            }
        }
    });
}

#[test]
fn a_body_of_1_048_576_bytes_passes_and_one_more_does_not() {
    let mut body = r#"{"using":[],"methodCalls":[]}"#.to_owned();
    body.push_str(&" ".repeat(LARGEST - body.len()));
    assert_eq!(body.len(), LARGEST);
    let too_long = limit("maxSizeRequest").with("connection", "close");
    on_loopback(async {
        let vault = Behind::new().vault().await;
        assert_eq!(vault.ask_bytes(&post(&body)).await, answered(""));
        let declared = announced(of(ACCOUNT, api()), LARGEST + 1);
        assert_eq!(vault.ask_bytes(&declared).await, too_long);

        for (end, reply) in [("0\r\n\r\n", answered("")), ("1\r\n \r\n", too_long)] {
            let mut bytes = chunked(of(ACCOUNT, api()));
            bytes.extend(format!("{LARGEST:x}\r\n{body}\r\n{end}").bytes());
            assert_eq!(vault.ask_bytes(&bytes).await, reply);
        }
    });
}

#[test]
fn a_bad_call_in_the_middle_does_not_stop_the_others() {
    let ids = |count| format!(r#","ids":[{}]"#, vec!["1"; count].join(","));
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        let named = |name, id| call(name, ACCOUNT, "").replace(r#""c0""#, id);
        let calls = [
            named("Mailbox/get", r#""a""#),
            named("Email/get", r#""b""#),
            named("Key/get", r#""c""#),
        ];
        let reply = vault
            .ask_bytes(&post(&asking(&calls.each_ref().map(String::as_str))))
            .await;
        let entries =
            r#"["Mailbox/get",{},"a"],["error",{"type":"unknownMethod"},"b"],["Key/get",{},"c"]"#;
        assert_eq!(reply, answered(entries));
        let account = |call| format!("{call} {ACCOUNT}");
        assert_eq!(
            behind.calls(),
            ["login", "MailboxGet", "KeyGet"].map(account)
        );

        // Each is wrong in the way that its error says and in the next one that it can have (SCR-061, 1.7). The first of
        // the order, the size of the answers, is in the next test.
        let many = ids(257);
        let entries: Vec<_> = (0..257).map(|n| format!(r#""k{n}":{{}}"#)).collect();
        let creates = format!(r#","create":{{{}}}"#, entries.join(","));
        let no_account = format!(r#"["Mailbox/get",{{{}}},"c0"]"#, &many[1..]);
        for (call, kind) in [
            (call("Mailbox/query", ME, ""), "unknownMethod"),
            (call("Mailbox/get", ME, &many), "forbidden"),
            (no_account, "invalidArguments"),
            // The first is deferred too, and the ids of the second are numbers.
            (call("Feedback/set", ACCOUNT, &creates), "requestTooLarge"),
            (call("Mailbox/get", ACCOUNT, &many), "requestTooLarge"),
            (
                call("Feedback/set", ACCOUNT, r##","#x":1"##),
                "unknownMethod",
            ),
            (
                call(
                    "Mailbox/changes",
                    ACCOUNT,
                    r#","sinceState":"s1","maxChanges":0"#,
                ),
                "invalidArguments",
            ),
            (
                call("Mailbox/changes", ACCOUNT, r#","sinceState":"s1""#),
                "cannotCalculateChanges",
            ),
        ] {
            let reply = vault.ask_bytes(&post(&asking(&[&call]))).await;
            assert_eq!(reply, answered(&error(kind)), "{call}");
            assert_eq!(behind.calls(), [account("login")], "{call}");
        }
    });
}

#[test]
fn a_refused_set_behind_a_long_answer_has_changed_nothing() {
    // The bytes of the first entry besides the text.
    const AROUND: usize = r#"["Quota/get",{"x":""},"c0"]"#.len();
    let calls = [
        call("Quota/get", ACCOUNT, ""),
        call("Mailbox/set", ACCOUNT, ""),
        // Unknown too, and that comes second.
        call("Email/get", ACCOUNT, ""),
    ];
    let request = post(&asking(&calls.each_ref().map(String::as_str)));
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        for (written, rest, ran) in [
            (
                7_339_008,
                [
                    r#"["Mailbox/set",{},"c0"]"#.into(),
                    error("requestTooLarge"),
                ],
                true,
            ),
            (
                7_339_009,
                [error("requestTooLarge"), error("requestTooLarge")],
                false,
            ),
        ] {
            behind.long(written - AROUND);
            let reply = vault.ask_bytes(&request).await;
            let end = format!(
                r#"a"}},"c0"],{},{}],"sessionState":"{STATE}"}}"#,
                rest[0], rest[1]
            );
            assert!(reply.body.ends_with(&end), "{written}");
            let set = format!("MailboxSet {ACCOUNT}");
            assert_eq!(behind.calls().contains(&set), ran, "{written}");
        }
    });
}

/// SCR-143. The most bytes of entries behind which a call still runs, and the answer of one call at its largest.
const AT_THE_BOUND: usize = 7_339_008;
const FULL: usize = 8_388_608;
/// The bytes of an answer besides its text, and of an entry of `Quota/get` with the id `c0` besides it.
const ANSWER_AROUND: usize = r#"{"x":""}"#.len();
const ENTRY_AROUND: usize = r#"["Quota/get",{"x":""},"c0"]"#.len();

/// The entry whose answer has a text of this length.
fn long_entry(name: &str, text: usize, id: &str) -> String {
    format!(r#"["{name}",{{"x":"{}"}},"{id}"]"#, "a".repeat(text))
}

#[test]
fn the_call_that_would_not_fit_is_refused_and_its_repeat_is_answered() {
    let (quota, key) = (call("Quota/get", ACCOUNT, ""), call("Key/get", ACCOUNT, ""));
    on_loopback(async {
        let behind = Behind::new();
        behind.long(FULL - ENTRY_AROUND);
        behind.later(FULL - ANSWER_AROUND);
        let vault = behind.vault().await;
        let account = |call| format!("{call} {ACCOUNT}");

        let reply = vault.ask_bytes(&post(&asking(&[&quota, &key]))).await;
        let first = long_entry("Quota/get", FULL - ENTRY_AROUND, "c0");
        assert_eq!(first.len(), FULL);
        let expected = answered(&format!("{first},{}", error("requestTooLarge")));
        assert!(reply == expected, "{}", reply.status);
        assert_eq!(behind.calls(), ["login", "QuotaGet"].map(account));

        let reply = vault.ask_bytes(&post(&asking(&[&key]))).await;
        let alone = long_entry("Key/get", FULL - ANSWER_AROUND, "c0");
        assert!(reply == answered(&alone), "{}", reply.status);
        assert_eq!(behind.calls(), ["login", "KeyGet"].map(account));
    });
}

/// SCR-143, section 2: the entries at the bound, one more full answer, fourteen refused calls, and call ids that
/// take what is left of the largest request.
#[test]
fn the_longest_body_fits_its_share() {
    // The first id is short, since it stands in the entries at the bound. The last takes the rest of the request.
    let ids = |filler: &str| -> Vec<String> {
        let mut ids: Vec<String> = (0..16).map(|n| format!("c{n}")).collect();
        ids[15].push_str(filler);
        ids
    };
    let body = |ids: &[String]| {
        let calls: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(n, id)| {
                let name = if n == 1 { "Key/get" } else { "Quota/get" };
                call(name, ACCOUNT, "").replace(r#""c0""#, &format!(r#""{id}""#))
            })
            .collect();
        asking(&calls.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let filler = "i".repeat(LARGEST - body(&ids("")).len());
    let ids = ids(&filler);
    let request = body(&ids);
    assert_eq!(request.len(), LARGEST);
    on_loopback(async {
        let behind = Behind::new();
        behind.long(AT_THE_BOUND - ENTRY_AROUND);
        behind.later(FULL - ANSWER_AROUND);
        let vault = behind.vault().await;
        let reply = vault.ask_bytes(&post(&request)).await;

        let first = long_entry("Quota/get", AT_THE_BOUND - ENTRY_AROUND, "c0");
        assert_eq!(first.len(), AT_THE_BOUND);
        let mut entries = vec![first, long_entry("Key/get", FULL - ANSWER_AROUND, "c1")];
        entries.extend(
            ids[2..]
                .iter()
                .map(|id| error("requestTooLarge").replace("c0", id)),
        );
        let expected = answered(&entries.join(","));
        assert!(expected.body.len() <= 16_777_216);
        assert_eq!(reply.status, expected.status);
        assert_eq!(reply.body.len(), expected.body.len());
        assert!(reply == expected, "{}", reply.status);
        let ran = ["login", "QuotaGet", "KeyGet"].map(|call| format!("{call} {ACCOUNT}"));
        assert_eq!(behind.calls(), ran);
    });
}

#[test]
fn a_set_that_ran_keeps_its_entry_in_front_of_long_calls() {
    let calls = ["Mailbox/set", "Quota/get", "Key/get", "Quota/get"].map(|n| call(n, ACCOUNT, ""));
    on_loopback(async {
        let behind = Behind::new();
        // With the entry of the `/set`, past the bound.
        behind.long(AT_THE_BOUND);
        behind.later(FULL - ANSWER_AROUND);
        let vault = behind.vault().await;
        let request = post(&asking(&calls.each_ref().map(String::as_str)));
        let reply = vault.ask_bytes(&request).await;
        let entries = [
            r#"["Mailbox/set",{},"c0"]"#.to_owned(),
            long_entry("Quota/get", AT_THE_BOUND, "c0"),
            error("requestTooLarge"),
            error("requestTooLarge"),
        ];
        assert!(reply == answered(&entries.join(",")), "{}", reply.status);
        let ran = ["login", "MailboxSet", "QuotaGet"].map(|call| format!("{call} {ACCOUNT}"));
        assert_eq!(behind.calls(), ran);
    });
}

/// SCR-143, premise 1: the sum counts a call id once, as the request holds it.
#[test]
fn a_written_call_id_is_no_longer_than_it_was_sent() {
    // As sent, and as written back.
    let ids = [
        ("é", "é"),
        ("😀", "😀"),
        (r"\u00e9", "é"),
        (r"\ud83d\ude00", "😀"),
        (r"\/", "/"),
        (r"\u000a", r"\n"),
        (r"\u0001", r"\u0001"),
        (r"\b", r"\b"),
        (r"\f", r"\f"),
        (r"\t", r"\t"),
        (r"\r", r"\r"),
        (r"\n", r"\n"),
        (r#"\""#, r#"\""#),
        (r"\\", r"\\"),
    ];
    let quota = |id: &str| call("Quota/get", ACCOUNT, "").replace(r#""c0""#, &format!(r#""{id}""#));
    on_loopback(async {
        let vault = Behind::new().vault().await;
        let calls = ids.map(|(sent, _)| quota(sent));
        let request = post(&asking(&calls.each_ref().map(String::as_str)));
        let entries = ids.map(|(sent, written)| {
            assert!(written.len() <= sent.len(), "{sent}");
            format!(r#"["Quota/get",{{"x":""}},"{written}"]"#)
        });
        assert_eq!(
            vault.ask_bytes(&request).await,
            answered(&entries.join(","))
        );
        for raw in ["\u{1}", "\n", "\u{1f}"] {
            let reply = vault.ask_bytes(&post(&asking(&[&quota(raw)]))).await;
            assert_eq!(reply, refused("notJSON"), "{raw:?}");
        }
    });
}

#[test]
fn an_answer_that_passes_what_is_left_of_the_share_is_a_fault() {
    let calls = ["Quota/get", "Key/get"].map(|n| call(n, ACCOUNT, ""));
    on_loopback(async {
        let behind = Behind::new();
        behind.long(AT_THE_BOUND - ENTRY_AROUND);
        behind.later(9_500_000);
        let vault = behind.vault().await;
        let request = post(&asking(&calls.each_ref().map(String::as_str)));
        let reply = vault.ask_bytes(&request).await;
        assert!(reply.status == fault().status, "{}", reply.status);
        assert!(reply.body == fault().body, "{}", reply.status);
        let ran = ["login", "QuotaGet", "KeyGet"].map(|call| format!("{call} {ACCOUNT}"));
        assert_eq!(behind.calls(), ran);
    });
}

/// The methods of B5.6 and SCR-061.
const METHODS: [&str; 24] = [
    "Mailbox/get",
    "Mailbox/changes",
    "Mailbox/set",
    "EncryptedEmail/get",
    "EncryptedEmail/query",
    "EncryptedEmail/changes",
    "EncryptedEmail/set",
    "EncryptedEmail/import",
    "Thread/get",
    "EmailSubmission/get",
    "EmailSubmission/set",
    "Key/get",
    "Key/set",
    "Device/get",
    "Device/set",
    "Device/revoke",
    "Device/renewCert",
    "Alias/get",
    "Alias/set",
    "KeyLookup/query",
    "Feedback/set",
    "PushSubscription/get",
    "PushSubscription/set",
    "Quota/get",
];

/// Equal bytes but for `DPoP-Nonce`, which is always the same here, and `Date`, whose value [`Reply`] leaves out.
#[test]
fn inv_11_every_account_but_the_callers_gets_equal_bytes_and_no_handler() {
    const NOBODY: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        for name in METHODS {
            for other in [ME, NOBODY, "no id", "install"] {
                let request = post(&asking(&[&call(name, other, "")]));
                let reply = vault.ask_bytes(&request).await;
                assert_eq!(reply, answered(&error("forbidden")), "{name} {other}");
                // The login name is the caller's own.
                assert_eq!(behind.calls(), [format!("login {ACCOUNT}")]);
            }
        }
    });
}

#[test]
fn the_handlers_get_the_account_and_the_role_of_the_caller() {
    let own = |account| call("Quota/get", account, "");
    let install = call("Account/get", "install", "");
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        for (account, role) in [(ACCOUNT, "Member"), (OWNER, "Owner")] {
            let body = asking(&[&own(account), &install]);
            let reply = vault.ask_bytes(&post_as(account, &body)).await;
            assert_eq!(reply.status, "HTTP/1.1 200 OK");
            let calls = [
                format!("login {account}"),
                format!("QuotaGet {account}"),
                format!("install {role} {account}"),
            ];
            assert_eq!(behind.calls(), calls);
        }
    });
}

#[test]
fn inv_4_a_caller_who_has_ended_reads_no_login_and_runs_nothing() {
    let request = post(&asking(&[&call("Mailbox/set", ACCOUNT, "")]));
    on_loopback(async {
        let behind = Behind::new();
        behind.long(LONG);
        let limits = Limits {
            share: Duration::from_secs(30),
            ..Limits::START
        };
        let vault = behind.serving(&BESIDES, limits).await;
        let end = |ended| *vault.world.ended.lock().unwrap() = ended;
        for (ended, refusal) in endings() {
            end(Some(ended));
            for request in [&request, &get_session()] {
                assert_eq!(vault.ask_bytes(request).await, refusal, "{ended:?}");
            }
            assert_eq!(behind.calls(), [""; 0], "{ended:?}");
            end(None);

            // It ends while the request waits for its share.
            let first = stuck(&vault).await;
            behind.calls();
            vault.world.calls();
            let mut second = vault.connect().await;
            second.send(&request).await;
            vault.world.until(1, is_second_step).await;
            end(Some(ended));
            drop(first);
            assert_eq!(second.reply().await, refusal, "{ended:?}");
            assert_eq!(behind.calls(), [""; 0], "{ended:?}");
            end(None);
        }
    });
}

#[test]
fn the_session_and_using_agree() {
    /// The last text in a body, which is the state in both.
    fn last(reply: &Reply) -> String {
        reply.body.rsplit('"').nth(1).unwrap().to_owned()
    }
    let nothing = post(r#"{"using":[],"methodCalls":[]}"#);
    on_loopback(async {
        for bits in 0..16_u8 {
            let served = |at: usize| at == 0 || bits & (1 << (at - 1)) != 0;
            let besides: Vec<_> = (1..5)
                .filter(|at| served(*at))
                .map(|at| BESIDES[at - 1])
                .collect();
            let behind = Behind::new();
            let vault = behind.serving(&besides, Limits::START).await;
            let session = vault.ask_bytes(&get_session()).await;
            let state = last(&session);
            for (at, name) in NAMES.into_iter().enumerate() {
                let shown = session.body.contains(&format!(r#""{name}":"#));
                assert_eq!(shown, served(at), "{name} {}", session.body);
                let body = format!(r#"{{"using":["{name}"],"methodCalls":[]}}"#);
                let reply = vault.ask_bytes(&post(&body)).await;
                if shown {
                    let body = format!(r#"{{"methodResponses":[],"sessionState":"{state}"}}"#);
                    assert_eq!(reply, ok(&body), "{name}");
                } else {
                    assert_eq!(reply, refused("unknownCapability"), "{name}");
                }
            }

            behind.named(Some("bob"));
            let other = last(&vault.ask_bytes(&get_session()).await);
            assert_ne!(other, state);
            assert_eq!(last(&vault.ask_bytes(&nothing).await), other);
            behind.named(Some("alice"));
            assert_eq!(last(&vault.ask_bytes(&nothing).await), state);
        }
    });
}

#[test]
fn a_login_that_cannot_be_read_is_a_fault_and_nothing_ran() {
    on_loopback(async {
        let behind = Behind::new();
        behind.named(None);
        let vault = behind.vault().await;
        let set = asking(&[&call("Mailbox/set", ACCOUNT, "")]);
        for request in [post(&set), get_session()] {
            assert_eq!(vault.ask_bytes(&request).await, fault());
            assert_eq!(behind.calls(), [format!("login {ACCOUNT}")]);
        }
    });
}

#[test]
fn inv_7_nothing_of_a_request_or_a_login_is_in_the_log_or_in_another_answer() {
    const MARKER: &str = "zqapimarkerqz";
    // The sink is in place before the first request.
    logged("");
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        let argument = format!(r#","{MARKER}":"{MARKER}""#);
        let using = format!(r#"{{"using":["{MARKER}"],"methodCalls":[]}}"#);
        behind.named(Some(MARKER));
        for body in [
            asking(&[&call(MARKER, ACCOUNT, "")]),
            asking(&[&call("Mailbox/get", MARKER, "")]),
            asking(&[&call("Mailbox/get", ACCOUNT, &argument)]),
            asking(&[&call("Mailbox/changes", ACCOUNT, &argument)]),
            using,
            MARKER.into(),
            format!(r#"{{"using":[],"methodCalls":[],"{MARKER}":1}}"#),
        ] {
            let reply = format!("{:?}", vault.ask_bytes(&post(&body)).await);
            assert!(!reply.contains(MARKER), "{reply}");
        }
        behind.named(None);
        let reply = format!("{:?}", vault.ask_bytes(&post(&asking(&[]))).await);
        assert!(!reply.contains(MARKER), "{reply}");

        // The call id is in its own answer only, and the login name in the Session only, as `name` and `username`.
        behind.named(Some(MARKER));
        let quota = call("Quota/get", ACCOUNT, "");
        let calls = [quota.replace(r#""c0""#, &format!("{MARKER:?}")), quota];
        let body = asking(&calls.each_ref().map(String::as_str));
        let reply = vault.ask_bytes(&post(&body)).await;
        let own = format!(r#"["Quota/get",{{"x":""}},"{MARKER}"]"#);
        assert!(reply.body.contains(&own), "{reply:?}");
        assert_eq!(format!("{reply:?}").matches(MARKER).count(), 1);
        let session = vault.ask_bytes(&get_session()).await;
        assert_eq!(format!("{session:?}").matches(MARKER).count(), 2);
    });
    assert_eq!(logged(MARKER), 0);
}

/// SCR-091: that a proof leads to one cache rests on this.
#[test]
fn no_path_of_vault_auth_has_a_route_here() {
    use crate::callers::tests::fixture::{ENROLMENT_PATHS, paths_of_vault_auth};
    use crate::http::path;
    let mut enrolments = Vec::new();
    for target in paths_of_vault_auth() {
        let enrols = ENROLMENT_PATHS.contains(&target);
        if enrols {
            enrolments.push(target);
        }
        let uri = target.parse().unwrap();
        for method in [hyper::Method::GET, hyper::Method::POST] {
            assert!(
                matches!(path::route(&method, &uri), Err(Refusal::UnknownPath)),
                "{method} {target}: device route"
            );
            assert!(
                path::open(&method, &uri).is_none(),
                "{method} {target}: open auth route"
            );
            assert_eq!(
                path::enrol(&method, &uri).is_some(),
                enrols,
                "{method} {target}"
            );
        }
    }
    assert!(ENROLMENT_PATHS.iter().all(|path| enrolments.contains(path)));
}

#[test]
fn routes_of_later_cards_are_a_fault() {
    on_loopback(async {
        let behind = Behind::new();
        let vault = behind.vault().await;
        let request = Request::new("GET", "/jmap/ws");
        // There is no WebSocket yet, and the path is answered as one that is not known (OP-45).
        let unknown = r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#;
        assert_eq!(vault.ask(&request).await, problem("404 Not Found", unknown));
        assert_eq!(behind.calls(), [""; 0]);
    });
}
