#![forbid(unsafe_code)]
//! The Session as bytes, with its state (card T18b1; SCR-060, decision 2).

use inkfold_jmap::{
    BaseAddress, Caller, Capability, DeviceStanding, Handlers, RequestRefusal, Role, Served,
    WrittenSession, serve, session,
};
use inkfold_wire::{
    AccountId, Answer, Arguments, Budget, FixedBytes, MethodErrorType, Session, read, write,
};
use sha2::{Digest, Sha256};

const CORE: &str = "urn:ietf:params:jmap:core";
const NAMES: [(Capability, &str); 4] = [
    (Capability::Submission, "urn:ietf:params:jmap:submission"),
    (Capability::WebSocket, "urn:ietf:params:jmap:websocket"),
    (Capability::Crypto, "urn:x-inkfoldmail:crypto"),
    (Capability::Admin, "urn:x-inkfoldmail:admin"),
];
const ALL: [Capability; 4] = [
    Capability::Submission,
    Capability::WebSocket,
    Capability::Crypto,
    Capability::Admin,
];
const BASE: &str = "https://vault.example.org";
const ID: AccountId = AccountId([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
const STATE: &str = "_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI";

/// The example as it stands in SCR-060, on one line.
fn example() -> String {
    r#"{"capabilities":{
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
        .collect()
}

#[cfg(test)]
fn made(base: &str, id: AccountId, login: &str, served: &[Capability]) -> WrittenSession {
    let base = BaseAddress::new(base).unwrap();
    session(&base, id, login, &Served::new(served)).unwrap()
}

#[cfg(test)]
fn text(session: &WrittenSession) -> String {
    String::from_utf8(session.bytes.clone()).unwrap()
}

#[cfg(test)]
fn read_back(session: &WrittenSession) -> Session {
    let mut budget = Budget {
        bytes: 10_000,
        items: 100,
        depth: 10,
    };
    read(&session.bytes, &mut budget).unwrap()
}

/// The text of the state that belongs to these bytes, by the rule of SCR-060.
#[cfg(test)]
fn state_of(json: &str) -> String {
    let (front, state) = json.split_once(r#""state":""#).unwrap();
    assert_eq!(state.len(), 45);
    let hash = Sha256::digest(format!(r#"{front}"state":""}}"#));
    let quoted = write(&FixedBytes(hash.into())).unwrap();
    String::from_utf8(quoted).unwrap().trim_matches('"').into()
}

#[test]
fn the_example_of_scr_060_byte_for_byte_with_its_state() {
    let session = made(BASE, ID, "alice", &ALL);
    assert_eq!(text(&session), example());

    assert_eq!(example().replace(STATE, "").len(), 1063);
    assert_eq!(state_of(&example()), STATE);
    assert_eq!(
        write(&session.state).unwrap(),
        format!(r#""{STATE}""#).as_bytes()
    );
}

/// All 16 sets: what is not served stands nowhere, core always stands, and the state fits the bytes.
#[test]
fn the_session_names_core_and_exactly_what_is_served() {
    for bits in 0..16_u8 {
        let on = |at: usize| bits & (1 << at) != 0;
        let served: Vec<_> = (0..4).filter(|at| on(*at)).map(|at| NAMES[at].0).collect();
        let session = made(BASE, ID, "alice", &served);
        let json = text(&session);

        let count = |name: &str| json.matches(&format!(r#""{name}":"#)).count();
        assert_eq!(count(CORE), 1, "{json}");
        for (at, (capability, name)) in NAMES.into_iter().enumerate() {
            // In `capabilities`, and for these two in `accountCapabilities` and `primaryAccounts` as well.
            let places = match capability {
                Capability::Submission | Capability::Crypto => 3,
                Capability::WebSocket | Capability::Admin => 1,
            };
            assert_eq!(
                count(name),
                if on(at) { places } else { 0 },
                "{name} {json}"
            );
        }
        let parts = read_back(&session);
        assert!(parts.capabilities.core.is_some());
        assert_eq!(parts.capabilities.submission.is_some(), on(0));
        assert_eq!(parts.capabilities.websocket.is_some(), on(1));
        assert_eq!(parts.capabilities.crypto.is_some(), on(2));
        assert_eq!(parts.capabilities.admin.is_some(), on(3));

        assert!(json.ends_with(&format!(r#""state":"{}"}}"#, state_of(&json))));
        assert_eq!(parts.state, session.state);
        assert_eq!(write(&parts).unwrap(), session.bytes);
    }
}

struct NoHandlers;

impl Handlers for NoHandlers {
    fn handle(
        &mut self,
        _: inkfold_jmap::AllowedCall<'_>,
        _: Arguments,
    ) -> Result<Answer, MethodErrorType> {
        Err(MethodErrorType::ServerFail)
    }
}

#[test]
fn using_may_name_core_and_exactly_what_the_session_shows() {
    let caller = Caller {
        account: "00010203-0405-0607-0809-0a0b0c0d0e0f",
        role: Role::Member,
        device: DeviceStanding::Registered,
    };
    let refusal = |served: &Served, name: &str| {
        let body = format!(r#"{{"using":["{name}"],"methodCalls":[]}}"#);
        let mut budget = Budget {
            bytes: 1_000,
            items: 10,
            depth: 5,
        };
        let names = served.names();
        serve(caller, body.as_bytes(), &mut budget, names, &mut NoHandlers).err()
    };
    let unknown = Some(RequestRefusal::UnknownCapability);

    let nothing = Served::new(&[]);
    assert_eq!(refusal(&nothing, CORE), None);
    for (capability, name) in NAMES {
        assert_eq!(refusal(&nothing, name), unknown, "{name}");
        let one = Served::new(&[capability]);
        assert_eq!(refusal(&one, CORE), None, "{name}");
        for (_, other) in NAMES {
            let expected = if other == name { None } else { unknown };
            assert_eq!(refusal(&one, other), expected, "{name} {other}");
        }
    }
}

#[test]
fn a_login_name_with_any_text_is_read_back_as_it_was() {
    for login in ["a\"b\\c", "zoë", "名前", "a\nb\u{0}", ""] {
        let session = made(BASE, ID, login, &ALL);
        let parts = read_back(&session);
        assert_eq!(parts.username, login);
        assert_eq!(parts.account.name, login);
        assert!(text(&session).contains(&state_of(&text(&session))));
    }
}

#[test]
fn the_state_changes_with_each_input_and_not_between_two_calls() {
    let first = made(BASE, ID, "alice", &ALL);
    let again = made(BASE, ID, "alice", &ALL);
    assert_eq!(first.state, again.state);
    assert_eq!(first.bytes, again.bytes);

    let others = [
        made(BASE, ID, "alicf", &ALL),
        made("https://vault.example.com", ID, "alice", &ALL),
        made(BASE, AccountId([7; 16]), "alice", &ALL),
        made(BASE, ID, "alice", &ALL[..3]),
    ];
    for other in others {
        assert_ne!(first.state, other.state);
    }
}

#[test]
fn every_address_starts_with_the_base_address() {
    for authority in [
        "vault.example.org",
        "vault",
        "xn--bcher-kva.example",
        "192.0.2.7",
        "192.0.2.7:8443",
        "vault.7.example",
        "0x1.example.org",
        "vault.0xg",
        "vault.7a",
        "[2001:db8::1]",
        "vault.example.org:8443",
        "vault.example.org:80",
        "vault.example.org:1",
        "vault.example.org:65535",
        "[2001:db8::7]",
        "[2001:db8::7]:8443",
    ] {
        let text = format!("https://{authority}");
        assert_eq!(BaseAddress::new(&text).unwrap().to_text(), text);
        let parts = read_back(&made(&text, ID, "alice", &ALL));
        assert_eq!(parts.api_url, format!("https://{authority}/jmap"));
        let websocket = parts.capabilities.websocket.unwrap();
        assert_eq!(websocket.url, format!("wss://{authority}/jmap/ws"));
        assert_eq!(
            parts.upload_url,
            format!("https://{authority}/jmap/upload/{{accountId}}")
        );
        assert_eq!(
            parts.download_url,
            format!("https://{authority}/jmap/download/{{accountId}}/{{blobId}}/{{type}}/{{name}}")
        );
    }
}

#[test]
fn a_base_address_in_another_form_is_refused() {
    for address in [
        "",
        "vault.example.org",
        "http://vault.example.org",
        "wss://vault.example.org",
        "HTTPS://vault.example.org",
        "https://Vault.example.org",
        "https://",
        "https://:8443",
        "https://vault.example.org/",
        "https://vault.example.org/mail",
        "https://vault.example.org?a",
        "https://vault.example.org#a",
        "https://user@vault.example.org",
        "https://{accountId}.example.org",
        "https://b\u{fc}cher.example",
        "https://vault_1.example.org",
        " https://vault.example.org",
        "https://vault.example.org\n",
        "https://vault..example.org",
        "https://.example.org",
        "https://vault.example.org.",
        // The default port, and what is no port in its one form.
        "https://vault.example.org:443",
        "https://vault.example.org:",
        "https://vault.example.org:0",
        "https://vault.example.org:08443",
        "https://vault.example.org:+8443",
        "https://vault.example.org:65536",
        "https://vault.example.org:84:43",
        "https://2001:db8::7",
        "https://[2001:db8::7",
        "https://[2001:DB8::7]",
        "https://[2001:db8:0::7]",
        "https://[2001:db8::7]:443",
        "https://[2001:db8::7]8443",
        "https://[fe80::1%25en0]",
        "https://[192.0.2.7]",
        // A URL parser reads these as an IPv4 address, and writes them in another way or refuses them.
        "https://192.0.2",
        "https://192.0.2.07",
        "https://192.0.2.256",
        "https://3221225991",
        "https://0x7f000001",
        "https://example.0x1",
        "https://example.0x",
        "https://example.0xaf",
        "https://a.5",
        "https://a.5:8443",
        // IPv4 inside IPv6 has two texts.
        "https://[::ffff:192.0.2.1]",
        "https://[::ffff:c000:201]",
    ] {
        assert!(BaseAddress::new(address).is_none(), "{address:?}");
    }
}
