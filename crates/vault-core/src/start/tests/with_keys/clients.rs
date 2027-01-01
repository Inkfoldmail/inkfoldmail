//! The clients joined (cards T20d3 and T28e3): requests over TLS against [`run`] in a process of its own, confined on
//! Linux, with a real `system.db`, the real store and the fake `vault-auth` of T22d4a, which runs here. The client
//! signs its proofs as the gate's tests do. The link's test edge delivers the mail.

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use inkfold_store::{AuthContext, FirstKeys, MessageStore, NewDevice, Role};
use inkfold_wire::{
    AccountId, AccountQueryAnswer, Budget, Bytes, Call, InviteSetAnswer, Session, read,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::link::{Edge, Record, Said, accounts, free_port, older, store};
use super::*;
use crate::callers::tests::fixture::{
    ANNA, ANNAS, API, ENROLMENT_PATHS, OWNER, OWNERS, PHONE, Reply, Route, SESSION, State, Token,
    Vault as Signer, Who, paths_of_vault_auth, public, says, sha256, system_db,
};
use crate::http::tls::tests::{Known, VALID, certificate};
use crate::logins::fake::Fake;

/// A vault with two members, the fake `vault-auth` and the ports.
struct Served {
    home: Home,
    started: Started,
    client: u16,
    link: u16,
    state: Arc<Mutex<State>>,
    fake: Fake,
}

/// The owner and Anna, each with a phone, mailboxes and keys, in a real `system.db` and real account databases.
fn members() -> Home {
    let home = Home::new();
    for account in ACCOUNTS {
        let data = fs::canonicalize(home.path("data")).unwrap();
        let path = database_path(&data, AccountUuid([account; 16]));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    fs::remove_file(home.path("data/system.db")).unwrap();
    let data = fs::canonicalize(home.path("data")).unwrap();
    drop(system_db(&data.join("system.db")));
    let (store, data) = store(&home);
    let create = CreateAccount::made_by_vault_core(Arc::clone(&store));
    for who in [ANNAS, OWNERS] {
        let account = AccountUuid(who.account);
        let path = database_path(&data, account);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert_eq!(create.create(account, 10_000_000), Created::Made);
        let auth = AuthContext::made_by_vault_core(account);
        let handle = store.account(account, &auth).ok().unwrap();
        handle.add_mailbox(Role::Inbox, b"name").unwrap();
        handle.add_mailbox(Role::Junk, b"name").unwrap();
        let keys = FirstKeys {
            device: NewDevice {
                id: who.device,
                pubkey: public(who.seed),
            },
            signed_device_list: &who.account[..1],
            wrapped_arks: &[1; 213],
            wrapped_openpgp: &[1; 97],
            wrapped_mek: &[1; 126],
            wrapped_thread_hmac: &[1; 132],
            wrapped_aik: &[1; 124],
            enrolment_binding: &[1; 244],
        };
        handle.enrol(&keys, SystemTime::now()).ok().unwrap();
    }
    home
}

/// What `vault-auth` knows of the two phones.
fn auth() -> (Arc<Mutex<State>>, Fake) {
    let state = Arc::new(Mutex::new(State::default()));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    {
        let mut state = state.lock().unwrap();
        let mut devices = HashMap::new();
        for who in [ANNAS, OWNERS] {
            devices.insert(who.device, (who.account, public(who.seed)));
            let token = Token {
                account: who.account,
                device: who.device,
                key: public(who.seed),
                end: now.as_secs() + 900,
                from_login: true,
                first_use: true,
            };
            state.tokens.insert(sha256(who.token.as_bytes()), token);
        }
        state.devices = devices;
    }
    let script = Arc::clone(&state);
    let fake = Fake::new(move |question| says(&script, question));
    (state, fake)
}

/// A started vault with its members, and no more waited for than these variables ask.
fn launch(home: Home, variables: &[(&str, &str)]) -> Served {
    let (state, mut fake) = auth();
    // Where the sandbox of the child lets it connect: the socket in the folder `auth-core` of the home.
    let socket = home.path("auth-core/socket");
    fs::rename(&fake.socket, &socket).unwrap();
    fake.socket = socket;
    let (client, link) = (free_port(), free_port());
    let (client_port, link_port) = (client.to_string(), link.to_string());
    let mut all = vec![
        (CLIENT_PORT, client_port.as_str()),
        (PORT, link_port.as_str()),
    ];
    all.extend_from_slice(variables);
    let started = start(&home, &all);
    Served {
        home,
        started,
        client,
        link,
        state,
        fake,
    }
}

/// [`launch`], and health says `serving`.
fn served(variables: &[(&str, &str)]) -> Served {
    let mut vault = launch(members(), variables);
    serves(&vault.home, &mut vault.started);
    vault
}

impl Served {
    fn healthy(&mut self, state: &str) {
        let body = format!("{{\"state\":\"{state}\"}}");
        until(state, || {
            let ended = self.started.child.try_wait().unwrap();
            assert!(ended.is_none(), "{}", self.started.log());
            let answer = self.home.health("GET /healthz");
            answer.is_some_and(|answer| answer.ends_with(&body))
        });
    }

    fn refused(&self) -> bool {
        TcpStream::connect(("127.0.0.1", self.client)).is_err()
    }

    /// A connection with TLS to the clients' port, with these bytes sent.
    fn begin(&self, bytes: &[u8]) -> StreamOwned<ClientConnection, TcpStream> {
        let shown = certificate(crate::http::tls::tests::CLIENT_KEY, VALID);
        let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Known(shown)))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from("vault.example.org").unwrap();
        let tls = ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", self.client)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut stream = StreamOwned::new(tls, tcp);
        stream.write_all(bytes).unwrap();
        stream.flush().unwrap();
        stream
    }

    /// One request over TLS, and its answer: the status and fields, and the bytes of the body.
    fn send(&self, bytes: &[u8]) -> (Reply, Vec<u8>) {
        let mut stream = self.begin(bytes);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).expect("no answer");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().strip_prefix("HTTP/1.1 ").unwrap();
        let fields: Vec<(String, String)> = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").unwrap();
                (name.to_ascii_lowercase(), value.to_owned())
            })
            .collect();
        let length = fields.iter().find(|(name, _)| name == "content-length");
        let mut body = vec![0; length.map_or(0, |(_, value)| value.parse().unwrap())];
        stream.read_exact(&mut body).unwrap();
        let reply = Reply {
            status: status.to_owned(),
            fields,
            body: String::from_utf8_lossy(&body).into_owned(),
        };
        (reply, body)
    }

    /// A request with a good proof: first without a nonce, then with the one that came back.
    fn ask(&self, who: Who, route: Route<'_>) -> (Reply, Vec<u8>) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let signed = |nonce: Option<&str>| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let jti = format!("jti-t20d3-{}", NEXT.fetch_add(1, SeqCst));
            Signer::signed_at(who, who.seed, route, nonce, now.as_secs(), &jti)
        };
        let (first, _) = self.send(&signed(None));
        assert_eq!(first.said(), "401 use_dpop_nonce nonce", "{}", route.path);
        let nonce = first.nonce().unwrap().to_owned();
        self.send(&signed(Some(&nonce)))
    }

    /// One request with a good proof and no second try.
    fn ask_once(&self, who: Who, route: Route<'_>) -> (Reply, Vec<u8>) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let jti = format!("jti-once-{}-{}", route.path, now.as_nanos());
        self.send(&Signer::signed_at(
            who,
            who.seed,
            route,
            None,
            now.as_secs(),
            &jti,
        ))
    }

    /// The methods `calls`, as the API hears them.
    fn api(&self, who: Who, calls: &str) -> (Reply, Vec<u8>) {
        let body = format!(
            r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[{calls}]}}"#
        );
        self.ask(who, Route { body: &body, ..API })
    }

    /// The bytes that the account has used, by `Quota/get`.
    fn used(&self, who: Who) -> String {
        let call = format!(
            r#"["Quota/get",{{"accountId":"{}","ids":null}},"q"]"#,
            who.id()
        );
        let (reply, _) = self.api(who, &call);
        let at = reply
            .body
            .find(r#""used":"#)
            .unwrap_or_else(|| panic!("{}", reply.body));
        let rest = &reply.body[at + 7..];
        rest[..rest.find([',', '}']).unwrap()].to_owned()
    }

    /// INV-7: no id, login, token, path or address of a peer in the log (T20d3, test 14). [`Started::log`] has looked
    /// for the ids of [`ACCOUNTS`] and for the home's path.
    fn log_is_clean(&self) {
        let log = self.started.log();
        for who in [ANNAS, OWNERS] {
            for id in [who.account, who.device] {
                let hex = hex(&id[..4]);
                assert!(!log.contains(&hex), "{log}");
            }
            assert!(!log.contains(who.token), "{log}");
            assert!(!log.contains(&who.id()), "{log}");
        }
        for never in ["@example.org", "127.0.0.1", "/jmap", "/auth/", "/enrol/"] {
            assert!(!log.contains(never), "{never}: {log}");
        }
    }
}

fn upload<'a>(path: &'a str, body: &'a str) -> Route<'a> {
    Route {
        method: "POST",
        path,
        kind: "application/octet-stream",
        body,
    }
}

fn get(path: &str) -> Route<'_> {
    Route {
        method: "GET",
        path,
        kind: "",
        body: "",
    }
}

/// The path of a download.
fn download(account: &str, blob: &str) -> String {
    format!("/jmap/download/{account}/{blob}/application%2Foctet-stream/blob")
}

/// The first text of the member `name` in an answer.
fn member(body: &str, name: &str) -> String {
    let after = body.split(&format!(r#""{name}":""#)).nth(1);
    let after = after.unwrap_or_else(|| panic!("no {name}: {body}"));
    after.split('"').next().unwrap().to_owned()
}

#[test]
fn a_session_and_an_api_call_over_tls() {
    let vault = served(&[]);
    for (who, login) in [(ANNAS, "a@example.org"), (OWNERS, "o@example.org")] {
        let (session, _) = vault.ask(who, SESSION);
        assert_eq!(session.said(), "200 - nonce");
        let body = &session.body;
        assert!(body.contains(&who.id()), "{body}");
        assert_eq!(member(body, "username"), login);
        // One address for the proofs and for what the Session says.
        assert_eq!(member(body, "apiUrl"), "https://vault.example.org/jmap");
        for served in ["core", "submission", "crypto"] {
            assert!(body.contains(&format!(":{served}\"")), "{served}: {body}");
        }
        let session: Session = read(body.as_bytes(), &mut administration_budget()).unwrap();
        assert!(session.capabilities.admin.is_some());
        assert!(session.capabilities.websocket.is_none());
        assert_eq!(session.account_id.to_text(), who.id());
        // A real method of the store, and one that this version does not have.
        let mailboxes = format!(
            r#"["Mailbox/get",{{"accountId":"{}","ids":null}},"m"]"#,
            who.id()
        );
        let (reply, _) = vault.api(who, &mailboxes);
        assert!(reply.body.contains(r#""inbox""#), "{}", reply.body);
        let account = who.id();
        let set = format!(
            r#"["Key/set",{{"accountId":"{account}","ifUnchanged":{{}},"update":{{}}}},"k"]"#
        );
        let (reply, _) = vault.api(who, &set);
        assert!(reply.body.contains("unknownMethod"), "{}", reply.body);

        let get = format!(
            r#"["Key/get",{{"accountId":"{account}","ids":null,"properties":["signedDeviceList","submissionKey"]}},"k"]"#
        );
        let (reply, _) = vault.api(who, &get);
        assert_eq!(reply.said(), "200 - nonce");
        let (responses, _) = reply
            .body
            .strip_prefix(r#"{"methodResponses":["#)
            .unwrap()
            .rsplit_once(r#"],"sessionState":"#)
            .unwrap();
        let signed = Bytes(who.account[..1].to_vec()).to_text();
        assert_eq!(
            responses,
            format!(
                r#"["Key/get",{{"accountId":"{account}","list":[{{"id":"singleton","submissionKey":null,"signedDeviceList":"{signed}"}}],"notFound":[]}},"k"]"#
            )
        );

        let devices = format!(
            r#"["Device/get",{{"accountId":"{account}","ids":null,"properties":["revoked","encName"]}},"d"]"#
        );
        let (reply, _) = vault.api(who, &devices);
        assert_eq!(reply.said(), "200 - nonce");
        let (responses, _) = reply
            .body
            .strip_prefix(r#"{"methodResponses":["#)
            .unwrap()
            .rsplit_once(r#"],"sessionState":"#)
            .unwrap();
        let device = hex(&who.device);
        assert_eq!(
            responses,
            format!(
                r#"["Device/get",{{"accountId":"{account}","list":[{{"id":"{device}","encName":null,"revoked":false}}],"notFound":[]}},"d"]"#
            )
        );
        rename_and_clear_device_over_tls(&vault, who);
    }
    invites_at_the_administration_door(&vault);
    vault.log_is_clean();
}

fn administration_budget() -> Budget {
    Budget {
        bytes: 32_768,
        items: 4_096,
        depth: 16,
    }
}

fn administration_call(vault: &Served, who: Who, using: &str, call: &str) -> Call {
    let body = format!(r#"{{"using":[{using}],"methodCalls":[{call}]}}"#);
    let (reply, _) = vault.ask(who, Route { body: &body, ..API });
    assert!(reply.status.starts_with("200 "), "{}", reply.said());
    assert!(reply.nonce().is_some());
    let (entry, _) = reply
        .body
        .strip_prefix(r#"{"methodResponses":["#)
        .unwrap()
        .rsplit_once(r#"],"sessionState":"#)
        .unwrap();
    read(entry.as_bytes(), &mut administration_budget()).unwrap()
}

fn account_query(vault: &Served, who: Who, admin: &str, members: &str) -> AccountQueryAnswer {
    let call = format!(r#"["Account/query",{{"accountId":"install"{members}}},"q"]"#);
    let Call(name, args, id) = administration_call(vault, who, admin, &call);
    assert_eq!((name.as_str(), id.as_str()), ("Account/query", "q"));
    args.into_type().unwrap()
}

fn account_query_refusals(vault: &Served, admin: &str, crypto: &str) {
    for (using, account, members, wanted) in [
        (crypto, "install".to_owned(), "", "unknownMethod"),
        (admin, OWNERS.id(), "", "unknownMethod"),
        (admin, ANNAS.id(), "", "unknownMethod"),
        (
            admin,
            "install".to_owned(),
            r#","limit":0"#,
            "invalidArguments",
        ),
    ] {
        let call = format!(r#"["Account/query",{{"accountId":"{account}"{members}}},"q"]"#);
        let Call(name, args, id) = administration_call(vault, OWNERS, using, &call);
        assert_eq!(
            (name.as_str(), args.text("type"), id.as_str()),
            ("error", Some(wanted), "q")
        );
    }
}

fn invite_call(account: &str, number: u8, role: &str) -> String {
    let id = AccountId([number; 16]).to_text();
    let key = Bytes(vec![number; 32]).to_text();
    format!(
        r#"["Invite/set",{{"accountId":"{account}","create":{{"x":{{"accountUuid":"{id}","inviteKey":"{key}","login":"i{number}@example.org","role":"{role}","quotaBytes":9,"outboundPerDay":5,"expiresIn":120}}}}}},"i"]"#
    )
}

fn invites_at_the_administration_door(vault: &Served) {
    const ADMIN: &str = r#""urn:x-inkfoldmail:admin""#;
    const CRYPTO: &str = r#""urn:x-inkfoldmail:crypto""#;
    let target = [0x5a; 16];
    let create = invite_call("install", target[0], "member");
    account_query_refusals(vault, ADMIN, CRYPTO);
    invite_refusals(vault, target[0], &create, ADMIN, CRYPTO);
    invite_with_browser_credentials_only(vault, ADMIN, &create);
    invite_lifecycle(vault, target, &create, ADMIN);
    invite_reach(vault, ADMIN);
}

fn invite_refusals(vault: &Served, number: u8, create: &str, admin: &str, crypto: &str) {
    for (who, using, call, wanted) in [
        (OWNERS, crypto, create.to_owned(), "unknownMethod"),
        (
            OWNERS,
            admin,
            invite_call(&OWNERS.id(), number, "member"),
            "unknownMethod",
        ),
        (
            OWNERS,
            admin,
            invite_call(&ANNAS.id(), number, "member"),
            "unknownMethod",
        ),
        (ANNAS, admin, create.to_owned(), "forbidden"),
        (
            OWNERS,
            admin,
            r#"["Account/get",{"accountId":"install","ids":null},"i"]"#.to_owned(),
            "unknownMethod",
        ),
        (
            OWNERS,
            admin,
            r#"["Device/revoke",{"accountId":"install","ids":[]},"i"]"#.to_owned(),
            "unknownMethod",
        ),
        (
            OWNERS,
            &format!("{admin},{crypto}"),
            r#"["Device/revoke",{"accountId":"install","ids":[]},"i"]"#.to_owned(),
            "forbidden",
        ),
    ] {
        let Call(name, entry, id) = administration_call(vault, who, using, &call);
        assert_eq!(
            (name.as_str(), entry.text("type"), id.as_str()),
            ("error", Some(wanted), "i")
        );
    }
}

fn invite_with_browser_credentials_only(vault: &Served, admin: &str, call: &str) {
    let body = format!(r#"{{"using":[{admin}],"methodCalls":[{call}]}}"#);
    // The native listener has no web identity. A browser cookie supplies neither a device token nor a proof.
    let request = format!(
        "POST /jmap HTTP/1.1\r\nHost: vault.example.org\r\nCookie: session=browser-only-fixture\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len(),
    );
    let (reply, body) = vault.send(request.as_bytes());
    assert!(reply.status.starts_with("401 "), "{}", reply.said());
    assert_eq!(
        reply.field("www-authenticate"),
        Some(r#"DPoP algs="EdDSA""#)
    );
    assert!(reply.nonce().is_none());
    assert_eq!(body, [] as [u8; 0]);
}

fn invite_rows(vault: &Served, target: [u8; 16]) -> [u32; 4] {
    open_database(&vault.home.path("data/system.db"))
        .unwrap()
        .query_row(
            "SELECT (SELECT count(*) FROM account WHERE uuid=?1), \
             (SELECT count(*) FROM address WHERE account_uuid=?1), \
             (SELECT count(*) FROM invite WHERE account_uuid=?1), \
             (SELECT count(*) FROM audit WHERE target=?1)",
            [target],
            |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
        )
        .unwrap()
}

fn invite_lifecycle(vault: &Served, target: [u8; 16], create: &str, admin: &str) {
    let db = open_database(&vault.home.path("data/system.db")).unwrap();
    assert_eq!(invite_rows(vault, target), [0, 0, 0, 0]);

    let Call(name, entry, id) = administration_call(vault, OWNERS, admin, create);
    assert_eq!((name.as_str(), id.as_str()), ("Invite/set", "i"));
    let result: InviteSetAnswer = entry.into_type().unwrap();
    let created = result.created.values().next().unwrap();
    assert_eq!(result.created.len(), 1);
    assert!(result.not_created.is_empty());
    assert_eq!(created.id, AccountId(target));
    assert_eq!(invite_rows(vault, target), [1, 1, 1, 1]);
    let list = account_query(vault, OWNERS, admin, "");
    assert_eq!(
        list.ids,
        [AccountId(OWNER), AccountId(target), AccountId(ANNA)]
    );
    assert_eq!(list.total.get(), 3);
    let page = account_query(vault, OWNERS, admin, r#","position":1,"limit":1"#);
    assert_eq!(page.ids, [AccountId(target)]);
    assert_eq!(page.position.get(), 1);
    assert_eq!(page.total.get(), 3);
    let member = account_query(vault, ANNAS, admin, "");
    assert_eq!(member.ids, [AccountId(ANNA)]);
    assert_eq!(member.total.get(), 1);
    assert_eq!(invite_rows(vault, target), [1, 1, 1, 1]);
    let expires: i64 = db
        .query_row(
            "SELECT expires FROM invite WHERE account_uuid=?1",
            [target],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(created.expires.get(), u64::try_from(expires).unwrap());
    assert!(!database_path(&vault.home.path("data"), AccountUuid(target)).exists());

    let destroy = format!(
        r#"["Invite/set",{{"accountId":"install","destroy":["{}"]}},"i"]"#,
        created.id.to_text()
    );
    let Call(name, entry, _) = administration_call(vault, OWNERS, admin, &destroy);
    assert_eq!(name, "Invite/set");
    let result: InviteSetAnswer = entry.into_type().unwrap();
    assert_eq!(result.destroyed, [AccountId(target)]);
    assert_eq!(invite_rows(vault, target), [0, 0, 0, 2]);
    let audit: String = db.query_row(
        "SELECT group_concat(action, ',') FROM (SELECT action FROM audit WHERE actor=?1 AND target=?2 ORDER BY seq)",
        [OWNER, target],
        |row| row.get(0),
    ).unwrap();
    assert_eq!(audit, "inviteMade,inviteWithdrawn");
}

fn invite_reach(vault: &Served, admin: &str) {
    vault
        .home
        .sql("UPDATE account SET role='admin' WHERE login='a@example.org'");
    let list = account_query(vault, ANNAS, admin, "");
    assert_eq!(list.ids, [AccountId(OWNER), AccountId(ANNA)]);
    assert_eq!(list.total.get(), 2);
    for (role, number) in [("member", 0x5b), ("admin", 0x5c), ("owner", 0x5d)] {
        let Call(name, entry, _) =
            administration_call(vault, ANNAS, admin, &invite_call("install", number, role));
        assert_eq!(name, "Invite/set");
        let result: InviteSetAnswer = entry.into_type().unwrap();
        if role == "member" {
            assert_eq!(
                result.created.values().next().unwrap().id,
                AccountId([number; 16])
            );
        } else {
            assert_eq!(invite_rows(vault, [number; 16]), [0, 0, 0, 0]);
            assert!(result.created.is_empty());
            assert_eq!(
                result.not_created.values().next(),
                Some(&inkfold_wire::SetError::Only(
                    inkfold_wire::SetErrorName::Forbidden
                ))
            );
        }
    }
}

fn rename_and_clear_device_over_tls(vault: &Served, who: Who) {
    let account = who.id();
    let device = hex(&who.device);
    let encrypted_name = Bytes(who.account[..1].to_vec()).to_text();
    for encoded_name in [format!(r#""{encrypted_name}""#), "null".into()] {
        let set = format!(
            r#"["Device/set",{{"accountId":"{account}","update":{{"{device}":{{"encName":{encoded_name}}}}}}},"s"]"#
        );
        let (reply, _) = vault.api(who, &set);
        assert_eq!(reply.said(), "200 - nonce");
        let expected = format!(
            r#"["Device/set",{{"accountId":"{account}","updated":{{"{device}":null}},"notUpdated":{{}}}},"s"]"#
        );
        assert!(reply.body.contains(&expected), "{}", reply.body);
        let get = format!(
            r#"["Device/get",{{"accountId":"{account}","ids":["{device}"],"properties":["encName"]}},"d"]"#
        );
        let (reply, _) = vault.api(who, &get);
        assert_eq!(reply.said(), "200 - nonce");
        let expected = format!(
            r#"["Device/get",{{"accountId":"{account}","list":[{{"id":"{device}","encName":{encoded_name}}}],"notFound":[]}},"d"]"#
        );
        assert!(reply.body.contains(&expected), "{}", reply.body);
    }
}

#[test]
fn a_delivered_message_is_downloaded_by_its_owner() {
    let vault = served(&[]);
    let record = Record::new(1, ANNA[0]);
    assert_eq!(Edge::up(vault.link).deliver(&record), Said::Ack(1));
    let id = ANNAS.id();
    let query = format!(r#"["EncryptedEmail/query",{{"accountId":"{id}"}},"q"]"#);
    let (reply, _) = vault.api(ANNAS, &query);
    let email = reply.body.split(r#""ids":[""#).nth(1).expect("an id");
    let email = email.split('"').next().unwrap();
    let fetch = format!(r#"["EncryptedEmail/get",{{"accountId":"{id}","ids":["{email}"]}},"g"]"#);
    let (reply, _) = vault.api(ANNAS, &fetch);
    let blob = member(&reply.body, "blobId");
    let (reply, bytes) = vault.ask(ANNAS, get(&download(&id, &blob)));
    assert_eq!(reply.said(), "200 - nonce");
    assert!(bytes == record.body(), "{} bytes", bytes.len());
    vault.log_is_clean();
}

/// The status and the bytes that Anna gets.
fn one(vault: &Served, route: Route<'_>) -> (String, Vec<u8>) {
    let (reply, bytes) = vault.ask(ANNAS, route);
    (reply.status, bytes)
}

#[test]
fn inv_11_the_matrix_on_the_running_server() {
    let vault = served(&[]);
    let record = Record::new(1, OWNER[0]);
    assert_eq!(Edge::up(vault.link).deliver(&record), Said::Ack(1));
    let (anna, owner) = (ANNAS.id(), OWNERS.id());
    let nobody = inkfold_wire::AccountId([0x99; 16]).to_text();
    let fetch = format!(r#"["EncryptedEmail/get",{{"accountId":"{owner}","ids":["e1"]}},"g"]"#);
    let (reply, _) = vault.api(OWNERS, &fetch);
    let blob = member(&reply.body, "blobId");

    // The Session is that of the token.
    let (session, _) = vault.ask(ANNAS, SESSION);
    assert!(!session.body.contains(&owner), "{}", session.body);
    // The API: another account and no account are one answer.
    for (method, arguments) in [
        ("Mailbox/get", ""),
        ("EncryptedEmail/query", ""),
        ("Quota/get", ""),
        ("Key/get", r#","ids":null"#),
        ("Device/get", r#","ids":null"#),
        ("Device/set", r#","update":{}"#),
    ] {
        let of = |id: &str| {
            let call = format!(r#"["{method}",{{"accountId":"{id}"{arguments}}},"c"]"#);
            let (reply, bytes) = vault.api(ANNAS, &call);
            (reply.status, bytes)
        };
        let other = of(&owner);
        assert!(other == of(&nobody), "{method}");
        let text = String::from_utf8_lossy(&other.1).into_owned();
        assert!(text.contains(r#""forbidden""#), "{method}: {text}");
    }
    // Upload into, and download from, the other account's path.
    let used = vault.used(OWNERS);
    let to = |id: &str| one(&vault, upload(&format!("/jmap/upload/{id}"), "0123456789"));
    let (other, none) = (to(&owner), to(&nobody));
    assert!(other == none, "{other:?}");
    assert!(!other.0.starts_with('2'), "{other:?}");
    assert_eq!(vault.used(OWNERS), used);
    let unknown = "b0".repeat(16);
    // Her own path: another account's blob and no blob are one answer.
    let nothing = one(&vault, get(&download(&anna, &unknown)));
    assert!(nothing.0.starts_with("404"), "{nothing:?}");
    assert_eq!(one(&vault, get(&download(&anna, &blob))), nothing);
    // Another account's path: its blob, no blob and no account are one answer.
    let closed = one(&vault, get(&download(&owner, &blob)));
    assert!(!closed.0.starts_with('2'), "{closed:?}");
    for (account, blob) in [(&owner, &unknown), (&nobody, &blob)] {
        assert!(
            one(&vault, get(&download(account, blob))) == closed,
            "{account} {blob}"
        );
    }
    // The owner has the message all the while.
    let (reply, bytes) = vault.ask(OWNERS, get(&download(&owner, &blob)));
    assert_eq!(reply.said(), "200 - nonce");
    assert!(bytes == record.body());
    vault.log_is_clean();
}

fn hex(bytes: &[u8]) -> String {
    let byte =
        |byte: &u8| [byte >> 4, byte & 15].map(|half| char::from_digit(half.into(), 16).unwrap());
    bytes.iter().flat_map(byte).collect()
}

#[test]
fn a_live_link_does_not_admit_enrolment_with_two_configured_pins() {
    use inkfold_tenancy::system::{
        AccountId, DeviceId, InviteScope, Lifetime, NewInvite, QuotaLimit, Role, SystemDb,
    };
    use inkfold_wire::{FixedBytes, RegistrationStart, write};

    const INVITE: u8 = 0x41;
    const PATH: &str = "/enrol/password/start";

    let home = members();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let system = SystemDb::open(&home.path("data/system.db")).unwrap();
    let invite = NewInvite {
        account: AccountId([INVITE; 16]),
        has_folder: false,
        key: public(INVITE),
        login: "b@example.org".to_owned(),
        role: Role::Member,
        quota: QuotaLimit::new(1 << 30).unwrap(),
        outbound_per_day: QuotaLimit::new(1).unwrap(),
        lifetime: Lifetime::new(3_600).unwrap(),
    };
    let owner = InviteScope::new(&system, AccountId(OWNER), DeviceId(OWNERS.device));
    owner
        .set_invites(
            &[invite],
            &[],
            i64::try_from(now.as_secs()).unwrap(),
            |made, _| {
                assert!(made[0].is_ok());
                true
            },
        )
        .unwrap();
    drop(system);

    let mut vault = launch(home, &[(TWO_EDGES, "1")]);
    serves(&vault.home, &mut vault.started);
    let mut edge = Edge::up(vault.link);
    // A delivery on the authenticated link proves the vault is already past Welcome.
    assert_eq!(edge.deliver(&Record::new(1, ANNA[0])), Said::Ack(1));

    let body = write(&RegistrationStart {
        registration_request: FixedBytes([8; 32]),
    })
    .unwrap();
    let send = |nonce| {
        let proof =
            crate::http::enrolment_proof(INVITE, INVITE, "POST", PATH, &body, nonce, now.as_secs());
        let mut request = format!(
            "POST {PATH} HTTP/1.1\r\nHost: vault.example.org\r\nDPoP: {proof}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        vault.send(&request).0
    };
    let challenge = send("");
    assert_eq!(challenge.said(), "401 use_dpop_nonce nonce");
    let reply = send(challenge.nonce().unwrap());
    assert!(reply.status.starts_with("503"), "{}", reply.said());
    assert!(reply.body.contains("x-inkfoldmail:error:edgeUnreachable"));
    assert_eq!(vault.fake.seen.questions.load(SeqCst), 0);
}

#[test]
fn no_path_is_served_by_both_checks() {
    let vault = served(&[]);
    let theirs = paths_of_vault_auth();
    let mut enrolments = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // The enrolment check rejects a device token before reading a proof. Other joining paths are unknown here.
    let post = |path| Route {
        path,
        body: "{}",
        ..API
    };
    let unknown = vault.ask_once(ANNAS, post("/nowhere"));
    assert!(unknown.0.status.starts_with("404"), "{}", unknown.0.said());
    for path in theirs {
        let answer = vault.ask_once(ANNAS, post(path));
        if ENROLMENT_PATHS.contains(&path) {
            enrolments.push(path);
            assert!(
                answer.0.status.starts_with("400"),
                "{path}: {}",
                answer.0.said()
            );
            assert!(
                answer.0.body.contains("notRequest"),
                "{path}: {}",
                answer.0.body
            );
            // A signed proof from a key outside the joining records reaches the joining check.
            let proof =
                crate::http::enrolment_proof(ANNAS.seed, ANNAS.seed, "POST", path, b"{}", "", now);
            let request = format!(
                "POST {path} HTTP/1.1\r\nHost: vault.example.org\r\nDPoP: {proof}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            let (reply, _) = vault.send(request.as_bytes());
            assert!(reply.status.starts_with("401"), "{path}: {}", reply.said());
            assert!(
                reply.fields.iter().any(|(name, value)| {
                    name.eq_ignore_ascii_case("www-authenticate")
                        && value.contains("invalid_dpop_proof")
                }),
                "{path}: {}",
                reply.said()
            );
        } else {
            assert_eq!(
                (answer.0.status, answer.1),
                (unknown.0.status.clone(), unknown.1.clone()),
                "{path}"
            );
        }
    }
    assert!(ENROLMENT_PATHS.iter().all(|path| enrolments.contains(path)));
    // Every device route asks for the token, and a joining proof alone is no credentials.
    let account = ANNAS.id();
    for (method, path) in [
        ("GET", "/.well-known/jmap".to_owned()),
        ("POST", "/jmap".to_owned()),
        ("GET", "/jmap/ws".to_owned()),
        ("POST", format!("/jmap/upload/{account}")),
        (
            "GET",
            format!("/jmap/download/{account}/{account}/application%2Foctet-stream/blob"),
        ),
        ("POST", "/auth/logout".to_owned()),
        ("POST", "/auth/password/start".to_owned()),
        ("POST", "/auth/password/finish".to_owned()),
    ] {
        let proof =
            crate::http::enrolment_proof(ANNAS.seed, ANNAS.seed, method, &path, b"", "", now);
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: vault.example.org\r\nDPoP: {proof}\r\nContent-Length: 0\r\n\r\n"
        );
        let (reply, body) = vault.send(request.as_bytes());
        assert!(reply.status.starts_with("401"), "{path}: {}", reply.said());
        let fields = |header| {
            reply
                .fields
                .iter()
                .filter(move |(name, _)| name.eq_ignore_ascii_case(header))
                .map(|(_, value)| value.as_str())
        };
        assert!(
            fields("www-authenticate").eq([r#"DPoP algs="EdDSA""#]),
            "{path}: {:?}",
            reply.fields
        );
        assert!(
            fields("dpop-nonce").next().is_none(),
            "{path}: unexpected nonce"
        );
        assert!(body.is_empty(), "{path}: unexpected body");
    }
    vault.log_is_clean();
}

#[test]
fn inv_4_a_revoked_device_is_refused() {
    let vault = served(&[]);
    assert_eq!(vault.ask(ANNAS, API).0.said(), "200 - nonce");
    let phone = hex(&PHONE);
    vault.home.sql(&format!(
        "UPDATE device_index SET revoked=1 WHERE device_id=x'{phone}'"
    ));
    // The gate refuses it at once. `Standing` is asked in `clients/tests.rs`, where the gate cannot stand before it.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let request = Signer::signed_at(ANNAS, ANNAS.seed, API, None, now.as_secs(), "jti-revoked");
    let (reply, _) = vault.send(&request);
    assert!(reply.status.starts_with("403"), "{}", reply.said());
    assert!(reply.body.contains("deviceRevoked"), "{}", reply.body);
    let account = ANNAS.id();
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[["Device/get",{{"accountId":"{account}","ids":null}},"d"]]}}"#
    );
    let device_get = Signer::signed_at(
        ANNAS,
        ANNAS.seed,
        Route { body: &body, ..API },
        None,
        now.as_secs(),
        "jti-revoked-device-get",
    );
    let (refused, _) = vault.send(&device_get);
    assert_eq!(refused.status, reply.status);
    assert_eq!(refused.body, reply.body);
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],"methodCalls":[["Device/set",{{"accountId":"{account}","update":{{"{phone}":{{"encName":"AQ"}}}}}},"s"]]}}"#
    );
    let device_set = Signer::signed_at(
        ANNAS,
        ANNAS.seed,
        Route { body: &body, ..API },
        None,
        now.as_secs(),
        "jti-revoked-device-set",
    );
    let (refused, _) = vault.send(&device_set);
    assert_eq!(refused.status, reply.status);
    assert_eq!(refused.body, reply.body);
    assert_eq!(vault.ask(OWNERS, API).0.said(), "200 - nonce");
    vault.log_is_clean();
}

#[test]
fn vault_auth_absent_is_503_and_mail_arrives() {
    let vault = served(&[]);
    let away = vault.fake.socket.with_extension("away");
    fs::rename(&vault.fake.socket, &away).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let request = Signer::signed_at(ANNAS, ANNAS.seed, SESSION, None, now.as_secs(), "jti-away");
    let (reply, _) = vault.send(&request);
    assert!(reply.status.starts_with("503"), "{}", reply.said());
    let record = Record::new(1, ANNA[0]);
    assert_eq!(Edge::up(vault.link).deliver(&record), Said::Ack(1));
    assert_eq!(vault.state.lock().unwrap().asked, [""; 0]);
    // Back with the next request.
    fs::rename(&away, &vault.fake.socket).unwrap();
    assert_eq!(vault.ask(ANNAS, SESSION).0.said(), "200 - nonce");
    vault.log_is_clean();
}

/// Public mode, and either mark of a restore: no port for clients, `degraded`, one line, and the mail still arrives.
fn no_client(variables: &[(&str, &str)], marks: &[&str], line: &str) {
    let home = members();
    for mark in marks {
        fs::write(home.path("data").join(mark), "").unwrap();
    }
    let mut vault = launch(home, variables);
    vault.healthy("degraded");
    assert!(vault.refused(), "{line}");
    let record = Record::new(1, ANNA[0]);
    assert_eq!(Edge::up(vault.link).deliver(&record), Said::Ack(1));
    let log = vault.started.log();
    let lines: Vec<_> = log
        .lines()
        .filter(|l| l.contains("is not opened"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains(line), "{line}: {log}");
    vault.log_is_clean();
}

#[test]
fn inv_8_public_mode_binds_no_client_port() {
    no_client(&[(PUBLIC_MODE, "1")], &[], "public mode needs a check");
}

#[test]
fn no_client_is_answered_with_a_mark_of_a_restore() {
    no_client(&[], &["restored"], "the mark restored is there");
    no_client(
        &[],
        &["routes-unconfirmed"],
        "the mark routes-unconfirmed is there",
    );
    no_client(
        &[],
        &["restored", "routes-unconfirmed"],
        "the marks restored and routes-unconfirmed are there",
    );
}

#[test]
fn no_client_is_answered_while_a_restore_is_open() {
    let home = members();
    fs::write(home.path("data/closing"), "").unwrap();
    let vault = launch(home, &[(AT, "closed")]);
    until("the stop", || vault.started.log().contains("at closed\n"));
    assert!(vault.refused());
}

#[test]
fn no_client_is_answered_before_every_account_is_migrated() {
    for held_at in ["migrating", "migrated"] {
        let home = Home::new();
        accounts(&home);
        older(&home);
        let vault = launch(home, &[(AT, held_at)]);
        until("the stop", || {
            vault.started.log().contains(&format!("at {held_at}\n"))
        });
        assert!(vault.refused(), "{held_at}");
    }
}

#[test]
fn a_refused_client_key_binds_no_port() {
    for (variable, line) in [
        (
            OTHER_CERTIFICATE,
            "the key for clients is not that of the configured certificate",
        ),
        (CLIENT_PORT, "the port for clients is below 1024"),
    ] {
        let value = if variable == CLIENT_PORT { "443" } else { "1" };
        // The later value of a variable counts.
        let mut vault = launch(members(), &[(variable, value)]);
        assert_eq!(vault.started.end(), Some(1), "{}", vault.started.log());
        let last = last_line(&vault.started);
        let expected = format!("message=\"refusing to start: {line}\"");
        assert!(last.contains(&expected), "{line}: {last}");
        // Nothing was opened: the refusal is at step 6, before the health socket.
        assert!(!vault.home.path("run/socket").exists(), "{line}");
        assert!(vault.refused(), "{line}");
    }
}

#[test]
fn a_port_for_clients_that_is_taken_is_a_refusal() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let number = taken.local_addr().unwrap().port().to_string();
    let mut vault = launch(members(), &[(CLIENT_PORT, &number)]);
    assert_eq!(vault.started.end(), Some(1), "{}", vault.started.log());
    let last = last_line(&vault.started);
    let line = "message=\"refusing to start: clients cannot be listened for\"";
    assert!(last.contains(line), "{last}");
}

#[test]
fn two_uploads_have_two_names_and_each_its_own_bytes() {
    let vault = served(&[]);
    let account = ANNAS.id();
    let path = format!("/jmap/upload/{account}");
    let [first, second] = ["first", "second"].map(|bytes| {
        let (reply, _) = vault.ask(ANNAS, upload(&path, bytes));
        member(&reply.body, "blobId")
    });
    assert_ne!(first, second);
    // Only what a message has is served by a download, so the files are read.
    let files = files_of(&vault.home.path("data"), "blobs");
    let mut kept: Vec<_> = files.iter().map(|file| fs::read(file).unwrap()).collect();
    kept.sort();
    assert_eq!(kept, [b"first".to_vec(), b"second".to_vec()]);
    vault.log_is_clean();
}

#[test]
fn a_link_that_cannot_bind_keeps_no_client_waiting() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let number = port.to_string();
    let mut vault = launch(members(), &[(PORT, &number)]);
    vault.healthy("degraded");
    // Clients are answered: `serving` does not follow the link (OP-7).
    assert_eq!(vault.ask(ANNAS, SESSION).0.said(), "200 - nonce");
    drop(taken);
    vault.healthy("serving");
    let record = Record::new(1, ANNA[0]);
    assert_eq!(Edge::up(port).deliver(&record), Said::Ack(1));
    vault.log_is_clean();
}

#[test]
fn an_upload_that_a_kill_interrupts() {
    let mut vault = served(&[]);
    assert_eq!(vault.used(ANNAS), "0");
    // A whole upload is charged, so the charge is a number that can move.
    let path = format!("/jmap/upload/{}", ANNAS.id());
    assert_eq!(
        vault.ask(ANNAS, upload(&path, "0123456789")).0.said(),
        "200 application/octet-stream nonce"
    );
    let charged = vault.used(ANNAS);
    assert_ne!(charged, "0");

    // Half of a body, and the process is killed while it writes it.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (first, _) = vault.send(&Signer::signed_at(
        ANNAS, ANNAS.seed, SESSION, None, now, "jti-a",
    ));
    let nonce = first.nonce().unwrap().to_owned();
    let body = "x".repeat(200_000);
    let request = Signer::signed_at(
        ANNAS,
        ANNAS.seed,
        upload(&path, &body),
        Some(&nonce),
        now,
        "jti-b",
    );
    let data = vault.home.path("data");
    let before = files_of(&data, "tmp").len();
    let _open = vault.begin(&request[..request.len() - 100_000]);
    until("the file of the upload", || {
        files_of(&data, "tmp").len() > before
    });
    vault.started.child.kill().unwrap();
    vault.started.child.wait().unwrap();

    // The next start sweeps, and finds nothing damaged: the charge is that of what is there.
    let port = vault.client.to_string();
    let link = vault.link.to_string();
    vault.started = start(&vault.home, &[(CLIENT_PORT, &port), (PORT, &link)]);
    serves(&vault.home, &mut vault.started);
    until("the sweep", || {
        vault
            .started
            .log()
            .contains("a sweep of all accounts has ended")
    });
    let log = vault.started.log();
    assert!(!log.contains("were not swept or are damaged"), "{log}");
    assert_eq!(vault.used(ANNAS), charged);
    vault.log_is_clean();
}
