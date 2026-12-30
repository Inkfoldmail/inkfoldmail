//! The table of refusals (SCR-060, decision 3): each row by itself, and every two rows together.

use super::fakes::{Call, ME, NONCE, Step, World};
use super::transfers::{DOWNLOAD, blob, stored};
use super::*;
use crate::fakes::MINE;

const NOT_REQUEST: &str = r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400}"#;
const FORBIDDEN: &str = r#"{"type":"urn:ietf:params:jmap:error:forbidden","status":403}"#;

fn not_request() -> Reply {
    Reply::ours("400 Bad Request", &[PROBLEM], NOT_REQUEST)
}

fn forbidden() -> Reply {
    Reply::ours(
        "403 Forbidden",
        &[PROBLEM, ("dpop-nonce", NONCE)],
        FORBIDDEN,
    )
}

/// A `401`, which has no body.
fn unauthorized(authenticate: &str) -> Reply {
    Reply::ours(
        "401 Unauthorized",
        &[("www-authenticate", authenticate)],
        "",
    )
}

fn done() -> Reply {
    let fields = [("content-type", "application/json"), ("dpop-nonce", NONCE)];
    Reply::ours("200 OK", &fields, "done")
}

/// What `reached` says of a request that ran.
const WORK: usize = 6;
const PUT: usize = 7;

/// How far a request has come, by the calls that it caused.
fn reached(calls: &[Call]) -> usize {
    let order = calls.iter().map(|call| match call {
        Call::Serving => 1,
        Call::Token(_) => 2,
        Call::FirstStep(..) => 3,
        Call::SecondStep(..) => 4,
        Call::Read(_) => 5,
        Call::StillAllowed(_) => panic!("nothing has waited: {calls:?}"),
        Call::Put(_) => PUT,
        Call::Open(..) | Call::Work(..) => WORK,
    });
    let order: Vec<_> = order.collect();
    // The store takes an upload while it arrives, and ends it only after the second step. A download has no body to
    // read.
    if order == [1, 2, 3, PUT, 4] || order == [1, 2, 3, 4, WORK] {
        return WORK;
    }
    assert_eq!(order, (1..=calls.len()).collect::<Vec<_>>(), "{calls:?}");
    order.last().copied().unwrap_or(0)
}

struct Row {
    name: &'static str,
    spoil: fn(&mut Request, &mut World),
    answer: Reply,
    /// The calls that may have been made.
    reached: usize,
}

/// The rows that an upload can meet, in their order. Each spoils something else, so that any two can be put
/// into one request.
fn rows() -> Vec<Row> {
    let mut rows = rows_before_the_first_step();
    rows.extend(rows_from_the_first_step());
    rows
}

fn rows_before_the_first_step() -> Vec<Row> {
    vec![
        Row {
            name: "the version",
            spoil: |request, _| request.version = "HTTP/1.0",
            answer: Reply {
                status: "HTTP/1.0 400 Bad Request".into(),
                ..not_request()
            },
            reached: 0,
        },
        Row {
            name: "the host",
            spoil: |request, _| request.fields.push(("Host", b"vault.example.org".into())),
            answer: not_request(),
            reached: 0,
        },
        Row {
            name: "2, the vault",
            spoil: |_, world| world.serving = false,
            answer: Reply::ours(
                "503 Service Unavailable",
                &[PROBLEM],
                r#"{"type":"urn:ietf:params:jmap:error:serverUnavailable","status":503}"#,
            ),
            reached: 1,
        },
        Row {
            name: "3, the path",
            spoil: |request, _| request.target.insert(1, 'x'),
            answer: Reply::ours(
                "404 Not Found",
                &[PROBLEM],
                r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#,
            ),
            reached: 1,
        },
        Row {
            name: "3, the method",
            spoil: |request, _| request.method = "PUT",
            answer: Reply::ours("405 Method Not Allowed", &[("allow", "POST")], ""),
            reached: 1,
        },
        Row {
            name: "4, the query",
            spoil: |request, _| request.target.push('?'),
            answer: not_request(),
            reached: 1,
        },
        Row {
            name: "5, no credentials",
            spoil: |request, _| request.fields.retain(|(name, _)| *name != "Authorization"),
            answer: unauthorized(r#"DPoP algs="EdDSA""#),
            reached: 1,
        },
        Row {
            name: "6, the token",
            spoil: |_, world| world.token_lives = false,
            answer: unauthorized(r#"DPoP error="invalid_token", algs="EdDSA""#),
            reached: 2,
        },
        Row {
            name: "7, no proof",
            spoil: |request, _| request.fields.retain(|(name, _)| *name != "DPoP"),
            answer: unauthorized(r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#),
            reached: 2,
        },
    ]
}

fn rows_from_the_first_step() -> Vec<Row> {
    vec![
        Row {
            name: "8, the proof",
            spoil: |_, world| world.step = Step::Revoked,
            answer: Reply::ours(
                "403 Forbidden",
                &[PROBLEM],
                r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":403}"#,
            ),
            reached: 3,
        },
        Row {
            name: "9, the account's state",
            // The first step gives one answer. Which of 8 and 9 it gives is its own affair.
            spoil: |_, world| {
                if matches!(world.step, Step::Passed) {
                    world.step = Step::Suspended;
                }
            },
            answer: Reply::ours(
                "403 Forbidden",
                &[PROBLEM, ("dpop-nonce", NONCE)],
                r#"{"type":"urn:x-inkfoldmail:error:accountSuspended","status":403}"#,
            ),
            reached: 3,
        },
        Row {
            name: "10, the account",
            spoil: |request, _| request.target = request.target.replace("a1a1a1a1-", "a1a1a1a2-"),
            answer: forbidden(),
            reached: 3,
        },
        Row {
            name: "11, the fields of the body",
            spoil: |request, _| request.fields.push(("Content-Encoding", b"gzip".into())),
            answer: not_request().with("dpop-nonce", NONCE),
            reached: 3,
        },
        Row {
            name: "12, the length",
            spoil: |request, _| request.fields.push(("Content-Length", b"75497473".into())),
            answer: Reply::ours(
                "400 Bad Request",
                &[PROBLEM, ("dpop-nonce", NONCE)],
                r#"{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeUpload"}"#,
            ),
            reached: 3,
        },
    ]
}

#[test]
fn each_row_and_every_two_rows_together_give_the_earlier_answer() {
    on_loopback(async {
        let rows = rows();
        for (at, first) in rows.iter().enumerate() {
            // The row by itself comes first: spoiled twice is spoiled once, but for the fields that count.
            let alone = std::iter::once(None);
            for second in alone.chain(rows[at + 1..].iter().map(Some)) {
                let (mut request, mut world) = (upload(), World::default());
                (first.spoil)(&mut request, &mut world);
                if let Some(second) = second {
                    (second.spoil)(&mut request, &mut world);
                }
                let name = format!("{} with {:?}", first.name, second.map(|row| row.name));
                let vault = Vault::start(world).await;
                let reply = vault.ask(&request).await;
                let mut answer = first.answer.clone();
                if request.version == "HTTP/1.0" {
                    answer.status = answer.status.replace("/1.1", "/1.0");
                }
                // An old version and a body that nobody reads end the connection.
                let unread = request
                    .fields
                    .iter()
                    .any(|(name, _)| *name == "Content-Length");
                if request.version == "HTTP/1.0" || unread {
                    answer = answer.with("connection", "close");
                }
                assert_eq!(reply, answer, "{name}");
                assert_eq!(reached(&vault.world.calls()), first.reached, "{name}");
            }
        }
    });
}

#[test]
fn a_request_that_passes_every_check_reaches_the_work() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        assert_eq!(vault.ask(&upload().body("abc")).await, stored(3));
        let url = "https://vault.example.org/jmap/upload/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1";
        // FIPS 180-2, B.1.
        let hash = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(
            vault.world.calls(),
            [
                Call::Serving,
                Call::Token("example-access-token-1".into()),
                Call::FirstStep(
                    "example-access-token-1".into(),
                    "example.proof.1".into(),
                    "POST".into(),
                    url.into()
                ),
                Call::Put(MINE),
                Call::SecondStep(ME.into(), "example.proof.1".into(), hash),
            ]
        );
    });
}

#[test]
fn each_answer_of_the_first_step_has_its_bytes_and_its_nonce() {
    let invalid = r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#;
    let fault = r#"{"type":"urn:ietf:params:jmap:error:serverFail","status":500}"#;
    let revoked = r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":403}"#;
    let suspended = r#"{"type":"urn:x-inkfoldmail:error:accountSuspended","status":403}"#;
    let login = r#"{"type":"urn:x-inkfoldmail:error:passwordLoginNeeded","status":403}"#;
    let with_nonce = [PROBLEM, ("dpop-nonce", NONCE)];
    let table = [
        (
            Step::Revoked,
            Reply::ours("403 Forbidden", &[PROBLEM], revoked),
        ),
        (
            Step::WantsNonce,
            unauthorized(r#"DPoP error="use_dpop_nonce", algs="EdDSA""#).with("dpop-nonce", NONCE),
        ),
        (Step::NotValid, unauthorized(invalid)),
        (
            Step::Fault,
            Reply::ours("500 Internal Server Error", &[PROBLEM], fault),
        ),
        (
            Step::Suspended,
            Reply::ours("403 Forbidden", &with_nonce, suspended),
        ),
        (Step::NotActive, forbidden()),
        (
            Step::PasswordLoginNeeded,
            Reply::ours("403 Forbidden", &with_nonce, login),
        ),
    ];
    on_loopback(async {
        for (step, answer) in table {
            let vault = Vault::start(World::answering(step)).await;
            let request = Request::new("POST", "/auth/password/start")
                .with("Content-Type", "application/json");
            assert_eq!(vault.ask(&request).await, answer, "{step:?}");
            assert_eq!(reached(&vault.world.calls()), 3, "{step:?}");
        }
    });
}

#[test]
fn the_names_of_fields_compare_without_case_and_in_any_order() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut request = Request::new("POST", "/jmap");
        request.fields = vec![
            ("content-TYPE", b"application/json".into()),
            ("dpop", b"example.proof.1".into()),
            ("AUTHORIZATION", b"DPoP example-access-token-1".into()),
            ("hOsT", b"vault.example.org".into()),
        ];
        assert_eq!(vault.ask(&request).await, done());
        // Two of one name are two, however they are written.
        for (name, value, reached_here) in [
            ("HOST", "vault.example.org", 0),
            ("authorization", "DPoP example-access-token-1", 1),
            ("DPOP", "example.proof.1", 2),
            ("Content-type", "application/json", 3),
        ] {
            vault.world.calls();
            let twice = request.clone().with(name, value);
            assert_ne!(vault.ask(&twice).await, done(), "{name}");
            assert_eq!(reached(&vault.world.calls()), reached_here, "{name}");
        }
    });
}

#[test]
fn a_nonce_is_visible_ascii() {
    use crate::http::answer::Nonce;
    for text in ["", " ", "a b", "a\t", "a\r\nb", "a\u{7f}", "é"] {
        assert_eq!(Nonce::new(text), None, "{text:?}");
    }
    assert!(Nonce::new("!~").is_some());
}

#[test]
fn the_host_is_there_once() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let none = api().without("Host");
        assert_eq!(vault.ask(&none).await, not_request());
        assert_eq!(vault.world.calls(), []);
        // What it says is nobody's business: the proof has the configured address.
        let other = none.with("Host", "other.example");
        assert_eq!(vault.ask(&other).await, done());
        let calls = vault.world.calls();
        let Some(Call::FirstStep(_, _, _, url)) = calls.get(2) else {
            panic!("{calls:?}");
        };
        assert_eq!(url, "https://vault.example.org/jmap");
    });
}

#[test]
fn credentials_are_one_field_of_dpop_one_space_and_a_token68() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let none = unauthorized(r#"DPoP algs="EdDSA""#);
        let twice = api().with("Authorization", "DPoP example-access-token-1");
        assert_eq!(vault.ask(&twice).await, none);
        assert_eq!(vault.world.calls(), [Call::Serving]);
        let bare = api().without("Authorization");
        for value in [
            &b"Bearer abc"[..],
            b"dpop abc",
            b"DPOP abc",
            b"DPoP  abc",
            b"DPoP\tabc",
            b"DPoP",
            b"DPoP ",
            b"DPoPabc",
            b"DPoP =",
            b"DPoP a=b",
            b"DPoP a b",
            b"DPoP a,b",
            b"DPoP \"a\"",
            b"DPoP a\xe9",
            b"\xff",
            b"",
        ] {
            let request = bare.clone().with("Authorization", value);
            assert_eq!(vault.ask(&request).await, none, "{}", value.escape_ascii());
            assert_eq!(vault.world.calls(), [Call::Serving]);
        }
        for token in ["a", "aZ09-._~+/", "a=="] {
            let request = bare.clone().with("Authorization", format!("DPoP {token}"));
            assert_eq!(vault.ask(&request).await, done(), "{token}");
            assert_eq!(vault.world.calls()[1], Call::Token(token.into()));
        }
    });
}

#[test]
fn a_proof_is_one_field_of_visible_ascii() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let invalid = unauthorized(r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#);
        let twice = api().with("DPoP", "example.proof.1");
        assert_eq!(vault.ask(&twice).await, invalid);
        assert_eq!(reached(&vault.world.calls()), 2);
        for value in [&b"a b"[..], b"a\tb", b"a\x80", b"\xc3\xa9"] {
            let request = api().without("DPoP").with("DPoP", value);
            assert_eq!(
                vault.ask(&request).await,
                invalid,
                "{}",
                value.escape_ascii()
            );
            assert_eq!(reached(&vault.world.calls()), 2);
        }
    });
}

#[test]
fn every_account_but_the_callers_gets_equal_bytes() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for id in [
            "00010203-0405-0607-0809-0a0b0c0d0e0f",
            "nobody",
            "install",
            "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a",
            "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1a",
            "A1A1A1A1-A1A1-A1A1-A1A1-A1A1A1A1A1A1",
            "%611a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1",
            "%",
        ] {
            for request in [
                Request::new("POST", &format!("/jmap/upload/{id}"))
                    .with("Content-Type", "application/octet-stream"),
                Request::new(
                    "GET",
                    &format!("/jmap/download/{id}/b/application%2Foctet-stream/blob"),
                ),
            ] {
                assert_eq!(vault.ask(&request).await, forbidden(), "{id}");
                assert_eq!(reached(&vault.world.calls()), 3);
            }
        }
    });
}

#[test]
fn a_route_with_a_body_wants_its_one_type_and_no_coding() {
    let not_json = r#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#;
    let not_json = Reply::ours("400 Bad Request", &[PROBLEM], not_json).with("dpop-nonce", NONCE);
    let not_request = not_request().with("dpop-nonce", NONCE);
    let (json, octets) = ("application/json", "application/octet-stream");
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (path, right, other, refusal, answer) in [
            ("/jmap", json, octets, &not_json, done()),
            ("/auth/password/start", json, octets, &not_request, done()),
            ("/auth/password/finish", json, octets, &not_request, done()),
            (&upload().target, octets, json, &not_request, stored(0)),
        ] {
            let bare = Request::new("POST", path);
            let good = bare.clone().with("Content-Type", right);
            assert_eq!(vault.ask(&good).await, answer, "{path}");
            assert_eq!(vault.ask(&bare).await, *refusal, "{path}");
            let twice = good.clone().with("Content-Type", right);
            assert_eq!(vault.ask(&twice).await, *refusal, "{path}");
            for wrong in [
                other.into(),
                format!("{right};charset=utf-8"),
                right.to_uppercase(),
                String::new(),
            ] {
                let request = bare.clone().with("Content-Type", &wrong);
                assert_eq!(vault.ask(&request).await, *refusal, "{path} {wrong}");
            }
            for coding in ["gzip", "identity", ""] {
                let coded = good.clone().with("Content-Encoding", coding);
                assert_eq!(vault.ask(&coded).await, not_request, "{path}");
            }
        }
        // The type stands before the coding in SCR-060.
        let both = Request::new("POST", "/jmap").with("Content-Encoding", "gzip");
        assert_eq!(vault.ask(&both).await, not_json);
    });
}

#[test]
fn a_route_without_a_body_refuses_one() {
    let not_request = not_request().with("dpop-nonce", NONCE);
    let closes = not_request.clone().with("connection", "close");
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (method, path) in [
            ("GET", "/.well-known/jmap"),
            ("GET", DOWNLOAD),
            ("GET", "/jmap/ws"),
            ("POST", "/auth/logout"),
        ] {
            let bare = Request::new(method, path);
            let answer = if path == DOWNLOAD { blob() } else { done() };
            assert_eq!(vault.ask(&bare).await, answer, "{path}");
            assert_eq!(vault.ask(&bare.clone().body("")).await, answer, "{path}");
            assert_eq!(vault.ask(&bare.clone().body("a")).await, closes, "{path}");
            let mut chunked = bare.clone().with("Transfer-Encoding", "chunked");
            chunked.body = "0\r\n\r\n";
            assert_eq!(vault.ask(&chunked).await, closes, "{path}");
            let coded = bare.clone().with("Content-Encoding", "gzip");
            assert_eq!(vault.ask(&coded).await, not_request, "{path}");
        }
    });
}

#[test]
fn a_declared_length_is_judged_at_the_limit_of_its_route_before_any_byte() {
    let limit = |name| {
        let body = format!(
            r#"{{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"{name}"}}"#
        );
        Reply::ours("400 Bad Request", &[PROBLEM], &body)
            .with("dpop-nonce", NONCE)
            .with("connection", "close")
    };
    let password = |path| Request::new("POST", path).with("Content-Type", "application/json");
    let short = not_request()
        .with("dpop-nonce", NONCE)
        .with("connection", "close");
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (request, most, refusal) in [
            (api(), 1_048_576, limit("maxSizeRequest")),
            (upload(), 75_497_472, limit("maxSizeUpload")),
            (password("/auth/password/start"), 4_096, short.clone()),
            (password("/auth/password/finish"), 4_096, short),
        ] {
            // Only the head is sent. A client that waits for `100 Continue` gets none: `reply` would show it.
            for request in [request.clone(), request.with("Expect", "100-continue")] {
                let declare =
                    |length: usize| request.clone().with("Content-Length", length.to_string());
                let reply = vault.ask(&declare(most + 1)).await;
                assert_eq!(reply, refusal);
                assert_eq!(reached(&vault.world.calls()), 3);
                let mut client = vault.connect().await;
                client.send(declare(most).bytes()).await;
                if request.fields.iter().any(|(name, _)| *name == "Expect") {
                    let mut hundred = [0; 25];
                    client.0.read_exact(&mut hundred).await.unwrap();
                    assert_eq!(&hundred, b"HTTP/1.1 100 Continue\r\n\r\n");
                }
                client.send_many(most).await;
                let is_upload = request.target.contains("upload");
                let answer = if is_upload { stored(most) } else { done() };
                assert_eq!(client.reply().await, answer);
                assert_eq!(reached(&vault.world.calls()), WORK);
            }
        }
        // Without a declared length the body itself is counted: `bodies.rs`.
        let mut chunked = api().with("Transfer-Encoding", "chunked");
        chunked.body = "0\r\n\r\n";
        assert_eq!(vault.ask(&chunked).await, done());
    });
}

#[test]
fn work_that_gives_no_answer_closes_the_connection() {
    on_loopback(async {
        let world = World {
            answer: None,
            ..World::default()
        };
        let vault = Vault::start(world).await;
        let mut client = vault.connect().await;
        client.send(api().bytes()).await;
        client.expect_end().await;
        assert_eq!(reached(&vault.world.calls()), WORK);
    });
}

#[test]
fn an_old_client_that_asks_to_keep_the_connection_hears_close_and_nothing_else() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for value in ["keep-alive", "Keep-Alive", "close", "keep-alive, close"] {
            let mut request = Request::new("GET", "/x").with("Connection", value);
            request.version = "HTTP/1.0";
            let mut client = vault.connect().await;
            client.send(request.bytes()).await;
            let reply = client.reply().await;
            let said: Vec<_> = reply
                .fields
                .iter()
                .filter(|(name, _)| name == "connection")
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(said, ["close"], "{value}");
            assert_eq!(reply.status, "HTTP/1.0 400 Bad Request");
            client.expect_end().await;
        }
    });
}

/// A small body could be dropped and the connection kept, but only if it has come in time. So a refusal closes for
/// every body, and a client can rely on it.
#[test]
fn a_refusal_that_leaves_a_body_unread_says_that_it_closes_and_does() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let refusal = Reply::ours("405 Method Not Allowed", &[("allow", "POST")], "")
            .with("connection", "close");
        let small = Request::new("PUT", "/jmap").body("GET /x HTTP/1.1\r\nHost: x\r\n\r\n");
        let mut chunked = Request::new("PUT", "/jmap").with("Transfer-Encoding", "chunked");
        chunked.body = "1\r\na\r\n0\r\n\r\n";
        let announced = Request::new("PUT", "/jmap").with("Content-Length", "75497472");
        for request in [small, chunked, announced] {
            let mut client = vault.connect().await;
            // Neither the body nor the next request is taken for a request.
            client.send([request.bytes(), api().bytes()].concat()).await;
            assert_eq!(client.reply().await, refusal);
            client.expect_end().await;
            assert_eq!(vault.world.calls(), [Call::Serving]);
        }
    });
}

#[test]
fn a_refusal_without_a_body_keeps_the_connection_for_the_next_request() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let refusal = Reply::ours("405 Method Not Allowed", &[("allow", "POST")], "");
        let refused = Request::new("PUT", "/jmap");
        let mut client = vault.connect().await;
        for _ in 0..2 {
            client.send(refused.bytes()).await;
            assert_eq!(client.reply().await, refusal);
        }
        // Two in one packet.
        client
            .send([refused.body("").bytes(), api().bytes()].concat())
            .await;
        assert_eq!(client.reply().await, refusal);
        assert_eq!(client.reply().await, done());
        // A client that wants to go is told so by `hyper`.
        let last = Request::new("PUT", "/jmap").with("Connection", "close");
        client.send(last.bytes()).await;
        assert_eq!(client.reply().await, refusal.with("connection", "close"));
        client.expect_end().await;
    });
}
