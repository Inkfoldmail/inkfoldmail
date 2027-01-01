//! The tests of card T22d4d, by their numbers there.

mod fixture;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use inkfold_jmap::BaseAddress;
use tokio::runtime::Builder;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use crate::http::answer::WIPED;
use crate::http::serve::{Limits, Settings};
use fixture::*;

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let done = timeout(Duration::from_mins(2), test).await;
        done.expect("the test took too long")
    })
}

/// An answer of ours with a nonce, whose value is left out.
fn with_nonce(status: &str, kind: &str, body: &str, mut reply: Reply) -> Reply {
    let nonce = reply
        .fields
        .iter_mut()
        .find(|(name, _)| name == "dpop-nonce");
    nonce.expect("a nonce").1.clear();
    let length = body.len().to_string();
    let fields = [
        ("cache-control", "no-store"),
        ("content-length", length.as_str()),
        ("content-type", kind),
        ("dpop-nonce", ""),
        ("x-content-type-options", "nosniff"),
    ];
    let fields = fields.map(|(name, value)| (name.to_owned(), value.to_owned()));
    let expected = Reply {
        status: status.to_owned(),
        fields: fields.into(),
        body: body.to_owned(),
    };
    assert_eq!(reply, expected);
    reply
}

fn pair(n: u8) -> String {
    format!(
        r#"{{"access_token":"{}","token_type":"DPoP","expires_in":900,"refresh_token":"{}"}}"#,
        pair_text('a', n),
        pair_text('r', n)
    )
}

/// Test 1: a login and a refresh from the first nonce on.
#[test]
fn a_login_and_a_refresh_from_the_first_nonce_on() {
    run(async {
        let vault = Vault::new().await;
        let body = start_body(PHONE);
        let first = vault.send(&vault.signed(SEED, START, &body, None)).await;
        let nonce = first.field("dpop-nonce").unwrap().to_owned();
        assert_eq!(first.said(), "401 use_dpop_nonce nonce");
        assert_eq!(vault.asked(), ["FindDevice"]);

        let reply = vault
            .send(&vault.signed(SEED, START, &body, Some(&nonce)))
            .await;
        let ke2 = format!(r#"{{"ke2":"{}"}}"#, base64url(&[3; 320]));
        with_nonce("200 OK", "application/json", &ke2, reply);

        let body = finish_body(PHONE);
        WIPED.take();
        let reply = vault
            .send(&vault.signed(SEED, FINISH, &body, Some(&nonce)))
            .await;
        with_nonce("200 OK", "application/json", &pair(1), reply);
        // The bytes with the tokens were wiped on their way out; the runtime has this one thread.
        assert_eq!(WIPED.take(), [vec![0; pair(1).len()]]);

        let body = refresh_body(REFRESH);
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        with_nonce("200 OK", "application/json", &pair(2), reply);
        assert_eq!(
            vault.asked(),
            [
                "FindDevice",
                "LoginStart",
                "FindDevice",
                "LoginFinish",
                "FindRefresh",
                "FindDevice",
                "Refresh"
            ]
        );
    });
}

/// The KE3 that the gate is asked with is the one the client sent.
#[test]
fn the_ke3_of_a_finish_reaches_the_gate_as_sent() {
    run(async {
        let vault = Vault::new().await;
        let reply = vault.call(FINISH, &finish_body(PHONE)).await;
        assert_eq!(reply.status, "200 OK");
        assert_eq!(vault.state().ke3, Some([[2; 32]; 2]));
    });
}

/// Test 15: the clock moves on between the question and the answer, and the number does not.
#[test]
fn expires_in_is_900() {
    run(async {
        let vault = Vault::new().await;
        vault.state().slow = 7;
        let reply = vault.call(FINISH, &finish_body(PHONE)).await;
        assert_eq!(reply.body, pair(1));
        let reply = vault.call(REFRESHED, &refresh_body(REFRESH)).await;
        assert_eq!(reply.body, pair(2));
    });
}

/// Rows 1b and 2 stand in front of these paths too.
#[test]
fn a_vault_that_serves_no_account_takes_none_of_the_three() {
    run(async {
        let vault = Vault::new().await;
        vault.serving.store(false, Ordering::SeqCst);
        for path in [START, FINISH, REFRESHED] {
            let good = String::from_utf8(request(path, "", "{}")).unwrap();
            // Before the method too.
            for bytes in [good.clone(), good.replacen("POST", "GET", 1)] {
                let reply = vault.send(bytes.as_bytes()).await;
                assert_eq!(reply.said(), "503 serverUnavailable", "{path}");
            }
            let no_host = good.replacen("Host: vault.example.org\r\n", "", 1);
            assert_eq!(
                vault.send(no_host.as_bytes()).await.said(),
                "400 notRequest"
            );
        }
        assert_eq!(vault.asked(), [] as [&str; 0]);
    });
}

/// A call has the deadline of a check, the revocation in it too: `500`, the place is free again, and the revocation that
/// has begun is stored.
#[test]
fn inv_5_a_revocation_that_hangs_ends_at_the_deadline() {
    run(async {
        let limits = Limits {
            check: Duration::from_millis(500),
            strangers: 1,
            ..Limits::START
        };
        let vault = Vault::with(limits).await;
        let nonce = vault.nonce().await;
        vault.state().token = Token::Reused;
        let body = refresh_body(REFRESH);
        let lock = inkfold_tenancy::open_database(&vault.data.join("system.db")).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        let request = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        let reply = timeout(Duration::from_secs(3), vault.send(&request)).await;
        assert_eq!(reply.expect("no deadline").said(), "500 serverFail");
        lock.execute_batch("ROLLBACK").unwrap();
        while vault.revoked() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "403 deviceRevoked");
        assert_eq!(vault.revoked(), 1);
    });
}

/// Test 2: a request with two faults gets the answer of the first.
#[test]
fn the_order_of_the_checks() {
    run(async {
        let vault = Vault::new().await;
        let body = start_body(PHONE);
        let good = request(START, "", &body);
        let good = String::from_utf8(good).unwrap();
        let ask = async |bytes: String| vault.send(bytes.as_bytes()).await;

        // Rows 3 and 4 before the fields.
        let get = good.replacen("POST", "GET", 1);
        let get = get.replacen("\r\n\r\n", "\r\nAuthorization: DPoP x\r\n\r\n", 1);
        let reply = ask(get).await;
        assert_eq!(reply.said(), "405 -");
        assert_eq!(reply.field("allow"), Some("POST"));
        let query = good.replacen(START, "/auth/login/start?a", 1);
        assert_eq!(ask(query).await.said(), "400 notRequest");

        // The fields, before a byte of the body is read.
        for (from, to) in [
            ("\r\n\r\n", "\r\nAuthorization: Basic x\r\n\r\n"),
            ("application/json", "text/plain"),
            ("\r\n\r\n", "\r\nContent-Encoding: gzip\r\n\r\n"),
        ] {
            let bad = good.replacen(from, to, 1);
            let head = bad.split_once("\r\n\r\n").unwrap().0;
            let reply = ask(format!("{head}\r\n\r\n")).await;
            assert_eq!(reply.said(), "400 notRequest", "{to}");
            assert_eq!(reply.field("connection"), Some("close"));
        }

        // The JSON, before the proof. Too many items or levels are `notRequest`.
        for (body, said) in [
            ("{", "400 notJSON"),
            (r#"{"deviceId":1,"deviceId":1}"#, "400 notJSON"),
            ("{}", "400 notRequest"),
            ("[[1]]", "400 notRequest"),
            // Over the budget, and cut off behind that.
            ("[[", "400 notRequest"),
            (
                r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9"#,
                "400 notRequest",
            ),
            (
                r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9}"#,
                "400 notRequest",
            ),
        ] {
            for path in [START, FINISH, REFRESHED] {
                let reply = vault.send(&request(path, "", body)).await;
                assert_eq!(reply.said(), said, "{path} {body}");
                assert_eq!(reply.field("connection"), None);
            }
        }
        assert_eq!(vault.asked(), [] as [&str; 0]);

        // The proof: none, two, and one that is no proof.
        for fields in ["", "DPoP: a.b.c\r\nDPoP: a.b.c\r\n", "DPoP: x\r\n"] {
            let reply = vault.send(&request(START, fields, &body)).await;
            assert_eq!(reply.said(), "401 invalid_dpop_proof", "{fields}");
        }
        // Two good proofs are two fields all the same.
        let proof = vault.proof(SEED, START, &body, None);
        let twice = format!("DPoP: {proof}\r\nDPoP: {proof}\r\n");
        let reply = vault.send(&request(START, &twice, &body)).await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");

        // At a refresh the token before the proof: its length, then what `vault-auth` knows.
        vault.asked();
        for token in [&REFRESH[1..], &format!("{REFRESH}a")] {
            let reply = vault
                .send(&request(REFRESHED, "", &refresh_body(token)))
                .await;
            // Test 11.
            assert_eq!(reply.said(), "401 invalid_token");
        }
        assert_eq!(vault.asked(), [] as [&str; 0]);
        vault.state().token = Token::Unknown;
        let reply = vault
            .send(&request(REFRESHED, "", &refresh_body(REFRESH)))
            .await;
        assert_eq!(reply.said(), "401 invalid_token");
        vault.state().token = Token::Live;
        let reply = vault
            .send(&request(REFRESHED, "", &refresh_body(REFRESH)))
            .await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");

        // The proof before the account's state, and the state before the wait.
        let nonce = vault.nonce().await;
        vault.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
        vault.state().start = Start::Wait(5);
        let reply = vault
            .send(&vault.signed(9, START, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
        for (path, body) in [(START, start_body(PHONE)), (FINISH, finish_body(PHONE))] {
            vault.asked();
            let reply = vault
                .send(&vault.signed(SEED, path, &body, Some(&nonce)))
                .await;
            assert_eq!(reply.said(), "403 accountSuspended nonce");
            assert_eq!(vault.asked(), ["FindDevice"]);
        }
        vault.sql("UPDATE account SET state='offboarding' WHERE login='a@example.org'");
        let reply = vault
            .send(&vault.signed(SEED, START, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "403 forbidden nonce");
    });
}

/// Test 3: what a stranger hears at a login.
#[test]
fn a_stranger_at_a_login_cannot_tell_who_has_an_account() {
    run(async {
        for (path, body_of) in [
            (START, start_body as fn([u8; 16]) -> String),
            (FINISH, finish_body),
        ] {
            let mut replies = Vec::new();
            // An unknown device.
            let vault = Vault::new().await;
            replies.push(
                vault
                    .send(&vault.signed(SEED, path, &body_of(UNKNOWN), None))
                    .await,
            );
            // A wrong signature.
            let body = body_of(PHONE);
            replies.push(vault.send(&vault.signed(9, path, &body, None)).await);
            // A revoked device, and its own good signature.
            vault.sql("UPDATE device_index SET revoked=1");
            replies.push(vault.send(&vault.signed(SEED, path, &body, None)).await);
            // A damaged key: counted, and never told.
            let vault = Vault::new().await;
            vault.state().devices.insert(PHONE, (ANNA, [0; 32]));
            replies.push(vault.send(&vault.signed(SEED, path, &body, None)).await);
            assert_eq!(vault.counted("damaged_key"), 1);

            assert_eq!(replies[0].said(), "401 invalid_dpop_proof", "{path}");
            for reply in &replies {
                assert_eq!(reply, &replies[0], "{path}");
            }
        }
    });
}

/// A revoked device hears it at a refresh, where the token is known.
#[test]
fn a_revoked_device_is_told_at_a_refresh() {
    run(async {
        let vault = Vault::new().await;
        vault.sql("UPDATE device_index SET revoked=1");
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &refresh_body(REFRESH), None))
            .await;
        assert_eq!(reply.said(), "403 deviceRevoked");
    });
}

/// Test 4: the revocation is in the file before the answer.
#[test]
fn inv_4_a_reused_token_revokes_before_it_is_told() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        vault.state().token = Token::Reused;
        let body = refresh_body(REFRESH);
        // Another connection holds the write lock: the revocation waits, and so does the answer.
        let lock = inkfold_tenancy::open_database(&vault.data.join("system.db")).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut client = vault.connect().await;
        client
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        let early = timeout(Duration::from_secs(1), client.reply()).await;
        assert!(early.is_err(), "told before stored: {early:?}");
        assert_eq!(vault.revoked(), 0);
        lock.execute_batch("ROLLBACK").unwrap();
        let reply = client.reply().await.unwrap();
        assert_eq!(vault.revoked(), 1);
        let body = r#"{"type":"urn:x-inkfoldmail:error:deviceRevoked","status":403}"#;
        with_nonce("403 Forbidden", "application/problem+json", body, reply);
        // The same token once more: the same answer, and still one device.
        let token = refresh_body(REFRESH);
        let again = vault.signed(SEED, REFRESHED, &token, Some(&nonce));
        // By now the device is known to be revoked, so the proof says it, without a nonce.
        assert_eq!(vault.send(&again).await.said(), "403 deviceRevoked");
        assert_eq!(vault.revoked(), 1);
    });
}

/// Test 4: a revocation that cannot be stored.
#[test]
fn inv_4_a_revocation_that_is_not_stored_is_our_fault() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        vault.state().token = Token::Reused;
        vault.sql(
            "CREATE TRIGGER t BEFORE UPDATE ON device_index BEGIN SELECT RAISE(ABORT,'no'); END",
        );
        let body = refresh_body(REFRESH);
        for _ in 0..2 {
            let reply = vault
                .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
                .await;
            assert_eq!(reply.said(), "500 serverFail nonce");
            assert_eq!(vault.revoked(), 0);
        }
        vault.sql("DROP TRIGGER t");
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "403 deviceRevoked nonce");
        assert_eq!(vault.revoked(), 1);
    });
}

/// A thief sends a spent token and leaves before anything has happened: the device is revoked all the same.
#[test]
fn a_client_that_leaves_does_not_end_a_revocation() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        vault.state().token = Token::Reused;
        vault.state().slow_device = Duration::from_millis(500);
        vault.asked();
        let mut client = vault.connect().await;
        let body = refresh_body(REFRESH);
        client
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        while !vault.state().asked.contains(&"FindDevice") {
            sleep(Duration::from_millis(5)).await;
        }
        drop(client);
        while vault.revoked() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    });
}

/// Test 5: a late copy is no reuse.
#[test]
fn a_late_copy_revokes_nobody() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        vault.state().token = Token::LateCopy;
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &refresh_body(REFRESH), Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "401 invalid_token nonce");
        assert_eq!(vault.revoked(), 0);
    });
}

/// Only the refresh, behind the proof, revokes: not the look before it.
#[test]
fn a_reuse_that_the_refresh_does_not_confirm_revokes_nobody() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        vault.state().token = Token::Reused;
        let reply = vault
            .send(&vault.signed(9, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
        vault.state().token = Token::Turned;
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "401 invalid_token nonce");
        assert_eq!(vault.revoked(), 0);
    });
}

#[test]
fn the_places_of_strangers_have_the_bounds_of_those_of_uploads() {
    for (strangers, fits) in [
        (0, false),
        (1, true),
        (Semaphore::MAX_PERMITS, true),
        (Semaphore::MAX_PERMITS + 1, false),
    ] {
        let limits = Limits {
            strangers,
            ..Limits::START
        };
        let base = BaseAddress::new(BASE).unwrap();
        assert_eq!(Settings::new(base, limits).is_some(), fits, "{strangers}");
    }
}

/// Test 6: an answer that nobody reads uses up nothing here.
#[test]
fn the_same_token_after_a_lost_answer_gives_another_pair() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        vault.asked();
        let mut client = vault.connect().await;
        client
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        while !vault.state().asked.contains(&"Refresh") {
            sleep(Duration::from_millis(5)).await;
        }
        drop(client);
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.body, pair(2));
    });
}

/// Test 7.
#[test]
fn a_wait_says_how_long() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        for seconds in [1, 900] {
            vault.state().token = Token::Wait(seconds);
            vault.state().start = Start::Wait(seconds);
            for (path, body) in [
                (START, start_body(PHONE)),
                (REFRESHED, refresh_body(REFRESH)),
            ] {
                let reply = vault
                    .send(&vault.signed(SEED, path, &body, Some(&nonce)))
                    .await;
                assert_eq!(reply.said(), "429 rateLimit nonce", "{path}");
                assert_eq!(
                    reply.field("retry-after"),
                    Some(seconds.to_string().as_str())
                );
            }
        }
    });
}

/// `body` with spaces behind it, in one chunk.
fn chunked(path: &str, body: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: vault.example.org\r\nContent-Type: application/json\r\n\
         Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    )
    .into_bytes()
}

/// Test 8.
#[test]
fn inv_5_a_body_has_at_most_4096_bytes_and_a_deadline() {
    run(async {
        let limits = Limits {
            piece: Duration::from_millis(300),
            ..Limits::START
        };
        let vault = Vault::with(limits).await;
        let body = start_body(PHONE);
        // Whole, it comes to the proof, and there is none.
        let full = format!("{body}{}", " ".repeat(4_096 - body.len()));
        let over = format!("{full} ");
        for (bytes, said) in [
            (request(START, "", &full), "401 invalid_dpop_proof"),
            (chunked(START, &full), "401 invalid_dpop_proof"),
            (request(START, "", &over), "400 notRequest"),
            (chunked(START, &over), "400 notRequest"),
        ] {
            assert_eq!(vault.send(&bytes).await.said(), said);
        }
        let whole = request(START, "", &body);
        let mut client = vault.connect().await;
        client.send(&whole[..whole.len() - 1]).await;
        assert_eq!(client.reply().await, None);
    });
}

/// Test 9.
#[test]
fn inv_5_a_stranger_has_a_bounded_number_of_places() {
    run(async {
        let limits = Limits {
            strangers: 2,
            ..Limits::START
        };
        let vault = Vault::with(limits).await;
        let body = start_body(PHONE);
        vault.state().slow_device = Duration::from_secs(3);
        let mut waiting = Vec::new();
        for _ in 0..2 {
            let mut client = vault.connect().await;
            client.send(&vault.signed(SEED, START, &body, None)).await;
            waiting.push(client);
        }
        while vault.state().asked.len() < 2 {
            sleep(Duration::from_millis(5)).await;
        }
        for path in [START, FINISH, REFRESHED] {
            let reply = vault.send(&request(path, "", &body)).await;
            assert_eq!(reply.said(), "503 serverUnavailable", "{path}");
            // The body was read, so the connection goes on.
            assert_eq!(reply.field("connection"), None, "{path}");
        }
        // The fields come before the place.
        let wrong = request(START, "Content-Encoding: gzip\r\n", &body);
        assert_eq!(vault.send(&wrong).await.said(), "400 notRequest");
        // A request with a token takes none of them.
        let session = "GET /.well-known/jmap HTTP/1.1\r\nHost: vault.example.org\r\n\
                       Authorization: DPoP x\r\nDPoP: x\r\n\r\n";
        assert_eq!(
            vault.send(session.as_bytes()).await.said(),
            "401 invalid_token"
        );
        // A place that is given back is taken again.
        let mut client = waiting.pop().unwrap();
        assert_eq!(
            client.reply().await.unwrap().said(),
            "401 use_dpop_nonce nonce"
        );
        let reply = vault.send(&request(START, "", &body)).await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
    });
}

/// A connection that sends a head and no body holds none of the places.
#[test]
fn inv_5_heads_without_a_body_do_not_stop_a_login() {
    run(async {
        let vault = Vault::new().await;
        let body = start_body(PHONE);
        let whole = request(START, "Expect: 100-continue\r\n", &body);
        let head = &whole[..whole.len() - body.len()];
        let mut waiting = Vec::new();
        for _ in 0..Limits::START.strangers {
            let mut client = vault.connect().await;
            client.send(head).await;
            client.expect_continue().await;
            waiting.push(client);
        }
        let reply = vault.call(START, &body).await;
        assert_eq!(reply.status, "200 OK");
    });
}

/// A place is held until the gate has answered (deliverable 6).
#[test]
fn inv_5_a_place_is_held_until_the_gate_has_answered() {
    run(async {
        let limits = Limits {
            strangers: 1,
            ..Limits::START
        };
        let vault = Vault::with(limits).await;
        let body = start_body(PHONE);
        vault.state().slow_device = Duration::from_millis(1_500);
        vault.asked();
        let mut first = vault.connect().await;
        first.send(&vault.signed(SEED, START, &body, None)).await;
        while !vault.state().asked.contains(&"FindDevice") {
            sleep(Duration::from_millis(5)).await;
        }
        let reply = vault.send(&request(START, "", &body)).await;
        assert_eq!(reply.said(), "503 serverUnavailable");
        let reply = first.reply().await.unwrap();
        assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
    });
}

/// A login start and a login finish have the deadline of a check.
#[test]
fn inv_5_a_login_that_hangs_ends_at_the_deadline() {
    run(async {
        let limits = Limits {
            check: Duration::from_millis(500),
            ..Limits::START
        };
        let vault = Vault::with(limits).await;
        let nonce = vault.nonce().await;
        vault.state().slow_login = Duration::from_secs(3);
        for (path, body) in [(START, start_body(PHONE)), (FINISH, finish_body(PHONE))] {
            let reply = vault
                .send(&vault.signed(SEED, path, &body, Some(&nonce)))
                .await;
            assert_eq!(reply.said(), "500 serverFail", "{path}");
        }
    });
}

#[test]
fn two_authorization_fields_are_refused() {
    run(async {
        let vault = Vault::new().await;
        let fields = "Authorization: DPoP x\r\nAuthorization: DPoP x\r\n";
        for path in [START, FINISH, REFRESHED] {
            let reply = vault.send(&request(path, fields, "{}")).await;
            assert_eq!(reply.said(), "400 notRequest", "{path}");
            assert_eq!(reply.field("connection"), Some("close"), "{path}");
        }
    });
}

/// The audit entry of a revocation has the time of the vault's clock.
#[test]
fn a_revocation_for_a_reuse_has_its_time_in_the_audit() {
    run(async {
        let vault = Vault::new().await;
        vault.state().token = Token::Reused;
        let reply = vault.call(REFRESHED, &refresh_body(REFRESH)).await;
        assert_eq!(reply.said(), "403 deviceRevoked nonce");
        let connection = inkfold_tenancy::open_database(&vault.data.join("system.db")).unwrap();
        // The entry: one byte of its form, and then the time.
        let at: Vec<u8> = connection
            .query_row(
                "SELECT substr(entry,2,8) FROM audit WHERE action='reuseRevoked'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(at, vault.now().to_be_bytes());
    });
}

/// Test 12.
#[test]
fn a_finish_without_a_start_fails_twice_alike() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        vault.state().finishes = false;
        vault.asked();
        let body = finish_body(PHONE);
        let failed = r#"{"type":"urn:x-inkfoldmail:error:loginFailed","status":403}"#;
        let mut replies = Vec::new();
        for _ in 0..2 {
            let reply = vault
                .send(&vault.signed(SEED, FINISH, &body, Some(&nonce)))
                .await;
            replies.push(with_nonce(
                "403 Forbidden",
                "application/problem+json",
                failed,
                reply,
            ));
        }
        assert_eq!(replies[0], replies[1]);
        let asked = vault.asked();
        assert_eq!(asked.iter().filter(|q| **q == "LoginFinish").count(), 2);
    });
}

/// Test 13.
#[test]
fn inv_4_a_reuse_on_a_suspended_account_still_revokes() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        vault.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
        // An honest refresh first: nobody is revoked, and no pair is made.
        vault.asked();
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "403 accountSuspended nonce");
        assert_eq!(vault.asked(), ["FindRefresh", "FindDevice"]);
        assert_eq!(vault.revoked(), 0);
        vault.sql("UPDATE account SET state='active' WHERE login='a@example.org'");
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "200 - nonce");

        vault.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
        vault.state().token = Token::Reused;
        let reply = vault
            .send(&vault.signed(SEED, REFRESHED, &body, Some(&nonce)))
            .await;
        assert_eq!(reply.said(), "403 deviceRevoked nonce");
        assert_eq!(vault.revoked(), 1);
    });
}

/// Test 14: the part of `vault-core`. Time is not compared.
#[test]
fn a_login_start_tells_no_difference() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = start_body(PHONE);
        let mut replies = Vec::new();
        for byte in [3, 4, 5] {
            vault.state().start = Start::Ke2(byte);
            let reply = vault
                .send(&vault.signed(SEED, START, &body, Some(&nonce)))
                .await;
            replies.push(reply);
        }
        for reply in &replies[1..] {
            assert_eq!(reply.status, replies[0].status);
            assert_eq!(reply.fields, replies[0].fields);
            assert_eq!(reply.body.len(), replies[0].body.len());
            assert_ne!(reply.body, replies[0].body);
        }
    });
}

/// The answer to a proof whose `jti` was used (card T22d4e, *R*). Its tests send a new proof beside it, so that only
/// the `jti` can be the cause.
const USED: &str = "401 invalid_dpop_proof";

/// Card T22d4e, test 1. A revoked device is refused before its `jti`, so the test sets the device back (D4-10, a) to
/// see that its cache is gone.
#[test]
fn inv_4_a_reuse_forgets_the_cache_of_its_device() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        let used = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");
        assert_eq!(vault.send(&used).await.said(), USED);
        let fresh = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&fresh).await.said(), "200 - nonce");

        vault.state().token = Token::Reused;
        let reuse = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&reuse).await.said(), "403 deviceRevoked nonce");

        vault.sql("UPDATE device_index SET revoked=0");
        vault.state().token = Token::Live;
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");
    });
}

/// Card T22d4e, test 2: the cache is dropped beside the revocation, and not instead of it.
#[test]
fn inv_4_a_forgotten_device_stays_revoked() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        let used = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");

        vault.state().token = Token::Reused;
        let reuse = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&reuse).await.said(), "403 deviceRevoked nonce");

        // Not the reuse once more: the standing of the device alone refuses it.
        vault.state().token = Token::Live;
        assert_eq!(vault.send(&used).await.said(), "403 deviceRevoked");
        assert_eq!(vault.revoked(), 1);
    });
}

/// Card T22d4e, test 3.
#[test]
fn a_reuse_leaves_the_cache_of_another_device() {
    run(async {
        let vault = Vault::new().await;
        vault.add_tablet();
        let nonce = vault.nonce().await;
        let body = tablet_refresh_body();
        let used = vault.signed(TABLET_SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");

        vault.state().token = Token::Reused;
        let phone = refresh_body(REFRESH);
        let reuse = vault.signed(SEED, REFRESHED, &phone, Some(&nonce));
        assert_eq!(vault.send(&reuse).await.said(), "403 deviceRevoked nonce");

        vault.state().token = Token::Live;
        assert_eq!(vault.send(&used).await.said(), USED);
        let fresh = vault.signed(TABLET_SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&fresh).await.said(), "200 - nonce");
    });
}

/// Card T22d4e, test 4: a device that may still be registered keeps its cache.
#[test]
fn inv_4_a_revocation_that_failed_forgets_nothing() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        let used = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");

        vault.state().token = Token::Reused;
        vault.sql(
            "CREATE TRIGGER t BEFORE UPDATE ON device_index BEGIN SELECT RAISE(ABORT,'no'); END",
        );
        let reuse = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&reuse).await.said(), "500 serverFail nonce");
        assert_eq!(vault.revoked(), 0);

        vault.state().token = Token::Live;
        assert_eq!(vault.send(&used).await.said(), USED);
        let fresh = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&fresh).await.said(), "200 - nonce");
    });
}

/// Card T22d4e: a good refresh, a login and a refresh refused for another reason leave the used proof used.
#[test]
fn inv_4_only_a_reuse_forgets_the_cache_of_a_device() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce().await;
        let body = refresh_body(REFRESH);
        let used = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&used).await.said(), "200 - nonce");

        vault.state().token = Token::Unknown;
        let refused = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&refused).await.said(), "401 invalid_token");
        let start = vault.signed(SEED, START, &start_body(PHONE), Some(&nonce));
        assert_eq!(vault.send(&start).await.said(), "200 - nonce");
        let finish = vault.signed(SEED, FINISH, &finish_body(PHONE), Some(&nonce));
        assert_eq!(vault.send(&finish).await.said(), "200 - nonce");

        vault.state().token = Token::Live;
        assert_eq!(vault.send(&used).await.said(), USED);
        let fresh = vault.signed(SEED, REFRESHED, &body, Some(&nonce));
        assert_eq!(vault.send(&fresh).await.said(), "200 - nonce");
    });
}

/// Test 16.
#[test]
fn one_file_calls_revoke_reused() {
    fn callers(directory: &Path, found: &mut Vec<String>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() && name != "tests" {
                callers(&path, found);
            } else if name != "tests.rs" && path.is_file() {
                let text = fs::read_to_string(&path).unwrap();
                if text.contains(".revoke_reused(") {
                    found.push(path.to_str().unwrap().to_owned());
                }
            }
        }
    }
    let mut found = Vec::new();
    callers(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut found,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].ends_with("callers/open.rs"), "{found:?}");
}

/// Test 10.
#[test]
fn inv_7_nothing_of_these_calls_is_in_a_log_line() {
    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .args(["--exact", "--nocapture"])
        .arg("http::open::tests::the_process_whose_output_is_read")
        .env(CHILD, "1")
        .output()
        .unwrap();
    let mut text = String::from_utf8(output.stdout).unwrap();
    text += &String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{text}");
    assert!(text.contains("the child has run"), "{text}");
    let secrets = [
        REFRESH.to_owned(),
        pair_text('a', 1),
        pair_text('r', 1),
        hex(PHONE),
        hex(ANNA),
        "a1a1a1a1-".to_owned(),
        base64url(&[1; 96]),
        base64url(&[2; 64]),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret), "{secret}: {text}");
    }
}

const CHILD: &str = "T22D4D_CHILD";

#[test]
fn the_process_whose_output_is_read() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    run(async {
        let vault = Vault::new().await;
        vault.call(START, &start_body(PHONE)).await;
        vault.call(FINISH, &finish_body(PHONE)).await;
        vault.call(REFRESHED, &refresh_body(REFRESH)).await;
        vault.state().token = Token::Reused;
        vault.sql(
            "CREATE TRIGGER t BEFORE UPDATE ON device_index BEGIN SELECT RAISE(ABORT,'no'); END",
        );
        vault.call(REFRESHED, &refresh_body(REFRESH)).await;
        vault
            .send(&request(REFRESHED, "", &refresh_body(REFRESH)[1..]))
            .await;
    });
    println!("the child has run");
}
