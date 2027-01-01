//! The tests of card T22d4c, by their numbers there.

mod completion;
pub(crate) mod fixture;

use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::Duration;

use inkfold_evp::AuthRefusal;
use tokio::runtime::Builder;
use tokio::time::{sleep, timeout};

use super::*;
use crate::http::serve::Limits;
use fixture::*;

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let done = timeout(Duration::from_mins(2), test).await;
        done.expect("the test took too long")
    })
}

const UPLOAD: Route = Route {
    method: "POST",
    path: "/jmap/upload/",
    kind: "application/octet-stream",
    body: "0123456789",
};

const DOWNLOAD: Route = Route {
    method: "GET",
    path: "/jmap/download/{me}/b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0/application%2Foctet-stream/blob",
    kind: "",
    body: "",
};

/// Every route that takes a token.
const ROUTES: [Route; 7] = [API, SESSION, UPLOAD, DOWNLOAD, START, FINISH, LOGOUT];

/// What each says to a caller who is let in. The download is of a blob that is not there.
const LET_IN: [&str; 7] = [
    "200 - nonce",
    "200 - nonce",
    "200 application/octet-stream nonce",
    "404 notFound nonce",
    "200 - nonce",
    "204 - nonce",
    "204 - nonce",
];

#[test]
fn a_caller_is_let_in_at_every_route_with_a_token() {
    run(async {
        for who in [ANNAS, OWNERS] {
            for (route, said) in ROUTES.into_iter().zip(LET_IN) {
                let vault = Vault::new().await;
                let reply = vault.request(who, route).await;
                assert_eq!(reply.said(), said, "{}", route.path);
            }
        }
        // `Member`: the handlers hear the account, the role and the device of the checked token.
        let vault = Vault::new().await;
        for who in [ANNAS, OWNERS] {
            assert_eq!(vault.request(who, API).await.said(), "200 - nonce");
        }
        let heard = [
            format!("{} Member d0", ANNAS.id()),
            format!("{} Owner 0d", OWNERS.id()),
        ];
        assert_eq!(vault.ran(), heard);
        vault.sql("UPDATE account SET role='admin' WHERE login='a@example.org'");
        assert_eq!(vault.request(ANNAS, API).await.said(), "200 - nonce");
        assert_eq!(vault.ran(), [format!("{} Admin d0", ANNAS.id())]);
    });
}

#[test]
fn a_new_password_is_answered_with_the_bytes_of_vault_auth() {
    run(async {
        let vault = Vault::new().await;
        let reply = vault.request(ANNAS, START).await;
        let response = base64url(&[7; 64]);
        let body = format!(r#"{{"registrationResponse":"{response}"}}"#);
        assert_eq!(reply.body, body);
        assert_eq!(
            vault.asked(),
            [
                "FindAccess",
                "FindDevice",
                "FindAccess",
                "FindDevice",
                "Use",
                "PasswordStart"
            ]
        );
    });
}

#[test]
fn a_password_change_is_finished_at_vault_auth() {
    run(async {
        let vault = Vault::new().await;
        let record: [u8; 192] = std::array::from_fn(|n| u8::try_from(n).unwrap());
        let body = format!(r#"{{"registrationUpload":"{}"}}"#, base64url(&record));
        let route = Route {
            body: &body,
            ..FINISH
        };
        assert_eq!(vault.request(ANNAS, route).await.said(), "204 - nonce");
        assert!(vault.asked().contains(&"PasswordFinish"));
        let given = vault.state().new_record.expect("the record");
        assert_eq!(given.as_flattened(), record);
    });
}

/// Card T22b2: a proof is at most 60 seconds old or ahead, and its `jti` at most 64 bytes.
#[test]
fn inv_4_a_proof_is_held_to_its_age_and_its_jti() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let now = vault.now();
        let fits = "j".repeat(64);
        let long = "j".repeat(65);
        let cases = [
            (now - 60, "old", "200 - nonce"),
            (now - 61, "too old", "401 invalid_dpop_proof"),
            (now + 60, "ahead", "200 - nonce"),
            (now + 61, "too far ahead", "401 invalid_dpop_proof"),
            (now, fits.as_str(), "200 - nonce"),
            (now, long.as_str(), "401 invalid_dpop_proof"),
        ];
        for (iat, jti, said) in cases {
            let request = Vault::signed_at(ANNAS, 1, API, Some(&nonce), iat, jti);
            let reply = vault.send(&request).await;
            assert_eq!(
                &reply.said()[..said.len().min(reply.said().len())],
                said,
                "{jti}"
            );
        }
    });
}

/// Card T22b2: an account's cache holds 1,024 `jti`s and refuses the next one.
#[test]
fn inv_4_an_account_holds_1_024_jtis() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let callers = &vault.callers;
        let url = format!("{BASE}/jmap");
        for n in 0..=1_024 {
            let token = callers.token(ANNAS.token).await;
            let token = token.ok().flatten().expect("the token");
            let now = vault.now();
            let jti = format!("jti-{n}");
            let proof = proof(1, "POST", "/jmap", ANNAS.token, Some(&nonce), "", now, &jti);
            let step = callers.first_step(token, &proof, "POST", &url, Purpose::Any);
            let passed = matches!(step.await, FirstStep::Passed(..));
            assert_eq!(passed, n < 1_024, "proof {n}");
        }
    });
}

#[test]
fn a_vault_that_serves_no_account_asks_nobody() {
    run(async {
        let vault = Vault::new().await;
        vault.serving.store(false, Ordering::SeqCst);
        let request = vault.signed(ANNAS, 1, API, None);
        assert_eq!(vault.send(&request).await.said(), "503 serverUnavailable");
        assert_eq!(vault.asked(), [] as [&str; 0]);
    });
}

/// Test 1: each refusal of the gate, with or without a nonce as SCR-060 has it.
#[test]
fn each_refusal_of_the_gate_has_its_answer() {
    type Spoil = fn(&Vault);
    let cases: [(&str, Route, Spoil); 12] = [
        ("401 invalid_token", API, |v| v.state().tokens.clear()),
        // The proof holds and the token has ended: row 9, so with a nonce.
        ("401 invalid_token nonce", API, |v| {
            let now = v.now();
            v.state().token(ANNAS).end = now;
        }),
        ("403 deviceRevoked", API, |v| {
            v.sql("UPDATE device_index SET revoked=1");
        }),
        ("403 accountSuspended nonce", API, |v| {
            v.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
        }),
        ("403 forbidden nonce", API, |v| {
            v.sql("UPDATE account SET state='offboarding' WHERE login='a@example.org'");
        }),
        ("403 passwordLoginNeeded nonce", START, |v| {
            v.state().token(ANNAS).from_login = false;
        }),
        ("429 rateLimit nonce", START, |v| {
            v.state().password = Some(PasswordSays::Wait(900));
        }),
        ("400 notRequest nonce", START, |v| {
            v.state().password = Some(PasswordSays::Refused(AuthRefusal::Malformed));
        }),
        ("403 passwordLoginNeeded nonce", START, |v| {
            v.state().password = Some(PasswordSays::Refused(AuthRefusal::NotFromLogin));
        }),
        ("503 serverUnavailable", API, |v| v.wrong(2, Wrong::Away)),
        ("500 serverFail", API, |v| v.wrong(1, Wrong::Failed)),
        // A damaged stored key: counted below.
        ("500 serverFail", API, |v| {
            let mut state = v.state();
            state.devices.insert(PHONE, (ANNA, [0; 32]));
        }),
    ];
    run(async {
        for (said, route, spoil) in cases {
            let vault = Vault::new().await;
            let nonce = vault.nonce(ANNAS).await;
            spoil(&vault);
            let request = vault.signed(ANNAS, 1, route, Some(&nonce));
            let reply = vault.send(&request).await;
            assert_eq!(reply.said(), said);
            assert_eq!(vault.ran(), [] as [&str; 0], "{said}");
            let retry = if said.starts_with("429") {
                Some("900")
            } else {
                None
            };
            assert_eq!(reply.field("retry-after"), retry);
            let damaged = vault.state().devices[&PHONE].1 == [0; 32];
            assert_eq!(vault.counted("damaged_key"), u64::from(damaged));
        }
        // A proof of another key, and a proof without a nonce.
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let request = vault.signed(ANNAS, 9, API, Some(&nonce));
        let reply = vault.send(&request).await;
        assert_eq!(reply.said(), "401 invalid_dpop_proof");
        let reply = vault.send(&vault.signed(ANNAS, 1, API, None)).await;
        assert_eq!(reply.said(), "401 use_dpop_nonce nonce");
    });
}

/// Test 2: `token`, `first_step`, `second_step`.
#[test]
fn inv_4_an_absent_login_service_is_no_invalid_token() {
    run(async {
        // The five questions of a request: the token's, the device's, and both again with the first use. The first
        // is below.
        for n in 2..=5 {
            for (how, said) in [(Wrong::Away, "503"), (Wrong::Silent, "500")] {
                let limits = Limits {
                    check: Duration::from_millis(500),
                    ..Limits::START
                };
                let vault = Vault::with(Options {
                    limits,
                    ..Options::default()
                })
                .await;
                let nonce = vault.nonce(ANNAS).await;
                vault.wrong(n, how);
                let request = vault.signed(ANNAS, 1, API, Some(&nonce));
                let reply = vault.send(&request).await;
                assert_eq!(&reply.status[..3], said, "question {n}");
                assert!(reply.field("www-authenticate").is_none());
                assert_eq!(vault.ran(), [] as [&str; 0], "question {n}");
            }
        }
        // The first question of all, to a service that was never there.
        let vault = Vault::new().await;
        vault.wrong(1, Wrong::Away);
        let reply = vault.send(&vault.signed(ANNAS, 1, API, None)).await;
        assert_eq!(reply.said(), "503 serverUnavailable");
    });
}

/// Test 2: `still_allowed`; test 10: another key at row 15a; and the nonce of each step.
#[test]
fn the_last_look_answers_as_the_others_and_reads_no_account() {
    run(async {
        // The questions of `still_allowed` are the token's and the device's. For the first to find nobody, the last
        // one of row 14 closes its connection behind its answer: the token is used already, so that is the device's.
        let cases = [
            (Some((3, Wrong::Away)), None, Ended::Away),
            (None, Some((2, Wrong::Away)), Ended::Away),
            (None, Some((2, Wrong::Failed)), Ended::Fault),
            (None, None, Ended::Fault),
        ];
        for (before, after, ended) in cases {
            let vault = Vault::new().await;
            vault.state().token(ANNAS).first_use = false;
            let nonce = vault.nonce(ANNAS).await;
            let step = first(&vault, &nonce).await;
            if let Some((n, how)) = before {
                vault.wrong(n, how);
            }
            let (accepted, _) = vault.callers.second_step(step, sha256(b"")).await;
            let accepted = accepted.expect("the second step");
            let opened = vault.opened.load(Ordering::SeqCst);
            if let Some((n, how)) = after {
                vault.wrong(n, how);
            } else if before.is_none() {
                vault.state().devices.insert(PHONE, (ANNA, public(9)));
            }
            let (again, _) = vault.callers.still_allowed(accepted).await;
            assert_eq!(again.err(), Some(ended));
            assert_eq!(vault.opened.load(Ordering::SeqCst), opened);
            let other = u64::from(before.is_none() && after.is_none());
            assert_eq!(vault.counted("other_key"), other);
        }
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let step = first(&vault, &nonce).await;
        let (accepted, told) = vault.callers.second_step(step, sha256(b"")).await;
        assert!(same_nonce(told.as_ref(), &nonce));
        // The nonce of the last look is its own: the account's has changed since.
        vault.advance(301);
        let opened = vault.opened.load(Ordering::SeqCst);
        let (again, told) = vault.callers.still_allowed(accepted.unwrap()).await;
        assert!(again.is_ok());
        assert!(told.is_some() && !same_nonce(told.as_ref(), &nonce));
        assert_eq!(vault.opened.load(Ordering::SeqCst), opened);
    });
}

/// Rows 6 to 9 by hand, for a request of Anna's to `/jmap`.
async fn first(vault: &Vault, nonce: &str) -> Caller<gate::FirstStep> {
    let callers = &vault.callers;
    let token = callers.token(ANNAS.token).await;
    let token = token.ok().flatten().expect("the token");
    let now = vault.now();
    let proof = proof(
        1,
        "POST",
        "/jmap",
        ANNAS.token,
        Some(nonce),
        "",
        now,
        "by-hand",
    );
    let url = format!("{BASE}/jmap");
    let first = callers.first_step(token, &proof, "POST", &url, Purpose::Any);
    let FirstStep::Passed(caller, told) = first.await else {
        panic!("the first step");
    };
    assert!(same_nonce(Some(&told), nonce));
    assert_eq!(caller.account, ANNAS.id());
    assert_eq!(caller.lives, Duration::from_mins(15));
    caller
}

/// Test 3, and that the clock is read again at row 14.
#[test]
fn what_ends_between_the_proof_and_the_last_byte_takes_no_effect() {
    type Spoil = fn(&Vault);
    let cases: [(&str, Spoil); 3] = [
        ("403 deviceRevoked nonce", |v| {
            v.sql("UPDATE device_index SET revoked=1");
        }),
        ("403 accountSuspended nonce", |v| {
            v.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
        }),
        ("401 invalid_token nonce", |v| v.advance(900)),
    ];
    run(async {
        for (said, spoil) in cases {
            for route in [API, START, FINISH, UPLOAD] {
                let vault = Vault::new().await;
                let nonce = vault.nonce(ANNAS).await;
                vault.asked();
                let request = vault.signed(ANNAS, 1, route, Some(&nonce));
                let (head, last) = request.split_at(request.len() - 1);
                let mut client = vault.connect().await;
                client.send(head).await;
                until(&vault, "FindDevice").await;
                spoil(&vault);
                client.send(last).await;
                let reply = client.reply().await.unwrap();
                assert_eq!(reply.said(), said, "{}", route.path);
                assert_eq!(vault.ran(), [] as [&str; 0]);
                let asked = vault.asked();
                assert!(
                    !asked
                        .iter()
                        .any(|q| q.starts_with("Password") || *q == "Use")
                );
                assert_eq!(blobs(&vault), 0);
            }
        }
    });
}

async fn until(vault: &Vault, question: &str) {
    while !vault.state().asked.contains(&question) {
        sleep(Duration::from_millis(5)).await;
    }
    // The answer is on its way; row 9 follows it at once.
    sleep(Duration::from_millis(100)).await;
}

/// How many uploads Anna has stored.
fn blobs(vault: &Vault) -> usize {
    let database = inkfold_store::database_path(&vault.data, inkfold_store::AccountUuid(ANNA));
    let files = std::fs::read_dir(database.with_file_name("blobs"));
    files.map_or(0, |files| {
        files
            .flatten()
            .map(|entry| {
                if entry.path().is_dir() {
                    std::fs::read_dir(entry.path()).unwrap().count()
                } else {
                    1
                }
            })
            .sum()
    })
}

/// The answer's nonce is the one of the step that decided it: each step's, as the account's nonce changes between.
/// A logout is not here: it has no body, so nothing can change between its steps while the client holds a byte back.
#[test]
fn inv_4_the_nonce_is_the_one_of_the_deciding_step() {
    run(async {
        for route in [API, START, FINISH, UPLOAD] {
            for refused in [false, true] {
                let vault = Vault::new().await;
                let first = vault.nonce(ANNAS).await;
                let others = vault.nonce(OWNERS).await;
                vault.asked();
                let request = vault.signed(ANNAS, 1, route, Some(&first));
                let (head, last) = request.split_at(request.len() - 1);
                let mut client = vault.connect().await;
                client.send(head).await;
                until(&vault, "FindDevice").await;
                vault.advance(301);
                if refused {
                    vault.sql("UPDATE account SET state='suspended' WHERE login='a@example.org'");
                }
                client.send(last).await;
                let reply = client.reply().await.unwrap();
                let told = reply.nonce().expect("a nonce").to_owned();
                assert_ne!(told, first, "{}", route.path);
                assert_ne!(told, others);
                if !refused {
                    // And it is Anna's: her next proof with it holds.
                    let next = vault.signed(ANNAS, 1, SESSION, Some(&told));
                    let next = vault.send(&next).await;
                    assert_ne!(next.status[..3], *"401");
                }
            }
        }
    });
}

/// A logout and each half of a password change go out with the nonce of their own call.
#[test]
fn inv_4_the_nonce_of_a_call_of_the_login_is_the_one_sent() {
    run(async {
        for route in [LOGOUT, START, FINISH] {
            let vault = Vault::new().await;
            vault.marked.store(true, Ordering::SeqCst);
            let reply = vault.request(ANNAS, route).await;
            assert_eq!(reply.nonce(), Some(OF_THE_CALL), "{}", route.path);
        }
    });
}

/// A request that waits for its share is asked once more, and its answer has the nonce of that question.
#[test]
#[expect(
    clippy::await_holding_lock,
    reason = "the lock is what keeps the first request's work from its end"
)]
fn inv_4_the_nonce_after_a_wait_is_the_one_of_the_last_look() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let request = vault.signed(ANNAS, 1, API, Some(&nonce));
        let next = vault.signed(ANNAS, 1, API, Some(&nonce));
        let ran = Arc::clone(&vault.ran.0);
        // The first one's work cannot end, so it keeps the account's turn.
        let held = ran.lock().unwrap();
        let mut first = vault.connect().await;
        first.send(&request).await;
        sleep(Duration::from_millis(300)).await;
        let mut second = vault.connect().await;
        second.send(&next).await;
        sleep(Duration::from_millis(300)).await;
        vault.advance(301);
        drop(held);
        assert!(first.reply().await.is_some());
        let reply = second.reply().await.unwrap();
        assert_eq!(reply.said(), "200 - nonce");
        assert_ne!(reply.nonce(), Some(nonce.as_str()));
    });
}

/// Test 4: before a byte of the body.
#[test]
fn a_token_from_a_refresh_changes_no_password() {
    run(async {
        for route in [START, FINISH] {
            let vault = Vault::new().await;
            vault.state().token(ANNAS).from_login = false;
            let nonce = vault.nonce(ANNAS).await;
            let request = vault.signed(ANNAS, 1, route, Some(&nonce));
            let head = &request[..request.len() - route.body.len()];
            let reply = vault.send(head).await;
            assert_eq!(reply.said(), "403 passwordLoginNeeded nonce");
        }
        // Every other route takes it.
        let vault = Vault::new().await;
        vault.state().token(ANNAS).from_login = false;
        assert_eq!(vault.request(ANNAS, API).await.said(), "200 - nonce");
    });
}

/// Test 5, with D4-6.
#[test]
fn a_logout_ends_the_token_and_a_lost_one_is_our_fault() {
    run(async {
        let vault = Vault::new().await;
        let reply = vault.request(ANNAS, LOGOUT).await;
        assert_eq!(reply.said(), "204 - nonce");
        assert!(vault.asked().contains(&"LogOut"));
        let again = vault.signed(ANNAS, 1, LOGOUT, reply.nonce());
        assert_eq!(vault.send(&again).await.said(), "401 invalid_token");

        // The question for the logout is the sixth.
        for how in [Wrong::Lost, Wrong::Silent] {
            for route in [LOGOUT, START, FINISH] {
                let limits = Limits {
                    check: Duration::from_millis(500),
                    ..Limits::START
                };
                let vault = Vault::with(Options {
                    limits,
                    ..Options::default()
                })
                .await;
                let nonce = vault.nonce(ANNAS).await;
                vault.wrong(6, how);
                let request = vault.signed(ANNAS, 1, route, Some(&nonce));
                let started = std::time::Instant::now();
                let reply = vault.send(&request).await;
                // The server's deadline, before the seven seconds of the client of `vault-auth`.
                assert!(started.elapsed() < Duration::from_secs(5), "{}", route.path);
                assert_eq!(reply.said(), "500 serverFail nonce", "{}", route.path);
            }
        }
    });
}

#[test]
fn inv_4_a_login_service_that_is_away_at_a_logout_or_a_password_call_is_503() {
    run(async {
        // The question for the call is the sixth.
        for route in [LOGOUT, START, FINISH] {
            let vault = Vault::new().await;
            let nonce = vault.nonce(ANNAS).await;
            vault.wrong(6, Wrong::Away);
            let reply = vault
                .send(&vault.signed(ANNAS, 1, route, Some(&nonce)))
                .await;
            assert_eq!(
                reply.said(),
                "503 serverUnavailable nonce",
                "{}",
                route.path
            );
        }
    });
}

/// A question that is sent holds its place without its client.
#[test]
fn a_logout_keeps_the_accounts_place_until_it_is_answered() {
    run(async {
        let limits = Limits {
            others: 1,
            ..Limits::START
        };
        let vault = Vault::with(Options {
            limits,
            ..Options::default()
        })
        .await;
        let nonce = vault.nonce(ANNAS).await;
        vault.asked();
        vault.state().slow_logout = Duration::from_secs(2);
        let mut client = vault.connect().await;
        client
            .send(&vault.signed(ANNAS, 1, LOGOUT, Some(&nonce)))
            .await;
        until(&vault, "LogOut").await;
        drop(client);
        sleep(Duration::from_millis(200)).await;
        // Anna's one place for such a request is still taken.
        let next = vault.signed(ANNAS, 1, SESSION, Some(&nonce));
        let reply = vault.send(&next).await;
        assert_eq!(&reply.status[..3], "429", "{reply:?}");
    });
}

/// Test 6.
#[test]
fn the_two_bodies_of_a_password_change_are_read_strictly() {
    const TEXT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let start = |value: &str| format!(r#"{{"registrationRequest":"{value}"}}"#);
    let upload = |length: usize| format!(r#"{{"registrationUpload":"{}"}}"#, "A".repeat(length));
    let nine: Vec<_> = (0..9).map(|n| format!(r#""m{n}":1"#)).collect();
    let long = start(&"A".repeat(4_097 - 26));
    let cases = [
        (START, start(&TEXT[1..]), "400 notRequest nonce"),
        (START, start(&format!("{TEXT}A")), "400 notRequest nonce"),
        (START, start(&format!("{TEXT}=")), "400 notRequest nonce"),
        (
            START,
            format!(r#"{{"registrationRequest":"{TEXT}","x":1}}"#),
            "400 notRequest nonce",
        ),
        (
            START,
            format!(r#"{{"registrationRequest":"{TEXT}","registrationRequest":"{TEXT}"}}"#),
            "400 notJSON nonce",
        ),
        (
            START,
            format!("{{{}}}", nine.join(",")),
            "400 notRequest nonce",
        ),
        (
            START,
            r#"{"registrationRequest":[]}"#.to_owned(),
            "400 notRequest nonce",
        ),
        (START, long, "400 notRequest nonce"),
        (START, "{".to_owned(), "400 notJSON nonce"),
        (START, String::new(), "400 notJSON nonce"),
        (FINISH, upload(255), "400 notRequest nonce"),
        (FINISH, upload(257), "400 notRequest nonce"),
        (FINISH, "{".to_owned(), "400 notJSON nonce"),
    ];
    run(async {
        for (route, body, said) in cases {
            let vault = Vault::new().await;
            let route = Route {
                body: &body,
                ..route
            };
            let reply = vault.request(ANNAS, route).await;
            assert_eq!(reply.said(), said, "{}", route.body);
            let asked = vault.asked();
            assert!(
                !asked.iter().any(|q| q.starts_with("Password")),
                "{asked:?}"
            );
        }
    });
}

/// Test 7: refused after its last byte, and cut off where the client stops.
#[test]
fn an_upload_ends_with_its_token() {
    run(async {
        let vault = Vault::new().await;
        let now = vault.now();
        vault.state().token(ANNAS).end = now + 1;
        let nonce = vault.nonce(ANNAS).await;
        let request = vault.signed(ANNAS, 1, UPLOAD, Some(&nonce));
        let mut client = vault.connect().await;
        client.send(&request[..request.len() - 1]).await;
        // One second is left, and the rest never comes.
        let started = std::time::Instant::now();
        assert!(client.reply().await.is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(blobs(&vault), 0);
    });
}

/// Test 9: the key that `vault-auth` names is another account's, and the proof is signed with it.
#[test]
fn inv_11_the_key_of_vault_auth_is_the_one_in_the_members_database() {
    run(async {
        let pairs = [
            (ANNAS, OWNERS, "member"),
            (ANNAS, OWNERS, "admin"),
            (OWNERS, ANNAS, "owner"),
        ];
        for enrolled in [true, false] {
            for (who, other, role) in pairs {
                for route in ROUTES {
                    let vault = Vault::with(Options {
                        enrolled,
                        ..Options::default()
                    })
                    .await;
                    if role == "admin" {
                        vault.sql("UPDATE account SET role='admin' WHERE login='a@example.org'");
                    }
                    let seed = if enrolled {
                        let key = public(other.seed);
                        let mut state = vault.state();
                        state.devices.insert(who.device, (who.account, key));
                        state.token(who).key = key;
                        other.seed
                    } else {
                        who.seed
                    };
                    let nonce = vault.nonce(Who { seed, ..who }).await;
                    vault.asked();
                    let request = vault.signed(who, seed, route, Some(&nonce));
                    let reply = vault.send(&request).await;
                    assert_eq!(reply.said(), "500 serverFail nonce", "{}", route.path);
                    assert_eq!(vault.ran(), [] as [&str; 0]);
                    // Only the first use of the pair is stored.
                    let asked = vault.asked();
                    let last = ["FindAccess", "FindDevice", "Use"];
                    assert_eq!(asked[2..], last, "{}", route.path);
                    assert_eq!(vault.counted("other_key"), 1);
                    assert_eq!(blobs(&vault), 0);
                }
            }
        }
    });
}

/// Test 10: a busy store, a failing one, and no account is opened without a proof.
#[test]
fn a_busy_store_is_503_and_a_stranger_opens_no_file() {
    run(async {
        let vault = Vault::new().await;
        let nonce = vault.nonce(ANNAS).await;
        let opened = || vault.opened.load(Ordering::SeqCst);
        let before = opened();
        // Signed with another key, and without a nonce.
        let request = vault.signed(ANNAS, 9, API, Some(&nonce));
        assert_eq!(vault.send(&request).await.said(), "401 invalid_dpop_proof");
        let request = vault.signed(ANNAS, 1, API, None);
        assert_eq!(
            vault.send(&request).await.said(),
            "401 use_dpop_nonce nonce"
        );
        assert_eq!(opened(), before);
        vault.busy.store(true, Ordering::SeqCst);
        let request = vault.signed(ANNAS, 1, API, Some(&nonce));
        let reply = vault.send(&request).await;
        assert_eq!(reply.said(), "503 serverUnavailable nonce");
        assert_eq!(vault.ran(), [] as [&str; 0]);
        assert_eq!(opened(), before + 1);
        vault.busy.store(false, Ordering::SeqCst);
        vault.failing.store(true, Ordering::SeqCst);
        let request = vault.signed(ANNAS, 1, API, Some(&nonce));
        let reply = vault.send(&request).await;
        assert_eq!(reply.said(), "500 serverFail nonce");
        assert_eq!(vault.ran(), [] as [&str; 0]);
    });
}

/// Test 8: no token, id, key or body in a log line through a request of each kind, the refused ones too.
#[test]
fn inv_7_nothing_of_a_request_is_in_a_log_line() {
    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .args(["--exact", "--nocapture"])
        .arg("callers::tests::the_process_whose_output_is_read")
        .env(CHILD, "1")
        .output()
        .unwrap();
    let mut text = String::from_utf8(output.stdout).unwrap();
    text += &String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{text}");
    assert!(text.contains("the child has run"), "{text}");
    let secrets = [
        ANNAS.token.to_owned(),
        ANNAS.id(),
        "a1a1a1a1".to_owned(),
        "d0d0d0d0".to_owned(),
        base64url(&public(1)),
        base64url(&public(2)),
        "registrationUpload".to_owned(),
        "AAAAAAAAAAAAAAAA".to_owned(),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret), "{secret}: {text}");
    }
}

const CHILD: &str = "T22D4C_CHILD";

#[test]
fn the_process_whose_output_is_read() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    run(async {
        for route in ROUTES {
            let vault = Vault::new().await;
            vault.request(ANNAS, route).await;
        }
        let vault = Vault::new().await;
        vault.state().devices.insert(PHONE, (ANNA, public(2)));
        vault.state().token(ANNAS).key = public(2);
        let nonce = vault.nonce(Who { seed: 2, ..ANNAS }).await;
        vault.send(&vault.signed(ANNAS, 2, API, Some(&nonce))).await;
        let mut counters = String::new();
        vault.registry.write_prometheus(&mut counters).unwrap();
        println!("{counters}");
    });
    println!("the child has run");
}
