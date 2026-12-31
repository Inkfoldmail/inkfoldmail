//! The tests of card T22d4a, by their numbers there, against the fake `vault-auth`.

use std::env;
use std::process::Command;
use std::sync::atomic::Ordering::SeqCst;

use inkfold_evp as evp;
use tokio::runtime::Builder;
use tokio::time::sleep;

use super::fake::{Fake, Reply, answers, frame, socket_path};
use super::*;

const ALICE: AccountId = AccountId([0xa1; 16]);
const BOB: AccountId = AccountId([0xb0; 16]);
const PHONE: DeviceId = DeviceId([0xd0; 16]);
const NOW: u64 = 1_798_502_400;
const HELD: u8 = 0xee;
/// Far longer than any deadline of a test, far shorter than a hang.
const SOON: Duration = Duration::from_secs(20);

const LONG: Pool = Pool {
    before: NonZeroUsize::MIN.saturating_add(1),
    proven: NonZeroUsize::MIN.saturating_add(3),
    wait: Duration::from_secs(5),
    answer: Duration::from_secs(5),
    idle: Duration::from_secs(5),
};

fn run<F: Future>(test: F) -> F::Output {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(test)
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn client(socket: PathBuf, uid: u32, pool: Pool) -> (Logins, Registry) {
    let registry = Registry::default();
    let settings = Settings { socket, uid, pool };
    (Logins::new(settings, &registry).unwrap(), registry)
}

fn logins(fake: &Fake, pool: Pool) -> (Logins, Registry) {
    client(fake.socket.clone(), me(), pool)
}

#[track_caller]
fn counted(registry: &Registry, counter: &str, times: u64) {
    let mut text = String::new();
    registry.write_prometheus(&mut text).unwrap();
    let line = format!("inkfoldmail_vault_core_auth_{counter}_total {times}");
    assert!(text.lines().any(|found| found == line), "{line} in {text}");
}

fn token(byte: u8) -> TokenHash {
    TokenHash([byte; 32])
}

/// Waits for what the fake's threads do, and fails rather than hangs.
async fn until(done: impl Fn() -> bool) {
    let waited = async {
        while !done() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let in_time = timeout(Duration::from_secs(10), waited).await;
    assert!(in_time.is_ok(), "the fake saw nothing of the kind");
}

/// An `Access` for the account whose id is 16 times `whose`.
fn access(whose: u8, jkt: &'static [u8; 43]) -> A<'static> {
    A::Access(evp::Access {
        account: Uuid([whose; 16]),
        device: Uuid(PHONE.0),
        jkt,
        expires: NOW + 900,
        from_login: true,
        first_use: false,
    })
}

fn tokens(access: &'static [u8; 43], refresh: &'static [u8; 43]) -> A<'static> {
    A::Pair(evp::Pair {
        access,
        refresh,
        expires_in: 900,
    })
}

/// Answers each `FindAccess` with the account that the first byte of its token names.
fn own_account(question: &Q) -> Reply {
    let Q::FindAccess(asked) = question else {
        panic!("only FindAccess here");
    };
    answers(&access(asked.token[0], &[b'j'; 43]))
}

async fn whose(logins: &Logins, byte: u8) -> Result<u8, Failure> {
    let found = logins.find_access(&token(byte), NOW).await?;
    Ok(found.unwrap().account.0[0])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    FindAccess,
    FindRefresh,
    FindDevice,
    Use,
    Refresh,
    LogOut,
    LoginStart,
    LoginFinish,
    PasswordStart,
    PasswordFinish,
}

const CALLS: [Call; 10] = [
    Call::FindAccess,
    Call::FindRefresh,
    Call::FindDevice,
    Call::Use,
    Call::Refresh,
    Call::LogOut,
    Call::LoginStart,
    Call::LoginFinish,
    Call::PasswordStart,
    Call::PasswordFinish,
];

/// The arguments differ from call to call, so that a swapped one shows.
const TOKEN: u8 = 0x11;
const KE1: [u8; 96] = counting(0);
const KE3: [u8; 64] = counting(100);
const REQUEST: [u8; 32] = [0x44; 32];
const UPLOAD: [u8; 192] = counting(50);

/// `from`, `from + 1` and so on, so that no block is like another.
const fn counting<const N: usize>(mut from: u8) -> [u8; N] {
    let mut bytes = [0; N];
    let mut at = 0;
    while at < N {
        bytes[at] = from;
        (from, at) = (from.wrapping_add(1), at + 1);
    }
    bytes
}

/// The frame that the call must send.
fn question(call: Call, now: u64) -> Vec<u8> {
    let about = || AccessQuestion {
        now,
        token: Zeroizing::new([TOKEN; 32]),
    };
    let spent = || RefreshQuestion {
        now,
        device: Uuid(PHONE.0),
        token: Zeroizing::new([TOKEN; 32]),
    };
    let device = Uuid(PHONE.0);
    let question = match call {
        Call::FindAccess => Q::FindAccess(about()),
        Call::FindRefresh => Q::FindRefresh(spent()),
        Call::FindDevice => Q::FindDevice(device),
        Call::Use => Q::Use(about()),
        Call::Refresh => Q::Refresh(spent()),
        Call::LogOut => Q::LogOut(about()),
        Call::LoginStart => Q::LoginStart(LoginStart {
            device,
            ke1: [counting(0), counting(32), counting(64)],
        }),
        Call::LoginFinish => Q::LoginFinish(LoginFinish {
            now,
            device,
            ke3: Zeroizing::new([counting(100), counting(132)]),
        }),
        Call::PasswordStart => Q::PasswordStart(PasswordStart {
            now,
            token: Zeroizing::new([TOKEN; 32]),
            request: REQUEST,
        }),
        Call::PasswordFinish => Q::PasswordFinish(PasswordFinish {
            now,
            token: Zeroizing::new([TOKEN; 32]),
            upload: Zeroizing::new([
                counting(50),
                counting(82),
                counting(114),
                counting(146),
                counting(178),
                counting(210),
            ]),
        }),
    };
    let mut out = Vec::new();
    question.write(&mut out).unwrap();
    out
}

fn said<T>(result: Result<T, Failure>, value: impl FnOnce(T) -> String) -> String {
    match result {
        Ok(found) => value(found),
        Err(failure) => format!("{failure:?}"),
    }
}

fn text_of(pair: &Pair) -> String {
    let (access, refresh) = (&*pair.access_token, &*pair.refresh_token);
    format!("Pair {access} {refresh} {}", pair.expires_in)
}

/// Makes the call, and says in words what came back.
async fn ask(logins: &Logins, call: Call, now: u64) -> String {
    let token = token(TOKEN);
    match call {
        Call::FindAccess => said(logins.find_access(&token, now).await, |found| {
            found.map_or("None".to_owned(), |found| {
                let origin = match found.origin {
                    Origin::Login => "login",
                    Origin::Refresh => "refresh",
                };
                format!(
                    "Some {} {} {} {} {origin} {}",
                    found.account.0[0], found.device.0[0], found.jkt, found.end, found.first_use
                )
            })
        }),
        Call::FindRefresh => said(logins.find_refresh(PHONE, &token, now).await, |judged| {
            match judged {
                Judgment::Unknown => "Unknown",
                Judgment::Live => "Live",
                Judgment::LateCopy => "LateCopy",
                Judgment::Reused => "Reused",
            }
            .to_owned()
        }),
        Call::FindDevice => said(logins.find_device(PHONE).await, |found| {
            found.map_or("None".to_owned(), |(account, key)| {
                format!("Some {} {}", account.0[0], key[0])
            })
        }),
        Call::Use => said(logins.use_access(ALICE, &token, now).await, |done| {
            done.map_or("InvalidToken", |()| "Ok").to_owned()
        }),
        Call::LogOut => said(logins.log_out(ALICE, &token, now).await, |done| {
            done.map_or("InvalidToken", |()| "Ok").to_owned()
        }),
        Call::Refresh => said(
            logins.refresh(ALICE, PHONE, &token, now).await,
            |done| match done {
                Refreshed::Pair(pair) => text_of(&pair),
                Refreshed::InvalidToken => "InvalidToken".to_owned(),
                Refreshed::Reused => "Reused".to_owned(),
                Refreshed::TooOften { wait } => format!("TooOften {wait}"),
            },
        ),
        Call::LoginStart => said(
            logins.login_start(ALICE, PHONE, &KE1).await,
            |done| match done {
                Ok(ke2) => format!("Ke2 {} {}", ke2[0], ke2[319]),
                Err(refusal) => format!("{refusal:?}"),
            },
        ),
        Call::LoginFinish => {
            said(
                logins.login_finish(ALICE, PHONE, &KE3, now).await,
                |done| match done {
                    Ok(pair) => text_of(&pair),
                    Err(refusal) => format!("{refusal:?}"),
                },
            )
        }
        Call::PasswordStart => said(
            logins.password_start(ALICE, &token, &REQUEST, now).await,
            |done| match done {
                Ok(response) => format!("Response {} {}", response[0], response[63]),
                Err(refusal) => format!("{refusal:?}"),
            },
        ),
        Call::PasswordFinish => said(
            logins.password_finish(ALICE, &token, &UPLOAD, now).await,
            |done| done.map_or_else(|refusal| format!("{refusal:?}"), |()| "Ok".to_owned()),
        ),
    }
}

/// Every answer that the socket can carry.
fn every_answer() -> Vec<(&'static str, A<'static>)> {
    let mut ke2 = [[0; 32]; 10];
    (ke2[0][0], ke2[9][31]) = (1, 2);
    let mut response = [[0; 32]; 2];
    (response[0][0], response[1][31]) = (3, 4);
    let device = evp::Device {
        account: Uuid([7; 16]),
        pubkey: [8; 32],
    };
    let recovery = evp::Recovery {
        account: Uuid([7; 16]),
        device: Uuid([0; 16]),
        body: [0; 32],
    };
    vec![
        ("Access", access(7, &[b'j'; 43])),
        ("Device", A::Device(device)),
        ("Done", A::Done),
        ("Pair", tokens(&[b'a'; 43], &[b'r'; 43])),
        ("LoginAnswer", A::LoginAnswer(ke2)),
        ("PasswordAnswer", A::PasswordAnswer(response)),
        ("Recovery", A::Recovery(recovery)),
        ("Wait", A::Wait(evp::Wait { seconds: 30 })),
        ("1", A::Refused(Code::NotKnown)),
        ("2", A::Refused(Code::Spent)),
        ("3", A::Refused(Code::Reused)),
        ("4", A::Refused(Code::Malformed)),
        ("5", A::Refused(Code::LoginFailed)),
        ("6", A::Refused(Code::NotFromLogin)),
        ("7", A::Refused(Code::AlreadyStored)),
        ("9", A::Refused(Code::Failed)),
    ]
}

/// Deliverable 6, row for row. What is not listed is our fault.
fn expected(call: Call, answer: &str) -> String {
    let pair = format!("Pair {} {} 900", "a".repeat(43), "r".repeat(43));
    let access = format!("Some 7 208 {} {} login false", "j".repeat(43), NOW + 900);
    let value = match (call, answer) {
        (Call::FindAccess, "Access") => access.as_str(),
        (Call::FindAccess | Call::FindDevice, "1") => "None",
        (Call::FindRefresh, "Done") => "Live",
        (Call::FindRefresh, "1") => "Unknown",
        (Call::FindRefresh, "2") => "LateCopy",
        (Call::FindRefresh | Call::Refresh, "3") => "Reused",
        (Call::FindDevice, "Device") => "Some 7 8",
        (Call::Use | Call::LogOut | Call::PasswordFinish, "Done") => "Ok",
        (Call::Refresh | Call::LoginFinish, "Pair") => pair.as_str(),
        (Call::Refresh, "Wait") => "TooOften 30",
        (Call::Use | Call::LogOut | Call::PasswordStart | Call::PasswordFinish, "1")
        | (Call::Refresh, "1" | "2") => "InvalidToken",
        (Call::LoginStart, "LoginAnswer") => "Ke2 1 2",
        (Call::LoginStart | Call::PasswordStart, "Wait") => "Wait(30)",
        (Call::LoginStart, "1") => "UnknownDevice",
        (Call::LoginStart | Call::PasswordStart | Call::PasswordFinish, "4") => "Malformed",
        (Call::LoginFinish, "5") => "LoginFailed",
        (Call::PasswordStart, "PasswordAnswer") => "Response 3 4",
        (Call::PasswordStart | Call::PasswordFinish, "6") => "NotFromLogin",
        _ => "OurFault",
    };
    value.to_owned()
}

// Test 1.
#[test]
fn each_call_sends_its_question_and_takes_only_its_answers() {
    for call in CALLS {
        for (name, answer) in every_answer() {
            let (answer, asked) = (frame(&answer), question(call, NOW));
            let fake = Fake::new(move |heard| {
                let mut bytes = Vec::new();
                heard.write(&mut bytes).unwrap();
                assert!(bytes == asked, "another question");
                Reply::Bytes(answer.clone())
            });
            let (logins, _registry) = logins(&fake, LONG);
            let expected = expected(call, name);
            run(async {
                for _ in 0..2 {
                    let heard = ask(&logins, call, NOW).await;
                    assert_eq!(heard, expected, "{call:?} hears {name}");
                }
            });
            // An answer that does not fit closes its connection. Code 9 fits every question.
            let connections = if expected == "OurFault" && name != "9" {
                2
            } else {
                1
            };
            assert_eq!(
                fake.seen.connections.load(SeqCst),
                connections,
                "{call:?} {name}"
            );
        }
    }
}

#[test]
fn an_access_from_a_refresh_and_a_first_use_are_told_as_such() {
    let fake = Fake::new(|_| {
        let A::Access(mut found) = access(7, &[b'j'; 43]) else {
            unreachable!()
        };
        (found.from_login, found.first_use) = (false, true);
        answers(&A::Access(found))
    });
    let (logins, _registry) = logins(&fake, LONG);
    let heard = run(ask(&logins, Call::FindAccess, NOW));
    assert!(heard.ends_with("refresh true"), "{heard}");
}

// Test 2.
#[test]
fn inv_11_a_dropped_question_takes_its_connection_with_it() {
    let late = Duration::from_millis(400);
    for half in [false, true] {
        let fake = Fake::new(move |question| {
            let Q::FindAccess(asked) = question else {
                panic!("only FindAccess here");
            };
            let answer = frame(&access(asked.token[0], &[b'j'; 43]));
            if asked.token[0] != ALICE.0[0] {
                return Reply::Bytes(answer);
            }
            let (first, rest) = answer.split_at(if half { answer.len() / 2 } else { 0 });
            Reply::Parts(vec![
                (Duration::ZERO, first.to_vec()),
                (late, rest.to_vec()),
            ])
        });
        run(async {
            let (logins, _registry) = logins(&fake, LONG);
            let dropped = timeout(late / 4, whose(&logins, ALICE.0[0])).await;
            assert!(dropped.is_err(), "the answer came too soon");
            // At once, while the rest of the first answer is still on its way.
            assert_eq!(whose(&logins, BOB.0[0]).await, Ok(BOB.0[0]));
            assert_eq!(fake.seen.connections.load(SeqCst), 2);
        });
    }
}

// Test 3.
#[test]
fn two_answers_to_one_question() {
    for pause in [Duration::ZERO, Duration::from_millis(50)] {
        let fake = Fake::new(move |question| {
            let Q::FindAccess(asked) = question else {
                panic!("only FindAccess here");
            };
            let answer = frame(&access(asked.token[0], &[b'j'; 43]));
            if asked.token[0] != ALICE.0[0] {
                return Reply::Bytes(answer);
            }
            let second = frame(&access(0x99, &[b'j'; 43]));
            if pause.is_zero() {
                Reply::Bytes([answer, second].concat())
            } else {
                Reply::Parts(vec![(Duration::ZERO, answer), (pause, second)])
            }
        });
        run(async {
            let (logins, registry) = logins(&fake, LONG);
            let first = whose(&logins, ALICE.0[0]).await;
            if pause.is_zero() {
                assert_eq!(first, Err(Failure::OurFault));
                counted(&registry, "broken", 1);
            } else {
                assert_eq!(first, Ok(ALICE.0[0]));
                // The thread is blocked, so that no other work of this runtime runs before the next question looks.
                std::thread::sleep(10 * pause);
            }
            assert_eq!(whose(&logins, BOB.0[0]).await, Ok(BOB.0[0]));
            assert_eq!(fake.seen.connections.load(SeqCst), 2);
        });
    }
}

// Test 4.
#[test]
fn another_uid_gets_no_byte() {
    let fake = Fake::new(own_account);
    let (logins, registry) = client(fake.socket.clone(), me() + 1, LONG);
    run(async {
        assert_eq!(whose(&logins, 1).await, Err(Failure::Away));
        let gone = || fake.seen.connections.load(SeqCst) != 0 && fake.seen.open.load(SeqCst) == 0;
        until(gone).await;
    });
    assert_eq!(fake.seen.bytes.load(SeqCst), 0);
    counted(&registry, "wrong_peer", 1);
}

// Test 5.
#[test]
fn inv_4_no_socket_and_no_listener_are_away() {
    let no_socket = socket_path();
    let nobody = socket_path();
    drop(std::os::unix::net::UnixListener::bind(&nobody).unwrap());
    for socket in [no_socket, nobody] {
        let (logins, registry) = client(socket.clone(), me(), LONG);
        assert_eq!(run(whose(&logins, 1)), Err(Failure::Away));
        counted(&registry, "away", 1);
        std::fs::remove_dir_all(socket.parent().unwrap()).unwrap();
    }
}

#[test]
fn all_connections_busy_is_away_and_nothing_is_asked() {
    let fake = Fake::new(|_| Reply::Silence);
    let pool = Pool {
        before: NonZeroUsize::MIN,
        wait: Duration::from_millis(100),
        ..LONG
    };
    run(async {
        let (logins, registry) = logins(&fake, pool);
        let logins = Arc::new(logins);
        let held = Arc::clone(&logins);
        let held = tokio::spawn(async move { whose(&held, 1).await });
        until(|| fake.seen.questions.load(SeqCst) != 0).await;
        assert_eq!(whose(&logins, 2).await, Err(Failure::Away));
        counted(&registry, "busy", 1);
        assert_eq!(fake.seen.questions.load(SeqCst), 1);
        held.abort();
    });
}

type Script = Box<dyn Fn() -> Reply + Send + Sync>;

#[test]
fn a_question_without_a_good_answer_is_our_fault() {
    let answer = frame(&access(1, &[b'j'; 43]));
    let half = answer[..answer.len() / 2].to_vec();
    let slow = answer
        .iter()
        .map(|byte| (Duration::from_millis(50), vec![*byte]));
    let slow: Vec<_> = slow.collect();
    let cases: [(&str, Script); 6] = [
        ("deadline", Box::new(|| Reply::Silence)),
        ("deadline", Box::new(move || Reply::Parts(slow.clone()))),
        ("broken", Box::new(move || Reply::Close(half.clone()))),
        // A length above the largest is refused when its four bytes are there, not at the deadline.
        ("broken", Box::new(|| Reply::Bytes(vec![0, 0, 0x10, 0]))),
        // A type that no answer has (here that of a question) is refused when its byte is there, without its body.
        ("broken", Box::new(|| Reply::Bytes(vec![0, 0, 0, 49, 0x31]))),
        ("failed", Box::new(|| answers(&A::Refused(Code::Failed)))),
    ];
    for (counter, script) in cases {
        let fake = Fake::new(move |_| script());
        let pool = Pool {
            answer: if counter == "deadline" {
                Duration::from_millis(500)
            } else {
                LONG.answer
            },
            ..LONG
        };
        let (logins, registry) = logins(&fake, pool);
        // Bounded here too: without its deadline a silent peer would hang the test.
        let answered = run(async { timeout(SOON, whose(&logins, 1)).await });
        assert_eq!(answered, Ok(Err(Failure::OurFault)), "{counter}");
        counted(&registry, counter, 1);
    }
}

#[test]
fn inv_11_a_question_past_its_deadline_takes_its_connection_with_it() {
    let pool = Pool {
        answer: Duration::from_millis(500),
        ..LONG
    };
    let late = pool.answer + Duration::from_millis(300);
    let fake = Fake::new(move |question| {
        let Q::FindAccess(asked) = question else {
            panic!("only FindAccess here");
        };
        let answer = frame(&access(asked.token[0], &[b'j'; 43]));
        if asked.token[0] != ALICE.0[0] {
            return Reply::Bytes(answer);
        }
        Reply::Parts(vec![(late, answer)])
    });
    run(async {
        let (logins, registry) = logins(&fake, pool);
        let first = timeout(SOON, whose(&logins, ALICE.0[0])).await;
        assert_eq!(first, Ok(Err(Failure::OurFault)));
        counted(&registry, "deadline", 1);
        // At once, so that the late answer is still on its way.
        assert_eq!(whose(&logins, BOB.0[0]).await, Ok(BOB.0[0]));
        assert_eq!(fake.seen.connections.load(SeqCst), 2);
    });
}

#[test]
fn a_cut_answer_without_a_text_is_never_taken_as_whole() {
    let whole = every_answer();
    for (call, name) in [
        (Call::FindDevice, "Device"),
        (Call::LoginStart, "LoginAnswer"),
        (Call::PasswordStart, "PasswordAnswer"),
    ] {
        let (_, answer) = whole.iter().find(|(found, _)| *found == name).unwrap();
        let mut half = frame(answer);
        half.truncate(half.len() / 2);
        let fake = Fake::new(move |_| Reply::Close(half.clone()));
        let (logins, registry) = logins(&fake, LONG);
        assert_eq!(run(ask(&logins, call, NOW)), "OurFault", "{name}");
        counted(&registry, "broken", 1);
    }
}

// Test 6.
#[test]
fn an_idle_connection_that_was_closed_is_not_our_fault() {
    let fake = Fake::new(|question| {
        let Reply::Bytes(answer) = own_account(question) else {
            unreachable!()
        };
        Reply::Close(answer)
    });
    run(async {
        let (logins, _registry) = logins(&fake, LONG);
        assert_eq!(whose(&logins, 1).await, Ok(1));
        until(|| fake.seen.open.load(SeqCst) == 0).await;
        assert_eq!(whose(&logins, 2).await, Ok(2));
        assert_eq!(fake.seen.connections.load(SeqCst), 2);
    });
}

#[test]
fn a_connection_is_used_again_until_it_has_been_idle_too_long() {
    let fake = Fake::new(own_account);
    let pool = Pool {
        idle: Duration::from_millis(200),
        ..LONG
    };
    run(async {
        let (logins, _registry) = logins(&fake, pool);
        for byte in [1, 2] {
            assert_eq!(whose(&logins, byte).await, Ok(byte));
        }
        assert_eq!(fake.seen.connections.load(SeqCst), 1);
        sleep(2 * pool.idle).await;
        assert_eq!(whose(&logins, 3).await, Ok(3));
        assert_eq!(fake.seen.connections.load(SeqCst), 2);
    });
}

// Test 7.
#[test]
fn inv_11_two_questions_of_an_account_and_a_third_waits() {
    let fake = Fake::new(|question| match question {
        Q::Use(asked) if asked.token[0] == HELD => Reply::Silence,
        Q::Use(_) => answers(&A::Done),
        Q::FindAccess(_) => Reply::Silence,
        _ => panic!("not asked here"),
    });
    let pool = Pool {
        before: NonZeroUsize::MIN,
        wait: Duration::from_millis(200),
        ..LONG
    };
    run(async {
        let (logins, _registry) = logins(&fake, pool);
        let logins = Arc::new(logins);
        let held: Vec<_> = (0..2)
            .map(|_| {
                let logins = Arc::clone(&logins);
                tokio::spawn(async move { logins.use_access(ALICE, &token(HELD), NOW).await })
            })
            .collect();
        until(|| fake.seen.questions.load(SeqCst) >= 2).await;
        let third = logins.use_access(ALICE, &token(1), NOW).await;
        assert!(
            matches!(third, Err(Failure::Away)),
            "a third of one account"
        );
        assert_eq!(fake.seen.questions.load(SeqCst), 2);
        let other = logins.use_access(BOB, &token(1), NOW).await;
        assert!(matches!(other, Ok(Ok(()))), "another account");
        // A dropped question frees the place of its account.
        held[0].abort();
        let third = logins.use_access(ALICE, &token(1), NOW).await;
        assert!(matches!(third, Ok(Ok(()))));

        // All of `before` busy: a question after a proof is answered all the same, and one before it is not.
        let busy = Arc::clone(&logins);
        let busy = tokio::spawn(async move { whose(&busy, 1).await });
        let asked = fake.seen.questions.load(SeqCst);
        until(|| fake.seen.questions.load(SeqCst) != asked).await;
        let proven = logins.use_access(BOB, &token(1), NOW).await;
        assert!(matches!(proven, Ok(Ok(()))));
        assert_eq!(whose(&logins, 2).await, Err(Failure::Away));
        busy.abort();
        held[1].abort();
    });
}

/// Compiles only while `$held` has no `Debug`: with one, both traits fit and the name is ambiguous. A `compile_fail`
/// example would never run, since `vault-core` is a program without a library.
macro_rules! has_no_debug {
    ($held:ty) => {{
        trait Ambiguous<A> {
            fn check() {}
        }
        impl<T: ?Sized> Ambiguous<()> for T {}
        impl<T: ?Sized + std::fmt::Debug> Ambiguous<u8> for T {}
        let _ = <$held as Ambiguous<_>>::check;
    }};
}

const CHILD: &str = "INKFOLD_T22D4A_CHILD";

/// The output of the test `name`, run in a process of its own: the log sink is taken once for each.
fn output_of(name: &str) -> String {
    let (_, module) = module_path!().split_once("::").unwrap();
    let test = format!("{module}::{name}");
    let child = Command::new(env::current_exe().unwrap())
        .args([&test, "--exact", "--nocapture"])
        .env(CHILD, "yes")
        .output()
        .unwrap();
    let output = [child.stdout, child.stderr].concat();
    let output = String::from_utf8(output).unwrap();
    assert!(child.status.success(), "{output}");
    output
}

#[test]
fn many_connects_to_a_wrong_uid_write_one_line_a_second() {
    let output = output_of("the_process_with_a_flood_of_wrong_peers");
    let lines = output.matches("has another UID").count();
    let seconds = output
        .lines()
        .find_map(|line| line.strip_prefix("seconds: "))
        .unwrap();
    let seconds: usize = seconds.parse().unwrap();
    // One at the start, one after the pause, and one more for each further second that a slow machine took.
    assert!((2..=1 + seconds).contains(&lines), "{lines} in {output}");
}

#[test]
fn the_process_with_a_flood_of_wrong_peers() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    let fake = Fake::new(own_account);
    let (logins, registry) = client(fake.socket.clone(), me() + 1, LONG);
    let since = Instant::now();
    run(async {
        for _ in 0..50 {
            whose(&logins, 1).await.unwrap_err();
        }
        sleep(Duration::from_millis(1100)).await;
        whose(&logins, 1).await.unwrap_err();
    });
    counted(&registry, "wrong_peer", 51);
    println!("seconds: {}", since.elapsed().as_secs());
}

// Test 8.
#[test]
fn inv_7_no_token_of_a_pair_is_in_a_log_line_or_an_error() {
    has_no_debug!(Pair);
    has_no_debug!(Refreshed);
    has_no_debug!(Logins);
    has_no_debug!(Q);
    has_no_debug!(A<'static>);

    let output = output_of("the_process_whose_output_is_read");
    assert!(output.contains("has another UID"), "{output}");
    assert!(output.contains("done: OurFault"), "{output}");
    assert!(!output.contains("MARKER"), "{output}");
}

#[test]
fn the_process_whose_output_is_read() {
    if env::var_os(CHILD).is_none() {
        return;
    }
    inkfold_obs::log_to("vault-core", std::io::stderr()).unwrap();
    let access = b"MARKERaccessaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let refresh = b"MARKERrefreshaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let broken = b"MARKERbroken aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for second in [refresh, broken] {
        let fake = Fake::new(move |_| answers(&tokens(access, second)));
        let (logins, registry) = logins(&fake, LONG);
        let done = run(logins.refresh(ALICE, PHONE, &token(TOKEN), NOW));
        let failure = done.err();
        println!(
            "done: {}",
            failure.map_or("good".to_owned(), |f| format!("{f:?}"))
        );
        let mut counters = String::new();
        registry.write_prometheus(&mut counters).unwrap();
        println!("{counters}");
        let (stranger, _registry) = client(fake.socket.clone(), me() + 1, LONG);
        run(whose(&stranger, 1)).unwrap_err();
    }
}

// Test 9.
#[test]
fn the_last_time_of_all_is_carried_and_no_panic() {
    for call in CALLS {
        if matches!(call, Call::FindDevice | Call::LoginStart) {
            continue;
        }
        let asked = question(call, u64::MAX);
        let fake = Fake::new(move |heard| {
            let mut bytes = Vec::new();
            heard.write(&mut bytes).unwrap();
            assert!(bytes == asked, "another question");
            answers(&A::Refused(Code::Failed))
        });
        let (logins, registry) = logins(&fake, LONG);
        run(async {
            assert_eq!(ask(&logins, call, u64::MAX).await, "OurFault", "{call:?}");
            // Code 9 is a whole answer, so the connection goes on.
            assert_eq!(ask(&logins, call, u64::MAX).await, "OurFault", "{call:?}");
        });
        counted(&registry, "failed", 2);
        assert_eq!(fake.seen.connections.load(SeqCst), 1);
    }
}

// Test 10.
#[test]
fn a_text_that_is_not_base64url_is_our_fault() {
    const GOOD: [u8; 43] = [b'a'; 43];
    const fn with(byte: u8) -> [u8; 43] {
        let mut text = GOOD;
        text[42] = byte;
        text
    }
    for bad in [
        &const { with(0xff) },
        &const { with(b' ') },
        &const { with(b'=') },
    ] {
        for (answer, call) in [
            (tokens(bad, &GOOD), Call::Refresh),
            (tokens(&GOOD, bad), Call::LoginFinish),
            (access(7, bad), Call::FindAccess),
        ] {
            let answer = frame(&answer);
            let fake = Fake::new(move |_| Reply::Bytes(answer.clone()));
            let (logins, registry) = logins(&fake, LONG);
            assert_eq!(run(ask(&logins, call, NOW)), "OurFault", "{call:?}");
            counted(&registry, "broken", 1);
        }
    }
    let other = const { with(b'_') };
    assert!(text(&other).is_some() && text(&const { with(b'-') }).is_some());
}

// Test 11.
#[test]
fn the_pool_stays_below_the_limits_of_vault_auth() {
    // T22d3b: 64 connections, and 60 s until it closes an idle one.
    let start = Settings::START;
    assert!(start.before.get() + start.proven.get() < 64);
    assert!(start.idle < Duration::from_mins(1));
    assert_eq!((start.before.get(), start.proven.get()), (8, 8));
    let seconds = [start.wait, start.answer, start.idle].map(|time| time.as_secs());
    assert_eq!(seconds, [2, 7, 20]);

    let fake = Fake::new(|question| {
        let pause = Duration::from_millis(20);
        let answer = match question {
            Q::FindAccess(_) => frame(&access(1, &[b'j'; 43])),
            _ => frame(&A::Done),
        };
        Reply::Parts(vec![(pause, answer)])
    });
    run(async {
        let pool = Pool {
            before: NonZeroUsize::MIN.saturating_add(1),
            proven: NonZeroUsize::MIN.saturating_add(2),
            ..LONG
        };
        let (logins, _registry) = logins(&fake, pool);
        let logins = Arc::new(logins);
        let asked: Vec<_> = (0..24)
            .map(|number: u8| {
                let logins = Arc::clone(&logins);
                tokio::spawn(async move {
                    if number.is_multiple_of(2) {
                        whose(&logins, 1).await.map(drop)
                    } else {
                        let account = AccountId([number; 16]);
                        let done = logins.use_access(account, &token(1), NOW).await;
                        done.map(drop)
                    }
                })
            })
            .collect();
        for one in asked {
            assert_eq!(one.await.unwrap(), Ok(()));
        }
        assert!(fake.seen.most_open.load(SeqCst) <= 5);
        assert!(fake.seen.connections.load(SeqCst) <= 5);
    });
}
