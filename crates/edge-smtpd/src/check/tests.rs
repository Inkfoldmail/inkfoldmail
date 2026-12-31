//! Card T12c4c. The staging is the stand-in of `staging.rs`'s tests. **Every weight here is made up.** A test that
//! runs the thread of the check has a clock that runs: a paused one jumps ahead while the runtime only waits.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};

use inkfold_authcheck::{
    Arc as ArcResult, Dmarc, DmarcResult, Name, Results, Spf, SpfResult, Used,
};
use tokio::time::{advance, sleep, timeout};

use super::*;
use crate::staging::Budgets;
use crate::staging::tests::{Spool0, paused, stage};

#[cfg(target_os = "linux")]
mod linux;

fn real<T>(work: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async { timeout(Duration::from_secs(60), work).await.unwrap() })
}

async fn staged<'a>(spool: &Spool0, budgets: &'a Budgets, message: &[u8]) -> Staged<'a> {
    let path = spool.place.path();
    let staged = stage(spool.place.spool(&path), budgets, message).await;
    staged.unwrap()
}

fn no_points(_: Reason) -> u32 {
    0
}

fn five(reason: Reason) -> u32 {
    if reason == Reason::SpfStopped { 5 } else { 0 }
}

fn six(reason: Reason) -> u32 {
    if reason == Reason::SpfStopped { 6 } else { 0 }
}

fn fifteen(reason: Reason) -> u32 {
    if reason == Reason::SpfStopped { 15 } else { 0 }
}

fn free(slot: &CheckSlot) -> bool {
    slot.0.available_permits() == 1
}

/// Waits, with a bound, for what another thread does.
async fn until(what: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if what() {
            return;
        }
        sleep(Duration::from_millis(1)).await;
    }
    panic!("it did not come");
}

/// The thread of the check on `message`, as it is in the process.
async fn judged_with(message: &[u8], points: fn(Reason) -> u32) -> Result<Checked, NotAccepted> {
    let slot = CheckSlot::new();
    let held = Held {
        message: Zeroizing::new(message.to_vec()),
        permit: slot.take().await.unwrap(),
    };
    let authentication = Authentication::NotChecked;
    let checked = judge(held, authentication, points, probe, spawn).await;
    assert!(free(&slot));
    checked
}

fn judged(message: impl AsRef<[u8]>) -> Result<Checked, NotAccepted> {
    real(judged_with(message.as_ref(), no_points))
}

fn multipart(parts: &[&str]) -> String {
    let mut message = "Content-Type: multipart/mixed; boundary=b\r\n\r\n".to_owned();
    for part in parts {
        message += "--b\r\n";
        message += part;
        message += "\r\n";
    }
    message + "--b--\r\n"
}

const PLAIN: &str = "Subject: x\r\n\r\nhi\r\n";

async fn run(
    seams: Seams,
    slot: &CheckSlot,
    staged: &mut Staged<'_>,
    points: fn(Reason) -> u32,
) -> Result<Checked, NotAccepted> {
    let authentication = Authentication::NotChecked;
    let now = Instant::now();
    check_with(seams, slot, staged, &authentication, points, now).await
}

#[test]
fn inv_5_one_check_at_a_time() {
    static INSIDE: AtomicBool = AtomicBool::new(false);
    static OPEN: AtomicBool = AtomicBool::new(false);
    static SECOND: AtomicUsize = AtomicUsize::new(0);
    fn held_inside(_: Reason) -> u32 {
        INSIDE.store(true, SeqCst);
        while !OPEN.load(SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        0
    }
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let mut two = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let counted = Seams {
            buffer: |length| {
                SECOND.fetch_add(1, SeqCst);
                buffer(length)
            },
            ..Seams::REAL
        };
        let (first, second, ()) = tokio::join!(
            run(Seams::REAL, &slot, &mut one, held_inside),
            async {
                until(|| INSIDE.load(SeqCst)).await;
                run(counted, &slot, &mut two, no_points).await
            },
            async {
                until(|| INSIDE.load(SeqCst)).await;
                sleep(Duration::from_millis(100)).await;
                assert_eq!(SECOND.load(SeqCst), 0, "two messages in memory");
                OPEN.store(true, SeqCst);
            },
        );
        assert!(first.is_ok() && second.is_ok());
        assert_eq!(SECOND.load(SeqCst), 1);
    });
}

fn panics(_: Reason) -> u32 {
    panic!("made up");
}

#[test]
fn the_slot_is_freed() {
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        // A refusal.
        let long = format!("X: {}\r\n\r\n", "a".repeat(4_097));
        let mut staged_long = staged(&spool, &budgets, long.as_bytes()).await;
        let refused = run(Seams::REAL, &slot, &mut staged_long, no_points).await;
        assert_eq!(refused, Err(NotAccepted::Limit));
        assert!(free(&slot));

        // An error.
        let seams = Seams {
            probe: |_| false,
            ..Seams::REAL
        };
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let failed = run(seams, &slot, &mut one, no_points).await;
        assert_eq!(failed, Err(NotAccepted::Ours("probe")));
        assert!(free(&slot));

        // A panic on the thread, which does not reach the caller.
        let mut two = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let failed = run(Seams::REAL, &slot, &mut two, panics).await;
        assert_eq!(failed, Err(NotAccepted::Ours("thread")));
        until(|| free(&slot)).await;
    });
}

#[test]
fn a_dropped_future_keeps_the_slot_until_its_thread_ends() {
    static INSIDE: AtomicBool = AtomicBool::new(false);
    static OPEN: AtomicBool = AtomicBool::new(false);
    fn held_inside(_: Reason) -> u32 {
        INSIDE.store(true, SeqCst);
        while !OPEN.load(SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        0
    }
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        tokio::select! {
            _ = run(Seams::REAL, &slot, &mut one, held_inside) => panic!("it ended"),
            () = until(|| INSIDE.load(SeqCst)) => {}
        }
        assert!(!free(&slot), "free while the thread holds the message");
        OPEN.store(true, SeqCst);
        until(|| free(&slot)).await;
    });
}

#[test]
fn a_thread_that_is_refused() {
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let seams = Seams {
            spawn: |_| Err(std::io::Error::other("made up")),
            ..Seams::REAL
        };
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let failed = run(seams, &slot, &mut one, no_points).await;
        assert_eq!(failed, Err(NotAccepted::Ours("thread")));
        assert!(free(&slot));
    });
}

#[test]
fn the_buffer_is_dropped_before_the_permit() {
    struct Records<'a>(&'static str, &'a Mutex<Vec<&'static str>>);
    impl Drop for Records<'_> {
        fn drop(&mut self) {
            self.1.lock().unwrap().push(self.0);
        }
    }
    let dropped = Mutex::default();
    drop(Held {
        message: Records("message", &dropped),
        permit: Records("permit", &dropped),
    });
    assert_eq!(*dropped.lock().unwrap(), ["message", "permit"]);
}

#[test]
fn waiters_are_served_in_their_order() {
    static ORDER: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    fn record<const N: u8>(_: usize) -> Option<Zeroizing<Vec<u8>>> {
        ORDER.lock().unwrap().push(N);
        None
    }
    let with = |buffer| Seams {
        buffer,
        ..Seams::REAL
    };
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let mut two = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let mut three = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let permit = slot.take().await.unwrap();
        // `biased`: each asks for the slot in the order in which they stand here.
        let (a, b, c, ()) = tokio::join!(
            biased;
            run(with(record::<1>), &slot, &mut one, no_points),
            run(with(record::<2>), &slot, &mut two, no_points),
            run(with(record::<3>), &slot, &mut three, no_points),
            async move { drop(permit) },
        );
        assert_eq!(*ORDER.lock().unwrap(), [1, 2, 3]);
        assert_eq!(
            [a, b, c],
            [
                Err(NotAccepted::Ours("buffer")),
                Err(NotAccepted::Ours("buffer")),
                Err(NotAccepted::Ours("buffer"))
            ]
        );
    });
}

#[test]
fn the_wait_ends_at_120_seconds_from_the_data() {
    static BUFFERS: AtomicUsize = AtomicUsize::new(0);
    let seams = Seams {
        buffer: |_| {
            BUFFERS.fetch_add(1, SeqCst);
            None
        },
        ..Seams::REAL
    };
    let late = Err(NotAccepted::Ours("slot wait"));
    paused(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let none = Authentication::NotChecked;
        advance(Duration::from_secs(200)).await;

        let permit = slot.take().await.unwrap();
        for (back, waits) in [(0, 120), (100, 20)] {
            let end = Instant::now() - Duration::from_secs(back);
            let from = Instant::now();
            let got = check_with(seams, &slot, &mut one, &none, no_points, end).await;
            assert_eq!(got, late);
            assert_eq!(from.elapsed(), Duration::from_secs(waits), "{back}");
        }
        drop(permit);

        // The slot is free, but the time is over.
        let end = Instant::now() - Duration::from_secs(120);
        let got = check_with(seams, &slot, &mut one, &none, no_points, end).await;
        assert_eq!(got, late);
        assert_eq!(BUFFERS.load(SeqCst), 0, "a check after the time");
        // One second before, it begins.
        let end = Instant::now() - Duration::from_secs(119);
        let got = check_with(seams, &slot, &mut one, &none, no_points, end).await;
        assert_eq!(got, Err(NotAccepted::Ours("buffer")));
        assert_eq!(BUFFERS.load(SeqCst), 1);
    });
}

/// SCR-107, test 2.
#[test]
fn inv_1_a_changed_staging_never_reaches_the_guard() {
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        // The guard refuses it: `Limit` shows that the guard was called.
        let message = format!("X: {}\r\n\r\n", "a".repeat(5_000));
        let changes: [fn(&mut Vec<u8>); 4] = [
            |_| {},
            |frame| frame[100] ^= 1,
            |frame| {
                frame.pop();
            },
            |frame| frame.push(0),
        ];
        for (number, change) in changes.into_iter().enumerate() {
            let mut one = staged(&spool, &budgets, message.as_bytes()).await;
            // The stand-in keeps a `Stage` as soon as it has read it, and gives the file back on `ReadBack`.
            until(|| {
                spool
                    .had()
                    .files
                    .get(number)
                    .is_some_and(|file| !file.is_empty())
            })
            .await;
            change(spool.had().files[number].last_mut().unwrap());
            let got = run(Seams::REAL, &slot, &mut one, no_points).await;
            let want = match number {
                0 => NotAccepted::Limit,
                _ => NotAccepted::Ours("read back"),
            };
            assert_eq!(got, Err(want), "{number}");
            assert!(free(&slot));
        }
    });
}

#[test]
fn a_message_of_several_chunks_is_read_whole() {
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let message = [PLAIN.as_bytes(), &b"0123456789abcde\r\n".repeat(20_000)].concat();
        let mut one = staged(&spool, &budgets, &message).await;
        let none = Authentication::NotChecked;
        let checked = check(&slot, &mut one, &none, no_points, Instant::now()).await;
        let checked = checked.unwrap();
        assert_eq!(
            checked.content_sha256,
            <[u8; 32]>::from(Sha256::digest(&message))
        );
    });
}

fn line(bytes: usize) -> String {
    format!("X-Long: {}\r\n", "a".repeat(bytes - "X-Long: ".len()))
}

fn nested(levels: usize) -> String {
    let part =
        |level| format!("Content-Type: multipart/mixed; boundary=b{level}x\r\n\r\n--b{level}x\r\n");
    (0..levels).map(part).collect::<Vec<_>>().concat() + "\r\nx\r\n"
}

#[test]
fn each_refusal_of_the_guard_is_sorted() {
    let folded = line(4_096) + &format!(" {}\r\n", "a".repeat(4_095)).repeat(1_000);
    let mut decoding = "Content-Transfer-Encoding: x".to_owned();
    while decoding.len() < 646_465 - 4_100 {
        decoding += "\r\n ";
        decoding += &"a".repeat(4_000);
    }
    decoding += "\r\n ";
    decoding += &"a".repeat(646_465 - 2 - decoding.len());
    let name = format!("Content-Type: a/b; name={}\r\n\r\nx", "a".repeat(1_100));
    let messages = [
        ("line", format!("{}\r\nx", line(4_097))),
        ("fields", "X: a\r\n".repeat(1_001) + "\r\nx"),
        ("headers", folded + "\r\nx"),
        ("decoding", decoding + "\r\n\r\nx"),
        ("no header", "x".to_owned()),
        ("depth", nested(11)),
        ("parts", multipart(&["\r\nx"; 500])),
        (
            "boundary",
            multipart(&["Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nx"]),
        ),
        ("name", name),
    ];
    for (which, message) in messages {
        assert_eq!(judged(&message), Err(NotAccepted::Limit), "{which}");
    }
    // No message is known to cause these.
    let unreadable = Refused::Message(Refusal::StructureUnreadable);
    assert_eq!(sorted(unreadable), NotAccepted::Unreadable);
    let spent = Refusal::BudgetSpent(inkfold_mime_guard::Resource::Steps);
    assert_eq!(sorted(Refused::Ours(spent)), NotAccepted::Ours("guard"));
}

#[test]
fn the_score_is_that_of_the_callers_authentication() {
    fn failed_or_stopped(reason: Reason) -> u32 {
        match reason {
            Reason::SpfFail => 6,
            Reason::SpfStopped => 9,
            _ => 0,
        }
    }
    let results = Results {
        spf: Spf {
            result: SpfResult::Fail,
            domain: Name::default(),
        },
        dkim: Vec::new(),
        arc: ArcResult::None,
        dmarc: Dmarc {
            result: DmarcResult::None,
            domain: Name::default(),
            spf_aligned: false,
            dkim_aligned: false,
            published: None,
            in_effect: None,
        },
        header_counts: None,
        used: Used::default(),
    };
    let authentication = Authentication::Checked(Box::new(results));
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let now = Instant::now();
        let got = check(&slot, &mut one, &authentication, failed_or_stopped, now).await;
        let got = got.unwrap();
        // 9 would be the score of a message that nothing was checked of.
        assert_eq!((got.spam_score, got.mailbox), (6, Mailbox::Junk));
    });
}

#[test]
fn the_guard_then_the_attachment_then_the_score() {
    let outcome = |blocked_attachment, cut| Outcome {
        score: 0,
        reasons: Vec::new(),
        blocked_attachment,
        cut,
        used: ClassifierBudget {
            block_lists: 0,
            signatures: 0,
            leaves: 0,
            steps: 0,
        },
    };
    let reject = Some(Verdict::Reject);
    let attachment = Err(NotAccepted::Attachment);
    assert_eq!(decide(&outcome(true, true), reject), attachment);
    assert_eq!(decide(&outcome(true, false), None), attachment);
    let cut = Err(NotAccepted::Ours("cut"));
    assert_eq!(decide(&outcome(false, true), reject), cut);
    assert_eq!(decide(&outcome(false, true), Some(Verdict::Inbox)), cut);
    let clean = outcome(false, false);
    assert_eq!(decide(&clean, reject), Err(NotAccepted::Score));
    assert_eq!(decide(&clean, Some(Verdict::Junk)), Ok(Mailbox::Junk));
    assert_eq!(decide(&clean, Some(Verdict::Inbox)), Ok(Mailbox::Inbox));
    assert_eq!(decide(&clean, None), Err(NotAccepted::Ours("no verdict")));

    let blocked = "Content-Type: a/b; name=a.exe\r\n\r\nx";
    real(async {
        let got = judged_with(blocked.as_bytes(), fifteen).await;
        assert_eq!(got, Err(NotAccepted::Attachment));
        let both = format!("{}{blocked}", line(4_097));
        let got = judged_with(both.as_bytes(), fifteen).await;
        assert_eq!(got, Err(NotAccepted::Limit));
        // A name that the guard cannot determine refuses nothing.
        let unknown = "Content-Type: a/b; x=name\r\n\r\nx";
        let got = judged_with(unknown.as_bytes(), no_points).await.unwrap();
        assert_eq!(got.attachments[0].name, None);

        let plain = PLAIN.as_bytes();
        for (points, score, mailbox) in [
            (five as fn(_) -> _, 5, Mailbox::Inbox),
            (six, 6, Mailbox::Junk),
        ] {
            let got = judged_with(plain, points).await.unwrap();
            assert_eq!((got.spam_score, got.mailbox), (score, mailbox));
        }
        assert_eq!(judged_with(plain, fifteen).await, Err(NotAccepted::Score));
    });
}

#[test]
fn what_counts_as_an_attachment() {
    let message = multipart(&[
        "Content-Type: text/plain\r\n\r\ntext",
        "Content-Type: Text/HTML\r\n\r\n<p>",
        "\r\nno type",
        "Content-Type: text/plain; name=n.txt\r\n\r\nnamed",
        "Content-Type: image/png\r\n\r\nimg",
        "Content-Type: multipart/mixed\r\n\r\nunopened",
        "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\nSGk=",
        "Content-Disposition: attachment; filename*=utf-8''a%01b%7F%C2%85c\r\n\r\nxx",
        "Content-Type: a/b; x=name\r\n\r\n",
    ]);
    let one = |name: Option<&str>, mime: &str, size| Attached {
        name: name.map(str::to_owned),
        mime: mime.to_owned(),
        size,
    };
    let checked = judged(&message).unwrap();
    assert_eq!(
        checked.attachments,
        [
            one(Some("n.txt"), "text/plain", 5),
            one(Some(""), "image/png", 3),
            one(Some(""), "multipart/mixed", 8),
            one(Some(""), "message/rfc822", 4),
            one(Some("a b  c"), "", 2),
            one(None, "a/b", 0),
        ]
    );
    assert_eq!(printable(b"a\x1bb\xffc"), "a b\u{fffd}c");

    // Not opened, so it is listed though it has no type and no name: in a digest, an encoded part.
    let digest = "Content-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nSGk=\r\n--b--\r\n";
    assert_eq!(judged(digest).unwrap().attachments, [one(Some(""), "", 4)]);

    let many: Vec<String> = (0..40)
        .map(|at| format!("Content-Type: a/{at}\r\n\r\nx"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let listed = judged(multipart(&many)).unwrap().attachments;
    assert_eq!(listed.len(), 33);
    assert_eq!((&*listed[0].mime, &*listed[32].mime), ("a/0", "a/32"));
}

#[test]
fn the_hash_is_of_the_whole_message() {
    // `printf 'Subject: x\r\n\r\nhi\r\n' | shasum -a 256`
    let digest = "16d0aafc65f80ffca30071595ed78b10f6f18d7390599c35ec9ae3f00dd28122";
    let got = judged(PLAIN).unwrap().content_sha256;
    let hex = got.map(|byte| format!("{byte:02x}")).concat();
    assert_eq!(hex, digest);
}

#[test]
fn a_score_above_u32_max_saturates() {
    assert_eq!(saturated(7), 7);
    assert_eq!(saturated(u64::from(u32::MAX) + 1), u32::MAX);
}

#[test]
fn a_reservation_that_fails_ends_one_message() {
    static ASKED: AtomicU64 = AtomicU64::new(0);
    real(async {
        let (spool, budgets) = (Spool0::honest(), Budgets::new(0));
        let slot = CheckSlot::new();
        let seams = Seams {
            buffer: |_| None,
            ..Seams::REAL
        };
        let mut one = staged(&spool, &budgets, PLAIN.as_bytes()).await;
        let got = run(seams, &slot, &mut one, no_points).await;
        assert_eq!(got, Err(NotAccepted::Ours("buffer")));
        assert!(free(&slot));

        // The guard would refuse this one.
        let message = line(4_097) + "\r\n";
        let seams = Seams {
            probe: |bytes| {
                ASKED.store(bytes, SeqCst);
                false
            },
            ..Seams::REAL
        };
        let mut one = staged(&spool, &budgets, message.as_bytes()).await;
        let got = run(seams, &slot, &mut one, no_points).await;
        assert_eq!(got, Err(NotAccepted::Ours("probe")));
        assert!(free(&slot));
        let limits = Limits {
            message_bytes: message.len(),
            ..Limits::default()
        };
        assert_eq!(
            ASKED.load(SeqCst),
            Budget::for_limits(&limits).given().bytes
        );
    });
}

#[test]
fn the_real_reservations_can_fail() {
    assert!(probe(1));
    assert!(!probe(1 << 62));
    assert!(!probe(u64::MAX));
    assert!(buffer(1 << 62).is_none());
    assert!(buffer(100).unwrap().capacity() >= 100);
}

#[test]
fn the_classifier_budget_cuts_nothing() {
    let budget = classifier_budget(&Limits::default());
    let numbers = (budget.block_lists, budget.signatures, budget.leaves);
    assert_eq!(numbers, (0, 17, 500));
    assert_eq!(budget.steps, 512_517);
}

#[test]
fn inv_7_no_debug_shows_a_part() {
    let checked = Checked {
        content_sha256: [0xc9; 32],
        mailbox: Mailbox::Junk,
        spam_score: 6,
        attachments: vec![Attached {
            name: Some("canary.pdf".to_owned()),
            mime: "application/canary".to_owned(),
            size: 4_242,
        }],
    };
    // The whole of each: no name, type, size or hash.
    let shown = format!("{checked:?} {:?}", checked.attachments);
    assert_eq!(
        shown,
        "Checked { mailbox: Junk, spam_score: 6, .. } [Attached(..)]"
    );
}
