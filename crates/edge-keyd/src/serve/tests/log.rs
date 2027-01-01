//! What the log, the errors and the `Debug` texts say, and what they never say.

use std::future::poll_fn;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::pin::pin;
use std::sync::OnceLock;
use std::task::Poll;

use super::*;

static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Write::write(&mut *lock(&OUTPUT), bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The sink belongs to the whole process, so the lines of other tests may be in it too.
pub fn capture() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| assert!(inkfold_obs::log_to("edge-keyd", Capture).is_ok()));
}

pub fn output() -> String {
    String::from_utf8(lock(&OUTPUT).clone()).unwrap()
}

/// Eight of the same byte, as it would show in a list, in hexadecimal, or as it is.
fn assert_not_in(text: &str, byte: u8) {
    assert_bytes_not_in(text, &[byte; 8]);
}

/// The same for bytes that differ.
pub fn assert_bytes_not_in(text: &str, bytes: &[u8]) {
    let raw: String = bytes.iter().copied().map(char::from).collect();
    let escaped = raw.escape_default().to_string();
    let list: Vec<_> = bytes.iter().map(u8::to_string).collect();
    let list = list.join(", ");
    let hex: Vec<_> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let hex = hex.concat();
    for form in [raw, escaped, list, hex.to_uppercase(), hex] {
        assert!(!text.contains(&form), "{form:?} is in {text}");
    }
}

/// The daemon is new each time, because it writes one line a second.
fn refuse(audit: FakeAudit, change: impl FnOnce(&mut Settings), bytes: &[u8]) -> u32 {
    let running = start_with(IpcFrames, P256.load(7), audit, change);
    let mut client = running.connect();
    client.send(bytes);
    client.0.shutdown(std::net::Shutdown::Write).ok();
    while client.reply() != Reply::Closed {}
    running.mine
}

#[test]
fn inv_7_a_line_for_each_kind_of_refusal_and_no_secret() {
    capture();
    let good = frame(SCHEME, &HASH);
    let ok = FakeAudit::default;
    let mine = refuse(ok(), as_nobody, &good);
    refuse(ok(), |settings| settings.edge_smtpd.connections = 0, &good);
    refuse(ok(), |_| {}, &[0, 0, 0, 36, 9]);
    refuse(ok(), |_| {}, &[9; 40]);
    refuse(ok(), as_edge_out, &good);
    refuse(ok(), |settings| settings.sign_tls_requests = 0, &good);
    refuse(ok(), |_| {}, &frame(0x0807, &HASH));
    refuse(ok(), without_a_seal_key, &seal_frame(EPOCH));
    let fails = FakeAudit {
        fails: true,
        ..ok()
    };
    refuse(fails, |_| {}, &good);
    let daemon = Daemon::new(
        settings(71),
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        ok(),
    )
    .unwrap();
    daemon.admit(Some(Role::EdgeSmtpd), None);
    // A signature is given, and then a line is written.
    let key = TlsKey::with(Box::new(FakeSigner::default()));
    let running = start_with(IpcFrames, key, ok(), |_| {});
    let mut client = running.connect();
    assert!(client.signs());
    assert_eq!(client.ask(0, &HASH), WRONG_VALUE);
    let output = output();
    for (who, reason) in [
        (format!("uid=\"{mine}\""), "UnknownCaller"),
        ("uid=\"none\"".into(), "UnknownCaller"),
        ("role=\"EdgeSmtpd\"".into(), "TooManyConnections"),
        ("role=\"EdgeSmtpd\"".into(), "Broken"),
        ("role=\"EdgeSmtpd\"".into(), "OverBudget"),
        ("role=\"EdgeOut\"".into(), "NotAllowed"),
        ("role=\"EdgeSmtpd\"".into(), "OverLimit"),
        ("role=\"EdgeSmtpd\"".into(), "WrongValue"),
        ("role=\"EdgeSmtpd\"".into(), "NoSealKey"),
        ("role=\"EdgeSmtpd\"".into(), "AuditFailed"),
    ] {
        let line = format!(
            "level=\"WARN\" program=\"edge-keyd\" message=\"refused\" {who} reason=\"{reason}\" left_out=\"0\"\n"
        );
        assert!(output.contains(&line), "{line} is not in {output}");
    }
    assert!(!output.contains("reason=\"Signed\""));
    for byte in [7, 9, FAKE_SIGNATURE[0]] {
        assert_not_in(&output, byte);
    }
}

#[test]
fn inv_7_no_debug_text_holds_a_hash_or_a_signature() {
    let request = Request::SignTls {
        scheme: SCHEME,
        transcript_hash: Redacted::new(HASH.to_vec()),
    };
    assert_eq!(
        format!("{request:?}"),
        "SignTls { scheme: 1027, transcript_hash: [redacted] }"
    );
    let request = Request::SignSeal {
        seal_epoch: 6,
        digest: Redacted::new(HASH),
    };
    assert_eq!(
        format!("{request:?}"),
        "SignSeal { seal_epoch: 6, digest: [redacted] }"
    );
    let answer = Answer::TlsSignature(Redacted::new(FAKE_SIGNATURE.to_vec()));
    assert_eq!(format!("{answer:?}"), "TlsSignature([redacted])");
}

/// Signed, refused for each reason that a DKIM request has, and never a word of the mail.
#[test]
fn inv_7_no_log_line_and_no_debug_text_holds_mail_or_a_dkim_signature() {
    use crate::dkim::tests::{ANSWER, BODY_HASH, DOMAIN, FIELDS};
    capture();
    let request = dkim::example();
    let changes: [fn(&mut Settings); 3] = [
        |_| {},
        |settings| settings.sign_dkim_requests = 0,
        |settings| settings.audit_deadline = Duration::ZERO,
    ];
    for change in changes {
        let running = dkim::start(FakeAudit::default(), |settings| {
            as_edge_out(settings);
            change(settings);
        });
        let mut client = running.connect();
        client.ask_dkim(&request);
        // A name in upper case, and a type that is unknown.
        let mut wrong = request.clone();
        wrong[60] = b'F';
        client.ask_dkim(&wrong);
        wrong[4] = 0x14;
        assert_eq!(client.ask_dkim(&wrong), dkim::DkimReply::Closed);
    }
    let request = Request::SignDkim {
        domain: Redacted::new(DOMAIN.into()),
        body_hash: Redacted::new(BODY_HASH),
        fields: Redacted::new(FIELDS.into()),
    };
    let request = format!("{request:?}");
    let expected = "SignDkim { domain: [redacted], body_hash: [redacted], fields: [redacted] }";
    assert_eq!(request, expected);
    let answer = Answer::DkimSignatures(Redacted::new(ANSWER.into()));
    assert_eq!(format!("{answer:?}"), "DkimSignatures([redacted])");
    let output = output();
    let line = "message=\"refused\" role=\"EdgeOut\" reason=\"OverLimit\" left_out=\"0\"\n";
    assert!(output.contains(line), "{output}");
    let lower = output.to_lowercase();
    // Domain, address, name, subject, selector, and the start of each signature.
    for word in [
        "football",
        "joe@",
        "sixpack",
        "suzie",
        "dinner",
        "brisbane",
        "dkim-signature",
        "nb6itcno",
        "ldnvpzb1",
        "2juson9n",
    ] {
        assert!(!lower.contains(word), "{word} is in {output}");
    }
}

/// The number of refusals tells the line from those of other tests.
#[test]
fn a_flood_of_refusals_does_not_hide_that_they_are_not_recorded() {
    capture();
    for (refusals, act) in [
        (977, Act::Fails),
        (983, Act::IsLate(Duration::from_millis(200))),
    ] {
        let mut settings = settings(71);
        settings.audit_deadline = Duration::from_millis(20);
        let audit = FakeAudit::at_first([act]);
        let kept = Arc::clone(&audit.kept);
        let daemon = Arc::new(
            Daemon::new(
                settings,
                P256.load(7),
                link_key(),
                seal_key(),
                no_domains(),
                IpcFrames,
                audit,
            )
            .unwrap(),
        );
        for _ in 0..refusals {
            assert!(daemon.admit(Some(Role::EdgeSmtpd), Some(1)).is_none());
        }
        runtime().block_on(async {
            let mut writer = JoinSet::new();
            writer.spawn(Arc::clone(&daemon).write_refusals());
            let flood = async {
                let kept = |uid| {
                    lock(&kept)
                        .iter()
                        .any(|entry| entry.caller == Caller::Uid(uid))
                };
                // Another caller, so that the first count stays as it is. Its entry comes when that of the first has
                // ended.
                while !(kept(1) && kept(2)) {
                    daemon.admit(Some(Role::EdgeSmtpd), Some(2));
                    sleep(Duration::from_millis(1)).await;
                }
            };
            timeout(LONG, flood).await.unwrap();
        });
        let line = format!(
            "message=\"refused connections not recorded\" connections=\"{refusals}\" reason=\"AuditFailed\" left_out=\"0\"\n"
        );
        assert_eq!(output().matches(&line).count(), 1, "{line}");
    }
}

/// The line comes again as long as the entry hangs, once a second at most, and the entry is sent once.
#[test]
fn inv_5_an_audit_that_hangs_leaves_a_line_that_comes_again() {
    const LINE: &str = "message=\"refused connections not recorded\" connections=\"991\" reason=\"AuditFailed\" left_out=\"0\"\n";
    capture();
    let mut settings = settings(71);
    // Far below a second, so the pace of the lines is not that of the deadline.
    settings.audit_deadline = Duration::from_millis(20);
    let audit = FakeAudit {
        hangs_on: Some(Outcome::UnknownCaller),
        ..FakeAudit::default()
    };
    let entries = Arc::clone(&audit.entries);
    let (key, domains) = (P256.load(7), no_domains());
    let daemon = Daemon::new(
        settings,
        key,
        link_key(),
        seal_key(),
        domains,
        IpcFrames,
        audit,
    );
    let daemon = Arc::new(daemon.unwrap());
    for _ in 0..991 {
        assert!(daemon.admit(Some(Role::EdgeSmtpd), Some(1)).is_none());
    }
    let begun = Instant::now();
    runtime().block_on(async {
        let mut writer = JoinSet::new();
        writer.spawn(Arc::clone(&daemon).write_refusals());
        let logged = async {
            while output().matches(LINE).count() < 3 {
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(LONG, logged)
            .await
            .expect("one line, and then silence");
    });
    // The rest before the first round, and one between each two lines.
    assert!(begun.elapsed() >= Duration::from_secs(3));
    assert_eq!(total(&entries), 991);
    assert_eq!(lock(&entries).len(), 1);
}

/// The audit fails for the first count, which is logged, and panics on the second right after.
#[test]
fn the_end_of_the_writing_task_is_logged_behind_another_line() {
    const LINE: &str = "message=\"the audit of refused connections ended\" left_out=\"0\"\n";
    let _alone = lock(&ENDS_THE_TASK);
    capture();
    let before = output().matches(LINE).count();
    let audit = FakeAudit::at_first([Act::Fails, Act::Panics]);
    // No process here has these UIDs.
    let daemon = Daemon::new(
        settings(u32::MAX - 2),
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        audit,
    );
    let daemon = Arc::new(daemon.unwrap());
    for uid in [1, 2] {
        assert!(daemon.admit(Some(Role::EdgeSmtpd), Some(uid)).is_none());
    }
    let dir = Dir::new();
    let path = dir.socket();
    runtime().block_on(async {
        let listener = UnixListener::bind(&path).unwrap();
        let mut serving = JoinSet::new();
        serving.spawn(async move { serve(listener, Some(Role::EdgeSmtpd), daemon).await });
        let logged = async {
            while output().matches(LINE).count() == before {
                UnixStream::connect(&path).await.unwrap();
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(LONG, logged).await.unwrap();
    });
}

/// A socket that takes datagrams: it looks ready and cannot accept.
fn broken_listener() -> std::os::unix::net::UnixListener {
    let dir = Dir::new();
    let path = dir.socket();
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_nonblocking(true).unwrap();
    let sender = UnixDatagram::unbound().unwrap();
    sender.send_to(b"ready", &path).unwrap();
    fs::remove_file(&path).unwrap();
    OwnedFd::from(socket).into()
}

/// The first run, the socket that is ready, and the end of the time take fewer.
const ENOUGH: usize = 10;

/// How often `serve` runs on within `time` when no `accept` works, counted up to [`ENOUGH`].
fn polls_with(accept_pause: Duration, time: Duration) -> usize {
    let mut settings = settings(71);
    settings.accept_pause = accept_pause;
    let daemon = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        FakeAudit::default(),
    );
    let daemon = Arc::new(daemon.unwrap());
    let mut polls = 0;
    runtime().block_on(async {
        let listener = UnixListener::from_std(broken_listener()).unwrap();
        let mut serving = pin!(serve(listener, Some(Role::EdgeSmtpd), daemon));
        let counted = poll_fn(|context| {
            polls += 1;
            if polls == ENOUGH {
                return Poll::Ready(());
            }
            serving.as_mut().poll(context).map(|_| ())
        });
        let ended = timeout(time, counted).await;
        assert_eq!(ended.is_ok(), polls == ENOUGH);
    });
    polls
}

#[test]
fn an_accept_that_fails_is_logged_and_tried_again_after_the_pause() {
    capture();
    assert_eq!(polls_with(Duration::from_millis(1), LONG), ENOUGH);
    assert!(output().contains("message=\"accept failed\" left_out=\"0\"\n"));
    // A loop without a rest gets there at once.
    assert!(polls_with(LONG, Duration::from_millis(50)) < ENOUGH);
}
