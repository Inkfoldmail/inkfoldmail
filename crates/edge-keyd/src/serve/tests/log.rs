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
fn capture() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| assert!(inkfold_obs::log_to("edge-keyd", Capture).is_ok()));
}

fn output() -> String {
    String::from_utf8(lock(&OUTPUT).clone()).unwrap()
}

/// Eight of the same byte, as it would show in a list, in hexadecimal, or as it is.
fn assert_not_in(text: &str, byte: u8) {
    let raw = char::from(byte).to_string().repeat(8);
    let escaped = raw.escape_default().to_string();
    let list = [byte.to_string().as_str(); 8].join(", ");
    let hex = format!("{byte:02x}").repeat(8);
    for form in [raw, escaped, list, hex.to_uppercase(), hex] {
        assert!(!text.contains(&form), "{form:?} is in {text}");
    }
}

/// The daemon is new each time, because it writes one line a second.
fn refuse(audit: FakeAudit, change: impl FnOnce(&mut Settings), bytes: &[u8]) -> u32 {
    let running = start_with(TestFrames, P256.load(7), audit, change);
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
    refuse(ok(), |_| {}, &[0, 1, 9]);
    refuse(ok(), |_| {}, &[9; 40]);
    refuse(ok(), as_edge_out, &good);
    refuse(ok(), |settings| settings.edge_smtpd.requests = 0, &good);
    refuse(ok(), |_| {}, &frame(0x0807, &HASH));
    let fails = FakeAudit {
        fails: true,
        ..ok()
    };
    refuse(fails, |_| {}, &good);
    let daemon = Daemon::new(settings(71), P256.load(7), TestFrames, ok()).unwrap();
    runtime().block_on(daemon.admit(None));
    // A signature is given, and then a line is written.
    let key = TlsKey::with(Box::new(FakeSigner::default()));
    let running = start_with(TestFrames, key, ok(), |_| {});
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
    let answer = Answer::TlsSignature(Redacted::new(FAKE_SIGNATURE.to_vec()));
    assert_eq!(format!("{answer:?}"), "TlsSignature([redacted])");
}

/// A socket that takes datagrams: it looks ready and cannot accept.
fn broken_listener() -> std::os::unix::net::UnixListener {
    let path = new_path();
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
    let daemon = Daemon::new(settings, P256.load(7), TestFrames, FakeAudit::default());
    let daemon = Arc::new(daemon.unwrap());
    let mut polls = 0;
    runtime().block_on(async {
        let listener = UnixListener::from_std(broken_listener()).unwrap();
        let mut serving = pin!(serve(listener, daemon));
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
