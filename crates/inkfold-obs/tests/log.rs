#![forbid(unsafe_code)]
//! The log door and its sink, seen from outside: what a program calls, and the bytes that come out.

use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use inkfold_obs::{
    IpPrefix, Redacted, Registry, claim_carries_no_mail_data, debug, error, info, metric, trace,
    warn,
};

static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn output() -> MutexGuard<'static, Vec<u8>> {
    OUTPUT.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Capture;

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        output().write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs `calls` with the sink installed and returns what the sink wrote. The sink is global, so the
/// tests of this file take turns.
fn logged(calls: impl FnOnce()) -> String {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    static TURN: Mutex<()> = Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    INSTALLED.get_or_init(|| assert!(inkfold_obs::log_to("test prog\n", Capture).is_ok()));
    output().clear();
    calls();
    String::from_utf8_lossy(&output()).into_owned()
}

/// A line without its time, or `None` if that is not Unix seconds with milliseconds.
fn after_time(line: &str) -> Option<&str> {
    let (time, rest) = line.strip_prefix("time=\"")?.split_once("\" ")?;
    let (seconds, millis) = time.split_once('.')?;
    let valid = seconds.parse::<u64>().ok()? > 1_700_000_000 && millis.len() == 3;
    valid.then_some(rest)
}

claim_carries_no_mail_data! {
    /// Why a session ended.
    #[derive(Clone, Copy)]
    enum EndKind {
        /// The peer said QUIT.
        Quit,
        TimedOut,
    }
}

claim_carries_no_mail_data! {
    struct DeliveryId([u8; 16]);
}

#[test]
fn a_line_has_time_level_program_message_and_fields() {
    let reason = String::from("runtime values are fine when their type is");
    let out = logged(|| {
        info!(
            "session ended",
            count = reason.len(),
            delta = -3_i8,
            tls = true,
            state = "idle",
            took = Duration::from_millis(1500),
            kind = EndKind::TimedOut,
            delivery = DeliveryId([0xab; 16]),
        );
    });
    assert_eq!(
        after_time(&out).unwrap(),
        "level=\"INFO\" program=\"test prog\\n\" message=\"session ended\" count=\"42\" delta=\"-3\" \
         tls=\"true\" state=\"idle\" took=\"1.500000000\" kind=\"TimedOut\" \
         delivery=\"abababababababababababababababab\"\n"
    );
}

#[test]
fn every_level_has_a_macro() {
    let out = logged(|| {
        error!("m");
        warn!("m");
        info!("m");
        debug!("m");
        trace!("m", kind = EndKind::Quit);
    });
    let levels: Vec<_> = out
        .lines()
        .map(|line| after_time(line).unwrap().split(' ').next().unwrap())
        .collect();
    assert_eq!(
        levels,
        [
            "level=\"ERROR\"",
            "level=\"WARN\"",
            "level=\"INFO\"",
            "level=\"DEBUG\"",
            "level=\"TRACE\""
        ]
    );
}

#[test]
fn no_message_key_or_value_forges_a_line_or_a_field() {
    const HOSTILE: &str = "a\" b=\"c\\\r\n\u{85}\u{2028}\0\u{1b}[0m\u{202e}d";
    let out = logged(|| {
        info!(HOSTILE, value = HOSTILE);
        // The function behind the macros takes any static key.
        inkfold_obs::__private::event(
            inkfold_obs::__private::Level::Info,
            "m",
            &[("x=\"1\"\nlevel", &true)],
        );
    });
    let escaped = r#""a\" b=\"c\\\r\n\u{85}\u{2028}\u{0}\u{1b}[0m\u{202e}d""#;
    let lines: Vec<_> = out
        .split_terminator('\n')
        .map(|line| after_time(line).unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            format!(r#"level="INFO" program="test prog\n" message={escaped} value={escaped}"#),
            r#"level="INFO" program="test prog\n" message="m" x__1__level="true""#.to_owned(),
        ]
    );
}

#[test]
fn an_event_that_names_the_target_of_the_door_is_dropped() {
    let secret = "canary@example.org";
    let out = logged(|| {
        tracing::info!(target: "inkfold_obs::door", rcpt = %secret, "a\" x=\"1\ntime=\"0.000\" {secret}");
    });
    assert_eq!(out, "");
}

/// What a caller has in scope does not change what the macros write.
#[test]
fn inv_7_names_in_the_callers_scope_do_not_reach_the_macros() {
    macro_rules! stringify {
        ($name:ident) => {
            "leaked"
        };
    }
    trait Shadow {
        fn iter(&self) -> std::slice::Iter<'static, u32> {
            [0xbad_u32].iter()
        }
    }
    impl Shadow for [u8; 2] {}

    claim_carries_no_mail_data! {
        enum Kind { Quit }
    }
    claim_carries_no_mail_data! {
        struct Id([u8; 2]);
    }
    let id = [1, 2];
    assert_eq!((stringify!(x), Shadow::iter(&id).len()), ("leaked", 1));

    let out = logged(|| info!("m", kind = Kind::Quit, id = Id(id)));
    assert!(
        out.ends_with(" message=\"m\" kind=\"Quit\" id=\"0102\"\n"),
        "{out}"
    );
}

#[test]
fn an_address_keeps_only_its_prefix() {
    let shown = |ip: &str| {
        let out = logged(|| info!("m", peer = IpPrefix::from(ip.parse::<IpAddr>().unwrap())));
        out.trim_end().rsplit_once(' ').unwrap().1.to_owned()
    };
    assert_eq!(shown("203.0.113.77"), r#"peer="203.0.113.0/24""#);
    assert_eq!(shown("2001:db8:1:2:3:4:5:6"), r#"peer="2001:db8:1:2::/64""#);
    // An IPv4 peer on a socket that listens for both families.
    assert_eq!(shown("::ffff:203.0.113.77"), r#"peer="203.0.113.0/24""#);
}

#[test]
fn redacted_gives_its_value_back_through_one_method_only() {
    let secret = Redacted::new(String::from("s3cret"));
    assert_eq!(
        format!("{secret} {secret:?} {secret:#?}"),
        "[redacted] [redacted] [redacted]"
    );
    assert_eq!(secret.expose_redacted(), "s3cret");
}

#[test]
fn the_sink_is_installed_once() {
    logged(|| {
        let error = inkfold_obs::log_to_stderr("second").unwrap_err();
        assert_eq!(error.to_string(), "a log sink is already installed");
    });
}

#[test]
fn inv_7_planted_values_never_reach_the_sink_or_the_metrics() {
    const ADDRESS: &str = "canary@example.org";
    const SUBJECT: &str = "Canary subject 7f3a";
    const TOKEN: &str = "tok_canary_91c2";
    const V4: &str = "203.0.113.77";
    const V6: &str = "2001:db8:1:2:3:4:5:6";

    let registry = Registry::default();
    let sessions = registry
        .counter(metric!(
            "inkfoldmail_edge_sessions_total",
            "Sessions.",
            ["end"]
        ))
        .unwrap();
    let out = logged(|| {
        for planted in [ADDRESS, SUBJECT, TOKEN, V4, V6] {
            let owned = planted.to_owned();
            info!("m", value = Redacted::new(owned.clone()));
            info!(
                "m",
                value = Redacted::new(owned.as_str()),
                again = Redacted::new(Some(&owned))
            );
            info!("m", id = DeliveryId([0xab; 16]));
            // A library that logs through `tracing` by itself, as rustls and hickory do.
            tracing::error!(value = planted, "{owned}");
            tracing::error_span!("s", value = planted).in_scope(|| info!("inside"));
            // A label takes no run-time data but the choice of a variant.
            sessions.add([&EndKind::Quit], 1);
        }
        for ip in [V4, V6] {
            let ip: IpAddr = ip.parse().unwrap();
            error!("m", peer = IpPrefix::from(ip), whole = Redacted::new(ip));
        }
    });

    assert_eq!(out.lines().count(), 5 * 4 + 2, "{out}");
    let mut metrics = String::new();
    registry.write_prometheus(&mut metrics).unwrap();
    assert!(metrics.contains("{end=\"Quit\"} 5\n"), "{metrics}");
    let out = out + &metrics;
    for planted in [ADDRESS, "canary", SUBJECT, TOKEN, V4, V6, "3:4:5:6"] {
        assert!(!out.contains(planted), "{planted} is in:\n{out}");
        // The first bytes are enough: a part of a planted value must not appear either.
        let hex = planted
            .bytes()
            .take(6)
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat();
        assert!(!out.contains(&hex), "{planted} is in hex in:\n{out}");
    }
}
