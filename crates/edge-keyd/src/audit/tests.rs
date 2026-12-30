use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use tokio::task::JoinSet;
use tokio::time::timeout;

use super::*;
use crate::callers::Role;
use crate::serve::Outcome;
use crate::serve::tests::log::{capture, output};
use crate::serve::tests::runtime;

const SMTPD: Caller = Caller::Known(Role::EdgeSmtpd);
const OUT: Caller = Caller::Known(Role::EdgeOut);
const TLS: Option<Operation> = Some(Operation::SignTls);
const DKIM: Option<Operation> = Some(Operation::SignDkim);

fn entry(caller: Caller, operation: Option<Operation>, outcome: Outcome, count: u64) -> Entry {
    Entry {
        caller,
        operation,
        outcome,
        count,
    }
}

/// It is ready at once: this audit holds up no signature.
fn record(audit: &CountedAudit, entry: Entry) {
    let recorded = pin!(audit.record(entry)).poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(recorded, Poll::Ready(Ok(()))));
}

#[test]
fn only_a_test_install_has_an_audit() {
    assert_eq!(
        CountedAudit::open().is_some(),
        cfg!(feature = "test-install")
    );
}

/// A flood adds to a count and to nothing else.
#[test]
fn inv_5_each_kind_has_one_count_however_many_come() {
    let audit = CountedAudit::default();
    for _ in 0..1000 {
        record(&audit, entry(SMTPD, TLS, Outcome::OverLimit, 1));
        record(&audit, entry(OUT, TLS, Outcome::NotAllowed, 1));
    }
    let others = [
        entry(OUT, DKIM, Outcome::NotAllowed, 1),
        entry(SMTPD, TLS, Outcome::Signed, 1),
        entry(SMTPD, None, Outcome::Broken, 1),
        entry(Caller::Uid(9), None, Outcome::UnknownCaller, u64::MAX),
        entry(Caller::Uid(8), None, Outcome::UnknownCaller, 7),
        entry(Caller::OtherUid, None, Outcome::UnknownCaller, 2),
    ];
    for other in others {
        // An entry for refused connections stands for many: the seven come as four and three.
        let first = if other.count == 7 { 4 } else { other.count };
        record(
            &audit,
            Entry {
                count: first,
                ..other
            },
        );
    }
    record(
        &audit,
        entry(Caller::Uid(8), None, Outcome::UnknownCaller, 3),
    );
    // A count stops at its largest value.
    record(
        &audit,
        entry(Caller::Uid(9), None, Outcome::UnknownCaller, 1),
    );
    let floods = [
        entry(SMTPD, TLS, Outcome::OverLimit, 1000),
        entry(OUT, TLS, Outcome::NotAllowed, 1000),
    ];
    assert_eq!(*audit.lock(), [&floods[..], &others].concat());
}

/// No other test writes lines of an audit. The flood goes on until its second line, and all else came before the first.
#[test]
fn inv_5_each_kind_has_one_line_a_second_and_then_counts_anew() {
    capture();
    let audit = CountedAudit::default();
    let seal = Some(Operation::SignSeal);
    for (caller, operation, outcome, count) in [
        (SMTPD, TLS, Outcome::Signed, 3),
        (SMTPD, seal, Outcome::NoSealKey, 4),
        (OUT, DKIM, Outcome::Signed, 5),
        (Caller::Uid(9), None, Outcome::UnknownCaller, 6),
        (Caller::OtherUid, None, Outcome::UnknownCaller, 7),
    ] {
        record(&audit, entry(caller, operation, outcome, count));
    }
    let lines = |kind: &str| {
        output()
            .matches(&format!("message=\"audit\" {kind}"))
            .count()
    };
    let begun = Instant::now();
    runtime().block_on(async {
        let mut writer = JoinSet::new();
        writer.spawn(audit.clone().write_lines());
        let flood = async {
            while lines("role=\"EdgeSmtpd\" operation=\"SignTls\" outcome=\"OverLimit\"") < 2 {
                record(&audit, entry(SMTPD, TLS, Outcome::OverLimit, 1));
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(Duration::from_secs(10), flood).await.unwrap();
    });
    assert!(begun.elapsed() >= Duration::from_secs(2));
    for kind in [
        "role=\"EdgeSmtpd\" operation=\"SignTls\" outcome=\"Signed\" count=\"3\"",
        "role=\"EdgeSmtpd\" operation=\"SignSeal\" outcome=\"NoSealKey\" count=\"4\"",
        "role=\"EdgeOut\" operation=\"SignDkim\" outcome=\"Signed\" count=\"5\"",
        "uid=\"9\" operation=\"none\" outcome=\"UnknownCaller\" count=\"6\"",
        "uid=\"other\" operation=\"none\" outcome=\"UnknownCaller\" count=\"7\"",
    ] {
        assert_eq!(lines(kind), 1, "{kind}: {}", output());
    }
}
