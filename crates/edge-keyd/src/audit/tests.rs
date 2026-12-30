use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::*;
use crate::callers::Role;
use crate::serve::Outcome;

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
