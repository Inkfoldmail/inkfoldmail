//! The self-test, the resolver of the product as far as it goes without a socket, and the futures.

use super::*;
use crate::hickory::failure;
use mail_auth::hickory_resolver::net::NoRecords;
use mail_auth::hickory_resolver::proto::op::Query;

#[test]
fn a_name_recovered_wrongly_leaves_no_checker() {
    let dns = FakeDns::default();
    let wrong: [crate::seam::Recover; 4] = [
        |_| None,
        |_| Some("example.com.".to_owned()),
        // The last byte is not taken off.
        |bytes| Some(String::from_utf8_lossy(bytes).into_owned()),
        // Only short names come out right.
        |bytes| crate::seam::recover(bytes).map(|name| name.chars().take(64).collect()),
    ];
    for recover in wrong {
        assert!(Checker::with_recovery(&dns, &dns, recover).is_err_and(|e| e == SelfTestFailed));
    }
    assert!(Checker::new(&dns, &dns).is_ok());
}

#[test]
fn recovery_refuses_what_hashing_a_name_never_writes() {
    assert_eq!(crate::seam::recover(b"a.\xff"), Some("a.".to_owned()));
    assert_eq!(crate::seam::recover(b"a."), None);
    assert_eq!(crate::seam::recover(b"\xfe\xff"), None);
}

#[test]
fn the_operations_can_move_between_threads() {
    fn is_send<T: Send>(value: T) -> T {
        value
    }
    let dns = bank();
    let checker = Checker::new(&dns, &dns).unwrap();
    let first = wait(is_send(
        checker.check_envelope(envelope(CLIENT, "x", ""), WIDE),
    ));
    let mut second = is_send(checker.start_message(first, NOW));
    second.write(signed().as_bytes());
    assert_eq!(
        wait(is_send(second.finish())).dmarc.result,
        DmarcResult::Pass
    );
}

#[test]
fn errors_of_the_resolver_fall_into_the_five_answers() {
    let code = |code| failure(&NetError::Dns(DnsError::ResponseCode(code)));
    assert!(matches!(code(ResponseCode::ServFail), Answer::Temporary));
    assert!(matches!(code(ResponseCode::Refused), Answer::Temporary));
    assert!(matches!(code(ResponseCode::NXDomain), Answer::NoSuchName));
    for other in [
        ResponseCode::FormErr,
        ResponseCode::NotImp,
        ResponseCode::YXDomain,
    ] {
        assert!(matches!(code(other), Answer::NoAnswer));
    }
    let nothing = |code| {
        failure(&NetError::Dns(DnsError::NoRecordsFound(NoRecords::new(
            Query::default(),
            code,
        ))))
    };
    assert!(matches!(nothing(ResponseCode::NoError), Answer::NoData));
    assert!(matches!(
        nothing(ResponseCode::NXDomain),
        Answer::NoSuchName
    ));
    assert!(matches!(nothing(ResponseCode::ServFail), Answer::Temporary));
    assert!(matches!(failure(&NetError::Timeout), Answer::NoAnswer));
    assert!(matches!(
        failure(&NetError::NoConnections),
        Answer::NoAnswer
    ));
}

/// Gives the same answer to every question.
struct Always(fn() -> Answer);

impl Resolver for Always {
    fn resolve(&self, _: Question<'_>, _: Duration) -> impl Future<Output = Answer> + Send {
        std::future::ready((self.0)())
    }
}

fn always(answer: fn() -> Answer) -> SpfResult {
    let checker = Checker::new(Always(answer), MonotonicClock::default()).unwrap();
    wait(checker.check_envelope(envelope(CLIENT, "x.example", ""), WIDE))
        .spf()
        .result
}

#[test]
fn an_answer_of_another_type_stops_the_check() {
    let wrong = || Answer::Records(Records::A(vec![[192, 0, 2, 1].into()]));
    assert_eq!(always(wrong), SpfResult::Stopped(Stop::NoAnswer));
    // And one with no records is "no data".
    assert_eq!(
        always(|| Answer::Records(Records::Txt(Vec::new()))),
        SpfResult::None
    );
}

#[test]
fn a_monotonic_clock_moves() {
    let clock = MonotonicClock::new();
    let start = clock.now();
    while clock.now() == start {}
    assert!(clock.now() > start);
}
