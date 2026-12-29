//! The self-test, the resolver of the product as far as it goes without a socket, and the futures.

use super::*;
use crate::hickory::{failure, records};
use mail_auth::hickory_resolver::net::NoRecords;
use mail_auth::hickory_resolver::proto::op::Query;
use mail_auth::hickory_resolver::proto::rr::rdata::{A, AAAA, MX, PTR, TXT};
use mail_auth::hickory_resolver::proto::rr::{Name as DnsName, RData, RecordType};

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

#[test]
fn records_of_the_resolver_become_ours() {
    let host = |name: &str| DnsName::from_ascii(name).unwrap();
    let all = [
        RData::A(A::new(192, 0, 2, 1)),
        RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        RData::MX(MX::new(7, host("mx.example."))),
        RData::PTR(PTR(host("ptr.example."))),
        RData::TXT(TXT::try_new(["v=spf1 ", "-all"].map(str::as_bytes).into_iter()).unwrap()),
    ];
    let of = |kind| records(kind, all.iter());
    assert!(
        matches!(of(RecordType::A), Records::A(got) if got == [std::net::Ipv4Addr::new(192, 0, 2, 1)])
    );
    let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert!(matches!(of(RecordType::AAAA), Records::Aaaa(got) if got == [v6]));
    assert!(matches!(of(RecordType::MX), Records::Mx(got) if got == [(7, "mx.example.".into())]));
    assert!(matches!(of(RecordType::PTR), Records::Ptr(got) if got == ["ptr.example."]));
    // The pieces of one record are joined.
    assert!(matches!(of(RecordType::TXT), Records::Txt(got) if got == [b"v=spf1 -all"]));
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

/// It is not kept, so it cannot use up the bound on all answers either (card T10c).
#[test]
fn an_answer_of_another_type_weighs_nothing() {
    let wrong = Always(|| Answer::Records(Records::Ptr(vec!["a.example".into()])));
    let checker = Checker::new(wrong, MonotonicClock::default()).unwrap();
    let limits = Limits {
        all_answers: 0,
        ..WIDE
    };
    let first = wait(checker.check_envelope(envelope(CLIENT, "x.example", ""), limits));
    assert_eq!(first.spf().result, SpfResult::Stopped(Stop::NoAnswer));
    assert_eq!(first.used().all_answers, 0);
}

#[test]
fn a_monotonic_clock_moves() {
    let clock = MonotonicClock::new();
    let start = clock.now();
    while clock.now() == start {}
    assert!(clock.now() > start);
}
