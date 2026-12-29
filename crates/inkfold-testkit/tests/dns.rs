#![forbid(unsafe_code)]
//! What `FakeDns` promises, one test for each sentence of card T07, deliverable 3.

use inkfold_testkit::{Answer, FakeDns, Question, Record, Records, reverse};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(5);
const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x25);

/// A question of each type about the reverse name of `V4`, the PTR question last.
fn each_type_at_the_reverse_name() -> [Question; 5] {
    let name = || reverse(IpAddr::V4(V4));
    [
        Question::Txt(name()),
        Question::Mx(name()),
        Question::A(name()),
        Question::Aaaa(name()),
        Question::Ptr(IpAddr::V4(V4)),
    ]
}

fn txt(name: &str) -> Question {
    Question::Txt(name.into())
}

fn text(text: &str) -> Record {
    Record::Txt(text.into())
}

fn texts(texts: &[&str]) -> Answer {
    let texts = texts.iter().map(|text| text.as_bytes().to_vec());
    Answer::Records(Records::Txt(texts.collect()))
}

#[test]
fn each_type_gets_its_own_records_in_the_order_of_the_zone() {
    let dns = FakeDns::new([
        ("a.example", text("one")),
        ("a.example", Record::Mx(20, "MX2.Example.".into())),
        ("a.example", Record::A(V4)),
        ("a.example", Record::Mx(10, "mx1.example".into())),
        ("a.example", Record::Aaaa(V6)),
        ("a.example", text("two")),
        ("other.example", text("three")),
    ]);
    let ask = |kind: fn(String) -> Question| dns.ask(kind("a.example".into()), LIMIT);
    assert_eq!(ask(Question::Txt), texts(&["one", "two"]));
    // Hosts come back as the zone has them.
    let hosts = vec![(20, "MX2.Example.".into()), (10, "mx1.example".into())];
    assert_eq!(ask(Question::Mx), Answer::Records(Records::Mx(hosts)));
    assert_eq!(ask(Question::A), Answer::Records(Records::A(vec![V4])));
    assert_eq!(
        ask(Question::Aaaa),
        Answer::Records(Records::Aaaa(vec![V6]))
    );
}

#[test]
fn an_address_is_looked_up_at_its_reverse_name() {
    // The two forms are in RFC 1035, 3.5, and RFC 3596, 2.5.
    let v4 = "1.2.0.192.in-addr.arpa.";
    let v6 = "5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.";
    assert_eq!(reverse(IpAddr::V4(V4)), v4);
    assert_eq!(reverse(IpAddr::V6(V6)), v6);
    let one = format!("1.{}ip6.arpa.", "0.".repeat(31));
    assert_eq!(reverse(IpAddr::V6(Ipv6Addr::LOCALHOST)), one);
    let dns = FakeDns::new([
        (v4, Record::Ptr("Four.Example.".into())),
        (v6, Record::Ptr("six.example".into())),
    ]);
    for (address, host) in [
        (IpAddr::V4(V4), "Four.Example."),
        (IpAddr::V6(V6), "six.example"),
    ] {
        assert_eq!(
            dns.ask(Question::Ptr(address), LIMIT),
            Answer::Records(Records::Ptr(vec![host.into()]))
        );
    }
}

#[test]
fn a_name_that_exists_without_the_type_is_not_a_name_that_does_not_exist() {
    let dns = FakeDns::new([
        ("empty.example", Record::Empty),
        ("a.example", Record::A(V4)),
    ]);
    assert_eq!(dns.ask(txt("empty.example"), LIMIT), Answer::NoData);
    assert_eq!(dns.ask(txt("a.example"), LIMIT), Answer::NoData);
    assert_eq!(dns.ask(txt("b.example"), LIMIT), Answer::NoSuchName);
}

#[test]
fn a_name_with_something_below_it_exists() {
    let dns = FakeDns::new([("x.y.Example.", Record::Empty)]);
    for above in ["y.example", "EXAMPLE.", "."] {
        assert_eq!(dns.ask(txt(above), LIMIT), Answer::NoData, "{above}");
    }
    // A shared ending is not enough, and neither is a name below.
    for other in ["ample", "z.y.example", "w.x.y.example"] {
        assert_eq!(dns.ask(txt(other), LIMIT), Answer::NoSuchName, "{other}");
    }
    // An error code or silence below is enough, and it does not spread upwards.
    for below in [Record::Code(2), Record::Silent] {
        dns.set_zone([("x.y.example", below)]);
        assert_eq!(dns.ask(txt("y.example"), LIMIT), Answer::NoData);
    }
}

#[test]
fn a_name_longer_than_dns_allows_is_answered_like_any_other() {
    let long = "a.".repeat(127);
    let dns = FakeDns::new([(long.as_str(), text("one"))]);
    assert_eq!(dns.ask(txt(&long), LIMIT), texts(&["one"]));
}

#[test]
fn an_error_code_holds_for_every_question_about_its_name() {
    let dns = FakeDns::new([
        (&*reverse(IpAddr::V4(V4)), text("one")),
        (&*reverse(IpAddr::V4(V4)), Record::Code(2)),
        ("b.example", text("two")),
    ]);
    for question in each_type_at_the_reverse_name() {
        assert_eq!(dns.ask(question, LIMIT), Answer::Code(2));
    }
    assert_eq!(dns.ask(txt("b.example"), LIMIT), texts(&["two"]));
}

#[test]
fn silence_holds_for_every_type_that_has_no_record() {
    let name = reverse(IpAddr::V4(V4));
    let dns = FakeDns::new([(&*name, Record::Silent), (&*name, text("one"))]);
    let [txt, others @ ..] = each_type_at_the_reverse_name();
    assert_eq!(dns.ask(txt, LIMIT), texts(&["one"]));
    for question in others {
        assert_eq!(dns.ask(question, LIMIT), Answer::NoAnswer);
    }
}

#[test]
fn an_alias_gives_what_its_target_gives() {
    let dns = FakeDns::new([
        ("to-text.example", Record::Alias("Text.example.".into())),
        ("to-nothing.example", Record::Alias("gone.test".into())),
        ("to-code.example", Record::Alias("code.example".into())),
        ("text.example", text("one")),
        ("code.example", Record::Code(5)),
    ]);
    assert_eq!(dns.ask(txt("to-text.example"), LIMIT), texts(&["one"]));
    let mx = Question::Mx("to-text.example".into());
    assert_eq!(dns.ask(mx, LIMIT), Answer::NoData);
    let nothing = dns.ask(txt("to-nothing.example"), LIMIT);
    assert_eq!(nothing, Answer::NoSuchName);
    assert_eq!(dns.ask(txt("to-code.example"), LIMIT), Answer::Code(5));
    // Following an alias is part of one question.
    assert_eq!(dns.asked().len(), 4);
}

#[test]
fn an_alias_at_a_reverse_name_is_followed() {
    let dns = FakeDns::new([
        (&*reverse(IpAddr::V4(V4)), Record::Alias("ptr.test".into())),
        ("ptr.test", Record::Ptr("a.example".into())),
    ]);
    let answer = dns.ask(Question::Ptr(IpAddr::V4(V4)), LIMIT);
    let hosts = vec!["a.example".into()];
    assert_eq!(answer, Answer::Records(Records::Ptr(hosts)));
}

#[test]
fn beside_an_alias_a_record_wins_and_of_alias_and_silence_the_first() {
    let alias = || ("a.example", Record::Alias("b.example".into()));
    let silent = || ("a.example", Record::Silent);
    let target = || ("b.example", text("target"));
    for (zone, answer) in [
        (
            [alias(), ("a.example", text("own")), target()],
            texts(&["own"]),
        ),
        ([alias(), silent(), target()], texts(&["target"])),
        ([silent(), alias(), target()], Answer::NoAnswer),
    ] {
        assert_eq!(FakeDns::new(zone).ask(txt("a.example"), LIMIT), answer);
    }
}

#[test]
fn ten_aliases_are_followed_and_at_the_eleventh_there_is_none_of_this_type() {
    let mut zone: Vec<(String, Record)> = (1..=11)
        .map(|n| (format!("a{n}"), Record::Alias(format!("a{}", n - 1))))
        .collect();
    zone.push(("a0".into(), text("end")));
    zone.push(("self".into(), Record::Alias("self".into())));
    let dns = FakeDns::new(zone);
    assert_eq!(dns.ask(txt("a10"), LIMIT), texts(&["end"]));
    assert_eq!(dns.ask(txt("a11"), LIMIT), Answer::NoData);
    assert_eq!(dns.ask(txt("self"), LIMIT), Answer::NoData);
}

#[test]
fn an_answer_takes_the_delay_and_at_most_the_limit() {
    let ms = Duration::from_millis;
    let one = || texts(&["one"]);
    for (delay, answer, taken) in [
        (0, one(), 0),
        (4999, one(), 4999),
        (5000, one(), 5000),
        (5001, Answer::NoAnswer, 5000),
    ] {
        let dns = FakeDns::new([("a.example", text("one"))]);
        dns.set_delay(ms(delay));
        assert_eq!(dns.ask(txt("a.example"), ms(5000)), answer, "{delay}");
        assert_eq!(dns.clock().now(), ms(taken), "{delay}");
    }
}

#[test]
fn the_chosen_question_hangs_and_only_that_one() {
    let dns = FakeDns::new([("a.example", text("one"))]);
    dns.set_delay(Duration::from_secs(1));
    dns.hang_at(1);
    dns.jump_at(1, Duration::from_secs(100));
    let answers: [Answer; 3] = std::array::from_fn(|_| dns.ask(txt("a.example"), LIMIT));
    assert_eq!(answers, [texts(&["one"]), Answer::Hangs, texts(&["one"])]);
    // The question that hangs is among those asked, and it moves no clock, not even by a jump.
    assert_eq!(dns.asked().len(), 3);
    assert_eq!(dns.clock().now(), Duration::from_secs(2));
}

#[test]
fn the_clock_jumps_at_the_chosen_question_and_its_answer_still_comes() {
    let dns = FakeDns::new([("a.example", text("one"))]);
    dns.set_delay(Duration::from_secs(1));
    dns.jump_at(1, Duration::from_secs(100));
    let times: [u64; 3] = std::array::from_fn(|_| {
        assert_eq!(dns.ask(txt("a.example"), LIMIT), texts(&["one"]));
        dns.clock().now().as_secs()
    });
    assert_eq!(times, [1, 102, 103]);
}

#[test]
fn the_clock_jumps_even_if_the_delay_leaves_no_answer() {
    let dns = FakeDns::new([("a.example", text("one"))]);
    dns.set_delay(LIMIT + Duration::from_secs(1));
    dns.jump_at(0, Duration::from_secs(100));
    assert_eq!(dns.ask(txt("a.example"), LIMIT), Answer::NoAnswer);
    assert_eq!(dns.clock().now(), LIMIT + Duration::from_secs(100));
}

#[test]
fn a_new_zone_keeps_the_questions_the_clock_and_the_settings() {
    let dns = FakeDns::new([("a.example", text("old"))]);
    dns.set_delay(Duration::from_secs(1));
    dns.hang_at(1);
    dns.jump_at(2, Duration::from_secs(100));
    assert_eq!(dns.ask(txt("a.example"), LIMIT), texts(&["old"]));
    dns.set_zone([("a.example", text("new"))]);
    assert_eq!(dns.asked(), [(txt("a.example"), LIMIT)]);
    assert_eq!(dns.clock().now(), Duration::from_secs(1));
    assert_eq!(dns.ask(txt("a.example"), LIMIT), Answer::Hangs);
    assert_eq!(dns.ask(txt("a.example"), LIMIT), texts(&["new"]));
    assert_eq!(dns.clock().now(), Duration::from_secs(102));
}

#[test]
fn the_iterator_of_a_new_zone_may_use_the_fake() {
    let dns = FakeDns::default();
    let (done, finished) = std::sync::mpsc::channel();
    // In a thread, so that a lock held too long is a failure and not a test that never ends.
    std::thread::spawn(move || {
        let asks = dns.clone();
        dns.set_zone(
            ["a.example"]
                .map(|name| (name, Record::Empty))
                .into_iter()
                .inspect(|_| {
                    assert_eq!(asks.ask(txt("a.example"), LIMIT), Answer::NoSuchName);
                }),
        );
        done.send(dns.ask(txt("a.example"), LIMIT)).unwrap();
    });
    let answer = finished.recv_timeout(Duration::from_secs(10));
    assert_eq!(answer, Ok(Answer::NoData));
}

#[test]
fn it_keeps_each_question_as_it_was_asked_with_its_limit() {
    let dns = FakeDns::default();
    let questions = [
        (txt("A.Example."), Duration::from_secs(5)),
        (Question::Ptr(IpAddr::V4(V4)), Duration::from_secs(2)),
        (Question::Mx("b.example".into()), Duration::ZERO),
    ];
    for (question, limit) in questions.clone() {
        assert_eq!(dns.ask(question, limit), Answer::NoSuchName);
    }
    assert_eq!(dns.asked(), questions);
}

#[test]
fn forgetting_the_questions_starts_their_numbers_again() {
    let dns = FakeDns::default();
    dns.hang_at(0);
    assert_eq!(dns.ask(txt("a.example"), LIMIT), Answer::Hangs);
    dns.forget_asked();
    assert_eq!(dns.asked(), []);
    assert_eq!(dns.ask(txt("a.example"), LIMIT), Answer::Hangs);
}

#[test]
fn a_clone_sees_the_same_state() {
    let dns = FakeDns::new([("a.example", text("one"))]);
    let other = dns.clone();
    let clock = other.clock();
    other.set_zone([("a.example", text("two"))]);
    other.set_delay(Duration::from_secs(1));
    assert_eq!(dns.ask(txt("a.example"), LIMIT), texts(&["two"]));
    assert_eq!(other.asked(), dns.asked());
    assert_eq!(clock.now(), Duration::from_secs(1));
    clock.advance(Duration::from_secs(10));
    assert_eq!(dns.clock().now(), Duration::from_secs(11));
}

#[test]
fn the_fakes_can_be_shared_between_threads() {
    fn shared<T: Send + Sync>(_: &T) {}
    let dns = FakeDns::default();
    shared(&dns);
    shared(&dns.clock());
}

proptest! {
    #[test]
    fn case_and_a_final_dot_do_not_matter(
        upper in proptest::collection::vec(any::<bool>(), 13),
        dot in any::<bool>(),
        in_zone in any::<bool>(),
    ) {
        let mut name: String = "alice.example"
            .chars()
            .zip(upper)
            .map(|(c, upper)| if upper { c.to_ascii_uppercase() } else { c })
            .collect();
        if dot {
            name.push('.');
        }
        let (known, asked) = if in_zone { (&*name, "alice.example") } else { ("alice.example", &*name) };
        let dns = FakeDns::new([(known, text("one"))]);
        prop_assert_eq!(dns.ask(txt(asked), LIMIT), texts(&["one"]));
    }
}
