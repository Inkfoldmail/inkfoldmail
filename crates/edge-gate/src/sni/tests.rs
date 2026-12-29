use proptest::collection::vec;
use proptest::prelude::*;

use super::*;

const NAME: &str = "mail-api.example.org";
const BYTES: usize = 16_384;
const ITEMS: usize = 128;

fn length(width: usize, data: &[u8]) -> Vec<u8> {
    let length = data.len().to_be_bytes();
    [&length[length.len() - width..], data].concat()
}

fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &length(2, data)].concat()
}

fn entry(kind: u8, name: &[u8]) -> Vec<u8> {
    [&[kind][..], &length(2, name)].concat()
}

fn names(entries: &[Vec<u8>]) -> Vec<u8> {
    extension(0, &length(2, &entries.concat()))
}

fn host(name: &str) -> Vec<u8> {
    names(&[entry(0, name.as_bytes())])
}

/// The body up to the extensions.
fn start() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.extend(length(1, &[9; 32]));
    body.extend(length(2, &[0x13, 0x01]));
    body.extend(length(1, &[0]));
    body
}

fn hello(extensions: &[Vec<u8>]) -> Vec<u8> {
    let body = [start(), length(2, &extensions.concat())].concat();
    client_hello(&body)
}

fn client_hello(body: &[u8]) -> Vec<u8> {
    [&[1][..], &length(3, body)].concat()
}

fn record(fragment: &[u8]) -> Vec<u8> {
    [&[22, 3, 1][..], &length(2, fragment)].concat()
}

/// `message` in records of the given sizes, taken again and again.
fn records(message: &[u8], sizes: &[usize]) -> Vec<u8> {
    let mut sizes = sizes.iter().cycle();
    let mut rest = message;
    let mut all = Vec::new();
    while !rest.is_empty() {
        let (fragment, after) = rest.split_at(rest.len().min(*sizes.next().unwrap()));
        all.extend(record(fragment));
        rest = after;
    }
    all
}

/// The answer, and how many bytes had arrived. `cuts` are the sizes of the segments, taken again and again.
fn feed(input: &[u8], cuts: &[usize], budget: Budget) -> (Answer, usize) {
    let mut reader = Reader::new(budget);
    let mut cuts = cuts.iter().cycle();
    let mut end = 0;
    while end < input.len() {
        end = input.len().min(end + cuts.next().unwrap());
        let answer = reader.read(&input[..end]);
        if answer != Answer::More {
            return (answer, end);
        }
    }
    (Answer::More, end)
}

fn read(input: &[u8]) -> Answer {
    let whole = feed(input, &[usize::MAX / 2], Budget::new(BYTES, ITEMS)).0;
    let by_byte = feed(input, &[1], Budget::new(BYTES, ITEMS)).0;
    assert_eq!(whole, by_byte);
    whole
}

fn name(name: &str) -> Answer {
    Answer::Name(name.into())
}

#[test]
fn the_name_of_real_clients() {
    for (client, input) in [
        ("curl", &include_bytes!("../../tests/data/curl")[..]),
        ("LibreSSL", include_bytes!("../../tests/data/libressl")),
        ("OpenSSL", include_bytes!("../../tests/data/openssl")),
    ] {
        assert_eq!(read(input), name(NAME), "{client}");
        for end in 0..input.len() {
            assert_eq!(read(&input[..end]), Answer::More, "{client} {end}");
        }
    }
}

#[test]
fn the_name_is_found_among_other_extensions_and_names() {
    let padding = extension(21, &[0; 40]);
    let input = [padding.clone(), host(NAME), padding.clone()];
    assert_eq!(read(&record(&hello(&input))), name(NAME));
    let both = names(&[entry(1, b"x"), entry(0, NAME.as_bytes()), entry(255, b"")]);
    assert_eq!(read(&record(&hello(&[both]))), name(NAME));
}

#[test]
fn a_client_hello_without_a_name() {
    for message in [
        client_hello(&start()),
        hello(&[]),
        hello(&[extension(16, b"abc")]),
        hello(&[names(&[entry(1, NAME.as_bytes())])]),
    ] {
        assert_eq!(read(&record(&message)), Answer::NoName);
    }
}

#[test]
fn what_is_not_tls_is_refused_at_the_first_wrong_byte() {
    let budget = || Budget::new(BYTES, ITEMS);
    for (input, at) in [
        (&b"GET / HTTP/1.1\r\n"[..], 1),
        // An alert, and SSL 2.
        (&[21, 3, 1, 0, 2, 2, 40], 1),
        (&[0x80, 46, 1, 3, 1], 1),
        (&[22, 2, 0, 0, 40], 2),
        // A ServerHello.
        (&[22, 3, 3, 0, 40, 2, 0], 6),
    ] {
        assert_eq!(feed(input, &[1], budget()), (Answer::NotTls, at));
    }
}

#[test]
fn any_minor_version_of_the_record_is_read() {
    for minor in [0, 1, 3, 4, 255] {
        let mut input = record(&hello(&[host(NAME)]));
        input[2] = minor;
        assert_eq!(read(&input), name(NAME));
    }
}

#[test]
fn malformed_records() {
    let message = hello(&[host(NAME)]);
    let (first, second) = message.split_at(50);
    let other = |kind| [&[kind, 3, 3][..], &length(2, second)].concat();
    let mut wrong_major = record(second);
    wrong_major[1] = 4;
    for (case, input) in [
        ("an empty record", record(&[])),
        (
            "an empty second record",
            [record(first), record(&[])].concat(),
        ),
        ("an alert in between", [record(first), other(21)].concat()),
        (
            "another version in between",
            [record(first), wrong_major].concat(),
        ),
        (
            "more than the message",
            record(&[&message[..], &[0]].concat()),
        ),
        (
            "more than the message in the second record",
            [record(first), record(&[second, &[0]].concat())].concat(),
        ),
        ("a fragment that is too long", vec![22, 3, 1, 0x40, 1]),
    ] {
        assert_eq!(read(&input), Answer::Malformed, "{case}");
    }
}

#[test]
fn the_longest_record() {
    let answer = |fragment: usize| {
        let input = of_size(fragment + 5);
        feed(&input, &[input.len()], Budget::new(2 * BYTES, ITEMS)).0
    };
    assert_eq!(answer(1 << 14), name(NAME));
    assert_eq!(answer((1 << 14) + 1), Answer::Malformed);
}

#[test]
fn malformed_messages() {
    let sni = |data: &[u8]| hello(&[extension(0, data)]);
    let body = |rest: &[u8]| client_hello(&[&start()[..], rest].concat());
    let nameless = names(&[entry(1, b"x")]);
    for (case, message) in [
        ("an empty message", client_hello(&[])),
        ("no random bytes", client_hello(&start()[..33])),
        (
            "a session id past the end",
            client_hello(&[&[3; 34][..], &[2, 0]].concat()),
        ),
        (
            "cipher suites past the end",
            client_hello(&[&[3; 34][..], &[0, 0, 2, 0]].concat()),
        ),
        (
            "compression past the end",
            client_hello(&[&[3; 34][..], &[0, 0, 0, 2, 0]].concat()),
        ),
        ("half a length of extensions", body(&[0])),
        ("extensions past the end", body(&[0, 1])),
        ("bytes after the extensions", body(&[0, 0, 0])),
        ("half an extension", body(&length(2, &[0, 16, 0]))),
        (
            "an extension past the end",
            body(&length(2, &[0, 16, 0, 1])),
        ),
        (
            "two names in two extensions",
            hello(&[host(NAME), host(NAME)]),
        ),
        (
            "a second extension after one without a host",
            hello(&[nameless, host(NAME)]),
        ),
        (
            "two hosts",
            hello(&[names(&[entry(0, b"a"), entry(0, b"b")])]),
        ),
        ("an empty host", hello(&[host("")])),
        ("an empty extension", sni(&[])),
        ("an empty list", sni(&[0, 0])),
        ("a list past the extension", sni(&[0, 5, 0, 0, 1, b'a'])),
        ("bytes after the list", sni(&[0, 4, 0, 0, 1, b'a', 0])),
        ("a host past the list", sni(&[0, 4, 0, 0, 2, b'a'])),
        ("another name past the list", sni(&[0, 4, 1, 0, 2, b'a'])),
    ] {
        assert_eq!(read(&record(&message)), Answer::Malformed, "{case}");
    }
}

/// A `ClientHello` with a name, of exactly this many bytes in one record.
fn of_size(size: usize) -> Vec<u8> {
    let without = record(&hello(&[host(NAME), extension(21, &[])])).len();
    let input = record(&hello(&[
        host(NAME),
        extension(21, &vec![0; size - without]),
    ]));
    assert_eq!(input.len(), size);
    input
}

#[test]
fn inv_5_the_largest_client_hello() {
    assert_eq!(read(&of_size(BYTES - 1)), name(NAME));
    assert_eq!(read(&of_size(BYTES)), name(NAME));
    assert_eq!(read(&of_size(BYTES + 1)), Answer::OverBudget);
    let budget = || Budget::new(BYTES, ITEMS);
    assert_eq!(
        feed(&of_size(BYTES + 1), &[1], budget()),
        (Answer::OverBudget, 5)
    );
    // In two records, the message's own length gives it away.
    let message = |size: usize| {
        let whole = of_size(size - 5);
        records(&whole[5..], &[100, 1 << 14])
    };
    assert_eq!(read(&message(BYTES)), name(NAME));
    assert_eq!(
        feed(&message(BYTES + 1), &[1], budget()),
        (Answer::OverBudget, 9)
    );
    // And in many, their headers do.
    let many = records(&of_size(BYTES - 5)[5..], &[1_000]);
    assert_eq!(read(&many), Answer::OverBudget);
}

#[test]
fn inv_5_records_that_leave_no_room_for_the_rest_are_refused_at_once() {
    let message = &of_size(305)[5..];
    let input = records(message, &[100]);
    assert_eq!(input.len(), 315);
    let answer = |bytes| feed(&input, &[1], Budget::new(bytes, ITEMS));
    assert_eq!(answer(315), (name(NAME), 315));
    // The header of the second record shows it. The third was never paid for.
    assert_eq!(answer(314), (Answer::OverBudget, 110));
    assert_eq!(answer(210), (Answer::OverBudget, 9));
}

#[test]
fn inv_5_the_most_extensions_and_names() {
    let input = |extensions: usize, others: usize| {
        let mut entries = vec![entry(1, b"x"); others];
        entries.push(entry(0, NAME.as_bytes()));
        let mut all = vec![extension(21, &[]); extensions];
        all.push(names(&entries));
        record(&hello(&all))
    };
    assert_eq!(read(&input(ITEMS - 2, 0)), name(NAME));
    assert_eq!(read(&input(ITEMS - 1, 0)), Answer::OverBudget);
    assert_eq!(read(&input(0, ITEMS - 2)), name(NAME));
    assert_eq!(read(&input(0, ITEMS - 1)), Answer::OverBudget);
}

prop_compose! {
    /// The extensions that are not `server_name`, on both sides of it.
    fn others()(all in vec((1_u16.., vec(any::<u8>(), 0..60)), 0..20)) -> Vec<Vec<u8>> {
        all.iter().map(|(kind, data)| extension(*kind, data)).collect()
    }
}

proptest! {
    #[test]
    fn inv_5_any_bytes_have_an_answer_however_they_are_cut(
        input in vec(any::<u8>(), 0..400),
        sizes in prop::option::of(vec(1_usize..300, 1..5)),
        cuts in vec(1_usize..50, 1..10),
        bytes in 0_usize..500,
    ) {
        // Half of them as a message in records, since random bytes rarely look like one.
        let input = sizes.map_or(input.clone(), |sizes| records(&client_hello(&input), &sizes));
        let whole = feed(&input, &[1], Budget::new(bytes, 4));
        let cut = feed(&input, &cuts, Budget::new(bytes, 4));
        prop_assert_eq!(&whole.0, &cut.0);
        // It never asks for more than the budget covers.
        prop_assert!(whole.0 != Answer::More || whole.1 <= bytes.max(4));
    }

    #[test]
    fn one_changed_byte_of_a_real_hello_has_an_answer(at in 0_usize..1583, to: u8, cuts in vec(1_usize..900, 1..5)) {
        let mut input = include_bytes!("../../tests/data/openssl").to_vec();
        input[at] = to;
        let cut = feed(&input, &cuts, Budget::new(BYTES, ITEMS)).0;
        prop_assert_eq!(read(&input), cut);
    }

    #[test]
    fn the_right_name_for_every_cut_and_no_answer_before_the_end(
        name in vec(any::<u8>(), 1..300),
        before in others(),
        after in others(),
        sizes in vec(1_usize..700, 1..6),
        cuts in vec(1_usize..900, 1..6),
        rest in vec(any::<u8>(), 0..50),
        half: prop::sample::Index,
    ) {
        let all = [before, vec![names(&[entry(0, &name)])], after].concat();
        let input = records(&hello(&all), &sizes);
        // Room for a record header around every byte.
        let budget = || Budget::new(input.len(), ITEMS);
        let mut reader = Reader::new(budget());
        for end in 0..input.len() {
            prop_assert_eq!(reader.read(&input[..end]), Answer::More);
        }
        prop_assert_eq!(Reader::new(budget()).read(&input[..half.index(input.len())]), Answer::More);
        // What follows the ClientHello changes nothing.
        let longer = [&input[..], &rest].concat();
        for input in [&input, &longer] {
            prop_assert_eq!(&feed(input, &cuts, budget()).0, &Answer::Name(name.clone()));
        }
    }
}
