use super::{FakeDns, Reply, domain, ip, txt, wait};
use crate::facts::gather;
use crate::init::records::{Answers, Refused, ask, blank, round_one, run};
use crate::options::Options;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};

const ONE: &str = "example.org\n\nno\n192.0.2.10\n2001:db8::10\nno\n";
const TWO: &str = "example.org\nexample.net\n\nno\nno\n192.0.2.10\n2001:db8::10\nno\n";
const FIRST: &str = "\
example.org.         MX   10 mx1.example.org.\n\
mx1.example.org.     A    192.0.2.10\n\
mx1.example.org.     AAAA 2001:db8::10\n\
example.org.         TXT  \"v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all\"\n\
mx1.example.org.     TXT  \"v=spf1 a -all\"\n\
_dmarc.example.org.  TXT  \"v=DMARC1; p=none\"\n";
const SECOND: &str = "\
example.net.         MX   10 mx1.example.org.\n\
example.net.         TXT  \"v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all\"\n\
_dmarc.example.net.  TXT  \"v=DMARC1; p=none\"\n";
const NOTES: &str = "\n\
Set the reverse name of 192.0.2.10 and 2001:db8::10 to mx1.example.org at the provider of the edge.\n\
Remove every other MX record of these domains.\n\
Use a time to live of 300 seconds until the domain is active, then 3600.\n\
The DKIM and CAA records come in a second round.\n";

fn answers(input: &str) -> Answers {
    ask(&mut input.as_bytes(), &mut Vec::new()).unwrap()
}

#[test]
fn the_one_and_two_domain_reports_are_exact() {
    assert_eq!(round_one(&answers(ONE)), format!("{FIRST}{NOTES}"));
    assert_eq!(round_one(&answers(TWO)), format!("{FIRST}{SECOND}{NOTES}"));
}

#[test]
fn the_printed_records_allow_both_edges_in_both_domains_and_find_dmarc() {
    let rendered = round_one(&answers(TWO));
    let dns = rendered.lines().take_while(|line| !line.is_empty()).fold(
        FakeDns::default(),
        |dns, line| {
            let (owner, record) = line.split_once(' ').unwrap();
            let (kind, value) = record.trim_start().split_once(' ').unwrap();
            let value = value.trim_start();
            let reply = match (kind, value) {
                ("TXT", value) => txt(value.strip_prefix('"').unwrap().strip_suffix('"').unwrap()),
                ("MX", "10 mx1.example.org.") => Reply::Mx(vec!["mx1.example.org."]),
                ("A", "192.0.2.10") => Reply::A(vec!["192.0.2.10"]),
                ("AAAA", "2001:db8::10") => Reply::Aaaa(vec!["2001:db8::10"]),
                _ => panic!("unexpected record: {line}"),
            };
            dns.with(&format!("{kind} {owner}"), reply)
        },
    );
    for name in ["example.org", "example.net"] {
        let mut options = Options {
            domain: domain(name),
            edge_ipv4: "192.0.2.10".parse().unwrap(),
            edge_ipv6: Some("2001:db8::10".parse().unwrap()),
            resolver: ip("192.0.2.53"),
            dnsbl_zen: None,
            dnsbl_barracuda: None,
            dnsbl_spamcop: None,
        };
        let facts = wait(gather(&options, &dns, &dns)).unwrap();
        assert_eq!(facts.spf, Ok(true));
        assert_eq!(facts.dmarc, Ok(true));
        options.edge_ipv4 = "192.0.2.11".parse().unwrap();
        assert_eq!(wait(gather(&options, &dns, &dns)).unwrap().spf, Ok(false));
    }
}

#[test]
fn web_addresses_follow_the_first_domain_and_use_the_same_columns() {
    let input = TWO.strip_suffix("no\n").unwrap();
    let proposed = round_one(&answers(&format!("{input}yes\n\n")));
    assert_eq!(
        proposed,
        format!(
            "{FIRST}mail.example.org.    A    192.0.2.10\nmail.example.org.    AAAA 2001:db8::10\n{SECOND}{NOTES}"
        )
    );
    let named = round_one(&answers(&format!("{input}yes\nwebsite.example.org\n")));
    assert!(named.contains(concat!(
        "_dmarc.example.org.   TXT  \"v=DMARC1; p=none\"\n",
        "website.example.org.  A    192.0.2.10\n",
        "website.example.org.  AAAA 2001:db8::10\n",
        "example.net.          MX   10 mx1.example.org.\n",
    )));
}

#[test]
fn no_ipv6_or_domain_spf_when_the_answers_exclude_them() {
    let input = "example.org\nexample.net\n\nyes\nyes\n192.0.2.10\n\nyes\n\n";
    assert_eq!(
        round_one(&answers(input)),
        "\
example.org.         MX   10 mx1.example.org.\n\
mx1.example.org.     A    192.0.2.10\n\
mx1.example.org.     TXT  \"v=spf1 a -all\"\n\
_dmarc.example.org.  TXT  \"v=DMARC1; p=none\"\n\
mail.example.org.    A    192.0.2.10\n\
example.net.         MX   10 mx1.example.org.\n\
_dmarc.example.net.  TXT  \"v=DMARC1; p=none\"\n\n\
Set the reverse name of 192.0.2.10 to mx1.example.org at the provider of the edge.\n\
Remove every other MX record of these domains.\n\
Use a time to live of 300 seconds until the domain is active, then 3600.\n\
example.org sends mail from elsewhere too: add ip4:192.0.2.10 to its SPF record. A second SPF record is a permerror.\n\
example.net sends mail from elsewhere too: add ip4:192.0.2.10 to its SPF record. A second SPF record is a permerror.\n\
The DKIM and CAA records come in a second round.\n"
    );
}

#[test]
fn the_web_name_must_not_be_reserved_for_this_install() {
    let input = TWO.strip_suffix("no\n").unwrap();
    for reserved in [
        "mx1.example.org",
        "MAIL-API.example.org",
        "mail-api.example.net",
    ] {
        let wrong = format!("{input}yes\n{}", format!("{reserved}\n").repeat(3));
        assert!(matches!(
            ask(&mut wrong.as_bytes(), &mut Vec::new()),
            Err(Refused::Wrong)
        ));
    }
    for available in ["mx1.example.net", "mail-api.external.example"] {
        let input = format!("{input}yes\n{available}\n");
        assert_eq!(answers(&input).web_name.unwrap().as_str(), available);
    }
}

#[test]
fn a_chosen_mail_api_domain_gets_only_ordinary_mail_records() {
    let input = "example.org\nmail-api.example.org\n\nno\nno\n192.0.2.10\n\nno\n";
    let rendered = round_one(&answers(input));
    let (zone, notes) = rendered.split_once("\n\n").unwrap();
    let chosen_records = zone
        .lines()
        .filter(|line| line.starts_with("mail-api.example.org."))
        .collect::<Vec<_>>();
    assert_eq!(
        chosen_records,
        [
            "mail-api.example.org.         MX   10 mx1.example.org.",
            "mail-api.example.org.         TXT  \"v=spf1 ip4:192.0.2.10 -all\"",
        ]
    );
    assert!(zone.contains("_dmarc.mail-api.example.org.  TXT  \"v=DMARC1; p=none\""));
    assert!(!notes.contains("mail-api"));
}

#[test]
fn questions_use_the_list_order_and_retry_only_the_wrong_answer() {
    let mut out = Vec::new();
    let input = "\nExample.ORG\nexample.org\nexample.net\n\nmaybe\nno\nyes\n192.0.2.10\n\nyes\n\n";
    let result = ask(&mut input.as_bytes(), &mut out).unwrap();
    assert_eq!(
        out,
        b"Mail domains, one a line; an empty line ends the list:\n\
          Mail domains, one a line; an empty line ends the list:\n\
          Mail domains, one a line; an empty line ends the list:\n\
          Does anything else send mail with example.org, a newsletter or a shop for example? (yes/no):\n\
          Does anything else send mail with example.org, a newsletter or a shop for example? (yes/no):\n\
          Does anything else send mail with example.net, a newsletter or a shop for example? (yes/no):\n\
          The edge's public IPv4 address:\n\
          The edge's public IPv6 address (empty if it has none):\n\
          Is the web page to be on? (yes/no):\n\
          The web name (empty for mail.<first domain>):\n"
    );
    assert_eq!(result.domains.len(), 2);
    assert_eq!(result.domains[0].name.as_str(), "example.org");
    assert_eq!(result.domains[1].name.as_str(), "example.net");
    assert!(result.domains[1].sends_elsewhere);
    assert_eq!(result.web_name.unwrap().as_str(), "mail.example.org");
}

#[test]
fn a_later_mail_domain_cannot_share_the_mx_name() {
    let input =
        "example.org\nMX1.example.org\nexample.net\n\nno\nno\n192.0.2.10\n2001:db8::10\nno\n";
    let mut out = Vec::new();
    let parsed = ask(&mut input.as_bytes(), &mut out).unwrap();
    assert_eq!(parsed.domains[1].name.as_str(), "example.net");
    assert_eq!(round_one(&parsed), format!("{FIRST}{SECOND}{NOTES}"));
    assert!(
        !String::from_utf8(out)
            .unwrap()
            .contains("with mx1.example.org")
    );
}

#[test]
fn eof_at_each_question_refuses_the_round_and_extra_answers_wait_unread() {
    let all = "example.org\n\nno\n192.0.2.10\n2001:db8::10\nyes\n\n";
    for size in std::iter::once(0).chain(all.match_indices('\n').map(|(at, _)| at + 1)) {
        if size != all.len() {
            assert!(matches!(
                ask(&mut &all.as_bytes()[..size], &mut Vec::new()),
                Err(Refused::Ended)
            ));
        }
    }
    let incomplete = "example.org\n\nno\n192.0.2.10\n\nyes\nmail.exa";
    assert!(matches!(
        ask(&mut incomplete.as_bytes(), &mut Vec::new()),
        Err(Refused::Ended)
    ));
    let tail = "extra\n";
    let input = format!("{all}{tail}");
    let mut input = input.as_bytes();
    assert!(ask(&mut input, &mut Vec::new()).is_ok());
    assert_eq!(input, tail.as_bytes());
}

#[test]
fn the_twentieth_domain_ends_the_list_without_reading_another_domain() {
    use std::fmt::Write as _;
    let mut input = String::new();
    for index in 1..=20 {
        writeln!(input, "domain{index}.example").unwrap();
    }
    input.push_str(&"no\n".repeat(20));
    input.push_str("192.0.2.10\n\nno\ndomain21.example\n");
    let mut input = input.as_bytes();
    let result = ask(&mut input, &mut Vec::new()).unwrap();
    assert_eq!(result.domains.len(), 20);
    assert_eq!(result.domains[19].name.as_str(), "domain20.example");
    assert_eq!(input, b"domain21.example\n");
}

#[test]
fn malformed_input_cannot_get_into_the_questions_or_the_record_plan() {
    for bad in [
        b"home".as_slice(),
        b"home.example\r",
        b"ho\x1bme.example",
        b"home .example",
        b"\xff.example",
    ] {
        let input = [bad, b"\n"].concat().repeat(3);
        let mut out = Vec::new();
        assert!(matches!(
            ask(&mut input.as_slice(), &mut out),
            Err(Refused::Wrong)
        ));
        assert_eq!(
            out,
            b"Mail domains, one a line; an empty line ends the list:\n".repeat(3)
        );
    }
    for address in ["10.0.0.1", "127.0.0.1"] {
        let input = format!("example.org\n\nno\n{}", format!("{address}\n").repeat(3));
        assert!(matches!(
            ask(&mut input.as_bytes(), &mut Vec::new()),
            Err(Refused::Wrong)
        ));
    }
    for address in ["::1", "fd00::1", "::ffff:192.0.2.10"] {
        let input = format!(
            "example.org\n\nno\n192.0.2.10\n{}",
            format!("{address}\n").repeat(3)
        );
        assert!(matches!(
            ask(&mut input.as_bytes(), &mut Vec::new()),
            Err(Refused::Wrong)
        ));
    }
}

#[test]
fn a_generated_owner_must_fit_even_if_the_mail_domain_fits() {
    let prefix = ["a".repeat(63), "b".repeat(63), "c".repeat(63)].join(".");
    let good = format!("{prefix}.{}.example", "d".repeat(54 - ".example".len()));
    let bad = format!("{prefix}.{}.example", "d".repeat(55 - ".example".len()));
    assert_eq!(good.len(), 246);
    assert_eq!(bad.len(), 247);
    assert!(crate::options::DomainName::parse(&bad).is_some());
    let input = format!("{bad}\n{good}\n\nno\n192.0.2.10\n\nno\n");
    let parsed = answers(&input);
    assert_eq!(parsed.domains[0].name.as_str(), good);
    let rendered = round_one(&parsed);
    assert!(rendered.contains(&format!("_dmarc.{good}.")));
    assert!(!rendered.contains(&bad));
}

#[test]
fn the_reader_consumes_at_most_1025_bytes_of_an_overlong_line() {
    for size in [1025, 8192] {
        let bytes = vec![b'x'; size];
        let mut input = bytes.as_slice();
        assert!(matches!(
            ask(&mut input, &mut Vec::new()),
            Err(Refused::TooLong)
        ));
        assert_eq!(input.len(), size - 1025);
    }
    let mut input = vec![b'x'; 1023];
    input.push(b'\n');
    input.extend_from_slice(ONE.as_bytes());
    assert!(ask(&mut input.as_slice(), &mut Vec::new()).is_ok());
}

#[test]
fn blank_checks_only_the_named_paths_and_refuses_an_unreadable_tree() {
    let root = std::env::temp_dir().join(format!("inkfoldmail-t44e2a-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let etc = root.join("etc");
    let lib = root.join("lib");
    assert!(blank(&etc, &lib));
    fs::create_dir(&etc).unwrap();
    fs::create_dir(&lib).unwrap();
    for item in ["config", "owner-key", "install-id"] {
        let file = etc.join(item);
        fs::write(&file, b"").unwrap();
        assert!(!blank(&etc, &lib), "{item}");
        let mut input = ONE.as_bytes();
        let mut out = Vec::new();
        assert!(matches!(
            run(&etc, &lib, &mut input, &mut out),
            Err(Refused::NotBlank)
        ));
        assert_eq!(input, ONE.as_bytes());
        assert_eq!(out, b"");
        fs::remove_file(file).unwrap();
    }
    let program = lib.join("vault");
    fs::create_dir(&program).unwrap();
    fs::write(lib.join("unrelated"), b"").unwrap();
    assert!(blank(&etc, &lib));
    let mark = program.join("config-mark");
    fs::write(&mark, b"").unwrap();
    assert!(!blank(&etc, &lib));
    fs::remove_file(&mark).unwrap();
    symlink(program.join("missing"), &mark).unwrap();
    assert!(!blank(&etc, &lib));
    fs::remove_file(&mark).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&program).is_err() {
        assert!(!blank(&etc, &lib));
    }
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!blank(&etc, &lib.join("unrelated")));
    assert!(!blank(&lib.join("unrelated"), &lib));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn round_one_returns_zero_only_after_write_and_flush() {
    struct FailsAfterQuestions {
        fail_on_flush: bool,
        flushes: usize,
    }

    impl Write for FailsAfterQuestions {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.flushes == 5 && !self.fail_on_flush {
                Err(io::Error::other("output failed"))
            } else {
                Ok(bytes.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.flushes == 6 && self.fail_on_flush {
                Err(io::Error::other("output failed"))
            } else {
                Ok(())
            }
        }
    }

    let root = std::env::temp_dir().join(format!("inkfoldmail-t44e2a-io-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let etc = root.join("etc");
    let lib = root.join("lib");
    for fail_on_flush in [false, true] {
        let mut out = FailsAfterQuestions {
            fail_on_flush,
            flushes: 0,
        };
        let result = run(&etc, &lib, &mut ONE.as_bytes(), &mut out);
        assert!(matches!(result, Err(Refused::Io(error)) if error.to_string() == "output failed"));
    }
    let mut out = Vec::new();
    assert_eq!(run(&etc, &lib, &mut ONE.as_bytes(), &mut out).unwrap(), 0);
    assert!(out.ends_with(format!("{FIRST}{NOTES}").as_bytes()));
    assert!(fs::read_dir(&root).unwrap().next().is_none());
    fs::remove_dir(root).unwrap();
}

#[test]
fn refusal_messages_are_the_terminal_contract() {
    for (refused, message) in [
        (
            Refused::NotBlank,
            "inkfoldmail: this host is not blank; init runs only on a blank host",
        ),
        (
            Refused::Ended,
            "inkfoldmail: the input ended before the questions did; nothing was written",
        ),
        (
            Refused::Wrong,
            "inkfoldmail: three wrong answers; nothing was written",
        ),
        (
            Refused::TooLong,
            "inkfoldmail: a line is too long; nothing was written",
        ),
        (
            Refused::Io(io::Error::other("output failed")),
            "output failed",
        ),
    ] {
        assert_eq!(refused.to_string(), message);
    }
}
