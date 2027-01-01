use super::*;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

const SHORTEST: &str = "doctor --domain home.example --edge-ipv4 192.0.2.25 --resolver 192.0.2.53";

fn options(words: &str) -> Option<Options> {
    match parse(words.split(' ').map(Into::into)) {
        Ok(Command::Doctor(options)) => Some(options),
        _ => None,
    }
}

fn is_wrong(words: &str) -> bool {
    parse(words.split_whitespace().map(Into::into)).is_err()
}

#[test]
fn the_full_form() {
    let options = options(&format!(
        "{SHORTEST} --edge-ipv6 2001:db8::25 --dnsbl-zen zen.example \
         --dnsbl-barracuda barracuda.example --dnsbl-spamcop spamcop.example"
    ))
    .unwrap();
    assert_eq!(options.domain.as_str(), "home.example");
    assert_eq!(options.edge_ipv4, ip("192.0.2.25"));
    assert_eq!(options.edge_ipv6.unwrap(), ip("2001:db8::25"));
    assert_eq!(options.resolver, ip("192.0.2.53"));
    assert_eq!(options.dnsbl_zen.unwrap().as_str(), "zen.example");
    assert_eq!(
        options.dnsbl_barracuda.unwrap().as_str(),
        "barracuda.example"
    );
    assert_eq!(options.dnsbl_spamcop.unwrap().as_str(), "spamcop.example");
}

#[test]
fn the_shortest_form_and_another_order() {
    for words in [
        SHORTEST,
        "doctor --resolver 192.0.2.53 --edge-ipv4 192.0.2.25 --domain home.example",
    ] {
        let options = options(words).unwrap();
        assert_eq!(options.domain.as_str(), "home.example");
        assert_eq!(options.edge_ipv4, ip("192.0.2.25"));
        assert_eq!(options.resolver, ip("192.0.2.53"));
        assert!(options.edge_ipv6.is_none());
        assert!(options.dnsbl_zen.is_none());
        assert!(options.dnsbl_barracuda.is_none());
        assert!(options.dnsbl_spamcop.is_none());
    }
}

#[test]
fn a_wrong_command_line() {
    for words in [
        "",
        "help",
        "init now",
        "doctor",
        "doctor --edge-ipv4 192.0.2.25 --resolver 192.0.2.53",
        "doctor --domain home.example --resolver 192.0.2.53",
        "doctor --domain home.example --edge-ipv4 192.0.2.25",
        "doctor --domain home.example --edge-ipv4 192.0.2.25 --resolver",
        "doctor --domain home.example --edge-ipv4 2001:db8::25 --resolver 192.0.2.53",
        "doctor --domain home.example --edge-ipv4 192.0.2.25 --resolver dns.example",
    ] {
        assert!(is_wrong(words), "{words}");
    }
    for more in [
        "extra",
        "--verbose yes",
        "--edge-ipv6",
        "--edge-ipv6 192.0.2.25",
        "--domain other.example",
        "--edge-ipv4 192.0.2.25",
        "--resolver 192.0.2.53",
        "--edge-ipv6 2001:db8::25 --edge-ipv6 2001:db8::25",
        "--dnsbl-zen zen.example --dnsbl-zen zen.example",
        "--dnsbl-barracuda barracuda.example --dnsbl-barracuda barracuda.example",
        "--dnsbl-spamcop spamcop.example --dnsbl-spamcop spamcop.example",
        "--dnsbl-zen zen",
        "--dnsbl-barracuda barracuda",
        "--dnsbl-spamcop spamcop",
    ] {
        assert!(is_wrong(&format!("{SHORTEST} {more}")), "{more}");
    }
}

#[test]
fn an_argument_that_is_not_unicode() {
    let words = SHORTEST.split(' ').map(OsString::from);
    let more = ["--dnsbl-zen".into(), OsString::from_vec(vec![b'a', 0xff])];
    assert!(parse(words.chain(more)).is_err());
}

#[test]
fn init_is_a_command() {
    assert!(matches!(parse(["init".into()]), Ok(Command::Init)));
}

#[test]
fn an_address_that_cannot_be_the_edge() {
    let with_ipv4 = |address: &str| {
        options(&format!(
            "doctor --domain home.example --resolver 127.0.0.1 --edge-ipv4 {address}"
        ))
        .is_some()
    };
    let with_ipv6 = |address: &str| options(&format!("{SHORTEST} --edge-ipv6 {address}")).is_some();
    for good in ["192.0.2.1", "198.51.100.1", "203.0.113.1"] {
        assert!(with_ipv4(good), "{good}");
    }
    for bad in [
        "127.0.0.1",
        "127.1.2.3",
        "0.0.0.0",
        "224.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.0.1",
    ] {
        assert!(!with_ipv4(bad), "{bad}");
    }
    assert!(with_ipv6("2001:db8::1"));
    for bad in [
        "::1",
        "::",
        "ff02::1",
        "fd00::1",
        "fc00::1",
        "fe80::1",
        "::ffff:192.0.2.1",
        "::192.0.2.1",
    ] {
        assert!(!with_ipv6(bad), "{bad}");
    }
}

#[test]
fn a_name() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(longest.len(), 253);
    for good in ["a.b", "xn--bcher-kva.example", "0.1.example", &longest] {
        assert!(DomainName::parse(good).is_some(), "{good}");
    }
    for bad in [
        "",
        "example",
        "home.example.",
        ".home.example",
        "home..example",
        "home.example\r\nX: y",
        "home.example\n",
        "\u{1b}[2J.example",
        "my home.example",
        "home_1.example",
        "b\u{fc}cher.example",
        "-home.example",
        "home-.example",
        "home.-example",
        "192.0.2.25",
        "2001:db8::25",
        &format!("{label}a.example"),
        &format!("{longest}a"),
    ] {
        assert!(DomainName::parse(bad).is_none(), "{bad:?}");
    }
    assert_eq!(domain("Home.EXAMPLE").as_str(), "home.example");
}

#[test]
fn the_vault_form_takes_one_absolute_directory_and_nothing_else() {
    let words = |line: &str| parse(line.split(' ').map(Into::into));
    let Ok(Command::Vault(data, None)) = words("doctor --vault /vault") else {
        panic!("refused");
    };
    assert_eq!(data, std::path::Path::new("/vault"));
    for line in [
        "doctor --vault",
        "doctor --vault vault",
        "doctor --vault ",
        "doctor --vault /vault --vault /vault",
        "doctor --vault /vault --domain home.example",
        "doctor --vaul /vault",
        "init --data /data",
        "init --vault /vault",
        "doctor --data /data",
        "doctor --vault /vault --data /data",
    ] {
        assert!(is_wrong(line), "{line}");
    }
}

#[test]
fn the_vault_form_takes_the_web_options_all_together() {
    let words = |line: &str| parse(line.split(' ').map(Into::into));
    let all = "doctor --resolver 192.0.2.53 --web-name Mail.Example.ORG --vault /vault --ca-account \
               https://ca.example.net/acct/1 --edge-ipv4 192.0.2.10";
    for (line, ipv6) in [
        (all.to_owned(), None),
        (
            format!("{all} --edge-ipv6 2001:db8::10"),
            Some("2001:db8::10"),
        ),
    ] {
        let Ok(Command::Vault(data, Some(web))) = words(&line) else {
            panic!("refused: {line}");
        };
        assert_eq!(data, std::path::Path::new("/vault"));
        assert_eq!(web.name.as_str(), "mail.example.org");
        assert_eq!(web.ca_account, "https://ca.example.net/acct/1");
        assert_eq!(web.edge_ipv4, std::net::Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(web.edge_ipv6, ipv6.map(|a| a.parse().unwrap()));
        assert_eq!(web.resolver, ip("192.0.2.53"));
    }
    for left_out in [
        "--web-name",
        "--ca-account",
        "--edge-ipv4",
        "--resolver",
        "--vault",
    ] {
        let mut kept: Vec<&str> = all.split(' ').collect();
        let at = kept.iter().position(|word| *word == left_out).unwrap();
        kept.drain(at..at + 2);
        assert!(is_wrong(&kept.join(" ")), "without {left_out}");
    }
    for line in [
        "doctor --vault /vault --edge-ipv6 2001:db8::10",
        "doctor --vault /vault --resolver 192.0.2.53",
        &format!("{all} --web-name mail.example.org"),
        &format!("{all} --domain example.org"),
        &all.replace("Mail.Example.ORG", "mail"),
        &all.replace("192.0.2.10", "10.0.0.1"),
        &format!("{all} --edge-ipv6 fd00::1"),
        &all.replace("https://ca.example.net/acct/1", "no-colon"),
        &all.replace("https://ca.example.net/acct/1", "https://ca.example.net/;a"),
        &all.replace(
            "https://ca.example.net/acct/1",
            "https://ca.example.net/\u{1b}",
        ),
        &all.replace(
            "https://ca.example.net/acct/1",
            "https://ca.example.net/\u{e9}",
        ),
    ] {
        assert!(is_wrong(line), "{line:?}");
    }
}
