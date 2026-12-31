//! Each through `load`, over a signed file.

use core::fmt::Write as _;

use inkfold_signed::directory::is_new_domain;
use proptest::prelude::*;

use super::*;
use crate::testing::{digits, head, owner_key, signed};
use crate::{Error, Verified, load};

const INSTALL: [u8; 16] = [0xa5; 16];

/// The public half of the key with this seed.
fn public(seed: u8) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    digits(&key.verifying_key().to_bytes())
}

/// Every field of the list but the two lists of tables, which stand behind it.
fn whole() -> String {
    let directory_key = public(1);
    let head = head(9, INSTALL);
    format!(
        r#"{head}accounts = 25
access = "tailnet"
[edge]
host_name = "mx.example.org"
smtp_listen = "0.0.0.0:25"
resolver = "127.0.0.1:53"
spool_bytes = 1000000
postmaster = "anna@example.org"
[vault]
directory_key = "{directory_key}"
[link]
vault = "10.0.0.1:7443"
vault_certificate = "30aa"
edge_certificates = ["30bb", "30cc"]
[client]
listen = "10.0.0.1:8443"
api_name = "mail-api.example.org"
web_name = "mail.example.org"
web_listen = "[fd00::1]:8444"
[public]
gate_listen = "[::]:443"
pages_listen = "127.0.0.1:8080"
"#
    )
}

fn load_text(toml: &str) -> Result<Verified, Error> {
    let first = [&1_u64.to_be_bytes()[..], &[0; 32]].concat();
    load(&signed(toml), &owner_key(), &INSTALL, &first)
}

/// Whether the values of a text that `load` takes are in their ranges, or why `load` refuses it.
fn judged(toml: &str) -> Result<(), Error> {
    load_text(toml)?.fields().map(|_| ())
}

/// The whole list with `line`, `<field> = <value>`, in the place of the line of that field.
fn with(line: &str) -> String {
    let (field, _) = line.split_once(" = ").unwrap();
    let start = format!("\n{field} = ");
    let toml = whole();
    assert_eq!(toml.matches(&start).count(), 1, "{field}");
    let (before, rest) = toml.split_once(&start).unwrap();
    let (_, after) = rest.split_once('\n').unwrap();
    format!("{before}\n{line}\n{after}")
}

fn dkim(domains: &[&str]) -> String {
    domains.iter().fold(String::new(), |list, domain| {
        list + &format!(
            "[[dkim]]\ndomain = \"{domain}\"\ned25519_selector = \"e1\"\nrsa_selector = \"r1\"\n"
        )
    })
}

/// Entries of a pair of an epoch and a key, as they stand in the file.
fn seal_keys(entries: &[(&str, &str)]) -> String {
    entries.iter().fold(String::new(), |list, (epoch, key)| {
        list + &format!("[[edge.seal_keys]]\nepoch = {epoch}\nkey = \"{key}\"\n")
    })
}

#[test]
fn every_field_comes_out_as_it_stands_in_the_file() {
    let toml =
        whole() + &dkim(&["example.org"]) + &seal_keys(&[("3", &public(2)), ("7", &public(3))]);
    let verified = load_text(&toml).ok().unwrap();
    let address = |text: &str| text.parse::<SocketAddr>().unwrap();

    assert_eq!(verified.accounts(), Ok(25));
    assert_eq!(verified.access(), Ok(Access::Tailnet));

    let edge = verified.edge().ok().unwrap();
    assert_eq!(edge.host_name.as_str(), "mx.example.org");
    assert_eq!(edge.smtp_listen, address("0.0.0.0:25"));
    assert_eq!(edge.resolver, address("127.0.0.1:53"));
    assert_eq!(edge.spool_bytes, 1_000_000);
    assert_eq!(edge.postmaster, "anna@example.org");
    let (epoch, key) = edge.seal_keys.current().unwrap();
    assert_eq!((epoch.get(), hex(&public(3)).unwrap()), (7, key.to_vec()));

    let vault = verified.vault().ok().unwrap();
    assert_eq!(vault.directory_key[..], hex(&public(1)).unwrap());

    let [dkim] = verified.dkim().ok().unwrap() else {
        panic!("one entry");
    };
    assert_eq!(dkim.domain.as_str(), "example.org");
    assert_eq!((&*dkim.ed25519_selector, &*dkim.rsa_selector), ("e1", "r1"));

    let link = verified.link().ok().unwrap();
    assert_eq!(link.vault, address("10.0.0.1:7443"));
    assert_eq!(link.vault_certificate, [0x30, 0xaa]);
    assert_eq!(link.edge_certificates, [[0x30, 0xbb], [0x30, 0xcc]]);

    let client = verified.client().ok().unwrap();
    assert_eq!(client.listen, address("10.0.0.1:8443"));
    assert_eq!(client.api_name.as_str(), "mail-api.example.org");
    let (name, listen) = client.web.as_ref().unwrap();
    assert_eq!(
        (name.as_str(), *listen),
        ("mail.example.org", address("[fd00::1]:8444"))
    );

    let public = verified.public().ok().unwrap();
    assert_eq!(public.gate_listen, address("[::]:443"));
    assert_eq!(public.pages_listen, address("127.0.0.1:8080"));
}

#[test]
fn an_absent_table_or_field_is_a_wrong_value_for_the_program_that_asks() {
    let empty = load_text(&head(9, INSTALL)).ok().unwrap();
    assert!(empty.fields().is_ok());
    assert_eq!(empty.accounts(), Err(Error::Value));
    assert_eq!(empty.access(), Err(Error::Value));
    assert_eq!(empty.edge().err(), Some(Error::Value));
    assert_eq!(empty.vault().err(), Some(Error::Value));
    assert_eq!(empty.dkim().err(), Some(Error::Value));
    assert_eq!(empty.link().err(), Some(Error::Value));
    assert_eq!(empty.client().err(), Some(Error::Value));
    assert_eq!(empty.public().err(), Some(Error::Value));
    assert!(empty.pins().is_ok_and(<[Pin]>::is_empty));
}

#[test]
fn a_bad_value_is_told_to_every_program_that_asks() {
    let bad = load_text(&with("accounts = 0")).ok().unwrap();
    assert_eq!(bad.accounts(), Err(Error::Value));
    assert_eq!(bad.access(), Err(Error::Value));
    assert_eq!(bad.edge().err(), Some(Error::Value));
    assert_eq!(bad.vault().err(), Some(Error::Value));
    assert_eq!(bad.dkim().err(), Some(Error::Value));
    assert_eq!(bad.link().err(), Some(Error::Value));
    assert_eq!(bad.client().err(), Some(Error::Value));
    assert_eq!(bad.public().err(), Some(Error::Value));
    assert_eq!(bad.pins().err(), Some(Error::Value));
}

#[test]
fn what_may_be_left_out() {
    let toml = whole();
    let without = |lines: &[&str]| -> String {
        let kept = toml.lines().filter(|line| {
            let mut starts = lines.iter();
            !starts.any(|field| line.starts_with(&format!("{field} = ")))
        });
        kept.fold(String::new(), |text, line| text + line + "\n")
    };
    let default = load_text(&without(&["spool_bytes"])).ok().unwrap();
    assert_eq!(default.edge().ok().unwrap().spool_bytes, 8_000_000_000);
    let no_page = load_text(&without(&["web_name", "web_listen"]))
        .ok()
        .unwrap();
    assert!(no_page.client().ok().unwrap().web.is_none());
    assert_eq!(judged(&without(&["accounts", "access"])), Ok(()));
    // One without the other.
    assert_eq!(judged(&without(&["web_name"])), Err(Error::Value));
    assert_eq!(judged(&without(&["web_listen"])), Err(Error::Value));
    for field in [
        "host_name",
        "smtp_listen",
        "resolver",
        "postmaster",
        "directory_key",
        "vault",
        "vault_certificate",
        "edge_certificates",
        "listen",
        "api_name",
        "gate_listen",
        "pages_listen",
    ] {
        assert_eq!(judged(&without(&[field])), Err(Error::Shape), "{field}");
    }
}

#[test]
fn each_field_at_its_ends_and_beyond() {
    let label = "a".repeat(63);
    // 253 bytes, and 254.
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    let too_long = format!("{label}.{label}.{label}.{}", "a".repeat(62));
    // 254 bytes, and 255.
    let long_address = |local: usize| format!("{}@{}", "a".repeat(local), &longest[64..]);
    assert_eq!((longest.len(), long_address(64).len()), (253, 254));

    let good = [
        "accounts = 1".into(),
        "accounts = 250".into(),
        "access = \"public\"".into(),
        "spool_bytes = 1".into(),
        "spool_bytes = 9223372036854775807".into(),
        quoted("host_name", &longest),
        quoted("host_name", "1.2.3.example"),
        quoted("postmaster", &long_address(64)),
        quoted("postmaster", ".!#$%&'*-/=?^_`{|}~09az@example.org"),
        quoted("api_name", "mail-api.a.b"),
        quoted("edge_certificates", "").replace("\"\"", "[\"30\"]"),
    ];
    let mut bad: Vec<String> = vec![
        "accounts = 0".into(),
        "accounts = 251".into(),
        "accounts = 257".into(),
        "accounts = -1".into(),
        "access = \"Public\"".into(),
        "access = \"\"".into(),
        "spool_bytes = 0".into(),
        "spool_bytes = -1".into(),
        "edge_certificates = []".into(),
        "edge_certificates = [\"30\", \"31\", \"32\"]".into(),
        "edge_certificates = [\"30\", \"\"]".into(),
        // The name of the page: not the one of the vault.
        quoted("web_name", "mail-api.example.org"),
        quoted("api_name", "mail-api.org"),
        quoted("api_name", "mail.example.org"),
        quoted("api_name", "mail-api..example.org"),
        quoted("postmaster", &long_address(65)),
    ];
    for name in [
        &*too_long,
        &format!("a{label}.example"),
        "",
        "localhost",
        "Mx.example.org",
        "mx.example.org.",
        ".example.org",
        "mx..example",
        "-mx.example.org",
        "mx-.example.org",
        "m_x.example.org",
        "mx example.org",
        "müx.example.org",
        "127.0.0.1",
        // Some readers of addresses take these for one too.
        "256.0.0.1",
        "1.2.3.4.5",
        "127.1",
        "0x7f.1",
        "mx.example.123",
    ] {
        bad.extend(["host_name", "web_name"].map(|field| quoted(field, name)));
        bad.push(quoted("postmaster", &format!("anna@{name}")));
    }
    for address in [
        "anna",
        "@example.org",
        "Anna@example.org",
        "a+b@example.org",
        "a@b@example.org",
        "a b@example.org",
    ] {
        bad.push(quoted("postmaster", address));
    }
    for digits in ["", "3", "3G", "3A", "+3", " 3", "30a"] {
        bad.push(quoted("vault_certificate", digits));
    }
    for key in wrong_keys() {
        bad.push(quoted("directory_key", &key));
    }
    judge(&good, &bad);
}

/// Port 0 is no port. "Every address of this host" is one to listen on. To connect to, an address must be that of one host.
#[test]
fn each_address_and_port_at_its_ends_and_beyond() {
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for field in [
        "smtp_listen",
        "gate_listen",
        "resolver",
        "vault",
        "listen",
        "web_listen",
        "pages_listen",
    ] {
        good.extend(["10.0.0.1:1", "[::1]:65535"].map(|value| quoted(field, value)));
        for value in [
            "10.0.0.1:0",
            "10.0.0.1:65536",
            "10.0.0.1",
            "::1:25",
            "mx.example.org:25",
            "256.0.0.1:25",
            " 10.0.0.1:25",
            "",
        ] {
            bad.push(quoted(field, value));
        }
        let any = ["0.0.0.0:25", "[::]:25"].map(|value| quoted(field, value));
        let only_listened_on = ["smtp_listen", "gate_listen"].contains(&field);
        if only_listened_on {
            &mut good
        } else {
            &mut bad
        }
        .extend(any);
        if !only_listened_on {
            for value in [
                "[::ffff:0.0.0.0]:25",
                "255.255.255.255:25",
                "[::ffff:255.255.255.255]:25",
                "224.0.0.0:25",
                "239.255.255.255:25",
                "[::ffff:224.0.0.1]:25",
                "[ff00::]:25",
                "[ff02::1]:25",
            ] {
                bad.push(quoted(field, value));
            }
            for value in ["223.255.255.255:25", "[::ffff:10.0.0.1]:25", "[fe00::1]:25"] {
                good.push(quoted(field, value));
            }
        }
    }
    judge(&good, &bad);
}

fn quoted(field: &str, value: &str) -> String {
    format!("{field} = \"{value}\"")
}

fn judge(good: &[String], bad: &[String]) {
    for line in good {
        assert_eq!(judged(&with(line)), Ok(()), "{line}");
    }
    for line in bad {
        assert_eq!(judged(&with(line)), Err(Error::Value), "{line}");
    }
}

/// 63 digits, 65, 62, 66, upper case, no digit, and a key of small order.
fn wrong_keys() -> [String; 8] {
    let key = public(1);
    let upper = key.to_uppercase();
    assert_ne!(key, upper);
    [
        key[1..].into(),
        format!("{key}0"),
        key[2..].into(),
        format!("{key}00"),
        upper,
        format!("g{}", &key[1..]),
        format!("01{}", "00".repeat(31)),
        String::new(),
    ]
}

#[test]
fn a_value_of_another_type_or_an_unknown_field_is_the_wrong_shape() {
    for line in [
        "accounts = \"25\"",
        "accounts = 25.0",
        "access = 1",
        "smtp_listen = 25",
        "spool_bytes = \"8 GB\"",
        "spool_bytes = 9223372036854775808",
        "edge_certificates = \"30\"",
        "edge_certificates = [1]",
        "edge_certificates = [[\"30\"]]",
        // An array under any other name.
        "vault_certificate = [\"30\"]",
        "directory_key = []",
    ] {
        assert_eq!(judged(&with(line)), Err(Error::Shape), "{line}");
    }
    let toml = whole();
    for table in ["edge", "vault", "link", "client", "public"] {
        let more = toml.replace(&format!("[{table}]\n"), &format!("[{table}]\nmore = 1\n"));
        assert_eq!(judged(&more), Err(Error::Shape), "{table}");
        let list = toml.replace(&format!("[{table}]\n"), &format!("[[{table}]]\n"));
        assert_eq!(judged(&list), Err(Error::Shape), "{table}");
    }
    let head = head(9, INSTALL);
    let entry = "{domain = \"example.org\", ed25519_selector = \"e\", rsa_selector = \"r\"}";
    assert_eq!(
        judged(&format!("{head}dkim = [{entry}]")),
        Err(Error::Shape)
    );
    for (list, more) in [
        (dkim(&["example.org"]), "more = 1\n"),
        (seal_keys(&[("1", &public(2))]), "more = 1\n"),
        ("[[dkim]]\n".into(), ""),
        ("[[edge.seal_keys]]\n".into(), "epoch = 1\n"),
    ] {
        assert_eq!(
            judged(&(whole() + &list + more)),
            Err(Error::Shape),
            "{list}{more}"
        );
    }
}

#[test]
fn the_list_of_dkim_entries() {
    let names: Vec<String> = (0..21).map(|n| format!("d{n}.example")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let taken = |names: &[&str]| judged(&(whole() + &dkim(names)));
    assert_eq!(taken(&names[..1]), Ok(()));
    assert_eq!(taken(&names[..20]), Ok(()));
    assert_eq!(taken(&names), Err(Error::Value));
    assert_eq!(
        taken(&["a.example", "b.example", "a.example"]),
        Err(Error::Value)
    );
    assert_eq!(taken(&["example"]), Err(Error::Value));

    let longest = "a".repeat(63);
    let one = whole() + &dkim(&["example.org"]);
    assert_eq!(
        judged(&one.replace("\"e1\"", &format!("\"{longest}\""))),
        Ok(())
    );
    let too_long = format!("a{longest}");
    for selector in ["", "E1", "e.1", "-e", "e-", "e_1", &too_long, "é"] {
        for old in ["\"e1\"", "\"r1\""] {
            let toml = one.replace(old, &format!("\"{selector}\""));
            assert_eq!(judged(&toml), Err(Error::Value), "{old} {selector}");
        }
    }
    assert_eq!(judged(&one.replace("\"r1\"", "\"e1\"")), Err(Error::Value));
}

#[test]
fn the_list_of_seal_keys() {
    let keys: Vec<String> = (10..43).map(public).collect();
    let epochs: Vec<String> = (1..34).map(|epoch: u32| epoch.to_string()).collect();
    let pairs = epochs.iter().zip(&keys);
    let entries: Vec<(&str, &str)> = pairs.map(|(e, k)| (e.as_str(), k.as_str())).collect();
    let taken = |entries: &[(&str, &str)]| judged(&(whole() + &seal_keys(entries)));

    let none = load_text(&whole()).ok().unwrap();
    assert!(none.edge().ok().unwrap().seal_keys.current().is_none());
    assert_eq!(taken(&entries[..1]), Ok(()));
    assert_eq!(taken(&entries[..32]), Ok(()));
    assert_eq!(taken(&entries), Err(Error::Value));

    let (a, b) = (&*keys[0], &*keys[1]);
    assert_eq!(taken(&[("4294967295", a)]), Ok(()));
    assert_eq!(taken(&[("1", a), ("4294967295", b)]), Ok(()));
    for wrong in [
        &[("0", a)][..],
        &[("-1", a)],
        &[("4294967296", a)],
        // The epoch 1, if the higher bits were cut off.
        &[("4294967297", a)],
        &[("2", a), ("1", b)],
        &[("2", a), ("2", b)],
        // One key under two epochs (SCR-089, by the list's type).
        &[("1", a), ("2", a)],
    ] {
        assert_eq!(taken(wrong), Err(Error::Value), "{wrong:?}");
    }
    for key in wrong_keys() {
        assert_eq!(taken(&[("1", &key)]), Err(Error::Value), "{key}");
    }
}

/// SCR-003, part a, decision 6: 434 items at its largest, with 20 `dkim` entries (330 of SCR-033, decision 1, with 7).
/// 1,614 more fit, and with 1,615 or more the file is refused.
#[test]
fn inv_5_the_largest_working_list_is_330_items() {
    let names: Vec<String> = (0..20).map(|n| format!("d{n}.example")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let keys: Vec<String> = (10..42).map(public).collect();
    let largest = keys
        .iter()
        .zip(1..)
        .fold(whole() + &dkim(&names), |list, (key, epoch)| {
            list + &seal_keys(&[(&i32::to_string(&epoch), key)])
        });
    assert_eq!(judged(&largest), Ok(()));
    // One header of two items, and pairs of a key and a value. Not in the schema, so the budget is all that differs.
    let mut full = largest + "[more]\n";
    for number in 0..805 {
        writeln!(full, "k{number} = 0").unwrap();
    }
    // A key of two parts in the place of the last pair is one item more: 2,049.
    assert_eq!(judged(&(full.clone() + "a.b = 0\n")), Err(Error::Budget));
    writeln!(full, "k805 = 0").unwrap();
    assert_eq!(judged(&full), Err(Error::Shape));
    assert_eq!(judged(&(full + "[x]\n")), Err(Error::Budget));
}

/// Entries of a pair of an account and a key, as they stand in the file.
fn pins(entries: &[(&str, &str)]) -> String {
    entries.iter().fold(String::new(), |list, (account, aik)| {
        list + &format!("[[pins]]\naccount = \"{account}\"\naik = \"{aik}\"\n")
    })
}

/// `count` entries with accounts and keys that all differ. The first account is all zeros.
fn many_pins(count: u8) -> String {
    (0..count).fold(String::new(), |list, n| {
        list + &pins(&[(&format!("{n:032x}"), &public(n))])
    })
}

/// The largest working list without the pins: 20 `dkim` entries, 32 seal keys and 2 certificates.
fn largest() -> String {
    let names: Vec<String> = (0..20).map(|n| format!("d{n}.example")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    (1..=32_u8).fold(whole() + &dkim(&names), |list, epoch| {
        list + &seal_keys(&[(&epoch.to_string(), &public(epoch + 9))])
    })
}

/// SCR-004, part b, K1, with 20 `dkim` entries (SCR-003, part a, decision 6): 1,934 items, so 114 more fit and 115 do not.
#[test]
fn inv_5_the_largest_working_list_with_250_pins_is_1830_items() {
    let full = largest() + &many_pins(250);
    assert_eq!(judged(&full), Ok(()));
    // As above: a header of two items, and pairs. Not in the schema, so the budget is all that differs.
    let filler = |pairs| {
        (0..pairs).fold(full.clone() + "[more]\n", |text, n| {
            text + &format!("k{n} = 0\n")
        })
    };
    assert_eq!(judged(&filler(56)), Err(Error::Shape));
    // A key of two parts in the place of a pair is one item more.
    assert_eq!(judged(&(filler(55) + "a.b = 0\n")), Err(Error::Budget));
}

#[test]
fn inv_5_250_pins_and_two_long_certificates_fit_in_the_bytes() {
    let long = "30".repeat(2_048);
    let certificates = format!("[\"{long}\", \"{long}\"]");
    let full = largest() + &many_pins(250);
    let full = full.replace("[\"30bb\", \"30cc\"]", &certificates);
    println!("{} bytes", full.len());
    assert_eq!(full.len(), 45_347);
    assert!(signed(&full).len() <= 65_536);
    assert_eq!(judged(&full), Ok(()));
}

#[test]
fn inv_5_251_pins_are_too_many() {
    assert_eq!(judged(&(largest() + &many_pins(251))), Err(Error::Value));
}

#[test]
fn inv_8_no_account_and_no_key_is_pinned_twice() {
    let (a, b) = (&*"0a".repeat(16), &*"0b".repeat(16));
    let (k, l) = (&*public(1), &*public(2));
    let taken = |entries: &[(&str, &str)]| judged(&(whole() + &pins(entries)));
    assert_eq!(taken(&[(a, k), (b, l)]), Ok(()));
    assert_eq!(taken(&[(a, l), (b, k)]), Ok(()));
    assert_eq!(taken(&[(a, k), (a, l)]), Err(Error::Value));
    assert_eq!(taken(&[(a, k), (b, k)]), Err(Error::Value));
}

#[test]
fn inv_8_a_pinned_key_that_can_check_no_signature_is_refused() {
    for key in wrong_keys() {
        let toml = whole() + &pins(&[(&"0a".repeat(16), &key)]);
        assert_eq!(judged(&toml), Err(Error::Value), "{key}");
    }
}

#[test]
fn inv_8_a_pin_has_one_text() {
    // Not the seed of the directory key, so that each text stands once.
    let (account, key) = ("0a".repeat(16), public(2));
    let good = whole() + &pins(&[(&account, &key)]);
    assert_eq!(judged(&good), Ok(()));
    let of_account = [
        account[2..].to_owned(),
        account[1..].to_owned(),
        format!("{account}0"),
        format!("{account}00"),
        account.to_uppercase(),
        format!(" {}", &account[1..]),
        String::new(),
    ];
    for wrong in of_account {
        let toml = whole() + &pins(&[(&wrong, &key)]);
        assert_eq!(judged(&toml), Err(Error::Value), "{wrong}");
    }
    // The lengths and the capital letters of a key are among the wrong keys.
    let spaced = whole() + &pins(&[(&account, &format!(" {}", &key[1..]))]);
    assert_eq!(judged(&spaced), Err(Error::Value));
    for (old, new) in [
        (format!("\"{account}\""), "1".to_owned()),
        (format!("\"{key}\""), "1".to_owned()),
        ("aik = ".into(), "more = 1\naik = ".into()),
        (format!("account = \"{account}\"\n"), String::new()),
        (format!("aik = \"{key}\"\n"), String::new()),
    ] {
        assert_eq!(good.matches(&old).count(), 1, "{old}");
        let toml = good.replace(&old, &new);
        assert_eq!(judged(&toml), Err(Error::Shape), "{new}");
    }
}

#[test]
fn inv_8_a_twin_that_is_not_the_neighbour_is_refused() {
    let [ann, bob, cat, dan] = ["0a", "0b", "0c", "0d"].map(|digit| digit.repeat(16));
    let [one, two, three, four] = [1, 2, 3, 4].map(public);
    let (ann, bob, cat, dan) = (&*ann, &*bob, &*cat, &*dan);
    let (one, two, three, four) = (&*one, &*two, &*three, &*four);
    let taken = |entries: &[(&str, &str)]| judged(&(whole() + &pins(entries)));
    assert_eq!(
        taken(&[(ann, one), (bob, two), (cat, three), (dan, four)]),
        Ok(())
    );
    // The first and the last, then the first and one in the middle: an account, then a key.
    for entries in [
        [(ann, one), (bob, two), (ann, three)].as_slice(),
        &[(ann, one), (bob, two), (cat, one)],
        &[(ann, one), (bob, two), (ann, three), (dan, four)],
        &[(ann, one), (bob, two), (cat, one), (dan, four)],
    ] {
        assert_eq!(taken(entries), Err(Error::Value), "{entries:?}");
    }
}

#[test]
fn inv_8_a_space_before_or_after_a_text_of_a_pin_is_refused() {
    let (account, key) = ("0a".repeat(16), public(2));
    for (account, key) in [
        (format!(" {account}"), key.clone()),
        (format!("{account} "), key.clone()),
        (account.clone(), format!(" {key}")),
        (account.clone(), format!("{key} ")),
    ] {
        let toml = whole() + &pins(&[(&account, &key)]);
        assert_eq!(judged(&toml), Err(Error::Value), "{account:?} {key:?}");
    }
}

#[test]
fn inv_8_an_empty_entry_a_key_twice_and_a_table_in_pins_are_the_wrong_shape() {
    let (account, key) = ("0a".repeat(16), public(2));
    let good = whole() + &pins(&[(&account, &key)]);
    for toml in [
        whole() + "[[pins]]\n",
        good.clone() + "[[pins]]\n",
        good.clone() + &format!("aik = \"{key}\"\n"),
        good.clone() + &format!("account = \"{account}\"\n"),
        good.clone() + "[pins.more]\n",
        whole() + "[pins.more]\n",
    ] {
        assert_eq!(judged(&toml), Err(Error::Shape), "{toml}");
    }
}

#[test]
fn the_pins_come_out_in_the_order_of_the_file() {
    // Neither the accounts nor the keys are sorted, up or down.
    let mut keys = [public(1), public(2), public(3)];
    keys.sort();
    keys.swap(0, 1);
    let entries = [
        ([2; 16], &keys[0]),
        ([0; 16], &keys[1]),
        ([1; 16], &keys[2]),
    ];
    for count in [0, 1, 3] {
        let toml = entries[..count]
            .iter()
            .fold(whole(), |text, (account, key)| {
                text + &pins(&[(&digits(account), key)])
            });
        let verified = load_text(&toml).ok().unwrap();
        let got: Vec<([u8; 16], String)> = verified
            .pins()
            .ok()
            .unwrap()
            .iter()
            .map(|pin| (pin.account, digits(&pin.aik)))
            .collect();
        let want: Vec<([u8; 16], String)> = entries[..count]
            .iter()
            .map(|(account, key)| (*account, (*key).clone()))
            .collect();
        assert_eq!(got, want);
    }
}

#[test]
fn pins_that_are_no_list_of_tables_are_the_wrong_shape() {
    let (account, key) = ("0a".repeat(16), public(1));
    let entry = format!("account = \"{account}\"\naik = \"{key}\"\n");
    let head = head(9, INSTALL);
    for text in [
        format!("{head}[pins]\n{entry}"),
        format!("{head}pins = [{{account = \"{account}\", aik = \"{key}\"}}]\n"),
        format!("{head}pins = []\n"),
    ] {
        assert_eq!(judged(&text), Err(Error::Shape), "{text}");
    }
}

#[test]
fn inv_7_no_output_has_an_account_or_a_key_of_a_pin() {
    let (account, key) = ("5e".repeat(16), public(1));
    let one = pins(&[(&account, &key)]);
    for toml in [
        // Twice, then an unknown key, then a header that is no list.
        whole() + &one + &one,
        whole() + &one + "more = 1\n",
        whole() + &one.replace("[[pins]]", "[pins]"),
    ] {
        let error = judged(&toml).err().unwrap();
        let output = format!("{error:?} {error:#?} {error}");
        assert!(
            !output.contains(&account) && !output.contains(&key),
            "{output}"
        );
    }
}

/// Rows 14 and 15: an old file is called old, whatever its values are.
#[test]
fn inv_8_an_old_file_with_a_bad_value_is_old() {
    let file = signed(&with("accounts = 0"));
    let after = |version: u64| {
        let mark = [&version.to_be_bytes()[..], &[0; 32]].concat();
        load(&file, &owner_key(), &INSTALL, &mark).err()
    };
    assert_eq!(after(10), Some(Error::Older));
    assert_eq!(after(9), Some(Error::Replaced));
    assert_eq!(after(8), None);
}

/// `toml` with `line` as the first line of its table `client`.
fn with_client_certificate(toml: &str, line: &str) -> String {
    assert_eq!(toml.matches("[client]\n").count(), 1);
    toml.replace("[client]\n", &format!("[client]\n{line}\n"))
}

/// `certificate = "<hex>"`.
fn certificate_line(hex_digits: &str) -> String {
    quoted("certificate", hex_digits)
}

/// Bytes that differ from their neighbours and from their mirror, so that a change of order shows.
fn certificate_der(length: usize) -> Vec<u8> {
    (0..=250_u8).cycle().skip(0x30).take(length).collect()
}

#[test]
fn inv_8_a_file_without_a_client_certificate_is_good() {
    let verified = load_text(&whole()).ok().unwrap();
    assert!(verified.client().ok().unwrap().certificate.is_none());
}

/// SCR-112, decision 2.
#[test]
fn inv_8_a_client_certificate_of_1_and_of_2048_bytes_is_taken_as_written() {
    for length in [1, 2, 2_048] {
        let der = certificate_der(length);
        let toml = with_client_certificate(&whole(), &certificate_line(&digits(&der)));
        let verified = load_text(&toml).ok().unwrap();
        let client = verified.client().ok().unwrap();
        assert_eq!(client.certificate.as_deref(), Some(&*der), "{length}");
    }
    // A table `client` without the page: the file of a tailnet install with no web name.
    let page = "web_name = \"mail.example.org\"\nweb_listen = \"[fd00::1]:8444\"\n";
    let toml = with_client_certificate(&whole(), &certificate_line("30aa"));
    assert_eq!(toml.matches(page).count(), 1);
    let verified = load_text(&toml.replace(page, "")).ok().unwrap();
    let client = verified.client().ok().unwrap();
    assert!(client.web.is_none());
    assert_eq!(client.certificate.as_deref(), Some(&[0x30, 0xaa][..]));
}

#[test]
fn inv_8_a_client_certificate_in_another_form_is_a_wrong_value() {
    let too_long = digits(&certificate_der(2_049));
    for wrong in [
        "", "3", "30a", "30AA", "30Aa", "3g", " 30", "30 ", "0x30", &too_long,
    ] {
        let toml = with_client_certificate(&whole(), &certificate_line(wrong));
        assert_eq!(judged(&toml), Err(Error::Value), "{wrong}");
    }
    for line in ["certificate = 30", "certificate = [\"30\"]"] {
        let toml = with_client_certificate(&whole(), line);
        assert_eq!(judged(&toml), Err(Error::Shape), "{line}");
    }
}

/// SCR-112 counts 1,832 of 2,048 items with 7 `dkim` entries; 20 are taken now (SCR-003, part a, decision 6). By the reader's rule (each part of a key, each header, each value and each
/// element): `whole()` is 50, 20 `dkim` entries are 8 each, 32 seal keys are 7 each, 250 pins are 6 each, and the
/// field is a key and a value. 50 + 160 + 224 + 1,500 + 2 = 1,936, so 112 more fit and 113 do not.
#[test]
fn inv_8_the_largest_working_list_with_a_client_certificate_is_1832_items() {
    let names: Vec<String> = (0..20).map(|n| format!("d{n}.example")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let line = certificate_line(&digits(&certificate_der(2_048)));
    let list = with_client_certificate(&whole(), &line) + &dkim(&names);
    let list = (1..=32_u8).fold(list, |list, epoch| {
        list + &seal_keys(&[(&epoch.to_string(), &public(epoch + 9))])
    });
    let full = list + &many_pins(250);
    assert!(signed(&full).len() <= 65_536);
    assert_eq!(judged(&full), Ok(()));
    // A header of two items, and pairs. Not in the schema, so the budget is all that differs.
    let filler = |pairs| {
        (0..pairs).fold(full.clone() + "[more]\n", |text, n| {
            text + &format!("k{n} = 0\n")
        })
    };
    // 1,936 + 2 + 2 * 55 = 2,048.
    assert_eq!(judged(&filler(55)), Err(Error::Shape));
    // A key of two parts in the place of a pair is one item more: 2,049.
    assert_eq!(judged(&(filler(54) + "a.b = 0\n")), Err(Error::Budget));
}

proptest! {
    /// T02i, test 2: the rule for a new domain's name is no laxer than the one for a name of the configuration.
    #[test]
    fn a_new_domain_name_is_a_host_name(name in "([a-z0-9-]{1,8}\\.){1,3}[a-z0-9-]{1,8}|.{0,40}") {
        prop_assert!(!is_new_domain(&name) || host_name(name).is_some());
    }
}
