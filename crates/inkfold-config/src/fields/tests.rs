//! Each through `load`, over a signed file.

use core::fmt::Write as _;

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
    let names: Vec<String> = (0..8).map(|n| format!("d{n}.example")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let taken = |names: &[&str]| judged(&(whole() + &dkim(names)));
    assert_eq!(taken(&names[..1]), Ok(()));
    assert_eq!(taken(&names[..7]), Ok(()));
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

/// SCR-033, decision 1: "330 items at its largest". 182 more fit, and with 183 the file is refused.
#[test]
fn inv_5_the_largest_working_list_is_330_items() {
    let names: Vec<String> = (0..7).map(|n| format!("d{n}.example")).collect();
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
    for number in 0..90 {
        writeln!(full, "k{number} = 0").unwrap();
    }
    assert_eq!(judged(&full), Err(Error::Shape));
    assert_eq!(judged(&(full + "[x]\n")), Err(Error::Budget));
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
