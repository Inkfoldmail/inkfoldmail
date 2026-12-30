//! What the gate is told by the signed configuration, and the numbers that the CTO has set.

use std::net::SocketAddr;
use std::time::Duration;

use inkfold_config::{Access, Error, Verified};

use crate::limits::Numbers;

pub struct Settings {
    pub listen: SocketAddr,
    pub vault_names: VaultNames,
    /// `edge-public`, on a loopback port.
    pub public: SocketAddr,
    pub numbers: Numbers,
    /// The largest `ClientHello`, record headers included.
    pub hello_bytes: usize,
    /// The most extensions and server names in one `ClientHello`.
    pub hello_items: usize,
    pub connect_deadline: Duration,
    /// The size of each of the two copy buffers.
    pub copy_buffer: usize,
    pub idle: Duration,
}

impl Settings {
    /// With the numbers of the CTO's ruling 1 on card T39.
    pub fn new(listen: SocketAddr, vault_names: VaultNames, public: SocketAddr) -> Self {
        Self {
            listen,
            vault_names,
            public,
            numbers: Numbers {
                open: 2_000,
                open_per_network: 1_000,
                failures: 10,
                window: Duration::from_mins(15),
                hello_deadline: Duration::from_secs(10),
            },
            hello_bytes: 16_384,
            hello_items: 128,
            connect_deadline: Duration::from_secs(10),
            copy_buffer: 8_192,
            idle: Duration::from_mins(30),
        }
    }

    /// In tailnet mode `client.api_name` goes where any other name goes (SCR-082, 1.1).
    pub fn from_config(config: &Verified) -> Result<Self, Refusal> {
        let client = config.client()?;
        let web = match &client.web {
            Some((name, _)) if *name == config.edge()?.host_name => return Err(Refusal::WebName),
            Some((name, to)) => Some((name.as_str().to_owned(), *to)),
            None => None,
        };
        let api = match config.access()? {
            Access::Public => vec![(client.api_name.as_str().to_owned(), client.listen)],
            Access::Tailnet if web.is_none() => return Err(Refusal::NothingToServe),
            Access::Tailnet => Vec::new(),
        };
        // `inkfold-config` has checked `api_name` by the same rule.
        let names = VaultNames::new(api, web).map_err(|_| Refusal::WebName)?;
        let public = config.public()?;
        Ok(Self::new(public.gate_listen, names, public.pages_listen))
    }
}

/// Why a verified configuration does not start the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Config(Error),
    /// `access` is `tailnet`, and there is no `client.web_name`.
    NothingToServe,
    /// `client.web_name` is `edge.host_name` or begins with `mail-api.`.
    WebName,
}

impl Refusal {
    /// One constant text for each, for `inkfold_obs::refuse`.
    pub fn line(self) -> &'static str {
        match self {
            Self::Config(error) => error.line(),
            Self::NothingToServe => {
                "with private access and no web name the gate has nothing to serve"
            }
            Self::WebName => "the web name is one that the gate cannot send to the web app",
        }
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Config(error)
    }
}

/// The names that go to the vault, each with its address there.
pub struct VaultNames(Vec<(String, SocketAddr)>);

/// Why a list of names is refused. It does not repeat the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamesError {
    /// None, or more than 4.
    Count,
    Twice,
    /// Not `mail-api.<domain>` in lower case; for the web app's name: just that, or no host name in lower case.
    Form,
}

impl VaultNames {
    /// `api` holds names of the form `mail-api.<domain>` only. `web` is the one other name that goes to the vault
    /// (SCR-082, 1.1).
    pub fn new(
        api: Vec<(String, SocketAddr)>,
        web: Option<(String, SocketAddr)>,
    ) -> Result<Self, NamesError> {
        let good = api.iter().all(|(name, _)| is_mail_api(name))
            && web
                .iter()
                .all(|(name, _)| is_host_name(name) && !name.starts_with("mail-api."));
        let mut names = api;
        names.extend(web);
        if !(1..=4).contains(&names.len()) {
            return Err(NamesError::Count);
        }
        if !good {
            return Err(NamesError::Form);
        }
        if (1..names.len()).any(|at| names[..at].iter().any(|(name, _)| *name == names[at].0)) {
            return Err(NamesError::Twice);
        }
        Ok(Self(names))
    }

    /// Where `name` goes, if it is one of these.
    pub fn address(&self, name: &[u8]) -> Option<SocketAddr> {
        let mut names = self.0.iter();
        names
            .find(|(ours, _)| ours.as_bytes().eq_ignore_ascii_case(name))
            .map(|(_, to)| *to)
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }
}

fn is_mail_api(name: &str) -> bool {
    // Without a dot in it, `<domain>` is a top-level domain, and the name is somebody's domain itself.
    name.strip_prefix("mail-api.")
        .is_some_and(|domain| domain.contains('.'))
        && is_host_name(name)
}

/// In lower case, and with at least two labels.
fn is_host_name(name: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    name.len() <= 253 && name.contains('.') && name.split('.').all(is_label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::shared::{OWNER_KEY, TEST_BUILD, VERSION, config, install_id, mark};

    const API: &str = "mail-api.example.org";
    const WEB: &str = "webmail1.example.org";

    fn at(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }

    fn names(names: &[&str]) -> Result<VaultNames, NamesError> {
        VaultNames::new(
            names.iter().map(|&name| (name.into(), at(1))).collect(),
            None,
        )
    }

    impl VaultNames {
        fn contain(&self, name: &[u8]) -> bool {
            self.address(name).is_some()
        }
    }

    fn refused(list: &[&str]) -> Option<NamesError> {
        names(list).err()
    }

    #[test]
    fn one_to_four_names() {
        let four = ["a", "b", "c", "d"].map(|domain| format!("mail-api.{domain}.example"));
        let four = four.each_ref().map(String::as_str);
        assert_eq!(refused(&[]), Some(NamesError::Count));
        assert_eq!(refused(&four[..1]), None);
        assert_eq!(refused(&four), None);
        let five = [&four[..], &["mail-api.e.example"]].concat();
        assert_eq!(refused(&five), Some(NamesError::Count));
    }

    #[test]
    fn no_name_twice() {
        let (a, b) = ("mail-api.a.example", "mail-api.b.example");
        assert_eq!(refused(&[a, b, a]), Some(NamesError::Twice));
        assert_eq!(refused(&[a, b, b]), Some(NamesError::Twice));
    }

    #[test]
    fn only_mail_api_names_go_to_the_vault() {
        let label = "a".repeat(63);
        let longest = format!("mail-api.{label}.{label}.{label}.{}", "a".repeat(52));
        assert_eq!(longest.len(), 253);
        let long_label = format!("mail-api.a{label}.example");
        for good in [
            "mail-api.example.org",
            "mail-api.xn--1-a.b-c.example",
            &longest,
        ] {
            assert_eq!(refused(&[good]), None, "{good}");
        }
        for bad in [
            "",
            "mail.example.org",
            "example.org",
            "webmail-api.example.org",
            "x.mail-api.example.org",
            "mail-api",
            "mail-api.",
            "mail-api.org",
            "mail-api..org",
            "mail-api.example.org.",
            "Mail-api.example.org",
            "mail-api.Example.org",
            "mail-api.-example.org",
            "mail-api.example-.org",
            "mail-api.ex_ample.org",
            "mail-api.ex ample.org",
            "mail-api.exämple.org",
            "*.example.org",
            &long_label,
            &format!("{longest}a"),
        ] {
            assert_eq!(refused(&[bad]), Some(NamesError::Form), "{bad}");
            assert_eq!(
                refused(&["mail-api.example.org", bad]),
                Some(NamesError::Form)
            );
        }
    }

    #[test]
    fn a_name_is_compared_without_regard_to_ascii_case() {
        let names = names(&["mail-api.a.example", "mail-api.b.example"]).unwrap();
        for ours in ["mail-api.a.example", "MAIL-api.B.Example"] {
            assert!(names.contain(ours.as_bytes()), "{ours}");
        }
        for other in [
            "mail-api.c.example",
            "mail-api.a.example.",
            "a.example",
            "",
            "mail-api.a.example\0",
        ] {
            assert!(!names.contain(other.as_bytes()), "{other}");
        }
    }

    fn with_web(api: &[&str], web: &str) -> Result<VaultNames, NamesError> {
        let api = api.iter().map(|&name| (name.into(), at(1))).collect();
        VaultNames::new(api, Some((web.into(), at(2))))
    }

    #[test]
    fn the_web_name_goes_to_its_own_address() {
        let both = with_web(&[API], WEB).ok().unwrap();
        assert_eq!(both.address(API.as_bytes()), Some(at(1)));
        assert_eq!(both.address(WEB.as_bytes()), Some(at(2)));
        assert_eq!(both.address(b"WebMail1.example.ORG"), Some(at(2)));
        assert_eq!(both.address(b"example.org"), None);
        assert_eq!(both.count(), 2);
        let alone = with_web(&[], WEB).ok().unwrap();
        assert_eq!(alone.address(API.as_bytes()), None);
        assert_eq!(alone.address(WEB.as_bytes()), Some(at(2)));
    }

    #[test]
    fn a_web_name_is_a_host_name_and_no_mail_api_name() {
        let refused = |api: &[&str], web: &str| with_web(api, web).err();
        assert_eq!(refused(&[API], "example.org"), None);
        for bad in [
            API,
            "mail-api.example.net",
            "mail-api.org",
            "",
            "webmail",
            "Webmail.example.org",
            "webmail.example.org.",
            "web_mail.example.org",
            "-webmail.example.org",
            "*.example.org",
        ] {
            assert_eq!(refused(&[API], bad), Some(NamesError::Form), "{bad}");
            assert_eq!(refused(&[], bad), Some(NamesError::Form), "{bad}");
        }
        // It opens the form for itself only.
        assert_eq!(refused(&[WEB], "example.org"), Some(NamesError::Form));
        // And it is one of the four.
        let four = ["a", "b", "c", "d"].map(|domain| format!("mail-api.{domain}.example"));
        let four = four.each_ref().map(String::as_str);
        assert_eq!(refused(&four[..3], WEB), None);
        assert_eq!(refused(&four, WEB), Some(NamesError::Count));
    }

    /// The CTO's ruling 1 on card T39, and his number of extensions and names (`plan/status/T39.md`).
    #[test]
    fn the_numbers_are_those_that_the_cto_set() {
        let names = names(&[API]).ok().unwrap();
        let settings = Settings::new(at(1), names, at(2));
        let numbers = settings.numbers;
        assert_eq!(settings.hello_bytes, 16_384);
        assert_eq!(numbers.hello_deadline, Duration::from_secs(10));
        assert_eq!(settings.connect_deadline, Duration::from_secs(10));
        assert_eq!(settings.copy_buffer, 8_192);
        assert_eq!(settings.idle, Duration::from_mins(30));
        assert_eq!(numbers.open, 2_000);
        assert_eq!(numbers.open_per_network, 1_000);
        assert_eq!(numbers.failures, 10);
        assert_eq!(numbers.window, Duration::from_mins(15));
        assert_eq!(settings.hello_items, 128);
    }

    /// What the gate makes of a file of `tests/data/config`, signed for a test install or for another one. Only a test
    /// calls `load` by itself, and `load` takes both in every build.
    fn from_file(name: &str, test: bool) -> Result<Settings, Refusal> {
        let old = mark(VERSION - 1);
        let verified =
            inkfold_config::load(&config(name, test), &OWNER_KEY, &install_id(test), &old);
        Settings::from_config(&verified.unwrap())
    }

    #[test]
    fn each_name_of_the_configuration_gets_its_address() {
        let [pages, vault, web] = ["127.0.0.2:8080", "127.0.0.3:8443", "127.0.0.4:8444"]
            .map(|text| text.parse::<SocketAddr>().unwrap());
        for (file, api_goes_to, web_goes_to) in [
            ("public", Some(vault), None),
            ("public-web", Some(vault), Some(web)),
            ("tailnet-web", None, Some(web)),
        ] {
            let settings = from_file(file, TEST_BUILD).ok().unwrap();
            assert_eq!(settings.listen, "127.0.0.1:443".parse().unwrap());
            assert_eq!(settings.public, pages);
            let names = settings.vault_names;
            assert_eq!(names.address(API.as_bytes()), api_goes_to, "{file}");
            assert_eq!(names.address(WEB.as_bytes()), web_goes_to, "{file}");
            assert_eq!(names.address(b"mx.example.org"), None, "{file}");
        }
    }

    #[test]
    fn inv_8_a_configuration_that_the_gate_cannot_serve_is_refused() {
        for (file, refusal) in [
            ("tailnet", Refusal::NothingToServe),
            ("web-is-host", Refusal::WebName),
            ("web-is-mail-api", Refusal::WebName),
            // `inkfold-config` refuses it for every program.
            ("web-is-api", Refusal::Config(Error::Value)),
            // Nobody can tell whether the name is the host's.
            ("web-without-edge", Refusal::Config(Error::Value)),
        ] {
            for test in [true, false] {
                assert_eq!(from_file(file, test).err(), Some(refusal), "{file}");
            }
        }
    }
}
