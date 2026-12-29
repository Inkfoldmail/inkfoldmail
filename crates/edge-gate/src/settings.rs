//! What the gate is told. Nothing here comes from a signed configuration yet (INV-8).

use std::net::SocketAddr;
use std::time::Duration;

use crate::limits::Numbers;

pub struct Settings {
    pub listen: SocketAddr,
    pub vault_names: VaultNames,
    /// `vault-core`, through the tunnel.
    pub vault: SocketAddr,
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

/// The names that go to the vault.
pub struct VaultNames(Vec<String>);

/// Why a list of names is refused. It does not repeat the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamesError {
    /// None, or more than 4.
    Count,
    Twice,
    /// Not `mail-api.<domain>` in lower case.
    Form,
}

impl VaultNames {
    /// Only `mail-api.<domain>`: B5.11 sends any other name to `edge-public`, until an accepted SCR changes it.
    pub fn new(names: Vec<String>) -> Result<Self, NamesError> {
        if !(1..=4).contains(&names.len()) {
            return Err(NamesError::Count);
        }
        if !names.iter().all(|name| is_mail_api(name)) {
            return Err(NamesError::Form);
        }
        if (1..names.len()).any(|at| names[..at].contains(&names[at])) {
            return Err(NamesError::Twice);
        }
        Ok(Self(names))
    }

    pub fn contain(&self, name: &[u8]) -> bool {
        let mut names = self.0.iter();
        names.any(|ours| ours.as_bytes().eq_ignore_ascii_case(name))
    }
}

fn is_mail_api(name: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    };
    // Without a dot in it, `<domain>` is a top-level domain, and the name is somebody's domain itself.
    name.len() <= 253
        && name
            .strip_prefix("mail-api.")
            .is_some_and(|domain| domain.contains('.'))
        && name.split('.').all(is_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Result<VaultNames, NamesError> {
        VaultNames::new(names.iter().map(|&name| name.into()).collect())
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
}
