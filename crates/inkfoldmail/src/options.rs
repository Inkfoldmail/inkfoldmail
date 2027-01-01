//! The arguments.

use std::ffi::OsString;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

const USAGE: &str = "usage: inkfoldmail doctor --domain <name> --edge-ipv4 <addr> \
    [--edge-ipv6 <addr>] --resolver <addr> [--dnsbl-zen <zone>] [--dnsbl-barracuda <zone>] \
    [--dnsbl-spamcop <zone>]\n       inkfoldmail doctor --vault <dir> [--web-name <name> --ca-account <uri> \
    --edge-ipv4 <addr> [--edge-ipv6 <addr>] --resolver <addr>]\n       inkfoldmail init vault --vault <dir>\n           \
    (every folder above <dir> is root's, and only root may write in it)";

/// What the command line asks for.
pub(crate) enum Command {
    Doctor(Options),
    /// `doctor` on the vault's folder, an absolute path, and on the web name if one is given.
    Vault(PathBuf, Option<Web>),
    Init,
    /// `init vault` on the folder, an absolute path.
    InitVault(PathBuf),
}

/// The domain, the edge and whom to ask.
#[derive(Clone)]
pub(crate) struct Options {
    pub(crate) domain: DomainName,
    pub(crate) edge_ipv4: Ipv4Addr,
    pub(crate) edge_ipv6: Option<Ipv6Addr>,
    /// Asked on port 53.
    pub(crate) resolver: IpAddr,
    // No block list has a default zone. Each provider sets terms, and some may ask for an account: to
    // accept them is the owner's decision, and a default would make it for them.
    pub(crate) dnsbl_zen: Option<DomainName>,
    pub(crate) dnsbl_barracuda: Option<DomainName>,
    pub(crate) dnsbl_spamcop: Option<DomainName>,
}

impl Options {
    /// The addresses of the edge.
    pub(crate) fn edge(&self) -> Vec<IpAddr> {
        let ipv6 = self.edge_ipv6.map(IpAddr::V6);
        [IpAddr::V4(self.edge_ipv4)]
            .into_iter()
            .chain(ipv6)
            .collect()
    }
}

/// The web page's name and what its records must say (SCR-079).
pub(crate) struct Web {
    pub(crate) name: DomainName,
    /// The URI of the vault's account at the certificate authority.
    pub(crate) ca_account: String,
    pub(crate) edge_ipv4: Ipv4Addr,
    pub(crate) edge_ipv6: Option<Ipv6Addr>,
    /// Asked on port 53.
    pub(crate) resolver: IpAddr,
}

/// A name of at least two labels of letters, digits and hyphens, in lower case, without the final dot.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DomainName(String);

impl DomainName {
    /// `None` when it is anything else. This keeps line breaks and escape bytes out of the questions, out
    /// of the message for the DMARC check and off the terminal.
    #[must_use]
    pub(crate) fn parse(name: &str) -> Option<Self> {
        let is_label = |label: &str| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        let valid = name.len() <= 253
            && name.contains('.')
            && name.split('.').all(is_label)
            && name.parse::<Ipv4Addr>().is_err();
        valid.then(|| Self(name.to_ascii_lowercase()))
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The command line cannot be used. The message is the usage line and repeats no argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WrongCommandLine;

impl fmt::Display for WrongCommandLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(USAGE)
    }
}

impl std::error::Error for WrongCommandLine {}

/// Reads the words after the name of the program.
///
/// # Errors
///
/// When they are not exactly one of the commands with its options.
pub(crate) fn parse(
    words: impl IntoIterator<Item = OsString>,
) -> Result<Command, WrongCommandLine> {
    let words: Vec<String> = words
        .into_iter()
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| WrongCommandLine)?;
    match words.split_first() {
        Some((command, options)) if command == "doctor" => {
            let on_vault = options.iter().step_by(2).any(|option| option == "--vault");
            let command = if on_vault {
                vault(options)
            } else {
                doctor(options).map(Command::Doctor)
            };
            command.ok_or(WrongCommandLine)
        }
        Some((command, [])) if command == "init" => Ok(Command::Init),
        Some((command, [what, option, dir]))
            if command == "init" && what == "vault" && option == "--vault" =>
        {
            let dir = Some(PathBuf::from(dir)).filter(|dir| dir.is_absolute());
            dir.map(Command::InitVault).ok_or(WrongCommandLine)
        }
        _ => Err(WrongCommandLine),
    }
}

/// The web options come all together, but for `--edge-ipv6`, or not at all (SCR-086, decision 1).
fn vault(words: &[String]) -> Option<Command> {
    let (mut dir, mut name, mut ca_account) = (None, None, None);
    let (mut edge_ipv4, mut edge_ipv6, mut resolver) = (None, None, None);
    let (pairs, []) = words.as_chunks::<2>() else {
        return None;
    };
    for [option, value] in pairs {
        match option.as_str() {
            "--vault" => set(
                &mut dir,
                Some(PathBuf::from(value)).filter(|dir| dir.is_absolute()),
            ),
            "--web-name" => set(&mut name, DomainName::parse(value)),
            "--ca-account" => set(&mut ca_account, account_uri(value)),
            "--edge-ipv4" => set(&mut edge_ipv4, edge_v4(value)),
            "--edge-ipv6" => set(&mut edge_ipv6, edge_v6(value)),
            "--resolver" => set(&mut resolver, value.parse().ok()),
            _ => None,
        }?;
    }
    let web = match (name, ca_account, edge_ipv4, edge_ipv6, resolver) {
        (None, None, None, None, None) => None,
        (Some(name), Some(ca_account), Some(edge_ipv4), edge_ipv6, Some(resolver)) => Some(Web {
            name,
            ca_account,
            edge_ipv4,
            edge_ipv6,
            resolver,
        }),
        _ => return None,
    };
    Some(Command::Vault(dir?, web))
}

/// What can stand as a parameter's value in a CAA record (RFC 8659, section 4.2), with the colon that every
/// URI has. Nothing else could ever match a record.
fn account_uri(value: &str) -> Option<String> {
    let fits = value
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b';');
    (fits && value.contains(':')).then(|| value.to_owned())
}

pub(crate) fn edge_v4(value: &str) -> Option<Ipv4Addr> {
    value.parse().ok().filter(|a| is_public_ipv4(*a))
}

pub(crate) fn edge_v6(value: &str) -> Option<Ipv6Addr> {
    value.parse().ok().filter(|a| is_public_ipv6(*a))
}

fn doctor(words: &[String]) -> Option<Options> {
    let (mut domain, mut edge_ipv4, mut edge_ipv6, mut resolver) = (None, None, None, None);
    let (mut zen, mut barracuda, mut spamcop) = (None, None, None);
    let (pairs, []) = words.as_chunks::<2>() else {
        return None;
    };
    for [option, value] in pairs {
        match option.as_str() {
            "--domain" => set(&mut domain, DomainName::parse(value)),
            "--edge-ipv4" => set(&mut edge_ipv4, edge_v4(value)),
            "--edge-ipv6" => set(&mut edge_ipv6, edge_v6(value)),
            "--resolver" => set(&mut resolver, value.parse().ok()),
            "--dnsbl-zen" => set(&mut zen, DomainName::parse(value)),
            "--dnsbl-barracuda" => set(&mut barracuda, DomainName::parse(value)),
            "--dnsbl-spamcop" => set(&mut spamcop, DomainName::parse(value)),
            _ => None,
        }?;
    }
    Some(Options {
        domain: domain?,
        edge_ipv4: edge_ipv4?,
        edge_ipv6,
        resolver: resolver?,
        dnsbl_zen: zen,
        dnsbl_barracuda: barracuda,
        dnsbl_spamcop: spamcop,
    })
}

/// `None` when the value is bad or the option was given before.
fn set<T>(option: &mut Option<T>, value: Option<T>) -> Option<()> {
    option.replace(value?).is_none().then_some(())
}

// The edge is on the Internet. `hickory` answers the reverse name of a loopback address without asking, so
// that such an address would confirm itself.

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_private()
        || address.is_link_local())
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    // `to_ipv4` knows both ways to write an IPv4 address, and takes `::` and `::1` for one too.
    !(address.to_ipv4().is_some()
        || address.is_multicast()
        || address.is_unique_local()
        || address.is_unicast_link_local())
}
