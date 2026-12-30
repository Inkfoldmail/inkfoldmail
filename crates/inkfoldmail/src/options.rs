//! The arguments.

use std::ffi::OsString;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

const USAGE: &str = "usage: inkfoldmail doctor --domain <name> --edge-ipv4 <addr> \
    [--edge-ipv6 <addr>] --resolver <addr> [--dnsbl-zen <zone>] [--dnsbl-barracuda <zone>] \
    [--dnsbl-spamcop <zone>]\n       inkfoldmail doctor --data <dir>";

/// What the command line asks for.
pub(crate) enum Command {
    Doctor(Options),
    /// `doctor` on the vault's data directory, an absolute path.
    Vault(PathBuf),
    Init,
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
        Some((command, [option, dir])) if command == "doctor" && option == "--data" => {
            let dir = PathBuf::from(dir);
            dir.is_absolute()
                .then_some(Command::Vault(dir))
                .ok_or(WrongCommandLine)
        }
        Some((command, options)) if command == "doctor" => {
            doctor(options).map(Command::Doctor).ok_or(WrongCommandLine)
        }
        Some((command, [])) if command == "init" => Ok(Command::Init),
        _ => Err(WrongCommandLine),
    }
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
            "--edge-ipv4" => set(
                &mut edge_ipv4,
                value.parse().ok().filter(|a| is_public_ipv4(*a)),
            ),
            "--edge-ipv6" => set(
                &mut edge_ipv6,
                value.parse().ok().filter(|a| is_public_ipv6(*a)),
            ),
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
