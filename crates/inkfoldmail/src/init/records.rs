//! Round one of `init`: ask for the addresses and domains, then print their first DNS records.

use crate::options::{DomainName, edge_v4, edge_v6};
use std::fmt;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

const DOMAIN_QUESTION: &str = "Mail domains, one a line; an empty line ends the list:";
const IPV4_QUESTION: &str = "The edge's public IPv4 address:";
const IPV6_QUESTION: &str = "The edge's public IPv6 address (empty if it has none):";
const WEB_QUESTION: &str = "Is the web page to be on? (yes/no):";
const WEB_NAME_QUESTION: &str = "The web name (empty for mail.<first domain>):";
const MAX_DOMAINS: usize = 20;
const MAX_LINE_BYTES: usize = 1024;

pub(crate) struct Domain {
    pub(crate) name: DomainName,
    pub(crate) sends_elsewhere: bool,
}

pub(crate) struct Answers {
    pub(crate) domains: Vec<Domain>,
    pub(crate) edge_ipv4: Ipv4Addr,
    pub(crate) edge_ipv6: Option<Ipv6Addr>,
    pub(crate) web_name: Option<DomainName>,
}

#[derive(Debug)]
pub(crate) enum Refused {
    NotBlank,
    Ended,
    Wrong,
    TooLong,
    Io(io::Error),
}

impl fmt::Display for Refused {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBlank => {
                out.write_str("inkfoldmail: this host is not blank; init runs only on a blank host")
            }
            Self::Ended => out.write_str(
                "inkfoldmail: the input ended before the questions did; nothing was written",
            ),
            Self::Wrong => out.write_str("inkfoldmail: three wrong answers; nothing was written"),
            Self::TooLong => out.write_str("inkfoldmail: a line is too long; nothing was written"),
            Self::Io(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for Refused {}

impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Check the host before asking anything. Metadata suffices, including for dangling marks.
pub(crate) fn blank(etc: &Path, lib: &Path) -> bool {
    let etc_is_usable = fs::metadata(etc).map_or_else(|_| absent(etc), |entry| entry.is_dir());
    if !etc_is_usable
        || ["config", "owner-key", "install-id"]
            .iter()
            .any(|name| !absent(&etc.join(name)))
    {
        return false;
    }
    match fs::read_dir(lib) {
        Ok(mut entries) => entries.all(|entry| {
            entry.is_ok_and(|entry| {
                fs::metadata(entry.path()).is_ok_and(|metadata| {
                    !metadata.is_dir() || absent(&entry.path().join("config-mark"))
                })
            })
        }),
        Err(_) => absent(lib),
    }
}

fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn run(
    etc: &Path,
    lib: &Path,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<u8, Refused> {
    if !blank(etc, lib) {
        return Err(Refused::NotBlank);
    }
    let answers = ask(input, out)?;
    out.write_all(round_one(&answers).as_bytes())?;
    out.flush()?;
    Ok(0)
}

pub(crate) fn ask(input: &mut impl BufRead, out: &mut impl Write) -> Result<Answers, Refused> {
    let mut domains = Vec::<Domain>::new();
    for index in 0..MAX_DOMAINS {
        let name = question(input, out, DOMAIN_QUESTION, index == 0, |line| {
            if line.is_empty() && !domains.is_empty() {
                return Some(None);
            }
            let name = DomainName::parse(line)?;
            // The fixed DMARC label has a leading underscore. Check the same length and
            // label boundaries with a letter there. The first domain's MX label is shorter.
            DomainName::parse(&format!("xdmarc.{}", name.as_str()))?;
            let conflicts_with_mx = domains.first().is_some_and(|first| {
                name.as_str().strip_prefix("mx1.") == Some(first.name.as_str())
            });
            (!conflicts_with_mx && !domains.iter().any(|domain| domain.name == name))
                .then_some(Some(name))
        })?;
        let Some(name) = name else { break };
        domains.push(Domain {
            name,
            sends_elsewhere: false,
        });
    }
    for domain in &mut domains {
        domain.sends_elsewhere = question(
            input,
            out,
            &format!(
                "Does anything else send mail with {}, a newsletter or a shop for example? (yes/no):",
                domain.name.as_str()
            ),
            true,
            yes_or_no,
        )?;
    }

    let edge_ipv4 = question(input, out, IPV4_QUESTION, true, edge_v4)?;
    let edge_ipv6 = question(input, out, IPV6_QUESTION, true, |line| {
        if line.is_empty() {
            Some(None)
        } else {
            edge_v6(line).map(Some)
        }
    })?;

    let web_name = if question(input, out, WEB_QUESTION, true, yes_or_no)? {
        let first = domains[0].name.as_str();
        Some(question(input, out, WEB_NAME_QUESTION, true, |line| {
            let name = if line.is_empty() {
                DomainName::parse(&format!("mail.{first}"))
            } else {
                DomainName::parse(line)
            }?;
            let reserved = name.as_str().strip_prefix("mx1.") == Some(first)
                || name
                    .as_str()
                    .strip_prefix("mail-api.")
                    .is_some_and(|suffix| {
                        domains.iter().any(|domain| domain.name.as_str() == suffix)
                    });
            (!reserved).then_some(name)
        })?)
    } else {
        None
    };
    Ok(Answers {
        domains,
        edge_ipv4,
        edge_ipv6,
        web_name,
    })
}

fn yes_or_no(line: &str) -> Option<bool> {
    match line {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn question<T>(
    input: &mut impl BufRead,
    out: &mut impl Write,
    prompt: &str,
    print_first: bool,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, Refused> {
    let mut bytes = Vec::new();
    for attempt in 0..3 {
        if print_first || attempt > 0 {
            writeln!(out, "{prompt}")?;
            out.flush()?;
        }
        bytes.clear();
        let size = input
            .take((MAX_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if size > MAX_LINE_BYTES {
            return Err(Refused::TooLong);
        }
        let line = bytes.strip_suffix(b"\n").ok_or(Refused::Ended)?;
        if let Some(value) = std::str::from_utf8(line).ok().and_then(&parse) {
            return Ok(value);
        }
    }
    Err(Refused::Wrong)
}

/// Render the records and notes from answers already checked by `ask`.
pub(crate) fn round_one(answers: &Answers) -> String {
    use fmt::Write as _;

    let Some(first) = answers.domains.first() else {
        return String::new();
    };
    let mx = format!("mx1.{}.", first.name.as_str());
    let ipv4 = answers.edge_ipv4.to_string();
    let mut sources = format!("ip4:{ipv4}");
    let mut addresses = ipv4.clone();
    let ipv6 = answers.edge_ipv6.map(|ip| ip.to_string());
    if let Some(ip) = &ipv6 {
        let _written = write!(sources, " ip6:{ip}");
        let _written = write!(addresses, " and {ip}");
    }
    let spf = format!("\"v=spf1 {sources} -all\"");
    let mx_value = format!("10 {mx}");
    let web = answers
        .web_name
        .as_ref()
        .map(|name| format!("{}.", name.as_str()));
    let width = 2 + answers
        .domains
        .iter()
        .map(|domain| domain.name.as_str().len() + "_dmarc..".len())
        .chain(web.as_ref().map(String::len))
        .max()
        .unwrap_or(0);

    let mut report = String::new();
    let mut record = |name: &str, kind: &str, value: &str| {
        let _written = writeln!(report, "{name:<width$}{kind:<5}{value}");
    };
    for (index, domain) in answers.domains.iter().enumerate() {
        let name = format!("{}.", domain.name.as_str());
        record(&name, "MX", &mx_value);
        if index == 0 {
            record(&mx, "A", &ipv4);
            if let Some(ip) = &ipv6 {
                record(&mx, "AAAA", ip);
            }
        }
        if !domain.sends_elsewhere {
            record(&name, "TXT", &spf);
        }
        if index == 0 {
            record(&mx, "TXT", "\"v=spf1 a -all\"");
        }
        record(&format!("_dmarc.{name}"), "TXT", "\"v=DMARC1; p=none\"");
        if index == 0
            && let Some(web) = &web
        {
            record(web, "A", &ipv4);
            if let Some(ip) = &ipv6 {
                record(web, "AAAA", ip);
            }
        }
    }

    let mx = mx.trim_end_matches('.');
    let _written = write!(
        report,
        "\nSet the reverse name of {addresses} to {mx} at the provider of the edge.\n\
         Remove every other MX record of these domains.\n\
         Use a time to live of 300 seconds until the domain is active, then 3600.\n"
    );
    for domain in &answers.domains {
        if domain.sends_elsewhere {
            let _written = writeln!(
                report,
                "{} sends mail from elsewhere too: add {sources} to its SPF record. A second SPF record is a permerror.",
                domain.name.as_str()
            );
        }
    }
    report.push_str("The DKIM and CAA records come in a second round.\n");
    report
}
