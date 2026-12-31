//! The resolver of the product: a thin layer over the one the library brings.

use crate::dns::{Answer, Question, Records, Resolver};
use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use mail_auth::hickory_resolver::net::runtime::{Time, TokioRuntimeProvider, TokioTime};
use mail_auth::hickory_resolver::net::{DnsError, NetError};
use mail_auth::hickory_resolver::proto::ProtoError;
use mail_auth::hickory_resolver::proto::op::ResponseCode;
use mail_auth::hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// Asks one local resolver over UDP, and over TCP when an answer is cut short.
///
/// It needs a Tokio runtime around it. It does not read the configuration of the system, keeps no
/// answers, and does not validate DNSSEC (SCR-021).
pub struct HickoryResolver(TokioResolver);

/// The resolver could not be set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolverUnusable;

impl fmt::Display for ResolverUnusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the DNS resolver could not be set up")
    }
}

impl std::error::Error for ResolverUnusable {}

impl HickoryResolver {
    /// `server` is the local resolver. A try without an answer ends after `try_time`, and `retries` more
    /// follow, all within the limit for one query.
    ///
    /// # Errors
    ///
    /// When the library refuses the settings.
    pub fn new(
        server: SocketAddr,
        try_time: Duration,
        retries: usize,
    ) -> Result<Self, ResolverUnusable> {
        let connections =
            [ConnectionConfig::udp(), ConnectionConfig::tcp()].map(|mut connection| {
                connection.port = server.port();
                connection
            });
        let server = NameServerConfig::new(server.ip(), true, connections.into());
        let mut options = ResolverOpts::default();
        options.timeout = try_time;
        options.attempts = retries;
        options.use_hosts_file = ResolveHosts::Never;
        options.cache_size = 0;
        let config = ResolverConfig::from_parts(None, Vec::new(), vec![server]);
        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()
            .map(Self)
            .map_err(|_| ResolverUnusable)
    }
}

impl Resolver for HickoryResolver {
    async fn resolve(&self, question: Question<'_>, limit: Duration) -> Answer {
        let (name, kind) = wire(question);
        let Ok(mut name) = name else {
            return Answer::NoAnswer;
        };
        name.set_fqdn(true);
        let resolver = self.0.clone();
        let lookup = async move { resolver.lookup(name, kind).await };
        match TokioTime::timeout(limit, lookup).await {
            Err(_) => Answer::NoAnswer,
            Ok(Err(error)) => failure(&error),
            Ok(Ok(lookup)) => Answer::Records(records(
                kind,
                lookup.answers().iter().map(|record| &record.data),
            )),
        }
    }
}

/// The name and the record type that a question goes out with.
fn wire(question: Question<'_>) -> (Result<Name, ProtoError>, RecordType) {
    match question {
        Question::Txt(name) => (Name::from_str_relaxed(name), RecordType::TXT),
        Question::Mx(name) => (Name::from_str_relaxed(name), RecordType::MX),
        Question::A(name) => (Name::from_str_relaxed(name), RecordType::A),
        Question::Aaaa(name) => (Name::from_str_relaxed(name), RecordType::AAAA),
        Question::Ptr(address) => (Ok(Name::from(address)), RecordType::PTR),
        Question::Caa(name) => (Name::from_str_relaxed(name), RecordType::CAA),
    }
}

pub(crate) fn failure(error: &NetError) -> Answer {
    let code = match error {
        NetError::Dns(DnsError::ResponseCode(code)) => *code,
        NetError::Dns(DnsError::NoRecordsFound(nothing)) => nothing.response_code,
        _ => return Answer::NoAnswer,
    };
    match code {
        ResponseCode::NoError => Answer::NoData,
        ResponseCode::NXDomain => Answer::NoSuchName,
        ResponseCode::ServFail | ResponseCode::Refused => Answer::Temporary,
        _ => Answer::NoAnswer,
    }
}

/// The records of this type. An alias on the way to them is left out.
pub(crate) fn records<'a>(kind: RecordType, answers: impl Iterator<Item = &'a RData>) -> Records {
    match kind {
        RecordType::MX => Records::Mx(
            answers
                .filter_map(|data| match data {
                    RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii())),
                    _ => None,
                })
                .collect(),
        ),
        RecordType::A => Records::A(
            answers
                .filter_map(|data| {
                    if let RData::A(a) = data {
                        Some(a.0)
                    } else {
                        None
                    }
                })
                .collect(),
        ),
        RecordType::AAAA => Records::Aaaa(
            answers
                .filter_map(|data| {
                    if let RData::AAAA(a) = data {
                        Some(a.0)
                    } else {
                        None
                    }
                })
                .collect(),
        ),
        RecordType::PTR => Records::Ptr(
            answers
                .filter_map(|data| {
                    if let RData::PTR(name) = data {
                        Some(name.to_ascii())
                    } else {
                        None
                    }
                })
                .collect(),
        ),
        RecordType::CAA => Records::Caa(
            answers
                .filter_map(|data| {
                    if let RData::CAA(caa) = data {
                        Some((caa.issuer_critical, caa.tag.clone(), caa.value.clone()))
                    } else {
                        None
                    }
                })
                .collect(),
        ),
        _ => Records::Txt(
            answers
                .filter_map(|data| {
                    if let RData::TXT(txt) = data {
                        Some(txt.txt_data.concat())
                    } else {
                        None
                    }
                })
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{Question, RData, RecordType, Records, records, wire};
    use mail_auth::hickory_resolver::proto::rr::rdata::{A, CAA};

    #[test]
    fn the_caa_question_asks_for_the_caa_type() {
        let (name, kind) = wire(Question::Caa("mail.example.org."));
        assert_eq!(kind, RecordType::CAA);
        assert_eq!(
            name.ok().map(|name| name.to_ascii()),
            Some("mail.example.org.".into())
        );
    }

    #[test]
    fn caa_records_keep_their_flag_tag_and_value() {
        let data = [
            RData::A(A::new(192, 0, 2, 1)),
            RData::CAA(CAA::new_issuewild(true, None, Vec::new())),
        ];
        let found = records(RecordType::CAA, data.iter());
        assert_eq!((found.count(), found.bytes()), (1, 2 + 9 + 1));
        let Records::Caa(found) = found else {
            panic!("not CAA records");
        };
        assert_eq!(found, [(true, "issuewild".to_owned(), b";".to_vec())]);
    }
}
