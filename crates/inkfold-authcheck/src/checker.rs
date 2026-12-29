//! Operation 1, and the loop that drives the library.

use crate::budget::{Clock, Limits, Stop, Used};
use crate::dns::Resolver;
use crate::message::MessageCheck;
use crate::results::{Name, Spf, SpfResult};
use crate::seam::{Dns, Expect, Failure, Key, Parsed, Recover, Seam, recover, recovers_names};
use mail_auth::hickory_resolver::config::{ResolveHosts, ResolverConfig, ResolverOpts};
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{MessageAuthenticator, Parameters, SpfOutput};
use std::fmt;
use std::net::IpAddr;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

/// More passes than any check can need: the costliest SPF record found takes 112. The loop ends without this,
/// because each pass settles a name; it holds if that ever slips.
const MOST_PASSES: usize = 256;

/// Checks messages. One is enough for the whole process.
pub struct Checker<R, C> {
    pub(crate) library: MessageAuthenticator,
    resolver: R,
    pub(crate) clock: C,
    recover: Recover,
}

/// The library does not work with this build of the standard library as this crate needs it. No message
/// can be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTestFailed;

impl fmt::Display for SelfTestFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the self-test of the sender checks failed")
    }
}

impl std::error::Error for SelfTestFailed {}

/// What is known at `MAIL`. The SMTP limits on a command line bound the texts.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    /// The peer's address.
    pub client: IpAddr,
    /// The `HELO` or `EHLO` name.
    pub helo: &'a str,
    /// The envelope sender, without angle brackets. It may be empty.
    pub sender: &'a str,
    /// The name of the receiving host, for the SPF macro `%{r}`.
    pub receiver: &'a str,
}

/// The result of operation 1, and the budget it leaves for the message.
pub struct EnvelopeCheck {
    pub(crate) dns: Dns,
    pub(crate) client: IpAddr,
    pub(crate) spf: Spf,
    /// The same result for the library's DMARC check, which has no word for "stopped".
    pub(crate) corrected: SpfOutput,
}

impl EnvelopeCheck {
    #[must_use]
    pub fn spf(&self) -> &Spf {
        &self.spf
    }

    /// What operation 1 cost.
    #[must_use]
    pub fn used(&self) -> Used {
        self.dns.used
    }
}

/// The failed lookups that a finished check ran into.
pub(crate) type Failed = Vec<(Key, Failure)>;

/// Why the first of these lookups stopped, leaving out temporary failures.
pub(crate) fn first_stop(failed: &Failed) -> Option<Stop> {
    failed.iter().find_map(|(_, failure)| match failure {
        Failure::Stopped(stop) => Some(*stop),
        Failure::Temporary => None,
    })
}

impl<R: Resolver, C: Clock> Checker<R, C> {
    /// # Errors
    ///
    /// The library gives the names it looks up only as hashes, and this crate recovers them in a way the
    /// standard library does not promise. When that does not work here, there is no checker.
    pub fn new(resolver: R, clock: C) -> Result<Self, SelfTestFailed> {
        Self::with_recovery(resolver, clock, recover)
    }

    pub(crate) fn with_recovery(
        resolver: R,
        clock: C,
        recover: Recover,
    ) -> Result<Self, SelfTestFailed> {
        if !recovers_names(recover) {
            return Err(SelfTestFailed);
        }
        // No name servers, no hosts file and no cache: it has nobody to ask.
        let mut options = ResolverOpts::default();
        options.use_hosts_file = ResolveHosts::Never;
        options.cache_size = 0;
        let nowhere = ResolverConfig::from_parts(None, Vec::new(), Vec::new());
        let library = MessageAuthenticator::new(nowhere, options).map_err(|_| SelfTestFailed)?;
        Ok(Self {
            library,
            resolver,
            clock,
            recover,
        })
    }

    /// Operation 1, at `MAIL`: SPF for the envelope sender. The budget made here lasts to the end of
    /// operation 2.
    pub async fn check_envelope(&self, envelope: Envelope<'_>, limits: Limits) -> EnvelopeCheck {
        let mut dns = Dns::new(limits);
        dns.begin(self.clock.now());
        let client = envelope.client.to_canonical();
        let parameters =
            SpfParameters::mail_from(client, envelope.helo, envelope.receiver, envelope.sender);
        let checked = self
            .replay(&mut dns, Expect::Spf, client, |seam| {
                poll_now(
                    self.library
                        .verify_spf(Parameters::new(parameters).with_cache(seam)),
                )
                .map(|output| output.result())
            })
            .await;
        dns.note_time(self.clock.now());

        let result = match checked {
            Err(stop) => SpfResult::Stopped(stop),
            Ok((result, failed)) => spf_result(result, failed),
        };
        let domain = envelope
            .sender
            .rsplit_once('@')
            .map_or(envelope.helo, |(_, domain)| domain);
        EnvelopeCheck {
            dns,
            client,
            corrected: SpfOutput::new(domain.to_owned()).with_result(for_library(result)),
            spf: Spf {
                result,
                domain: Name(domain.to_owned()),
            },
        }
    }

    /// Operation 2, after `DATA`: DKIM, ARC and DMARC for the message as it was received.
    ///
    /// `now` is the time in seconds since 1970, for signatures that have expired.
    #[must_use]
    pub fn start_message(&self, envelope: EnvelopeCheck, now: u64) -> MessageCheck<'_, R, C> {
        MessageCheck::new(self, envelope, now)
    }

    /// Runs one check, resolves the names it missed, and runs it again until it misses none.
    ///
    /// Every pass but the last is thrown away, so only failures of the last one count.
    pub(crate) async fn replay<T>(
        &self,
        dns: &mut Dns,
        expect: Expect,
        client: IpAddr,
        run: impl Fn(&Seam<'_>) -> Option<T>,
    ) -> Result<(T, Failed), Stop> {
        let mut parsed = Parsed::new();
        for _ in 0..MOST_PASSES {
            let missing = {
                let seam = Seam::new(dns, expect, client, self.recover, parsed);
                let result = run(&seam).ok_or(Stop::Internal)?;
                if seam.broken.get() {
                    return Err(Stop::Internal);
                }
                let mut missing = seam.missing.into_inner();
                if expect == Expect::Spf {
                    // What the library asked after the first miss rests on a wrong answer.
                    missing.truncate(1);
                }
                if missing.is_empty() {
                    return Ok((result, seam.failed.into_inner()));
                }
                parsed = seam.parsed.into_inner();
                missing
            };
            for key in missing {
                if let Some(question) = dns.admit(&key, self.clock.now()) {
                    let answer = self.resolver.resolve(question, dns.limits.query_time).await;
                    dns.store(key, answer);
                }
            }
        }
        Err(Stop::Internal)
    }
}

/// The library's futures wait for nothing but DNS, and the seam answers at once.
pub(crate) fn poll_now<F: Future>(future: F) -> Option<F::Output> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

fn spf_result(library: mail_auth::SpfResult, mut failed: Failed) -> SpfResult {
    use mail_auth::SpfResult as Library;
    if library == Library::Fail {
        // A TXT lookup that leaves a `fail` standing can only be that of the `exp=` text, which comes
        // after the result.
        failed.retain(|(key, _)| !matches!(key, Key::Txt(_)));
    }
    if let Some(stop) = first_stop(&failed) {
        return SpfResult::Stopped(stop);
    }
    match library {
        Library::Pass => SpfResult::Pass,
        Library::Fail => SpfResult::Fail,
        Library::SoftFail => SpfResult::SoftFail,
        Library::Neutral => SpfResult::Neutral,
        Library::TempError => SpfResult::TempError,
        Library::PermError => SpfResult::PermError,
        Library::None => SpfResult::None,
    }
}

fn for_library(result: SpfResult) -> mail_auth::SpfResult {
    use mail_auth::SpfResult as Library;
    match result {
        SpfResult::Pass => Library::Pass,
        SpfResult::Fail => Library::Fail,
        SpfResult::SoftFail => Library::SoftFail,
        SpfResult::Neutral => Library::Neutral,
        SpfResult::PermError => Library::PermError,
        SpfResult::None => Library::None,
        SpfResult::TempError | SpfResult::Stopped(_) => Library::TempError,
    }
}
