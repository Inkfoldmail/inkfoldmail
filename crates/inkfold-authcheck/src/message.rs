//! Operation 2: DKIM, ARC and DMARC for a message that arrives in pieces.

use crate::budget::{Clock, Limits, Stop};
use crate::checker::{Checker, EnvelopeCheck, first_stop, poll_now};
use crate::dns::Resolver;
use crate::fields::{Field, split};
use crate::keys::{refuse_arc_signature, refuse_seal, refuse_signature};
use crate::results::{
    Arc, Dkim, DkimResult, Dmarc, DmarcResult, HeaderCounts, Name, Policy, Results,
};
use crate::seam::{Expect, Failure};
use crate::tags::Tags;
use mail_auth::dkim::VerifySignature;
use mail_auth::dmarc::Policy as LibraryPolicy;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::dns::ToFqdn;
use mail_auth::stream::{MessageStream, StreamedMessage};
use mail_auth::{
    AuthenticatedMessage, DkimOutput, DkimResult as LibraryDkim, DmarcOutput,
    DmarcResult as LibraryDmarc, Parameters,
};

/// The library verifies this many signatures of a message and says nothing about the rest.
const LIBRARY_SIGNATURES: usize = 16;

/// A message on its way through operation 2: write its pieces, then finish.
///
/// The body is hashed as it passes and never held.
pub struct MessageCheck<'c, R, C> {
    checker: &'c Checker<R, C>,
    envelope: EnvelopeCheck,
    now: u64,
    intake: Intake,
}

enum Intake {
    /// Our copy of the header block. The library has seen nothing yet.
    Header(Vec<u8>),
    Body(Box<Accepted>),
    Refused(Refusal),
}

/// Why no check runs.
#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    Stopped(Stop),
    Unreadable {
        has_arc: bool,
    },
    /// The block is clean, but too much of it is `From` fields.
    FromBytes(HeaderCounts),
    NoFields(HeaderCounts),
}

/// A header block that passed our own checks, and the library's stream behind it.
struct Accepted {
    stream: MessageStream,
    plan: Plan,
}

/// What our reading of the header block allows the library to do.
pub(crate) struct Plan {
    block: Vec<u8>,
    fields: Vec<Field>,
    /// One for each `DKIM-Signature` up to the limit: its bytes, its result, and who judges it.
    dkim: Vec<(Vec<u8>, Dkim, Verdict)>,
    more_dkim: bool,
    arc: ArcPlan,
    counts: HeaderCounts,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Ours,
    Library,
}

#[derive(Clone, Copy)]
enum ArcPlan {
    Known(Arc),
    /// The number of seals and of message signatures the library must have read.
    Verify {
        seals: usize,
        signatures: usize,
    },
}

impl<'c, R: Resolver, C: Clock> MessageCheck<'c, R, C> {
    pub(crate) fn new(checker: &'c Checker<R, C>, envelope: EnvelopeCheck, now: u64) -> Self {
        Self {
            checker,
            envelope,
            now,
            intake: Intake::Header(Vec::new()),
        }
    }

    /// Takes the next piece of the message, dot-unstuffed and otherwise as received.
    pub fn write(&mut self, piece: &[u8]) {
        let block = match &mut self.intake {
            Intake::Header(block) => block,
            Intake::Body(accepted) => return accepted.stream.write(piece),
            Intake::Refused(_) => return,
        };
        let seen = block.len();
        let room = self.envelope.dns.limits.header_bytes.saturating_sub(seen);
        let (head, over) = piece.split_at(piece.len().min(room));
        block.extend_from_slice(head);
        let searched = seen.saturating_sub(3);
        let end = block
            .get(searched..)
            .and_then(|new| new.windows(4).position(|four| four == b"\r\n\r\n"))
            .map(|at| searched + at + 4);
        if let Some(end) = end {
            block.truncate(end);
            let block = std::mem::take(block);
            self.end_header(block);
            self.write(piece.get(end - seen..).unwrap_or_default());
        } else if !over.is_empty() {
            self.intake = Intake::Refused(Refusal::Stopped(Stop::HeaderBytes));
        }
    }

    fn end_header(&mut self, block: Vec<u8>) {
        let dns = &mut self.envelope.dns;
        dns.used.header_bytes = block.len();
        self.intake = match plan(block, dns.limits, self.now) {
            Err(refusal) => Intake::Refused(refusal),
            Ok(plan) => {
                dns.used.from_bytes = from_bytes(&plan.block, &plan.fields);
                dns.used.signatures =
                    signatures(&plan.block, &plan.fields).min(dns.limits.signatures);
                let mut stream = MessageStream::new();
                stream.write(&plan.block);
                Intake::Body(Box::new(Accepted { stream, plan }))
            }
        };
    }

    /// Ends the message and runs the checks. The future may be dropped at any point.
    pub async fn finish(mut self) -> Results {
        if let Intake::Header(block) = &mut self.intake {
            let block = std::mem::take(block);
            self.end_header(block);
        }
        let Self {
            checker,
            mut envelope,
            intake,
            ..
        } = self;
        let now = checker.clock.now();
        envelope.dns.begin(now);
        let checked = match intake {
            Intake::Body(accepted) => match accepted.stream.finish() {
                Ok(streamed) => checker.check(&mut envelope, &streamed, accepted.plan).await,
                Err(_) => Err(Refusal::Unreadable { has_arc: true }),
            },
            Intake::Refused(refusal) => Err(refusal),
            Intake::Header(_) => Err(Refusal::Stopped(Stop::Internal)),
        };
        envelope.dns.note_time(checker.clock.now());
        let (dkim, arc, dmarc, header_counts) = checked.unwrap_or_else(refused);
        Results {
            spf: envelope.spf,
            dkim,
            arc,
            dmarc,
            header_counts,
            used: envelope.dns.used,
        }
    }
}

type Checked = (Vec<Dkim>, Arc, Dmarc, Option<HeaderCounts>);

fn refused(refusal: Refusal) -> Checked {
    let stopped = |stop| {
        (
            Some(DkimResult::Stopped(stop)),
            Arc::Stopped(stop),
            DmarcResult::Stopped(stop),
        )
    };
    let ((dkim, arc, dmarc), counts) = match refusal {
        Refusal::Stopped(stop) => (stopped(stop), None),
        Refusal::FromBytes(counts) => (stopped(Stop::FromBytes), Some(counts)),
        Refusal::Unreadable { has_arc } => {
            let arc = if has_arc { Arc::Fail } else { Arc::None };
            let refused = (Some(DkimResult::PermError), arc, DmarcResult::PermError);
            (refused, None)
        }
        Refusal::NoFields(counts) => ((None, Arc::None, DmarcResult::RefusedFrom), Some(counts)),
    };
    (
        dkim.map(nameless).into_iter().collect(),
        arc,
        without_record(dmarc),
        counts,
    )
}

fn nameless(result: DkimResult) -> Dkim {
    Dkim {
        result,
        domain: Name::default(),
        selector: Name::default(),
    }
}

fn without_record(result: DmarcResult) -> Dmarc {
    Dmarc {
        result,
        domain: Name::default(),
        spf_aligned: false,
        dkim_aligned: false,
        published: None,
        in_effect: None,
    }
}

fn count(block: &[u8], fields: &[Field], name: &str) -> usize {
    fields.iter().filter(|field| field.is(block, name)).count()
}

fn from_bytes(block: &[u8], fields: &[Field]) -> usize {
    fields
        .iter()
        .filter(|field| field.is(block, "From"))
        .map(|field| field.range.len())
        .sum()
}

fn signatures(block: &[u8], fields: &[Field]) -> usize {
    ["DKIM-Signature", "ARC-Seal", "ARC-Message-Signature"]
        .iter()
        .map(|name| count(block, fields, name))
        .sum()
}

/// Judges the header block before the library sees a byte of it.
pub(crate) fn plan(block: Vec<u8>, limits: Limits, now: u64) -> Result<Plan, Refusal> {
    let fields = split(&block);
    let has_arc = [
        "ARC-Seal",
        "ARC-Message-Signature",
        "ARC-Authentication-Results",
    ]
    .iter()
    .any(|name| count(&block, &fields.list, name) > 0);
    if !fields.readable {
        return Err(Refusal::Unreadable { has_arc });
    }
    let fields = fields.list;
    let counts = HeaderCounts {
        date: count(&block, &fields, "Date"),
        from: count(&block, &fields, "From"),
        message_id: count(&block, &fields, "Message-ID"),
        subject: count(&block, &fields, "Subject"),
    };
    if fields.is_empty() {
        return Err(Refusal::NoFields(counts));
    }
    if from_bytes(&block, &fields) > limits.from_bytes {
        return Err(Refusal::FromBytes(counts));
    }

    let all_dkim = count(&block, &fields, "DKIM-Signature");
    let dkim: Vec<_> = fields
        .iter()
        .filter(|field| field.is(&block, "DKIM-Signature"))
        .take(limits.signatures.min(LIBRARY_SIGNATURES))
        .map(|field| {
            let value = field.value(&block);
            let tags = Tags::parse(value);
            let name = |tag| {
                let value = tags
                    .as_ref()
                    .and_then(|tags| tags.get(tag))
                    .unwrap_or_default();
                Name(String::from_utf8_lossy(value).to_lowercase())
            };
            let refused = refuse_signature(tags.as_ref(), now);
            // What the library cannot read either stays `neutral`, its own word for that.
            let result = refused.unwrap_or(DkimResult::Neutral);
            let verdict = if refused.is_some() {
                Verdict::Ours
            } else {
                Verdict::Library
            };
            (
                value.to_vec(),
                Dkim {
                    result,
                    domain: name("d"),
                    selector: name("s"),
                },
                verdict,
            )
        })
        .collect();

    let arc = if has_arc {
        plan_arc(&block, &fields, limits.signatures.saturating_sub(all_dkim))
    } else {
        ArcPlan::Known(Arc::None)
    };
    Ok(Plan {
        more_dkim: all_dkim > dkim.len(),
        dkim,
        arc,
        counts,
        block,
        fields,
    })
}

fn plan_arc(block: &[u8], fields: &[Field], room: usize) -> ArcPlan {
    let values = |name: &'static str| {
        fields
            .iter()
            .filter(move |field| field.is(block, name))
            .map(|field| field.value(block))
    };
    let seals = values("ARC-Seal").count();
    let signatures = values("ARC-Message-Signature").count();
    if seals + signatures > room {
        ArcPlan::Known(Arc::Stopped(Stop::Signatures))
    } else if values("ARC-Seal").any(refuse_seal)
        || values("ARC-Message-Signature").any(refuse_arc_signature)
    {
        ArcPlan::Known(Arc::Fail)
    } else {
        ArcPlan::Verify { seals, signatures }
    }
}

/// Whether the library split the header block as we did.
pub(crate) fn same_fields(message: &AuthenticatedMessage<'_>, plan: &Plan) -> bool {
    let ours = plan
        .fields
        .iter()
        .map(|field| (field.raw_name(&plan.block), field.value(&plan.block)));
    message.headers().iter().copied().eq(ours)
}

impl<R: Resolver, C: Clock> Checker<R, C> {
    async fn check(
        &self,
        envelope: &mut EnvelopeCheck,
        streamed: &StreamedMessage,
        mut plan: Plan,
    ) -> Result<Checked, Refusal> {
        let mut message = streamed.message();
        if !same_fields(&message, &plan) {
            return Err(Refusal::Unreadable { has_arc: true });
        }
        let kept = keep_allowed(&mut message, &plan);
        let message = message;

        let outputs = self.check_dkim(envelope, &message, &kept, &mut plan).await;
        let arc = match plan.arc {
            ArcPlan::Known(result) => result,
            ArcPlan::Verify { seals, signatures } => {
                let read = message.arc_seals().len() == seals
                    && message.arc_message_signatures().len() == signatures;
                if read {
                    self.check_arc(envelope, &message).await
                } else {
                    Arc::Fail
                }
            }
        };
        let dmarc = if plan.counts.from == 1 && message.from_addresses().len() == 1 {
            let stopped_dkim = plan.dkim.iter().find_map(|(_, dkim, _)| match dkim.result {
                DkimResult::Stopped(stop) => Some(stop),
                _ => None,
            });
            self.check_dmarc(envelope, &message, &outputs, stopped_dkim, plan.more_dkim)
                .await
        } else {
            without_record(DmarcResult::RefusedFrom)
        };

        let mut dkim: Vec<Dkim> = plan.dkim.into_iter().map(|(_, dkim, _)| dkim).collect();
        if plan.more_dkim {
            dkim.push(nameless(DkimResult::Stopped(Stop::Signatures)));
        }
        Ok((dkim, arc, dmarc, Some(plan.counts)))
    }

    /// Verifies the kept signatures and writes their results into the plan. `kept` says which field each
    /// belongs to. Gives the corrected results as the DMARC check takes them.
    async fn check_dkim<'m>(
        &self,
        envelope: &mut EnvelopeCheck,
        message: &'m AuthenticatedMessage<'m>,
        kept: &[usize],
        plan: &mut Plan,
    ) -> Vec<DkimOutput<'m>> {
        if kept.is_empty() {
            return Vec::new();
        }
        let checked = self
            .replay(&mut envelope.dns, Expect::Key, envelope.client, |seam| {
                let parameters = Parameters::new(message).with_cache(seam);
                let outputs = poll_now(self.library.verify_dkim(parameters))?;
                // Fields the library could not read come without their signature.
                let results: Vec<LibraryDkim> = outputs
                    .iter()
                    .filter(|output| output.signature().is_some())
                    .map(|output| output.result().clone())
                    .collect();
                (results.len() == kept.len()).then_some(results)
            })
            .await;
        let results = match checked {
            Ok((results, _)) => results,
            Err(stop) => {
                for &field in kept {
                    if let Some((_, dkim, _)) = plan.dkim.get_mut(field) {
                        dkim.result = DkimResult::Stopped(stop);
                    }
                }
                return Vec::new();
            }
        };
        let mut corrected = Vec::with_capacity(kept.len());
        for ((&field, header), library) in kept.iter().zip(message.dkim_signatures()).zip(results) {
            let signature = &header.header;
            let result = match &library {
                LibraryDkim::Pass => DkimResult::Pass,
                LibraryDkim::Fail(_) => DkimResult::Fail,
                LibraryDkim::PermError(_) => DkimResult::PermError,
                LibraryDkim::Neutral(_) | LibraryDkim::None => DkimResult::Neutral,
                LibraryDkim::TempError(_) => {
                    match envelope.dns.txt_failure(&signature.domain_key().to_fqdn()) {
                        Some(Failure::Stopped(stop)) => DkimResult::Stopped(stop),
                        _ => DkimResult::TempError,
                    }
                }
            };
            if let Some((_, dkim, _)) = plan.dkim.get_mut(field) {
                *dkim = Dkim {
                    result,
                    domain: Name(signature.d.clone()),
                    selector: Name(signature.s.clone()),
                };
            }
            corrected.push(DkimOutput::from(library).with_signature(signature));
        }
        corrected
    }

    async fn check_arc<'m>(
        &self,
        envelope: &mut EnvelopeCheck,
        message: &'m AuthenticatedMessage<'m>,
    ) -> Arc {
        let checked = self
            .replay(&mut envelope.dns, Expect::Key, envelope.client, |seam| {
                let parameters = Parameters::new(message).with_cache(seam);
                poll_now(self.library.verify_arc(parameters))
                    .map(|output| *output.result() == LibraryDkim::Pass)
            })
            .await;
        match checked {
            Err(stop) => Arc::Stopped(stop),
            Ok((passes, failed)) => match first_stop(&failed) {
                Some(stop) => Arc::Stopped(stop),
                None if passes => Arc::Pass,
                None => Arc::Fail,
            },
        }
    }

    async fn check_dmarc<'m>(
        &self,
        envelope: &mut EnvelopeCheck,
        message: &'m AuthenticatedMessage<'m>,
        dkim: &'m [DkimOutput<'m>],
        stopped_dkim: Option<Stop>,
        more_dkim: bool,
    ) -> Dmarc {
        let EnvelopeCheck {
            dns,
            client,
            spf,
            corrected,
        } = envelope;
        let checked = self
            .replay(dns, Expect::Dmarc, *client, |seam| {
                let parameters = DmarcParameters::new(message, dkim, &spf.domain.0, corrected);
                poll_now(
                    self.library
                        .verify_dmarc(Parameters::new(parameters).with_cache(seam)),
                )
                .map(|output| (output, seam.read_dmarc()))
            })
            .await;
        let ((output, read_record), failed) = match checked {
            Ok(checked) => checked,
            Err(stop) => return without_record(DmarcResult::Stopped(stop)),
        };
        if output.domain().is_empty() {
            // One address, but not one with a domain that can be asked for.
            return without_record(DmarcResult::RefusedFrom);
        }
        let stopped_spf = match spf.result {
            crate::SpfResult::Stopped(stop) => Some(stop),
            _ => None,
        };
        let result = if let Some(stop) = first_stop(&failed) {
            // A walk, or the existence lookup of `np`. It outweighs an aligned pass.
            DmarcResult::Stopped(stop)
        } else if !failed.is_empty() {
            DmarcResult::TempError
        } else if read_record && output.record().is_none() {
            // Its `p` is invalid and it names no report address. The library calls that "no record".
            DmarcResult::PermError
        } else {
            dmarc_result(&output, stopped_spf, stopped_dkim, more_dkim)
        };
        let record = output.record();
        Dmarc {
            result,
            domain: Name(output.domain().to_owned()),
            spf_aligned: *output.spf_result() == LibraryDmarc::Pass,
            dkim_aligned: *output.dkim_result() == LibraryDmarc::Pass,
            published: record.map(|record| policy(record.p)),
            in_effect: record
                .filter(|_| failed.is_empty())
                .map(|_| policy(output.policy())),
        }
    }
}

/// The DMARC result when every lookup of the DMARC check itself had an answer.
fn dmarc_result(
    output: &DmarcOutput,
    stopped_spf: Option<Stop>,
    stopped_dkim: Option<Stop>,
    more_dkim: bool,
) -> DmarcResult {
    // The library took a stopped check for a temporary failure, and says so only when its domain aligns.
    let is_temporary = |result: &LibraryDmarc| matches!(result, LibraryDmarc::TempError(_));
    let needed = stopped_spf
        .filter(|_| is_temporary(output.spf_result()))
        .or(stopped_dkim.filter(|_| is_temporary(output.dkim_result())))
        .or(more_dkim.then_some(Stop::Signatures));
    match (output.result(), needed) {
        (LibraryDmarc::Pass, _) => DmarcResult::Pass,
        (LibraryDmarc::None, _) => DmarcResult::None,
        (_, Some(stop)) => DmarcResult::Stopped(stop),
        (LibraryDmarc::Fail(_), None) => DmarcResult::Fail,
        (LibraryDmarc::TempError(_), None) => DmarcResult::TempError,
        (LibraryDmarc::PermError(_), None) => DmarcResult::PermError,
    }
}

fn policy(policy: LibraryPolicy) -> Policy {
    match policy {
        LibraryPolicy::Reject => Policy::Reject,
        LibraryPolicy::Quarantine => Policy::Quarantine,
        // A record whose `p` is invalid but that names a report address counts as `p=none`.
        LibraryPolicy::None | LibraryPolicy::Unspecified => Policy::None,
    }
}

/// Drops every parsed signature that is not, byte for byte, a field we left to the library. Gives the
/// place among our fields of each one kept.
fn keep_allowed(message: &mut AuthenticatedMessage<'_>, plan: &Plan) -> Vec<usize> {
    let mut fields = plan.dkim.iter().enumerate();
    // The library lists what it could read in the order of the block.
    let places: Vec<Option<usize>> = message
        .dkim_signatures()
        .iter()
        .map(|header| {
            fields
                .find(|(_, (value, _, _))| value == header.value)
                .filter(|(_, (_, _, verdict))| *verdict == Verdict::Library)
                .map(|(place, _)| place)
        })
        .collect();
    let mut next = places.iter();
    message.retain_dkim_signatures(|_| match next.next() {
        Some(Some(_)) => Ok(()),
        _ => Err(mail_auth::dkim::DkimError::UnsupportedVersion),
    });
    places.into_iter().flatten().collect()
}
