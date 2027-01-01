//! Seals a staged and checked message into one record for each recipient account, has `edge-keyd` sign it, checks the
//! signature and hands the records over (card T12c4d; SCR-107, R5, steps 9 to 11; SCR-004; SCR-056; SCR-089).
//! **For disposable test keys only. Not reviewed by a cryptographer.** Nothing here logs, and no type here has `Debug`.
//!
//! `hand_over` asks for the records with a call that cannot wait, and a record must know `pkesk` and `envelope` before
//! it is asked for. So the first record is made before the hand-over starts, and each later one when the one before it
//! is sealed and signed, right before its `EdgeSig` is given: then it is waiting when `hand_over` asks.

use std::io::Cursor;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use inkfold_authcheck::{
    Arc as ArcResult, DkimResult, DmarcResult, Policy as Published, SpfResult,
};
use inkfold_envelope::{
    Attachment, AuthResults, BUCKET_SIZES, CheckResult, Cut, Marks, Plaintext, Policy,
    RoutingBytes, Signature, ip_net, smallest_bucket,
};
use inkfold_evp::{EdgeSig, Record, Uuid};
use inkfold_keybundle::{Keys, ValidBundle};
use inkfold_pgp::{Budget, Certificate, PreparedBody, seal_message, smallest_body};
use inkfold_signed::fields;
use inkfold_signed::seal::{AfterSeipd, SealHash, SealKeys, check};
use inkfold_wire::{Mailbox as Hint, RoutingRecord};
use tokio::io::{AsyncRead, AsyncWriteExt, DuplexStream, Empty, duplex, empty};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::authentication::Authentication;
use crate::check::{Checked, Mailbox};
use crate::envelope::Envelope;
use crate::handover::{Deadlines, HandedOver, Part, Sealed, Spool, hand_over};
use crate::keys::KeyStore;
use crate::ports::Account;
use crate::seal;
use crate::staging::Staged;

#[cfg(test)]
mod tests;

/// The plaintext of the message that is read back at a time.
const TEXT: usize = 16_384;
/// The ciphertext that waits between the sealer and the hand-over. Below the smallest body (4,096 bytes), so that no
/// body is finished before the hand-over has begun to take it: the sealer stays one record ahead.
const PIPE: usize = 2_048;
/// What a certificate may cost to parse, as the check of the key bundle has it (T33c).
const CERTIFICATE: Budget = Budget {
    bytes: 16_384,
    packets: 256,
    depth: 1,
};

/// What the process has once.
pub(crate) struct Sealing<'a> {
    pub spool: Spool<'a>,
    pub keyd: &'a Path,
    pub keyd_uid: u32,
    /// For each step with `edge-keyd`. Not below 5 s (T13c3).
    pub seal_limit: Duration,
    pub seal_keys: &'a SealKeys,
    pub install_id: [u8; 16],
    pub keys: &'a Arc<KeyStore>,
    /// Runs the work on a new thread. [`crate::check::Seams::REAL`]'s `spawn`, but in a test that refuses.
    pub spawn: fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
}

/// What one message has when the check is over.
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_field_names,
    reason = "the card's name: the hour of the routing record"
)]
pub(crate) struct Received<'a> {
    pub envelope: &'a Envelope,
    pub authentication: &'a Authentication,
    pub checked: &'a Checked,
    pub peer: IpAddr,
    /// The edge's clock when the end of the data was read, once for a message.
    pub received_hour: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivered {
    HandedOver(HandedOver),
    /// `451 4.7.0`.
    NoKey,
    /// `451 4.3.0`. Nothing was stored.
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    NoKey,
    Failed,
}

/// One account and its own addresses, as the client sent them.
struct Recipient<'a> {
    account: Account,
    addresses: Vec<&'a [u8]>,
}

/// What is the same for every record of a message.
struct Message<'a> {
    received: Received<'a>,
    shape: Shape,
}

struct Shape {
    length: u64,
    bucket: inkfold_wire::SizeBucket,
    seipd_len: u32,
    epoch: u32,
}

/// What `hand_over` is given.
struct Outgoing {
    delivery_id: [u8; 16],
    account: Account,
    routing: [u8; 39],
    epoch: u32,
    seipd_len: u32,
    pkesk: Cursor<Arc<[u8]>>,
    envelope: Cursor<Arc<[u8]>>,
    seipd: DuplexStream,
    previews: Empty,
    sig: oneshot::Receiver<EdgeSig>,
}

impl Sealed for Outgoing {
    fn record(&self) -> Record<'_> {
        // Both are far below `u32::MAX`: a `pkesk` and an envelope of at most 65,094 bytes.
        let length = |part: &Cursor<Arc<[u8]>>| u32::try_from(part.get_ref().len()).unwrap_or(0);
        Record {
            delivery_id: self.delivery_id,
            account: Uuid(self.account.0),
            routing: &self.routing,
            seal_epoch: self.epoch,
            pkesk_len: length(&self.pkesk),
            envelope_len: length(&self.envelope),
            seipd_len: self.seipd_len,
            previews_len: 0,
        }
    }

    fn part(&mut self, part: Part) -> &mut (dyn AsyncRead + Send + Unpin) {
        match part {
            Part::Pkesk => &mut self.pkesk,
            Part::Envelope => &mut self.envelope,
            Part::Seipd => &mut self.seipd,
            Part::Previews => &mut self.previews,
        }
    }

    async fn edge_sig(self) -> Option<EdgeSig> {
        self.sig.await.ok()
    }
}

/// What the sealing of one record holds until its signature is given.
struct Job {
    body: PreparedBody,
    pkesk: Arc<[u8]>,
    envelope: Arc<[u8]>,
    routing: [u8; 39],
    seipd: DuplexStream,
    sig: oneshot::Sender<EdgeSig>,
}

/// Hands over one message, sealed for each of its accounts. It checks every key before it seals or sends anything.
/// `staged` is dropped when the last body is sealed, before the commit (SCR-107, R5, step 10), and on every other way
/// out.
pub(crate) async fn deliver(
    with: &Sealing<'_>,
    received: Received<'_>,
    staged: Staged<'_>,
    deadlines: Deadlines,
) -> Delivered {
    match run(with, received, staged, deadlines).await {
        Ok(handed) => Delivered::HandedOver(handed),
        Err(Stop::NoKey) => Delivered::NoKey,
        Err(Stop::Failed) => Delivered::Failed,
    }
}

async fn run(
    with: &Sealing<'_>,
    received: Received<'_>,
    staged: Staged<'_>,
    deadlines: Deadlines,
) -> Result<HandedOver, Stop> {
    let recipients = recipients(received.envelope)?;
    let message = Message {
        received,
        shape: Shape::new(with.seal_keys, staged.length())?,
    };

    for recipient in &recipients {
        with_key(with, recipient.account, |_| ()).await?;
    }
    let (first, job) = recipients
        .first()
        .ok_or(Stop::Failed)?
        .prepare(with, &message)
        .await?;
    let (ready, mut records) = mpsc::channel(1);
    ready.try_send(first).map_err(|_| Stop::Failed)?;

    let no_key = AtomicBool::new(false);
    let spool = Spool {
        path: with.spool.path,
        uid: with.spool.uid,
    };
    let records = std::iter::from_fn(move || records.try_recv().ok());
    let handing = hand_over(spool, recipients.len(), records, deadlines);
    tokio::pin!(handing);
    let handed = tokio::select! {
        biased;
        handed = &mut handing => handed,
        () = async {
            if produce(with, &message, staged, &recipients, job, &ready).await == Err(Stop::NoKey) {
                no_key.store(true, Ordering::Relaxed);
            }
        } => handing.await,
    };
    // Only before `Commit`, so nothing was stored.
    if handed == HandedOver::NotStored && no_key.load(Ordering::Relaxed) {
        return Err(Stop::NoKey);
    }
    Ok(handed)
}

/// Seals and signs one record after the other. Each later one is made before the signature of the one before is given.
async fn produce(
    with: &Sealing<'_>,
    message: &Message<'_>,
    mut staged: Staged<'_>,
    recipients: &[Recipient<'_>],
    first: Job,
    ready: &mpsc::Sender<Outgoing>,
) -> Result<(), Stop> {
    let mut job = first;
    let mut later = recipients.iter().skip(1);
    loop {
        let Job {
            body,
            pkesk,
            envelope,
            routing,
            seipd,
            sig,
        } = job;
        let parts = AfterSeipd {
            envelope: &envelope,
            routing: &routing,
        };
        let digest = seal_body(&mut staged, &message.shape, body, &pkesk, parts, seipd).await?;
        let Some(recipient) = later.next() else {
            // The staging key and file are not needed for the last signature or the commit (R5, step 10).
            drop(staged);
            sig.send(sign(with, message.shape.epoch, digest).await?)
                .ok();
            return Ok(());
        };
        let signed = sign(with, message.shape.epoch, digest).await?;
        let (record, next) = recipient.prepare(with, message).await?;
        // Never a call that blocks the thread: the hand-over that takes from the channel runs in this task.
        ready.send(record).await.map_err(|_| Stop::Failed)?;
        sig.send(signed).ok();
        job = next;
    }
}

trait BodySource {
    fn piece<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, Stop>> + Send;
}

impl BodySource for Staged<'_> {
    async fn piece(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, Stop> {
        self.read_back(buffer).await.map_err(|_| Stop::Failed)
    }
}

/// Reads the message once, seals it into `out` and hashes what goes out. The digest is there only after the
/// final tag of the read was right and `seipd` has its length. A chunk whose tag fails ends the read before a byte of
/// it is sealed, and `out` is then closed short.
async fn seal_body(
    input: &mut impl BodySource,
    shape: &Shape,
    body: PreparedBody,
    pkesk: &[u8],
    parts: AfterSeipd<'_>,
    mut out: DuplexStream,
) -> Result<[u8; 32], Stop> {
    let mut budget = fields::Budget {
        bytes: pkesk.len() + shape.seipd_len as usize + parts.envelope.len() + parts.routing.len(),
        fields: 0,
    };
    let mut hash = SealHash::start(pkesk, u64::from(shape.seipd_len), &mut budget)
        .map_err(|_| Stop::Failed)?;
    let mut writer = body.writer().map_err(|_| Stop::Failed)?;
    let mut text = Zeroizing::new(vec![0; TEXT]);
    let mut sealed = Vec::new();
    while let Some(count) = input.piece(&mut text).await? {
        let piece = text.get(..count).ok_or(Stop::Failed)?;
        writer = writer.write(piece, &mut sealed).map_err(|_| Stop::Failed)?;
        pass_on(&mut hash, &mut sealed, &mut out).await?;
    }
    let mut tail = Some(writer.end().map_err(|_| Stop::Failed)?);
    while let Some(next) = tail {
        tail = next.next(&mut sealed).map_err(|_| Stop::Failed)?;
        pass_on(&mut hash, &mut sealed, &mut out).await?;
    }
    hash.finish(parts, shape.epoch).map_err(|_| Stop::Failed)
}

async fn pass_on(
    hash: &mut SealHash<'_>,
    sealed: &mut Vec<u8>,
    out: &mut DuplexStream,
) -> Result<(), Stop> {
    hash.seipd(sealed).map_err(|_| Stop::Failed)?;
    out.write_all(sealed).await.map_err(|_| Stop::Failed)?;
    sealed.clear();
    Ok(())
}

/// One connection for each record, so never more than one is open, and none is idle while a body is sealed.
async fn sign(with: &Sealing<'_>, epoch: u32, digest: [u8; 32]) -> Result<EdgeSig, Stop> {
    let keyd = seal::connect(with.keyd, with.keyd_uid, with.seal_limit)
        .await
        .map_err(|_| Stop::Failed)?;
    let (_, sig) = keyd
        .seal(epoch, digest, with.seal_limit)
        .await
        .map_err(|_| Stop::Failed)?;
    // The two halves in their order (T13c3, deliverable 3).
    let whole = <&[u8; 64]>::try_from(sig.edge_sig.as_flattened()).map_err(|_| Stop::Failed)?;
    check(with.seal_keys, &with.install_id, epoch, &digest, whole).map_err(|_| Stop::Failed)?;
    Ok(sig)
}

/// `with` on the account's valid key bundle, on a thread of its own, because it reads a file (T33c).
async fn with_key<T: Send + 'static>(
    with: &Sealing<'_>,
    account: Account,
    work: impl FnOnce(&ValidBundle<Keys<'_>>) -> T + Send + 'static,
) -> Result<T, Stop> {
    let (send, got) = oneshot::channel();
    let keys = Arc::clone(with.keys);
    (with.spawn)(Box::new(move || {
        send.send(keys.with_valid(&account.0, work)).ok();
    }))
    .map_err(|_| Stop::Failed)?;
    got.await
        .map_err(|_| Stop::Failed)?
        .map_err(|_| Stop::NoKey)
}

impl Recipient<'_> {
    /// Draws the id, builds the routing record and the envelope, and seals the envelope and the first step of the body
    /// to the account's key.
    async fn prepare(
        &self,
        with: &Sealing<'_>,
        message: &Message<'_>,
    ) -> Result<(Outgoing, Job), Stop> {
        let account = self.account;
        let delivery_id = new_delivery_id()?;
        let checked = message.received.checked;
        let mailbox = match checked.mailbox {
            Mailbox::Inbox => Hint::Inbox,
            Mailbox::Junk => Hint::Junk,
        };
        let routing = message.shape.routing(
            account,
            delivery_id,
            mailbox,
            message.received.received_hour,
        );
        let plaintext = plaintext(&message.received, &self.addresses)?;
        prepare_record(
            with,
            &message.shape,
            account,
            delivery_id,
            routing,
            plaintext,
        )
        .await
    }
}

impl Shape {
    fn new(seal_keys: &SealKeys, length: u64) -> Result<Self, Stop> {
        let bucket = smallest_body(length)
            .and_then(smallest_bucket)
            .ok_or(Stop::Failed)?;
        let size = BUCKET_SIZES.get(usize::from(bucket.number()));
        let seipd_len = size
            .and_then(|&size| u32::try_from(size).ok())
            .ok_or(Stop::Failed)?;
        let (epoch, _) = seal_keys.current().ok_or(Stop::Failed)?;
        Ok(Self {
            length,
            bucket,
            seipd_len,
            epoch: epoch.get(),
        })
    }

    fn routing(
        &self,
        account: Account,
        delivery_id: [u8; 16],
        mailbox_hint: Hint,
        received_hour: u32,
    ) -> [u8; 39] {
        RoutingRecord {
            account_uuid: account.0,
            mailbox_hint,
            received_hour,
            size_bucket: self.bucket,
            delivery_id,
        }
        .to_bytes()
    }
}

async fn prepare_record(
    with: &Sealing<'_>,
    shape: &Shape,
    account: Account,
    delivery_id: [u8; 16],
    routing: [u8; 39],
    plaintext: Zeroizing<Vec<u8>>,
) -> Result<(Outgoing, Job), Stop> {
    let (length, seipd_len) = (shape.length, shape.seipd_len);
    let (body, envelope) = with_key(with, account, move |bundle| {
        let keys = bundle.keys();
        let certificate = Certificate::from_bytes(keys.cert, &mut CERTIFICATE.clone()).ok()?;
        let body = seal_message(&certificate, false, length, u64::from(seipd_len)).ok()?;
        let mek = keys.mek_pub;
        let envelope =
            inkfold_envelope::seal(mek.suite, mek.key, RoutingBytes(&routing), &plaintext);
        Some((body, envelope.ok()?))
    })
    .await?
    .ok_or(Stop::Failed)?;
    let pkesk: Arc<[u8]> = body.pkesk().into();
    let envelope: Arc<[u8]> = envelope.into();
    let (write, read) = duplex(PIPE);
    let (signed, sig) = oneshot::channel();
    let record = Outgoing {
        delivery_id,
        account,
        routing,
        epoch: shape.epoch,
        seipd_len,
        pkesk: Cursor::new(Arc::clone(&pkesk)),
        envelope: Cursor::new(Arc::clone(&envelope)),
        seipd: read,
        previews: empty(),
        sig,
    };
    let job = Job {
        body,
        pkesk,
        envelope,
        routing,
        seipd: write,
        sig: signed,
    };
    Ok((record, job))
}

/// The only place that draws an id (SCR-004, P10). It depends on nothing of the message.
fn new_delivery_id() -> Result<[u8; 16], Stop> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Stop::Failed)?;
    Ok(id)
}

/// One for each account, in the order of its first address. `<Postmaster>` without an account has no key.
fn recipients(envelope: &Envelope) -> Result<Vec<Recipient<'_>>, Stop> {
    if envelope.recipients.len() != envelope.accounts.len() {
        return Err(Stop::Failed);
    }
    let mut found: Vec<Recipient<'_>> = Vec::new();
    for (address, account) in envelope.recipients.iter().zip(&envelope.accounts) {
        let account = account.ok_or(Stop::NoKey)?;
        match found.iter_mut().find(|known| known.account == account) {
            Some(known) => known.addresses.push(address),
            None => found.push(Recipient {
                account,
                addresses: vec![address],
            }),
        }
    }
    Ok(found)
}

/// The envelope of one account (SCR-004, P3 to P7), with no field of the header: its writer reads none. A sender or an
/// address that is not UTF-8 is left out and marked, never written lossy.
fn plaintext(received: &Received<'_>, addresses: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let mut cut = Cut::NO_HEADER_FIELDS.0;
    let mail_from = std::str::from_utf8(&received.envelope.sender).unwrap_or_else(|_| {
        cut |= Cut::MAIL_FROM.0;
        ""
    });
    let rcpt_to: Vec<&str> = addresses
        .iter()
        .filter_map(|address| std::str::from_utf8(address).ok())
        .collect();
    if rcpt_to.len() != addresses.len() {
        cut |= Cut::RCPT_TO.0;
    }
    let checked = received.checked;
    let attachments = checked.attachments.iter().map(|attached| Attachment {
        name: attached.name.as_deref(),
        mime: &attached.mime,
        size: attached.size,
    });
    let mut room = [0; 8];
    let plaintext = Plaintext {
        from: Vec::new(),
        to: Vec::new(),
        cc: Vec::new(),
        subject: "",
        date: None,
        message_id: "",
        in_reply_to: Vec::new(),
        references: Vec::new(),
        snippet: "",
        attachments: attachments.collect(),
        auth_summary: auth_summary(received.authentication),
        spam_score: Some(checked.spam_score),
        mail_from,
        rcpt_to,
        ip_net: ip_net(received.peer, &mut room),
        content_sha256: checked.content_sha256,
        cut: Cut(cut),
    };
    encode_envelope(plaintext)
}

fn encode_envelope(plaintext: Plaintext<'_>) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let plaintext = plaintext.fit();
    let size = plaintext.size().map_err(|_| Stop::Failed)?;
    let mut out = Zeroizing::new(vec![0; size]);
    plaintext.write(&mut out).map_err(|_| Stop::Failed)?;
    Ok(out)
}

/// Field 11 (SCR-004, P6). `None` if nothing was checked.
fn auth_summary(authentication: &Authentication) -> Option<AuthResults<'_>> {
    let Authentication::Checked(results) = authentication else {
        return None;
    };
    let dmarc = &results.dmarc;
    let mut marks = 0;
    if dmarc.spf_aligned {
        marks |= Marks::SPF_ALIGNED.0;
    }
    if dmarc.dkim_aligned {
        marks |= Marks::DKIM_ALIGNED.0;
    }
    let signatures = results.dkim.iter().map(|dkim| Signature {
        result: match dkim.result {
            DkimResult::Neutral => CheckResult::NEUTRAL,
            DkimResult::Pass => CheckResult::PASS,
            DkimResult::Fail => CheckResult::FAIL,
            DkimResult::TempError => CheckResult::TEMPERROR,
            DkimResult::PermError => CheckResult::PERMERROR,
            DkimResult::Stopped(_) => CheckResult::STOPPED,
        },
        domain: dkim.domain.as_str(),
    });
    Some(AuthResults {
        spf: match results.spf.result {
            SpfResult::None => CheckResult::NONE,
            SpfResult::Neutral => CheckResult::NEUTRAL,
            SpfResult::Pass => CheckResult::PASS,
            SpfResult::Fail => CheckResult::FAIL,
            SpfResult::SoftFail => CheckResult::SOFTFAIL,
            SpfResult::TempError => CheckResult::TEMPERROR,
            SpfResult::PermError => CheckResult::PERMERROR,
            SpfResult::Stopped(_) => CheckResult::STOPPED,
        },
        spf_domain: results.spf.domain.as_str(),
        dkim: signatures.collect(),
        arc: match results.arc {
            ArcResult::None => CheckResult::NONE,
            ArcResult::Pass => CheckResult::PASS,
            ArcResult::Fail => CheckResult::FAIL,
            ArcResult::Stopped(_) => CheckResult::STOPPED,
        },
        dmarc: match dmarc.result {
            DmarcResult::None => CheckResult::NONE,
            DmarcResult::Pass => CheckResult::PASS,
            DmarcResult::Fail => CheckResult::FAIL,
            DmarcResult::TempError => CheckResult::TEMPERROR,
            DmarcResult::PermError => CheckResult::PERMERROR,
            DmarcResult::RefusedFrom => CheckResult::NO_SINGLE_FROM,
            DmarcResult::Stopped(_) => CheckResult::STOPPED,
        },
        from_domain: dmarc.domain.as_str(),
        marks: Marks(marks),
        policy: match dmarc.in_effect {
            None => Policy::NOT_KNOWN,
            Some(Published::None) => Policy::NONE,
            Some(Published::Quarantine) => Policy::QUARANTINE,
            Some(Published::Reject) => Policy::REJECT,
        },
    })
}
