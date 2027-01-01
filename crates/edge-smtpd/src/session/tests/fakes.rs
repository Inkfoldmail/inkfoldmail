//! A client that follows a script, and what stands behind the session.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::admission::Admission;
use crate::envelope::Envelope;
use crate::ports::{Account, Message, Messages, Outcome, Recipient, Recipients, Upgrade};
use crate::session::{Settings, serve};

pub const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

pub fn settings() -> Settings {
    Settings {
        name: "edge.example".into(),
        admission: Admission::new(5),
    }
}

/// Runs `work` on tokio's paused clock, which jumps ahead when everything waits.
pub fn paused<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(work)
}

/// What happened to a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Begin,
    Stored(String),
    /// `end` was called and answered something else than "stored".
    NotStored(String),
    Abandoned(String),
}

/// Bytes of a message that the fake keeps; the rest is only counted.
const KEPT: usize = 1 << 16;

#[derive(Default)]
pub struct Inner {
    pub seen: Vec<Seen>,
    pub envelopes: Vec<Envelope>,
    /// The peer, the `EHLO` name and the sender of each `MAIL`.
    pub mails: Vec<(IpAddr, Vec<u8>, Vec<u8>)>,
    pub looked_up: Vec<Vec<u8>>,
    /// `postmaster` never answers.
    pub slow_postmaster: bool,
    pub lengths: Vec<usize>,
    /// What the client got.
    pub output: Vec<u8>,
    /// The TLS client.
    pub secure_output: Vec<u8>,
    pub writes: usize,
    pub longest_write: usize,
    /// How many bytes of the client the session has read.
    pub taken: usize,
    /// How many replies the client is owed for what it sent, the greeting included.
    pub owed: usize,
    /// The session has said its last words. What it reads after them does not count as `taken`.
    closing: bool,
    waiting: Option<Waker>,
}

/// Everything the fakes share, so that a test sees in which order things happened.
#[derive(Clone, Default)]
pub struct World(Arc<Mutex<Inner>>);

impl World {
    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    pub fn replies(&self) -> Vec<String> {
        replies(&self.lock().output)
    }

    pub fn secure_replies(&self) -> Vec<String> {
        replies(&self.lock().secure_output)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.lock().seen.clone()
    }

    pub fn stored(&self) -> usize {
        let stored = |seen: &&Seen| matches!(seen, Seen::Stored(_));
        self.lock().seen.iter().filter(stored).count()
    }
}

/// The replies in `output`, without their last CRLF. One of several lines is one reply.
pub fn replies(output: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(output).unwrap();
    let mut replies = vec![String::new()];
    for line in text.split_inclusive("\r\n") {
        let last = replies.last_mut().unwrap();
        last.push_str(line);
        if line.as_bytes().get(3) != Some(&b'-') {
            *last = last.trim_end_matches("\r\n").to_owned();
            replies.push(String::new());
        }
    }
    assert_eq!(replies.pop().as_deref(), Some(""), "half a reply: {text}");
    replies
}

pub struct FakeRecipients(pub World);

impl Recipients for FakeRecipients {
    /// `unknown…` is not ours, `nokey…` has no key, and `slow…` is never answered.
    async fn look_up(&mut self, path: &[u8]) -> Recipient {
        self.0.lock().looked_up.push(path.to_vec());
        if path.starts_with(b"slow") {
            std::future::pending::<()>().await;
        }
        if path.starts_with(b"unknown") {
            Recipient::Unknown
        } else if path.starts_with(b"nokey") {
            Recipient::NoKey
        } else {
            Recipient::Accepted(Account([1; 16]))
        }
    }

    async fn postmaster(&mut self) -> Option<Account> {
        if self.0.lock().slow_postmaster {
            std::future::pending::<()>().await;
        }
        Some(Account([2; 16]))
    }
}

pub struct FakeMessages {
    pub world: World,
    pub outcome: Outcome,
    /// How long `end` takes.
    pub delay: Duration,
}

pub struct FakeMessage {
    world: World,
    outcome: Outcome,
    delay: Duration,
    kept: Vec<u8>,
    length: usize,
    ended: bool,
}

impl Messages for FakeMessages {
    type Message = FakeMessage;

    async fn mail(&mut self, peer: IpAddr, hello: &[u8], sender: &[u8]) {
        let mail = (peer, hello.to_vec(), sender.to_vec());
        self.world.lock().mails.push(mail);
    }

    async fn begin(&mut self, envelope: Envelope) -> FakeMessage {
        let mut world = self.world.lock();
        world.seen.push(Seen::Begin);
        world.envelopes.push(envelope);
        drop(world);
        FakeMessage {
            world: self.world.clone(),
            outcome: self.outcome,
            delay: self.delay,
            kept: Vec::new(),
            length: 0,
            ended: false,
        }
    }
}

/// A store with a defect.
pub struct Panics;

impl Messages for Panics {
    type Message = FakeMessage;

    async fn mail(&mut self, _: IpAddr, _: &[u8], _: &[u8]) {}

    async fn begin(&mut self, _: Envelope) -> FakeMessage {
        panic!("a defect in the store")
    }
}

impl FakeMessage {
    fn text(&self) -> String {
        self.kept.escape_ascii().to_string()
    }
}

impl Message for FakeMessage {
    async fn piece(&mut self, bytes: &[u8]) -> Option<Outcome> {
        assert_ne!(bytes, b"");
        self.length += bytes.len();
        let room = KEPT - self.kept.len();
        self.kept.extend(bytes.iter().take(room));
        None
    }

    async fn end(mut self) -> Outcome {
        self.world.lock().lengths.push(self.length);
        let written = |world: &World| {
            let accepted = |reply: &&String| reply.starts_with("250 2.6.0");
            let replies = [world.replies(), world.secure_replies()].concat();
            replies.iter().filter(accepted).count()
        };
        let before = written(&self.world);
        assert!(
            before <= self.world.stored(),
            "a 250 without a stored message"
        );
        // Only a script puts its replies in the world.
        if self.world.lock().owed > 0 {
            assert_eq!(
                before,
                self.world.stored(),
                "each stored message has its 250 before the next one ends"
            );
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        assert_eq!(
            before,
            written(&self.world),
            "250 before the message was stored"
        );
        self.ended = true;
        let seen = match self.outcome {
            Outcome::Stored => Seen::Stored(self.text()),
            _ => Seen::NotStored(self.text()),
        };
        self.world.lock().seen.push(seen);
        self.outcome
    }
}

impl Drop for FakeMessage {
    fn drop(&mut self) {
        if !self.ended {
            let seen = Seen::Abandoned(self.text());
            self.world.lock().seen.push(seen);
        }
    }
}

/// Bytes that the client sends once it has every reply to what it sent before.
#[derive(Clone)]
pub struct Flight {
    pub bytes: Vec<u8>,
    /// How many replies it is owed for them.
    pub replies: usize,
    /// Sent only if the last reply was `354 Start mail input`.
    pub body: bool,
}

pub fn flight(replies: usize, bytes: impl AsRef<[u8]>) -> Flight {
    Flight {
        bytes: bytes.as_ref().to_vec(),
        replies,
        body: false,
    }
}

pub fn body(bytes: impl AsRef<[u8]>) -> Flight {
    Flight {
        body: true,
        ..flight(1, bytes)
    }
}

/// One flight for each line.
pub fn lines(lines: &[&str]) -> Vec<Flight> {
    let line = |line: &&str| flight(1, format!("{line}\r\n"));
    lines.iter().map(line).collect()
}

/// The client. It closes the connection after its last flight.
pub struct Script {
    world: World,
    secure: bool,
    flights: VecDeque<Flight>,
    /// What is left of the flight that is under way.
    sending: Vec<u8>,
    sent: usize,
    /// Replies that it waits for before the next flight. The greeting is the first.
    owed: usize,
    /// The sizes of its writes, one after the other and then from the start.
    cuts: VecDeque<usize>,
}

impl Script {
    pub fn new(world: &World, flights: Vec<Flight>) -> Self {
        world.lock().owed = 1;
        Self {
            world: world.clone(),
            secure: false,
            flights: flights.into(),
            sending: Vec::new(),
            sent: 0,
            owed: 1,
            cuts: [usize::MAX].into(),
        }
    }

    pub fn cut(mut self, cuts: &[usize]) -> Self {
        self.cuts = cuts.iter().copied().collect();
        self
    }

    /// The same client after the handshake: nobody greets it.
    pub fn secure(mut self) -> Self {
        self.secure = true;
        self.owed = 0;
        self
    }
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.sent == this.sending.len() {
            let mut world = this.world.lock();
            let output = if this.secure {
                &world.secure_output
            } else {
                &world.output
            };
            let got = replies(output);
            let go_ahead = got
                .last()
                .is_some_and(|reply| reply == "354 Start mail input");
            if got.len() < this.owed && !this.flights.is_empty() {
                world.waiting = Some(context.waker().clone());
                return Poll::Pending;
            }
            drop(world);
            while this
                .flights
                .front()
                .is_some_and(|next| next.body && !go_ahead)
            {
                this.flights.pop_front();
            }
            let Some(next) = this.flights.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            this.owed += next.replies;
            this.world.lock().owed = this.owed;
            this.sending = next.bytes;
            this.sent = 0;
        }
        let cut = this.cuts.pop_front().unwrap();
        this.cuts.push_back(cut);
        let rest = &this.sending[this.sent..];
        let size = rest.len().min(cut).min(buffer.remaining());
        buffer.put_slice(&rest[..size]);
        this.sent += size;
        let mut world = this.world.lock();
        if !world.closing {
            world.taken += size;
        }
        drop(world);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut world = self.world.lock();
        world.writes += 1;
        world.longest_write = world.longest_write.max(bytes.len());
        if self.secure {
            world.secure_output.extend_from_slice(bytes);
        } else {
            world.output.extend_from_slice(bytes);
        }
        if let Some(waker) = world.waiting.take() {
            waker.wake();
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.world.lock().closing = true;
        Poll::Ready(Ok(()))
    }
}

/// TLS that is not there: `ready` says no.
pub struct NoTls<S>(pub std::marker::PhantomData<S>);

impl<S: crate::ports::Stream> Upgrade for NoTls<S> {
    type Plain = S;
    type Secure = S;

    async fn ready(&mut self) -> bool {
        false
    }

    async fn upgrade(&mut self, _: S) -> Option<S> {
        unreachable!()
    }
}

/// TLS that turns one script into another, or fails.
pub struct FakeTls(pub Option<Script>);

impl Upgrade for FakeTls {
    type Plain = Script;
    type Secure = Script;

    async fn ready(&mut self) -> bool {
        true
    }

    async fn upgrade(&mut self, plain: Script) -> Option<Script> {
        assert_eq!(plain.sent, plain.sending.len(), "bytes left before TLS");
        self.0.take()
    }
}

/// How a script went.
pub struct Run {
    pub world: World,
    pub outcome: Outcome,
    pub delay: Duration,
}

impl Run {
    pub fn new() -> Self {
        Self {
            world: World::default(),
            outcome: Outcome::Stored,
            delay: Duration::ZERO,
        }
    }

    pub async fn serve<U: Upgrade>(self, stream: U::Plain, mut upgrade: U) -> World {
        self.serve_from(&settings(), PEER, stream, &mut upgrade)
            .await
    }

    pub async fn serve_from<U: Upgrade>(
        self,
        settings: &Settings,
        peer: IpAddr,
        stream: U::Plain,
        upgrade: &mut U,
    ) -> World {
        let mut recipients = FakeRecipients(self.world.clone());
        let mut messages = FakeMessages {
            world: self.world.clone(),
            outcome: self.outcome,
            delay: self.delay,
        };
        serve(
            settings,
            peer,
            stream,
            &mut recipients,
            &mut messages,
            upgrade,
        )
        .await;
        self.world
    }
}

/// A whole session without TLS.
pub fn run(flights: Vec<Flight>) -> World {
    run_with(Run::new(), flights, &[usize::MAX])
}

pub fn run_with(run: Run, flights: Vec<Flight>, cuts: &[usize]) -> World {
    let script = Script::new(&run.world, flights).cut(cuts);
    paused(run.serve(script, NoTls(std::marker::PhantomData)))
}

/// A session that says `EHLO`, begins with TLS and goes on with `secure`.
pub fn run_tls(mut plain: Vec<Flight>, secure: Vec<Flight>) -> World {
    let run = Run::new();
    plain.insert(0, flight(1, "EHLO client.example\r\n"));
    plain.push(flight(1, "STARTTLS\r\n"));
    let tls = FakeTls(Some(Script::new(&run.world, secure).secure()));
    let script = Script::new(&run.world, plain);
    paused(run.serve(script, tls))
}
