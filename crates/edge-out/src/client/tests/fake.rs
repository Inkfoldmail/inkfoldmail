//! A mail server in memory. What it is not told, it answers as a good server does.
//!
//! It gets bytes only when the client flushes, as behind TLS, and a shutdown of its stream never ends.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

#[derive(Clone, Debug)]
pub enum Act {
    Say(Vec<u8>),
    Wait(Duration),
    Close,
    /// A read fails.
    Fail,
}

pub fn say(text: impl AsRef<[u8]>) -> Act {
    Act::Say(text.as_ref().to_vec())
}

#[derive(Default)]
pub struct Wire {
    /// By the name of the stage: `greeting`, `ehlo`, `starttls`, `ehlo2`, `mail`, `rcpt0` and so on, `data`, `dot`,
    /// `quit`.
    pub script: HashMap<String, Vec<Act>>,
    /// The lines behind the first one of a reply to `EHLO`, in plain text and in TLS.
    pub offers: [Vec<&'static str>; 2],
    /// All that the client gave to the stream, in plain text and in TLS, flushed or not.
    pub sent: [Vec<u8>; 2],
    /// The stream takes this many bytes and then fails.
    pub room: Option<usize>,
    /// A flush never ends once the stream has this many bytes.
    pub stuck_at: Option<usize>,
    /// The message with the dots as they were.
    pub message: Option<Vec<u8>>,
    pub to_come: VecDeque<Act>,
    pub unread: Vec<u8>,
    pub in_data: bool,
    pub recipients: usize,
}

impl Wire {
    fn given(&self) -> usize {
        self.sent.iter().map(Vec::len).sum()
    }

    fn reach(&mut self, stage: &str, good: impl AsRef<[u8]>) {
        let acts = self.script.get(stage).cloned();
        self.to_come.extend(acts.unwrap_or_else(|| vec![say(good)]));
    }

    fn take(&mut self, tls: bool) {
        while let Some(end) = self.unread.windows(2).position(|two| two == b"\r\n") {
            let line: Vec<u8> = self.unread.drain(..end + 2).collect();
            if self.in_data {
                self.data(&line);
            } else {
                self.command(&line, tls);
            }
        }
    }

    fn data(&mut self, line: &[u8]) {
        if line == b".\r\n" {
            self.in_data = false;
            self.reach("dot", "250 ok\r\n");
            return;
        }
        let line = line.strip_prefix(b".").unwrap_or(line);
        self.message.get_or_insert_default().extend_from_slice(line);
    }

    fn command(&mut self, line: &[u8], tls: bool) {
        let word = line.split(|byte| b" :\r".contains(byte)).next().unwrap();
        match word {
            b"EHLO" => {
                let mut lines = vec!["mx.example.net"];
                lines.extend(&self.offers[usize::from(tls)]);
                let reply = format!("250-{}\r\n", lines.join("\r\n250-"));
                let reply = last_line_ends(&reply);
                self.reach(if tls { "ehlo2" } else { "ehlo" }, reply);
            }
            b"STARTTLS" => self.reach("starttls", "220 go\r\n"),
            b"MAIL" => self.reach("mail", "250 ok\r\n"),
            b"RCPT" => {
                self.reach(&format!("rcpt{}", self.recipients), "250 ok\r\n");
                self.recipients += 1;
            }
            b"DATA" => {
                self.reach("data", "354 go\r\n");
                self.in_data = true;
                self.message = Some(Vec::new());
            }
            b"QUIT" => self.reach("quit", "221 bye\r\n"),
            _ => panic!("not a command: {}", line.escape_ascii()),
        }
    }
}

/// The last line of a reply has a space in the place of the hyphen.
fn last_line_ends(reply: &str) -> String {
    let (lines, last) = reply.rsplit_once("250-").unwrap();
    format!("{lines}250 {last}")
}

/// The client's end. A second one with `tls` is what a handshake gives.
pub struct Fake {
    wire: Arc<Mutex<Wire>>,
    tls: bool,
    held: Vec<u8>,
    pause: Option<Pin<Box<Sleep>>>,
}

impl Fake {
    pub fn new(wire: Wire) -> Self {
        let mut wire = wire;
        wire.reach("greeting", "220 mx.example.net\r\n");
        Self {
            wire: Arc::new(Mutex::new(wire)),
            tls: false,
            held: Vec::new(),
            pause: None,
        }
    }

    pub fn wire(&self) -> Arc<Mutex<Wire>> {
        Arc::clone(&self.wire)
    }

    pub fn into_tls(self) -> Self {
        Self { tls: true, ..self }
    }

    fn lock(&self) -> MutexGuard<'_, Wire> {
        self.wire.lock().unwrap()
    }
}

/// The server does this at once, whatever the client does.
pub fn now(wire: &Arc<Mutex<Wire>>, act: Act) {
    wire.lock().unwrap().to_come.push_back(act);
}

impl AsyncRead for Fake {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(pause) = &mut self.pause {
                std::task::ready!(pause.as_mut().poll(context));
                self.pause = None;
            }
            let act = self.lock().to_come.pop_front();
            match act {
                None => return Poll::Pending,
                Some(Act::Wait(time)) => self.pause = Some(Box::pin(sleep(time))),
                Some(Act::Fail) => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Some(Act::Close) => {
                    self.lock().to_come.push_front(Act::Close);
                    return Poll::Ready(Ok(()));
                }
                Some(Act::Say(bytes)) => {
                    let (now, later) = bytes.split_at(bytes.len().min(buffer.remaining()));
                    buffer.put_slice(now);
                    if !later.is_empty() {
                        self.lock().to_come.push_front(say(later));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for Fake {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let tls = usize::from(self.tls);
        let taken = {
            let mut wire = self.lock();
            let room = wire.room.map_or(bytes.len(), |room| room - wire.given());
            let taken = &bytes[..room.min(bytes.len())];
            wire.sent[tls].extend_from_slice(taken);
            taken
        };
        if taken.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.held.extend_from_slice(taken);
        Poll::Ready(Ok(taken.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let held = std::mem::take(&mut self.held);
        let tls = self.tls;
        let mut wire = self.lock();
        if wire.stuck_at.is_some_and(|bytes| wire.given() >= bytes) {
            return Poll::Pending;
        }
        wire.unread.extend_from_slice(&held);
        wire.take(tls);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
