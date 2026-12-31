//! The links of all pinned edges (card T17b4; SCR-055, section 6, "The vault"): the start of a link, and which of two
//! links of one edge counts.
//!
//! All of it is one future. So an older link is ended by dropping it, at once, and dropping the whole ends everything.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use inkfold_evp::{Budget, First, Hello, IN_FLIGHT, VaultToEdge, Welcome, welcome_for};
use tokio::io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep, sleep_until, timeout};

use crate::link::run_link;
use crate::{End, Notice, OwnLink, Port, Take, Times, Work};

/// The most connections without a whole `Hello`, all edges together (SCR-055, section 4).
const UNFINISHED: usize = 4;

/// As `NO_PLACE` of one link, whose own count a replaced link would begin again.
const NO_PLACE: Duration = Duration::from_secs(3600);

/// The caller's socket, and what it does with a connection before a frame is read.
pub trait Listen: Sync {
    /// A connection as the socket gave it.
    type Raw: Send;
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// The next connection, **in the order in which the socket gave them**. It is asked again only after it returned.
    fn accept(&self) -> impl Future<Output = Self::Raw> + Send;

    /// TLS, and which pinned edge it is: its place in the caller's list. `None`, or a place outside the list, closes
    /// the connection. The time for the start runs meanwhile. Dropping it must give the connection up.
    fn secure(&self, raw: Self::Raw) -> impl Future<Output = Option<(Self::Stream, usize)>> + Send;
}

/// What the vault has to say of its own accord.
pub trait Own: Sync {
    type Link: OwnLink;
    /// A link to this edge is up: its `Welcome` is written. Called once for each, before anything is asked of it.
    /// **It may not block.**
    fn start(&self, edge: usize) -> Self::Link;
}

/// What the operator may have to hear of. No id (INV-7), and so far not which edge. The caller limits the lines that it logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinksNotice {
    /// From a link. [`Notice::NoPlace`] counts over all links of an edge.
    Link(Notice),
    /// An edge speaks another version, so its link does not come up until one side is upgraded.
    OtherVersion { ours: u16, edge: u16 },
    /// A link was replaced while it was alive a moment ago: "It is a fault or a theft" (SCR-055, section 4).
    Replaced,
}

/// The version and the times. The caller passes them; `inkfold-evp` has the constants.
#[derive(Clone, Copy)]
pub struct Terms {
    /// The newest version that the vault speaks, at least 1.
    pub proto: u16,
    /// From the hand-over of a connection to the last byte of its `Hello`.
    pub handshake: Duration,
    /// A link that is replaced so soon after its last byte is told.
    pub ping_every: Duration,
    pub link: Times,
}

/// The pinned edges, with the records in work of each. **One for the process:** the four places of an edge hold only
/// if its links share them.
pub struct Links {
    edges: Vec<Edge>,
}

struct Edge {
    work: Arc<Work>,
    /// Since when all its places are taken, and whether the operator was told.
    full: Option<(Instant, bool)>,
}

/// When the last byte of a link arrived. `None` once the link has ended by itself.
type Heard = Arc<Mutex<Option<Instant>>>;

enum Kind {
    Accept,
    Start,
    Link { edge: usize, heard: Heard },
}

enum Event<R, S> {
    Connection(R),
    /// The `Hello` that the vault accepts, and the version. `None` if the connection is gone.
    Started(Option<(S, usize, Welcome)>),
    Ended,
}

struct Task<'a, R, S> {
    /// The place of its connection in the order of the socket.
    number: u64,
    kind: Kind,
    future: Pin<Box<dyn Future<Output = Event<R, S>> + Send + 'a>>,
}

impl Links {
    /// `edges` is the length of the caller's list of pinned edges.
    #[must_use]
    pub fn new(edges: usize) -> Self {
        let edge = || Edge {
            work: Arc::default(),
            full: None,
        };
        Self {
            edges: std::iter::repeat_with(edge).take(edges).collect(),
        }
    }

    /// Serves all connections until the caller drops the future. That closes every one of them; a call into the store
    /// whose record is whole goes on. `notice` must not block. `migration` is as in [`crate::serve`].
    #[expect(clippy::too_many_arguments, reason = "those of `serve`")]
    pub async fn serve<L: Listen, T: Take>(
        &mut self,
        listen: &L,
        take: &Arc<T>,
        port: &impl Port,
        own: &impl Own,
        notice: &(impl Fn(LinksNotice) + Sync),
        migration: &watch::Receiver<bool>,
        terms: Terms,
    ) -> Infallible {
        let accept = |number| Task {
            number,
            kind: Kind::Accept,
            future: Box::pin(async { Event::Connection(listen.accept().await) }),
        };
        let mut tasks = VecDeque::from([accept(0)]);
        let mut hour = pin!(sleep_until(Instant::now()));
        loop {
            let (Task { number, .. }, event) = poll_fn(|context| {
                // Before, for a place that an ended link gave back; after, for one that was taken now.
                self.watch_places(context, hour.as_mut(), notice);
                let event = next(&mut tasks, context);
                self.watch_places(context, hour.as_mut(), notice);
                event
            })
            .await;
            match event {
                Event::Connection(raw) => {
                    let unfinished =
                        || tasks.iter().filter(|task| matches!(task.kind, Kind::Start));
                    if unfinished().count() >= UNFINISHED {
                        let oldest = unfinished().map(|task| task.number).min();
                        tasks.retain(|task| Some(task.number) != oldest);
                    }
                    // From now on, and not from its first turn. The time is over just after its last instant, so a
                    // `Hello` that is whole at that instant is taken, whoever has the first turn then.
                    let start = timeout(
                        terms.handshake.saturating_add(Duration::from_nanos(1)),
                        start(listen, raw, self.edges.len(), notice, terms.proto),
                    );
                    tasks.push_back(Task {
                        number,
                        kind: Kind::Start,
                        future: Box::pin(async { Event::Started(start.await.ok().flatten()) }),
                    });
                    tasks.push_back(accept(number.saturating_add(1)));
                }
                Event::Started(Some((stream, edge, welcome))) => {
                    let older = tasks.iter().position(
                        |task| matches!(task.kind, Kind::Link { edge: of, .. } if of == edge),
                    );
                    if let Some(index) = older {
                        if tasks.get(index).is_some_and(|task| task.number > number) {
                            continue;
                        }
                        // It is closed here, before the task that writes `Welcome` exists.
                        if let Some(Task {
                            kind: Kind::Link { heard, .. },
                            ..
                        }) = tasks.remove(index)
                            && last(&heard).is_some_and(|at| at.elapsed() <= terms.ping_every)
                        {
                            notice(LinksNotice::Replaced);
                        }
                    }
                    let Some(Edge { work, .. }) = self.edges.get(edge) else {
                        continue;
                    };
                    let (work, migration) = (Arc::clone(work), migration.clone());
                    let heard = Heard::new(Mutex::new(Some(Instant::now())));
                    let stream = Hearing {
                        stream,
                        heard: Arc::clone(&heard),
                    };
                    let link = async move {
                        link(
                            stream,
                            welcome,
                            &work,
                            take,
                            port,
                            (own, edge),
                            notice,
                            migration,
                            terms.link,
                        )
                        .await;
                        Event::Ended
                    };
                    tasks.push_back(Task {
                        number,
                        kind: Kind::Link { edge, heard },
                        future: Box::pin(link),
                    });
                }
                Event::Started(None) | Event::Ended => {}
            }
        }
    }

    /// Tells the operator of each edge whose places have all been taken for an hour, once, and wakes the task for the
    /// next. It sees only what is taken now: a place that is given back and taken again within one turn goes unseen.
    fn watch_places(
        &mut self,
        context: &mut Context<'_>,
        mut hour: Pin<&mut Sleep>,
        notice: &impl Fn(LinksNotice),
    ) {
        loop {
            let now = Instant::now();
            let mut next = None;
            for Edge { work, full } in &mut self.edges {
                if work.taken() < IN_FLIGHT {
                    *full = None;
                    continue;
                }
                let (since, told) = full.get_or_insert((now, false));
                let at = *since + NO_PLACE;
                if !*told && at <= now {
                    *told = true;
                    notice(LinksNotice::Link(Notice::NoPlace));
                }
                if !*told {
                    next = Some(next.map_or(at, |next: Instant| next.min(at)));
                }
            }
            let Some(at) = next else {
                return;
            };
            if hour.deadline() != at {
                hour.as_mut().reset(at);
            }
            if hour.as_mut().poll(context).is_pending() {
                return;
            }
        }
    }
}

/// The next event, with its task, which is over. Tokio gives all tasks together a bounded number of reads and writes
/// for one turn, and an edge that sends without end takes them all. So the first place goes round.
fn next<'a, R, S>(
    tasks: &mut VecDeque<Task<'a, R, S>>,
    context: &mut Context<'_>,
) -> Poll<(Task<'a, R, S>, Event<R, S>)> {
    for _ in 0..tasks.len() {
        let Some(mut task) = tasks.pop_front() else {
            break;
        };
        if let Poll::Ready(event) = task.future.as_mut().poll(context) {
            return Poll::Ready((task, event));
        }
        tasks.push_back(task);
    }
    if !tasks.is_empty() {
        tasks.rotate_left(1);
    }
    Poll::Pending
}

/// One connection up to its `Hello`. A version that does not fit is answered here, so the place among the unfinished
/// ones and the time for the start bound that answer too.
async fn start<L: Listen>(
    listen: &L,
    raw: L::Raw,
    edges: usize,
    notice: &impl Fn(LinksNotice),
    ours: u16,
) -> Option<(L::Stream, usize, Welcome)> {
    let (mut stream, edge) = listen.secure(raw).await?;
    if edge >= edges {
        return None;
    }
    let offered = hello(&mut stream).await?.proto;
    let welcome = welcome_for(ours, offered);
    if welcome.proto == offered {
        return Some((stream, edge, welcome));
    }
    notice(LinksNotice::OtherVersion {
        ours,
        edge: offered,
    });
    say(&mut stream, welcome).await?;
    stream.shutdown().await.ok()?;
    None
}

/// Straight from the stream and only what `More` asks for: the next frame is the link's.
async fn hello(stream: &mut (impl AsyncRead + Unpin)) -> Option<Hello> {
    let mut budget = Budget::new(8);
    let mut input = Vec::new();
    loop {
        match Hello::read_first(&input, &mut budget).ok()? {
            First::Frame(hello) => return Some(hello),
            First::More(more) => {
                let had = input.len();
                input.resize(had.saturating_add(more), 0);
                stream.read_exact(input.get_mut(had..)?).await.ok()?;
            }
        }
    }
}

async fn say(stream: &mut (impl AsyncWrite + Unpin), welcome: Welcome) -> Option<()> {
    let mut frame = Vec::new();
    VaultToEdge::Welcome(welcome).write(&mut frame).ok()?;
    stream.write_all(&frame).await.ok()?;
    stream.flush().await.ok()
}

/// A link from its `Welcome` on.
#[expect(clippy::too_many_arguments, reason = "those of `serve`, and `Welcome`")]
async fn link<T: Take, O: Own>(
    mut stream: Hearing<impl AsyncRead + AsyncWrite + Unpin + Send>,
    welcome: Welcome,
    work: &Arc<Work>,
    take: &Arc<T>,
    port: &impl Port,
    (own, edge): (&O, usize),
    notice: &(impl Fn(LinksNotice) + Sync),
    migration: watch::Receiver<bool>,
    times: Times,
) {
    let notice = |told| {
        // `watch_places` tells of that.
        if told != Notice::NoPlace {
            notice(LinksNotice::Link(told));
        }
    };
    // A connection that does not take it is stuck.
    if !matches!(
        timeout(times.silent, say(&mut stream, welcome)).await,
        Ok(Some(()))
    ) {
        return;
    }
    let own = own.start(edge);
    let (end, half_said) = run_link(
        &mut stream,
        work,
        take,
        port,
        &own,
        &notice,
        migration,
        times,
    )
    .await;
    *stream.heard.lock().unwrap_or_else(PoisonError::into_inner) = None;
    if end != End::Stuck && !half_said {
        // So that the last answers arrive. If they do not, the edge sends again.
        timeout(times.silent, stream.shutdown()).await.ok();
    }
}

fn last(heard: &Heard) -> Option<Instant> {
    *heard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Notes when a byte arrives.
struct Hearing<S> {
    stream: S,
    heard: Heard,
}

impl<S: AsyncRead + Unpin> AsyncRead for Hearing<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let had = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if buffer.filled().len() > had {
            *self.heard.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Hearing<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
