//! Card T15d5: `keep_up` over the real port, on a network that a seed draws. The network is a fake written by hand:
//! it has no TCP and no TLS. A step of a plan falls due at a place on the stream or at an event of the fake vault,
//! never at an instant. A failing run prints its seed and its plan. Tests assert outcomes; the port's disk work is on
//! real threads, so two runs of one seed need not make the same trace.

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use inkfold_evp::{HANDSHAKE, PROTO, SILENT, welcome_for};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;
use crate::attempts::{Connect, Notice as LinkNotice, keep_up};
use crate::link::tests::fakes::TICK;

const SEEDS: [u64; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const FIRST_MIX: u64 = 0xbf58_476d_1ce4_e5b9;
const SECOND_MIX: u64 = 0x94d0_49bb_1331_11eb;
const HELLO: [u8; 6] = [0, 0, 0, 2, 1, 1];
/// An `Ack` and a `Pong` on the wire.
const ACK_BYTES: u64 = 37;
const PONG_BYTES: u64 = 5;

/// `SplitMix64`, as `Window::spread` of `inkfold-evp` has it.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(GAMMA);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(FIRST_MIX);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(SECOND_MIX);
        mixed ^ (mixed >> 31)
    }

    /// `from..to`.
    fn between(&mut self, from: u64, to: u64) -> u64 {
        from + self.next() % (to - from)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// So many bytes of this connection have gone from the edge, or have come to it.
    FromEdge(u64),
    FromVault(u64),
    /// Events of the fake vault.
    Hello,
    Whole,
    Stored,
}

/// How `connect` answers while the network is not up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fail {
    Refused,
    Unanswered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repair {
    /// The held bytes come through.
    Through,
    /// The connection is reset.
    Cut,
    /// The test repairs it.
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Hold(Repair),
    Cut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    at: Place,
    then: Then,
    connect: Fail,
    /// Until the repair, on the paused clock.
    after: Duration,
}

fn step(rng: &mut Rng, at: Place, then: Then) -> Step {
    let connect = [Fail::Refused, Fail::Unanswered][usize::from(rng.next() & 1 == 1)];
    let after = seconds(rng.between(0, 300));
    Step {
        at,
        then,
        connect,
        after,
    }
}

#[derive(Default)]
struct Conn {
    from_edge: u64,
    from_vault: u64,
    dead: bool,
    welcome: u64,
    acks: u64,
    /// The records that the vault began to read, and for each that it answered the bytes up to that `Ack`.
    seen: Vec<(Key, Option<u64>)>,
}

#[derive(Default)]
struct State {
    plan: VecDeque<Step>,
    held: bool,
    down: Option<Fail>,
    conns: Vec<Conn>,
    wakers: Vec<Waker>,
    /// The steps that fell due, and when.
    fired: Vec<(Step, Instant)>,
    /// When each attempt began.
    attempts: Vec<Instant>,
    /// Wires that exist now.
    live: usize,
    most_live: usize,
    cuts: usize,
    /// For each record: how often it came whole, and how many connections ended while it had no answer.
    arrived: BTreeMap<Key, usize>,
    unanswered: BTreeMap<Key, usize>,
    /// How often the vault's commit said that a record was new.
    new: BTreeMap<Key, usize>,
    ended: Vec<(End, Instant)>,
    broken: bool,
}

struct Inner {
    world: Arc<World>,
    state: Mutex<State>,
    changed: Notify,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake(&self, state: &mut State) {
        state.wakers.drain(..).for_each(Waker::wake);
        self.changed.notify_waiters();
    }

    fn reset(state: &mut State) {
        state.cuts += 1;
        for conn in &mut state.conns {
            conn.dead = true;
        }
    }

    fn fire(self: &Arc<Self>, state: &mut State) {
        let step = state.plan.pop_front().unwrap();
        state.fired.push((step, Instant::now()));
        state.down = Some(step.connect);
        match step.then {
            Then::Hold(repair) => {
                state.held = true;
                if repair != Repair::Never {
                    self.repair_after(step.after, repair == Repair::Cut);
                }
            }
            Then::Cut => {
                Self::reset(state);
                self.repair_after(step.after, false);
            }
        }
        self.wake(state);
    }

    fn repair_after(self: &Arc<Self>, after: Duration, reset: bool) {
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = Guard(Arc::clone(&inner));
            sleep(after).await;
            inner.repair(reset);
        });
    }

    fn repair(&self, reset: bool) {
        self.world.check();
        let mut state = self.state();
        if reset {
            Self::reset(&mut state);
        }
        state.held = false;
        state.down = None;
        self.wake(&mut state);
    }

    /// An event of the fake vault. Whether the connection is gone now.
    fn event(self: &Arc<Self>, at: usize, place: Place) -> bool {
        let mut state = self.state();
        if state.plan.front().is_some_and(|step| step.at == place) {
            self.fire(&mut state);
        }
        state.conns[at].dead
    }

    async fn until_dead(&self, at: usize) {
        loop {
            let changed = self.changed.notified();
            if self.state().conns[at].dead {
                return;
            }
            changed.await;
        }
    }
}

/// A failed assertion in a task of the fake must fail the test, not only end the task.
struct Guard(Arc<Inner>);

impl Drop for Guard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.state().broken = true;
            self.0.changed.notify_waiters();
        }
    }
}

#[derive(Clone)]
struct Net(Arc<Inner>);

impl Net {
    fn new(world: &Arc<World>, plan: impl IntoIterator<Item = Step>) -> Self {
        let state = State {
            plan: plan.into_iter().collect(),
            ..State::default()
        };
        Self(Arc::new(Inner {
            world: Arc::clone(world),
            state: Mutex::new(state),
            changed: Notify::new(),
        }))
    }

    fn cut(&self, connect: Fail) {
        let mut state = self.0.state();
        Inner::reset(&mut state);
        state.down = Some(connect);
        self.0.wake(&mut state);
    }

    async fn broken(&self) {
        loop {
            let changed = self.0.changed.notified();
            if self.0.state().broken {
                return;
            }
            changed.await;
        }
    }

    /// Each record arrived at most once more than there were connections that ended while it had no answer.
    fn check_arrivals(&self) {
        let state = self.0.state();
        assert!(!state.broken, "the fake failed");
        assert_eq!(state.most_live, 1, "two live connections at once");
        for (key, arrived) in &state.arrived {
            let lost = state.unanswered.get(key).copied().unwrap_or_default();
            assert!(
                *arrived <= 1 + lost,
                "a record arrived {arrived} times, {lost} lost answers"
            );
        }
    }
}

impl Connect for Net {
    type Stream = Wire;

    async fn connect(&self) -> std::io::Result<Wire> {
        let (edge, end) = duplex(PIPE);
        let at = {
            let mut state = self.0.state();
            state.attempts.push(Instant::now());
            match state.down {
                None => {
                    state.conns.push(Conn::default());
                    state.live += 1;
                    state.most_live = state.most_live.max(state.live);
                    Ok(state.conns.len() - 1)
                }
                Some(fail) => Err(fail),
            }
        };
        match at {
            Ok(at) => {
                tokio::spawn(vault_end(Arc::clone(&self.0), at, end));
                Ok(Wire {
                    net: Arc::clone(&self.0),
                    at,
                    pipe: edge,
                })
            }
            Err(Fail::Refused) => Err(ErrorKind::ConnectionRefused.into()),
            Err(Fail::Unanswered) => pending().await,
        }
    }
}

/// The edge's end of one connection. All that the network does, it does here.
struct Wire {
    net: Arc<Inner>,
    at: usize,
    pipe: DuplexStream,
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.net.state().live -= 1;
    }
}

impl Wire {
    /// How many bytes may pass now in the direction that `count` reads, or why none does.
    fn open(
        &self,
        context: &Context<'_>,
        place: impl Fn(Place) -> Option<u64>,
        count: impl Fn(&Conn) -> u64,
    ) -> Poll<std::io::Result<usize>> {
        let mut state = self.net.state();
        if state.conns[self.at].dead {
            return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        // Also while up, so that a cut wakes an idle connection.
        state.wakers.push(context.waker().clone());
        if state.held {
            return Poll::Pending;
        }
        let armed = state.plan.front().and_then(|step| place(step.at));
        let had = count(&state.conns[self.at]);
        let limit = armed.map_or(u64::MAX, |at| at.saturating_sub(had).max(1));
        Poll::Ready(Ok(usize::try_from(limit).unwrap_or(usize::MAX)))
    }

    fn passed(
        &self,
        bytes: usize,
        place: impl Fn(Place) -> Option<u64>,
        count: impl Fn(&mut Conn) -> &mut u64,
    ) {
        let mut state = self.net.state();
        let counter = count(&mut state.conns[self.at]);
        *counter += bytes as u64;
        let now = *counter;
        let armed = state.plan.front().and_then(|step| place(step.at));
        if armed.is_some_and(|at| now >= at) {
            self.net.fire(&mut state);
        }
    }
}

fn of_edge(place: Place) -> Option<u64> {
    match place {
        Place::FromEdge(at) => Some(at),
        _ => None,
    }
}

fn of_vault(place: Place) -> Option<u64> {
    match place {
        Place::FromVault(at) => Some(at),
        _ => None,
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let limit = match self.open(context, of_edge, |conn| conn.from_edge) {
            Poll::Ready(Ok(limit)) => limit.min(bytes.len()),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let written = Pin::new(&mut self.pipe).poll_write(context, &bytes[..limit]);
        if let Poll::Ready(Ok(written)) = written {
            self.passed(written, of_edge, |conn| &mut conn.from_edge);
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.open(context, of_edge, |conn| conn.from_edge)
            .map_ok(|_| ())
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(context)
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let limit = match self.open(context, of_vault, |conn| conn.from_vault) {
            Poll::Ready(Ok(limit)) => limit.min(buffer.remaining()),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let mut room = vec![0; limit];
        let mut part = ReadBuf::new(&mut room);
        let read = Pin::new(&mut self.pipe).poll_read(context, &mut part);
        if matches!(read, Poll::Ready(Ok(()))) {
            buffer.put_slice(part.filled());
            self.passed(part.filled().len(), of_vault, |conn| &mut conn.from_vault);
        }
        read
    }
}

/// The vault's end of one connection, until it ends or is reset.
async fn vault_end(net: Arc<Inner>, at: usize, stream: DuplexStream) {
    let _guard = Guard(Arc::clone(&net));
    select! {
        biased;
        () = net.until_dead(at) => {}
        () = serve(&net, at, stream) => {}
    }
    // Whose answer the edge did not get whole.
    let mut state = net.state();
    let conn = &state.conns[at];
    let lost: Vec<Key> = conn
        .seen
        .iter()
        .filter(|(_, ack)| ack.is_none_or(|end| end > conn.from_vault))
        .map(|(key, _)| *key)
        .collect();
    for key in lost {
        *state.unanswered.entry(key).or_default() += 1;
    }
}

async fn serve(net: &Arc<Inner>, at: usize, mut stream: DuplexStream) {
    let mut hello = [0; HELLO.len()];
    if stream.read_exact(&mut hello).await.is_err() {
        return;
    }
    assert_eq!(hello, HELLO);
    if net.event(at, Place::Hello) {
        return;
    }
    let welcome = bytes(VaultToEdge::Welcome(welcome_for(PROTO, PROTO)));
    net.state().conns[at].welcome = welcome.len() as u64;
    let mut vault = Vault::new(stream, &net.world);
    vault.say(&welcome).await;
    loop {
        let whole = match vault.frame().await {
            None => return,
            Some(Got::Deliver(key, whole)) => {
                // After a file is gone, its record never comes again.
                assert!(
                    net.world.dir.file(key).exists(),
                    "a record came after its file was gone"
                );
                net.state().conns[at].seen.push((key, None));
                whole
            }
            Some(Got::Piece(whole)) => whole,
            Some(Got::Ping) => {
                vault.say(&pong()).await;
                false
            }
            Some(Got::Stop) => panic!("a record was stopped"),
        };
        if !whole {
            continue;
        }
        let key = net.state().conns[at].seen.last().unwrap().0;
        *net.state().arrived.entry(key).or_default() += 1;
        if net.event(at, Place::Whole) {
            return;
        }
        if vault.commit(key) {
            *net.state().new.entry(key).or_default() += 1;
        }
        if net.event(at, Place::Stored) {
            return;
        }
        answer(net, at, &mut vault, key).await;
    }
}

/// Writes the `Ack`. The rule beside `World::check`, which cannot see a commit that follows at once: none for a record
/// that is not stored.
async fn answer(net: &Inner, at: usize, vault: &mut Vault, key: Key) {
    assert!(
        net.world.vault.lock().unwrap().contains(&key),
        "an Ack before the commit"
    );
    {
        let mut state = net.state();
        let conn = &mut state.conns[at];
        conn.acks += 1;
        let end = conn.welcome + conn.acks * ACK_BYTES + vault.pings as u64 * PONG_BYTES;
        conn.seen.last_mut().unwrap().1 = Some(end);
    }
    vault.ack(key).await;
}

/// Runs `keep_up` over the real port and this network while `work` runs.
async fn linked<T>(edge: &Edge, link: &mut Link, net: &Net, work: impl Future<Output = T>) -> T {
    let notice = |notice| {
        if let LinkNotice::Ended(ended) = notice {
            net.0.state().ended.push((ended.why, Instant::now()));
        }
    };
    edge.beside_work(async {
        select! {
            up = keep_up(link, net, &edge.port, HANDSHAKE, &notice) => match up {
                Ok(never) => match never {},
                Err(stopped) => panic!("{stopped:?}"),
            },
            () = net.broken() => panic!("the fake failed"),
            done = soon(work) => done,
        }
    })
    .await
}

/// Everything is delivered, deleted and booked.
async fn all_done(edge: &Edge) {
    until(|| {
        edge.world.is_done() && {
            let book = edge.port.shared.book();
            book.offered.is_empty() && book.owed.is_empty()
        }
    })
    .await;
    // The vaults of the connections that ended have done their accounts.
    sleep(seconds(1)).await;
}

/// The five places of the card.
fn places(rng: &mut Rng) -> [Place; 5] {
    let welcome = bytes(VaultToEdge::Welcome(welcome_for(PROTO, PROTO))).len() as u64;
    [
        Place::Hello,
        Place::FromVault(welcome),
        // Inside the bytes of the records, of 150,000 and 900: nearly always in a body.
        Place::FromEdge(rng.between(300, 140_000)),
        Place::Whole,
        Place::Stored,
    ]
}

fn partition_plan(seed: u64) -> Vec<Step> {
    let mut rng = Rng(seed);
    let mut plan = Vec::new();
    for place in places(&mut rng) {
        for repair in [Repair::Through, Repair::Cut] {
            plan.push(step(&mut rng, place, Then::Hold(repair)));
        }
    }
    plan
}

#[test]
fn a_partition_at_each_step_of_a_record_loses_nothing() {
    for seed in SEEDS {
        let plan = partition_plan(seed);
        let edge = Edge::start(World::new());
        for (case, step) in (0u16..).zip(plan) {
            eprintln!("seed {seed}: {step:?}");
            let net = Net::new(&edge.world, [step]);
            // Each case has a runtime of its own, and so a window of its own.
            let mut link = new_link();
            paused(async {
                let records = [(key(case * 2, 1), 150_000), (key(case * 2 + 1, 1), 900)];
                edge.store(records);
                linked(&edge, &mut link, &net, all_done(&edge)).await;
            });
            net.check_arrivals();
            let state = net.0.state();
            assert_eq!(state.fired.len(), 1, "the place was not reached");
            let cut = step.then == Then::Hold(Repair::Cut);
            assert_eq!(state.cuts, usize::from(cut), "the repair");
            assert!(!cut || state.conns.len() >= 2, "no new connection");
        }
        assert_eq!(edge.notices(), []);
    }
}

struct Outage {
    connect: Fail,
    /// When, from the start of the outage, each record is stored.
    stores: Vec<u64>,
}

const THREE_DAYS: u64 = 3 * 86_400;

fn outage_plan(seed: u64) -> (Vec<u64>, bool) {
    let mut rng = Rng(seed);
    let mut stores: Vec<u64> = (0..8).map(|_| rng.between(0, THREE_DAYS)).collect();
    stores.sort_unstable();
    (stores, rng.next() & 1 == 1)
}

fn outage(seed: u64) -> Outage {
    let (stores, silent) = outage_plan(seed);
    let connect = if silent {
        Fail::Unanswered
    } else {
        Fail::Refused
    };
    Outage { connect, stores }
}

#[test]
fn a_vault_that_is_away_for_three_days_gets_every_record_afterwards() {
    for seed in SEEDS {
        let Outage { connect, stores } = outage(seed);
        eprintln!("seed {seed}: {connect:?}, stores at {stores:?}");
        let edge = Edge::start(World::new());
        let net = Net::new(&edge.world, []);
        let mut link = new_link();
        paused(async {
            edge.store([(key(0, 1), 5000)]);
            linked(&edge, &mut link, &net, async {
                all_done(&edge).await;
                // The link was up, and now the vault is away.
                net.cut(connect);
                let had = net.0.state().attempts.len();
                let began = Instant::now();
                for (record, at) in (1u16..).zip(&stores) {
                    tokio::time::sleep_until(began + seconds(*at)).await;
                    edge.store([(key(record, 1), 5000)]);
                }
                tokio::time::sleep_until(began + seconds(THREE_DAYS)).await;
                // A link was up, so the first attempt comes 5 s after the loss: at 5, 15, 35, 75, 155, 315 and 635 s
                // and then every 600 s, the longest wait. An unanswered attempt takes 30 s more.
                let attempts = net.0.state().attempts.len() - had;
                assert_eq!(attempts, if connect == Fail::Refused { 437 } else { 417 });
                net.0.repair(false);
                all_done(&edge).await;
                // A link that came up sets the wait back: a short outage has five attempts, answered or not.
                net.cut(connect);
                let had = net.0.state().attempts.len();
                sleep(seconds(300)).await;
                let attempts = net.0.state().attempts.len() - had;
                assert_eq!(attempts, 5, "attempts in 300 s");
                edge.store([(key(100, 1), 5000)]);
                net.0.repair(false);
                all_done(&edge).await;
            })
            .await;
        });
        net.check_arrivals();
        assert_eq!(edge.world.vault.lock().unwrap().len(), 10);
        assert_eq!(edge.notices(), []);
    }
}

#[test]
fn a_lost_ack_brings_a_duplicate_that_is_stored_once_and_then_deleted() {
    // At `Whole` the edge wrote the whole record and the vault stored nothing.
    for (lost, at) in [(1, Place::Whole), (1, Place::Stored), (2, Place::Stored)] {
        let edge = Edge::start(World::new());
        let cut = Step {
            at,
            then: Then::Cut,
            connect: Fail::Refused,
            after: Duration::ZERO,
        };
        eprintln!("{lost} lost answers: {cut:?}");
        let net = Net::new(&edge.world, std::iter::repeat_n(cut, lost));
        let mut link = new_link();
        let record = key(1, 1);
        paused(async {
            edge.store([(record, 70_000)]);
            linked(&edge, &mut link, &net, async {
                all_done(&edge).await;
                // Nothing goes on being sent behind the `Ack`.
                sleep(seconds(3600)).await;
            })
            .await;
        });
        net.check_arrivals();
        let state = net.0.state();
        assert_eq!(state.arrived[&record], lost + 1);
        assert_eq!(state.unanswered[&record], lost);
        assert_eq!(state.new[&record], 1);
        assert_eq!(state.fired.len(), lost);
        assert!(edge.world.dir.is_empty());
        assert_eq!(edge.notices(), []);
    }
}

fn load_plan(seed: u64) -> (Vec<usize>, Vec<Step>) {
    let mut rng = Rng(seed);
    let sizes: Vec<usize> = (0..rng.between(6, 13))
        .map(|_| usize::try_from(rng.between(1, 200_000)).unwrap())
        .collect();
    let plan = (0..rng.between(6, 13))
        .map(|_| {
            let place = if rng.next().trailing_zeros() >= 2 {
                Place::FromVault(rng.between(1, 8 + 3 * ACK_BYTES))
            } else {
                Place::FromEdge(rng.between(1, 300_000))
            };
            let mut cut = step(&mut rng, place, Then::Cut);
            cut.after = seconds(rng.between(0, 60));
            cut
        })
        .collect();
    (sizes, plan)
}

#[test]
fn repeated_reconnects_under_load_deliver_each_record() {
    let mut cuts = 0;
    for seed in SEEDS {
        let (sizes, plan) = load_plan(seed);
        eprintln!("seed {seed}: sizes {sizes:?}, plan {plan:?}");
        let edge = Edge::start(World::new());
        let net = Net::new(&edge.world, plan);
        let mut link = new_link();
        paused(async {
            let records = (0u16..).zip(&sizes);
            edge.store(records.map(|(record, size)| (key(record, 1), *size)));
            linked(&edge, &mut link, &net, all_done(&edge)).await;
        });
        net.check_arrivals();
        let state = net.0.state();
        assert!(state.conns.len() > state.cuts, "a cut ended no connection");
        cuts += state.cuts;
        assert_eq!(edge.notices(), []);
    }
    // Not all places are reached, but most runs are cut several times.
    assert!(cuts >= 3 * SEEDS.len(), "{cuts} cuts");
}

/// Whole records whose answer is held. A place in the middle of a body would leave a write that waits, which is
/// `End::Stuck` and not `End::Silent`.
fn silent_plan(seed: u64) -> (usize, Step) {
    let mut rng = Rng(seed);
    let size = usize::try_from(rng.between(1, 200_000)).unwrap();
    let place = [Place::Whole, Place::Stored][usize::from(rng.next() & 1 == 1)];
    (size, step(&mut rng, place, Then::Hold(Repair::Never)))
}

#[test]
fn a_held_network_ends_the_link_at_its_silent_time() {
    for seed in SEEDS {
        let (size, hold) = silent_plan(seed);
        eprintln!("seed {seed}: size {size}, {hold:?}");
        let edge = Edge::start(World::new());
        let net = Net::new(&edge.world, [hold]);
        let mut link = new_link();
        paused(async {
            edge.store([(key(1, 1), size)]);
            linked(&edge, &mut link, &net, async {
                until(|| !net.0.state().fired.is_empty()).await;
                // The last byte of the record went at the instant of the hold.
                let since = net.0.state().fired[0].1;
                tokio::time::sleep_until(since + SILENT - TICK).await;
                assert_eq!(net.0.state().ended, []);
                tokio::time::sleep_until(since + SILENT + TICK).await;
                let ended: Vec<End> = net.0.state().ended.iter().map(|(why, _)| *why).collect();
                assert_eq!(ended, [End::Silent]);
                net.0.repair(false);
                all_done(&edge).await;
            })
            .await;
        });
        net.check_arrivals();
        assert_eq!(edge.notices(), []);
    }
}

#[test]
fn a_record_sent_three_times_into_silence_waits_before_its_fourth_sending() {
    let hold = Step {
        at: Place::Whole,
        then: Then::Hold(Repair::Never),
        connect: Fail::Refused,
        after: Duration::ZERO,
    };
    let edge = Edge::start(World::new());
    let net = Net::new(&edge.world, [hold; 3]);
    let mut link = new_link();
    let sendings = || -> usize { net.0.state().conns.iter().map(|conn| conn.seen.len()).sum() };
    paused(async {
        edge.store([(key(1, 1), 900)]);
        linked(&edge, &mut link, &net, async {
            for ended in 1..=3 {
                until(|| net.0.state().ended.len() == ended).await;
                net.0.repair(false);
            }
            let (why, since) = net.0.state().ended[2];
            assert_eq!((why, sendings()), (End::Silent, 3));
            // The record's third step is 20 s, spread from its half to its whole. The link's own wait is only 5 s.
            tokio::time::sleep_until(since + seconds(10) - TICK).await;
            assert_eq!(sendings(), 3, "sent again too soon");
            all_done(&edge).await;
            assert_eq!(sendings(), 4);
        })
        .await;
    });
    net.check_arrivals();
    assert_eq!(edge.notices(), []);
}

#[test]
fn the_plan_of_a_seed_is_the_same_twice() {
    for seed in SEEDS {
        assert_eq!(partition_plan(seed), partition_plan(seed));
        assert_eq!(outage_plan(seed), outage_plan(seed));
        assert_eq!(load_plan(seed), load_plan(seed));
        assert_eq!(silent_plan(seed), silent_plan(seed));
    }
    assert_ne!(partition_plan(1), partition_plan(2));
    assert_ne!(load_plan(1), load_plan(2));
    // A place means so many bytes and not one more, as the other end sees it.
    let world = Arc::new(World::new());
    for place in [Place::FromEdge(7), Place::FromVault(7)] {
        let hold = Step {
            at: place,
            then: Then::Hold(Repair::Never),
            connect: Fail::Refused,
            after: Duration::ZERO,
        };
        let net = Net::new(&world, [hold]);
        paused(async {
            let (edge, mut far) = duplex(PIPE);
            net.0.state().conns.push(Conn::default());
            net.0.state().live = 1;
            let mut wire = Wire {
                net: Arc::clone(&net.0),
                at: 0,
                pipe: edge,
            };
            let mut got = [0; 20];
            let read = if place == Place::FromEdge(7) {
                let more = timeout(seconds(1), wire.write_all(&[1; 20])).await;
                assert!(more.is_err());
                drop(wire);
                let mut all = Vec::new();
                far.read_to_end(&mut all).await.unwrap();
                all.len()
            } else {
                far.write_all(&[1; 20]).await.unwrap();
                let first = wire.read(&mut got).await.unwrap();
                let more = timeout(seconds(1), wire.read(&mut got)).await;
                assert!(more.is_err());
                first
            };
            assert_eq!(read, 7, "{place:?}");
        });
    }
}

#[test]
fn the_generator_is_splitmix64() {
    let mut rng = Rng(5);
    let mut state = 5u64;
    for _ in 0..4 {
        // The three steps of `Window::spread`, written out.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        assert_eq!(rng.next(), mixed ^ (mixed >> 31));
    }
}
