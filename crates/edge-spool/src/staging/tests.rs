//! Staging, on the listener, on real files, behind a seam that records each call and can let it fail, hang or panic
//! (card T15l2; the numbers are those of its tests).

use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;

use inkfold_evp::{SpoolToStaging, Stage, Staged, StagingRefusal, StagingToSpool};

use super::failures::settle;
use super::*;
use crate::staging::{self, Disk, START, Space, Start, Swept, Unnamed, space_limit, sweep};

const FULL: usize = 65_536;
const NO_ROOM: [u8; 6] = refused(1);
const FAILED: [u8; 6] = refused(3);

// The seam.

#[derive(Default)]
struct Planned {
    /// Each call, in order. A close says how many bytes of `S` were charged when the file was closed.
    calls: Mutex<Vec<String>>,
    plan: Mutex<Vec<(&'static str, Doing)>>,
    /// The name of the next file, if the test chooses it.
    name: Mutex<Option<String>>,
    /// The mode of the file when its name was removed.
    mode: Mutex<Option<u32>>,
    /// Every read finds the end of the file.
    ends_early: AtomicBool,
}

enum Doing {
    Fail(ErrorKind),
    Hang(Held),
    Panic,
}

/// A [`Planned`] for one connection's staging, with the count of `S`.
struct Seam {
    planned: Arc<Planned>,
    space: Arc<Space>,
}

impl Planned {
    fn plan(&self, call: &'static str, doing: Doing) {
        self.plan.lock().unwrap().push((call, doing));
    }

    fn call(&self, call: &str) -> io::Result<()> {
        // A planned hang on that thread would stop the clock and the guard of the test with it.
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "a call on the disk on the runtime's thread"
        );
        let doing = {
            let mut plan = self.plan.lock().unwrap();
            let found = plan.iter().position(|(name, _)| *name == call);
            found.map(|at| plan.remove(at).1)
        };
        match doing {
            None => Ok(()),
            Some(Doing::Fail(kind)) => Err(kind.into()),
            Some(Doing::Hang(held)) => {
                held.wait();
                Ok(())
            }
            Some(Doing::Panic) => panic!("planned by the test"),
        }
    }

    fn record(&self, call: &str) {
        self.calls.lock().unwrap().push(call.to_owned());
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn count(&self, call: &str) -> usize {
        self.calls()
            .iter()
            .filter(|name| name.starts_with(call))
            .count()
    }
}

struct Closing {
    file: Box<dyn Unnamed>,
    planned: Arc<Planned>,
    space: Arc<Space>,
}

impl Read for Closing {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.file.read(into)
    }
}

impl Write for Closing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for Closing {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.file.seek(to)
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.planned.call("close").ok();
        let charged = self.space.used();
        self.planned.record(&format!("close {charged}"));
    }
}

impl Disk for Seam {
    fn name(&self) -> String {
        self.planned.record("name");
        let chosen = self.planned.name.lock().unwrap().clone();
        chosen.unwrap_or_else(|| Real.name())
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn Unnamed>> {
        self.planned.record("create");
        self.planned.call("create")?;
        Ok(Box::new(Closing {
            file: Real.create(path)?,
            planned: Arc::clone(&self.planned),
            space: Arc::clone(&self.space),
        }))
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.planned.record("remove");
        let mode = fs::metadata(path)?.permissions().mode() & 0o7777;
        *self.planned.mode.lock().unwrap() = Some(mode);
        self.planned.call("remove")?;
        Real.remove(path)
    }

    fn write(&self, file: &mut dyn Unnamed, bytes: &[u8]) -> io::Result<()> {
        self.planned.record("write");
        self.planned.call("write")?;
        Real.write(file, bytes)
    }

    fn rewind(&self, file: &mut dyn Unnamed) -> io::Result<()> {
        self.planned.record("rewind");
        self.planned.call("rewind")?;
        Real.rewind(file)
    }

    fn read(&self, file: &mut dyn Unnamed, into: &mut [u8]) -> io::Result<usize> {
        self.planned.record("read");
        self.planned.call("read")?;
        if self.planned.ends_early.load(SeqCst) {
            return Ok(0);
        }
        Real.read(file, into)
    }
}

/// A listener whose staging goes through a seam.
struct World {
    dir: Dir,
    store: Arc<Faulty>,
    planned: Arc<Planned>,
    space: Arc<Space>,
}

impl World {
    fn new(limit: u64) -> Self {
        let dir = Dir::new();
        let store = Faulty::new(&dir);
        let planned = Arc::<Planned>::default();
        let space = Arc::new(Space::new(limit));
        *store.space.lock().unwrap() = Arc::clone(&space);
        *store.disk.lock().unwrap() = Arc::new(Seam {
            planned: Arc::clone(&planned),
            space: Arc::clone(&space),
        });
        Self {
            dir,
            store,
            planned,
            space,
        }
    }

    fn run(&self) -> Running {
        Running::new(&self.store)
    }

    fn with_places(&self, connections: u32) -> Running {
        let mut settings = settings();
        settings.connections = connections;
        Running::with(&self.store, settings)
    }

    /// No name in `staging` and nothing charged.
    fn is_clean(&self) {
        assert_eq!(self.dir.files("staging"), Vec::<PathBuf>::new());
        assert_eq!(self.space.used(), 0);
    }
}

// The frames.

fn data(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251).to_le_bytes()[0]).collect()
}

fn stage(bytes: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    StagingToSpool::Stage(Stage { bytes })
        .write(&mut frame)
        .unwrap();
    frame
}

/// The `Stage`s of one file.
fn stages(file: &[u8]) -> Vec<u8> {
    file.chunks(FULL).flat_map(stage).collect()
}

const READ_BACK: [u8; 5] = [0, 0, 0, 1, 0x26];

fn staged(bytes: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    SpoolToStaging::Staged(Staged { bytes })
        .write(&mut frame)
        .unwrap();
    frame
}

/// Asks for the file and hears it.
async fn read_back(client: &mut Client, file: &[u8]) {
    client.send(&READ_BACK).await;
    for chunk in file.chunks(FULL) {
        // Not `assert_eq`: a failure would print a frame.
        assert!(client.answer().await == staged(chunk), "another frame");
    }
}

/// A connection on which `file` is staged.
async fn staged_on(running: &Running, file: &[u8]) -> Client {
    let mut client = running.connect();
    client.send_and_wait(&stages(file)).await;
    client
}

/// The connection ends without one more byte.
async fn closes(client: &mut Client) {
    assert_eq!(client.answer().await, NOTHING);
    client.closed().await;
}

async fn past(time: Duration) {
    advance(time + MS).await;
}

// The tests.

#[test]
fn the_header_of_an_answer_is_that_of_the_codec() {
    assert_eq!(StagingRefusal::NoRoom as u8, 1);
    for length in [1, 127, 128, 16_383, 16_384, FULL - 1, FULL] {
        let file = data(length);
        let mut frame = staging::staged_header(length);
        frame.extend(&file);
        assert!(frame == staged(&file), "{length}");
    }
}

/// 6.
#[tokio::test(start_paused = true)]
async fn what_was_staged_comes_back() {
    let dir = Dir::new();
    // The real disk.
    let running = Running::new(&Faulty::new(&dir));
    for length in [33, FULL - 1, FULL, FULL + 1, 2 * FULL] {
        let file = data(length);
        let mut client = staged_on(&running, &file).await;
        read_back(&mut client, &file).await;
        read_back(&mut client, &file).await;
        client.end().await;
    }
    assert_eq!(dir.files("staging"), Vec::<PathBuf>::new());
}

/// 7.
#[tokio::test(start_paused = true)]
async fn inv_5_a_frame_out_of_order_closes() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let short = stage(&data(10));
    let closed_without_answer = async |frames: &[u8]| {
        let mut client = running.connect();
        client.send(frames).await;
        closes(&mut client).await;
        world.is_clean();
    };
    closed_without_answer(&[&*short, &short].concat()).await;
    closed_without_answer(&READ_BACK).await;
    // The frames of the hand-over, in both directions.
    let first_of_record = record(1, [1, 1, 1, 1]).remove(0);
    closed_without_answer(&[&*short, &first_of_record].concat()).await;
    closed_without_answer(&[&*first_of_record, &short].concat()).await;
    assert_eq!(world.dir.count(), (0, 0));

    // Behind a full `Stage`, so that only the `ReadBack` is in the way of the next one.
    let full = data(FULL);
    let mut client = staged_on(&running, &full).await;
    read_back(&mut client, &full).await;
    client.send(&short).await;
    closes(&mut client).await;
    world.is_clean();

    let mut client = staged_on(&running, &data(1)).await;
    for _ in 0..101 {
        read_back(&mut client, &data(1)).await;
    }
    client.send(&READ_BACK).await;
    closes(&mut client).await;
    world.is_clean();

    // 800 full ones and 12,816 bytes are the largest file.
    let full = stage(&data(FULL));
    let mut client = running.connect();
    for _ in 0..800 {
        client.send(&full).await;
    }
    client.send(&stage(&data(12_817))).await;
    closes(&mut client).await;
    world.is_clean();
}

/// 8.
#[tokio::test(start_paused = true)]
async fn inv_1_no_staged_byte_has_a_name() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let mut client = running.connect();
    let full = data(FULL);
    client.send_and_wait(&stage(&full)).await;
    assert_eq!(world.planned.calls(), ["name", "create", "remove", "write"]);
    assert_eq!(world.dir.files("staging"), Vec::<PathBuf>::new());
    client.send_and_wait(&stage(&full)).await;
    assert_eq!(world.planned.count("write"), 2);
    assert_eq!(world.dir.files("staging"), Vec::<PathBuf>::new());

    let (doing, mut hand) = hold(Doing::Hang);
    world.planned.plan("read", doing);
    client.send(&READ_BACK).await;
    hand.arrived().await;
    assert_eq!(world.dir.files("staging"), Vec::<PathBuf>::new());
    drop(hand);
    drop(client);

    // A name that cannot be removed: nothing is written.
    let world = World::new(u64::MAX);
    let running = world.run();
    world
        .planned
        .plan("remove", Doing::Fail(ErrorKind::PermissionDenied));
    let mut client = running.connect();
    client.send(&stage(&data(5))).await;
    assert_eq!(client.answer().await, FAILED);
    assert_eq!(world.planned.count("write"), 0);
    let [left] = &*world.dir.files("staging") else {
        panic!("not one file");
    };
    assert_eq!(fs::read(left).unwrap(), NOTHING);
}

/// 9.
#[test]
fn inv_5_the_budget_s_has_a_floor() {
    assert_eq!(space_limit(0), 209_766_464);
    assert_eq!(space_limit(209_766_464 * 8), 209_766_464);
    assert_eq!(space_limit(209_766_465 * 8), 209_766_465);
    assert_eq!(space_limit(8_000_000_000), 1_000_000_000);
}

/// 9.
#[tokio::test(start_paused = true)]
async fn inv_5_the_budget_s() {
    let world = World::new(100);
    let running = world.run();
    let first = staged_on(&running, &data(60)).await;
    let second = staged_on(&running, &data(40)).await;
    assert_eq!(world.space.used(), 100);
    let mut third = running.connect();
    third.send(&stage(&data(1))).await;
    assert_eq!(third.answer().await, NO_ROOM);
    // Nothing of it was written, and no file was made.
    assert_eq!(world.planned.count("create"), 2);
    assert_eq!(world.planned.count("write"), 2);
    drop(first);
    drop(second);
    third.end().await;
    until(|| world.space.used() == 0).await;
}

/// 9: given back after each way out, and only when the file is closed.
#[tokio::test(start_paused = true)]
async fn inv_5_what_is_charged_is_given_back_after_each_way_out() {
    let short = stage(&data(10));
    // A close by the session, a broken frame, a frame out of order, a deadline, a cut inside a frame, a refusal.
    for way in 0..6 {
        let world = World::new(100);
        let running = world.run();
        let mut client = staged_on(&running, &data(60)).await;
        assert_eq!(world.space.used(), 60);
        match way {
            0 => client.stream.shutdown().await.unwrap(),
            1 => client.send(&[0, 0, 0, 0]).await,
            2 => client.send(&short).await,
            3 => past(BETWEEN).await,
            4 => {
                client.send(&READ_BACK[..3]).await;
                client.stream.shutdown().await.unwrap();
            }
            _ => {
                world.planned.plan("rewind", Doing::Fail(ErrorKind::Other));
                client.send(&READ_BACK).await;
                assert_eq!(client.answer().await, FAILED);
                // Before the answer went out.
                assert_eq!(world.space.used(), 0, "{way}");
                client.stream.shutdown().await.unwrap();
            }
        }
        closes(&mut client).await;
        world.is_clean();
        assert_eq!(world.planned.calls().last().unwrap(), "close 60", "{way}");
    }
}

/// 10.
#[tokio::test(start_paused = true)]
async fn a_full_disk_ends_one_message() {
    for call in ["create", "remove", "write", "rewind", "read"] {
        for (kind, code) in [
            (ErrorKind::StorageFull, NO_ROOM),
            (ErrorKind::QuotaExceeded, NO_ROOM),
            (ErrorKind::PermissionDenied, FAILED),
        ] {
            let world = World::new(u64::MAX);
            let running = world.run();
            world.planned.plan(call, Doing::Fail(kind));
            let mut client = running.connect();
            client.send(&stage(&data(10))).await;
            if matches!(call, "rewind" | "read") {
                client.send(&READ_BACK).await;
            }
            assert_eq!(client.answer().await, code, "{call} {kind:?}");
            assert_eq!(world.space.used(), 0);
            client.end().await;
            // The next small one is staged, and a hand-over is stored.
            let mut next = staged_on(&running, &data(10)).await;
            read_back(&mut next, &data(10)).await;
            assert_eq!(running.hand_over(&two_records(1)).await, STORED);
        }
    }
}

/// 10.
#[tokio::test(start_paused = true)]
async fn a_refusal_is_read_by_a_session_that_still_sends() {
    let world = World::new(u64::MAX);
    let running = world.run();
    world
        .planned
        .plan("write", Doing::Fail(ErrorKind::StorageFull));
    let mut client = running.connect();
    let full = stage(&data(FULL));
    // More than the stream holds, so the listener has to read it.
    for _ in 0..20 {
        client.send(&full).await;
    }
    assert_eq!(client.answer().await, NO_ROOM);
    client.end().await;
}

/// 10.
#[tokio::test(start_paused = true)]
async fn a_stop_gives_code_3_and_a_planned_end_only_closes() {
    // While a call hangs.
    let world = World::new(u64::MAX);
    let running = world.run();
    let (doing, mut hand) = hold(Doing::Hang);
    world.planned.plan("write", doing);
    let mut client = running.connect();
    client.send(&stage(&data(10))).await;
    hand.arrived().await;
    running.stop.raise();
    assert_eq!(client.answer().await, FAILED);
    drop(hand);

    // Between two frames.
    let world = World::new(u64::MAX);
    let running = world.run();
    let mut client = staged_on(&running, &data(10)).await;
    running.stop.raise();
    assert_eq!(client.answer().await, FAILED);

    // A planned end.
    let world = World::new(u64::MAX);
    let running = world.run();
    let mut client = staged_on(&running, &data(10)).await;
    assert_eq!(running.quit().await, Ended::Quit);
    closes(&mut client).await;
    world.is_clean();

    // A planned end while a `Staged` is on its way to a session that does not take it.
    let world = World::new(u64::MAX);
    let running = world.run();
    let mut client = running.connect_with(100, Some(UID));
    client.send_and_wait(&stage(&data(1000))).await;
    client.send(&READ_BACK).await;
    until(|| client.seen.stuck.load(SeqCst)).await;
    running.quit.send(()).unwrap();
    // At once, and not only when the frame's time is over.
    until(|| world.space.used() == 0).await;
    settle().await;
    assert!(client.is_closed());
    assert_eq!(busy(running.listening).await.unwrap(), Ended::Quit);
}

/// 10: it touched no record.
#[tokio::test(start_paused = true)]
async fn a_panic_ends_one_connection_and_not_the_spool() {
    for call in ["create", "write", "read"] {
        let world = World::new(u64::MAX);
        let running = world.run();
        world.planned.plan(call, Doing::Panic);
        let mut client = running.connect();
        client
            .send(&[stage(&data(10)), READ_BACK.to_vec()].concat())
            .await;
        assert_eq!(client.answer().await, FAILED, "{call}");
        assert_eq!(world.space.used(), 0);
        assert!(!running.stop.is_raised());
        assert_eq!(running.hand_over(&two_records(1)).await, STORED);
    }
}

/// 10: "if no thread starts: code 3".
#[tokio::test(start_paused = true)]
async fn a_staging_thread_that_cannot_start_is_code_3() {
    let world = World::new(u64::MAX);
    let frame = stage(&data(10));
    let (mut client, mut stream) = Client::new(1 << 20);
    client.send(&frame[5..]).await;
    let permit = || Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let (staging, settings, stop) = (world.store.staging(), settings(), Stop::new());
    let place = Arc::new((permit(), permit()));
    // Held: a sender that is gone says that the service ends.
    let quitting = watch::Sender::new(false);
    let over = staging::converse(
        &staging,
        &settings,
        |_| Err(ErrorKind::WouldBlock.into()),
        &stop,
        quitting.subscribe(),
        &mut stream,
        &place,
        (frame[..5].to_vec(), Instant::now() + FRAME),
    );
    assert!(busy(over).await == Some(SpoolRefusal::Failed));
    assert_eq!(world.planned.calls(), Vec::<String>::new());
}

/// Deliverable 10: a file that gives fewer bytes than were counted is code 3.
#[tokio::test(start_paused = true)]
async fn a_file_with_fewer_bytes_than_counted_is_code_3() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let mut client = staged_on(&running, &data(10)).await;
    world.planned.ends_early.store(true, SeqCst);
    client.send(&READ_BACK).await;
    assert_eq!(client.answer().await, FAILED);
    client.end().await;
    world.is_clean();
}

/// 11: the first frame has one time for all of it, from `accept`, also when its kind is known late.
#[tokio::test(start_paused = true)]
async fn inv_5_the_first_frame_has_one_time_from_accept() {
    const LAST: Duration = Duration::from_secs(1);
    for frame in [stage(&data(10)), two_records(1)[0].clone()] {
        let world = World::new(u64::MAX);
        let running = world.run();
        let mut client = running.connect();
        client.send_and_wait(&frame[..4]).await;
        advance(FRAME.saturating_sub(LAST)).await;
        client.send_and_wait(&frame[4..5]).await;
        advance(before(LAST)).await;
        settle().await;
        assert!(!client.is_closed());
        past(MS).await;
        settle().await;
        assert!(client.is_closed());
        closes(&mut client).await;
        world.is_clean();
    }
}

/// 11.
#[tokio::test(start_paused = true)]
async fn inv_5_a_frame_that_has_begun_has_thirty_seconds() {
    let world = World::new(u64::MAX);
    let running = world.run();

    // No first frame, and a first one that is not whole: its header counts in the same time.
    for sent in [0, 3, 5] {
        let mut client = running.connect();
        client.send_and_wait(&stage(&data(10))[..sent]).await;
        advance(before(FRAME)).await;
        settle().await;
        assert!(!client.is_closed(), "{sent}");
        past(MS).await;
        closes(&mut client).await;
    }

    // A later `Stage`: the time runs from its first byte, and not from the end of the one before.
    let file = data(FULL);
    let mut client = staged_on(&running, &file).await;
    advance(Duration::from_secs(100)).await;
    client.send_and_wait(&stage(&file)[..1]).await;
    advance(before(FRAME)).await;
    client.send_and_wait(&stage(&file)[1..]).await;
    client.send_and_wait(&stage(&file)[..100]).await;
    advance(before(FRAME)).await;
    settle().await;
    assert!(!client.is_closed());
    past(MS).await;
    closes(&mut client).await;
    world.is_clean();

    // A `Staged` that the session does not take.
    let mut client = running.connect_with(100, Some(UID));
    client.send_and_wait(&stage(&data(1000))).await;
    client.send(&READ_BACK).await;
    until(|| client.seen.stuck.load(SeqCst)).await;
    advance(before(FRAME)).await;
    settle().await;
    assert!(!client.is_closed());
    past(MS).await;
    client.closed().await;
    world.is_clean();
}

/// 11.
#[tokio::test(start_paused = true)]
async fn inv_5_the_wait_between_two_frames_has_a_bound() {
    for after_a_read_back in [false, true] {
        let world = World::new(u64::MAX);
        let running = world.run();
        let mut client = staged_on(&running, &data(10)).await;
        if after_a_read_back {
            advance(Duration::from_secs(1000)).await;
            read_back(&mut client, &data(10)).await;
        }
        client.waited_for().await;
        advance(before(BETWEEN)).await;
        settle().await;
        assert!(!client.is_closed());
        past(MS).await;
        closes(&mut client).await;
        world.is_clean();
    }
}

/// 12.
#[tokio::test(start_paused = true)]
async fn inv_5_one_kind_never_takes_the_place_of_the_other() {
    let world = World::new(u64::MAX);
    let running = world.with_places(1);
    let staging = staged_on(&running, &data(10)).await;
    assert_eq!(running.hand_over(&two_records(1)).await, STORED);
    let mut more = running.connect();
    more.send(&stage(&data(10))).await;
    closes(&mut more).await;
    drop(staging);

    let world = World::new(u64::MAX);
    let running = world.with_places(1);
    let mut hand_over = running.connect();
    hand_over.send_and_wait(&two_records(1)[0]).await;
    let staging = staged_on(&running, &data(10)).await;
    let mut more = running.connect();
    more.send(&two_records(3)[0]).await;
    closes(&mut more).await;
    drop((hand_over, staging));
}

/// 12: a silent connection is of no kind. As many of them as one kind has places leave each kind all of its own.
#[tokio::test(start_paused = true)]
async fn inv_5_a_silent_connection_takes_no_place_of_a_kind() {
    for hand_overs in [false, true] {
        let world = World::new(u64::MAX);
        let running = world.with_places(2);
        let silent = [running.connect(), running.connect()];
        for client in &silent {
            client.waited_for().await;
        }
        let mut both = Vec::new();
        for number in 0..2 {
            let mut client = running.connect();
            let frame = if hand_overs {
                two_records(2 * number)[0].clone()
            } else {
                stage(&data(10))
            };
            client.send_and_wait(&frame).await;
            assert!(!client.is_closed(), "{hand_overs} {number}");
            both.push(client);
        }
    }
}

/// 12.
#[tokio::test(start_paused = true)]
async fn listen_ends_only_after_the_last_file_is_gone() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let (doing, mut hand) = hold(Doing::Hang);
    world.planned.plan("close", doing);
    let client = staged_on(&running, &data(10)).await;
    running.quit.send(()).unwrap();
    hand.arrived().await;
    settle().await;
    assert!(!running.listening.is_finished());
    drop(hand);
    assert_eq!(busy(running.listening).await.unwrap(), Ended::Quit);
    drop(client);
    world.is_clean();
}

/// 12: a silent connection counts for the sum. When that is full, either kind is refused at `accept`.
#[tokio::test(start_paused = true)]
async fn inv_5_a_full_sum_refuses_either_kind_at_accept() {
    let world = World::new(u64::MAX);
    let running = world.with_places(2);
    let silent = [running.connect(), running.connect()];
    for client in &silent {
        client.waited_for().await;
    }
    let staging = [
        staged_on(&running, &data(10)).await,
        staged_on(&running, &data(10)).await,
    ];
    for frame in [two_records(1)[0].clone(), stage(&data(10))] {
        let mut more = running.connect();
        more.send(&frame).await;
        closes(&mut more).await;
        assert_eq!(more.seen.read.load(SeqCst), 0);
    }
    drop((silent, staging));
}

/// Two files at once, each read back on its own connection.
#[tokio::test(start_paused = true)]
async fn two_files_at_once_stay_apart() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let first = data(FULL + 1);
    let second: Vec<u8> = first.iter().map(|byte| !byte).collect();
    let mut one = staged_on(&running, &first).await;
    let mut two = staged_on(&running, &second).await;
    read_back(&mut one, &first).await;
    read_back(&mut two, &second).await;
    read_back(&mut one, &first).await;
}

/// 12: a connection that is closing still counts for its kind.
#[tokio::test(start_paused = true)]
async fn a_place_of_a_kind_counts_until_the_file_is_gone() {
    let world = World::new(u64::MAX);
    let running = world.with_places(1);
    let (doing, mut hand) = hold(Doing::Hang);
    world.planned.plan("close", doing);
    let first = staged_on(&running, &data(10)).await;
    drop(first);
    hand.arrived().await;
    let mut next = running.connect();
    next.send(&stage(&data(10))).await;
    closes(&mut next).await;
    drop(hand);
    until(|| world.space.used() == 0).await;
    settle().await;
    let mut served = staged_on(&running, &data(10)).await;
    read_back(&mut served, &data(10)).await;
}

/// 14.
#[tokio::test(start_paused = true)]
async fn a_session_that_dies_leaves_nothing() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let conversation = [stage(&data(3)), READ_BACK.to_vec()].concat();
    for cut in 0..=conversation.len() {
        let mut client = running.connect();
        client.send(&conversation[..cut]).await;
        client.stream.shutdown().await.unwrap();
        while client.answer().await != NOTHING {}
        client.closed().await;
        world.is_clean();
    }
}

/// 19.
#[tokio::test(start_paused = true)]
async fn a_connection_without_a_byte_of_a_message_leaves_no_file() {
    let world = World::new(u64::MAX);
    let running = world.with_places(1);
    let frame = stage(&data(3));
    for cut in 0..frame.len() {
        let mut client = running.connect();
        client.send(&frame[..cut]).await;
        client.stream.shutdown().await.unwrap();
        closes(&mut client).await;
    }
    let mut client = running.connect();
    client.send(&READ_BACK).await;
    closes(&mut client).await;
    assert_eq!(world.planned.calls(), Vec::<String>::new());
    world.is_clean();
    // The places are free again.
    let mut client = staged_on(&running, &data(3)).await;
    read_back(&mut client, &data(3)).await;
}

/// 18.
#[tokio::test(start_paused = true)]
async fn inv_1_only_a_free_name_is_taken() {
    let world = World::new(u64::MAX);
    let running = world.run();
    let staging = world.dir.0.join("staging");
    let outside = world.dir.0.join("outside");
    fs::write(&outside, "outside").unwrap();
    fs::write(staging.join("file"), "file").unwrap();
    std::os::unix::fs::symlink(&outside, staging.join("link")).unwrap();
    for name in ["file", "link"] {
        *world.planned.name.lock().unwrap() = Some(name.to_owned());
        let mut client = running.connect();
        client.send(&stage(&data(3))).await;
        assert_eq!(client.answer().await, FAILED, "{name}");
        client.end().await;
    }
    assert_eq!(world.planned.count("write"), 0);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "outside");
    assert_eq!(fs::read_to_string(staging.join("file")).unwrap(), "file");
    assert_eq!(fs::read_link(staging.join("link")).unwrap(), outside);

    *world.planned.name.lock().unwrap() = Some("free".to_owned());
    let client = staged_on(&running, &data(3)).await;
    assert_eq!(*world.planned.mode.lock().unwrap(), Some(0o600));
    assert!(!staging.join("free").exists());
    drop(client);
}

/// 16: of what staging does, only a refused connection and a panic have a line. `logged` checks each line for names and paths.
#[test]
fn inv_7_nothing_of_a_file_is_logged() {
    let lines = logged(module_path!(), "inv_7_nothing_of_a_file_is_logged", async {
        let world = World::new(100);
        let running = world.with_places(1);
        *world.planned.name.lock().unwrap() = Some("1234567890abcdef".to_owned());
        for call in ["create", "remove", "write", "rewind", "read"] {
            world
                .planned
                .plan(call, Doing::Fail(ErrorKind::StorageFull));
            let mut client = running.connect();
            client.send(&stage(&data(10))).await;
            client.send(&READ_BACK).await;
            assert_eq!(client.answer().await, NO_ROOM);
            client.end().await;
            for left in world.dir.files("staging") {
                fs::remove_file(left).unwrap();
            }
        }
        world.planned.plan("write", Doing::Panic);
        let mut client = running.connect();
        client.send(&stage(&data(10))).await;
        assert_eq!(client.answer().await, FAILED);
        client.end().await;
        let holds = staged_on(&running, &data(10)).await;
        let mut more = running.connect();
        more.send(&stage(&data(10))).await;
        closes(&mut more).await;
        drop(holds);
    });
    // The panic has the line of every panic, which names the source and nothing else.
    let [panic, refused] = &*lines else {
        panic!("not two lines: {lines:?}");
    };
    assert!(panic.contains(r#"message="panic" file="#), "{panic}");
    assert!(refused.contains(r#"message="refused""#), "{refused}");
    assert!(lines.iter().all(|line| !line.contains("1234567890abcdef")));
}

/// 15: the sweep by itself. The starts that it ends are in the tests of the service.
#[test]
fn inv_7_the_sweep_removes_regular_files_only() {
    let dir = Dir::new();
    let staging = dir.0.join("staging");
    let outside = dir.0.join("outside");
    fs::write(&outside, "outside").unwrap();
    for name in ["a", "b"] {
        fs::write(staging.join(name), "x").unwrap();
    }
    fs::create_dir(staging.join("d")).unwrap();
    std::os::unix::fs::symlink(&outside, staging.join("l")).unwrap();
    assert_eq!(
        sweep(&dir.0, START),
        Some(Swept {
            removed: 2,
            left: 2
        })
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "outside");
    assert!(staging.join("l").is_symlink());

    let other_disk = Start {
        device: |path| Ok(u64::from(path.ends_with("staging"))),
        ..START
    };
    assert_eq!(sweep(&dir.0, other_disk), None);
    fs::write(staging.join("c"), "x").unwrap();
    let stuck = Start {
        remove: |_| Err(ErrorKind::PermissionDenied.into()),
        ..START
    };
    assert_eq!(sweep(&dir.0, stuck), None);

    fs::remove_dir_all(&staging).unwrap();
    assert_eq!(sweep(&dir.0, START), None);
    // Nobody makes it.
    assert!(!staging.exists());
    fs::write(&staging, "x").unwrap();
    assert_eq!(sweep(&dir.0, START), None);
    fs::remove_file(&staging).unwrap();
    std::os::unix::fs::symlink(dir.0.join("ready"), &staging).unwrap();
    assert_eq!(sweep(&dir.0, START), None);
}
