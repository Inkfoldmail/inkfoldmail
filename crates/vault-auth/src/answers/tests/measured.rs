//! Several callers at once, with the figures that SCR-062 and SCR-064 ask for. `--nocapture` shows them. The limits
//! asserted here are far above the figures and are not about the longest answer, so that a busy machine does not fail them.

use std::sync::atomic::AtomicBool;

use super::*;

/// What `vault-core` could allow for an answer. A figure of this test and of no text.
const IN_TIME: Duration = Duration::from_secs(5);

/// Shows the middle, the 99th of a hundred and the longest, and gives the second.
fn figures(what: &str, mut times: Vec<Duration>) -> Duration {
    times.sort_unstable();
    let last = times.len() - 1;
    let most = times[last * 99 / 100];
    println!(
        "{what}: {} answers, median {:?}, 99 % {most:?}, longest {:?}",
        times.len(),
        times[last / 2],
        times[last],
    );
    most
}

fn time(times: &mut Vec<Duration>, call: impl FnOnce() -> Got) -> Got {
    let began = Instant::now();
    let got = call();
    times.push(began.elapsed());
    got
}

#[test]
fn two_connections_that_refresh_with_one_token_at_once_leave_one_live_pair() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    for round in 0..50 {
        // The try that the last login took is back.
        vault.wait(450);
        let first = core.log_in(PHONE, NOW + round);
        let pairs = thread::scope(|scope| {
            let threads = [(); 2].map(|()| {
                scope.spawn(|| {
                    let mut core = vault.connect();
                    core.refresh(PHONE, &first.refresh, NOW + round).pair()
                })
            });
            threads.map(|thread| thread.join().unwrap())
        });
        let live = pairs.map(|pair| core.uses(&pair.access, NOW + round) == Got::Done);
        assert_eq!(live.iter().filter(|live| **live).count(), 1, "{round}");
    }
    assert_eq!(vault.counted("reused_tokens"), 0);
}

/// SCR-064, test 5c, with the two connections that one account may have.
#[test]
fn a_member_who_refreshes_without_pause_holds_up_nobody() {
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let busy = [core.log_in(PHONE, NOW), core.log_in(LAPTOP, NOW)];
    let other = core.log_in(STRANGER, NOW);

    let mut alone = Vec::new();
    for _ in 0..500 {
        time(&mut alone, || core.find_access(&other.access, NOW));
    }
    let ended = AtomicBool::new(false);
    let (reads, refreshes) = thread::scope(|scope| {
        let busy = [(PHONE, &busy[0]), (LAPTOP, &busy[1])].map(|(device, pair)| {
            let (vault, ended) = (&vault, &ended);
            scope.spawn(move || {
                let mut core = vault.connect();
                let mut refreshes = 0;
                // Always with the *replaced* token, which never meets the limit of 32.
                while !ended.load(SeqCst) {
                    core.refresh(device, &pair.refresh, NOW).pair();
                    refreshes += 1;
                }
                refreshes
            })
        });
        let mut reads = Vec::new();
        for _ in 0..2_000 {
            let found = time(&mut reads, || core.find_access(&other.access, NOW));
            assert!(matches!(found, Got::Access { .. }));
        }
        ended.store(true, SeqCst);
        let refreshes: u32 = busy.map(|thread| thread.join().unwrap()).iter().sum();
        (reads, refreshes)
    });
    figures("FindAccess alone", alone);
    let most = figures("FindAccess beside a busy member", reads);
    println!("the busy member refreshed {refreshes} times meanwhile");
    assert!(refreshes > 0);
    assert!(most < IN_TIME, "{most:?}");
}

/// The flood of SCR-062: what the proof cache lets one account do in 120 s, here without a pause. The others refresh,
/// use and look meanwhile.
#[test]
fn the_flood_of_one_account_is_borne() {
    const FLOOD: usize = 1_024;
    let place = Place::new();
    let vault = place.serve();
    let mut core = vault.connect();
    let first = core.log_in(PHONE, NOW);
    let other = core.log_in(STRANGER, NOW);
    core.refresh(PHONE, &first.refresh, NOW).pair();

    let ended = AtomicBool::new(false);
    let began = Instant::now();
    let (flood, took, writes, reads) = thread::scope(|scope| {
        let flood = scope.spawn(|| {
            let halves = thread::scope(|scope| {
                let halves = [(); 2].map(|()| {
                    scope.spawn(|| {
                        let mut core = vault.connect();
                        let mut times = Vec::new();
                        for _ in 0..FLOOD / 2 {
                            let answer =
                                time(&mut times, || core.refresh(PHONE, &first.refresh, NOW));
                            assert!(matches!(answer, Got::Pair(_)));
                        }
                        times
                    })
                });
                halves.map(|half| half.join().unwrap())
            });
            let took = began.elapsed();
            ended.store(true, SeqCst);
            (halves.concat(), took)
        });
        let writes = scope.spawn(|| {
            let mut core = vault.connect();
            let mut times = Vec::new();
            while !ended.load(SeqCst) {
                let answer = time(&mut times, || core.refresh(STRANGER, &other.refresh, NOW));
                assert!(matches!(answer, Got::Pair(_)));
                thread::sleep(Duration::from_millis(1));
            }
            times
        });
        let mut reads = Vec::new();
        while !ended.load(SeqCst) {
            time(&mut reads, || core.find_device(STRANGER));
            thread::sleep(Duration::from_millis(1));
        }
        let (flood, took) = flood.join().unwrap();
        (flood, took, writes.join().unwrap(), reads)
    });
    println!("the flood of {FLOOD} commits took {took:?}");
    figures("the flood itself", flood);
    let writes = figures("Refresh of another member", writes);
    let reads = figures("FindDevice of another member", reads);
    assert!(writes < IN_TIME && reads < IN_TIME);
    // It leaves nothing behind: the pair that was lost ends with each refresh.
    assert_eq!(place.count("refresh_token"), 4);
    assert_eq!(vault.counted("reused_tokens"), 0);
}
