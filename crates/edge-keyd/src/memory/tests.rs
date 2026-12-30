use super::*;

const NO_LIMIT: Option<u64> = None;

/// Every step as it should be, with the lowest limit that will do.
fn fine() -> ([bool; 3], [Option<u64>; 2], bool, Option<u64>) {
    ([true; 3], [Some(0); 2], true, Some(NEEDED))
}

#[test]
fn inv_1_each_step_that_is_refused_is_named() {
    for (number, refused) in [Refused::CoreLimit, Refused::Dumpable, Refused::Lock]
        .into_iter()
        .enumerate()
    {
        let (mut done, core, not_dumpable, limit) = fine();
        done[number] = false;
        assert_eq!(judge(done, core, not_dumpable, limit), Err(refused));
        let step = format!("step {}", number + 1);
        assert!(refused.to_string().contains(&step), "{refused}");
    }
    // The first one is named.
    let (_, core, not_dumpable, limit) = fine();
    assert_eq!(
        judge([false; 3], core, not_dumpable, limit),
        Err(Refused::CoreLimit)
    );
}

#[test]
fn inv_1_each_value_that_reads_back_wrong_is_refused() {
    let (done, core, not_dumpable, limit) = fine();
    assert_eq!(judge(done, core, not_dumpable, limit), Ok(()));
    assert_eq!(judge(done, core, not_dumpable, NO_LIMIT), Ok(()));
    for wrong in [
        [Some(1), Some(0)],
        [Some(0), Some(1)],
        [NO_LIMIT, Some(0)],
        [Some(0), NO_LIMIT],
    ] {
        assert_eq!(
            judge(done, wrong, not_dumpable, limit),
            Err(Refused::ReadBack)
        );
    }
    assert_eq!(judge(done, core, false, limit), Err(Refused::ReadBack));
    assert!(Refused::ReadBack.to_string().contains("step 4"));
    // One byte too few has the line of step 3, which says what to raise.
    for low in [0, NEEDED - 1] {
        assert_eq!(
            judge(done, core, not_dumpable, Some(low)),
            Err(Refused::Lock)
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn inv_1_a_system_that_is_not_linux_is_refused() {
    assert_eq!(lock(), Err(Refused::System));
}

/// Of the daemon in a process of its own, because a lock would hold for every other test. Root starts these in the
/// `musl` job of CI, and they pass on Linux only: root alone can start a process under another UID, and that
/// process has no right to pass a limit.
mod started {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Command;

    use super::*;
    use crate::socket::EDGE_KEYD;
    use crate::socket::tests::{Edge, FROM_OUT, Load, Running, in_shell, until};

    const ABORT: i32 = 6;

    /// Starts `wanted` under the UID of `edge-keyd`, by a shell that sets a limit first.
    fn start(edge: &Edge, limit: &str, wanted: &Command) -> Running {
        let mut command = in_shell(&format!("ulimit {limit}"), wanted);
        command.uid(EDGE_KEYD).gid(EDGE_KEYD);
        edge.spawn(command)
    }

    fn needed(less_kib: u64) -> String {
        format!("-l {}", NEEDED / 1024 - less_kib)
    }

    /// Lines of `/proc/<pid>/status`, in KiB, all from one look.
    fn kib<const N: usize>(daemon: &Running, names: [&str; N]) -> [u64; N] {
        let status = fs::read_to_string(format!("/proc/{}/status", daemon.child.id())).unwrap();
        names.map(|name| {
            let line = status.lines().find(|line| line.starts_with(name)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        })
    }

    /// The first lines of the mappings that are not locked, which have no `lo` among their flags.
    fn not_locked(daemon: &Running) -> Vec<String> {
        let maps = fs::read_to_string(format!("/proc/{}/smaps", daemon.child.id())).unwrap();
        let mut first = "";
        let mut found = Vec::new();
        for line in maps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                if !flags.split_whitespace().any(|flag| flag == "lo") {
                    found.push(first.to_owned());
                }
            } else if !line.split_whitespace().next().unwrap().ends_with(':') {
                first = line;
            }
        }
        found
    }

    /// `VmLck` and `VmSize` when both have stood still for a moment, because the daemon reads and allocates on its own.
    fn at_rest(daemon: &Running, enough: u64) -> [u64; 2] {
        let look = || kib(daemon, ["VmLck:", "VmSize:"]);
        let mut last = look();
        until("a rest", || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let before = std::mem::replace(&mut last, look());
            before == last && last[1] >= enough
        });
        last
    }

    fn owner(process: &Running) -> u32 {
        let path = format!("/proc/{}/status", process.child.id());
        fs::metadata(path).unwrap().uid()
    }

    fn sleeper() -> Command {
        let mut command = Command::new("sleep");
        command.arg("60");
        command
    }

    /// Until the shell has become the program: `sh` has no `name`.
    fn until_it_is(process: &Running, name: &str) {
        let path = format!("/proc/{}/comm", process.child.id());
        until(name, || {
            fs::read_to_string(&path).is_ok_and(|found| found.trim_end() == name)
        });
    }

    fn all_hold(load: &mut [Load; 2]) {
        for caller in load.iter_mut() {
            caller.has("held");
        }
    }

    /// How far the memory grows at least when every place of `edge-out` holds a request: each has a buffer of 64 KiB.
    fn held() -> u64 {
        u64::try_from(FROM_OUT).unwrap() * 64
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_the_running_daemon_is_locked_and_leaves_no_dump() {
        let edge = Edge::new();
        edge.give_away();
        let mut daemon = start(&edge, &needed(0), &edge.real_and_locked());
        edge.until_it_listens(&mut daemon);

        let limits = fs::read_to_string(format!("/proc/{}/limits", daemon.child.id())).unwrap();
        let core = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max core file size"))
            .unwrap();
        let core: Vec<_> = core.split_whitespace().take(2).collect();
        assert_eq!(core, ["0", "0"]);

        // The files of a process that is not dumpable belong to root. Another process of this UID has its own.
        let other = start(&edge, "-c 0", &sleeper());
        until_it_is(&other, "sleep");
        assert_eq!((owner(&other), owner(&daemon)), (EDGE_KEYD, 0));

        let before = at_rest(&daemon, 0);
        println!("not locked at rest: {:#?}", not_locked(&daemon));
        let mut load = edge.full_load();
        all_hold(&mut load);
        let after = at_rest(&daemon, before[1] + held());
        println!("not locked under load: {:#?}", not_locked(&daemon));
        println!("VmLck and VmSize in KiB: {before:?}, under load {after:?}");
        // What was mapped before the lock is locked too, but for a few pages of the kernel's own: without `CURRENT`
        // the whole program would be missing.
        assert!(before[0] > 0 && before[1] - before[0] < 1024);
        println!("CURRENT holds");
        assert_eq!(after[0] - before[0], after[1] - before[1]);
        // Its callers would fail when it ends first.
        for caller in load {
            caller.kill();
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_daemon_that_is_aborted_leaves_no_core() {
        let edge = Edge::new();
        edge.give_away();
        let abort = |process: &mut Running| {
            let kill = format!("kill -ABRT {}", process.child.id());
            let sent = Command::new("sh").args(["-c", &kill]).status().unwrap();
            assert!(sent.success());
            assert_eq!(process.end(), None);
            let status = process.child.wait().unwrap();
            assert_eq!(status.signal(), Some(ABORT));
            status.core_dumped()
        };
        let mut other = start(&edge, "-c unlimited", &sleeper());
        until_it_is(&other, "sleep");
        println!("another program leaves a core: {}", abort(&mut other));

        let mut daemon = start(&edge, "-c unlimited", &edge.real_and_locked());
        edge.until_it_listens(&mut daemon);
        assert!(!abort(&mut daemon));
    }

    /// 64 KiB are too few for `mlockall`. With 1 KiB below the figure it passes, and step 4 refuses: it reads the soft
    /// limit, and the hard one is higher there.
    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_limit_that_is_too_low_ends_the_start_before_a_socket() {
        let edge = Edge::new();
        edge.leave_sockets();
        edge.give_away();
        let before = edge.state();
        for limit in ["-l 64".to_owned(), format!("-S {}", needed(1))] {
            let mut daemon = start(&edge, &limit, &edge.real_and_locked());
            assert_eq!(daemon.end(), Some(1), "{limit}");
            assert_eq!(daemon.log(), format!("{}\n", Refused::Lock), "{limit}");
            assert_eq!(edge.state(), before, "{limit}");
            println!("refused with ulimit {limit}");
        }
    }

    #[test]
    #[ignore = "needs root and Linux"]
    fn inv_1_a_full_load_stays_inside_the_limit() {
        let edge = Edge::new();
        edge.give_away();
        let mut daemon = start(&edge, &needed(0), &edge.real_and_locked());
        edge.until_it_listens(&mut daemon);
        let [mut locked, size] = at_rest(&daemon, 0);
        let mut load = edge.full_load();
        for _ in 0..3 {
            all_hold(&mut load);
            // The callers have written, and the daemon may not have read yet.
            locked = locked.max(at_rest(&daemon, size + held())[0]);
            load.iter_mut().for_each(Load::go_on);
            for caller in &mut load {
                caller.has("answered");
            }
            locked = locked.max(kib(&daemon, ["VmLck:"])[0]);
            load.iter_mut().for_each(Load::go_on);
        }
        load.into_iter().for_each(Load::ends_well);
        assert!(!daemon.has_ended(), "{}", daemon.log());
        let [peak, resident] = kib(&daemon, ["VmPeak:", "VmHWM:"]);
        println!(
            "in KiB: VmPeak {peak}, VmLck {locked}, VmHWM {resident}, allowed {}",
            NEEDED / 1024
        );
        assert!(peak <= NEEDED / 1024);
        // The stacks and the program are locked and not in RAM. Without `ONFAULT` all but the guard pages would be, so a
        // difference of a few KiB says nothing.
        assert!(resident + 4096 < locked);
        println!("ONFAULT holds");
    }
}
