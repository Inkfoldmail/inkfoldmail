"""Temporary (card T13b2b): plants a fault in the finished program, one at a time, and says which start test fails."""
import os, subprocess, pathlib
T = os.environ["MUSL_TARGET"]
M = pathlib.Path("crates/edge-keyd/src/main.rs")
LOCK = "    memory::lock().map_err(memory::Refused::line)?;\n"
CONF = "    let config = installed(Program::EdgeKeyd, take).map_err(Error::line)?;\n"
ABI = "    let abi = sandbox::confine(&view).map_err(sandbox::Refused::line)?;\n"
BIND = "    let Some(sockets) = socket::bind(Path::new(RUN), EDGE_KEYD, &PLACES) else {\n        return;\n    };\n"
KEYS = "    let keys = keys(&config);\n"
AUD = "    let audit = CountedAudit::open();\n"
SPAWN = "        tasks.spawn(audit.write_lines());\n"
LOG = "    unlock::log_marker();\n    abi.log();\n"
END = "    let _in_time = log_written_within(LAST_LINES);\n    ExitCode::FAILURE\n"
TI = ["test_install::inv_2_a_test_install_signs_for_each_role_and_starts_again_after_a_kill",
      "test_install::inv_1_the_program_is_locked_and_confined_and_a_full_load_stays_inside_the_limit",
      "test_install::inv_1_the_program_leaves_no_core",
      "test_install::a_standard_input_that_is_not_closed_holds_the_start_up",
      "test_install::a_configuration_with_seal_keys_does_not_start",
      "inv_8_a_configuration_that_is_refused_touches_no_directory",
      "inv_1_a_limit_that_is_too_low_ends_the_start_before_the_configuration",
      "a_missing_directory_ends_the_start_at_the_sandbox"]
RE = ["inv_2_a_release_reads_no_key_and_does_not_start"] + TI[5:]
FAULTS = [
    ("no fault", "ti", []),
    ("the memory is not locked", "ti", [(LOCK, "")]),
    ("the memory is locked after the configuration", "ti", [(LOCK, ""), (CONF, CONF + LOCK)]),
    ("the memory is locked after the sandbox", "ti", [(LOCK, ""), (ABI, ABI + LOCK)]),
    ("the configuration is read after the sandbox", "ti", [(CONF, ""), (ABI, ABI + CONF)]),
    ("no sandbox", "ti", [(ABI, "    let abi = Abi(8);\n    let _ = &view;\n")]),
    ("the version of Landlock before the marker", "ti", [(LOG, "    abi.log();\n    unlock::log_marker();\n")]),
    ("no marker in the log", "ti", [(LOG, "    abi.log();\n")]),
    ("the sockets before the keys", "ti", [(BIND, ""), (KEYS, BIND + KEYS)]),
    ("an end that failed gives 0", "ti", [(END, END.replace("FAILURE", "SUCCESS"))]),
    ("the end does not wait for the log", "ti", [(END, "    ExitCode::FAILURE\n")]),
    ("the link's key signs for port 25", "ti", [("    drop(keys.link);\n", ""), ("        keys.port_25,\n", "        keys.link,\n")]),
    ("the audit writes no line", "ti", [(SPAWN, "        drop(audit);\n        tasks.spawn(std::future::pending::<()>());\n")]),
    ("the two UIDs exchanged", "ti", [("role(EDGE_SMTPD, FROM_SMTPD)", "role(EDGE_OUT, FROM_SMTPD)"), ("role(EDGE_OUT, FROM_OUT)", "role(EDGE_SMTPD, FROM_OUT)")]),
    ("63 connections of edge-out", "ti", [("const FROM_OUT: usize = 64;", "const FROM_OUT: usize = 63;")]),
    ("600 requests in a window", "ti", [("REQUESTS: u32 = 1_200", "REQUESTS: u32 = 600")]),
    ("the words of a refusal twice", "ti", [('line.strip_prefix("refusing to start: ").unwrap_or(line)', "line")]),
    ("an install without DKIM starts", "ti", [("config.dkim()?.to_vec()", "config.dkim().map_or_default(<[_]>::to_vec)")]),
    ("a release does not name the audit", "re", [(AUD, ""), ("    let (Some(keys), Some(audit)) = (keys, audit) else {\n        return;\n    };\n", "    let Some(keys) = keys else {\n        return;\n    };\n" + AUD + "    let Some(audit) = audit else {\n        return;\n    };\n")]),
    ("a release names the audit first", "re", [(AUD, ""), (KEYS, AUD + KEYS)]),
    ("a release reads a byte of standard input", "re", [(KEYS, "    { use std::io::Read; let mut one = [0]; let _ = io::stdin().read(&mut one); }\n" + KEYS)]),
]
good = M.read_text()
for name, kind, changes in FAULTS:
    if name not in ("no fault", "the sockets before the keys", "the memory is not locked", "the memory is locked after the configuration", "the memory is locked after the sandbox"):
        continue
    text = good
    applied = True
    for old, new in changes:
        applied &= text.count(old) == 1
        text = text.replace(old, new)
    if not applied:
        print(f"FAULT {name}: NOT APPLIED", flush=True)
        continue
    M.write_text(text)
    args = ["--release"] if kind == "re" else ["--profile", "test-install", "--features", "test-install"]
    built = subprocess.run(["cargo", "build", *args, "--locked", "-p", "edge-keyd", "--bin", "edge-keyd", "--target", T], capture_output=True, text=True)
    if built.returncode:
        print(f"FAULT {name}: DOES NOT BUILD\n{built.stderr[-1500:]}", flush=True)
        continue
    folder = "release" if kind == "re" else "test-install"
    subprocess.run(["install", "--mode", "0755", f"target/{T}/{folder}/edge-keyd", "/tmp/edge-keyd-fault"], check=True)
    harness = "/tmp/edge-keyd-tests" if kind == "re" else "/tmp/edge-keyd-test-install-tests"
    failed = []
    for test in RE if kind == "re" else TI:
        run = subprocess.run(["sudo", "env", "T13B2B_PROGRAM=/tmp/edge-keyd-fault", "bash", "-c", 'ulimit -l unlimited -c unlimited && exec timeout 90 "$0" "$@"', harness, "--ignored", "--exact", "start_tests::" + test], capture_output=True, text=True)
        if run.returncode or f"start_tests::{test} ... ok" not in run.stdout:
            failed.append(test)
            why = [line for line in (run.stdout + run.stderr).splitlines() if "panicked" in line]
            print("   ", test, run.returncode, why[:1], flush=True)
            subprocess.run("sudo pkill -9 -x edge-keyd-fault; sudo rm -rf /etc/inkfoldmail /var/lib/inkfoldmail /run/inkfoldmail", shell=True)
    print(f"FAULT {name}: {'noticed by ' + str(len(failed)) if failed else 'NOT NOTICED'}", flush=True)
M.write_text(good)
