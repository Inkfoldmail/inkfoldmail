//! The edge seal (SCR-089, card T13c1). Not reviewed by a cryptographer. The keys are disposable.

use super::log::{assert_bytes_not_in, capture, output};
use super::order::{failing_audit, hanging_on};
use super::*;

/// From SCR-089, "Worked example": epoch, digest and `edge_sig`.
const EXAMPLE_EPOCH: u32 = 16_909_060;
const DIGEST: [u8; 32] = [
    0xc8, 0x24, 0xc4, 0x82, 0x2a, 0x05, 0xe8, 0x0b, 0xce, 0x40, 0x73, 0x0a, 0x5a, 0x9f, 0x86, 0xe3,
    0xbb, 0x53, 0x8e, 0x12, 0x38, 0x1e, 0xd2, 0x2f, 0x85, 0x37, 0x61, 0x57, 0xb4, 0x62, 0xa5, 0x2b,
];
const EDGE_SIG: [u8; 64] = [
    0xf5, 0x94, 0x4b, 0x3e, 0x96, 0x51, 0xc1, 0x48, 0xac, 0xe7, 0xa4, 0x95, 0xe3, 0xd2, 0xfa, 0x74,
    0xc6, 0xfc, 0x3b, 0xa4, 0xd6, 0x95, 0x88, 0x11, 0xe7, 0x01, 0x2a, 0x23, 0x0d, 0xea, 0x94, 0xfe,
    0x32, 0xde, 0xbb, 0x09, 0xbc, 0x0b, 0xc3, 0xe3, 0xef, 0x65, 0x7a, 0x2e, 0x97, 0xf1, 0x94, 0x98,
    0x9b, 0x6d, 0x90, 0xa6, 0x0e, 0xad, 0xf9, 0xae, 0x4f, 0xaa, 0x7f, 0x7d, 0x67, 0x71, 0xbf, 0x08,
];

/// The install is already the example's.
fn as_the_example(settings: &mut Settings) {
    settings.seal_keys = seal_keys(&[(EXAMPLE_EPOCH, SEAL_SEED)]);
}

fn example_request() -> Vec<u8> {
    let head = [0, 0, 0, 0x25, 0x12, 0x84, 0x86, 0x88, 0x08];
    [&head[..], &DIGEST].concat()
}

fn seal_entry(role: Role, outcome: Outcome) -> Entry {
    Entry {
        caller: Caller::Known(role),
        operation: Some(Operation::SignSeal),
        outcome,
        count: 1,
    }
}

#[test]
fn the_example_of_scr_089_over_the_socket() {
    let running = start(as_the_example);
    let mut client = running.connect();
    client.send(&example_request());
    let answer = read_answer(&mut client.0, 69).unwrap().unwrap();
    assert_eq!(answer, [&[0, 0, 0, 0x41, 0x92][..], &EDGE_SIG].concat());
    let signed = seal_entry(Role::EdgeSmtpd, Outcome::Signed);
    assert_eq!(running.entries(), [signed]);
    // The connection stays.
    assert!(client.signs());
}

#[test]
fn a_seal_verifies_for_this_install_and_epoch_only() {
    let Reply::Seal(signature) = start(|_| {}).connect().ask_seal(EPOCH) else {
        panic!("no seal");
    };
    let keys = seal_keys(&[(EPOCH, SEAL_SEED)]);
    // The same key under another epoch, so that the signature is looked at.
    let later = seal_keys(&[(EPOCH + 1, SEAL_SEED)]);
    let (mut install, mut digest) = (INSTALL, HASH);
    install[15] ^= 1;
    digest[0] ^= 1;
    let refused = Err(seal::Refusal::BadSignature);
    for (keys, install, epoch, digest, expected) in [
        (&keys, &INSTALL, EPOCH, &HASH, Ok(())),
        (&keys, &install, EPOCH, &HASH, refused),
        (&later, &INSTALL, EPOCH + 1, &HASH, refused),
        (&keys, &INSTALL, EPOCH, &digest, refused),
    ] {
        let checked = seal::check(keys, install, epoch, digest, &signature);
        assert_eq!(checked, expected, "{install:?} {epoch} {digest:?}");
    }
}

#[test]
fn only_the_current_epoch_is_signed() {
    let running = start(|settings| {
        settings.seal_keys = seal_keys(&[(2, [3; 32]), (3, [4; 32]), (EPOCH, SEAL_SEED)]);
    });
    let mut client = running.connect();
    for epoch in [2, 3, 0, EPOCH + 1] {
        assert_eq!(client.ask_seal(epoch), WRONG_VALUE, "{epoch}");
    }
    assert_eq!(client.ask_seal(EPOCH), seal_of(&HASH));
}

#[test]
fn a_seal_key_that_is_not_the_last_entry_does_not_start() {
    let refusal = |seeds: &[_], seed: Option<[u8; 32]>| {
        let mut settings = settings(71);
        settings.seal_keys = seal_keys(seeds);
        let key = seed.map(|seed| Box::new(SigningKey::from_seed(&seed)));
        let audit = FakeAudit::default();
        let daemon = Daemon::new(
            settings,
            P256.load(7),
            link_key(),
            key,
            no_domains(),
            IpcFrames,
            audit,
        );
        daemon.err().map(|refused| refused.to_string())
    };
    let list = [(4, [4; 32]), (EPOCH, SEAL_SEED)];
    let other = "the private seal key does not belong to the last public one";
    for (seeds, seed, expected) in [
        (&list[..], Some(SEAL_SEED), None),
        (&[], None, None),
        (&list, Some([6; 32]), Some(other)),
        // The key of the older entry.
        (&list, Some([4; 32]), Some(other)),
        (
            &[],
            Some(SEAL_SEED),
            Some("there is a private seal key and no public one"),
        ),
        (
            &list,
            None,
            Some("there are public seal keys and no private one"),
        ),
    ] {
        assert_eq!(refusal(seeds, seed).as_deref(), expected);
    }
}

#[test]
fn without_a_seal_key_every_seal_request_fails() {
    let running = start(without_a_seal_key);
    let mut client = running.connect();
    for epoch in [0, 1, EPOCH, EPOCH + 1, u32::MAX] {
        assert_eq!(client.ask_seal(epoch), FAILED, "{epoch}");
    }
    let failed = seal_entry(Role::EdgeSmtpd, Outcome::NoSealKey);
    assert_eq!(running.entries(), [failed; 5]);
    assert!(client.signs());
}

#[test]
fn edge_out_gets_no_seal_from_a_daemon_with_a_key() {
    let running = start(as_edge_out);
    let mut client = running.connect();
    // Two requests at once: the second gets no answer.
    client.send(&seal_frame(EPOCH).repeat(2));
    assert_eq!(client.reply(), NOT_ALLOWED);
    assert_eq!(client.reply(), Reply::Closed);
    let refused = seal_entry(Role::EdgeOut, Outcome::NotAllowed);
    assert_eq!(running.entries(), [refused]);
}

/// The role is refused before the missing key (rows 3 and 6 at once).
#[test]
fn edge_out_is_not_allowed_a_seal_by_a_daemon_without_a_key_either() {
    let running = start(|settings| {
        as_edge_out(settings);
        without_a_seal_key(settings);
    });
    let mut client = running.connect();
    assert_eq!(client.ask_seal(EPOCH), NOT_ALLOWED);
    assert_eq!(client.reply(), Reply::Closed);
    let refused = seal_entry(Role::EdgeOut, Outcome::NotAllowed);
    assert_eq!(running.entries(), [refused]);
}

#[test]
fn a_seal_without_an_audit_entry_is_not_given() {
    for audit in [failing_audit(), hanging_on(Outcome::Signed)] {
        let running = start_with(IpcFrames, P256.load(7), audit, |settings| {
            settings.audit_deadline = Duration::from_millis(50);
        });
        let mut client = running.connect();
        assert_eq!(client.ask_seal(EPOCH), FAILED);
        assert_eq!(running.outcomes(), [Outcome::Signed]);
        // Nothing comes behind the refusal.
        client.0.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(client.reply(), Reply::Closed);
    }
}

#[test]
fn inv_7_no_log_line_and_no_debug_text_holds_a_digest_a_seal_or_the_key() {
    type Change = fn(&mut Settings);
    capture();
    let request = example_request();
    let mut wrong_epoch = request.clone();
    wrong_epoch[8] += 1;
    let ok = FakeAudit::default;
    let runs: [(FakeAudit, Change, Reply); 5] = [
        (ok(), |_| {}, Reply::Seal(EDGE_SIG)),
        (ok(), as_edge_out, Reply::Closed),
        (ok(), |settings| settings.sign_seal_requests = 0, OVER_LIMIT),
        (ok(), without_a_seal_key, FAILED),
        (failing_audit(), |_| {}, FAILED),
    ];
    for (audit, change, expected) in runs {
        let running = start_with(IpcFrames, P256.load(7), audit, |settings| {
            as_the_example(settings);
            change(settings);
        });
        let mut client = running.connect();
        // First what is refused, so that each daemon writes a line.
        client.send(&wrong_epoch);
        client.reply();
        client.send(&request);
        assert_eq!(client.reply(), expected);
    }
    let log = output();
    for reason in ["WrongValue", "NotAllowed", "OverLimit", "NoSealKey"] {
        let line = format!("reason=\"{reason}\"");
        assert!(log.contains(&line), "{line} is not in {log}");
    }

    let mut settings = settings(71);
    as_the_example(&mut settings);
    let mut texts = vec![log, format!("{settings:?}")];
    let audit = FakeAudit::default();
    let keyd = Daemon::new(
        settings,
        P256.load(7),
        link_key(),
        seal_key(),
        no_domains(),
        IpcFrames,
        audit,
    );
    let keyd = keyd.unwrap();
    let request = Request::SignSeal {
        seal_epoch: EXAMPLE_EPOCH,
        digest: Redacted::new(DIGEST),
    };
    let answer = runtime().block_on(keyd.decide(Role::EdgeSmtpd, &request));
    let Answer::SealSignature(signature) = &answer else {
        panic!("no seal");
    };
    assert_eq!(*signature.expose_redacted(), EDGE_SIG);
    texts.push(format!("{request:?} {answer:?}"));
    for refused in [
        SettingsRefused::NoSealKey,
        SettingsRefused::NoSealKeys,
        SettingsRefused::OtherSealKey,
    ] {
        texts.push(format!("{refused:?} {refused}"));
    }
    let texts = texts.join("\n");
    // Any eight bytes in a row, so that a part does not pass either.
    for secret in [&SEAL_SEED[..], &DIGEST, &EDGE_SIG] {
        for part in secret.windows(8) {
            assert_bytes_not_in(&texts, part);
        }
    }
}

/// `cargo test --release -p edge-keyd --locked -- --nocapture many_seals` says how long one takes.
#[test]
fn many_seals_on_one_connection() {
    let running = start(|_| {});
    let mut client = running.connect();
    let begun = Instant::now();
    for _ in 0..1000 {
        assert!(matches!(client.ask_seal(EPOCH), Reply::Seal(_)));
    }
    println!("a seal: {:?} each", begun.elapsed() / 1000);
}
