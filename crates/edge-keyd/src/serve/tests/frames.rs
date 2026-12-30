//! The bytes on the socket, written by hand from SCR-051, Part 2.

use super::*;

/// `head`, then `count` times the byte of [`HASH`].
fn bytes(head: &[u8], count: usize) -> Vec<u8> {
    [head, &vec![9; count]].concat()
}

fn answer(client: &mut Client, length: usize) -> Vec<u8> {
    let mut answer = vec![0; length];
    client.0.read_exact(&mut answer).unwrap();
    answer
}

#[test]
fn the_example_of_a_tls_signature() {
    let running = start(|_| {});
    let mut client = running.connect();
    client.send(&bytes(&[0, 0, 0, 0x24, 0x11, 0x83, 0x08, 0x20], 32));
    let head = answer(&mut client, 6);
    // `len` covers the type, the length of the signature and the signature.
    assert_eq!([head[0], head[1], head[2], head[4]], [0, 0, 0, 0x91]);
    assert_eq!(head[3], head[5] + 2);
    let signature = answer(&mut client, head[5].into());
    let signed = crate::key::tests::signed_bytes(&HASH);
    assert!(P256.verifies(7, &signed, &signature));
}

#[test]
fn the_example_of_a_seal_request() {
    let request = bytes(&[0, 0, 0, 0x25, 0x12, 0x84, 0x86, 0x88, 0x08], 32);
    for (epoch, right) in [(16_909_060, true), (16_909_061, false)] {
        let keys = seal_keys(&[(epoch, SEAL_SEED)]);
        let running = start(|settings| settings.seal_keys = keys.clone());
        let mut client = running.connect();
        client.send(&request);
        if right {
            assert_eq!(answer(&mut client, 5), [0, 0, 0, 0x41, 0x92]);
            let signature = answer(&mut client, 64).try_into().unwrap();
            assert_eq!(
                seal::check(&keys, &INSTALL, epoch, &HASH, &signature),
                Ok(())
            );
        } else {
            assert_eq!(answer(&mut client, 6), [0, 0, 0, 2, 0x9f, 3]);
        }
        // The connection stays.
        assert!(client.signs());
    }
}

#[test]
fn inv_5_a_broken_frame_is_refused_as_soon_as_it_shows() {
    let header = |kind| vec![0, 0, 0, 0x24, kind];
    let cases = [
        // After 4 bytes: the client sends no more, and waits.
        (vec![0; 4], Outcome::Broken),
        (vec![0, 0, 0, 54], Outcome::OverBudget),
        (vec![0xff; 4], Outcome::OverBudget),
        // After 5.
        (header(0x00), Outcome::Broken),
        (header(0x13), Outcome::Broken),
        (header(0x14), Outcome::Broken),
        (header(0x21), Outcome::Broken),
        (header(0x80), Outcome::Broken),
        (header(0x91), Outcome::Broken),
        // The scheme in three bytes in place of two.
        (
            bytes(&[0, 0, 0, 0x25, 0x11, 0x83, 0x88, 0x00, 0x20], 32),
            Outcome::Broken,
        ),
        // One byte behind the hash.
        (
            bytes(&[0, 0, 0, 0x25, 0x11, 0x83, 0x08, 0x20], 33),
            Outcome::Broken,
        ),
        // A hash of 49 bytes.
        (
            bytes(&[0, 0, 0, 0x35, 0x11, 0x83, 0x08, 0x31], 49),
            Outcome::Broken,
        ),
    ];
    for (sent, outcome) in cases {
        let signer = FakeSigner::default();
        let used = Arc::clone(&signer.used);
        let key = TlsKey::with(Box::new(signer));
        let running = start_with(IpcFrames, key, FakeAudit::default(), |_| {});
        let mut client = running.connect();
        client.send(&sent);
        assert_eq!(client.reply(), Reply::Closed, "{sent:02x?}");
        let expected = Entry {
            caller: Caller::Known(Role::EdgeSmtpd),
            operation: None,
            outcome,
            count: 1,
        };
        assert_eq!(running.entries(), [expected], "{sent:02x?}");
        assert_eq!(used.load(Ordering::SeqCst), 0);
    }
}

/// A budget above the largest frame does not lead behind the buffer.
#[test]
fn inv_5_a_larger_budget_lets_no_larger_frame_in() {
    runtime().block_on(async {
        for budget in [58, usize::MAX] {
            let mut sent = &bytes(&[0, 0, 0, 54, 0x11, 0x83, 0x08, 0x32], 50)[..];
            let read = IpcFrames
                .read(Role::EdgeSmtpd, &mut sent, Budget::new(budget))
                .await;
            assert_eq!(read.unwrap_err(), Unreadable::Broken);
            // Nothing was read behind the length.
            assert_eq!(sent.len(), 54);
        }
    });
}

#[test]
fn a_signature_that_fits_no_frame_is_not_written() {
    runtime().block_on(async {
        for (length, fits) in [(0, false), (1, true), (512, true), (513, false)] {
            let answer = Answer::TlsSignature(Redacted::new(vec![1; length]));
            let mut written = Vec::new();
            let result = IpcFrames.write(&mut written, &answer).await;
            assert_eq!(result.is_ok(), fits, "{length}");
            assert_eq!(written.is_empty(), !fits, "{length}");
        }
    });
}
