//! The stand-in for `edge-keyd` is a thread at the other end of a pair of streams. It has no key: its signatures are
//! those of the worked example of SCR-084.

use std::cell::Cell;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use inkfold_evp::SIGN_LINK_WAIT;

use super::*;

/// Long enough for every test in which nobody is late.
const LONG: Duration = Duration::from_secs(20);

/// The 34 bytes behind the 64 bytes `20`, from the worked example.
const WORDS: &str = "544c5320312e332c20636c69656e7420436572746966696361746556657269667900";
const REQUEST_32: &str =
    "000000221520000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const REQUEST_48: &str = "000000321530000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
     202122232425262728292a2b2c2d2e2f";
const SIGNATURE_32: &str = "69b15932d9c5129274b7e6c5454e3458169381cb574056abfb5a9c1fc00f42cd\
     f2c673501b86d86216284a2e7dc2c4d2d593cb018be8e316ae4bbb2338edde00";
const SIGNATURE_48: &str = "74ff027888a7d9889b0a42c7024a65c54339f7aec4d8891214e03aa810c0e2ca\
     d5da0f1a1b83ab2c71cda39ce4252187236a658e547a870c1b49c2a447b42e07";

fn hex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2);
    digits
        .map(|two| u8::from_str_radix(str::from_utf8(two).unwrap(), 16).unwrap())
        .collect()
}

/// The client's text over the hash `00 01 02 …` of so many bytes.
fn text(hash: u8) -> Vec<u8> {
    let mut text = vec![b' '; 64];
    text.extend(hex(WORDS));
    text.extend(0..hash);
    text
}

/// A good answer to the text over 32 bytes.
fn good() -> Vec<u8> {
    hex(&["0000004195", SIGNATURE_32].concat())
}

/// The signer's end, and the stand-in's, which never waits for ever.
fn pair() -> (UnixStream, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    theirs.set_read_timeout(Some(LONG)).unwrap();
    (ours, theirs)
}

/// Until the other side closes: all that it sent. A close with bytes that it never read can look like a failure.
fn to_the_end(mut stream: &UnixStream) -> Vec<u8> {
    let (mut all, mut part) = (Vec::new(), [0; 256]);
    loop {
        match stream.read(&mut part) {
            Ok(0) => return all,
            Ok(count) => all.extend(&part[..count]),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return all,
            Err(error) => panic!("the signer did not close: {error}"),
        }
    }
}

fn read_request(mut stream: &UnixStream) -> Vec<u8> {
    let mut request = vec![0; 38];
    stream.read_exact(&mut request).unwrap();
    request
}

/// Reads one request over 32 bytes, does `then`, and gives back what came after the request up to the end.
fn daemon(then: impl FnOnce(&UnixStream) + Send + 'static) -> (UnixStream, JoinHandle<Vec<u8>>) {
    let (ours, theirs) = pair();
    let after = thread::spawn(move || {
        assert_eq!(read_request(&theirs), hex(REQUEST_32));
        then(&theirs);
        to_the_end(&theirs)
    });
    (ours, after)
}

fn answering(bytes: Vec<u8>) -> (UnixStream, JoinHandle<Vec<u8>>) {
    daemon(move |mut stream| stream.write_all(&bytes).unwrap())
}

fn sign(signer: &LinkSigner, message: &[u8]) -> Result<Vec<u8>, Error> {
    let offered = [SignatureScheme::ED25519];
    signer.choose_scheme(&offered).unwrap().sign(message)
}

/// The reason, found by its type as the connector does it.
fn reason(signed: Result<Vec<u8>, Error>) -> SignFailed {
    match signed {
        Err(Error::Other(OtherError(failed))) => *failed.downcast_ref().unwrap(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_worked_example_is_asked_for_and_given_back() {
    let signer = LinkSigner::new(LONG);
    for (hash, request, signature) in [
        (32, REQUEST_32, SIGNATURE_32),
        (48, REQUEST_48, SIGNATURE_48),
    ] {
        let (ours, theirs) = pair();
        let stand_in = thread::spawn(move || {
            let mut got = vec![0; hex(request).len()];
            (&theirs).read_exact(&mut got).unwrap();
            assert_eq!(got, hex(request));
            let answer = hex(&["0000004195", signature].concat());
            // The answer may come in pieces.
            for piece in answer.chunks(30) {
                (&theirs).write_all(piece).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
            to_the_end(&theirs)
        });
        let handed = signer.hand(ours);
        assert_eq!(sign(&signer, &text(hash)), Ok(hex(signature)));
        // Closed although the attempt still goes on, and one request was all.
        assert_eq!(stand_in.join().unwrap(), []);
        drop(handed);
    }
}

#[test]
fn inv_9_nothing_but_the_clients_text_is_sent() {
    let good = text(32);
    let mut wrong: Vec<Vec<u8>> = (0..98)
        .map(|place| {
            let mut text = good.clone();
            text[place] ^= 1;
            text
        })
        .collect();
    let mut server = vec![b' '; 64];
    server.extend(b"TLS 1.3, server CertificateVerify\0");
    server.extend(0..32);
    wrong.push(server);
    wrong.extend([vec![], good[..97].to_vec(), good[..98].to_vec()]);
    wrong.extend([31, 33, 47, 49, 64].map(text));
    // One padding byte more, and one less.
    wrong.extend([[b" ", &*good].concat(), good[1..].to_vec()]);

    let signer = LinkSigner::new(LONG);
    for message in wrong {
        let (ours, theirs) = pair();
        let _handed = signer.hand(ours);
        let failed = reason(sign(&signer, &message));
        assert_eq!(failed, SignFailed::Message, "{message:02x?}");
        assert_eq!(to_the_end(&theirs), [], "{message:02x?}");
        // The stream was taken all the same.
        assert_eq!(reason(sign(&signer, &good)), SignFailed::NoStream);
    }
}

#[test]
fn only_ed25519_is_offered_and_without_a_stream() {
    let signer = LinkSigner::new(LONG);
    let (one, other) = (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
    );
    let ours = SignatureScheme::from(0x0807);
    for offered in [&[ours][..], &[one, ours, other]] {
        let chosen = signer.choose_scheme(offered).unwrap();
        assert_eq!(chosen.scheme(), ours);
    }
    for offered in [&[][..], &[one, other, SignatureScheme::ED448]] {
        assert!(signer.choose_scheme(offered).is_none());
    }
    assert_eq!(signer.algorithm(), SignatureAlgorithm::ED25519);
    assert!(signer.public_key().is_none());
}

#[test]
fn every_wrong_answer_is_one_failure_and_the_stream_is_closed() {
    use SignFailed::{Answer, DaemonFailed, OverLimit, WrongValue};
    let refused = |code| vec![0, 0, 0, 2, 0x9f, code];
    let mut tls_signature = good();
    tls_signature[4] = 0x91;
    let mut seal_signature = good();
    seal_signature[4] = 0x92;
    let signer = LinkSigner::new(LONG);
    for (answer, expected) in [
        (refused(1), Answer),
        (refused(2), OverLimit),
        (refused(3), WrongValue),
        (refused(4), DaemonFailed),
        (refused(5), Answer),
        (tls_signature, Answer),
        (seal_signature, Answer),
        // The request sent back.
        (hex(REQUEST_32), Answer),
        (vec![0, 0, 0, 0], Answer),
        (vec![0, 0, 0, 66], Answer),
        // A byte too many.
        ([good(), vec![0]].concat(), Answer),
        ([refused(2), vec![0]].concat(), Answer),
    ] {
        let shown = format!("{answer:02x?}");
        let (ours, stand_in) = answering(answer);
        let _handed = signer.hand(ours);
        assert_eq!(reason(sign(&signer, &text(32))), expected, "{shown}");
        assert_eq!(stand_in.join().unwrap(), [], "{shown}");
        // Not used again, and not asked again.
        assert_eq!(reason(sign(&signer, &text(32))), SignFailed::NoStream);
    }
}

#[test]
fn a_stream_that_ends_early_is_one_failure() {
    let signer = LinkSigner::new(LONG);
    // Before the request.
    let (ours, theirs) = pair();
    drop(theirs);
    let _handed = signer.hand(ours);
    assert_eq!(reason(sign(&signer, &text(32))), SignFailed::Closed);
    // After it, and after a part of the answer.
    for part in [0, 1, 68] {
        let (ours, theirs) = pair();
        let stand_in = thread::spawn(move || {
            read_request(&theirs);
            (&theirs).write_all(&good()[..part]).unwrap();
        });
        let _handed = signer.hand(ours);
        let failed = reason(sign(&signer, &text(32)));
        assert_eq!(failed, SignFailed::Closed, "{part}");
        stand_in.join().unwrap();
    }
}

#[test]
fn without_a_stream_of_its_own_there_is_no_signature() {
    let signer = LinkSigner::new(LONG);
    assert_eq!(reason(sign(&signer, &text(32))), SignFailed::NoStream);

    // A second one after the first.
    let (ours, stand_in) = answering(good());
    let handed = signer.hand(ours);
    assert_eq!(sign(&signer, &text(32)), Ok(hex(SIGNATURE_32)));
    assert_eq!(reason(sign(&signer, &text(32))), SignFailed::NoStream);
    assert_eq!(stand_in.join().unwrap(), []);
    drop(handed);
}

#[test]
fn a_handed_that_is_dropped_unused_closes_its_stream() {
    let signer = LinkSigner::new(LONG);
    // Made before, as a handshake does it.
    let asking = signer.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    let (ours, theirs) = pair();
    drop(signer.hand(ours));
    assert_eq!(to_the_end(&theirs), []);
    assert_eq!(reason(asking.sign(&text(32))), SignFailed::NoStream);
    // The next stream works.
    let (ours, stand_in) = answering(good());
    let _handed = signer.hand(ours);
    assert_eq!(asking.sign(&text(32)), Ok(hex(SIGNATURE_32)));
    assert_eq!(stand_in.join().unwrap(), []);
}

/// Whichever way the two attempts overlap, an old one cannot close the stream of a new one.
#[test]
fn a_handed_closes_its_own_stream_only() {
    let signer = LinkSigner::new(LONG);
    let (ours, theirs) = pair();
    let old = signer.hand(ours);
    let (ours, stand_in) = answering(good());
    let new = signer.hand(ours);
    // The one that was still there is closed by the new one.
    assert_eq!(to_the_end(&theirs), []);
    drop(old);
    assert_eq!(sign(&signer, &text(32)), Ok(hex(SIGNATURE_32)));
    assert_eq!(stand_in.join().unwrap(), []);
    drop(new);
}

/// The limit in the tests of time, and how much later than it a busy machine may be.
const LIMIT: Duration = Duration::from_secs(2);
const ROOM: Duration = Duration::from_millis(1200);

/// Signs with [`LIMIT`], expects [`SignFailed::Late`], and looks at the time that it took.
fn late(signer: &LinkSigner) {
    let start = Instant::now();
    assert_eq!(reason(sign(signer, &text(32))), SignFailed::Late);
    let took = start.elapsed();
    println!("cut off after {took:?} with a limit of {LIMIT:?}");
    // It never gives up early. The few milliseconds are for the difference of two clocks.
    assert!(took + Duration::from_millis(20) >= LIMIT, "{took:?}");
    assert!(took < LIMIT + ROOM, "{took:?}");
}

/// The wait for the answer has a bound.
#[test]
fn a_daemon_that_never_answers_is_cut_off_at_the_limit() {
    let signer = LinkSigner::new(LIMIT);
    let (ours, stand_in) = daemon(|_| {});
    let _handed = signer.hand(ours);
    late(&signer);
    assert_eq!(stand_in.join().unwrap(), []);
}

/// SCR-084, test 6. With a limit for each read this would go on for 69 bytes.
#[test]
fn one_limit_holds_for_all_reads_together() {
    let signer = LinkSigner::new(LIMIT);
    let (ours, stand_in) = daemon(|mut stream| {
        for byte in good() {
            thread::sleep(LIMIT * 4 / 5);
            if stream.write_all(&[byte]).is_err() {
                break;
            }
        }
    });
    let _handed = signer.hand(ours);
    // The time before the request does not count.
    thread::sleep(LIMIT * 4 / 5);
    late(&signer);
    assert_eq!(stand_in.join().unwrap(), []);
}

/// A stream whose other side has not read for so long that not one byte more fits.
fn full() -> (UnixStream, UnixStream, usize) {
    let (ours, theirs) = pair();
    ours.set_nonblocking(true).unwrap();
    let mut filled = 0;
    for size in [4096, 64, 1] {
        loop {
            match (&ours).write(&vec![0xee; size]) {
                Ok(count) => filled += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
    }
    ours.set_nonblocking(false).unwrap();
    (ours, theirs, filled)
}

/// The wait for room for the request has a bound.
#[test]
fn a_daemon_that_never_reads_is_cut_off_at_the_limit() {
    let signer = LinkSigner::new(LIMIT);
    let (ours, theirs, filled) = full();
    let (over, wait) = mpsc::channel::<()>();
    let stand_in = thread::spawn(move || {
        // It reads in the end, so that a signer without a bound fails here and does not hang.
        _ = wait.recv_timeout(LIMIT * 5);
        to_the_end(&theirs)
    });
    let _handed = signer.hand(ours);
    late(&signer);
    drop(over);
    assert_eq!(stand_in.join().unwrap(), vec![0xee; filled]);
}

/// The time that the write took is gone for the read.
#[test]
fn one_limit_holds_for_the_write_and_the_read_together() {
    let signer = LinkSigner::new(LIMIT);
    let (ours, theirs, filled) = full();
    let stand_in = thread::spawn(move || {
        thread::sleep(LIMIT * 4 / 5);
        to_the_end(&theirs)
    });
    let _handed = signer.hand(ours);
    late(&signer);
    let got = stand_in.join().unwrap();
    assert_eq!(got[filled..], hex(REQUEST_32));
}

#[test]
fn an_answer_after_the_limit_is_not_taken() {
    let signer = LinkSigner::new(LIMIT);
    let (ours, stand_in) = daemon(|mut stream| {
        thread::sleep(LIMIT * 2);
        // The signer is gone.
        assert!(stream.write_all(&good()).is_err());
    });
    let _handed = signer.hand(ours);
    late(&signer);
    stand_in.join().unwrap();
}

#[test]
fn a_limit_of_zero_sends_nothing() {
    let signer = LinkSigner::new(Duration::ZERO);
    let (ours, theirs) = pair();
    let _handed = signer.hand(ours);
    assert_eq!(reason(sign(&signer, &text(32))), SignFailed::Late);
    assert_eq!(to_the_end(&theirs), []);
}

/// Each call gets the time that is left then, and none gets a time of zero.
#[test]
fn an_interrupted_call_goes_on_with_the_time_that_is_left() {
    let left = Cell::new(3);
    let time = || Duration::from_secs(left.get());
    let mut given = Vec::new();
    let mut interrupted = |time: Duration| {
        given.push(time.as_secs());
        left.set(left.get() - 1);
        Err(io::ErrorKind::Interrupted.into())
    };
    assert_eq!(within(time, &mut interrupted), Err(SignFailed::Late));
    assert_eq!(given, [3, 2, 1]);

    let mut calls = 0;
    let once = |_| {
        calls += 1;
        if calls == 1 {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(7)
        }
    };
    assert_eq!(within(|| LONG, once), Ok(7));
}

#[test]
fn every_other_end_of_a_call_is_a_failure() {
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
        assert_eq!(within(|| LONG, |_| Err(kind.into())), Err(SignFailed::Late));
    }
    for kind in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::InvalidInput,
    ] {
        let failed = within(|| LONG, |_| Err(kind.into()));
        assert_eq!(failed, Err(SignFailed::Closed), "{kind:?}");
    }
    assert_eq!(within(|| LONG, |_| Ok(0)), Err(SignFailed::Closed));
}

/// The whole text of each is written out, so a hash, a signature or a path would be seen.
#[test]
fn inv_7_no_text_shows_anything_of_an_exchange() {
    use SignFailed::*;
    let signer = LinkSigner::new(SIGN_LINK_WAIT);
    let (ours, _theirs) = pair();
    let _handed = signer.hand(ours);
    let asking = signer.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    assert_eq!(format!("{signer:?} {signer:#?}"), "LinkSigner LinkSigner");
    assert_eq!(format!("{asking:?} {asking:#?}"), "Asking Asking");
    for (failed, name, words) in [
        (NoStream, "NoStream", "no connection to the key daemon"),
        (Message, "Message", "not the text of a client"),
        (
            OverLimit,
            "OverLimit",
            "the key daemon has had too many requests",
        ),
        (WrongValue, "WrongValue", "the key daemon refused the hash"),
        (DaemonFailed, "DaemonFailed", "the key daemon failed"),
        (Answer, "Answer", "a wrong answer from the key daemon"),
        (Closed, "Closed", "the key daemon closed the connection"),
        (Late, "Late", "the key daemon took too long"),
    ] {
        assert_eq!(format!("{failed:?}"), name);
        assert_eq!(failed.to_string(), words);
    }
    // As it comes out of `sign`, after a real answer.
    let (ours, stand_in) = answering([good(), vec![0]].concat());
    let _next = signer.hand(ours);
    let error = asking.sign(&text(32)).unwrap_err();
    assert_eq!(format!("{error:?}"), "Other(OtherError(Answer))");
    let shown = error.to_string();
    assert!(
        shown.ends_with("a wrong answer from the key daemon"),
        "{shown}"
    );
    assert!(!shown.contains("69"), "{shown}");
    stand_in.join().unwrap();
}

#[test]
fn a_byte_that_comes_after_the_answer_changes_nothing() {
    let signer = LinkSigner::new(LONG);
    let (done, told) = mpsc::channel::<()>();
    let (ours, after) = daemon(move |mut stream| {
        stream.write_all(&good()).unwrap();
        told.recv_timeout(LONG).unwrap();
        // The stream may be closed by now.
        stream.write_all(&[0]).ok();
    });
    let handed = signer.hand(ours);
    assert_eq!(sign(&signer, &text(32)), Ok(hex(SIGNATURE_32)));
    done.send(()).unwrap();
    assert_eq!(after.join().unwrap(), []);
    drop(handed);
    let (ours, after) = answering(good());
    let handed = signer.hand(ours);
    assert_eq!(sign(&signer, &text(32)), Ok(hex(SIGNATURE_32)));
    assert_eq!(after.join().unwrap(), []);
    drop(handed);
}
