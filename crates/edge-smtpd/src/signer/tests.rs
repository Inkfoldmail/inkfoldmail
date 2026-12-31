//! The stand-in for `edge-keyd` is a thread at the other end of a pair of streams. It has no key: what it answers is
//! written here.

use std::thread::{self, JoinHandle};

use super::*;

/// Long enough for every test in which nobody is late.
const LONG: Duration = Duration::from_secs(20);

/// The server's text over the hash `00 01 02 …` of so many bytes.
fn text(context: &[u8], hash: u8) -> Vec<u8> {
    let mut text = vec![0x20; 64];
    text.extend(context);
    text.extend(0..hash);
    text
}

/// SCR-051, section 7: `len`, `SignTls`, `ecdsa_secp256r1_sha256`, the hash behind its length.
fn request(hash: u8) -> Vec<u8> {
    let mut request = vec![0, 0, 0, hash + 4, 0x11, 0x83, 0x08, hash];
    request.extend(0..hash);
    request
}

/// A frame: its type and what follows the type.
fn frame(kind: u8, rest: &[u8]) -> Vec<u8> {
    let len = u32::try_from(rest.len()).unwrap() + 1;
    [&len.to_be_bytes()[..], &[kind], rest].concat()
}

/// `TlsSignature` of 70 bytes `5a`.
fn good() -> Vec<u8> {
    frame(0x91, &[&[70][..], &[0x5a; 70]].concat())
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

/// Reads one request over 32 bytes, does `then`, and gives back what came after the request up to the end.
fn daemon(then: impl FnOnce(&UnixStream) + Send + 'static) -> (UnixStream, JoinHandle<Vec<u8>>) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    theirs.set_read_timeout(Some(LONG)).unwrap();
    let after = thread::spawn(move || {
        let mut got = vec![0; request(32).len()];
        (&theirs).read_exact(&mut got).unwrap();
        assert_eq!(got, request(32));
        then(&theirs);
        to_the_end(&theirs)
    });
    (ours, after)
}

fn signer(stream: UnixStream, limit: Duration) -> LinkSigner {
    LinkSigner::new(stream, limit, Instant::now() + LONG)
}

fn sign(signer: &LinkSigner, message: &[u8]) -> Result<Vec<u8>, SignFailed> {
    let answer = signer.choose_scheme(&[SCHEME]).unwrap().sign(message);
    answer.map_err(|error| match error {
        Error::Other(OtherError(failed)) => *failed.downcast_ref().unwrap(),
        other => panic!("{other:?}"),
    })
}

/// The answer to one request over 32 bytes. The connection is not used again (SCR-051, section 6).
fn answered(answer: Vec<u8>) -> Result<Vec<u8>, SignFailed> {
    let (ours, after) = daemon(move |mut stream| stream.write_all(&answer).unwrap());
    let signer = signer(ours, LONG);
    let got = sign(&signer, &text(SERVER, 32));
    assert_eq!(after.join().unwrap(), Vec::<u8>::new());
    assert_eq!(sign(&signer, &text(SERVER, 32)), Err(SignFailed::NoStream));
    got
}

#[test]
fn the_request_is_these_bytes() {
    for hash in [32, 48] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let stand_in = thread::spawn(move || {
            let mut got = vec![0; request(hash).len()];
            (&theirs).read_exact(&mut got).unwrap();
            (&theirs).write_all(&good()).unwrap();
            [got, to_the_end(&theirs)].concat()
        });
        let signature = sign(&signer(ours, LONG), &text(SERVER, hash));
        assert_eq!(signature, Ok(vec![0x5a; 70]));
        assert_eq!(stand_in.join().unwrap(), request(hash));
    }
}

#[test]
fn inv_2_only_the_text_of_a_server_is_signed() {
    let mut other_padding = text(SERVER, 32);
    other_padding[0] = 0x21;
    for message in [
        text(b"TLS 1.3, client CertificateVerify\0", 32),
        text(SERVER, 31),
        text(SERVER, 33),
        text(SERVER, 49),
        text(SERVER, 0),
        other_padding,
        Vec::new(),
    ] {
        let (ours, theirs) = UnixStream::pair().unwrap();
        theirs.set_read_timeout(Some(LONG)).unwrap();
        let signer = signer(ours, LONG);
        assert_eq!(sign(&signer, &message), Err(SignFailed::Message));
        assert_eq!(to_the_end(&theirs), Vec::<u8>::new());
    }
}

#[test]
fn only_one_scheme_is_offered() {
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let signer = signer(ours, LONG);
    let others = [
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    ];
    assert!(signer.choose_scheme(&others).is_none());
}

#[test]
fn a_wrong_answer_gives_no_signature() {
    for (answer, reason) in [
        (frame(0x9f, &[1]), SignFailed::NotAllowed),
        (frame(0x9f, &[2]), SignFailed::OverLimit),
        (frame(0x9f, &[3]), SignFailed::WrongValue),
        (frame(0x9f, &[4]), SignFailed::DaemonFailed),
        // The answer to `SignSeal`, and an unknown type.
        (frame(0x92, &[7; 64]), SignFailed::Answer),
        (frame(0x7e, &[0]), SignFailed::Answer),
        ([good(), vec![0]].concat(), SignFailed::Answer),
        ([good(), good()].concat(), SignFailed::Answer),
    ] {
        assert_eq!(answered(answer), Err(reason));
    }
    assert_eq!(answered(good()), Ok(vec![0x5a; 70]));
}

/// The largest frame is taken whole, and one byte behind it is still seen.
#[test]
fn the_largest_answer_is_taken_and_no_byte_more() {
    // `len`, the type, then 512 as a postcard length and 512 bytes.
    let largest = frame(0x91, &[&[0x80, 0x04][..], &[0x5a; 512]].concat());
    assert_eq!(largest.len(), KeydToSession::LARGEST_FRAME);
    let more = [&largest[..], &[0]].concat();
    assert_eq!(answered(largest), Ok(vec![0x5a; 512]));
    assert_eq!(answered(more), Err(SignFailed::Answer));
}

#[test]
fn each_reason_has_its_text() {
    for (failed, text) in [
        (SignFailed::NoStream, "no connection to the key daemon"),
        (SignFailed::Message, "not the text of a server"),
        (
            SignFailed::NotAllowed,
            "the key daemon does not allow this request",
        ),
        (
            SignFailed::OverLimit,
            "the key daemon has had too many requests",
        ),
        (SignFailed::WrongValue, "the key daemon refused the hash"),
        (SignFailed::DaemonFailed, "the key daemon failed"),
        (SignFailed::Answer, "a wrong answer from the key daemon"),
        (SignFailed::Closed, "the key daemon closed the connection"),
        (SignFailed::Late, "the key daemon took too long"),
    ] {
        assert_eq!(failed.to_string(), text);
    }
}

#[test]
fn an_answer_in_pieces_is_taken() {
    let (ours, after) = daemon(|mut stream| {
        for piece in good().chunks(7) {
            stream.write_all(piece).unwrap();
            thread::sleep(Duration::from_millis(2));
        }
    });
    let signature = sign(&signer(ours, LONG), &text(SERVER, 32));
    assert_eq!(signature, Ok(vec![0x5a; 70]));
    assert_eq!(after.join().unwrap(), Vec::<u8>::new());
}

#[test]
fn a_close_gives_no_signature() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let stand_in = thread::spawn(move || {
        let mut got = vec![0; request(32).len()];
        (&theirs).read_exact(&mut got).unwrap();
        (&theirs).write_all(&good()[..10]).unwrap();
    });
    let signature = sign(&signer(ours, LONG), &text(SERVER, 32));
    assert_eq!(signature, Err(SignFailed::Closed));
    stand_in.join().unwrap();
}

/// Silence, an answer after the limit, and an answer that comes a byte at a time: a limit for each read would take the
/// last one.
#[test]
fn one_limit_covers_every_read() {
    type Answer = fn(&UnixStream);
    let limit = Duration::from_millis(300);
    let cases: [Answer; 3] = [
        |_| {},
        |mut stream| {
            thread::sleep(Duration::from_millis(600));
            // The signer may be gone.
            drop(stream.write_all(&good()));
        },
        |mut stream| {
            for byte in good() {
                thread::sleep(Duration::from_millis(100));
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
            }
        },
    ];
    for answer in cases {
        let (ours, after) = daemon(answer);
        let start = Instant::now();
        let got = sign(&signer(ours, limit), &text(SERVER, 32));
        assert_eq!(got, Err(SignFailed::Late));
        // A limit that each byte renews would take the seven seconds of the last case.
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(after.join().unwrap(), Vec::<u8>::new());
    }
}

/// Ruling 4b.
#[test]
fn no_wait_goes_past_the_end_of_the_handshake() {
    let (ours, after) = daemon(|_| {});
    let start = Instant::now();
    let signer = LinkSigner::new(ours, LONG, start + Duration::from_millis(200));
    assert_eq!(sign(&signer, &text(SERVER, 32)), Err(SignFailed::Late));
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(after.join().unwrap(), Vec::<u8>::new());
}
