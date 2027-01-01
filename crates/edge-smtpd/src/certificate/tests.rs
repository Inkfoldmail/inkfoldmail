use std::io;

use super::*;
use crate::tls::tests::leaf;

/// Base64 (RFC 4648, 4), for the files of these tests.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for part in bytes.chunks(3) {
        let mut three = [0; 3];
        three[..part.len()].copy_from_slice(part);
        let bits = u32::from_be_bytes([0, three[0], three[1], three[2]]);
        for place in 0..4 {
            if place <= part.len() {
                text.push(char::from(DIGITS[(bits >> (18 - 6 * place) & 63) as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

fn block(label: &str, content: &[u8]) -> String {
    let text = base64(content);
    let lines = text.as_bytes().chunks(64).map(str::from_utf8);
    let lines = lines.collect::<Result<Vec<_>, _>>().unwrap().join("\n");
    format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n")
}

fn certificate(content: &[u8]) -> String {
    block("CERTIFICATE", content)
}

/// A file of one good leaf.
fn good() -> String {
    certificate(&leaf())
}

fn refused(text: &str) -> Refused {
    chain(text.as_bytes()).unwrap_err()
}

/// Gives what it has, and keeps the most that it was ever asked to have given.
struct Counted<'a> {
    left: &'a [u8],
    given: usize,
    most: usize,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.most = self.most.max(self.given + buffer.len());
        // In parts, as a system may.
        let count = buffer.len().min(1000);
        let count = self.left.read(&mut buffer[..count])?;
        self.given += count;
        Ok(count)
    }
}

#[test]
fn inv_5_no_more_than_65536_bytes_are_taken_and_none_after_65537_is_asked_for() {
    for (length, taken) in [(65_536, true), (65_537, false), (1 << 20, false)] {
        let mut file = good().into_bytes();
        file.resize(length, b'\n');
        let mut counted = Counted {
            left: &file,
            given: 0,
            most: 0,
        };
        let bytes = bounded(&mut counted).unwrap();
        assert!(counted.most <= 65_537, "{length}");
        assert_eq!(bytes.len(), length.min(65_537));
        match chain(&bytes) {
            Ok(chain) => assert!(taken && chain == [leaf()], "{length}"),
            Err(refused) => assert!(!taken && refused == Refused::TooLong, "{length}"),
        }
    }
}

#[test]
fn an_interrupted_read_is_read_again_and_another_error_refuses() {
    struct Fails(Vec<ErrorKind>);
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.pop().map_or(Ok(0), |kind| Err(kind.into()))
        }
    }
    assert!(
        bounded(Fails(vec![ErrorKind::Interrupted]))
            .unwrap()
            .is_empty()
    );
    let refused = bounded(Fails(vec![ErrorKind::Other])).unwrap_err();
    assert_eq!(refused, Refused::Unreadable);
}

#[test]
fn from_1_to_5_certificates_are_taken() {
    for count in [1, 5] {
        assert_eq!(chain(good().repeat(count).as_bytes()).unwrap().len(), count);
    }
    assert_eq!(refused(""), Refused::NoCertificate);
    assert_eq!(refused("\n\r\n\n"), Refused::NoCertificate);
    assert_eq!(refused(&good().repeat(6)), Refused::TooMany);
}

#[test]
fn inv_5_the_budget_holds_65536_bytes_and_5_blocks() {
    let mut budget = Budget::new();
    assert!(!budget.charge_bytes(65_537));
    assert!(budget.charge_bytes(65_535));
    assert!(!budget.charge_bytes(2));
    assert!(budget.charge_bytes(1));
    assert!(!budget.charge_bytes(1));
    for _ in 0..5 {
        assert!(budget.charge_block());
    }
    assert!(!budget.charge_block());
    // The pass charges the one that it is given.
    let mut budget = Budget::new();
    let text = good();
    assert_eq!(blocks(text.as_bytes(), &mut budget).unwrap().len(), 1);
    assert_eq!(budget.bytes, 65_536 - text.len());
    assert_eq!(budget.blocks, 4);
}

#[test]
fn inv_8_a_block_of_another_kind_refuses_the_file() {
    for label in [
        "PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "A LABEL NOBODY KNOWS",
    ] {
        let other = block(label, b"not a key");
        for file in [
            format!("{other}{}", good()),
            format!("{}{other}{}", good(), good()),
            format!("{}{other}", good()),
            other.clone(),
        ] {
            assert_eq!(refused(&file), Refused::OtherBlock, "{file}");
        }
        // Also where it stands inside a block.
        let inside = format!(
            "-----BEGIN CERTIFICATE-----\n-----BEGIN {label}-----\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(refused(&inside), Refused::OtherBlock, "{inside}");
    }
}

/// Bare CRs do not end a line here, so nothing may hide between them.
#[test]
fn inv_8_a_cr_that_does_not_end_a_line_refuses_the_file() {
    let key = block("PRIVATE KEY", b"not a key").replace('\n', "\r");
    let body = base64(&leaf());
    let file = format!(
        "-----BEGIN CERTIFICATE-----\n{body}\r-----END CERTIFICATE-----\r{key}\n-----END CERTIFICATE-----\n"
    );
    assert_eq!(refused(&file), Refused::NoDecode);
    assert_eq!(refused(&good().replace('\n', "\r")), Refused::OtherBlock);
    assert_eq!(refused(&format!("{}\r", good())), Refused::OtherBlock);
}

#[test]
fn a_torn_file_is_not_taken_in_part() {
    let good = good();
    let body = good.strip_prefix("-----BEGIN CERTIFICATE-----\n").unwrap();
    let open = good.strip_suffix("-----END CERTIFICATE-----\n").unwrap();
    for (file, why) in [
        // Cut in the middle, and without its end.
        (
            format!("{good}{}", &good[..good.len() / 2]),
            Refused::NoDecode,
        ),
        (open.to_owned(), Refused::NoDecode),
        // A second `BEGIN` inside a block, and another line of dashes.
        (format!("{open}{good}"), Refused::NoDecode),
        (
            format!("{open}-----\n-----END CERTIFICATE-----\n"),
            Refused::NoDecode,
        ),
        // Not base64.
        (certificate(b"x").replace("eA==", "e!=="), Refused::NoDecode),
        (format!("text\n{good}"), Refused::OtherBlock),
        (format!("{good}text\n{good}"), Refused::OtherBlock),
        (format!("{good}text"), Refused::OtherBlock),
        (format!("{good} "), Refused::OtherBlock),
        (body.to_owned(), Refused::OtherBlock),
        (
            good.replace("CERTIFICATE-----\n", "CERTIFICATE----- \n"),
            Refused::OtherBlock,
        ),
        // Text after the dashes of an `END` line.
        (
            good.replace(
                "-----END CERTIFICATE-----\n",
                "-----END CERTIFICATE----- \n",
            ),
            Refused::NoDecode,
        ),
        (
            good.replace(
                "-----END CERTIFICATE-----\n",
                "-----END CERTIFICATE-----x\n",
            ),
            Refused::NoDecode,
        ),
    ] {
        assert_eq!(refused(&file), why, "{file}");
    }
    let windows = good.replace('\n', "\r\n").repeat(2);
    assert_eq!(chain(windows.as_bytes()).unwrap(), [leaf(), leaf()]);
}

/// The card's table has an order, and a file may have two faults.
#[test]
fn the_fault_that_is_higher_in_the_table_is_given() {
    let key = block("PRIVATE KEY", b"not a key");
    let good = good();
    let open = good.strip_suffix("-----END CERTIFICATE-----\n").unwrap();
    assert_eq!(
        refused(&format!("{}{key}", good.repeat(6))),
        Refused::OtherBlock
    );
    assert_eq!(refused(&format!("{open}{good}{key}")), Refused::OtherBlock);
    assert_eq!(
        refused(&format!("{}{open}", good.repeat(6))),
        Refused::NoDecode
    );
    // A file that is too long is not looked at.
    let long = format!("{key}{}", "\n".repeat(65_536));
    assert_eq!(refused(&long), Refused::TooLong);
}

#[test]
fn inv_8_the_first_block_must_be_a_certificate() {
    let other = certificate(b"no certificate");
    assert_eq!(refused(&other), Refused::NotCertificate);
    assert_eq!(
        refused(&format!("{other}{}", good())),
        Refused::NotCertificate
    );
    let second = chain(format!("{}{other}", good()).as_bytes()).unwrap();
    assert_eq!(second[1].as_ref(), b"no certificate");
    // A certificate entry has at least one byte: an empty later block does not decode.
    let empty = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
    assert_eq!(refused(&format!("{}{empty}", good())), Refused::NoDecode);
    assert_eq!(refused(empty), Refused::NotCertificate);
    assert_eq!(
        refused(&format!("{}{empty}{}", good(), good())),
        Refused::NoDecode
    );
    assert_eq!(refused(&format!("{other}{empty}")), Refused::NoDecode);
}

#[test]
fn inv_8_only_a_regular_file_of_root_that_nobody_else_writes() {
    assert_eq!(look(true, 0, 0o100_644), Ok(()));
    assert_eq!(look(true, 0, 0o100_400), Ok(()));
    assert_eq!(look(false, 0, 0o644), Err(Refused::NotRegular));
    assert_eq!(look(true, 1, 0o644), Err(Refused::NotRoots));
    assert_eq!(look(true, 0, 0o664), Err(Refused::Writable));
    assert_eq!(look(true, 0, 0o646), Err(Refused::Writable));
}

/// SCR-111's list, word for word.
#[test]
fn each_reason_has_its_own_constant_line() {
    for (refused, reason) in [
        (Refused::NoFile, "no file"),
        (Refused::NotRegular, "not a regular file"),
        (Refused::NotRoots, "not root's"),
        (Refused::Writable, "writable by group or others"),
        (Refused::Unreadable, "cannot be read"),
        (Refused::TooLong, "too long"),
        (Refused::NoCertificate, "no certificate"),
        (Refused::TooMany, "more than 5"),
        (Refused::OtherBlock, "another block or text"),
        (Refused::NoDecode, "a block that does not decode"),
        (
            Refused::NotCertificate,
            "the first block is not a certificate",
        ),
    ] {
        assert_eq!(
            refused.line(),
            format!("the certificate of port 25: {reason}")
        );
    }
}

/// The open, on files of this test's own. The owner is not looked at here: these are not root's.
#[cfg(target_os = "linux")]
mod open {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let place = Self(format!("/tmp/t12c2b-{}-{name}", std::process::id()).into());
            fs::create_dir(&place.0).unwrap();
            place
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// Within a bound: a start must not wait for somebody to write.
    fn soon(path: PathBuf) -> Refused {
        let (send, receive) = mpsc::channel();
        thread::spawn(move || send.send(read(&path).unwrap_err()));
        receive.recv_timeout(Duration::from_secs(10)).unwrap()
    }

    #[test]
    fn inv_8_a_link_a_directory_and_a_fifo_are_not_read() {
        let place = Place::new("kinds");
        let [file, link, fifo] = ["file", "link", "fifo"].map(|name| place.0.join(name));
        fs::write(&file, good()).unwrap();
        symlink(&file, &link).unwrap();
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(soon(link), Refused::NotRegular);
        assert_eq!(soon(place.0.clone()), Refused::NotRegular);
        assert_eq!(soon(fifo), Refused::NotRegular);
        assert_eq!(soon(place.0.join("absent")), Refused::NoFile);
        assert_eq!(soon(place.0.join("absent/smtp.pem")), Refused::NoFile);
        assert_eq!(soon(file.join("smtp.pem")), Refused::Unreadable);
    }
}

/// Test 13: what was read is what a client is shown.
mod handshake {
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::ports::Upgrade;
    use crate::tls::Tls;
    use crate::tls::tests::{Daemon, client_config, runtime, setup};

    #[test]
    fn a_client_sees_both_blocks_in_the_order_of_the_file() {
        let place = format!("/tmp/t12c2b-{}-handshake", std::process::id());
        fs::create_dir(&place).unwrap();
        let socket = format!("{place}/socket");
        let _daemon = Daemon::start(Path::new(&socket), &[]);
        let second: Vec<u8> = (0..=u8::MAX).collect();
        let file = format!("{}{}", good(), certificate(&second));
        let mut setup = setup(socket.into(), fs::metadata(&place).unwrap().uid());
        setup.chain = chain(file.as_bytes()).unwrap();
        let setup = Arc::new(setup);
        runtime().block_on(async {
            let mut tls = Tls::new(setup);
            assert!(tls.ready().await);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let ours = TcpStream::connect(listener.local_addr().unwrap());
            let (ours, theirs) = tokio::join!(ours, listener.accept());
            let connector = TlsConnector::from(Arc::new(client_config(None, None)));
            let name = ServerName::try_from("edge.test").unwrap();
            let (server, client) = tokio::join!(
                tls.upgrade(theirs.unwrap().0),
                connector.connect(name, ours.unwrap())
            );
            assert!(server.is_some());
            let client = client.unwrap();
            let seen = client.get_ref().1.peer_certificates().unwrap();
            assert_eq!(seen, [leaf(), CertificateDer::from(second)]);
        });
        fs::remove_dir_all(&place).unwrap();
    }
}
