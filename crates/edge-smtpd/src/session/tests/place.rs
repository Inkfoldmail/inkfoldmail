//! The place of a session is free only once its socket is closed, whichever way the session ends.

use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex};

use super::fakes::{FakeRecipients, NoTls, PEER, Panics, World, paused, settings};
use crate::session::{Settings, serve};

/// A socket that notes, when it is closed, whether its network was still full.
struct Watched {
    stream: DuplexStream,
    settings: Arc<Settings>,
    full: Arc<Mutex<Vec<bool>>>,
}

impl Drop for Watched {
    fn drop(&mut self) {
        let full = self.settings.admission.enter(PEER).is_none();
        self.full.lock().unwrap().push(full);
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[test]
fn inv_5_the_socket_is_closed_before_the_place_is_free() {
    const DATA: &str = "EHLO a\r\nMAIL FROM:<>\r\nRCPT TO:<b@x>\r\nDATA\r\n";
    paused(async {
        for (way, sent, abort) in [
            ("the client quits", "QUIT\r\n", false),
            ("the client closes", "", false),
            ("dropped in the session", "", true),
            ("dropped in the wait after the last reply", "QUIT\r\n", true),
            ("a port panics", DATA, false),
        ] {
            let settings = Arc::new(settings());
            let enter = || settings.admission.enter(PEER);
            let _four: Vec<_> = (0..4).map(|_| enter().unwrap()).collect();
            let full = Arc::new(Mutex::new(Vec::new()));
            let (mut client, stream) = duplex(4096);
            let socket = Watched {
                stream,
                settings: Arc::clone(&settings),
                full: Arc::clone(&full),
            };
            let ours = Arc::clone(&settings);
            let session = tokio::spawn(async move {
                let mut recipients = FakeRecipients(World::default());
                let mut no_tls = NoTls(PhantomData);
                serve(
                    &ours,
                    PEER,
                    socket,
                    &mut recipients,
                    &mut Panics,
                    &mut no_tls,
                )
                .await;
            });
            client.write_all(sent.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            if abort {
                assert!(!session.is_finished(), "{way}");
                session.abort();
            } else {
                drop(client);
            }
            let ended = session.await;
            assert_eq!(ended.is_err_and(|error| error.is_panic()), sent == DATA);
            assert_eq!(*full.lock().unwrap(), [true], "{way}");
            let fifth = enter();
            assert!(fifth.is_some() && enter().is_none(), "{way}");
        }
    });
}
