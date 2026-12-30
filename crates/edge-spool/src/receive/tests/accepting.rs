//! Who is let in. Most of it over a real socket, under the one UID of the test: real UIDs need root, and are owed by
//! the card of the service.

use std::os::unix::fs::MetadataExt;

use super::failures::settle;
use super::*;

struct Socket {
    dir: Dir,
    path: PathBuf,
    quit: oneshot::Sender<()>,
    listening: JoinHandle<Ended>,
}

/// Listens on a real socket. `change` gets the settings, in which this process is `edge-smtpd`.
fn on_a_socket(change: impl FnOnce(&mut Settings)) -> Socket {
    let dir = Dir::new();
    let path = dir.0.join("s");
    let mut settings = settings();
    settings.uid = fs::metadata(&dir.0).unwrap().uid();
    change(&mut settings);
    let (quit, asked) = oneshot::channel();
    let listening = tokio::spawn(listen(
        UnixListener::bind(&path).unwrap(),
        Faulty::new(&dir),
        settings,
        Stop::new(),
        async {
            asked.await.ok();
        },
    ));
    Socket {
        dir,
        path,
        quit,
        listening,
    }
}

async fn connect(path: &Path) -> UnixStream {
    busy(UnixStream::connect(path)).await.unwrap()
}

/// Sends and gives the answer. The listener may close before it has read, so the write may fail.
async fn hand_over(stream: &mut UnixStream, bytes: &[u8]) -> Vec<u8> {
    busy(stream.write_all(bytes)).await.ok();
    busy(answer(stream)).await
}

#[test]
fn inv_7_another_uid_gets_nothing() {
    let lines = logged(module_path!(), "inv_7_another_uid_gets_nothing", async {
        let socket = on_a_socket(|settings| settings.uid += 1);
        let mut stream = connect(&socket.path).await;
        let message = two_records(1).concat();
        assert_eq!(hand_over(&mut stream, &message).await, NOTHING);
        socket.quit.send(()).unwrap();
        assert_eq!(busy(socket.listening).await.unwrap(), Ended::Quit);
        assert_eq!(socket.dir.count(), (0, 0));
    });
    let [line] = &*lines else {
        panic!("not one line: {lines:?}");
    };
    let uid = fs::metadata(&Dir::new().0).unwrap().uid();
    assert!(line.contains(r#"level="WARN""#), "{line}");
    let end = format!(r#"message="refused" uid="{uid}" reason="unknown caller" left_out="0""#);
    assert!(line.ends_with(&end), "{line}");
}

#[test]
fn inv_7_one_line_a_second_for_refused_connections() {
    let lines = logged(
        module_path!(),
        "inv_7_one_line_a_second_for_refused_connections",
        async {
            let dir = Dir::new();
            let mut one = settings();
            one.connections = 1;
            let running = Running::with(&Faulty::new(&dir), one);
            let refuse = async |uid| {
                let mut client = running.connect_with(1 << 20, uid);
                assert_eq!(client.answer().await, NOTHING);
                assert_eq!(client.seen.read.load(SeqCst), 0);
            };
            refuse(None).await;
            refuse(Some(UID + 1)).await;
            advance(before(Duration::from_secs(1))).await;
            refuse(Some(0)).await;
            advance(MS).await;
            // One silent connection for each place of the sum, which is twice the limit of one kind.
            let first = running.connect();
            first.waited_for().await;
            let second = running.connect();
            second.waited_for().await;
            refuse(Some(UID)).await;
            running.peers.send(Err(ErrorKind::Other.into())).ok();
            settle().await;
        },
    );
    let ends = [
        r#"message="refused" uid="none" reason="unknown caller" left_out="0""#,
        r#"message="refused" uid="71" reason="too many connections" left_out="2""#,
        r#"message="accept failed""#,
    ];
    assert_eq!(lines.len(), ends.len(), "{lines:?}");
    for (line, end) in lines.iter().zip(ends) {
        assert!(line.ends_with(end), "{line}");
    }
}

#[tokio::test(start_paused = true)]
async fn inv_5_one_connection_more_than_the_limit() {
    let socket = on_a_socket(|settings| settings.connections = 2);
    let mut first = connect(&socket.path).await;
    let second = connect(&socket.path).await;
    let mut second = second;
    // A connection counts for its kind from its first frame on.
    let message = two_records(1);
    busy(first.write_all(&message[0])).await.unwrap();
    busy(second.write_all(&two_records(5)[0])).await.unwrap();
    settle().await;
    let mut third = connect(&socket.path).await;
    assert_eq!(hand_over(&mut third, &message.concat()).await, NOTHING);
    assert_eq!(hand_over(&mut first, &message[1..].concat()).await, STORED);
    drop(second);
    // The place is free only after the stream is closed, and nobody tells a client when.
    let message = two_records(3).concat();
    busy(async {
        loop {
            let mut next = connect(&socket.path).await;
            if hand_over(&mut next, &message).await == STORED {
                break;
            }
        }
    })
    .await;
    assert_eq!(socket.dir.count(), (0, 4));
}

#[tokio::test(start_paused = true)]
async fn inv_5_a_message_still_counts_when_its_session_is_gone() {
    let dir = Dir::new();
    let store = Faulty::new(&dir);
    let mut one = settings();
    one.connections = 1;
    let running = Running::with(&store, one);
    let (act, mut hand) = hold(Act::HoldBefore);
    store.plan(6, act);
    let mut client = running.connect_with(4, Some(UID));
    client.send(&two_records(1).concat()).await;
    hand.arrived().await;
    drop(client);
    settle().await;
    let mut next = running.connect();
    next.send(&two_records(3)[0]).await;
    assert_eq!(next.answer().await, NOTHING);
    drop(hand);
    busy(async {
        loop {
            let mut next = running.connect();
            next.stream.write_all(&two_records(3).concat()).await.ok();
            if next.answer().await == STORED {
                break;
            }
        }
    })
    .await;
}

/// The session writes on and does not look for an answer until it has to.
#[tokio::test(start_paused = true)]
async fn an_early_refusal_is_read_while_the_session_writes() {
    let socket = on_a_socket(|_| {});
    let (mut reads, mut writes) = connect(&socket.path).await.into_split();
    busy(writes.write_all(&begin(1, [1_048_577, 0, 0, 0])))
        .await
        .unwrap();
    // More than a socket holds, so the listener has to read it.
    let rest = vec![0x22; 8 << 20];
    busy(writes.write_all(&rest)).await.unwrap();
    assert_eq!(busy(answer(&mut reads)).await, refused(4));
    drop(writes);
    assert_eq!(busy(answer(&mut reads)).await, NOTHING);
    assert_eq!(socket.dir.count(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn an_accept_that_fails_waits_unless_it_is_about_one_connection() {
    let dir = Dir::new();
    let running = Running::new(&Faulty::new(&dir));
    let one_connection = [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::Interrupted,
    ];
    for kind in one_connection {
        running.peers.send(Err(kind.into())).ok();
    }
    running.connect().waited_for().await;

    running.peers.send(Err(ErrorKind::Other.into())).ok();
    let client = running.connect();
    settle().await;
    advance(before(ACCEPT_PAUSE)).await;
    settle().await;
    assert!(!client.seen.waits.load(SeqCst));
    advance(2 * MS).await;
    client.waited_for().await;
}
