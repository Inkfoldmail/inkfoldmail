//! Many sessions at once, on more than one thread, in real time and over a real socket.

use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicU16;

use super::*;

const SESSIONS: usize = 16;
/// The messages that are stored before the planned stop.
const MESSAGES: usize = 100;

/// What a session does next, in turn.
async fn next(stream: &mut UnixStream, turn: usize, number: u16) -> Vec<u8> {
    let mut bytes = two_records(number).concat();
    match turn % 4 {
        // It goes away in the middle.
        0 => {
            bytes.truncate(turn * 37 % bytes.len());
            stream.write_all(&bytes).await.ok();
            return Vec::new();
        }
        1 => {
            bytes = record(number, [1, 1, 1, 1]).concat();
            bytes.extend(begin(number + 1, [1_048_577, 0, 0, 0]));
        }
        _ => {}
    }
    // The planned stop can close the connection while this is written.
    stream.write_all(&bytes).await.ok();
    answer(stream).await
}

/// The service ends by `quit` and never by dropping [`listen`]: then what was answered is exactly what is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_planned_stop_under_load_keeps_what_was_answered_and_nothing_else() {
    let dir = Dir::new();
    let path = dir.0.join("s");
    let mut settings = settings();
    settings.uid = fs::metadata(&dir.0).unwrap().uid();
    settings.connections = 64;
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
    let stored = Arc::<AtomicUsize>::default();
    let numbers = Arc::<AtomicU16>::default();
    let mut sessions = JoinSet::new();
    for first in 0..SESSIONS {
        let (path, stored, numbers) = (path.clone(), Arc::clone(&stored), Arc::clone(&numbers));
        sessions.spawn(async move {
            // Until nobody listens any more.
            for turn in first.. {
                let Ok(mut stream) = UnixStream::connect(&path).await else {
                    return;
                };
                let number = numbers.fetch_add(2, SeqCst);
                let answer = next(&mut stream, turn, number).await;
                match turn % 4 {
                    _ if answer.is_empty() => {}
                    1 => assert_eq!(answer, refused(4)),
                    _ => {
                        assert_eq!(answer, STORED);
                        stored.fetch_add(1, SeqCst);
                    }
                }
            }
        });
    }
    let all = async {
        while stored.load(SeqCst) < MESSAGES {
            sleep(MS).await;
        }
        quit.send(()).unwrap();
        assert_eq!(listening.await.unwrap(), Ended::Quit);
        while let Some(session) = sessions.join_next().await {
            session.unwrap();
        }
    };
    timeout(Duration::from_secs(120), all).await.unwrap();
    assert_eq!(dir.count(), (0, 2 * stored.load(SeqCst)));
}
