//! A `vault-auth` that is none: a Unix socket in a temporary directory, which reads and writes with `inkfold-evp` and
//! does with each question what the test says. Threads, so that it goes on whatever the runtime of the test does.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use inkfold_evp::{AuthToCore, Budget, CoreToAuth};

/// What the fake does with a question.
pub enum Reply {
    /// Writes these bytes and waits for the next question.
    Bytes(Vec<u8>),
    /// Writes each part after its pause, then waits for the next question.
    Parts(Vec<(Duration, Vec<u8>)>),
    /// Writes these bytes and closes.
    Close(Vec<u8>),
    Silence,
}

pub fn frame(answer: &AuthToCore<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    answer.write(&mut out).unwrap();
    out
}

pub fn answers(answer: &AuthToCore<'_>) -> Reply {
    Reply::Bytes(frame(answer))
}

#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    pub open: AtomicUsize,
    pub most_open: AtomicUsize,
    pub questions: AtomicUsize,
    pub bytes: AtomicUsize,
}

pub struct Fake {
    pub socket: PathBuf,
    pub seen: Arc<Seen>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        std::fs::remove_dir_all(self.socket.parent().unwrap()).ok();
    }
}

/// A new directory, and in it the path of a socket. Short, because macOS takes at most 104 bytes.
pub fn socket_path() -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!("if4a-{}-{count}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    directory.join("s")
}

type Script = dyn Fn(&CoreToAuth) -> Reply + Send + Sync;

impl Fake {
    pub fn new(script: impl Fn(&CoreToAuth) -> Reply + Send + Sync + 'static) -> Self {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Seen::default());
        let script: Arc<Mutex<Arc<Script>>> = Arc::new(Mutex::new(Arc::new(script)));
        let counts = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let (seen, script) = (Arc::clone(&counts), Arc::clone(&script.lock().unwrap()));
                seen.connections.fetch_add(1, Ordering::SeqCst);
                let open = seen.open.fetch_add(1, Ordering::SeqCst) + 1;
                seen.most_open.fetch_max(open, Ordering::SeqCst);
                std::thread::spawn(move || {
                    serve(stream, &seen, &*script);
                    seen.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { socket, seen }
    }
}

fn serve(mut stream: UnixStream, seen: &Seen, script: &Script) {
    let mut bytes = Vec::new();
    let mut chunk = [0; CoreToAuth::LARGEST_FRAME];
    loop {
        let mut budget = Budget::new(CoreToAuth::LARGEST_FRAME);
        let Some((question, length)) = CoreToAuth::read(&bytes, &mut budget).unwrap() else {
            let Ok(read @ 1..) = stream.read(&mut chunk) else {
                return;
            };
            seen.bytes.fetch_add(read, Ordering::SeqCst);
            bytes.extend_from_slice(&chunk[..read]);
            continue;
        };
        bytes.drain(..length);
        seen.questions.fetch_add(1, Ordering::SeqCst);
        // A client that has gone makes a write fail, which is no fault of the fake.
        match script(&question) {
            Reply::Bytes(answer) => drop(stream.write_all(&answer)),
            Reply::Parts(parts) => {
                for (pause, part) in parts {
                    std::thread::sleep(pause);
                    drop(stream.write_all(&part));
                }
            }
            Reply::Close(answer) => return drop(stream.write_all(&answer)),
            Reply::Silence => {}
        }
    }
}
