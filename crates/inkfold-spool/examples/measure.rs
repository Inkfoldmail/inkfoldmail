#![forbid(unsafe_code)]
//! The measurements of task card T14a: `cargo run --release -p inkfold-spool --example measure -- <new dir>`.
//! It needs about 1 GB on the disk that it measures, and leaves the directory for the caller to delete.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use inkfold_spool::{Name, Spool};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const LIMIT: u64 = 1 << 30;

fn new_root(at: &Path, name: &str) -> Result<PathBuf> {
    let root = at.join(name);
    for dir in ["tmp", "ready", "inflight"] {
        fs::create_dir_all(root.join(dir))?;
    }
    Ok(root)
}

fn time_of_open(at: &Path) -> Result<()> {
    for dir in ["ready", "inflight"] {
        let root = new_root(at, &format!("open-{dir}"))?;
        for number in 0..100_000 {
            fs::write(root.join(dir).join(format!("{number}.vsp")), [0; 64])?;
        }
        let start = Instant::now();
        let (_, found) = Spool::open(&root, LIMIT)?;
        println!(
            "open, 100,000 files in {dir}: {:?} {found:?}",
            start.elapsed()
        );
    }
    Ok(())
}

fn records_in_a_second(at: &Path, writers: usize) -> Result<()> {
    let (spool, _) = Spool::open(&new_root(at, &format!("store-{writers}"))?, LIMIT)?;
    let piece = vec![0xA5; 64 * 1024];
    let store = |writer: usize| -> Result<u32> {
        let start = Instant::now();
        let mut stored = 0;
        while start.elapsed() < Duration::from_secs(1) {
            let mut record = spool.create(Name::new(&format!("{writer}-{stored}.vsp"))?)?;
            for _ in 0..4 {
                record = record.write(&piece)?;
            }
            record.commit()?;
            stored += 1;
        }
        Ok(stored)
    };
    let stored = thread::scope(|scope| {
        let store = &store;
        let threads: Vec<_> = (0..writers)
            .map(|writer| scope.spawn(move || store(writer)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().map_err(|_| "a writer panicked")?)
            .sum::<Result<u32>>()
    })?;
    println!("256 KiB records in one second, {writers} writers: {stored}");
    Ok(())
}

fn main() -> Result<()> {
    let at = PathBuf::from(std::env::args().nth(1).ok_or("which directory?")?);
    time_of_open(&at)?;
    records_in_a_second(&at, 1)?;
    records_in_a_second(&at, 8)
}
