//! The library's log calls are compiled out (SCR-017).

use std::sync::atomic::{AtomicUsize, Ordering};

use log::{LevelFilter, Log, Metadata, Record};

use crate::support::{TEXT, account, open, seal, secret};

static RECORDS: AtomicUsize = AtomicUsize::new(0);

struct Recorder;

impl Log for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, _: &Record<'_>) {
        RECORDS.fetch_add(1, Ordering::Relaxed);
    }

    fn flush(&self) {}
}

/// Without `max_level_off` these calls log: the library reports each packet header it writes.
#[test]
fn the_library_logs_nothing() {
    log::set_logger(&Recorder).unwrap();
    log::set_max_level(LevelFilter::Trace);
    log::logger().log(&Record::builder().build());
    assert_eq!(RECORDS.load(Ordering::Relaxed), 1, "the recorder works");

    let (pkesk, seipd) = seal(TEXT, true);
    assert_eq!(open(&pkesk, &seipd, &secret(account())).unwrap(), TEXT);
    assert_eq!(RECORDS.load(Ordering::Relaxed), 1);
    assert_eq!(log::STATIC_MAX_LEVEL, LevelFilter::Off);
}
