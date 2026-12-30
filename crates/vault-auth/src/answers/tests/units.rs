//! What no question over the socket can show.

use super::*;

#[test]
fn a_busy_database_is_asked_again_a_few_times() {
    let mut asked = 0;
    let answer = patiently(|| {
        asked += 1;
        if asked < 3 {
            Err(Error::Busy)
        } else {
            Ok(asked)
        }
    });
    assert_eq!(answer, Ok(3));

    asked = 0;
    let answer: Result<(), _> = patiently(|| {
        asked += 1;
        Err(Error::Busy)
    });
    assert_eq!((answer, asked), (Err(Error::Busy), 5));

    asked = 0;
    let answer: Result<(), _> = patiently(|| {
        asked += 1;
        Err(Error::Damaged)
    });
    assert_eq!((answer, asked), (Err(Error::Damaged), 1));
}

/// Nothing is poisoned: the next call has its turn.
#[tokio::test]
async fn a_call_that_panics_is_a_failure_and_the_next_one_runs() {
    let place = Arc::new(Mutex::new(1));
    let failed = on(&place, |_| -> () { panic!("on purpose") }).await;
    assert!(matches!(
        failed.map_err(No::from),
        Err(No::Fault(Fault::Panic))
    ));
    assert!(matches!(on(&place, |number| *number + 1).await, Ok(2)));
}

/// SCR-064, "Secrets": the owner of a buffer wipes it, and it never grows. That the memory is wiped when it is given back
/// cannot be seen without `unsafe`; the types say it.
#[test]
fn an_answer_has_its_room_from_the_start_and_is_wiped_by_its_type() {
    let token = "x".repeat(43);
    let pair = Pair {
        access_token: Zeroizing::new(token.clone()),
        refresh_token: Zeroizing::new(token),
        expires_in: 900,
    };
    let largest = frame(&AuthToCore::LoginAnswer([[1; 32]; 10]));
    for made in [pair_frame(&pair), largest] {
        let Ok(mut frame): Result<Zeroizing<Vec<u8>>, No> = made else {
            panic!("no frame")
        };
        assert_eq!(frame.capacity(), AuthToCore::LARGEST_FRAME);
        let start = frame.as_ptr();
        zeroize::Zeroize::zeroize(&mut frame);
        assert_eq!((frame.len(), frame.as_ptr()), (0, start));
    }
}

#[test]
fn a_text_or_a_number_that_does_not_fit_is_our_fault() {
    let ours = |no| matches!(no, No::Fault(Fault::Frame));
    assert!(text("short").is_err_and(ours));
    assert!(whole_seconds(65_536).is_err_and(ours));
    assert!(frame(&AuthToCore::Wait(Wait { seconds: 901 })).is_err_and(ours));
    assert!(split::<2>(&[0; 96]).is_err_and(ours));
    assert!(joined::<96>(&[[0; 32]; 2]).is_err());
}

#[test]
fn every_failure_has_a_name_without_a_value() {
    use inkfold_tenancy::Error as Tenancy;
    let names = [
        (Error::ReadOnly, ("read only", 0)),
        (Error::Busy, ("busy", 0)),
        (Error::Time, ("time", 0)),
        (Error::NoRandomness, ("no randomness", 0)),
        (Error::DeviceExists, ("device exists", 0)),
        (Error::Damaged, ("damaged", 0)),
        (Error::Database(Tenancy::NoDatabase), ("no database", 0)),
        (
            Error::Database(Tenancy::Sqlite { code: 11 }),
            ("database", 11),
        ),
        (Error::Database(Tenancy::Path), ("database", 0)),
    ];
    for (error, wanted) in names {
        assert_eq!(Fault::Database(error).name(), wanted);
    }
    assert_eq!(Fault::Opaque.name(), ("OPAQUE", 0));
    assert_eq!(Fault::Panic.name(), ("panic", 0));
    assert_eq!(Fault::Frame.name(), ("frame", 0));
    assert!(matches!(
        No::from(login::Refusal::Internal),
        No::Fault(Fault::Opaque)
    ));
}
