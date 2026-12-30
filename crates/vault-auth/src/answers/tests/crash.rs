//! An answer that is lost for real: the process is gone after the commit.

use std::process::Command;

use super::*;

const PLACE: &str = "T22D3_CRASH";
const TOKEN: &str = "T22D3_TOKEN";
const TEST: &str =
    "answers::tests::crash::a_refresh_whose_answer_was_lost_with_the_process_is_repeated";

/// The product's own answer, made and never sent.
fn child(place: &std::path::Path) {
    let place = std::mem::ManuallyDrop::new(Place(place.to_owned()));
    let token = std::env::var(TOKEN).unwrap();
    let vault = place.serve();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let question = CoreToAuth::Refresh(refresh(PHONE, &token, NOW));
    let answer = runtime.block_on(vault.answers.answer(question)).unwrap();
    assert!(matches!(got(&answer), Got::Pair(_)));
    std::process::abort();
}

/// SCR-064, test 6.
#[test]
fn a_refresh_whose_answer_was_lost_with_the_process_is_repeated() {
    if let Some(place) = std::env::var_os(PLACE) {
        return child(place.as_ref());
    }
    let place = Place::new();
    let vault = place.serve();
    let first = vault.connect().log_in(PHONE, NOW);
    drop(vault);
    assert_eq!(place.count("access_token"), 1);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([TEST, "--exact", "--nocapture"])
        .env(PLACE, &place.0)
        .env(TOKEN, &first.refresh)
        .output()
        .unwrap();
    assert!(!child.status.success());
    // It was stored.
    assert_eq!(place.count("access_token"), 2);

    let vault = place.serve();
    let mut core = vault.connect();
    // However late, because the pair that was lost was never used.
    let late = NOW + 500;
    let second = core.refresh(PHONE, &first.refresh, late).pair();
    assert_eq!(core.uses(&second.access, late), Got::Done);
    assert_eq!(core.refresh(PHONE, &first.refresh, late), SPENT);
    let next = core.refresh(PHONE, &second.refresh, late);
    assert!(matches!(next, Got::Pair(_)));
}
