use super::*;

#[test]
fn the_newest_key_is_the_last_one_and_only_ended_keys_go() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(db.newest_submission_key(), Ok(None));
    for key in [b"old", b"mid", b"new"] {
        db.add_submission_key(key).unwrap();
        assert_eq!(db.newest_submission_key(), Ok(Some(key.to_vec())));
    }
    let mut asked = Vec::new();
    db.remove_submission_keys(|key| {
        // No lock is held: this would wait for ever.
        assert!(db.device(ANNAS).unwrap().is_some());
        asked.push(key.to_vec());
        key == b"old"
    })
    .unwrap();
    assert_eq!(asked, [b"old", b"mid", b"new"]);
    asked.clear();
    drop(db);

    let db = SystemDb::open(&dir.file()).unwrap();
    db.remove_submission_keys(|key| {
        asked.push(key.to_vec());
        key == b"new"
    })
    .unwrap();
    assert_eq!(asked, [b"mid", b"new"]);
    assert_eq!(db.newest_submission_key(), Ok(Some(b"mid".to_vec())));
}

/// The newest key goes while a new one, which gets its `seq`, comes.
#[test]
fn a_key_that_comes_meanwhile_is_not_deleted() {
    let dir = Dir::new();
    let db = dir.with_devices();
    db.add_submission_key(b"old").unwrap();
    db.remove_submission_keys(|_| {
        lock(&db.writer)
            .execute("DELETE FROM submission_key", [])
            .unwrap();
        db.add_submission_key(b"new").unwrap();
        true
    })
    .unwrap();
    assert_eq!(db.newest_submission_key(), Ok(Some(b"new".to_vec())));
}

#[test]
fn every_kept_key_is_given_newest_first() {
    let dir = Dir::new();
    let db = dir.with_devices();
    assert_eq!(db.submission_keys(), Ok(Vec::new()));
    for key in [b"old", b"mid", b"new"] {
        db.add_submission_key(key).unwrap();
    }
    assert_eq!(
        db.submission_keys(),
        Ok(vec![b"new".to_vec(), b"mid".to_vec(), b"old".to_vec()])
    );
}
