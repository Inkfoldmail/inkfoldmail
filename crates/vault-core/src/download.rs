//! The one way to read a blob.

use std::io::Read;

use crate::ports::{AccountId, BlobId, Door, Refusal, Store};

/// Opens a blob in the account that the door gives. It takes no place among the uploads.
pub fn download(
    door: &impl Door,
    store: &impl Store,
    named: AccountId,
    blob: BlobId,
) -> Result<Box<dyn Read>, Refusal> {
    store.open(door.enter(named)?, blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::{Call, FakeDoor, FakeStore, MINE, OTHER, named};

    const MY_BLOB: BlobId = BlobId([1; 16]);
    const OTHER_BLOB: BlobId = BlobId([2; 16]);
    const NO_BLOB: BlobId = BlobId([3; 16]);

    fn store() -> FakeStore {
        FakeStore {
            blobs: vec![(MINE, MY_BLOB, b"mine"), (OTHER, OTHER_BLOB, b"other")],
            ..FakeStore::default()
        }
    }

    #[test]
    fn a_blob_of_the_caller_is_opened() {
        let (door, store) = (FakeDoor::of(MINE), store());
        let mut body = download(&door, &store, named(MINE), MY_BLOB).unwrap();
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"mine");
        assert_eq!(door.asked(), [named(MINE)]);
        assert_eq!(store.calls(), [Call::Open(MINE, MY_BLOB)]);
    }

    #[test]
    fn a_blob_of_another_account_is_refused_like_one_that_nobody_has() {
        for blob in [OTHER_BLOB, NO_BLOB] {
            let store = store();
            let answer = download(&FakeDoor::of(MINE), &store, named(MINE), blob);
            assert_eq!(answer.err(), Some(Refusal::NoSuchBlob));
            assert_eq!(store.calls(), [Call::Open(MINE, blob)]);
        }
    }

    #[test]
    fn who_is_refused_at_the_door_does_not_reach_the_store() {
        for (door, refusal) in [
            (FakeDoor::without_device(), Refusal::NoDevice),
            (FakeDoor::of(MINE), Refusal::NotYourAccount),
        ] {
            for blob in [OTHER_BLOB, NO_BLOB] {
                let store = store();
                let answer = download(&door, &store, named(OTHER), blob);
                assert_eq!(answer.err(), Some(refusal));
                assert_eq!(store.calls(), []);
            }
        }
    }
}
