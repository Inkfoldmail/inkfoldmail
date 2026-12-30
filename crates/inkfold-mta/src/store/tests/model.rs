//! The rules of the fake, so that it cannot drift from the model of SCR-042, change 3, and SCR-090.

use super::*;

fn plain(files: &[(Dir, &str, &[u8])]) -> Disk {
    disk(
        files
            .iter()
            .map(|(dir, name, bytes)| ((*dir, (*name).to_owned()), Node::File(bytes.to_vec()))),
    )
}

#[test]
fn a_file_that_was_not_synced_keeps_any_prefix_and_a_synced_one_all() {
    let fs = FakeFs::new(&disk([]));
    let mut file = fs.create(Dir::Ready, "a").unwrap();
    fs.sync_dir(Dir::Ready).unwrap();
    file.write(b"one").unwrap();
    let states = |ends: &[&[u8]]| {
        ends.iter()
            .map(|end| plain(&[(Dir::Ready, "a", end)]))
            .collect()
    };
    assert_eq!(fs.all_crashes(), states(&[b"", b"o", b"on", b"one"]));
    file.sync().unwrap();
    assert_eq!(fs.all_crashes(), states(&[b"one"]));

    // An append leaves any prefix of the new bytes, and never less than what was synced before.
    let mut file = fs.append(Dir::Ready, "a").unwrap();
    file.write(b"23").unwrap();
    assert_eq!(fs.all_crashes(), states(&[b"one", b"one2", b"one23"]));
    file.sync().unwrap();
    // A cut can be undone until it is synced.
    file.cut(3).unwrap();
    assert_eq!(fs.live(), plain(&[(Dir::Ready, "a", b"one")]));
    assert_eq!(fs.all_crashes(), states(&[b"one", b"one2", b"one23"]));
    file.sync().unwrap();
    assert_eq!(fs.all_crashes(), states(&[b"one"]));
}

#[test]
fn after_a_rename_each_name_is_alone_until_its_directory_is_synced() {
    let fs = FakeFs::new(&plain(&[(Dir::Tmp, "a", b"one")]));
    fs.rename("a", Dir::Ready).unwrap();
    let (tmp, ready): ((_, _, &[u8]), (_, _, &[u8])) =
        ((Dir::Tmp, "a", b"one"), (Dir::Ready, "a", b"one"));
    let every_way = [
        plain(&[]),
        plain(&[tmp]),
        plain(&[ready]),
        plain(&[tmp, ready]),
    ];
    assert_eq!(fs.all_crashes(), every_way.into());
    fs.sync_dir(Dir::Ready).unwrap();
    assert_eq!(
        fs.all_crashes(),
        [plain(&[ready]), plain(&[tmp, ready])].into()
    );
    fs.sync_dir(Dir::Tmp).unwrap();
    assert_eq!(fs.all_crashes(), [plain(&[ready])].into());
}

#[test]
fn a_mark_that_replaces_another_leaves_one_of_the_two() {
    let fs = FakeFs::new(&plain(&[
        (Dir::Tmp, "a.vol", b"new"),
        (Dir::Ready, "a.vol", b"old"),
    ]));
    fs.sync_dir(Dir::Tmp).unwrap();
    fs.rename("a.vol", Dir::Ready).unwrap();
    for left in fs.all_crashes() {
        let ready = &left[&(Dir::Ready, "a.vol".into())];
        assert!(
            [b"old", b"new"]
                .iter()
                .any(|one| *ready == Node::File(one.to_vec()))
        );
    }
}

/// SCR-090: two names on a file with one link.
#[test]
fn with_one_link_the_removal_of_one_name_frees_the_other() {
    let both = plain(&[(Dir::Tmp, "a", b"one"), (Dir::Ready, "a", b"one")]);
    let after = |fs: FakeFs| {
        fs.remove(Dir::Tmp, "a").unwrap();
        fs.live()
    };
    assert_eq!(
        after(FakeFs::new(&both)),
        plain(&[(Dir::Ready, "a", b"one")])
    );
    assert_eq!(
        after(FakeFs::with_one_link(&both)),
        plain(&[(Dir::Ready, "a", b"")])
    );
    // The store file has its other name in the root.
    let store = Node::File(encode_store(STORE_NAME));
    let both = disk([((Dir::Tmp, "store".into()), store)]);
    let fs = FakeFs::with_one_link(&both);
    fs.remove(Dir::Tmp, "store").unwrap();
    assert_eq!(
        fs.live()[&(Dir::Root, "store".into())],
        Node::File(Vec::new())
    );
}

#[test]
fn a_directory_that_was_not_synced_into_the_root_takes_its_files_along() {
    let fs = FakeFs::new(&Disk::new());
    fs.make_dir(Dir::Tmp).unwrap();
    let mut file = fs.create(Dir::Tmp, "a").unwrap();
    file.write(b"1").unwrap();
    file.sync().unwrap();
    fs.sync_dir(Dir::Tmp).unwrap();
    assert!(fs.all_crashes().contains(&Disk::new()));
    fs.sync_dir(Dir::Root).unwrap();
    assert_eq!(fs.all_crashes().len(), 1);
}
