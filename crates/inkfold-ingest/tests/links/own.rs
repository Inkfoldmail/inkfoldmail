//! The vault's own frames over two links of one edge (card T17e1, tests 6 and 7).

use inkfold_evp::{Directory, EdgeToVault, KeyBundle, OutStore, VaultToEdge};

use super::tools::*;

const BUNDLE: [u8; 20] = [7; 20];

fn frame() -> Vec<u8> {
    let mut frame = Vec::new();
    let signed = &BUNDLE;
    VaultToEdge::KeyBundle(KeyBundle { signed })
        .write(&mut frame)
        .unwrap();
    frame
}

fn directory() -> Vec<u8> {
    let mut frame = Vec::new();
    let signed = &BUNDLE;
    VaultToEdge::Directory(Directory { signed })
        .write(&mut frame)
        .unwrap();
    frame
}

/// A link that is up over a pipe of 8 bytes, which its `Welcome` fits.
async fn narrow(vault: &mut Vault) -> Edge {
    let mut link = vault.connect_over(8, Some(0), Duration::ZERO);
    link.greet().await;
    link
}

#[test]
fn a_newer_link_drops_the_old_object_before_it_starts_its_own() {
    // While `ready` waits, while `ask` does, and while the frame is half written.
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let _old = vault.link(0).await;
        let _new = vault.link(0).await;
        let lives = [Life::Started(0), Life::Dropped(0), Life::Started(1)];
        assert_eq!(vault.mine.lives(), lives);
    });
    paused(async {
        let mut vault = Vault::new(1, REAL);
        vault.mine.state.lock().unwrap().ask_hangs = true;
        vault.mine.has(&BUNDLE);
        let _old = vault.link(0).await;
        until(|| vault.mine.state.lock().unwrap().asked == [0]).await;
        vault.mine.state.lock().unwrap().ask_hangs = false;
        let mut new = vault.link(0).await;
        let lives = [Life::Started(0), Life::Dropped(0), Life::Started(1)];
        assert_eq!(vault.mine.lives(), lives);
        let mut read = vec![0; frame().len()];
        patiently(new.stream.read_exact(&mut read)).await.unwrap();
        assert_eq!(read, frame());
        assert_eq!(vault.mine.state.lock().unwrap().asked, [0, 1]);
    });
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut old = narrow(&mut vault).await;
        vault.mine.has(&BUNDLE);
        sleep(Duration::from_millis(1)).await;
        let mut new = vault.link(0).await;
        let lives = [Life::Started(0), Life::Dropped(0), Life::Started(1)];
        assert_eq!(vault.mine.lives(), lives);
        // Half a frame and no more on the old one, the whole of it on the new one, from the new object.
        assert_eq!(old.rest().await, frame()[..8]);
        let mut read = vec![0; frame().len()];
        patiently(new.stream.read_exact(&mut read)).await.unwrap();
        assert_eq!(read, frame());
        until(|| vault.mine.state.lock().unwrap().written == [1]).await;
        assert_eq!(vault.mine.state.lock().unwrap().asked, [0, 1]);
    });
}

#[test]
fn a_link_that_is_closed_for_a_late_frame_writes_nothing_more() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut link = narrow(&mut vault).await;
        vault.mine.has(&BUNDLE);
        sleep(seconds(6)).await;
        assert_eq!(link.rest().await, frame()[..8]);
        // No shutdown: a TLS stream writes in it.
        assert!(!vault.did(0).contains(&Did::Shut));
        assert_eq!(vault.open(), 0);
        assert_eq!(vault.mine.state.lock().unwrap().written, [0; 0]);
    });
}

/// The same for any other end: here a second `Hello`, with the frame half written.
#[test]
fn a_link_that_ends_otherwise_with_half_a_frame_is_not_shut_down_either() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut link = narrow(&mut vault).await;
        vault.mine.has(&BUNDLE);
        sleep(Duration::from_millis(1)).await;
        link.say(&HELLO).await;
        // Nothing is read until the link has ended, or the frame would be finished.
        sleep(seconds(10)).await;
        assert_eq!(link.rest().await, frame()[..8]);
        assert!(!vault.did(0).contains(&Did::Shut));
        assert_eq!(vault.open(), 0);
    });
}

/// Card T17d1, test 9: a `Directory` has no limit, and its frame is still one of the vault's own. The end here is a
/// second `Hello`; the close goes on writing until the frame is stuck, so nothing is read before that.
#[test]
fn a_link_that_ends_with_half_a_directory_is_not_shut_down() {
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut link = narrow(&mut vault).await;
        vault.mine.has_directory(&BUNDLE);
        sleep(Duration::from_millis(1)).await;
        link.say(&HELLO).await;
        sleep(seconds(130)).await;
        assert_eq!(link.rest().await, directory()[..8]);
        assert!(!vault.did(0).contains(&Did::Shut));
        assert_eq!(vault.open(), 0);
    });
    // A newer link takes its place.
    paused(async {
        let mut vault = Vault::new(1, REAL);
        let mut old = narrow(&mut vault).await;
        vault.mine.has_directory(&BUNDLE);
        sleep(Duration::from_millis(1)).await;
        let _new = vault.link(0).await;
        assert_eq!(old.rest().await, directory()[..8]);
        assert!(!vault.did(0).contains(&Did::Shut));
    });
}

#[test]
fn a_newer_links_object_never_hears_the_older_links_frames() {
    paused(async {
        let store = EdgeToVault::OutStore(OutStore {
            store: [1; 16],
            accepted: 1,
        });
        let mut said = Vec::new();
        store.write(&mut said).unwrap();
        let mut vault = Vault::new(1, REAL);
        let mut old = vault.link(0).await;
        old.say(&said).await;
        until(|| vault.mine.state.lock().unwrap().heard == [0]).await;
        // Half a frame is on the old link when the newer one takes its place.
        old.say(&said[..said.len() - 1]).await;
        let mut new = vault.link(0).await;
        // Its last byte, which a link that still lived would take for a second frame.
        old.stream.write_all(&said[said.len() - 1..]).await.ok();
        new.say(&said).await;
        sleep(seconds(1)).await;
        let heard = vault.mine.state.lock().unwrap().heard.clone();
        assert_eq!(heard, [0, 1]);
    });
}
