//! A store and a key that live in memory and are gone with it.

use std::future::ready;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use ed25519_dalek::{Signer, SigningKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::platform::{DeviceKey, Hold, NoSignature, Store, StoreFailed};

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;

/// A [`Store`] that forgets. Share it by reference: a second one is another store, and a device whose tokens are in
/// two stores gets revoked.
#[derive(Default)]
pub struct MemoryStore(Mutex<State>);

#[derive(Default)]
struct State {
    record: Option<Zeroizing<Vec<u8>>>,
    held: bool,
    waiting: Vec<Waker>,
}

impl MemoryStore {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Store for MemoryStore {
    type Hold<'a> = MemoryHold<'a>;

    fn read(&self) -> impl Future<Output = Result<Option<Zeroizing<Vec<u8>>>, StoreFailed>> {
        ready(Ok(self.state().record.clone()))
    }

    async fn hold(&self) -> Result<MemoryHold<'_>, StoreFailed> {
        Ok(Waiting(self).await)
    }
}

struct Waiting<'a>(&'a MemoryStore);

impl<'a> Future for Waiting<'a> {
    type Output = MemoryHold<'a>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<MemoryHold<'a>> {
        let mut state = self.0.state();
        if state.held {
            let waker = context.waker();
            if !state.waiting.iter().any(|known| known.will_wake(waker)) {
                state.waiting.push(waker.clone());
            }
            return Poll::Pending;
        }
        state.held = true;
        Poll::Ready(MemoryHold(self.0))
    }
}

/// The hold of a [`MemoryStore`].
pub struct MemoryHold<'a>(&'a MemoryStore);

impl Hold for MemoryHold<'_> {
    fn replace(&mut self, record: &[u8]) -> impl Future<Output = Result<(), StoreFailed>> {
        self.0.state().record = Some(Zeroizing::new(record.to_vec()));
        ready(Ok(()))
    }
}

impl Drop for MemoryHold<'_> {
    fn drop(&mut self) {
        let waiting = {
            let mut state = self.0.state();
            state.held = false;
            std::mem::take(&mut state.waiting)
        };
        // All of them: one that was given up would swallow the only call.
        waiting.into_iter().for_each(Waker::wake);
    }
}

/// A device key in memory: wiped when dropped, and without `Debug`.
pub struct MemoryKey(SigningKey);

/// Stops the build if the library's key is not wiped: that needs its feature `zeroize`.
const _: () = {
    const fn wiped_when_dropped<T: ZeroizeOnDrop>() {}
    wiped_when_dropped::<SigningKey>();
};

impl MemoryKey {
    /// The key of a seed, which is the private key of RFC 8032. The caller keeps the seed in a `Zeroizing`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }
}

impl DeviceKey for MemoryKey {
    fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, NoSignature>> {
        ready(Ok(self.0.sign(message).to_bytes().to_vec()))
    }
}
