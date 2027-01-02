//! Private single-edge test-install liveness (SCR-195). The link owns each live generation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use inkfold_ingest::{OutSaid, Own, OwnFrame, OwnLink};

use crate::enrol::Edge;

#[derive(Default)]
pub struct Live {
    last: AtomicU64,
    current: AtomicU64,
}

impl Edge for Live {
    fn authority_known(&self) -> bool {
        self.current.load(SeqCst) != 0
    }
}

impl Live {
    fn begin(self: &Arc<Self>) -> Option<Generation> {
        // Zero is down. Exhaustion fails closed instead of reusing a generation.
        let last = self
            .last
            .try_update(SeqCst, SeqCst, |last| last.checked_add(1))
            .ok()?;
        let id = last + 1;
        self.current.store(id, SeqCst);
        Some(Generation {
            state: Arc::clone(self),
            id,
        })
    }
}

struct Generation {
    state: Arc<Live>,
    id: u64,
}

impl Generation {
    fn end(&self) {
        let _previous = self
            .state
            .current
            .compare_exchange(self.id, 0, SeqCst, SeqCst);
    }
}

impl Drop for Generation {
    fn drop(&mut self) {
        self.end();
    }
}

pub struct Track<O> {
    pub own: O,
    pub live: Option<Arc<Live>>,
}

impl<O: Own> Own for Track<O> {
    type Link = Tracked<O::Link>;

    fn start(&self, edge: usize) -> Self::Link {
        Tracked {
            own: self.own.start(edge),
            generation: self.live.as_ref().and_then(Live::begin),
        }
    }
}

pub struct Tracked<L> {
    own: L,
    generation: Option<Generation>,
}

impl<L: OwnLink> OwnLink for Tracked<L> {
    fn ready(&self) -> impl Future<Output = ()> + Send {
        self.own.ready()
    }

    fn ask(&self) -> impl Future<Output = Option<OwnFrame>> + Send {
        self.own.ask()
    }

    fn written(&self) {
        self.own.written();
    }

    fn heard(&self, said: OutSaid) -> bool {
        self.own.heard(said)
    }

    fn ended(&self) {
        if let Some(generation) = &self.generation {
            generation.end();
        }
        self.own.ended();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_link::Quiet;

    #[test]
    fn ended_and_cancelled_links_go_down() {
        let live = Arc::new(Live::default());
        let track = Track {
            own: Quiet,
            live: Some(Arc::clone(&live)),
        };
        assert!(!live.authority_known());
        let first = track.start(0);
        assert!(live.authority_known());
        first.ended();
        assert!(!live.authority_known());
        let second = track.start(0);
        assert!(live.authority_known());
        drop(first);
        assert!(live.authority_known());
        drop(second);
        assert!(!live.authority_known());
    }

    #[test]
    fn replacement_has_a_down_interval_and_only_its_owner_can_clear_it() {
        let live = Arc::new(Live::default());
        let track = Track {
            own: Quiet,
            live: Some(Arc::clone(&live)),
        };
        let previous = track.start(0);
        assert!(live.authority_known());
        let delayed = live.begin().unwrap();
        previous.ended();
        drop(previous);
        assert!(live.authority_known());
        drop(delayed);
        assert!(!live.authority_known());
        let replacement = track.start(0);
        assert!(live.authority_known());
        replacement.ended();
        assert!(!live.authority_known());
    }
}
