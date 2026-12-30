//! Which device to push now, and when to look again (SCR-077, decisions 2 and 6). Pure: the caller brings the
//! time, as the time since some fixed moment, and does what the queue says.
//!
//! What waits for one device is one push, however much mail came, and it lives in memory only.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use crate::handle::Handle;

#[cfg(test)]
mod tests;

pub type AccountId = [u8; 16];
pub type DeviceId = [u8; 16];
pub type Device = (AccountId, DeviceId);

/// 250 accounts with 16 devices.
pub const PLACES: usize = 4_000;
/// The largest `ttl` that the relay takes (SCR-076, decision 2).
const LONGEST_LIFE: Duration = Duration::from_hours(24);
/// A longer `Retry-After` counts as this one, so that a wrong one does not stop the queue for ever.
const LONGEST_RETRY_AFTER: Duration = Duration::from_hours(24);

/// The times of SCR-077, decision 6. The default has its numbers.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// At least this long between two pushes to one device.
    pub gap: Duration,
    /// The wait after the first failure. Each further one doubles it, up to `longest_wait`.
    pub first_wait: Duration,
    pub longest_wait: Duration,
    /// How long after its first event an entry ends.
    pub life: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            gap: Duration::from_secs(10),
            first_wait: Duration::from_secs(5),
            longest_wait: Duration::from_mins(15),
            life: LONGEST_LIFE,
        }
    }
}

/// A time is zero, the first wait is longer than the longest, or the life is under a second or over 24 hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSettings;

impl fmt::Display for BadSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the times of the push queue cannot be used")
    }
}

impl std::error::Error for BadSettings {}

/// Every place is taken and none has a mark, so this event was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the push queue is full")
    }
}

impl std::error::Error for Full {}

/// One push that is under way. Give it back with [`Queue::answered`], or call [`Queue::forget`] for its device:
/// until then the device gets no other.
pub struct Push {
    pub device: Device,
    pub handle: Handle,
    /// Whole seconds. 0 only binds the handle, and nobody sees it.
    pub ttl: u64,
    serial: u64,
}

pub struct Due {
    pub pushes: Vec<Push>,
    /// Ask again after this time. Without one, only another call can make a push due.
    pub again: Option<Duration>,
}

/// What became of a push (SCR-076, decision 7). The times are those of `Retry-After`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Accepted,
    Gone,
    HandleLimit(Option<Duration>),
    InstallLimit(Option<Duration>),
    Later(Option<Duration>),
    Fault,
    Clock,
    NoAnswer,
    NoConnection,
    BadRequest,
    BadSignature,
    UnknownInstall,
}

/// What the caller has to do about an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Next {
    Nothing,
    /// The push was dropped, because the same bytes would fail again. Somebody has to look.
    Alert,
    /// Register the install and then call [`Queue::registered`]. Nothing is due before that. Said once.
    Register,
}

/// The first event of each kind that no push has served yet.
#[derive(Clone, Copy, Default)]
struct Waiting {
    bind: Option<Duration>,
    news: Option<Duration>,
}

impl Waiting {
    fn first(self) -> Option<Duration> {
        [self.bind, self.news].into_iter().flatten().min()
    }

    /// One entry out of two: the older event of each kind.
    fn and(self, other: Self) -> Self {
        let older = |a: Option<_>, b| [a, b].into_iter().flatten().min();
        Self {
            bind: older(self.bind, other.bind),
            news: older(self.news, other.news),
        }
    }
}

struct Place {
    handle: Handle,
    /// The mark: when the relay said that `handle` is gone.
    gone: Option<Duration>,
    waiting: Waiting,
    /// The serial of the push under way, and what it serves.
    under_way: Option<(u64, Waiting)>,
    not_before: Duration,
}

impl Place {
    /// Whether a bind waits here, or is under way and would come back if the push fails.
    fn has_bind(&self, clock: Duration, life: Duration) -> bool {
        let (_, served) = self.under_way.unwrap_or_default();
        [served, self.waiting]
            .into_iter()
            .any(|waiting| live(waiting, clock, life).bind.is_some())
    }
}

pub struct Queue {
    settings: Settings,
    most: usize,
    places: BTreeMap<Device, Place>,
    /// The time of the last call.
    seen: Option<Duration>,
    /// The sum of the steps forward between calls. Every time in here is on this clock, which never goes back.
    clock: Duration,
    /// The serial of the next push.
    serial: u64,
    /// The present wait of the backoff. Zero if the relay takes our pushes.
    step: Duration,
    /// Nothing is due before this.
    hold: Duration,
    /// Pushes before this serial were sent before the last failure, so theirs is no new one.
    failed: u64,
    unregistered: bool,
    /// Pushes before this serial were sent before the last registration.
    registered: u64,
}

impl Queue {
    /// # Errors
    /// The times cannot be used.
    pub fn new(settings: Settings) -> Result<Self, BadSettings> {
        Self::with_places(settings, PLACES)
    }

    fn with_places(settings: Settings, most: usize) -> Result<Self, BadSettings> {
        let Settings {
            gap,
            first_wait,
            longest_wait,
            life,
        } = settings;
        if gap.is_zero()
            || first_wait.is_zero()
            || longest_wait < first_wait
            || life < Duration::from_secs(1)
            || life > LONGEST_LIFE
        {
            return Err(BadSettings);
        }
        Ok(Self {
            settings,
            most,
            places: BTreeMap::new(),
            seen: None,
            clock: Duration::ZERO,
            serial: 0,
            step: Duration::ZERO,
            hold: Duration::ZERO,
            failed: 0,
            unregistered: false,
            registered: 0,
        })
    }

    /// The device gave its handle with `PushSubscription/set`. `handle` is the one of that call, never one read
    /// from the store.
    ///
    /// # Errors
    /// There is no room.
    pub fn bind(&mut self, device: Device, handle: Handle, now: Duration) -> Result<(), Full> {
        self.tick(now);
        let event = Waiting {
            bind: Some(self.clock),
            news: None,
        };
        self.put(device, handle, event)
    }

    /// New mail for the device. A handle that is marked as gone makes nothing.
    ///
    /// `handle` comes from the store and can be older than one that `bind` brought. So while a bind has not been
    /// accepted, the news goes to the handle of that bind.
    ///
    /// # Errors
    /// There is no room. The mail is safe, and the next one wakes the device.
    pub fn news(&mut self, device: Device, mut handle: Handle, now: Duration) -> Result<(), Full> {
        self.tick(now);
        if let Some(place) = self.places.get(&device) {
            if place.gone.is_some() && place.handle == handle {
                return Ok(());
            }
            if place.has_bind(self.clock, self.settings.life) {
                handle = place.handle.copy();
            }
        }
        let event = Waiting {
            bind: None,
            news: Some(self.clock),
        };
        self.put(device, handle, event)
    }

    /// At most `most` pushes to send now, the oldest first, each marked as under way. `most` is how many requests
    /// can start at once: what is handed out no longer stops when the relay asks for a pause.
    ///
    /// If more were due, call again after an answer.
    #[must_use]
    pub fn due(&mut self, now: Duration, most: usize) -> Due {
        self.tick(now);
        self.tidy();
        let mut due = Due {
            pushes: Vec::new(),
            again: None,
        };
        if self.unregistered {
            return due;
        }
        let mut ready = Vec::new();
        for (device, place) in &self.places {
            let Some(first) = place.waiting.first() else {
                continue;
            };
            if place.under_way.is_some() {
                continue;
            }
            let wait = place.not_before.max(self.hold).saturating_sub(self.clock);
            if wait.is_zero() {
                ready.push((first, *device));
            } else {
                due.again = Some(due.again.map_or(wait, |again| again.min(wait)));
            }
        }
        ready.sort_unstable();
        for (_, device) in ready.into_iter().take(most) {
            let Some(place) = self.places.get_mut(&device) else {
                continue;
            };
            let waiting = std::mem::take(&mut place.waiting);
            let left = |news| left(news, self.clock, self.settings.life).as_secs();
            due.pushes.push(Push {
                device,
                handle: place.handle.copy(),
                ttl: waiting.news.map_or(0, left),
                serial: self.serial,
            });
            place.under_way = Some((self.serial, waiting));
            place.not_before = self.clock.saturating_add(self.settings.gap);
            self.serial += 1;
        }
        due
    }

    /// The relay's answer to a push of [`Queue::due`], or that there was none. `spread` is any random number: it
    /// makes a wait longer by up to a quarter, so that installs do not all return together.
    ///
    /// If the device was forgotten or has another handle by now, only what the answer says about the relay counts.
    pub fn answered(&mut self, push: Push, answer: Answer, spread: u16, now: Duration) -> Next {
        self.tick(now);
        let Push {
            device,
            handle,
            serial,
            ..
        } = push;
        let next = match answer {
            Answer::Accepted => {
                if serial >= self.failed {
                    self.step = Duration::ZERO;
                }
                Next::Nothing
            }
            Answer::InstallLimit(after) | Answer::Later(after) => {
                self.back_off(serial, after, spread);
                Next::Nothing
            }
            Answer::Fault | Answer::Clock | Answer::NoAnswer | Answer::NoConnection => {
                self.back_off(serial, None, spread);
                Next::Nothing
            }
            Answer::UnknownInstall if serial >= self.registered && !self.unregistered => {
                self.unregistered = true;
                Next::Register
            }
            Answer::BadRequest | Answer::BadSignature => Next::Alert,
            Answer::Gone | Answer::HandleLimit(_) | Answer::UnknownInstall => Next::Nothing,
        };

        let (clock, Settings { gap, life, .. }) = (self.clock, self.settings);
        let Some(place) = self.places.get_mut(&device) else {
            return next;
        };
        // The serial too: the device can have been forgotten and be back with the same handle.
        let ours = |under_way: &mut (u64, Waiting)| under_way.0 == serial && place.handle == handle;
        let Some((_, served)) = place.under_way.take_if(ours) else {
            return next;
        };
        match answer {
            Answer::Accepted => {
                // Every push binds.
                place.waiting.bind = None;
                place.not_before = clock.saturating_add(gap);
            }
            Answer::Gone => {
                place.waiting = Waiting::default();
                place.gone = Some(clock);
            }
            Answer::BadRequest | Answer::BadSignature => {}
            Answer::HandleLimit(after) => {
                place.waiting = live(served, clock, life).and(place.waiting);
                let wait = after.unwrap_or_default().min(LONGEST_RETRY_AFTER).max(gap);
                place.not_before = clock.saturating_add(wait);
            }
            _ => place.waiting = live(served, clock, life).and(place.waiting),
        }
        next
    }

    /// The install has a new registration.
    pub fn registered(&mut self) {
        self.unregistered = false;
        self.registered = self.serial;
    }

    /// The device was revoked, its handle was deleted, or its account is not active.
    pub fn forget(&mut self, device: &Device) {
        self.places.remove(device);
    }

    /// Whether the relay said that the device's handle is gone. `PushSubscription/get` is empty then.
    #[must_use]
    pub fn is_gone(&self, device: &Device) -> bool {
        let place = self.places.get(device);
        place.is_some_and(|place| place.gone.is_some())
    }

    /// If the caller's clock jumps back, this one stands still for that step, so no wait grows.
    fn tick(&mut self, now: Duration) {
        let seen = self.seen.replace(now).unwrap_or(now);
        self.clock = self.clock.saturating_add(now.saturating_sub(seen));
    }

    fn put(&mut self, device: Device, handle: Handle, event: Waiting) -> Result<(), Full> {
        let (clock, Settings { gap, life, .. }) = (self.clock, self.settings);
        if let Some(place) = self.places.get_mut(&device) {
            place.gone = None;
            place.waiting = live(place.waiting, clock, life);
            if place.handle != handle {
                place.handle = handle;
                // Nobody will hear what became of the push to the old handle, so its news goes to the new one.
                if let Some((_, served)) = place.under_way.take() {
                    place.waiting = live(served, clock, life).and(place.waiting);
                }
                // The old handle needs no bind any more, and one for the new handle has its own age.
                place.waiting.bind = None;
                // The gap is the device's. A longer wait was the old handle's.
                place.not_before = place.not_before.min(clock.saturating_add(gap));
            }
            place.waiting = place.waiting.and(event);
            return Ok(());
        }
        self.make_room()?;
        let place = Place {
            handle,
            gone: None,
            waiting: event,
            under_way: None,
            not_before: Duration::ZERO,
        };
        self.places.insert(device, place);
        Ok(())
    }

    /// If every place is taken, the oldest mark gives way.
    fn make_room(&mut self) -> Result<(), Full> {
        if self.places.len() < self.most {
            return Ok(());
        }
        self.tidy();
        if self.places.len() < self.most {
            return Ok(());
        }
        let marks = self.places.iter();
        let marks = marks.filter_map(|(device, place)| Some((place.gone?, *device)));
        let (_, oldest) = marks.min().ok_or(Full)?;
        self.places.remove(&oldest);
        Ok(())
    }

    /// Drops the entries that are too old, and each place that holds nothing any more, not even a gap.
    fn tidy(&mut self) {
        let (clock, life) = (self.clock, self.settings.life);
        self.places.retain(|_, place| {
            place.waiting = live(place.waiting, clock, life);
            place.gone.is_some()
                || place.under_way.is_some()
                || place.waiting.first().is_some()
                || place.not_before > clock
        });
    }

    /// Everything waits. Pushes that were under way together and fail together are one failure.
    fn back_off(&mut self, serial: u64, after: Option<Duration>, spread: u16) {
        let Settings {
            first_wait,
            longest_wait,
            ..
        } = self.settings;
        if serial >= self.failed || self.step.is_zero() {
            self.step = self
                .step
                .saturating_mul(2)
                .max(first_wait)
                .min(longest_wait);
            self.failed = self.serial;
        }
        let spread = (self.step / 4).saturating_mul(spread.into()) / u32::from(u16::MAX);
        let wait = after
            .unwrap_or_default()
            .min(LONGEST_RETRY_AFTER)
            .max(self.step);
        let until = self.clock.saturating_add(wait).saturating_add(spread);
        self.hold = self.hold.max(until);
    }
}

/// What is left of the life of an event.
fn left(event: Duration, clock: Duration, life: Duration) -> Duration {
    life.saturating_sub(clock.saturating_sub(event))
}

/// `waiting` without what is too old. News needs a whole second, because a push with `ttl` 0 wakes nobody.
fn live(waiting: Waiting, clock: Duration, life: Duration) -> Waiting {
    let left = |event: &Duration| left(*event, clock, life);
    Waiting {
        bind: waiting.bind.filter(|event| !left(event).is_zero()),
        news: waiting.news.filter(|event| left(event).as_secs() > 0),
    }
}
