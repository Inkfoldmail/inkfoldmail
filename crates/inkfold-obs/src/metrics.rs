//! Counters, gauges and histograms, written in the Prometheus text format.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::LabelValue;
use crate::value::Named;

/// The name, the help text and the label keys of a metric. Made by [`metric!`](crate::metric).
#[derive(Clone, Copy)]
pub struct Metric<const N: usize> {
    name: &'static str,
    help: &'static str,
    keys: [&'static str; N],
}

/// Describes a metric: its name, its help text and, if it has labels, their keys. All are constants.
///
/// ```
/// # inkfold_obs::claim_carries_no_mail_data! { enum Outcome { Accepted } }
/// let registry = inkfold_obs::Registry::default();
/// let sessions = registry
///     .counter(inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["outcome"]))?;
/// sessions.add([&Outcome::Accepted], 1);
/// # Ok::<(), inkfold_obs::MetricRefused>(())
/// ```
///
/// Each example below changes one thing of these and does not compile. A name must start with
/// `inkfoldmail_edge_` or `inkfoldmail_vault_`, and go on with ASCII letters, digits and `_`:
///
/// ```
/// inkfold_obs::metric!("inkfoldmail_vault_sessions_total", "Sessions.");
/// ```
///
/// ```compile_fail,E0080
/// inkfold_obs::metric!("inkfoldmail_relay_sessions_total", "Sessions.");
/// ```
///
/// ```compile_fail,E0080
/// inkfold_obs::metric!("inkfoldmail_edge_", "Sessions.");
/// ```
///
/// ```compile_fail,E0080
/// inkfold_obs::metric!("inkfoldmail_edge_sessions total", "Sessions.");
/// ```
///
/// Label keys use the same characters, start with a letter, differ from each other, and
/// are not `le`, which a histogram uses itself:
///
/// ```compile_fail,E0080
/// inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["le"]);
/// ```
///
/// ```compile_fail,E0080
/// inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["a", "a"]);
/// ```
///
/// A label value is never text or an address:
///
/// ```compile_fail,E0277
/// # let registry = inkfold_obs::Registry::default();
/// # let sessions = registry
/// #     .counter(inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["outcome"]))?;
/// sessions.add([&String::from("a")], 1);
/// # Ok::<(), inkfold_obs::MetricRefused>(())
/// ```
///
/// ```compile_fail,E0277
/// # let registry = inkfold_obs::Registry::default();
/// # let sessions = registry
/// #     .counter(inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["outcome"]))?;
/// sessions.add([&format!("{}", 1)], 1);
/// # Ok::<(), inkfold_obs::MetricRefused>(())
/// ```
///
/// ```compile_fail,E0277
/// # let registry = inkfold_obs::Registry::default();
/// # let sessions = registry
/// #     .counter(inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["outcome"]))?;
/// let owned = String::from("a");
/// sessions.add([&owned.as_str()], 1);
/// # Ok::<(), inkfold_obs::MetricRefused>(())
/// ```
///
/// ```compile_fail,E0277
/// # let registry = inkfold_obs::Registry::default();
/// # let sessions = registry
/// #     .counter(inkfold_obs::metric!("inkfoldmail_edge_sessions_total", "Sessions.", ["outcome"]))?;
/// sessions.add([&std::net::IpAddr::from([203, 0, 113, 77])], 1);
/// # Ok::<(), inkfold_obs::MetricRefused>(())
/// ```
#[macro_export]
macro_rules! metric {
    ($name:expr, $help:expr $(,)?) => {
        $crate::metric!($name, $help, [])
    };
    ($name:expr, $help:expr, $keys:expr $(,)?) => {
        const {
            let metric = $crate::__private::metric($name, $help, $keys);
            $crate::__private::core::assert!(
                $crate::__private::is_well_formed(&metric),
                "a metric name is `inkfoldmail_edge_` or `inkfoldmail_vault_` and then ASCII letters, digits and `_`; a label key is ASCII letters, digits and `_`, starts with a letter, is not `le`, and is given once"
            );
            metric
        }
    };
}

/// Called by `metric!`, which checks the result while compiling. `Registry` checks it again, for a
/// call by hand.
#[must_use]
pub const fn metric<const N: usize>(
    name: &'static str,
    help: &'static str,
    keys: [&'static str; N],
) -> Metric<N> {
    Metric { name, help, keys }
}

/// Whether the name and the label keys are as [`metric!`](crate::metric) describes.
#[must_use]
pub const fn is_well_formed<const N: usize>(Metric { name, keys, .. }: &Metric<N>) -> bool {
    let mut i = 0;
    while i < N {
        let key = keys[i].as_bytes();
        if !is_word(key) || matches!(key, [b'0'..=b'9' | b'_', ..] | b"le") {
            return false;
        }
        let mut j = 0;
        while j < i {
            if same(key, keys[j].as_bytes()) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    is_word(name.as_bytes())
        && (extends(name, "inkfoldmail_edge_") || extends(name, "inkfoldmail_vault_"))
}

const fn is_word(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() && bytes[i] != b'_' {
            return false;
        }
        i += 1;
    }
    !bytes.is_empty()
}

/// Whether `name` is `prefix` and something more.
const fn extends(name: &str, prefix: &str) -> bool {
    match name.as_bytes().split_at_checked(prefix.len()) {
        Some((start, rest)) => !rest.is_empty() && same(start, prefix.as_bytes()),
        None => false,
    }
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() && a[i] == b[i] {
        i += 1;
    }
    i == a.len() && i == b.len()
}

/// What a histogram adds to its name for the series it writes.
const HISTOGRAM_SERIES: [&str; 3] = ["_bucket", "_sum", "_count"];

/// The metrics of one program.
#[derive(Default)]
pub struct Registry(Mutex<BTreeMap<&'static str, Arc<Family>>>);

struct Family {
    help: &'static str,
    kind: &'static str,
    keys: Vec<&'static str>,
    /// The upper bounds of a histogram; empty for the other kinds.
    bounds: &'static [u64],
    /// One series for each set of label values that was used.
    series: Mutex<BTreeMap<Vec<&'static str>, Series>>,
}

#[derive(Default)]
struct Series {
    /// The count of a counter, the level of a gauge, the sum of a histogram.
    value: i128,
    /// How many observations a histogram has, and how many of them are at most each bound.
    observations: u64,
    buckets: BTreeMap<u64, u64>,
}

impl Registry {
    /// Registers a counter: a number that only grows.
    ///
    /// # Errors
    /// When the name is registered already or clashes with the series of a histogram, as for the other
    /// two kinds.
    pub fn counter<const N: usize>(&self, metric: Metric<N>) -> Result<Counter<N>, MetricRefused> {
        self.register(metric, "counter", &[]).map(Counter)
    }

    /// Registers a gauge: a number that goes up and down.
    ///
    /// # Errors
    /// When the name is registered already.
    pub fn gauge<const N: usize>(&self, metric: Metric<N>) -> Result<Gauge<N>, MetricRefused> {
        self.register(metric, "gauge", &[]).map(Gauge)
    }

    /// Registers a histogram with a bucket for each upper bound, and one for everything.
    ///
    /// # Errors
    /// When the name is registered already.
    pub fn histogram<const N: usize>(
        &self,
        metric: Metric<N>,
        bounds: &'static [u64],
    ) -> Result<Histogram<N>, MetricRefused> {
        self.register(metric, "histogram", bounds).map(Histogram)
    }

    fn register<const N: usize>(
        &self,
        metric: Metric<N>,
        kind: &'static str,
        bounds: &'static [u64],
    ) -> Result<Arc<Family>, MetricRefused> {
        let well_formed = is_well_formed(&metric);
        let Metric { name, help, keys } = metric;
        let refused = |why| Err(MetricRefused { name, why });
        if !well_formed {
            return refused("has a name or a label key that is not allowed");
        }
        let mut families = lock(&self.0);
        if families.contains_key(name) {
            return refused("is already registered");
        }
        let clashes = HISTOGRAM_SERIES.iter().any(|suffix| {
            let base = name
                .strip_suffix(suffix)
                .and_then(|base| families.get(base));
            base.is_some_and(|family| family.kind == "histogram")
                || (kind == "histogram"
                    && families.contains_key(format!("{name}{suffix}").as_str()))
        });
        if clashes {
            return refused("clashes with the series of a histogram");
        }
        let family = Arc::new(Family {
            help,
            kind,
            keys: keys.to_vec(),
            bounds,
            series: Mutex::default(),
        });
        families.insert(name, Arc::clone(&family));
        Ok(family)
    }

    /// Writes every metric in the Prometheus text format.
    ///
    /// # Errors
    /// When `out` fails. A `String` does not.
    pub fn write_prometheus(&self, out: &mut impl fmt::Write) -> fmt::Result {
        for (name, family) in &*lock(&self.0) {
            let help = family.help.replace('\\', "\\\\").replace('\n', "\\n");
            writeln!(out, "# HELP {name} {help}\n# TYPE {name} {}", family.kind)?;
            for (values, series) in &*lock(&family.series) {
                let labels: Vec<_> = family
                    .keys
                    .iter()
                    .zip(values)
                    .map(|(key, value)| {
                        let value = value
                            .replace('\\', "\\\\")
                            .replace('"', "\\\"")
                            .replace('\n', "\\n");
                        format!("{key}=\"{value}\"")
                    })
                    .collect();
                let braced = if labels.is_empty() {
                    String::new()
                } else {
                    format!("{{{}}}", labels.join(","))
                };
                if family.kind != "histogram" {
                    writeln!(out, "{name}{braced} {}", series.value)?;
                    continue;
                }
                let mut bucket = |bound: &dyn fmt::Display, count| {
                    let le = format!("le=\"{bound}\"");
                    let labels = [labels.as_slice(), &[le]].concat().join(",");
                    writeln!(out, "{name}_bucket{{{labels}}} {count}")
                };
                for (bound, count) in &series.buckets {
                    bucket(bound, *count)?;
                }
                bucket(&"+Inf", series.observations)?;
                writeln!(out, "{name}_sum{braced} {}", series.value)?;
                writeln!(out, "{name}_count{braced} {}", series.observations)?;
            }
        }
        Ok(())
    }
}

impl Family {
    fn update<const N: usize>(
        &self,
        labels: [&dyn LabelValue; N],
        change: impl FnOnce(&mut Series),
    ) {
        let labels = labels.map(Named::name).to_vec();
        change(lock(&self.series).entry(labels).or_default());
    }
}

/// See [`Registry::counter`].
pub struct Counter<const N: usize>(Arc<Family>);

impl<const N: usize> Counter<N> {
    /// Adds `count` to the series with these label values, given in the order of the keys.
    pub fn add(&self, labels: [&dyn LabelValue; N], count: u64) {
        self.0
            .update(labels, |series| series.value += i128::from(count));
    }
}

/// See [`Registry::gauge`].
pub struct Gauge<const N: usize>(Arc<Family>);

impl<const N: usize> Gauge<N> {
    /// Sets the series with these label values, given in the order of the keys.
    pub fn set(&self, labels: [&dyn LabelValue; N], level: i64) {
        self.0.update(labels, |series| series.value = level.into());
    }
}

/// See [`Registry::histogram`].
pub struct Histogram<const N: usize>(Arc<Family>);

impl<const N: usize> Histogram<N> {
    /// Counts `value` in the series with these label values, given in the order of the keys.
    pub fn observe(&self, labels: [&dyn LabelValue; N], value: u64) {
        self.0.update(labels, |series| {
            series.value += i128::from(value);
            series.observations += 1;
            for bound in self.0.bounds {
                // Inserted at 0 too, so that every bucket shows. A map, so that the bounds may come in
                // any order.
                series.buckets.entry(*bound).or_default();
            }
            for (_, count) in series.buckets.range_mut(value..) {
                *count += 1;
            }
        });
    }
}

/// The metric was not registered.
#[derive(Clone, Copy, Debug)]
pub struct MetricRefused {
    name: &'static str,
    why: &'static str,
}

impl fmt::Display for MetricRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the metric {} {}", self.name, self.why)
    }
}

impl std::error::Error for MetricRefused {}

/// A panic elsewhere leaves the numbers usable, so a poisoned lock is taken as it is.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
