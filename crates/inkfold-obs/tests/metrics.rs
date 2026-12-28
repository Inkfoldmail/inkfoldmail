#![forbid(unsafe_code)]
//! The metrics registry, seen from outside: what a program counts, and the text it serves.

use inkfold_obs::{DuplicateMetric, Registry, claim_carries_no_mail_data, metric};

claim_carries_no_mail_data! {
    enum Outcome { Accepted, Refused }
}

claim_carries_no_mail_data! {
    enum Family { V4, V6 }
}

fn text(registry: &Registry) -> String {
    let mut out = String::new();
    assert!(registry.write_prometheus(&mut out).is_ok());
    out
}

#[test]
fn the_registry_is_written_as_prometheus_text() -> Result<(), DuplicateMetric> {
    let registry = Registry::default();
    let sessions = registry.counter(metric!(
        "inkfoldmail_edge_sessions_total",
        "Sessions, by \\ outcome\nand family.",
        ["outcome", "family"]
    ))?;
    let spool = registry.gauge(metric!(
        "inkfoldmail_edge_spool_bytes",
        "Bytes in the spool."
    ))?;
    let commit = registry.histogram(
        metric!("inkfoldmail_vault_commit_ms", "Commit time.", ["outcome"]),
        &[100, 10, 10],
    )?;

    sessions.add([&Outcome::Refused, &Family::V6], 1);
    sessions.add([&Outcome::Accepted, &Family::V4], 2);
    sessions.add([&Outcome::Accepted, &Family::V4], 3);
    spool.set([], 7);
    spool.set([], -2);
    for ms in [10, 11, 5000] {
        commit.observe([&Outcome::Accepted], ms);
    }

    assert_eq!(
        text(&registry),
        r#"# HELP inkfoldmail_edge_sessions_total Sessions, by \\ outcome\nand family.
# TYPE inkfoldmail_edge_sessions_total counter
inkfoldmail_edge_sessions_total{outcome="Accepted",family="V4"} 5
inkfoldmail_edge_sessions_total{outcome="Refused",family="V6"} 1
# HELP inkfoldmail_edge_spool_bytes Bytes in the spool.
# TYPE inkfoldmail_edge_spool_bytes gauge
inkfoldmail_edge_spool_bytes -2
# HELP inkfoldmail_vault_commit_ms Commit time.
# TYPE inkfoldmail_vault_commit_ms histogram
inkfoldmail_vault_commit_ms_bucket{outcome="Accepted",le="10"} 1
inkfoldmail_vault_commit_ms_bucket{outcome="Accepted",le="100"} 2
inkfoldmail_vault_commit_ms_bucket{outcome="Accepted",le="+Inf"} 3
inkfoldmail_vault_commit_ms_sum{outcome="Accepted"} 5021
inkfoldmail_vault_commit_ms_count{outcome="Accepted"} 3
"#
    );
    Ok(())
}

#[test]
fn a_name_is_registered_once() {
    let registry = Registry::default();
    registry
        .counter(metric!("inkfoldmail_edge_a", "First."))
        .unwrap();
    let error = registry
        .gauge(metric!("inkfoldmail_edge_a", "Second."))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "the metric inkfoldmail_edge_a is already registered"
    );
    assert_eq!(
        text(&registry),
        "# HELP inkfoldmail_edge_a First.\n# TYPE inkfoldmail_edge_a counter\n"
    );
}
