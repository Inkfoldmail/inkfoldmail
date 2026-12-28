#![forbid(unsafe_code)]
//! A caller that gives the name `core` to another crate does not change what the macros write.

extern crate inkfold_obs as core;

use core::{Registry, claim_carries_no_mail_data, info, metric};

claim_carries_no_mail_data! {
    enum Kind { A }
}

claim_carries_no_mail_data! {
    struct Id([u8; 2]);
}

#[test]
fn inv_7_a_crate_renamed_to_core_does_not_reach_the_macros() {
    info!("m", kind = Kind::A, id = Id([1, 2]));
    let registry = Registry::default();
    registry
        .counter(metric!("inkfoldmail_edge_a", "Help.", ["k"]))
        .unwrap()
        .add([&Kind::A], 1);
    let mut text = String::new();
    registry.write_prometheus(&mut text).unwrap();
    assert!(
        text.ends_with("\ninkfoldmail_edge_a{k=\"A\"} 1\n"),
        "{text}"
    );
}
