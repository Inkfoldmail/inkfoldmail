//! The store may not use `inkfold-evp`, so the number stands in both (card T16b6).

#[test]
fn the_store_and_the_link_bound_the_sealed_fields_alike() {
    assert_eq!(
        u64::try_from(inkfold_store::LARGEST_PKESK_AND_ENVELOPE).unwrap(),
        inkfold_evp::LARGEST_PKESK_AND_ENVELOPE
    );
}
