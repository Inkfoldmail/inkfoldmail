//! Any bytes, and any order of proofs and times.

use proptest::collection::vec;
use proptest::prelude::*;

use super::fixture::*;
use super::*;

proptest! {
    // 22
    #[test]
    fn inv_4_and_inv_5_any_bytes_are_refused(
        bytes in vec(any::<u8>(), 0..600),
        header in vec(any::<u8>(), 0..99),
        claims in vec(any::<u8>(), 0..99),
        signature in vec(any::<u8>(), 64),
    ) {
        let case = Case::good();
        prop_assert!(case.refusal_of_text(&bytes).is_some());
        let [header, claims, signature] = [header, claims, signature].map(|part| base64url(&part));
        let proof = [header, claims.clone(), signature].join(".");
        prop_assert!(case.refusal_of_text(proof).is_some());
        // Behind the signature check too.
        let input = format!("{}.{claims}", base64url(HEADER.as_bytes()));
        let signed = base64url(&published_key().sign(input.as_bytes()).to_bytes());
        prop_assert!(case.refusal_of_text([input, signed].join(".")).is_some());
    }

    // 22
    #[test]
    fn inv_4_no_jti_is_accepted_twice_while_its_proof_is_young(
        age in 0..=120_u64,
        room in 1..6_usize,
        calls in vec((0..3_usize, 0..4_usize, 0..200_u64), 1..25),
    ) {
        // The widest limits, so that nothing but the cache stops a replay.
        let ahead = 120 - age;
        let limits = Limits::new(age, ahead, 64).unwrap();
        let mut cache = ReplayCache::new(room);
        let (mut now, mut latest) = (NOW, 0);
        let mut accepted: Vec<(usize, u64)> = Vec::new();
        for (jti, place, step) in calls {
            // The clock mostly goes on and sometimes back. `iat` is at one end of the limits or just past it.
            now = now + step - 70;
            latest = now.max(latest);
            let iat = [latest - age - 1, latest - age, latest + ahead, latest + ahead + 1][place];
            let mut case = Case::at(["a", "b", "c"][jti], iat, now);
            case.limits = limits;
            if refusal(case.check(&mut cache)).is_none() {
                prop_assert!(latest <= iat + age && iat <= latest + ahead);
                for &(earlier, iat) in &accepted {
                    prop_assert!(earlier != jti || latest > iat + age);
                }
                accepted.push((jti, iat));
            }
        }
    }
}
