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
        (age, ahead) in (0..=120_u64).prop_flat_map(|age| (Just(age), 0..=120 - age)),
        room in 1..6_usize,
        calls in vec((0..3_usize, 0..300_u64, 0..400_u64), 1..25),
    ) {
        let limits = Limits::new(age, ahead, 64).unwrap();
        let mut cache = ReplayCache::new(room);
        let mut latest = 0;
        let mut accepted: Vec<(usize, u64)> = Vec::new();
        for (jti, back, now) in calls {
            // Near the time given, on both sides, so that many proofs are young.
            let (now, iat) = (NOW + now, NOW + now + 150 - back);
            latest = now.max(latest);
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
