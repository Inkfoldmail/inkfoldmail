use super::*;

const RFC_9180: &str = include_str!("../../../../vectors/third-party/hpke/rfc9180-A2-1.txt");
const HPKE_PQ_05: &str = include_str!("../../../../vectors/third-party/hpke/hpke-pq-05-A5.txt");
const XWING_11: &str = include_str!("../../../../vectors/third-party/hpke/xwing-11-appendix-C.txt");

/// Every value with this name, in file order, hex-decoded once.
fn all(file: &str, name: &str) -> Vec<Vec<u8>> {
    file.lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .map(|hex| unhex(hex.trim()))
        .collect()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn one(file: &str, name: &str) -> Vec<u8> {
    let [value] = <[_; 1]>::try_from(all(file, name)).unwrap();
    value
}

/// The first message of the vector, opened through this module.
fn module_opens_the_first_message(suite: Suite, file: &str) {
    let plaintext = open(
        suite,
        &one(file, "skRm"),
        &one(file, "enc"),
        &one(file, "info"),
        &all(file, "aad")[0],
        &all(file, "ct")[0],
    )
    .unwrap();
    assert_eq!(*plaintext, all(file, "pt")[0]);
}

#[test]
fn kat_suite_1_module_opens_the_first_message() {
    module_opens_the_first_message(Suite::X25519, RFC_9180);
}

#[test]
fn kat_suite_2_module_opens_the_first_message() {
    module_opens_the_first_message(Suite::XWing, HPKE_PQ_05);
}

/// Feeds the library a vector's randomness as the system's. Asking for more than there is fails.
struct Fixed(Vec<u8>);

impl TryRng for Fixed {
    type Error = LibraryError;

    fn try_next_u32(&mut self) -> Result<u32, LibraryError> {
        Err(LibraryError::InsufficientRandomness)
    }

    fn try_next_u64(&mut self) -> Result<u64, LibraryError> {
        Err(LibraryError::InsufficientRandomness)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), LibraryError> {
        if dst.len() > self.0.len() {
            return Err(LibraryError::InsufficientRandomness);
        }
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&std::mem::replace(&mut self.0, rest));
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

/// The library itself, set up from the vector's own identifiers and not from this module's.
fn library(file: &str, randomness: Vec<u8>) -> Hpke<HpkeLibcrux<Fixed>> {
    let id = |name| {
        let line = file.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().parse::<u16>().unwrap()
    };
    Hpke::new_with_rng(
        Mode::try_from(u8::try_from(id("mode: ")).unwrap()).unwrap(),
        KemAlgorithm::try_from(id("kem_id: ")).unwrap(),
        KdfAlgorithm::try_from(id("kdf_id: ")).unwrap(),
        AeadAlgorithm::try_from(id("aead_id: ")).unwrap(),
        Fixed(randomness),
    )
}

/// The product seals one message for each encapsulation, so only the library can reach the vector's
/// later messages.
fn library_matches_the_whole_vector(file: &str, messages: usize, exports: usize) {
    let info = one(file, "info");
    let public_key = HpkePublicKey::new(one(file, "pkRm"));
    let (encapsulation, mut sender) = library(file, one(file, "ikmE"))
        .setup_sender(&public_key, &info, None, None, None)
        .unwrap();
    assert_eq!(encapsulation, one(file, "enc"));
    let mut receiver = library(file, Vec::new())
        .setup_receiver(
            &encapsulation,
            &HpkePrivateKey::new(one(file, "skRm")),
            &info,
            None,
            None,
            None,
        )
        .unwrap();

    let sequence: Vec<usize> = file
        .lines()
        .filter_map(|line| line.strip_prefix("sequence number: "))
        .map(|number| number.parse().unwrap())
        .collect();
    let (aad, pt, ct) = (all(file, "aad"), all(file, "pt"), all(file, "ct"));
    assert_eq!(sequence.len(), messages);
    assert_eq!([aad.len(), pt.len(), ct.len()], [messages; 3]);

    let mut next = 0;
    for (i, &number) in sequence.iter().enumerate() {
        // The vector leaves out some numbers. Sealing anything moves a context on by one.
        for _ in next..number {
            sender.seal(b"", b"").unwrap();
            receiver.seal(b"", b"").unwrap();
        }
        assert_eq!(sender.seal(&aad[i], &pt[i]).unwrap(), ct[i], "{number}");
        assert_eq!(receiver.open(&aad[i], &ct[i]).unwrap(), pt[i], "{number}");
        next = number + 1;
    }

    let contexts = all(file, "exporter_context");
    let exported = all(file, "exported_value");
    assert_eq!([contexts.len(), exported.len()], [exports; 2]);
    for (context, value) in contexts.iter().zip(exported) {
        assert_eq!(receiver.export(context, value.len()).unwrap(), value);
    }
}

/// Suite 1 has the same value in its file, but the library gives no way to reach it there.
#[test]
fn kat_suite_2_kem_shared_secret() {
    let (enc, sk) = (one(HPKE_PQ_05, "enc"), one(HPKE_PQ_05, "skRm"));
    assert_eq!(
        <HpkeLibcrux>::kem_decaps(KemAlgorithm::XWingDraft06, &enc, &sk).unwrap(),
        one(HPKE_PQ_05, "shared_secret")
    );
}

#[test]
fn kat_suite_1_library_matches_the_whole_vector() {
    library_matches_the_whole_vector(RFC_9180, 6, 3);
}

#[test]
fn kat_suite_2_library_matches_the_whole_vector() {
    library_matches_the_whole_vector(HPKE_PQ_05, 10, 5);
}

/// Pins the key derivation of the current draft. The library's deprecated feature
/// `draft-connolly-cfrg-hpke-mlkem` replaces it with an older one, and any crate in a build can
/// switch a feature on for all of them. If this fails for suite 2, look for that first.
fn library_derives_the_key_pair(file: &str) {
    let pair = library(file, Vec::new())
        .derive_key_pair(&one(file, "ikmR"))
        .unwrap();
    assert_eq!(*pair.private_key(), HpkePrivateKey::new(one(file, "skRm")));
    assert_eq!(pair.public_key().as_slice(), one(file, "pkRm"));
}

#[test]
fn kat_suite_1_key_pair_from_ikm() {
    library_derives_the_key_pair(RFC_9180);
}

#[test]
fn kat_suite_2_key_pair_from_ikm() {
    library_derives_the_key_pair(HPKE_PQ_05);
}

#[test]
fn kat_xwing_kem_appendix_c() {
    const KEM: KemAlgorithm = KemAlgorithm::XWingDraft06;
    let [seed, sk, pk, eseed, ct, ss] =
        ["seed", "sk", "pk", "eseed", "ct", "ss"].map(|name| all(XWING_11, name));
    assert_eq!(seed.len(), 3);
    for i in 0..seed.len() {
        assert_eq!(
            <HpkeLibcrux>::kem_key_gen_derand(KEM, &seed[i]).unwrap(),
            (pk[i].clone(), sk[i].clone())
        );
        assert_eq!(
            <HpkeLibcrux>::kem_encaps_derand(KEM, &pk[i], &eseed[i]).unwrap(),
            (ss[i].clone(), ct[i].clone())
        );
        assert_eq!(
            <HpkeLibcrux>::kem_decaps(KEM, &ct[i], &sk[i]).unwrap(),
            ss[i]
        );
    }
}

const SUITES: [Suite; 2] = [Suite::X25519, Suite::XWing];

#[test]
fn the_suite_numbers_and_lengths_are_the_published_ones() {
    assert_eq!(SUITES.map(|suite| suite as u16), [0x0001, 0x0002]);
    assert_eq!(SUITES.map(Suite::public_key_len), [32, 1216]);
    assert_eq!(SUITES.map(Suite::encapsulation_len), [32, 1120]);
}

#[test]
fn a_sealed_message_opens_with_a_fresh_key_pair() {
    for suite in SUITES {
        let pair = generate_key_pair(suite).unwrap();
        let first = seal_once(suite, &pair.public_key, b"info", b"aad", b"message").unwrap();
        let second = seal_once(suite, &pair.public_key, b"info", b"aad", b"message").unwrap();
        assert_ne!(first.encapsulation, second.encapsulation);
        assert_ne!(first.ciphertext, second.ciphertext);
        for sealed in [first, second] {
            let plaintext = open(
                suite,
                &pair.private_key,
                &sealed.encapsulation,
                b"info",
                b"aad",
                &sealed.ciphertext,
            );
            assert_eq!(&**plaintext.as_ref().unwrap(), b"message");
        }

        let other = generate_key_pair(suite).unwrap();
        assert_ne!(*other.private_key, *pair.private_key);
        assert_ne!(other.public_key, pair.public_key);
    }
}

#[test]
fn a_changed_byte_anywhere_is_refused() {
    for suite in SUITES {
        let pair = generate_key_pair(suite).unwrap();
        let sealed = seal_once(suite, &pair.public_key, b"info", b"aad", b"message").unwrap();
        let good = [
            sealed.encapsulation,
            b"info".to_vec(),
            b"aad".to_vec(),
            sealed.ciphertext,
        ];
        let open = |[encapsulation, info, aad, ciphertext]: &[Vec<u8>; 4]| {
            open(
                suite,
                &pair.private_key,
                encapsulation,
                info,
                aad,
                ciphertext,
            )
        };
        assert!(open(&good).is_ok());
        for input in 0..good.len() {
            for byte in 0..good[input].len() {
                let mut bad = good.clone();
                bad[input][byte] ^= 1;
                let error = open(&bad).unwrap_err();
                assert_eq!(
                    error,
                    HpkeError::Open,
                    "{suite:?}, input {input}, byte {byte}"
                );
            }
        }
    }
}

#[test]
fn a_ciphertext_cut_short_is_refused() {
    for suite in SUITES {
        let pair = generate_key_pair(suite).unwrap();
        let sealed = seal_once(suite, &pair.public_key, b"", b"", b"message").unwrap();
        for len in 0..sealed.ciphertext.len() {
            let ciphertext = &sealed.ciphertext[..len];
            let result = open(
                suite,
                &pair.private_key,
                &sealed.encapsulation,
                b"",
                b"",
                ciphertext,
            );
            assert_eq!(
                result.unwrap_err(),
                HpkeError::Open,
                "{suite:?}, {len} bytes"
            );
        }
    }
}

#[test]
fn the_wrong_suite_is_refused() {
    for (suite, wrong) in [(Suite::X25519, Suite::XWing), (Suite::XWing, Suite::X25519)] {
        let pair = generate_key_pair(suite).unwrap();
        let sealed = seal_once(suite, &pair.public_key, b"", b"", b"message").unwrap();
        assert_eq!(
            seal_once(wrong, &pair.public_key, b"", b"", b"message").unwrap_err(),
            HpkeError::PublicKeyLength
        );
        assert_eq!(
            open(
                wrong,
                &pair.private_key,
                &sealed.encapsulation,
                b"",
                b"",
                &sealed.ciphertext
            )
            .unwrap_err(),
            HpkeError::EncapsulationLength
        );
    }

    // Both suites have 32-byte private keys, so with the lengths made to fit, only the keys differ.
    let old = generate_key_pair(Suite::X25519).unwrap();
    let new = generate_key_pair(Suite::XWing).unwrap();
    let refused = |suite, private_key: &[u8], encapsulation: &[u8], ciphertext: &[u8]| {
        let result = open(suite, private_key, encapsulation, b"", b"", ciphertext);
        assert_eq!(result.unwrap_err(), HpkeError::Open);
    };

    let sealed = seal_once(Suite::X25519, &old.public_key, b"", b"", b"message").unwrap();
    for start in [0, 1088] {
        let mut encapsulation = [9; 1120];
        encapsulation[start..start + 32].copy_from_slice(&sealed.encapsulation);
        refused(
            Suite::XWing,
            &old.private_key,
            &encapsulation,
            &sealed.ciphertext,
        );
    }

    let sealed = seal_once(Suite::XWing, &new.public_key, b"", b"", b"message").unwrap();
    for start in [0, 1088] {
        let encapsulation = &sealed.encapsulation[start..start + 32];
        refused(
            Suite::X25519,
            &new.private_key,
            encapsulation,
            &sealed.ciphertext,
        );
    }

    // The X25519 half of a suite 2 public key, used as a suite 1 key.
    let sealed = seal_once(Suite::X25519, &new.public_key[1184..], b"", b"", b"message").unwrap();
    refused(
        Suite::X25519,
        &new.private_key,
        &sealed.encapsulation,
        &sealed.ciphertext,
    );
}

/// `open` uses this generator, so the known-answer opens above show that it needs no randomness.
#[test]
fn the_generator_for_opening_gives_nothing() {
    assert!(NoRandomness.try_next_u32().is_err());
    assert!(NoRandomness.try_next_u64().is_err());
    assert!(NoRandomness.try_fill_bytes(&mut [0]).is_err());
}

#[test]
fn an_error_says_what_failed() {
    let error: Box<dyn std::error::Error> = Box::new(HpkeError::Open);
    assert_eq!(error.to_string(), "the message could not be opened");
    let messages = [
        HpkeError::PublicKeyLength,
        HpkeError::PrivateKeyLength,
        HpkeError::EncapsulationLength,
        HpkeError::Randomness,
        HpkeError::Seal,
        HpkeError::Open,
    ]
    .map(|error| error.to_string());
    assert_eq!(std::collections::HashSet::from(messages).len(), 6);
}

#[test]
fn each_wrong_length_is_refused() {
    for suite in SUITES {
        let key = [0; 32];
        let encapsulation = vec![0; suite.encapsulation_len()];
        for len in [0, suite.public_key_len() - 1, suite.public_key_len() + 1] {
            let error = seal_once(suite, &vec![0; len], b"", b"", b"").unwrap_err();
            assert_eq!(error, HpkeError::PublicKeyLength, "{suite:?}, {len} bytes");
        }
        for len in [0, 31, 33] {
            let error = open(suite, &vec![0; len], &encapsulation, b"", b"", b"").unwrap_err();
            assert_eq!(error, HpkeError::PrivateKeyLength, "{suite:?}, {len} bytes");
        }
        for len in [0, encapsulation.len() - 1, encapsulation.len() + 1] {
            let error = open(suite, &key, &vec![0; len], b"", b"", b"").unwrap_err();
            assert_eq!(
                error,
                HpkeError::EncapsulationLength,
                "{suite:?}, {len} bytes"
            );
        }
    }
}

#[test]
fn a_public_key_that_is_not_valid_is_refused() {
    for suite in SUITES {
        // For suite 1 the point of order 1; for suite 2 ML-KEM coefficients above the modulus.
        let byte = if suite == Suite::X25519 { 0 } else { 0xff };
        let error =
            seal_once(suite, &vec![byte; suite.public_key_len()], b"", b"", b"").unwrap_err();
        assert_eq!(error, HpkeError::Seal, "{suite:?}");
    }
}

/// A record, not a decision. The library refuses an encapsulation whose X25519 share is all zeros;
/// another implementation accepts it, and which is right is not settled. If this fails, the library
/// has changed its mind: tell the CTO and do not just update the test.
#[test]
fn recorded_suite_2_refuses_an_all_zero_x25519_share() {
    let private_key = one(HPKE_PQ_05, "skRm");
    let mut encapsulation = one(HPKE_PQ_05, "enc");
    let decapsulate =
        |enc: &[u8]| <HpkeLibcrux>::kem_decaps(KemAlgorithm::XWingDraft06, enc, &private_key);

    // Any other wrong share still gives a secret, a wrong one. So it is the zeros that are refused,
    // in the KEM, and not the ciphertext that then fails to open.
    encapsulation[1088..].fill(9);
    assert!(decapsulate(&encapsulation).is_ok());
    encapsulation[1088..].fill(0);
    assert!(decapsulate(&encapsulation).is_err());

    // This shows only what a caller sees. It would be the same if the KEM took the zeros, because the
    // ciphertext would then fail to open. The record is the assertion above.
    let ciphertext = &all(HPKE_PQ_05, "ct")[0];
    let result = open(
        Suite::XWing,
        &private_key,
        &encapsulation,
        b"",
        b"",
        ciphertext,
    );
    assert_eq!(result.unwrap_err(), HpkeError::Open);
}

#[test]
fn debug_output_shows_no_secret() {
    let pair = generate_key_pair(Suite::X25519).unwrap();
    assert_eq!(
        format!("{pair:?}"),
        format!(
            "KeyPair {{ private_key: Secret(..), public_key: {:?} }}",
            pair.public_key
        )
    );
}

#[test]
fn a_suite_is_found_by_its_number_and_no_other_number_has_one() {
    for number in 0..=u16::MAX {
        let expected = match number {
            1 => Some(Suite::X25519),
            2 => Some(Suite::XWing),
            _ => None,
        };
        assert_eq!(Suite::from_number(number), expected);
    }
}
