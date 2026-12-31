use proptest::collection::vec;
use proptest::prelude::*;

use super::*;
use crate::labels::KEYBUNDLE;

// The example of SCR-089, copied from its text. The key is disposable.
// These constants are SCR-089's: never regenerate them from the code.
const SEED: [u8; 32] = [5; 32];
const PUBLIC: &str = "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1";
const INSTALL: &str = "000102030405060708090a0b0c0d0e0f";
const EPOCH: u32 = 16_909_060;
const PKESK: &str = "0102030405";
const SEIPD: &str = "2122232425";
const ENVELOPE: &str = "313233";
const ROUTING: &str =
    "01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000078a2002000102030405060708090a0b0c0d0e0f";
const DIGEST: &str = "c824c4822a05e80bce40730a5a9f86e3bb538e12381ed22f85376157b462a52b";
const SIGNED: &str = "696e6b666f6c646d61696c2f76312f7369672f656467652d7365616c\
    0000000000000010000102030405060708090a0b0c0d0e0f\
    000000000000000401020304\
    0000000000000020c824c4822a05e80bce40730a5a9f86e3bb538e12381ed22f85376157b462a52b";
const EDGE_SIG: &str = "f5944b3e9651c148ace7a495e3d2fa74c6fc3ba4d6958811e7012a230dea94fe\
    32debb09bc0bc3e3ef657a2e97f194989b6d90a60eadf9ae4faa7f7d6771bf08";

fn hex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(digits: &str) -> [u8; N] {
    hex(digits).try_into().unwrap()
}

fn budget(bytes: usize) -> Budget {
    Budget { bytes, fields: 0 }
}

/// The parts of a record in the order of the hash.
#[derive(Clone)]
struct Parts {
    pkesk: Vec<u8>,
    seipd: Vec<u8>,
    envelope: Vec<u8>,
    routing: Vec<u8>,
}

impl Parts {
    fn example() -> Self {
        Self {
            pkesk: hex(PKESK),
            seipd: hex(SEIPD),
            envelope: hex(ENVELOPE),
            routing: hex(ROUTING),
        }
    }

    fn part(&mut self, number: usize) -> &mut Vec<u8> {
        match number {
            0 => &mut self.pkesk,
            1 => &mut self.seipd,
            2 => &mut self.envelope,
            _ => &mut self.routing,
        }
    }

    fn after(&self) -> AfterSeipd<'_> {
        AfterSeipd {
            envelope: &self.envelope,
            routing: &self.routing,
        }
    }

    /// The digest with `length` as the stated one and the ciphertext in `pieces`. A refused piece is ignored, as a
    /// careless caller would.
    fn digest_of(
        &self,
        length: u64,
        pieces: &[&[u8]],
        budget: &mut Budget,
    ) -> Result<[u8; 32], Refusal> {
        let mut hash = SealHash::start(&self.pkesk, length, budget)?;
        for piece in pieces {
            hash.seipd(piece).ok();
        }
        hash.finish(self.after(), EPOCH)
    }

    fn digest_within(&self, budget: &mut Budget) -> Result<[u8; 32], Refusal> {
        self.digest_of(self.seipd.len() as u64, &[&self.seipd], budget)
    }

    fn digest(&self) -> [u8; 32] {
        self.digest_within(&mut budget(1 << 20)).unwrap()
    }
}

fn key() -> SigningKey {
    SigningKey::from_seed(&SEED)
}

fn epoch(number: u32) -> NonZeroU32 {
    NonZeroU32::new(number).unwrap()
}

/// The list of the example: one key, under its epoch.
fn keys() -> SealKeys {
    SealKeys::new(&[(EPOCH, array(PUBLIC))]).unwrap()
}

/// The check of the example with another digest.
fn check_digest(digest: &[u8; 32]) -> Result<(), Refusal> {
    check(&keys(), &array(INSTALL), EPOCH, digest, &array(EDGE_SIG))
}

#[test]
fn the_example_of_scr_089() {
    let digest = Parts::example().digest();
    assert_eq!(digest, array(DIGEST));
    assert_eq!(signed_bytes(&array(INSTALL), EPOCH, &digest), hex(SIGNED));
    assert_eq!(hex(SIGNED).len(), 104);
    assert_eq!(key().public_half(), array(PUBLIC));
    let signature = sign(&key(), &array(INSTALL), epoch(EPOCH), &digest);
    assert_eq!(signature, Ok(array(EDGE_SIG)));
    assert_eq!(check_digest(&digest), Ok(()));
}

#[test]
fn each_wrong_reading_of_scr_089_gives_another_digest() {
    let digest = Parts::example().digest();
    for (reading, wrong) in [
        (
            "keyed mode",
            "c37144c6b7d1b9667167d87edb9f1c4b9f0462cd88262e9ee4b714b2b6a8681b",
        ),
        (
            "little-endian epoch",
            "6d70e218f9026903195f982f6e178d2a71c3b3f912e4ff0410ac40f9ec7c92ab",
        ),
        (
            "plain hash",
            "f07ca12315471b0f9851dc510fe6b129a56d6ea913eae31fb5f062c2b1373cf7",
        ),
        (
            "order of the file",
            "680679119b9e3e7626593a4826cd374ac1c7ac0f2b3b50775ea2f99852bf25f8",
        ),
    ] {
        assert_ne!(digest, array(wrong), "{reading}");
    }
}

#[test]
fn one_bit_changed_anywhere_is_refused() {
    let bad = Err(Refusal::BadSignature);
    let whole = Parts::example().digest();
    for number in 0..4 {
        for bit in 0..Parts::example().part(number).len() * 8 {
            let mut parts = Parts::example();
            parts.part(number)[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(parts.digest(), whole, "part {number}, {bit}");
            assert_eq!(check_digest(&parts.digest()), bad, "part {number}, {bit}");
        }
    }

    let (install, digest, signature) = (array(INSTALL), array(DIGEST), array(EDGE_SIG));
    let parts = Parts::example();
    for bit in 0..32 {
        let other = EPOCH ^ (1 << bit);
        // In the hash only.
        let mut room = budget(1 << 20);
        let mut hash = SealHash::start(&parts.pkesk, 5, &mut room).unwrap();
        hash.seipd(&parts.seipd).unwrap();
        let of_other = hash.finish(parts.after(), other).unwrap();
        assert_eq!(check_digest(&of_other), bad, "epoch in the hash, {bit}");
        // In the signed bytes only: the list has the key under the other epoch.
        let list = SealKeys::new(&[(other, array(PUBLIC))]).unwrap();
        let checked = check(&list, &install, other, &digest, &signature);
        assert_eq!(checked, bad, "epoch in the signed bytes, {bit}");
    }
    for bit in 0..install.len() * 8 {
        let mut other = install;
        other[bit / 8] ^= 1 << (bit % 8);
        let checked = check(&keys(), &other, EPOCH, &digest, &signature);
        assert_eq!(checked, bad, "install, {bit}");
    }
    for bit in 0..digest.len() * 8 {
        let mut other = digest;
        other[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(check_digest(&other), bad, "digest, {bit}");
    }
    for bit in 0..signature.len() * 8 {
        let mut other = signature;
        other[bit / 8] ^= 1 << (bit % 8);
        let checked = check(&keys(), &install, EPOCH, &digest, &other);
        assert_eq!(checked, bad, "signature, {bit}");
    }
}

#[test]
fn a_byte_moved_to_the_next_part_is_refused() {
    for number in 0..3 {
        let mut parts = Parts::example();
        let moved = parts.part(number).pop().unwrap();
        parts.part(number + 1).insert(0, moved);
        assert_ne!(parts.digest(), Parts::example().digest(), "border {number}");
        assert_eq!(
            check_digest(&parts.digest()),
            Err(Refusal::BadSignature),
            "border {number}"
        );
    }
}

#[test]
fn an_empty_ciphertext_needs_no_piece() {
    let mut parts = Parts::example();
    parts.seipd.clear();
    let whole = parts.digest();
    for pieces in [&[][..], &[&[][..], &[]]] {
        assert_eq!(
            parts.digest_of(0, pieces, &mut budget(1 << 20)),
            Ok(whole),
            "{} pieces",
            pieces.len()
        );
    }
}

proptest! {
    #[test]
    fn any_cut_of_the_ciphertext_gives_the_same_digest(
        pieces in vec(vec(any::<u8>(), 0..1500), 0..8),
    ) {
        let mut parts = Parts::example();
        parts.seipd = pieces.concat();
        let mut cut = vec![&[][..]];
        for piece in &pieces {
            cut.extend([&piece[..], &[]]);
        }
        let length = parts.seipd.len() as u64;
        let digest = parts.digest_of(length, &cut, &mut budget(1 << 20));
        prop_assert_eq!(digest, Ok(parts.digest()));
    }
}

#[test]
fn a_wrong_length_gives_no_digest() {
    let parts = Parts::example();
    let wrong = Err(Refusal::WrongLength);
    for length in [4, 6] {
        for pieces in [
            &[&parts.seipd[..]][..],
            &[&parts.seipd[..2], &parts.seipd[2..]],
        ] {
            let digest = parts.digest_of(length, pieces, &mut budget(1 << 20));
            assert_eq!(digest, wrong, "{length}, {} pieces", pieces.len());
        }
    }

    // The stated length is complete, and then one byte too many comes. After that nothing is accepted any more.
    let mut room = budget(1 << 20);
    let mut hash = SealHash::start(&parts.pkesk, 5, &mut room).unwrap();
    assert_eq!(hash.seipd(&parts.seipd), Ok(()));
    assert_eq!(hash.seipd(&[0]), Err(Refusal::WrongLength));
    assert_eq!(hash.seipd(&[]), Err(Refusal::WrongLength));
    assert_eq!(hash.finish(parts.after(), EPOCH), wrong);

    // Too short, with a budget that does not cover the envelope: the length is named first.
    let short = [&parts.seipd[..4]];
    assert_eq!(parts.digest_of(5, &short, &mut budget(5 + 5)), wrong);

    // Too much at once, and then a piece that would have fitted.
    let pieces = [&[0; 6][..], &parts.seipd];
    assert_eq!(parts.digest_of(5, &pieces, &mut budget(1 << 20)), wrong);

    for room in [1 << 20, usize::MAX] {
        assert_eq!(
            parts.digest_of(u64::MAX, &[], &mut budget(room)),
            Err(Refusal::OverBudget)
        );
    }
}

#[test]
fn inv_5_the_budget_is_taken_before_the_bytes() {
    let parts = Parts::example();
    let mut exact = budget(5 + 5 + 3 + 39);
    assert_eq!(parts.digest_within(&mut exact), Ok(array(DIGEST)));
    assert_eq!(exact, budget(0));

    // Up to the end of each part, one byte less than it needs. The part's own length is not taken then.
    for (up_to_here, left) in [(5, 4), (10, 4), (13, 2), (52, 38)] {
        let mut short = budget(up_to_here - 1);
        assert_eq!(parts.digest_within(&mut short), Err(Refusal::OverBudget));
        assert_eq!(short, budget(left), "{up_to_here}");
    }
    // The ciphertext is refused at its stated length, before a piece of it comes.
    assert!(SealHash::start(&parts.pkesk, 5, &mut budget(9)).is_err());
}

#[test]
fn an_s_that_is_not_reduced_is_refused() {
    // The order of the group, RFC 8032, section 5.1: 2^252 + 27742317777372353535851937790883648493, little-endian.
    let order: [u8; 32] = array("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut signature: [u8; 64] = array(EDGE_SIG);
    let mut carry = 0;
    for (byte, add) in signature[32..].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        check(&keys(), &array(INSTALL), EPOCH, &array(DIGEST), &signature),
        Err(Refusal::BadSignature)
    );
}

/// With the neutral point as the key and as `R`, and 0 as `S`, the equation holds for every message.
#[test]
fn a_key_of_small_order_in_the_list_is_refused() {
    let mut public = [0; 32];
    public[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    let list = SealKeys::new(&[(EPOCH, public)]).unwrap();
    assert_eq!(
        check(&list, &array(INSTALL), EPOCH, &array(DIGEST), &signature),
        Err(Refusal::BadSignature)
    );
}

/// A key that is different for each number. The list does not ask whether it is a point.
fn some_key(number: u8) -> [u8; 32] {
    [0xc0 | number; 32]
}

#[test]
fn the_list_of_keys_has_its_rules() {
    let of = |epochs: &[u32]| {
        let pairs = (0..).map(some_key).zip(epochs).map(|(k, e)| (*e, k));
        SealKeys::new(&pairs.collect::<Vec<_>>())
    };
    assert_eq!(of(&[]).unwrap().current(), None);
    for epochs in [&[1][..], &[u32::MAX], &[1, 2], &[1, 7, u32::MAX]] {
        let keys = of(epochs).unwrap();
        let last = epochs.len() - 1;
        let key = some_key(u8::try_from(last).unwrap());
        assert_eq!(keys.current(), Some((epoch(epochs[last]), &key)));
    }
    let many: Vec<u32> = (1..=33).collect();
    assert_eq!(
        of(&many[..32]).unwrap().current(),
        Some((epoch(32), &some_key(31)))
    );
    assert_eq!(of(&many), Err(Refusal::TooManyKeys));
    for epochs in [&[0][..], &[0, 1], &[1, 0]] {
        assert_eq!(of(epochs), Err(Refusal::EpochZero), "{epochs:?}");
    }
    for epochs in [&[1, 1][..], &[2, 1], &[1, 3, 3], &[1, 3, 2]] {
        assert_eq!(of(epochs), Err(Refusal::NotAscending), "{epochs:?}");
    }
    let (a, b) = (some_key(1), some_key(2));
    for pairs in [&[(1, a), (2, a)][..], &[(1, a), (2, b), (3, a)]] {
        assert_eq!(SealKeys::new(pairs), Err(Refusal::KeyTwice));
    }
    // One pair that breaks both rules: the order is named first.
    let both = SealKeys::new(&[(1, a), (1, a)]);
    assert_eq!(both, Err(Refusal::NotAscending));
}

#[test]
fn inv_7_the_debug_text_of_the_list_has_no_key() {
    let public: [u8; 32] = array(PUBLIC);
    let list = SealKeys::new(&[(3, some_key(1)), (4_000_000_000, public)]).unwrap();
    let text = format!("{list:?}");
    assert_eq!(text, "SealKeys { count: 2, epochs: [3, 4000000000] }");
    let numbers = format!("{public:?}");
    for part_of_key in [&PUBLIC[..8], &numbers[1..12]] {
        assert!(!text.contains(part_of_key), "{part_of_key}");
    }
}

#[test]
fn an_epoch_that_is_not_in_the_list_is_unknown() {
    let empty = SealKeys::new(&[]).unwrap();
    for list in [&empty, &keys()] {
        for epoch in [0, 1, EPOCH - 1, EPOCH + 1, u32::MAX] {
            for signature in [array(EDGE_SIG), [0; 64]] {
                assert_eq!(
                    check(list, &array(INSTALL), epoch, &array(DIGEST), &signature),
                    Err(Refusal::UnknownEpoch),
                    "{epoch}"
                );
            }
        }
    }
    let checked = check(
        &empty,
        &array(INSTALL),
        EPOCH,
        &array(DIGEST),
        &array(EDGE_SIG),
    );
    assert_eq!(checked, Err(Refusal::UnknownEpoch));
}

/// Today's behaviour, and not the wanted end: a stolen old key still makes seals that pass (O-24).
#[test]
fn a_seal_of_an_older_epoch_in_the_list_passes() {
    let newer = SigningKey::from_seed(&[6; 32]).public_half();
    let list = SealKeys::new(&[(EPOCH, array(PUBLIC)), (EPOCH + 1, newer)]).unwrap();
    let checked = |epoch| {
        check(
            &list,
            &array(INSTALL),
            epoch,
            &array(DIGEST),
            &array(EDGE_SIG),
        )
    };
    assert_eq!(checked(EPOCH), Ok(()));
    // Not under the epoch of another key.
    assert_eq!(checked(EPOCH + 1), Err(Refusal::BadSignature));
}

#[test]
fn a_seal_is_no_other_signed_object_and_the_reverse() {
    let public = array(PUBLIC);
    let seal = hex(SIGNED);
    let signature = array(EDGE_SIG);
    assert_eq!(
        ed25519::verify(KEYBUNDLE, &public, &seal, &signature),
        Err(ed25519::Refusal::WrongLabel)
    );
    // The same fields behind the label of a KeyBundle.
    let mut bundle = KEYBUNDLE.as_bytes().to_vec();
    bundle.extend(&seal[EDGE_SEAL_SIG.as_bytes().len()..]);
    assert_eq!(
        ed25519::verify(KEYBUNDLE, &public, &bundle, &signature),
        Err(ed25519::Refusal::NotSigned)
    );
    let of_bundle = ed25519::sign(KEYBUNDLE, &key(), &bundle).unwrap();
    assert_eq!(
        check(&keys(), &array(INSTALL), EPOCH, &array(DIGEST), &of_bundle),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn inv_7_the_refusals_have_texts_of_their_own() {
    for (refusal, text) in [
        (
            Refusal::OverBudget,
            "the record is larger than the budget allows",
        ),
        (
            Refusal::WrongLength,
            "the ciphertext does not have its stated length",
        ),
        (Refusal::TooManyKeys, "the list of seal keys is too long"),
        (Refusal::EpochZero, "a seal key has the epoch 0"),
        (
            Refusal::NotAscending,
            "the epochs of the seal keys do not ascend",
        ),
        (Refusal::KeyTwice, "a seal key stands under two epochs"),
        (Refusal::UnknownEpoch, "no seal key is known for the epoch"),
        (
            Refusal::BadSignature,
            "the seal key did not sign this record",
        ),
    ] {
        assert_eq!(refusal.to_string(), text);
    }
}

#[test]
fn public_keys_gives_the_key_of_every_entry_in_the_order_of_the_list() {
    // Not in the order of their bytes.
    let list = SealKeys::new(&[(1, [9; 32]), (4, [2; 32]), (7, [5; 32])]).unwrap();
    let keys: Vec<_> = list.public_keys().collect();
    assert_eq!(keys, [&[9; 32], &[2; 32], &[5; 32]]);
    assert_eq!(SealKeys::new(&[]).unwrap().public_keys().next(), None);
}
