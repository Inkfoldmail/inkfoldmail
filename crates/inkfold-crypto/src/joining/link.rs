//! The link of a further device (SCR-071, decisions 2 to 4). As there, T is the trusted device and N the new one.

use core::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Error, malformed, read, sha256, sign};
use crate::ed25519::{SIGNATURE_LEN, SigningKey};
use crate::fields::{Budget, Field, Value, exactly, prefixed_len, write, write_prefixed};
use crate::hpke::{self, HpkeError, Secret, Suite};
use crate::labels::{
    LINK_APPROVAL, LINK_CODE, LINK_COMMIT, LINK_HANDOVER, LINK_HANDOVER_SIG, Label,
};

/// The length of an X-Wing public key.
const HANDOVER_PUB_LEN: usize = Suite::XWing.public_key_len();

/// What T seals: the ARK, its version, the roster's fingerprint and the install's identity key, each with its prefix.
const PLAINTEXT_LEN: usize = 132;

/// The length of `sealed`: the encapsulation, and the ciphertext with its tag of 16 bytes.
pub const SEALED_LEN: usize = Suite::XWing.encapsulation_len() + PLAINTEXT_LEN + 16;

/// The install and the account that a link is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub install_id: [u8; 16],
    pub account_uuid: [u8; 16],
}

/// What N hands over.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Handover {
    pub member: Member,
    /// 16 bytes that N drew from the system's random source.
    pub device_id: [u8; 16],
    pub device_pub: [u8; 32],
    /// The public half of an X-Wing key pair that N makes anew for each link.
    pub handover_pub: [u8; HANDOVER_PUB_LEN],
}

/// Which hand-over the digits, the sealed ARK and the approval are for. Only [`sign_handover`] and [`read_handover`]
/// make one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HandoverId {
    pub(super) member: Member,
    /// The SHA-256 of the signed part.
    pub(super) digest: [u8; 32],
}

/// A hand-over whose signature holds and that is for T's own account. T takes one for a link, the first, before it
/// reveals `r`, and never another: the six digits rest on that (SCR-071, decision 3).
#[derive(Clone, Copy)]
pub struct CheckedHandover {
    handover: Handover,
    id: HandoverId,
}

impl CheckedHandover {
    #[must_use]
    pub const fn handover(&self) -> &Handover {
        &self.handover
    }

    #[must_use]
    pub const fn id(&self) -> &HandoverId {
        &self.id
    }
}

/// N writes its hand-over, 1,432 bytes, and signs it with the link's key.
///
/// # Errors
///
/// [`Error::Failed`], which cannot happen.
pub fn sign_handover(
    handover: &Handover,
    link: &SigningKey,
) -> Result<(Vec<u8>, HandoverId), Error> {
    // Every field is named, so that a new one stops the build.
    let Handover {
        member,
        device_id,
        device_pub,
        handover_pub,
    } = handover;
    let object = [
        Value::Id(&member.install_id),
        Value::Id(&member.account_uuid),
        Value::Id(device_id),
        Value::Bytes(device_pub),
        Value::Bytes(handover_pub),
    ];
    let bytes = sign(LINK_HANDOVER_SIG, &object, link)?;
    let (signed_part, _) = bytes
        .split_last_chunk::<SIGNATURE_LEN>()
        .ok_or(Error::Failed)?;
    let id = HandoverId {
        member: *member,
        digest: sha256(signed_part),
    };
    Ok((bytes, id))
}

/// T reads a hand-over that the link's key has signed for `member`, T's own install and account. `link_pub` is the key
/// that T made itself. `budget` pays for 1,432 bytes and 5 fields.
///
/// # Errors
///
/// [`Error::OverBudget`], [`Error::Malformed`] or [`Error::NotSigned`]; [`Error::NotOwn`] for another install or account.
pub fn read_handover(
    object: &[u8],
    link_pub: &[u8; 32],
    member: &Member,
    budget: &mut Budget,
) -> Result<CheckedHandover, Error> {
    let (
        signed_part,
        [
            install_id,
            account_uuid,
            device_id,
            device_pub,
            handover_pub,
        ],
    ) = read(LINK_HANDOVER_SIG, object, link_pub, budget)?;
    let handover = Handover {
        member: Member {
            install_id: *install_id.array().map_err(malformed)?,
            account_uuid: *account_uuid.array().map_err(malformed)?,
        },
        device_id: *device_id.array().map_err(malformed)?,
        device_pub: *device_pub.array().map_err(malformed)?,
        handover_pub: *handover_pub.array().map_err(malformed)?,
    };
    if handover.member != *member {
        return Err(Error::NotOwn);
    }
    Ok(CheckedHandover {
        handover,
        id: HandoverId {
            member: *member,
            digest: sha256(signed_part),
        },
    })
}

/// The commitment `c` in T's QR code to `r`, 32 random bytes that T keeps until it has taken a hand-over.
#[must_use]
pub fn commitment(r: &[u8; 32]) -> [u8; 32] {
    sha256(&hashed_bytes(LINK_COMMIT, &[Value::Bytes(r)]))
}

/// The six digits of a link, as ASCII. N shows them, and T compares them with what the member types and never shows its
/// own. Both give the commitment `c` of the QR code, so N gets no digits for an `r` that does not fit.
///
/// # Errors
///
/// [`Error::Commitment`] if `r` does not fit `c`.
pub fn link_code(c: &[u8; 32], handover: &HandoverId, r: &[u8; 32]) -> Result<Secret, Error> {
    // Not a comparison of secrets: whoever sees the QR code has `c`, and the hash of `r` tells nothing of `r`.
    if commitment(r) != *c {
        return Err(Error::Commitment);
    }
    let object = [Value::Bytes(&handover.digest), Value::Bytes(r)];
    // Written in place and wiped, like the digits that come from it.
    let mut digest = Zeroizing::new([0; 32]);
    Sha256::new_with_prefix(hashed_bytes(LINK_CODE, &object)).finalize_into((&mut *digest).into());
    Ok(six_digits(&digest))
}

/// The first 8 bytes of `digest` as a big-endian number, modulo 1,000,000: always six ASCII digits.
#[must_use]
pub fn six_digits(digest: &[u8; 32]) -> Secret {
    let mut number = Zeroizing::new(0_u64);
    for byte in digest.iter().take(8) {
        *number = *number * 256 + u64::from(*byte);
    }
    let mut digits = Zeroizing::new(Vec::with_capacity(6));
    for place in [100_000, 10_000, 1_000, 100, 10, 1] {
        digits.extend(u8::try_from(*number / place % 10).map(|digit| b'0' + digit));
    }
    Secret(digits)
}

/// `label ‖ LP(field 1) ‖ …`, to be hashed.
fn hashed_bytes(label: Label, object: &[Value<'_>]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    write(label, object, &mut bytes);
    bytes
}

/// What T hands over.
pub struct ArkToHandOver<'a> {
    pub ark: &'a [u8; 32],
    /// Never 0.
    pub ark_version: u32,
    /// The fingerprint of the owner roster that T has pinned.
    pub roster_fingerprint: &'a [u8; 32],
    /// The install's identity key that T has pinned.
    pub identity_pub: &'a [u8; 32],
}

/// What N was handed. N takes it only after [`check_approval`], and only if the ARK opens the wrap of the AIK that its QR
/// code named (SCR-071, decision 4).
#[derive(Debug)]
pub struct HandedOver {
    pub ark: Secret,
    pub ark_version: u32,
    pub roster_fingerprint: [u8; 32],
    pub identity_pub: [u8; 32],
}

/// An ARK that is sealed to the key of one hand-over. Nothing but [`open_ark`] takes one.
///
/// **It has no bytes yet.** `sealed` has [`SEALED_LEN`] bytes, and no text says in which order the encapsulation and the
/// ciphertext stand in them. So this type gives out neither, and nobody can choose an order by accident.
pub struct SealedArk(pub(super) hpke::Sealed);

impl fmt::Debug for SealedArk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedArk(..)")
    }
}

/// T seals the ARK to the key in the hand-over that it took.
///
/// # Errors
///
/// [`Error::Refused`] for version 0. Then [`Error::Randomness`], or [`Error::Failed`], above all if N's key is not a
/// valid one.
pub fn seal_ark(handover: &CheckedHandover, input: &ArkToHandOver<'_>) -> Result<SealedArk, Error> {
    if input.ark_version == 0 {
        return Err(Error::Refused);
    }
    let inside = [
        Value::Bytes(input.ark),
        Value::U32(input.ark_version),
        Value::Bytes(input.roster_fingerprint),
        Value::Bytes(input.identity_pub),
    ];
    // Room for all of it, so that it never grows and leaves a copy behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(prefixed_len(&inside)));
    write_prefixed(&inside, &mut plaintext);
    seal(handover, &plaintext)
}

pub(super) fn seal(handover: &CheckedHandover, plaintext: &[u8]) -> Result<SealedArk, Error> {
    hpke::seal_once(
        Suite::XWing,
        &handover.handover.handover_pub,
        LINK_HANDOVER.as_bytes(),
        &associated_data(&handover.id),
        plaintext,
    )
    .map(SealedArk)
    .map_err(|error| match error {
        HpkeError::Randomness => Error::Randomness,
        _ => Error::Failed,
    })
}

/// N opens it with the private half of `handover_pub`, for the hand-over that it sent.
///
/// # Errors
///
/// [`Error::Open`]: another key or hand-over, changed bytes, or a content of another form, version 0 included.
pub fn open_ark(
    private_key: &Secret,
    handover: &HandoverId,
    sealed: &SealedArk,
) -> Result<HandedOver, Error> {
    let SealedArk(sealed) = sealed;
    let plaintext = hpke::open(
        Suite::XWing,
        private_key,
        &sealed.encapsulation,
        LINK_HANDOVER.as_bytes(),
        &associated_data(handover),
        &sealed.ciphertext,
    )
    .map_err(|_| Error::Open)?;
    let open = |_| Error::Open;
    let mut inside = Budget {
        bytes: PLAINTEXT_LEN,
        fields: 4,
    };
    let [ark, ark_version, roster_fingerprint, identity_pub] =
        exactly(&plaintext, &mut inside).map_err(open)?;
    let ark: &[u8; 32] = ark.array().map_err(open)?;
    let ark_version = ark_version.u32().map_err(open)?;
    if ark_version == 0 {
        return Err(Error::Open);
    }
    Ok(HandedOver {
        ark: Secret(Zeroizing::new(ark.to_vec())),
        ark_version,
        roster_fingerprint: *roster_fingerprint.array().map_err(open)?,
        identity_pub: *identity_pub.array().map_err(open)?,
    })
}

/// 88 bytes, without a label: the label of this use is the `info`.
pub(super) fn associated_data(handover: &HandoverId) -> Vec<u8> {
    let mut bytes = Vec::new();
    let object = [
        Value::Id(&handover.member.install_id),
        Value::Id(&handover.member.account_uuid),
        Value::Bytes(&handover.digest),
    ];
    write_prefixed(&object, &mut bytes);
    bytes
}

/// What an approval is for. T signs it, and N gives its own to the check.
pub struct Approval<'a> {
    pub handover: &'a HandoverId,
    /// The signed part of the new device list, without its signature.
    pub list: &'a [u8],
    /// The [`SEALED_LEN`] bytes of `sealed` as they travel.
    pub sealed: &'a [u8],
}

impl Approval<'_> {
    /// The hashes of the hand-over, the list and `sealed`, in the order of the signed bytes.
    fn digests(&self) -> [[u8; 32]; 3] {
        [self.handover.digest, sha256(self.list), sha256(self.sealed)]
    }
}

/// T writes the approval, 264 bytes, and signs it with the account's identity key (AIK).
///
/// # Errors
///
/// [`Error::Refused`] if `sealed` has another length. Then [`Error::Failed`], which cannot happen.
pub fn sign_approval(approval: &Approval<'_>, aik: &SigningKey) -> Result<Vec<u8>, Error> {
    if approval.sealed.len() != SEALED_LEN {
        return Err(Error::Refused);
    }
    let [handover, list, sealed] = approval.digests();
    let Member {
        install_id,
        account_uuid,
    } = &approval.handover.member;
    let object = [
        Value::Id(install_id),
        Value::Id(account_uuid),
        Value::Bytes(&handover),
        Value::Bytes(&list),
        Value::Bytes(&sealed),
    ];
    sign(LINK_APPROVAL, &object, aik)
}

/// N checks that `aik_pub`, the `aik` of its QR code, has signed an approval of exactly `own`. `budget` pays for 264 bytes
/// and 5 fields.
///
/// It does not look into the list. N still checks that one, and that it has N's id and key.
///
/// # Errors
///
/// [`Error::Refused`] if `own.sealed` has another length than [`SEALED_LEN`], before anything is charged or hashed. Then
/// [`Error::OverBudget`], [`Error::Malformed`] or [`Error::NotSigned`]; [`Error::NotOwn`] if one of the five values is
/// not N's own.
pub fn check_approval(
    object: &[u8],
    aik_pub: &[u8; 32],
    own: &Approval<'_>,
    budget: &mut Budget,
) -> Result<(), Error> {
    if own.sealed.len() != SEALED_LEN {
        return Err(Error::Refused);
    }
    let (_, signed): (_, [_; 5]) = read(LINK_APPROVAL, object, aik_pub, budget)?;
    let [handover, list, sealed] = own.digests();
    let Member {
        install_id,
        account_uuid,
    } = &own.handover.member;
    let own: [&[u8]; 5] = [install_id, account_uuid, &handover, &list, &sealed];
    // Public values. One of another width is not N's own either.
    if signed.map(Field::bytes) == own {
        Ok(())
    } else {
        Err(Error::NotOwn)
    }
}
