//! The worked example of SCR-049, and its layout written out by hand.

use core::time::Duration;

use inkfold_crypto::ed25519::{SigningKey, sign};
use inkfold_crypto::hpke::Suite;
use inkfold_crypto::labels::KEYBUNDLE;
use inkfold_keybundle::{
    AikPublic, BUDGET, Contents, Keys, MekPub, ReadBundle, ReadError, Reader, write,
};

pub const LABEL: &[u8; 28] = b"inkfoldmail/v1/sig/keybundle";

/// The signed part, copied from SCR-049.
const SIGNED_PART: &str = "\
    696e6b666f6c646d61696c2f76312f7369672f6b657962756e646c6500000000\
    00000010000102030405060708090a0b0c0d0e0f000000000000000800000000\
    000000070000000000000005c0c1c2c3c4000000000000003200000000000000\
    0200010000000000000020404142434445464748494a4b4c4d4e4f5051525354\
    55565758595a5b5c5d5e5f00000000000000000000000000000020a0a1a2a3a4\
    a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf0000000000\
    000008000000006b49d2000000000000000010f0f1f2f3f4f5f6f7f8f9fafbfc\
    fdfeff";

/// 1,800,000,000 seconds: 2027-01-15 08:00:00 UTC.
pub const EXPIRY: Duration = Duration::from_hours(500_000);

/// Made by OpenSSL, not by this code.
const SIGNATURE: &str = "\
    7ce41279fc501914e446ff2ce8136b188554f1345d73e7181f5e3f43a93deca9\
    f7bc4d54ce06c1ee4e03251e92cb1ebccc8b0c62d044d1246f8ccb12db95aa01";

pub fn hex<const N: usize>(digits: &str) -> [u8; N] {
    assert_eq!(digits.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&digits[2 * i..][..2], 16).unwrap())
}

/// `N` bytes that count up from `first`.
pub fn count<const N: usize>(first: u8) -> [u8; N] {
    core::array::from_fn(|i| first.wrapping_add(u8::try_from(i % 256).unwrap()))
}

pub fn signed_part() -> [u8; 227] {
    hex(SIGNED_PART)
}

pub fn example() -> Vec<u8> {
    [&signed_part()[..], &hex::<64>(SIGNATURE)].concat()
}

/// The published keys of RFC 8032, 7.1, "TEST 1" and "TEST 2". They protect nothing.
pub fn test_1() -> SigningKey {
    SigningKey::from_seed(&hex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ))
}

pub fn test_2() -> SigningKey {
    SigningKey::from_seed(&hex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ))
}

pub fn pin_1() -> AikPublic {
    AikPublic(hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ))
}

pub fn pin_2() -> AikPublic {
    AikPublic(hex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ))
}

/// What a bundle says, to compare and to print. It names every field without `..`: a new one stops the build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub account: [u8; 16],
    pub version: u64,
    pub cert: Vec<u8>,
    pub suite: Suite,
    pub key: Vec<u8>,
    pub push_pubs: [u8; 0],
    pub device_list_hash: [u8; 32],
    pub expires: Duration,
    pub install: [u8; 16],
}

impl From<Contents<Keys<'_>>> for Said {
    fn from(contents: Contents<Keys<'_>>) -> Self {
        let Contents {
            account,
            install,
            version,
            expires,
            keys:
                Keys {
                    cert,
                    mek_pub: MekPub { suite, key },
                    push_pubs,
                    device_list_hash,
                },
        } = contents;
        Self {
            account,
            version,
            cert: cert.to_vec(),
            suite,
            key: key.to_vec(),
            push_pubs,
            device_list_hash,
            expires,
            install,
        }
    }
}

impl Said {
    pub fn contents(&self) -> Contents<Keys<'_>> {
        Contents {
            account: self.account,
            install: self.install,
            version: self.version,
            expires: self.expires,
            keys: Keys {
                cert: &self.cert,
                mek_pub: MekPub {
                    suite: self.suite,
                    key: &self.key,
                },
                push_pubs: self.push_pubs,
                device_list_hash: self.device_list_hash,
            },
        }
    }

    pub fn write(&self) -> Vec<u8> {
        write(&self.contents(), &test_1()).unwrap()
    }
}

pub fn said() -> Said {
    Said {
        account: count(0x00),
        version: 7,
        cert: vec![0xC0, 0xC1, 0xC2, 0xC3, 0xC4],
        suite: Suite::X25519,
        key: count::<32>(0x40).to_vec(),
        push_pubs: [],
        device_list_hash: count(0xA0),
        expires: EXPIRY,
        install: count(0xF0),
    }
}

/// The eight fields of the example, without their prefixes.
pub fn fields() -> [Vec<u8>; 8] {
    [
        count::<16>(0x00).to_vec(),
        vec![0, 0, 0, 0, 0, 0, 0, 7],
        vec![0xC0, 0xC1, 0xC2, 0xC3, 0xC4],
        mek_pub(&[0x00, 0x01], &count::<32>(0x40)),
        vec![],
        count::<32>(0xA0).to_vec(),
        vec![0, 0, 0, 0, 0x6B, 0x49, 0xD2, 0x00],
        count::<16>(0xF0).to_vec(),
    ]
}

pub fn lp(field: &[u8]) -> Vec<u8> {
    lp_claiming(field.len() as u64, field)
}

/// A field behind a prefix that states another length.
pub fn lp_claiming(length: u64, field: &[u8]) -> Vec<u8> {
    [&length.to_be_bytes()[..], field].concat()
}

pub fn mek_pub(suite: &[u8], key: &[u8]) -> Vec<u8> {
    [lp(suite), lp(key)].concat()
}

/// The label, these bytes and the signature of TEST 1 over both.
pub fn signed_again(behind_the_label: &[u8]) -> Vec<u8> {
    let part = [LABEL, behind_the_label].concat();
    let signature = sign(KEYBUNDLE, &test_1(), &part).unwrap();
    [&part[..], &signature].concat()
}

pub fn signed_fields(fields: &[Vec<u8>]) -> Vec<u8> {
    let prefixed: Vec<_> = fields.iter().map(|field| lp(field)).collect();
    signed_again(&prefixed.concat())
}

/// The example with the field of this number, from 1 to 8, replaced.
pub fn with_field(number: usize, field: Vec<u8>) -> Vec<u8> {
    let mut fields = fields();
    fields[number - 1] = field;
    signed_fields(&fields)
}

pub fn read_under(pin: &AikPublic, bytes: &[u8]) -> Result<Said, ReadError> {
    Reader.read(pin, bytes, &mut BUDGET.clone()).map(Said::from)
}

pub fn read(bytes: &[u8]) -> Result<Said, ReadError> {
    read_under(&pin_1(), bytes)
}
