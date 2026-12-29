use std::sync::LazyLock;

use serde_json::Value as Json;

use super::*;
use crate::fields::read;
use crate::labels::Label;

const RFC_5869: &str = include_str!("../../../../vectors/third-party/hkdf/rfc5869.txt");
const XCHACHA_03: &str = include_str!(
    "../../../../vectors/third-party/xchacha20poly1305/draft-irtf-cfrg-xchacha-03.txt"
);
static ARK_JSON: LazyLock<Json> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../../../vectors/ark.json")).unwrap());

const KEY_TYPES: [KeyType; 4] = [
    KeyType::Openpgp,
    KeyType::Mek,
    KeyType::ThreadHmac,
    KeyType::Aik,
];

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A budget that covers exactly this input.
fn covers(stored: &[u8]) -> Budget {
    Budget {
        bytes: stored.len(),
        fields: 5,
    }
}

// A case of `ark.json`.

fn hex(case: &Json, name: &str) -> Vec<u8> {
    unhex(case[name].as_str().unwrap())
}

fn account(case: &Json) -> [u8; 16] {
    hex(case, "account_uuid").try_into().unwrap()
}

fn number(case: &Json, name: &str) -> u32 {
    case[name].as_u64().unwrap().try_into().unwrap()
}

/// Holds that a case has these fields and no other, so that none is passed over.
fn has_only(case: &Json, names: &[&str]) {
    let mut names = names.to_vec();
    names.sort_unstable();
    let mut found: Vec<_> = case.as_object().unwrap().keys().collect();
    found.sort_unstable();
    assert_eq!(found, names);
}

fn key_type(case: &Json) -> KeyType {
    let name = case["key_type"].as_str().unwrap();
    KEY_TYPES.into_iter().find(|t| t.name() == name).unwrap()
}

fn fixed(nonce: Vec<u8>) -> impl Random {
    move |out: &mut [u8]| {
        out.copy_from_slice(&nonce);
        Ok(())
    }
}

/// Writes part of the buffer and then fails.
fn broken(out: &mut [u8]) -> Result<(), getrandom::Error> {
    out[0] = 0xEE;
    Err(getrandom::Error::UNSUPPORTED)
}

// The published cases, through this module's own functions.

/// The hexadecimal text behind `name = 0x`, up to the count of octets.
fn rfc_5869(case: &str, name: &str) -> Vec<u8> {
    let start = format!("\n   {name}");
    let text = case.split(&start).nth(1).unwrap();
    let text = text.split(" octets)").next().unwrap();
    let (digits, count) = text.rsplit_once('(').unwrap();
    let digits: String = digits.split_whitespace().collect();
    let digits = digits.trim_start_matches('=');
    let bytes = unhex(digits.strip_prefix("0x").unwrap_or(digits));
    assert_eq!(bytes.len(), count.parse::<usize>().unwrap());
    bytes
}

#[test]
fn kat_hkdf_sha256_matches_rfc_5869() {
    for (n, length) in [(1, 42), (2, 82), (3, 42)] {
        let case = RFC_5869
            .split(&format!("\nA.{n}.  Test Case {n}\n"))
            .nth(1)
            .unwrap();
        let case = case.split("\nA.").next().unwrap();
        let okm = derive(
            &rfc_5869(case, "IKM"),
            &rfc_5869(case, "salt"),
            rfc_5869(case, "info"),
            length,
        );
        assert_eq!(*okm.unwrap(), rfc_5869(case, "OKM"), "case {n}");
    }
}

#[test]
fn a_derivation_that_is_too_long_gives_nothing() {
    assert!(derive(&[1; 32], &[], "", 255 * 32).is_some());
    assert!(derive(&[1; 32], &[], "", 255 * 32 + 1).is_none());
}

/// The hexadecimal lines behind the line `name:`, up to the next name.
fn draft(name: &str) -> Vec<u8> {
    let section = XCHACHA_03
        .split("\nA.3.1.  AEAD_XCHACHA20_POLY1305\n")
        .nth(1)
        .unwrap();
    let digits: String = section
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != format!("{name}:"))
        .skip(1)
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
        .collect();
    unhex(&digits)
}

#[test]
fn kat_xchacha20_poly1305_matches_the_draft() {
    let key = secret(&draft("Key"));
    let (nonce, aad, text) = (draft("IV"), draft("AAD"), draft("Plaintext"));
    let ct = [draft("Ciphertext"), draft("Tag")].concat();
    assert_eq!(
        [key.len(), nonce.len(), aad.len(), text.len(), ct.len()],
        [32, 24, 12, 114, 130]
    );

    let head = || [Value::Bytes(b""), Value::Bytes(b""), Value::Bytes(b"")];
    let plaintext = Zeroizing::new(text.clone());
    let stored = seal(&key, &aad, plaintext, head(), fixed(nonce.clone())).unwrap();
    let mut budget = covers(&stored);
    let [_, _, _, stored_nonce, stored_ct] =
        stored_fields(&stored, stored.len(), &mut budget).unwrap();
    assert_eq!(stored_nonce.bytes(), nonce);
    assert_eq!(stored_ct.bytes(), ct);

    let sealed = Sealed::new(stored_nonce, stored_ct, &(114..=114)).unwrap();
    assert_eq!(*sealed.open(&key, &aad).unwrap(), text);
}

// Every case of `ark.json`.

/// Writes the fields that a case lists, and gives them to `then`.
fn with_values(list: &[Json], done: &mut Vec<Value<'_>>, then: &mut dyn FnMut(&[Value<'_>])) {
    let Some((first, rest)) = list.split_first() else {
        return then(done);
    };
    let (kind, value) = first.as_object().unwrap().iter().next().unwrap();
    has_only(first, &[kind]);
    // Each arm goes on from inside, where what the value borrows is still there.
    let mut go_on = |value: Value<'_>| {
        let mut longer = std::mem::take(done);
        longer.push(value);
        with_values(rest, &mut longer, then);
    };
    match kind.as_str() {
        "bytes" => go_on(Value::Bytes(&unhex(value.as_str().unwrap()))),
        "id" => go_on(Value::Id(
            &unhex(value.as_str().unwrap()).try_into().unwrap(),
        )),
        "u32" => go_on(Value::U32(value.as_u64().unwrap().try_into().unwrap())),
        "u64" => go_on(Value::U64(value.as_u64().unwrap())),
        "text" => go_on(Value::Text(value.as_str().unwrap())),
        "optional" if value.is_null() => go_on(Value::Optional(None)),
        "optional" => with_values(
            std::slice::from_ref(value),
            &mut Vec::new(),
            &mut |inside| go_on(Value::Optional(Some(&inside[0]))),
        ),
        "list" => with_values(value.as_array().unwrap(), &mut Vec::new(), &mut |inside| {
            go_on(Value::List(inside));
        }),
        "structure" => with_values(value.as_array().unwrap(), &mut Vec::new(), &mut |inside| {
            go_on(Value::Structure(inside));
        }),
        other => panic!("{other}"),
    }
}

/// Reads a field as the case describes it, and holds that it has the value of the case.
fn holds(field: Field<'_>, expected: &Json, budget: &mut Budget) {
    let (kind, value) = expected.as_object().unwrap().iter().next().unwrap();
    match kind.as_str() {
        "bytes" => assert_eq!(field.bytes(), unhex(value.as_str().unwrap())),
        "id" => assert_eq!(
            field.array::<16>().unwrap()[..],
            unhex(value.as_str().unwrap())
        ),
        "u32" => assert_eq!(u64::from(field.u32().unwrap()), value.as_u64().unwrap()),
        "u64" => assert_eq!(field.u64().unwrap(), value.as_u64().unwrap()),
        "text" => assert_eq!(field.text().unwrap(), value.as_str().unwrap()),
        "optional" if value.is_null() => assert!(field.optional().unwrap().is_none()),
        "optional" => holds(field.optional().unwrap().unwrap(), value, budget),
        "list" => {
            let (items, values) = (field.list(budget).unwrap(), value.as_array().unwrap());
            assert_eq!(items.len(), values.len());
            for (item, value) in items.into_iter().zip(values) {
                holds(item, value, budget);
            }
        }
        "structure" => {
            let values: &[Json; 2] = value.as_array().unwrap()[..].try_into().unwrap();
            for (field, value) in field.structure::<2>(budget).unwrap().iter().zip(values) {
                holds(*field, value, budget);
            }
        }
        other => panic!("{other}"),
    }
}

#[test]
fn kat_every_encoding_of_ark_json_is_written_and_read() {
    fn reads<const N: usize>(label: Label, bytes: &[u8], fields: &[Json]) {
        let mut budget = Budget {
            bytes: bytes.len(),
            fields: 8,
        };
        let read = read::<N>(label, bytes, &mut budget).unwrap();
        for (field, expected) in read.into_iter().zip(fields) {
            holds(field, expected, &mut budget);
        }
    }

    let cases = ARK_JSON["encodings"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for case in cases {
        has_only(case, &["name", "label", "fields", "bytes"]);
        let label = [labels::ARK_WRAP, labels::ARK_KEY]
            .into_iter()
            .find(|label| label.as_bytes() == case["label"].as_str().unwrap().as_bytes())
            .unwrap();
        let (fields, bytes) = (case["fields"].as_array().unwrap(), hex(case, "bytes"));
        let mut written = Vec::new();
        with_values(fields, &mut Vec::new(), &mut |values| {
            write(label, values, &mut written);
        });
        assert_eq!(written, bytes, "{}", case["name"]);
        match fields.len() {
            0 => reads::<0>(label, &bytes, fields),
            1 => reads::<1>(label, &bytes, fields),
            2 => reads::<2>(label, &bytes, fields),
            more => panic!("{more} fields"),
        }
    }
}

#[test]
fn kat_every_derivation_of_ark_json() {
    let cases = ARK_JSON["derivations"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut seen = Vec::new();
    for case in cases {
        let info = case["info"].as_str().unwrap();
        let account: [u8; 16] = hex(case, "salt").try_into().unwrap();
        let seeds = recovery_seeds(&hex(case, "ikm"), &account).unwrap();
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&account), &hex(case, "ikm"));
        assert_eq!(prk[..], hex(case, "prk"));
        let mut names = vec!["ikm", "salt", "info", "prk", "okm"];
        if info != labels::RECOVERY_WRAP {
            // Card T22 checks it: nothing here makes a key pair.
            names.push("ed25519_public_key");
        }
        has_only(case, &names);
        let okm = match info {
            "inkfoldmail/v1/recovery/wrap" => {
                derive(&hex(case, "ikm"), &account, labels::RECOVERY_WRAP, 32).unwrap()
            }
            "inkfoldmail/v1/recovery/sig" => seeds.sig,
            "inkfoldmail/v1/recovery/reset" => seeds.reset,
            other => panic!("{other}"),
        };
        assert_eq!(*okm, hex(case, "okm"), "{info}");
        seen.push(okm.to_vec());
    }
    // Three labels and two accounts: six different keys.
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 6);
}

/// What a sealer gets.
struct Recovery {
    entropy: Vec<u8>,
    account_uuid: [u8; 16],
    ark: Vec<u8>,
    ark_version: u32,
    roster_fingerprint: [u8; 32],
    identity_pub: [u8; 32],
}

impl Recovery {
    /// The one of `ark.json`.
    fn known() -> Self {
        let case = &ARK_JSON["recovery_wrap"];
        Self {
            entropy: hex(case, "entropy"),
            account_uuid: account(case),
            ark: hex(case, "ark"),
            ark_version: number(case, "ark_version"),
            roster_fingerprint: hex(case, "roster_fingerprint").try_into().unwrap(),
            identity_pub: hex(case, "identity_pub").try_into().unwrap(),
        }
    }

    fn to_seal(&self) -> ArkToSeal<'_> {
        ArkToSeal {
            entropy: &self.entropy,
            account_uuid: &self.account_uuid,
            ark_version: self.ark_version,
            ark: &self.ark,
            roster_fingerprint: &self.roster_fingerprint,
            identity_pub: &self.identity_pub,
        }
    }

    fn to_open<'a>(&'a self, stored: &'a [u8]) -> ArkToOpen<'a> {
        ArkToOpen {
            stored,
            entropy: &self.entropy,
            account_uuid: &self.account_uuid,
            factor_kind: FactorKind::Recovery,
            factor_id: b"",
            lowest_ark_version: 1,
        }
    }

    fn open(&self, stored: &[u8]) -> Result<OpenedArk, Error> {
        open_ark(&self.to_open(stored), &mut covers(stored))
    }
}

fn known_wrap() -> Vec<u8> {
    hex(&ARK_JSON["recovery_wrap"], "stored")
}

#[test]
fn kat_the_recovery_wrap_of_ark_json() {
    let case = &ARK_JSON["recovery_wrap"];
    has_only(
        case,
        &[
            "entropy",
            "account_uuid",
            "ark",
            "roster_fingerprint",
            "identity_pub",
            "label",
            "factor_kind",
            "factor_id",
            "ark_version",
            "wrap_key",
            "nonce",
            "aad",
            "plaintext",
            "ct",
            "stored",
        ],
    );
    let input = Recovery::known();
    let kind = FactorKind::Recovery;
    assert_eq!(case["factor_kind"], kind.name());
    assert_eq!(case["factor_id"], "");
    assert_eq!(case["label"], kind.label());
    let key = derive(&input.entropy, &input.account_uuid, kind.label(), 32).unwrap();
    assert_eq!(*key, hex(case, "wrap_key"));
    let aad = ark_aad(&input.account_uuid, kind, b"", input.ark_version);
    assert_eq!(aad, hex(case, "aad"));
    assert_eq!(aad.len(), 92);

    let stored = seal_ark_from(&input.to_seal(), fixed(hex(case, "nonce"))).unwrap();
    assert_eq!(stored, hex(case, "stored"));
    assert_eq!(stored.len(), 213);
    assert!(stored.ends_with(&hex(case, "ct")));

    let opened = input.open(&stored).unwrap();
    assert_eq!(*opened.ark, input.ark);
    assert_eq!(opened.ark_version, input.ark_version);
    assert_eq!(opened.roster_fingerprint, input.roster_fingerprint);
    assert_eq!(opened.identity_pub, input.identity_pub);
    // The plaintext as a whole, which the reader does not give.
    let mut budget = covers(&stored);
    let [_, _, _, nonce, ct] = stored_fields(&stored, 213, &mut budget).unwrap();
    let sealed = Sealed::new(nonce, ct, &(120..=120)).unwrap();
    assert_eq!(*sealed.open(&key, &aad).unwrap(), hex(case, "plaintext"));
}

/// A key and the ARK it is under.
struct Under {
    ark: Vec<u8>,
    ark_version: u32,
    account_uuid: [u8; 16],
    key_type: KeyType,
    /// The plaintext as `ark.json` has it: a MEK with its suite in front.
    plaintext: Vec<u8>,
    key_version: u32,
}

impl Under {
    fn known(case: &Json) -> Self {
        Self {
            ark: hex(case, "ark"),
            ark_version: number(case, "ark_version"),
            account_uuid: account(case),
            key_type: key_type(case),
            plaintext: hex(case, "plaintext"),
            key_version: number(case, "key_version"),
        }
    }

    /// The `aik` of `ark.json`.
    fn aik() -> Self {
        let aik = Self::known(&ARK_JSON["keys"][4]);
        assert_eq!(aik.key_type, KeyType::Aik);
        aik
    }

    fn key(&self) -> Key<&[u8]> {
        match self.key_type {
            KeyType::Openpgp => Key::Openpgp(&self.plaintext),
            KeyType::ThreadHmac => Key::ThreadHmac(&self.plaintext),
            KeyType::Aik => Key::Aik(&self.plaintext),
            KeyType::Mek => Key::Mek {
                suite: match self.plaintext[..2] {
                    [0, 1] => Suite::X25519,
                    [0, 2] => Suite::XWing,
                    _ => panic!("no suite"),
                },
                private_key: &self.plaintext[2..],
            },
        }
    }

    fn to_seal(&self) -> KeyToSeal<'_> {
        KeyToSeal {
            ark: &self.ark,
            ark_version: self.ark_version,
            account_uuid: &self.account_uuid,
            key: self.key(),
            key_version: self.key_version,
        }
    }

    fn to_open<'a>(&'a self, stored: &'a [u8]) -> KeyToOpen<'a> {
        KeyToOpen {
            stored,
            ark: &self.ark,
            ark_version: self.ark_version,
            account_uuid: &self.account_uuid,
            key_type: self.key_type,
            lowest_key_version: 1,
        }
    }

    fn open(&self, stored: &[u8]) -> Result<OpenedKey, Error> {
        open_key(&self.to_open(stored), &mut covers(stored))
    }

    /// Seals without the checks of the sealer.
    fn seal_unchecked(&self) -> Vec<u8> {
        let (account, kind) = (&self.account_uuid, self.key_type);
        seal(
            &derive(&self.ark, account, kind.label(), 32).unwrap(),
            &key_aad(account, kind, self.key_version, self.ark_version),
            Zeroizing::new(self.plaintext.clone()),
            [
                Value::Text(kind.name()),
                Value::U32(self.key_version),
                Value::U32(self.ark_version),
            ],
            getrandom::fill,
        )
        .unwrap()
    }

    /// Holds that this is the key that came back, with its type, its suite and its version.
    fn is(&self, opened: &OpenedKey) {
        assert_eq!(opened.key.key_type(), self.key_type);
        assert_eq!(opened.key_version, self.key_version);
        match (&opened.key, self.key()) {
            (
                Key::Mek { suite, private_key },
                Key::Mek {
                    suite: expected,
                    private_key: key,
                },
            ) => {
                assert_eq!(*suite, expected);
                assert_eq!(**private_key, *key);
            }
            (Key::Openpgp(found) | Key::ThreadHmac(found) | Key::Aik(found), _) => {
                assert_eq!(**found, self.plaintext);
            }
            (Key::Mek { .. }, _) => panic!("another type"),
        }
    }
}

#[test]
fn kat_every_key_of_ark_json() {
    let cases = ARK_JSON["keys"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        has_only(
            case,
            &[
                "name",
                "ark",
                "account_uuid",
                "key_type",
                "label",
                "key_version",
                "ark_version",
                "wrap_key",
                "nonce",
                "aad",
                "plaintext",
                "ct",
                "stored",
            ],
        );
        let input = Under::known(case);
        assert_eq!(case["label"], input.key_type.label());
        let key = derive(&input.ark, &input.account_uuid, input.key_type.label(), 32).unwrap();
        assert_eq!(*key, hex(case, "wrap_key"));
        let aad = key_aad(
            &input.account_uuid,
            input.key_type,
            input.key_version,
            input.ark_version,
        );
        assert_eq!(aad, hex(case, "aad"));

        let stored = seal_key_from(&input.to_seal(), fixed(hex(case, "nonce"))).unwrap();
        assert_eq!(stored, hex(case, "stored"));
        assert!(stored.ends_with(&hex(case, "ct")));
        let lengths = match input.key_type {
            KeyType::Openpgp => (94, input.plaintext.len() + 96),
            KeyType::Mek => (90, 126),
            KeyType::ThreadHmac => (98, 132),
            KeyType::Aik => (90, 124),
        };
        assert_eq!((aad.len(), stored.len()), lengths);

        input.is(&input.open(&stored).unwrap());
    }
}

fn expected(case: &Json) -> Error {
    match case["error"].as_str().unwrap() {
        "Refused" => Error::Refused,
        "Open" => Error::Open,
        other => panic!("{other}"),
    }
}

#[test]
fn kat_every_recovery_wrap_error_of_ark_json() {
    let cases = ARK_JSON["recovery_wrap_errors"].as_array().unwrap();
    assert_eq!(cases.len(), 34);
    for case in cases {
        has_only(case, &["name", "caller", "stored", "error"]);
        let (caller, stored) = (&case["caller"], hex(case, "stored"));
        has_only(
            caller,
            &[
                "entropy",
                "account_uuid",
                "factor_kind",
                "factor_id",
                "lowest_ark_version",
            ],
        );
        assert_eq!(caller["factor_kind"], "recovery");
        let input = ArkToOpen {
            stored: &stored,
            entropy: &hex(caller, "entropy"),
            account_uuid: &account(caller),
            factor_kind: FactorKind::Recovery,
            factor_id: &hex(caller, "factor_id"),
            lowest_ark_version: number(caller, "lowest_ark_version"),
        };
        let found = open_ark(&input, &mut covers(&stored)).unwrap_err();
        assert_eq!(found, expected(case), "{}", case["name"]);
    }
}

#[test]
fn kat_every_key_error_of_ark_json() {
    let cases = ARK_JSON["key_errors"].as_array().unwrap();
    assert_eq!(cases.len(), 33);
    for case in cases {
        has_only(case, &["name", "caller", "stored", "error"]);
        let (caller, stored) = (&case["caller"], hex(case, "stored"));
        has_only(
            caller,
            &[
                "ark",
                "ark_version",
                "account_uuid",
                "key_type",
                "lowest_key_version",
            ],
        );
        let input = KeyToOpen {
            stored: &stored,
            ark: &hex(caller, "ark"),
            ark_version: number(caller, "ark_version"),
            account_uuid: &account(caller),
            key_type: key_type(caller),
            lowest_key_version: number(caller, "lowest_key_version"),
        };
        let found = open_key(&input, &mut covers(&stored)).unwrap_err();
        assert_eq!(found, expected(case), "{}", case["name"]);
    }
}

// Changed bytes.

/// What a changed byte at `at` gives. The first three fields have `widths`, and `is_open` says which of them hold a
/// version that only the tag protects.
fn changed_byte(at: usize, widths: [usize; 3], is_open: [bool; 3]) -> Error {
    let mut start = 1;
    for (width, open) in widths
        .into_iter()
        .zip(is_open)
        .chain([(24, true), (usize::MAX / 2, true)])
    {
        let content = start + 8;
        if at < content {
            // The layout byte or a length.
            return Error::Refused;
        }
        if at < content + width {
            return if open { Error::Open } else { Error::Refused };
        }
        start = content + width;
    }
    panic!("behind the end");
}

#[test]
fn inv_3_a_changed_byte_at_any_place_of_a_recovery_wrap_gives_no_ark() {
    let (input, stored) = (Recovery::known(), known_wrap());
    let last_of_version = 1 + 8 + 8 + 8 + 8 + 3;
    for at in 0..stored.len() {
        for change in [0x01, 0x80, 0xFF] {
            let mut changed = stored.clone();
            changed[at] ^= change;
            let expected = if (at, change) == (last_of_version, 0x01) {
                // Version 1 has become 0.
                Error::Refused
            } else {
                changed_byte(at, [8, 0, 4], [false, false, true])
            };
            assert_eq!(input.open(&changed).unwrap_err(), expected, "{at} {change}");
        }
    }
}

#[test]
fn inv_3_a_changed_byte_at_any_place_of_a_key_gives_no_key() {
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let mut input = Under::known(case);
        // No change of one byte makes this version 0.
        input.key_version = 0x0101;
        let stored = seal_key(&input.to_seal()).unwrap();
        input.is(&input.open(&stored).unwrap());
        let widths = [input.key_type.name().len(), 4, 4];
        for at in 0..stored.len() {
            for change in [0x01, 0x80, 0xFF] {
                let mut changed = stored.clone();
                changed[at] ^= change;
                assert_eq!(
                    input.open(&changed).unwrap_err(),
                    changed_byte(at, widths, [false, true, false]),
                    "{} {at} {change}",
                    case["name"]
                );
            }
        }
    }
}

#[test]
fn a_wrap_that_is_cut_or_longer_is_refused() {
    let input = Recovery::known();
    let stored = known_wrap();
    for length in 0..stored.len() {
        let found = input.open(&stored[..length]).unwrap_err();
        assert_eq!(found, Error::Refused, "{length}");
    }
    let longer = [&stored[..], &[0]].concat();
    assert_eq!(input.open(&longer).unwrap_err(), Error::Refused);

    for case in ARK_JSON["keys"].as_array().unwrap() {
        let (input, stored) = (Under::known(case), hex(case, "stored"));
        for length in 0..stored.len() {
            let found = input.open(&stored[..length]).unwrap_err();
            assert_eq!(found, Error::Refused, "{} {length}", case["name"]);
        }
        let longer = [&stored[..], &[0]].concat();
        assert_eq!(input.open(&longer).unwrap_err(), Error::Refused);
    }
}

// Another secret, account, type or version.

#[test]
fn inv_3_another_secret_or_account_gives_open() {
    let stored = known_wrap();
    for bit in [0x01, 0x80] {
        for at in [0, 31] {
            let mut input = Recovery::known();
            input.entropy[at] ^= bit;
            assert_eq!(input.open(&stored).unwrap_err(), Error::Open);
        }
        let mut input = Recovery::known();
        input.account_uuid[15] ^= bit;
        assert_eq!(input.open(&stored).unwrap_err(), Error::Open);
    }
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let stored = hex(case, "stored");
        let mut input = Under::known(case);
        input.ark[31] ^= 1;
        assert_eq!(input.open(&stored).unwrap_err(), Error::Open);
        let mut input = Under::known(case);
        input.account_uuid[0] ^= 1;
        assert_eq!(input.open(&stored).unwrap_err(), Error::Open);
    }
}

#[test]
fn inv_3_a_key_of_one_type_does_not_open_as_another() {
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let (mut input, stored) = (Under::known(case), hex(case, "stored"));
        let genuine = input.key_type;
        for other in KEY_TYPES.into_iter().filter(|other| *other != genuine) {
            input.key_type = other;
            assert_eq!(input.open(&stored).unwrap_err(), Error::Refused);
        }
    }
}

#[test]
fn inv_3_a_wrap_of_the_ark_is_no_key_and_a_key_is_no_wrap_of_the_ark() {
    for key_type in KEY_TYPES {
        let input = Under {
            key_type,
            ..Under::aik()
        };
        assert_eq!(input.open(&known_wrap()).unwrap_err(), Error::Refused);
    }
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let found = Recovery::known().open(&hex(case, "stored"));
        assert_eq!(found.unwrap_err(), Error::Refused);
    }
}

#[test]
fn a_version_equal_to_the_lowest_opens_and_comes_back() {
    let mut input = Recovery::known();
    for version in [1, 2, 7, u32::MAX] {
        input.ark_version = version;
        let stored = seal_ark(&input.to_seal()).unwrap();
        for lowest in [0, 1, version - 1, version] {
            let mut caller = input.to_open(&stored);
            caller.lowest_ark_version = lowest;
            let opened = open_ark(&caller, &mut covers(&stored)).unwrap();
            assert_eq!(opened.ark_version, version);
        }
        if let Some(above) = version.checked_add(1) {
            let mut caller = input.to_open(&stored);
            caller.lowest_ark_version = above;
            let found = open_ark(&caller, &mut covers(&stored)).unwrap_err();
            assert_eq!(found, Error::Refused);
        }
    }
}

/// The two versions of a key differ, in both directions, so that a reader that takes one for the other fails.
#[test]
fn the_lowest_version_of_a_key_is_compared_with_the_version_of_the_key() {
    let mut input = Under::aik();
    for (key_version, ark_version) in [(7, 3), (2, 9), (1, 2), (2, 1)] {
        (input.key_version, input.ark_version) = (key_version, ark_version);
        let stored = seal_key(&input.to_seal()).unwrap();
        let open = |lowest| {
            let mut caller = input.to_open(&stored);
            caller.lowest_key_version = lowest;
            open_key(&caller, &mut covers(&stored))
        };
        for lowest in [0, 1, key_version] {
            input.is(&open(lowest).unwrap());
        }
        assert_eq!(open(key_version + 1).unwrap_err(), Error::Refused);
    }
}

#[test]
fn a_key_under_another_version_of_the_ark_is_refused() {
    let mut input = Under::aik();
    input.ark_version = 3;
    let stored = seal_key(&input.to_seal()).unwrap();
    for other in [0, 2, 4] {
        input.ark_version = other;
        assert_eq!(input.open(&stored).unwrap_err(), Error::Refused);
    }
}

/// The versions are sealed as 0 here, with everything else right, so only the check of 0 can refuse them.
#[test]
fn a_stored_version_of_0_is_refused_whatever_the_caller_says() {
    let input = Recovery::known();
    let kind = FactorKind::Recovery;
    let inside = [
        &input.ark[..],
        &input.roster_fingerprint,
        &input.identity_pub,
    ]
    .map(Value::Bytes);
    let mut plaintext = Zeroizing::new(Vec::new());
    write_prefixed(&inside, &mut plaintext);
    let stored = seal(
        &derive(&input.entropy, &input.account_uuid, kind.label(), 32).unwrap(),
        &ark_aad(&input.account_uuid, kind, b"", 0),
        plaintext,
        [Value::Text(kind.name()), Value::Bytes(b""), Value::U32(0)],
        getrandom::fill,
    )
    .unwrap();
    let mut caller = input.to_open(&stored);
    caller.lowest_ark_version = 0;
    let found = open_ark(&caller, &mut covers(&stored)).unwrap_err();
    assert_eq!(found, Error::Refused);

    let mut input = Under::aik();
    for (key_version, ark_version) in [(0, 1), (1, 0)] {
        (input.key_version, input.ark_version) = (key_version, ark_version);
        let stored = input.seal_unchecked();
        let mut caller = input.to_open(&stored);
        caller.lowest_key_version = 0;
        let found = open_key(&caller, &mut covers(&stored)).unwrap_err();
        assert_eq!(found, Error::Refused);
    }
}

// Lengths.

#[test]
fn an_openpgp_key_has_1_to_65536_bytes() {
    let mut input = Under::aik();
    input.key_type = KeyType::Openpgp;
    for length in [1, 65_536] {
        input.plaintext = vec![0x5A; length];
        let stored = seal_key(&input.to_seal()).unwrap();
        assert_eq!(stored.len(), length + 96);
        input.is(&input.open(&stored).unwrap());
    }
    for length in [0, 65_537] {
        input.plaintext = vec![0x5A; length];
        assert_eq!(seal_key(&input.to_seal()).unwrap_err(), Error::Refused);
        // The same, sealed without the sealer's check: a `ct` of 16 and of 65,553 bytes.
        let stored = input.seal_unchecked();
        assert_eq!(input.open(&stored).unwrap_err(), Error::Refused, "{length}");
    }
}

#[test]
fn a_sealer_refuses_what_its_reader_would() {
    let sealed = |change: fn(&mut Recovery)| {
        let mut input = Recovery::known();
        change(&mut input);
        // The random source fails, so this also holds that the input is checked first.
        seal_ark_from(&input.to_seal(), broken).unwrap_err()
    };
    assert_eq!(sealed(|input| input.ark_version = 0), Error::Refused);
    assert_eq!(sealed(|input| input.ark.truncate(31)), Error::Refused);
    assert_eq!(sealed(|input| input.ark.push(0)), Error::Refused);
    assert_eq!(sealed(|input| input.entropy.truncate(31)), Error::Refused);
    assert_eq!(sealed(|input| input.entropy.push(0)), Error::Refused);

    for case in ARK_JSON["keys"].as_array().unwrap() {
        let sealed = |change: fn(&mut Under)| {
            let mut input = Under::known(case);
            change(&mut input);
            seal_key_from(&input.to_seal(), broken).unwrap_err()
        };
        assert_eq!(sealed(|input| input.key_version = 0), Error::Refused);
        assert_eq!(sealed(|input| input.ark_version = 0), Error::Refused);
        assert_eq!(sealed(|input| input.ark.truncate(31)), Error::Refused);
        assert_eq!(sealed(|input| input.ark.push(0)), Error::Refused);
        if key_type(case) != KeyType::Openpgp {
            assert_eq!(sealed(|input| input.plaintext.push(0)), Error::Refused);
            assert_eq!(
                sealed(|input| input.plaintext.truncate(input.plaintext.len() - 1)),
                Error::Refused
            );
        }
    }
}

#[test]
fn a_secret_of_another_length_is_refused_before_a_key_is_tried() {
    let known = known_wrap();
    for length in [0, 31, 33] {
        let mut input = Recovery::known();
        input.entropy.resize(length, 0);
        assert_eq!(input.open(&known).unwrap_err(), Error::Refused);
        let found = recovery_seeds(&input.entropy, &input.account_uuid);
        assert_eq!(found.unwrap_err(), Error::Refused);
        let mut input = Under::aik();
        let stored = seal_key(&input.to_seal()).unwrap();
        input.ark.resize(length, 0);
        assert_eq!(input.open(&stored).unwrap_err(), Error::Refused);
    }
}

// The budget.

#[test]
fn inv_5_a_budget_of_213_bytes_and_5_fields_is_enough_and_one_less_is_not() {
    let (mut input, stored) = (Recovery::known(), known_wrap());
    let budget = |bytes, fields| Budget { bytes, fields };

    let mut exact = budget(213, 5);
    open_ark(&input.to_open(&stored), &mut exact).unwrap();
    assert_eq!(exact, budget(0, 0));
    let mut more = budget(1000, 100);
    open_ark(&input.to_open(&stored), &mut more).unwrap();
    assert_eq!(more, budget(787, 95));
    for mut short in [budget(212, 5), budget(213, 4), budget(0, 0)] {
        let found = open_ark(&input.to_open(&stored), &mut short).unwrap_err();
        assert_eq!(found, Error::Refused);
    }

    input.entropy[0] ^= 1;
    let found = open_ark(&input.to_open(&stored), &mut budget(213, 5)).unwrap_err();
    assert_eq!(found, Error::Open);
}

#[test]
fn inv_5_a_key_is_charged_its_stored_bytes_and_5_fields() {
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let (input, stored) = (Under::known(case), hex(case, "stored"));
        let mut exact = covers(&stored);
        open_key(&input.to_open(&stored), &mut exact).unwrap();
        assert_eq!((exact.bytes, exact.fields), (0, 0));
        for (bytes, fields) in [(stored.len() - 1, 5), (stored.len(), 4)] {
            let mut short = Budget { bytes, fields };
            let found = open_key(&input.to_open(&stored), &mut short).unwrap_err();
            assert_eq!(found, Error::Refused);
        }
    }
}

/// The largest length comes before the budget, so an input above it costs nothing.
#[test]
fn inv_5_an_input_above_the_largest_length_is_not_charged() {
    let longer = [&known_wrap()[..], &[0]].concat();
    let mut budget = covers(&longer);
    let found = open_ark(&Recovery::known().to_open(&longer), &mut budget);
    assert_eq!(found.unwrap_err(), Error::Refused);
    assert_eq!(budget, covers(&longer));

    let mut input = Under::aik();
    for (key_type, largest) in [
        (KeyType::Openpgp, 65_632),
        (KeyType::Mek, 126),
        (KeyType::ThreadHmac, 132),
        (KeyType::Aik, 124),
    ] {
        input.key_type = key_type;
        for (length, charged) in [(largest, true), (largest + 1, false)] {
            let stored = vec![LAYOUT; length];
            let mut budget = covers(&stored);
            let found = open_key(&input.to_open(&stored), &mut budget);
            assert_eq!(found.unwrap_err(), Error::Refused);
            assert_eq!(budget.bytes == 0, charged, "{key_type:?} {length}");
        }
    }
}

/// The layout byte comes before the budget too. The input has the right length, so only its first byte is wrong.
#[test]
fn inv_5_an_input_with_another_first_byte_is_not_charged() {
    let mut stored = known_wrap();
    stored[0] = 2;
    let mut budget = covers(&stored);
    let found = open_ark(&Recovery::known().to_open(&stored), &mut budget);
    assert_eq!(found.unwrap_err(), Error::Refused);
    assert_eq!(budget, covers(&stored));

    for case in ARK_JSON["keys"].as_array().unwrap() {
        let mut stored = hex(case, "stored");
        stored[0] = 2;
        let mut budget = covers(&stored);
        let found = open_key(&Under::known(case).to_open(&stored), &mut budget);
        assert_eq!(found.unwrap_err(), Error::Refused);
        assert_eq!(budget, covers(&stored));
    }
}

// Randomness.

#[test]
fn a_random_source_that_fails_gives_an_error_and_no_output() {
    let found = seal_ark_from(&Recovery::known().to_seal(), broken);
    assert_eq!(found.unwrap_err(), Error::Randomness);
    for case in ARK_JSON["keys"].as_array().unwrap() {
        let found = seal_key_from(&Under::known(case).to_seal(), broken);
        assert_eq!(found.unwrap_err(), Error::Randomness);
    }
    assert_eq!(random_secret_from(broken).unwrap_err(), Error::Randomness);
}

#[test]
fn two_seals_of_the_same_input_differ_in_nonce_and_ciphertext() {
    let input = Recovery::known();
    let [a, b] = [(); 2].map(|()| seal_ark(&input.to_seal()).unwrap());
    assert_ne!(a[45..69], b[45..69]);
    assert_ne!(a[77..], b[77..]);
    assert_eq!(*input.open(&a).unwrap().ark, *input.open(&b).unwrap().ark);

    let input = Under::aik();
    let [a, b] = [(); 2].map(|()| seal_key(&input.to_seal()).unwrap());
    assert_ne!(a[44..68], b[44..68]);
    assert_ne!(a[76..], b[76..]);
}

#[test]
fn a_new_secret_is_32_bytes_of_the_source_and_never_the_same() {
    let [a, b] = [(); 2].map(|()| random_secret().unwrap());
    assert_eq!([a.len(), b.len()], [32; 2]);
    assert_ne!(*a, *b);
    let bytes: Vec<u8> = (1..=32).collect();
    assert_eq!(*random_secret_from(fixed(bytes.clone())).unwrap(), bytes);
}

// Secrets.

#[test]
fn inv_7_no_debug_or_error_text_shows_a_secret() {
    const ARK: &[u8; 32] = b"MARKER-ARK-MARKER-ARK-MARKER-ARK";
    const KEY: &[u8; 32] = b"MARKER-KEY-MARKER-KEY-MARKER-KEY";
    let mut ark = Recovery::known();
    ark.ark = ARK.to_vec();
    let stored = seal_ark(&ark.to_seal()).unwrap();
    let mut texts = vec![
        format!("{:?}", ark.open(&stored).unwrap()),
        format!("{:?}", random_secret_from(fixed(KEY.to_vec())).unwrap()),
    ];
    let seeds = recovery_seeds(ARK, &ark.account_uuid).unwrap();
    texts.push(format!("{seeds:?}"));
    for key_type in KEY_TYPES {
        let mut input = Under::aik();
        input.key_type = key_type;
        input.plaintext = KEY.to_vec();
        if key_type == KeyType::Mek {
            input.plaintext.splice(0..0, [0, 1]);
        }
        let stored = seal_key(&input.to_seal()).unwrap();
        texts.push(format!("{:?}", input.key()));
        texts.push(format!("{:?}", input.open(&stored).unwrap()));
    }
    for error in [Error::Refused, Error::Open, Error::Randomness, Error::Seal] {
        texts.push(format!("{error:?} {error}"));
    }

    // As text, as a list of numbers and as hexadecimal; the seeds by their first bytes.
    for secret in [&ARK[..], KEY, &seeds.sig, &seeds.reset] {
        let list = format!("{:?}", &secret[..4]);
        let hex = format!(
            "{:08x}",
            u32::from_be_bytes(secret[..4].try_into().unwrap())
        );
        for text in &texts {
            assert!(!text.contains("MARKER"), "{text}");
            assert!(!text.contains(list.trim_matches(['[', ']'])), "{text}");
            assert!(!text.to_lowercase().contains(&hex), "{text}");
        }
    }
    assert_eq!(texts[1], "Secret(..)");
    assert_eq!(texts[3], "Key(Openpgp, ..)");
}

#[test]
fn inv_7_the_errors_say_what_and_not_why() {
    let texts =
        [Error::Refused, Error::Open, Error::Randomness, Error::Seal].map(|e| e.to_string());
    assert_eq!(
        texts,
        [
            "the input was refused",
            "the wrap could not be opened",
            "the system gave no randomness",
            "the wrap could not be sealed",
        ]
    );
}
