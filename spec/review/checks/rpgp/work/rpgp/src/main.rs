// Throwaway measurement of rPGP against RFC 9980 A.1. Run from work/ via run.sh.
use pgp::composed::*;
use pgp::crypto::{aead::{AeadAlgorithm, ChunkSize}, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::packet::{
    LiteralData, Packet, PacketParser, PacketTrait, Padding, PublicKeyEncryptedSessionKey as Pkesk,
    SymEncryptedProtectedData, SymEncryptedProtectedDataConfig as SeipdConfig,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, PacketHeaderVersion, Password, Tag};
use std::io::{BufReader, BufWriter, Read, Write};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;
const AES: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;
const OCB: AeadAlgorithm = AeadAlgorithm::Ocb;

fn keygen(sub: KeyType, uid: &str) -> Res<SignedSecretKey> {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(uid.into())
        .passphrase(None)
        .preferred_symmetric_algorithms([AES].into_iter().collect())
        .preferred_hash_algorithms([HashAlgorithm::Sha512].into_iter().collect())
        .preferred_aead_algorithms([(AES, OCB)].into_iter().collect())
        .feature_seipd_v2(true)
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(sub)
                .can_encrypt(EncryptionCaps::All)
                .passphrase(None)
                .build()?,
        )
        .build()?
        .generate(&mut rand::rng())?;
    key.verify_bindings()?;
    Ok(key)
}

/// Prints every outer packet as parsed back from the bytes.
fn describe(bytes: &[u8]) -> Res<(usize, usize)> {
    let mut n = (0, 0);
    for p in PacketParser::new(bytes) {
        match p? {
            Packet::PublicKeyEncryptedSessionKey(p) => {
                n.0 += 1;
                println!("  PKESK version={:?} alg={:?} fp={:?} len_type={:?}",
                    p.version(), p.algorithm()?, p.fingerprint().ok().flatten().map(|f| f.to_string()),
                    p.packet_header().packet_length());
            }
            Packet::SymEncryptedProtectedData(p) => {
                n.1 += 1;
                match p.config() {
                    SeipdConfig::V1 => println!("  SEIPD v1"),
                    SeipdConfig::V2 { sym_alg, aead, chunk_size, .. } => println!(
                        "  SEIPD v{} cipher={sym_alg:?} aead={aead:?} chunk={chunk_size:?} body={} len_type={:?}",
                        p.version(), p.data().len(), p.packet_header().packet_length()),
                }
            }
            other => println!("  other packet: {:?}", other.packet_header()),
        }
    }
    println!("  total bytes {}", bytes.len());
    Ok(n)
}

fn decrypt(bytes: &[u8], key: &SignedSecretKey) -> Res<Vec<u8>> {
    let mut m = Message::from_bytes(bytes)?.decrypt(&Password::empty(), key)?;
    Ok(m.as_data_vec()?)
}

/// Byte offset of the first packet that is not a PKESK.
fn split_at_seipd(bytes: &[u8]) -> Res<usize> {
    let mut rest = bytes;
    loop {
        let at = bytes.len() - rest.len();
        let mut parser = PacketParser::new(rest);
        let body = parser.next_ref().ok_or("no SEIPD packet")??;
        if body.packet_header().tag() != Tag::PublicKeyEncryptedSessionKey {
            return Ok(at);
        }
        body.skip()?;
        rest = parser.into_inner();
    }
}

fn encrypt(msg: &[u8], keys: &[&SignedSecretKey]) -> Res<Vec<u8>> {
    let mut rng = rand::rng();
    let mut b = MessageBuilder::from_bytes("", msg.to_vec()).seipd_v2(&mut rng, AES, OCB, ChunkSize::C4KiB);
    for k in keys {
        b.encrypt_to_key(&mut rng, &k.to_public_key().public_subkeys[0])?;
    }
    Ok(b.to_vec(&mut rng)?)
}

fn padded(msg: &[u8], key: &SignedSecretKey, target: usize, pad_first: bool) -> Res<Vec<u8>> {
    let mut rng = rand::rng();
    let pk = key.to_public_key();
    let sk = MessageBuilder::from_bytes("", "").seipd_v2(&mut rng, AES, OCB, ChunkSize::C4KiB).session_key().clone();
    let pkesk = Pkesk::from_session_key_v6(&mut rng, &sk, &pk.public_subkeys[0], false)?;
    let lit = LiteralData::from_bytes("", msg.to_vec().into())?;
    let mut size = target.checked_sub(msg.len()).ok_or("message larger than target")?;
    for _ in 0..8 {
        let pad = Padding::new(&mut rng, PacketHeaderVersion::New, size)?;
        let mut plain = Vec::new();
        if pad_first { pad.to_writer_with_header(&mut plain)?; }
        lit.to_writer_with_header(&mut plain)?;
        if !pad_first { pad.to_writer_with_header(&mut plain)?; }
        let seipd = SymEncryptedProtectedData::encrypt_seipdv2(&mut rng, AES, OCB, ChunkSize::C4KiB, sk.as_ref(), &plain)?;
        let mut out = Vec::new();
        pkesk.to_writer_with_header(&mut out)?;
        seipd.to_writer_with_header(&mut out)?;
        if out.len() == target { return Ok(out); }
        size = (size + target).checked_sub(out.len()).ok_or("message larger than target")?;
    }
    Err("padding size did not converge".into())
}

fn layer(name: &str, f: impl FnOnce() -> Res) -> bool {
    println!("== ({name})");
    match f() {
        Ok(()) => { println!("({name}) PASS"); true }
        Err(e) => { println!("({name}) FAIL: {e} / {e:?}"); false }
    }
}

fn main() -> Res {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => {}
        ["stream", out] => {
            let key = keygen(KeyType::MlKem768X25519, "stream")?;
            let mut rng = rand::rng();
            let src = std::io::repeat(b'x').take(50 << 20);
            let mut b = MessageBuilder::from_reader("", src).seipd_v2(&mut rng, AES, OCB, ChunkSize::C64KiB);
            b.encrypt_to_key(&mut rng, &key.to_public_key().public_subkeys[0])?;
            b.to_writer(&mut rng, BufWriter::new(std::fs::File::create(out)?))?;
            std::fs::write(format!("{out}.key"), key.to_bytes()?)?;
            println!("encrypted 50 MiB, output {} bytes", std::fs::metadata(out)?.len());
            return Ok(());
        }
        ["unstream", file] => {
            let key = SignedSecretKey::from_bytes(&std::fs::read(format!("{file}.key"))?[..])?;
            let mut m = Message::from_bytes(BufReader::new(std::fs::File::open(file)?))?.decrypt(&Password::empty(), &key)?;
            let (mut n, mut buf) = (0usize, [0u8; 65536]);
            loop {
                let r = m.read(&mut buf)?;
                if r == 0 { break; }
                if buf[..r].iter().any(|b| *b != b'x') { return Err("content differs".into()); }
                n += r;
            }
            if n != 50 << 20 { return Err(format!("wrong length {n}").into()); }
            println!("decrypted {n} bytes, all correct");
            return Ok(());
        }
        ["decrypt", key, msg] => {
            let raw = std::fs::read(msg)?;
            describe(&raw)?;
            let (key, _) = SignedSecretKey::from_armor_file(key)?;
            println!("rPGP plaintext: {:?}", String::from_utf8_lossy(&decrypt(&raw, &key)?));
            return Ok(());
        }
        _ => return Err("unknown arguments".into()),
    }

    let msg = b"Subject: test\r\n\r\nhello from rPGP\r\n";
    let mut ok = true;
    ok &= layer("a", || {
        let (sk, _) = SignedSecretKey::from_armor_file("../vectors/a1-1-secret-key.asc")?;
        let (pk, _) = SignedPublicKey::from_armor_file("../vectors/a1-2-public-key.asc")?;
        sk.verify_bindings()?;
        pk.verify_bindings()?;
        for (p, s) in [(sk.fingerprint(), sk.secret_subkeys[0].fingerprint()), (pk.fingerprint(), pk.public_subkeys[0].fingerprint())] {
            println!("  primary {p}\n  subkey  {s}");
            assert_eq!(p.to_string(), "c789e17d9dbdca7b3c833a3c063feb0353f80ad911fe27868fb0645df803e947");
            assert_eq!(s.to_string(), "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d");
        }
        let (m, _) = Message::from_armor_file("../vectors/a1-3-message.asc")?;
        let mut m = m.decrypt(&Password::empty(), &sk)?;
        let data = m.as_data_vec()?;
        println!("  plaintext {:?}", String::from_utf8_lossy(&data));
        assert_eq!(data, b"Testing\n");
        let sig = m.verify(&pk.primary_key)?;
        println!("  signature verified: version {:?} type {:?}", sig.version(), sig.typ());
        Ok(())
    });

    let key = keygen(KeyType::MlKem768X25519, "pq-test")?;
    let x = keygen(KeyType::X25519, "x-test")?;
    ok &= layer("b", || {
        for k in [&key, &x] {
            println!("  primary {:?} {:?} {}; subkey {:?} {:?} {}", k.version(), k.algorithm(), k.fingerprint(),
                k.secret_subkeys[0].version(), k.secret_subkeys[0].algorithm(), k.secret_subkeys[0].fingerprint());
        }
        std::fs::write("tmp/b-secret.asc", key.to_armored_string(ArmorOptions::default())?)?;
        std::fs::write("tmp/b-public.asc", key.to_public_key().to_armored_string(ArmorOptions::default())?)?;
        let (re, _) = SignedSecretKey::from_armor_file("tmp/b-secret.asc")?;
        assert_eq!(re, key);
        Ok(())
    });

    let mut c = Vec::new();
    ok &= layer("c", || {
        c = encrypt(msg, &[&key])?;
        std::fs::write("tmp/c.pgp", &c)?;
        assert_eq!(describe(&c)?, (1, 1));
        assert_eq!(decrypt(&c, &key)?, msg);
        assert!(decrypt(&c, &x).is_err(), "unrelated key must not decrypt");
        Ok(())
    });
    ok &= layer("d", || {
        let at = split_at_seipd(&c)?;
        std::fs::write("tmp/d.pkesk", &c[..at])?;
        std::fs::write("tmp/d.seipd", &c[at..])?;
        let (p, s) = (std::fs::read("tmp/d.pkesk")?, std::fs::read("tmp/d.seipd")?);
        println!("  split at {at}: {} + {} bytes", p.len(), s.len());
        let joined = [p, s].concat();
        assert_eq!(joined, c);
        assert_eq!(decrypt(&joined, &key)?, msg);
        Ok(())
    });
    ok &= layer("e", || {
        for target in [4096, 16384] {
            for first in [false, true] {
                let out = padded(msg, &key, target, first)?;
                let got = decrypt(&out, &key);
                println!("  target {target} pad_first={first}: {} bytes, decrypt {:?}", out.len(), got.as_ref().map(|g| g == msg));
                if !first { std::fs::write(format!("tmp/e-{target}.pgp"), &out)?; }
                assert_eq!(out.len(), target);
                assert_eq!(got?, msg);
                // Is damage behind the literal packet noticed by a caller that only reads the message?
                for (what, bad) in [
                    ("last byte flipped", { let mut b = out.clone(); *b.last_mut().unwrap() ^= 1; b }),
                    ("byte in 2nd half flipped", { let mut b = out.clone(); b[target * 3 / 4] ^= 1; b }),
                ] {
                    println!("    {what}: {}", match decrypt(&bad, &key) {
                        Ok(_) => "NOT DETECTED, message returned".into(), Err(e) => format!("rejected: {e}") });
                }
            }
        }
        Ok(())
    });
    ok &= layer("g", || {
        let out = encrypt(msg, &[&key, &x])?;
        assert_eq!(describe(&out)?, (2, 1));
        assert_eq!(decrypt(&out, &key)?, msg);
        assert_eq!(decrypt(&out, &x)?, msg);
        Ok(())
    });
    std::io::stdout().flush()?;
    if ok { Ok(()) } else { Err("at least one layer failed".into()) }
}
