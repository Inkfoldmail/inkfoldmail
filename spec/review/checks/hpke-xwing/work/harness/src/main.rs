include!("../../common.rs");

use hpke_rs::{hpke_types::*, Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::{error::Error, HpkeCrypto, TryCryptoRng, TryRng};
use hpke_rs_libcrux::HpkeLibcrux;
use std::{cell::RefCell, rc::Rc};

const X: KemAlgorithm = KemAlgorithm::XWingDraft06;
type P = HpkeLibcrux;

/// Replays fixed bytes, logs each request, and errors when they run out.
struct Replay { bytes: Vec<u8>, log: Rc<RefCell<Vec<usize>>> }
impl TryRng for Replay {
    type Error = Error;
    fn try_next_u32(&mut self) -> Result<u32, Error> { let mut b = [0; 4]; self.try_fill_bytes(&mut b)?; Ok(u32::from_le_bytes(b)) }
    fn try_next_u64(&mut self) -> Result<u64, Error> { let mut b = [0; 8]; self.try_fill_bytes(&mut b)?; Ok(u64::from_le_bytes(b)) }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Error> {
        self.log.borrow_mut().push(d.len());
        if self.bytes.len() < d.len() { return Err(Error::InsufficientRandomness); }
        let rest = self.bytes.split_off(d.len());
        d.copy_from_slice(&self.bytes);
        self.bytes = rest;
        Ok(())
    }
}
impl TryCryptoRng for Replay {}

fn suite(kem: KemAlgorithm) -> Hpke<P> {
    Hpke::new(Mode::Base, kem, KdfAlgorithm::HkdfSha256, AeadAlgorithm::ChaCha20Poly1305)
}
fn s<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> { r.map_err(|e| format!("{e:?}")) }

fn main() {
    println!("feature draft-ietf-hpke-pq: {}", cfg!(feature = "pq"));
    println!("feature draft-connolly-cfrg-hpke-mlkem: {}", cfg!(feature = "connolly"));
    let v = lines("hpke-pq-05-A5.txt");
    let one = |n: &str| all(&v, n).first().unwrap_or_else(|| panic!("{n} missing")).clone();
    for (n, w) in [("mode", "0"), ("kem_id", "25722"), ("kdf_id", "1"), ("aead_id", "3")] { assert_eq!(one(n), w); }
    assert_eq!((X as u16, KdfAlgorithm::HkdfSha256 as u16, AeadAlgorithm::ChaCha20Poly1305 as u16), (25722, 1, 3));
    let b = |n: &str| hex(&one(n));
    let (pk, sk, enc, ss) = (b("pkRm"), b("skRm"), b("enc"), b("shared_secret"));
    let (key, nonce, exp) = (b("key"), b("base_nonce"), b("exporter_secret"));
    let (ikm_e, ikm_r) = (b("ikmE"), b("ikmR"));
    for (n, x, l) in [("pkRm", &pk, 1216), ("skRm", &sk, 32), ("enc", &enc, 1120), ("shared_secret", &ss, 32),
        ("key", &key, 32), ("base_nonce", &nonce, 12), ("exporter_secret", &exp, 32), ("ikmE", &ikm_e, 64), ("ikmR", &ikm_r, 32)] { want_len(n, x, l); }
    let [seqs, pts, aads, nonces, cts] = ["sequence number", "pt", "aad", "nonce", "ct"].map(|n| all(&v, n));
    let [ectx, elen, eval] = ["exporter_context", "L", "exported_value"].map(|n| all(&v, n));
    assert!([&seqs, &pts, &aads, &nonces, &cts].iter().all(|x| x.len() == 10), "expected 10 encryptions");
    assert!([&ectx, &elen, &eval].iter().all(|x| x.len() == 5), "expected 5 exports");
    for (i, q) in seqs.iter().enumerate() { assert_eq!(q, &i.to_string()); }

    let info1 = b("info");
    let info2 = hex(std::str::from_utf8(&info1).unwrap());
    let mut total = Tally::default();
    let mut layer = |name: &str, f: &mut dyn FnMut(&mut Tally)| {
        println!("\n== {name}");
        let mut t = Tally::default();
        f(&mut t);
        println!("-- {name}: {} pass, {} fail", t.pass, t.fail);
        total.pass += t.pass; total.fail += t.fail;
    };

    println!("\n== info/pt reading (observation, not counted)");
    println!("info decoded once  = {:?} ({} bytes)", String::from_utf8_lossy(&info1), info1.len());
    println!("info decoded twice = {:?} ({} bytes)", String::from_utf8_lossy(&info2), info2.len());
    for (n, i) in [("once", &info1), ("twice", &info2)] {
        let k = s(suite(X).key_schedule(&ss, i, &[], &[])).map(|c| c.key() == key && c.nonce() == nonce && c.exporter_secret() == exp);
        println!("key schedule with info decoded {n}: matches vector = {k:?}");
        if let Ok(c) = suite(X).key_schedule(&ss, i, &[], &[]) {
            let h = |b: &[u8]| b[..8].iter().map(|x| format!("{x:02x}")).collect::<String>();
            println!("  derived key starts {}, vector key starts {}", h(c.key()), h(&key));
        }
    }
    let good_info = if suite(X).key_schedule(&ss, &info2, &[], &[]).map(|c| c.key() == key).unwrap_or(false) { &info2 } else { &info1 };
    let pt1 = hex(&pts[0]);
    println!("pt decoded once = {:?} ({} bytes); ct is {} bytes, minus the 16-byte tag = {}",
        String::from_utf8_lossy(&pt1), pt1.len(), hex(&cts[0]).len(), hex(&cts[0]).len() - 16);

    layer("a1 KEM decapsulation", &mut |t| t.eq("shared_secret", s(P::kem_decaps(X, &enc, &sk)), &ss));
    layer("a2 key schedule from the vector's shared_secret", &mut |t| {
        let c = s(suite(X).key_schedule(&ss, good_info, &[], &[]));
        t.eq("key", c.as_ref().map(|c| c.key().to_vec()).map_err(Clone::clone), &key);
        t.eq("base_nonce", c.as_ref().map(|c| c.nonce().to_vec()).map_err(Clone::clone), &nonce);
        t.eq("exporter_secret", c.as_ref().map(|c| c.exporter_secret().to_vec()).map_err(Clone::clone), &exp);
    });
    let mut rx = s(suite(X).setup_receiver(&enc, &HpkePrivateKey::new(sk.clone()), good_info, None, None, None));
    layer("a3 receiver: setup from skRm+enc+info, open every ct", &mut |t| {
        t.eq("receiver context key", rx.as_ref().map(|c| c.key().to_vec()).map_err(Clone::clone), &key);
        for i in 0..10 {
            let r = rx.as_mut().map_err(|e| e.clone()).and_then(|c| s(c.open(&hex(&aads[i]), &hex(&cts[i]))));
            t.eq(&format!("open seq {i}"), r, &hex(&pts[i]));
        }
    });
    layer("a4 receiver: exports", &mut |t| for i in 0..5 {
        let r = rx.as_ref().map_err(|e| e.clone()).and_then(|c| s(c.export(&hex(&ectx[i]), elen[i].parse().unwrap())));
        t.eq(&format!("export {i}"), r, &hex(&eval[i]));
    });
    layer("a5 negative control: a changed ct, aad and enc must not open", &mut |t| {
        let k = HpkePrivateKey::new(sk.clone());
        let flip = |x: &[u8]| { let mut y = x.to_vec(); y[0] ^= 1; y };
        let (a, c) = (hex(&aads[0]), hex(&cts[0]));
        for (n, e2, a2, c2) in [("ct", enc.clone(), a.clone(), flip(&c)), ("aad", enc.clone(), flip(&a), c.clone()), ("enc", flip(&enc), a.clone(), c.clone())] {
            let r = suite(X).open(&e2, &k, good_info, &a2, &c2, None, None, None);
            println!("changed {n}: {}", if r.is_err() { "rejected" } else { "ACCEPTED" });
            if r.is_err() { t.pass += 1 } else { t.fail += 1 }
        }
    });

    println!("\n== b observation: provider secret_to_public(0x647a, skRm) = {:?}", P::secret_to_public(X, &sk).map(|x| x.len()));
    layer("b public key from private key (kem_key_gen_derand)", &mut |t| {
        let r = s(P::kem_key_gen_derand(X, &sk));
        t.eq("pkRm", r.clone().map(|x| x.0), &pk);
        t.eq("skRm returned unchanged", r.map(|x| x.1), &sk);
    });
    layer("c DeriveKeyPair(ikmR)", &mut |t| {
        let r = s(suite(X).derive_key_pair(&ikm_r)).map(|k| k.into_keys());
        t.eq("skRm", r.as_ref().map(|k| k.0.as_slice().to_vec()).map_err(Clone::clone), &sk);
        t.eq("pkRm", r.as_ref().map(|k| k.1.as_slice().to_vec()).map_err(Clone::clone), &pk);
    });
    layer("d sender with ikmE", &mut |t| {
        let r = s(P::kem_encaps_derand(X, &pk, &ikm_e));
        t.eq("direct encapsulation: shared_secret", r.clone().map(|x| x.0), &ss);
        t.eq("direct encapsulation: enc", r.map(|x| x.1), &enc);
        let log = Rc::new(RefCell::new(vec![]));
        let mut h = Hpke::<HpkeLibcrux<Replay>>::new_with_rng(Mode::Base, X, KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305, Replay { bytes: ikm_e.clone(), log: log.clone() });
        let mut r = s(h.setup_sender(&HpkePublicKey::new(pk.clone()), good_info, None, None, None));
        t.eq("setup_sender: enc", r.as_ref().map(|x| x.0.clone()).map_err(Clone::clone), &enc);
        for i in 0..10 {
            let c = r.as_mut().map_err(|e| e.clone()).and_then(|x| s(x.1.seal(&hex(&aads[i]), &hex(&pts[i]))));
            t.eq(&format!("seal seq {i}"), c, &hex(&cts[i]));
        }
        println!("random bytes the library asked for: {:?}", log.borrow());
    });
    let c = lines("xwing-11-appendix-C.txt");
    layer("e X-Wing Appendix C on the provider's KEM", &mut |t| {
        let f = ["seed", "sk", "pk", "eseed", "ct", "ss"].map(|n| all(&c, n).iter().map(|x| hex(x)).collect::<Vec<_>>());
        assert!(f.iter().all(|x| x.len() == 3), "expected 3 vectors");
        for i in 0..3 {
            for (k, l) in [32, 32, 1216, 64, 1120, 32].into_iter().enumerate() { want_len("Appendix C field", &f[k][i], l); }
            let g = s(P::kem_key_gen_derand(X, &f[0][i]));
            t.eq(&format!("{i} keygen(seed): pk"), g.clone().map(|x| x.0), &f[2][i]);
            t.eq(&format!("{i} keygen(seed): sk"), g.map(|x| x.1), &f[1][i]);
            t.eq(&format!("{i} decaps(ct, sk): ss"), s(P::kem_decaps(X, &f[4][i], &f[1][i])), &f[5][i]);
            let e = s(P::kem_encaps_derand(X, &f[2][i], &f[3][i]));
            t.eq(&format!("{i} encaps(pk, eseed): ct"), e.clone().map(|x| x.1), &f[4][i]);
            t.eq(&format!("{i} encaps(pk, eseed): ss"), e.map(|x| x.0), &f[5][i]);
        }
    });
    layer("f round trips with fresh throwaway keys", &mut |t| for (n, kem) in [("suite 1, DHKEM(X25519)", KemAlgorithm::DhKem25519), ("X-Wing 0x647a", X)] {
        let mut h = suite(kem);
        let r = (|| {
            let (sk, pk) = s(h.generate_key_pair())?.into_keys();
            let (e, ct) = s(h.seal(&pk, b"info", b"aad", b"throwaway plaintext", None, None, None))?;
            println!("{n}: enc {} bytes, ct {} bytes", e.len(), ct.len());
            s(h.open(&e, &sk, b"info", b"aad", &ct, None, None, None))
        })();
        t.eq(&format!("{n} seal then open"), r, b"throwaway plaintext");
    });

    // Not covered by any published vector: X25519 part of the ciphertext set to zero.
    let mut zero = enc.clone();
    zero[1088..].fill(0);
    println!("\n== extra observation (not counted): decapsulation with an all-zero X25519 share: {}",
        match P::kem_decaps(X, &zero, &sk) { Ok(_) => "accepted, returns a secret".into(), Err(e) => format!("rejected, {e:?}") });
    println!("\nTOTAL {} pass, {} fail", total.pass, total.fail);
    if total.fail > 0 { std::process::exit(1) }
}
