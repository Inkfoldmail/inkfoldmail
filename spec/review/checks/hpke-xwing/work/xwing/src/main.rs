include!("../../common.rs");
use x_wing::{Ciphertext, Decapsulate, DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport, TryDecapsulate};

fn main() {
    let c = lines("xwing-11-appendix-C.txt");
    let f = ["seed", "sk", "pk", "eseed", "ct", "ss"].map(|n| all(&c, n).iter().map(|x| hex(x)).collect::<Vec<_>>());
    assert!(f.iter().all(|x| x.len() == 3), "expected 3 vectors");
    let mut t = Tally::default();
    println!("== g RustCrypto x-wing, Appendix C");
    for i in 0..3 {
        for (k, l) in [32, 32, 1216, 64, 1120, 32].into_iter().enumerate() { want_len("Appendix C field", &f[k][i], l); }
        let arr = |b: &[u8]| -> [u8; 32] { b.try_into().unwrap() };
        let from_seed = DecapsulationKey::from(arr(&f[0][i]));
        t.eq(&format!("{i} keygen(seed): pk"), Ok(from_seed.encapsulation_key().to_bytes().to_vec()), &f[2][i]);
        t.eq(&format!("{i} keygen(seed): sk"), Ok(from_seed.as_bytes().to_vec()), &f[1][i]);
        let ct = Ciphertext::try_from(&f[4][i][..]).unwrap();
        let sk = DecapsulationKey::from(arr(&f[1][i]));
        t.eq(&format!("{i} decaps(ct, sk): ss"), Ok(sk.decapsulate(&ct).to_vec()), &f[5][i]);
        let r: [u8; 64] = f[3][i][..].try_into().unwrap();
        match EncapsulationKey::try_from(&f[2][i][..]) {
            Ok(pk) => {
                let (ct, ss) = pk.encapsulate_deterministic(&r.into());
                t.eq(&format!("{i} encaps(pk, eseed): ct"), Ok(ct.to_vec()), &f[4][i]);
                t.eq(&format!("{i} encaps(pk, eseed): ss"), Ok(ss.to_vec()), &f[5][i]);
            }
            Err(e) => t.eq(&format!("{i} pk decode"), Err(format!("{e:?}")), &[]),
        }
    }
    let mut z = Ciphertext::try_from(&f[4][0][..]).unwrap();
    z[1088..].fill(0);
    let sk: [u8; 32] = f[1][0][..].try_into().unwrap();
    let _ = DecapsulationKey::from(sk).decapsulate(&z);
    println!("\n== extra observation (not counted): all-zero X25519 share: DecapsulationKey accepts (it cannot fail); DecapsulationKeyRejectNonContrib {}",
        if DecapsulationKeyRejectNonContrib::from(sk).try_decapsulate(&z).is_ok() { "accepts" } else { "rejects" });
    println!("TOTAL {} pass, {} fail", t.pass, t.fail);
    if t.fail > 0 { std::process::exit(1) }
}
