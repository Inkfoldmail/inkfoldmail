//! Throwaway fact check of opaque-ke 4.0.1 against RFC 9807. Public interface only.
use hkdf::Hkdf;
use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::generic_array::GenericArray;
use opaque_ke::key_exchange::group::Group;
use opaque_ke::key_exchange::tripledh::DiffieHellman;
use opaque_ke::keypair::{KeyPair, PublicKey};
use opaque_ke::*;
use rand::{rngs::OsRng, CryptoRng, RngCore};
use sha2::Sha512;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

macro_rules! suite {
    ($n:ident, $g:ty, $k:ty) => {
        #[derive(Clone)]
        struct $n;
        impl CipherSuite for $n {
            type OprfCs = Ristretto255;
            type KeyExchange = TripleDh<$g, Sha512>;
            type Ksf = $k;
        }
    };
}
suite!(VecRistretto, Ristretto255, ksf::Identity); // what the RFC vectors use
suite!(VecCurve, Curve25519, ksf::Identity);
suite!(Design, Ristretto255, Argon2<'static>); // what the design names

static FAILS: AtomicU32 = AtomicU32::new(0);
fn check(name: &str, ok: bool) {
    if !ok { FAILS.fetch_add(1, Ordering::Relaxed); }
    println!("  {} {name}", if ok { "PASS" } else { "FAIL" });
}
fn eq(name: &str, got: &[u8], want: &[u8]) {
    let diff = got.iter().zip(want).position(|(a, b)| a != b);
    let ok = got == want;
    check(&format!("{name} ({} bytes)", got.len()), ok);
    if !ok { println!("       first diff at {diff:?}, lengths {}/{}\n       got  {}\n       want {}", got.len(), want.len(), hex::encode(got), hex::encode(want)); }
}

/// RNG that returns scripted values, one per draw, and fails on any draw of another length.
struct Script(VecDeque<Vec<u8>>, Vec<usize>);
impl Script {
    fn new(v: &[&[u8]]) -> Self { Script(v.iter().map(|x| x.to_vec()).collect(), vec![]) }
    fn done(self, what: &str) { check(&format!("{what}: every scripted draw used, draw lengths {:?}", self.1), self.0.is_empty()); }
}
impl CryptoRng for Script {}
impl RngCore for Script {
    fn next_u32(&mut self) -> u32 { unreachable!() }
    fn next_u64(&mut self) -> u64 { unreachable!() }
    fn fill_bytes(&mut self, b: &mut [u8]) {
        self.1.push(b.len());
        let v = self.0.pop_front().unwrap_or_else(|| panic!("extra draw of {}", b.len()));
        b.copy_from_slice(&v);
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand::Error> { self.fill_bytes(b); Ok(()) }
}

type Vector = HashMap<String, Vec<u8>>;
fn vector(rfc: &str, section: &str) -> Vector {
    // Body headings start at column 0; the table of contents is indented.
    let start = rfc.find(&format!("\n{section}.  ")).expect("section") + 1;
    let mut raw: Vec<(String, String)> = vec![];
    for l in rfc[start..].lines().skip(1) {
        if l.starts_with("C.") && !l.starts_with(section) || l.starts_with("Appendix") || l.starts_with("Acknowl") { break; }
        let t = l.trim();
        if let Some((k, v)) = t.split_once(": ") { raw.push((k.into(), v.into())); }
        else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit()) { raw.last_mut().unwrap().1.push_str(t); }
    }
    raw.into_iter().filter_map(|(k, v)| Some((k, hex::decode(v).ok()?))).collect()
}
fn wide(blind: &[u8]) -> Vec<u8> { [blind, &[0; 32]].concat() } // Scalar::random reduces 64 bytes
fn ids(v: &Vector) -> Identifiers<'_> {
    Identifiers { client: v.get("client_identity").map(|x| &x[..]), server: v.get("server_identity").map(|x| &x[..]) }
}

macro_rules! real_vector {
    ($cs:ty, $rfc:expr, $sec:expr) => {{
        println!("\n[a] real vector {}", $sec);
        let v = vector($rfc, $sec);
        let g = |k: &str| &v[k][..];
        let setup = ServerSetup::<$cs>::deserialize(&[g("oprf_seed"), g("server_private_key"), g("server_public_key")].concat()).unwrap();
        eq("server public key derived from private", &setup.keypair().public().serialize(), g("server_public_key"));
        let mut r = Script::new(&[&wide(g("blind_registration")), g("envelope_nonce")]);
        let c = ClientRegistration::<$cs>::start(&mut r, g("password")).unwrap();
        eq("registration_request", &c.message.serialize(), g("registration_request"));
        let s = ServerRegistration::<$cs>::start(&setup, c.message, g("credential_identifier")).unwrap();
        eq("registration_response", &s.message.serialize(), g("registration_response"));
        let f = c.state.finish(&mut r, g("password"), s.message, ClientRegistrationFinishParameters::new(ids(&v), None)).unwrap();
        r.done("registration");
        eq("registration_upload (the record)", &f.message.serialize(), g("registration_upload"));
        eq("export_key at registration", &f.export_key, g("export_key"));
        let file = ServerRegistration::finish(f.message);

        let mut r = Script::new(&[&wide(g("blind_login")), g("client_keyshare_seed"), g("client_nonce")]);
        let c = ClientLogin::<$cs>::start(&mut r, g("password")).unwrap();
        r.done("client login");
        eq("KE1", &c.message.serialize(), g("KE1"));
        // First draw is the dummy record's masking key, made even when a record exists.
        let mut r = Script::new(&[&[0xAA; 64], g("masking_nonce"), g("server_keyshare_seed"), g("server_nonce")]);
        let p = ServerLoginParameters { context: Some(g("Context")), identifiers: ids(&v) };
        let s = ServerLogin::start(&mut r, &setup, Some(file), c.message, g("credential_identifier"), p.clone()).unwrap();
        r.done("server login");
        eq("KE2", &s.message.serialize(), g("KE2"));
        let f = c.state.finish(&mut OsRng, g("password"), s.message, ClientLoginFinishParameters::new(Some(g("Context")), ids(&v), None)).unwrap();
        eq("KE3", &f.message.serialize(), g("KE3"));
        eq("export_key at login", &f.export_key, g("export_key"));
        eq("session_key, client", &f.session_key, g("session_key"));
        eq("session_key, server", &s.state.finish(f.message, p).unwrap().session_key, g("session_key"));
    }};
}
macro_rules! fake_vector {
    ($cs:ty, $rfc:expr, $sec:expr) => {{
        println!("\n[b] fake vector {}", $sec);
        let v = vector($rfc, $sec);
        let g = |k: &str| &v[k][..];
        // Third part of the blob is the dummy record's client public key.
        let setup = ServerSetup::<$cs>::deserialize(&[g("oprf_seed"), g("server_private_key"), g("client_public_key")].concat()).unwrap();
        let mut r = Script::new(&[g("masking_key"), g("masking_nonce"), g("server_keyshare_seed"), g("server_nonce")]);
        let s = ServerLogin::<$cs>::start(&mut r, &setup, None, CredentialRequest::deserialize(g("KE1")).unwrap(), g("credential_identifier"),
            ServerLoginParameters { context: Some(g("Context")), identifiers: ids(&v) }).unwrap();
        r.done("server login, no record");
        eq("KE2", &s.message.serialize(), g("KE2"));
    }};
}

const CTX: &[u8] = b"inkfoldmail/opaque/v1";
fn argon(m: u32, t: u32, p: u32) -> Argon2<'static> { Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(m, t, p, None).unwrap()) }

fn register(setup: &ServerSetup<Design>, pw: &[u8], id: &[u8], k: &Argon2<'static>) -> (Vec<u8>, Vec<u8>) {
    let c = ClientRegistration::<Design>::start(&mut OsRng, pw).unwrap();
    let s = ServerRegistration::<Design>::start(setup, c.message, id).unwrap();
    let f = c.state.finish(&mut OsRng, pw, s.message, ClientRegistrationFinishParameters::new(Identifiers::default(), Some(k))).unwrap();
    (ServerRegistration::finish(f.message).serialize().to_vec(), f.export_key.to_vec())
}
/// Full login. Ok(export key), or the side that failed and its error.
fn login(setup: &ServerSetup<Design>, file: Option<&[u8]>, pw: &[u8], id: &[u8], k: Option<&Argon2<'static>>, client_ctx: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let file = file.map(|f| ServerRegistration::<Design>::deserialize(f).unwrap());
    let c = ClientLogin::<Design>::start(&mut OsRng, pw).unwrap();
    let p = ServerLoginParameters { context: Some(CTX), identifiers: Identifiers::default() };
    let s = ServerLogin::start(&mut OsRng, setup, file, c.message, id, p.clone()).unwrap();
    let f = c.state.finish(&mut OsRng, pw, s.message, ClientLoginFinishParameters::new(client_ctx, Identifiers::default(), k)).map_err(|e| format!("client finish: {e:?}"))?;
    let k = s.state.finish(f.message, p).map_err(|e| format!("server finish: {e:?}"))?;
    assert_eq!(k.session_key, f.session_key);
    Ok(f.export_key.to_vec())
}

// Stand-ins for keys held elsewhere: opaque-ke gets only these types, never the bytes.
#[derive(Clone)]
struct RemoteSeed(Vec<u8>);
#[derive(Clone)]
struct RemoteKey(<Ristretto255 as Group>::Sk);

fn main() {
    let rfc = std::fs::read_to_string(std::env::args().nth(1).expect("path to rfc9807.txt")).unwrap();
    real_vector!(VecRistretto, &rfc, "C.1.1");
    real_vector!(VecRistretto, &rfc, "C.1.2");
    real_vector!(VecCurve, &rfc, "C.1.3");
    real_vector!(VecCurve, &rfc, "C.1.4");
    fake_vector!(VecRistretto, &rfc, "C.2.1");
    fake_vector!(VecCurve, &rfc, "C.2.2");

    let k = argon(65536, 3, 1);
    let setup = ServerSetup::<Design>::new(&mut OsRng);
    let (pw, id): (&[u8], &[u8]) = (b"throwaway-1", b"user-1");

    println!("\n[c] Argon2id 64 MiB, 3 passes, 1 lane");
    println!("  configured: {:?}; library default: {:?}", k.params(), Argon2::default().params());
    let (mut file, mut export) = (vec![], vec![]);
    for i in 1..=3 {
        let t = Instant::now();
        (file, export) = register(&setup, pw, id, &k);
        let reg = t.elapsed();
        let t = Instant::now();
        let r = login(&setup, Some(&file), pw, id, Some(&k), Some(CTX));
        println!("  run {i}: registration {:.1} ms, login {:.1} ms", reg.as_secs_f64() * 1e3, t.elapsed().as_secs_f64() * 1e3);
        check("login ok, export key equals registration's", r.as_ref() == Ok(&export));
    }
    for (n, other) in [("ksf: None (library default)", None), ("m=32 MiB", Some(argon(32768, 3, 1))), ("t=2", Some(argon(65536, 2, 1))), ("p=2", Some(argon(65536, 3, 2)))] {
        let r = login(&setup, Some(&file), pw, id, other.as_ref(), Some(CTX));
        check(&format!("login with {n} fails: {:?}", r.as_ref().err()), r.is_err());
    }

    // Trap check: nothing fails when both sides omit the parameters.
    let c = ClientRegistration::<Design>::start(&mut OsRng, pw).unwrap();
    let r = ServerRegistration::<Design>::start(&setup, c.message, b"user-2").unwrap();
    let f = c.state.finish(&mut OsRng, pw, r.message, ClientRegistrationFinishParameters::default()).unwrap();
    let weak = ServerRegistration::finish(f.message).serialize();
    check("ksf None at registration AND login: login succeeds, silently on the default", login(&setup, Some(&weak), pw, b"user-2", None, Some(CTX)).is_ok());
    check("that record is the 19 MiB, 2 passes one", login(&setup, Some(&weak), pw, b"user-2", Some(&argon(19456, 2, 1)), Some(CTX)).is_ok());

    println!("\n[b] unknown user, design suite");
    let ke1 = ClientLogin::<Design>::start(&mut OsRng, pw).unwrap().message;
    let ke2 = |f: Option<&[u8]>, id: &[u8]| {
        let f = f.map(|f| ServerRegistration::<Design>::deserialize(f).unwrap());
        ServerLogin::start(&mut OsRng, &setup, f, ke1.clone(), id, ServerLoginParameters { context: Some(CTX), ..Default::default() }).unwrap().message.serialize().to_vec()
    };
    let (r1, r2, f1, f2) = (ke2(Some(&file), id), ke2(Some(&file), id), ke2(None, b"nobody"), ke2(None, b"nobody"));
    check(&format!("KE2 length real {} == fake {}", r1.len(), f1.len()), r1.len() == f1.len());
    // Which 32-byte blocks repeat when the same KE1 is sent twice.
    let same = |a: &[u8], b: &[u8]| a.chunks(32).zip(b.chunks(32)).map(|(x, y)| x == y).collect::<Vec<_>>();
    println!("  32-byte blocks repeated on replaying one KE1: real {:?}\n{:49}fake {:?}", same(&r1, &r2), "", same(&f1, &f2));
    check("replay pattern is the same for real and fake", same(&r1, &r2) == same(&f1, &f2));
    check("unknown user's OPRF element is the one a later registration under that id gets", ke2(Some(&file), b"nobody")[..32] == f1[..32]);
    let wrong = login(&setup, Some(&file), b"wrong", id, Some(&k), Some(CTX));
    let unknown = login(&setup, None, pw, b"nobody", Some(&k), Some(CTX));
    check(&format!("wrong password {:?} == unknown user {:?}", wrong, unknown), wrong.is_err() && wrong == unknown);

    println!("\n[d] context");
    check("both sides inkfoldmail/opaque/v1: login ok", login(&setup, Some(&file), pw, id, Some(&k), Some(CTX)).is_ok());
    for c in [Some(&b"inkfoldmail/opaque/v2"[..]), None] {
        let r = login(&setup, Some(&file), pw, id, Some(&k), c);
        check(&format!("client context {:?} fails: {:?}", c.map(String::from_utf8_lossy), r.as_ref().err()), r.is_err());
    }

    println!("\n[e] ServerSetup");
    let blob = setup.serialize();
    check(&format!("serialised size {} = OPRF seed 64 + private key 32 + dummy public key 32", blob.len()), blob.len() == 128);
    check("private key at bytes 64..96", blob[64..96] == setup.keypair().private().serialize()[..]);
    check("round trip", ServerSetup::<Design>::deserialize(&blob).unwrap().serialize() == blob);
    {
        // Same inputs as C.1.1, but seed and key live in caller-owned types.
        let v = vector(&rfc, "C.1.1");
        let g = |k: &str| &v[k][..];
        let sk = Ristretto255::deserialize_take_sk(&mut g("server_private_key")).unwrap();
        let pk = PublicKey::<Ristretto255>::deserialize(g("server_public_key")).unwrap();
        let remote = ServerSetup::<VecRistretto, RemoteKey, RemoteSeed>::new_with_key_pair_and_seed(&mut OsRng, KeyPair::new(RemoteKey(sk), pk), RemoteSeed(g("oprf_seed").to_vec()));
        let info = remote.key_material_info(g("credential_identifier"));
        let mut km = GenericArray::default();
        Hkdf::<Sha512>::from_prk(&info.ikm.0).unwrap().expand_multi_info(&info.info, &mut km).unwrap();
        let req = RegistrationRequest::deserialize(g("registration_request")).unwrap();
        let resp = ServerRegistration::<VecRistretto>::start_with_key_material(&remote, km, req).unwrap();
        eq("separate seed: registration_response of C.1.1", &resp.message.serialize(), g("registration_response"));
        let mut r = Script::new(&[&[0xAA; 64], g("masking_nonce"), g("server_keyshare_seed"), g("server_nonce")]);
        let file = ServerRegistration::<VecRistretto>::deserialize(g("registration_upload")).unwrap();
        let b = ServerLogin::builder_with_key_material(&mut r, &remote, km, Some(file), CredentialRequest::deserialize(g("KE1")).unwrap(),
            ServerLoginParameters { context: Some(g("Context")), ..Default::default() }).unwrap();
        let dh = DiffieHellman::<Ristretto255>::diffie_hellman(&b.private_key().0, b.data().to_group_type());
        eq("separate seed and private key: KE2 of C.1.1", &b.build(dh).unwrap().message.serialize(), g("KE2"));
    }

    println!("\n[f] password change");
    let new: &[u8] = b"throwaway-2";
    let (file2, export2) = register(&setup, new, id, &k);
    check("new password: export key differs from the old one", export2 != export);
    check("new password logs in and yields the new export key", login(&setup, Some(&file2), new, id, Some(&k), Some(CTX)) == Ok(export2));
    let r = login(&setup, Some(&file2), pw, id, Some(&k), Some(CTX));
    check(&format!("old password against the new record fails: {:?}", r.as_ref().err()), r.is_err());
    let (_, again) = register(&setup, pw, id, &k);
    check("same password registered again: export key also differs", again != export);
    check("old password still works against the OLD record if the server keeps it", login(&setup, Some(&file), pw, id, Some(&k), Some(CTX)) == Ok(export));

    let n = FAILS.load(Ordering::Relaxed);
    println!("\nfailed checks: {n}");
    std::process::exit((n > 0) as i32);
}
