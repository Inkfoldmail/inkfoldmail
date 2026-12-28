// Shared by both test programs through `include!`.
pub fn hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len() % 2 == 0, "odd hex length in the vector file");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// `name: value` lines in file order (names repeat, so no map).
pub fn lines(file: &str) -> Vec<(String, String)> {
    let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).expect("vector file").lines()
        .filter_map(|l| l.split_once(": ").map(|(a, b)| (a.trim().to_string(), b.trim().to_string())))
        .collect()
}

pub fn all(v: &[(String, String)], name: &str) -> Vec<String> {
    v.iter().filter(|(n, _)| n == name).map(|(_, x)| x.clone()).collect()
}

pub fn want_len(what: &str, b: &[u8], n: usize) {
    assert_eq!(b.len(), n, "VECTOR FILE PROBLEM: {what} has the wrong length");
}

#[derive(Default)]
pub struct Tally { pub pass: usize, pub fail: usize }

impl Tally {
    pub fn eq(&mut self, what: &str, got: Result<Vec<u8>, String>, want: &[u8]) {
        let h = |b: &[u8]| b.iter().take(8).map(|x| format!("{x:02x}")).collect::<String>();
        match got {
            Ok(g) if g == want => { self.pass += 1; println!("PASS {what} ({} bytes, {}..)", g.len(), h(&g)); }
            Ok(g) => {
                self.fail += 1;
                let at = g.iter().zip(want).position(|(a, b)| a != b).unwrap_or(g.len().min(want.len()));
                println!("FAIL {what}: lengths got {} want {}; first difference at byte {at}: got {} want {}",
                    g.len(), want.len(), h(&g[at..]), h(&want[at..]));
            }
            Err(e) => { self.fail += 1; println!("FAIL {what}: error {e}"); }
        }
    }
}
