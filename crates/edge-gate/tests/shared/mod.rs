//! What the tests in `src` and those of the started program share: signed configurations and a client's first bytes.
#![cfg(test)]

/// The public half of the disposable key in `data/config/sign.py`.
pub const OWNER_KEY: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

/// The version of every file.
pub const VERSION: u64 = 7;

/// Whether this build accepts the id of a test install, and no other, or the other way round (SCR-074, rule 5).
pub const TEST_BUILD: bool = inkfold_config::TEST_MARKER.is_some();

/// The id of a test install, or another one.
pub fn install_id(test: bool) -> [u8; 16] {
    if test {
        1_u128.to_be_bytes()
    } else {
        std::array::from_fn(|at| u8::try_from(at).unwrap())
    }
}

/// `data/config/<name>.toml` for [`install_id`], with its signature in front.
pub fn config(name: &str, test: bool) -> Vec<u8> {
    let toml = match name {
        "public" => include_str!("../data/config/public.toml"),
        "public-web" => include_str!("../data/config/public-web.toml"),
        "tailnet" => include_str!("../data/config/tailnet.toml"),
        "tailnet-web" => include_str!("../data/config/tailnet-web.toml"),
        "web-is-api" => include_str!("../data/config/web-is-api.toml"),
        "web-is-host" => include_str!("../data/config/web-is-host.toml"),
        "web-is-mail-api" => include_str!("../data/config/web-is-mail-api.toml"),
        "web-without-edge" => include_str!("../data/config/web-without-edge.toml"),
        _ => panic!("no such file: {name}"),
    };
    let id = format!("{:032x}", u128::from_be_bytes(install_id(test)));
    let kind = if test { "test" } else { "other" };
    let signature = include_str!("../data/config/signatures")
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} {kind} ")))
        .unwrap();
    let signature: Vec<u8> = (0..signature.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&signature[at..at + 2], 16).unwrap())
        .collect();
    [&signature, toml.replace("INSTALL", &id).as_bytes()].concat()
}

/// The mark of another file of `version`.
pub fn mark(version: u64) -> Vec<u8> {
    [&version.to_be_bytes()[..], &[0; 32]].concat()
}

/// The recorded `ClientHello` of curl with another name of the same length in it.
pub fn hello_for(name: &str) -> Vec<u8> {
    let mut hello = include_bytes!("../data/curl").to_vec();
    let recorded = b"mail-api.example.org";
    assert_eq!(name.len(), recorded.len());
    let at = hello
        .windows(recorded.len())
        .position(|part| part == recorded)
        .unwrap();
    hello[at..at + name.len()].copy_from_slice(name.as_bytes());
    hello
}
