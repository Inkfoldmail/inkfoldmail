//! The table of endpoints (SCR-060, decision 1).

use super::fakes::{BLOB, Call, World};
use super::transfers::DOWNLOAD;
use super::*;
use crate::fakes::MINE;

/// The method, the target, and the route.
const TABLE: [(&str, &str, &str); 8] = [
    ("GET", "/.well-known/jmap", "Session"),
    ("POST", "/jmap", "Api"),
    (
        "POST",
        "/jmap/upload/a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1",
        "Upload",
    ),
    ("GET", DOWNLOAD, "Download"),
    ("GET", "/jmap/ws", "WebSocket"),
    ("POST", "/auth/logout", "Logout"),
    ("POST", "/auth/password/start", "PasswordStart"),
    ("POST", "/auth/password/finish", "PasswordFinish"),
];

fn unknown() -> Reply {
    let body = r#"{"type":"urn:ietf:params:jmap:error:notFound","status":404}"#;
    Reply::ours("404 Not Found", &[PROBLEM], body)
}

#[test]
fn each_path_of_the_table_has_one_method_and_its_route() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (method, target, route) in TABLE {
            let kind = if target.contains("upload") {
                "application/octet-stream"
            } else {
                "application/json"
            };
            let request = Request::new(method, target).with("Content-Type", kind);
            assert_eq!(
                vault.ask(&request).await.status,
                "HTTP/1.1 200 OK",
                "{target}"
            );
            let calls = vault.world.calls();
            let url = format!("https://vault.example.org{target}");
            assert!(
                matches!(&calls[2], Call::FirstStep(_, _, m, u) if m == method && *u == url),
                "{calls:?}"
            );
            let ran = |call: &Call| match call {
                Call::Work(here, _, _) => here == route,
                Call::Put(MINE) => route == "Upload",
                Call::Open(MINE, BLOB) => route == "Download",
                _ => false,
            };
            assert_eq!(calls.iter().filter(|call| ran(call)).count(), 1);
            let other = if method == "GET" { "POST" } else { "GET" };
            for wrong in [other, "HEAD", "OPTIONS", "PUT", "DELETE", "get", "CONNECT"] {
                let mut answer = Reply::ours("405 Method Not Allowed", &[("allow", method)], "");
                if wrong == "HEAD" {
                    // `hyper` leaves the length out where the body would be empty anyway.
                    answer.fields.retain(|(name, _)| name != "content-length");
                }
                let reply = vault.ask(&Request::new(wrong, target)).await;
                assert_eq!(reply, answer, "{wrong} {target}");
                assert_eq!(vault.world.calls(), [Call::Serving]);
            }
        }
    });
}

#[test]
fn any_other_target_is_unknown() {
    let mut targets: Vec<String> = TABLE
        .iter()
        .filter(|(_, target, _)| !target.contains("upload"))
        .flat_map(|(_, target, _)| {
            let shorter = &target[..target.len() - 1];
            [format!("{target}x"), shorter.into(), format!("/{target}")]
        })
        .collect();
    targets.extend(TABLE.map(|(_, target, _)| format!("{target}/")));
    let others = [
        "/",
        "/jmap/upload",
        "/jmap/upload/",
        "/jmap/upload//",
        "/jmap/upload//mine",
        "/jmap/upload/a/b",
        "/jmap/uploads/mine",
        "/jmap/download/mine/b/application%2foctet-stream/blob",
        "/jmap/download/mine/b/application/octet-stream/blob",
        "/jmap/download/mine/b/text%2Fplain/blob",
        "/jmap/download/mine/b/application%2Foctet-stream/blobs",
        "/jmap/download/mine/b/application%2Foctet-stream/",
        "/jmap/download/mine/b/application%2Foctet-stream",
        "/jmap/download//b/application%2Foctet-stream/blob",
        "/jmap/download/mine//application%2Foctet-stream/blob",
        "/jmap/download/mine/application%2Foctet-stream/blob",
        "/jmap/download/mine/b/c/application%2Foctet-stream/blob",
        "/jmap/download/application%2Foctet-stream/blob",
        "/%6amap",
        "/jm%61p",
        "/JMAP",
        "/jmap/../jmap",
        "//jmap",
        // A target that is more than a path. `uri().path()` is `/jmap` for the first two.
        "http://other/jmap",
        "http://other/auth/login/start",
        "http://other/auth/login/finish",
        "http://other/auth/refresh",
        "http://other/enrol/password/start",
        "http://other/enrol/account",
        "http://other/enrol/activate",
        "http://other/.well-known/inkfoldmail/enrol",
        "http://other/.well-known/inkfoldmail/install",
        "https://vault.example.org/jmap",
        "*",
    ];
    targets.extend(others.map(str::to_owned));
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for target in &targets {
            for method in ["GET", "POST", "OPTIONS"] {
                let reply = vault.ask(&Request::new(method, target)).await;
                assert_eq!(reply, unknown(), "{method} {target}");
                assert_eq!(vault.world.calls(), [Call::Serving]);
            }
        }
        for authority in ["a:1", "vault.example.org:443"] {
            let reply = vault.ask(&Request::new("CONNECT", authority)).await;
            assert_eq!(reply, unknown(), "{authority}");
        }
    });
}

#[test]
fn a_query_is_refused_even_an_empty_one() {
    let body = r#"{"type":"urn:ietf:params:jmap:error:notRequest","status":400}"#;
    let answer = Reply::ours("400 Bad Request", &[PROBLEM], body);
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for (method, target, _) in TABLE {
            for query in ["?", "?a=b", "??"] {
                let request = Request::new(method, &format!("{target}{query}"));
                assert_eq!(vault.ask(&request).await, answer, "{target}{query}");
                assert_eq!(vault.world.calls(), [Call::Serving]);
            }
        }
    });
}

/// Accepted in SCR-060, rule 1: it has no effect, and `htu` is cut there too.
#[test]
fn the_library_drops_a_hash_and_all_behind_it() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for target in ["/jmap#x", "/jmap#", "/jmap#?a"] {
            let request = Request::new("POST", target).with("Content-Type", "application/json");
            let reply = vault.ask(&request).await;
            assert_eq!(reply.status, "HTTP/1.1 200 OK", "{target}");
            let calls = vault.world.calls();
            let here = "https://vault.example.org/jmap";
            assert!(
                matches!(&calls[2], Call::FirstStep(_, _, _, url) if url == here),
                "{calls:?}"
            );
            assert!(matches!(calls.last(), Some(Call::Work(route, _, _)) if route == "Api"));
        }
    });
}
