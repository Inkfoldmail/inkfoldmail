//! What `hyper` answers before our code sees anything, so that a version that changes it is noticed. Measured, and
//! not SCR-060's: these answers have no `Cache-Control` and no `X-Content-Type-Options`.

use super::fakes::World;
use super::*;

fn own(status: &str) -> Reply {
    let fields = [
        ("connection", "close"),
        ("content-length", "0"),
        ("date", ""),
    ];
    Reply::exactly(status, &fields, "")
}

#[test]
fn what_is_no_request_gets_the_librarys_own_400() {
    let head = "GET /jmap HTTP/1.1\r\nHost: x\r\n";
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        for bytes in [
            "\x16\x03\x01 not HTTP at all\r\n\r\n".into(),
            "GET /jmap HTTP/1.2\r\nHost: x\r\n\r\n".into(),
            "GET /jm\x01ap HTTP/1.1\r\nHost: x\r\n\r\n".into(),
            format!("{head}A : b\r\n\r\n"),
            format!("{head}A: b\r\n c\r\n\r\n"),
            format!("{head}Content-Length: 1\r\nContent-Length: 2\r\n\r\n"),
            format!("{head}Content-Length: +3\r\n\r\n"),
            format!("{head}Transfer-Encoding: gzip\r\n\r\n"),
        ] {
            let mut client = vault.connect().await;
            client.send(&bytes).await;
            assert_eq!(client.reply().await, own("400 Bad Request"), "{bytes:?}");
            client.expect_end().await;
        }
        assert_eq!(vault.world.calls(), []);
    });
}

#[test]
fn the_preface_of_http_2_is_closed_without_a_byte() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let mut client = vault.connect().await;
        client.send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        client.expect_end().await;
        assert_eq!(vault.world.calls(), []);
    });
}

/// A request with a head of exactly this many bytes.
pub fn head_of(bytes: usize) -> Vec<u8> {
    let short = Request::new("GET", "/jmap/ws").with("A", "").bytes().len();
    let head = Request::new("GET", "/jmap/ws").with("A", "a".repeat(bytes - short));
    assert_eq!(head.bytes().len(), bytes);
    head.bytes()
}

#[test]
fn a_head_has_at_most_8192_bytes_and_32_fields() {
    on_loopback(async {
        let vault = Vault::start(World::default()).await;
        let too_large = own("431 Request Header Fields Too Large");
        assert!(
            vault
                .ask_bytes(&head_of(8_192))
                .await
                .status
                .contains(" 200 ")
        );
        assert_eq!(vault.ask_bytes(&head_of(8_193)).await, too_large);
        let mut request = Request::new("GET", "/jmap/ws");
        while request.fields.len() < 32 {
            request = request.with("A", "b");
        }
        assert!(vault.ask(&request).await.status.contains(" 200 "));
        assert_eq!(vault.ask(&request.with("A", "b")).await, too_large);
    });
}
