//! The gateway's reqwest clients must offer the X25519MLKEM768 hybrid key
//! exchange first and send its key share in the first ClientHello, so that
//! recorded traffic to an upstream that supports the group cannot be decrypted
//! later by breaking the classical exchange alone. The Postgres connection
//! (sqlx with ring) is a separate TLS stack and is not covered here.
//!
//! This depends on rustls's `prefer-post-quantum` feature (see `rustls-pq` in
//! Cargo.toml). The tests read what the production client builders put on the
//! wire, so they fail if that feature is dropped, if reqwest stops using the
//! aws-lc-rs provider, or if a process-wide provider without the group is used.

use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// IANA TLS Supported Groups codepoint for X25519MLKEM768.
const X25519MLKEM768: u16 = 0x11EC;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_KEY_SHARE: u16 = 51;

struct ClientHelloGroups {
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> &'a [u8] {
        assert!(self.bytes.len() >= len, "ClientHello is truncated");
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        head
    }

    fn u8(&mut self) -> usize {
        self.take(1)[0] as usize
    }

    fn u16(&mut self) -> u16 {
        let bytes = self.take(2);
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Reads handshake records from `stream` until one whole ClientHello is
/// buffered, and returns the handshake body.
async fn read_client_hello(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut handshake = Vec::new();
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await.expect("record header");
        assert_eq!(header[0], 22, "first record must be a handshake record");
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut fragment = vec![0u8; len];
        stream.read_exact(&mut fragment).await.expect("record body");
        handshake.extend_from_slice(&fragment);

        if handshake.len() >= 4 {
            assert_eq!(
                handshake[0], 1,
                "first handshake message must be a ClientHello"
            );
            let body_len = (handshake[1] as usize) << 16
                | (handshake[2] as usize) << 8
                | handshake[3] as usize;
            if handshake.len() >= 4 + body_len {
                return handshake[4..4 + body_len].to_vec();
            }
        }
    }
}

fn parse_groups(client_hello: &[u8]) -> ClientHelloGroups {
    let mut hello = Reader {
        bytes: client_hello,
    };
    hello.take(2); // legacy_version
    hello.take(32); // random
    let session_id_len = hello.u8();
    hello.take(session_id_len);
    let cipher_suites_len = hello.u16() as usize;
    hello.take(cipher_suites_len);
    let compression_len = hello.u8();
    hello.take(compression_len);
    let extensions_len = hello.u16() as usize;
    let mut extensions = Reader {
        bytes: hello.take(extensions_len),
    };

    let mut groups = ClientHelloGroups {
        supported_groups: Vec::new(),
        key_share_groups: Vec::new(),
    };
    while !extensions.is_empty() {
        let kind = extensions.u16();
        let len = extensions.u16() as usize;
        let mut body = Reader {
            bytes: extensions.take(len),
        };
        match kind {
            EXT_SUPPORTED_GROUPS => {
                let list_len = body.u16() as usize;
                let mut list = Reader {
                    bytes: body.take(list_len),
                };
                while !list.is_empty() {
                    groups.supported_groups.push(list.u16());
                }
            }
            EXT_KEY_SHARE => {
                let shares_len = body.u16() as usize;
                let mut shares = Reader {
                    bytes: body.take(shares_len),
                };
                while !shares.is_empty() {
                    groups.key_share_groups.push(shares.u16());
                    let key_len = shares.u16() as usize;
                    shares.take(key_len);
                }
            }
            _ => {}
        }
    }
    groups
}

/// Points `client` at a local listener and returns the groups in the
/// ClientHello it sends. The listener never answers, so the request itself
/// fails; only the bytes the client put on the wire matter here.
async fn capture_client_hello_groups(client: reqwest::Client) -> ClientHelloGroups {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();

    let request = tokio::spawn(async move {
        let _ = client
            .get(format!("https://127.0.0.1:{port}/"))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    });

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("the client must connect")
        .expect("accept");
    let client_hello = tokio::time::timeout(Duration::from_secs(5), read_client_hello(&mut stream))
        .await
        .expect("the client must send a ClientHello");
    drop(stream);
    let _ = request.await;

    parse_groups(&client_hello)
}

fn assert_leads_with_hybrid(groups: &ClientHelloGroups) {
    assert_eq!(
        groups.supported_groups.first(),
        Some(&X25519MLKEM768),
        "X25519MLKEM768 must be the most-preferred supported group, got {:#06x?}",
        groups.supported_groups
    );
    assert_eq!(
        groups.key_share_groups.first(),
        Some(&X25519MLKEM768),
        "the first ClientHello must carry an X25519MLKEM768 key share, got {:#06x?}",
        groups.key_share_groups
    );
}

#[tokio::test]
async fn hardened_http_client_sends_hybrid_key_share_first() {
    let client = catbird::services::build_hardened_http_client().expect("hardened client");
    assert_leads_with_hybrid(&capture_client_hello_groups(client).await);
}

#[tokio::test]
async fn hardened_raw_http_client_sends_hybrid_key_share_first() {
    let client = catbird::services::build_hardened_raw_http_client().expect("hardened raw client");
    assert_leads_with_hybrid(&capture_client_hello_groups(client).await);
}

#[tokio::test]
async fn apns_http_client_sends_hybrid_key_share_first() {
    let client =
        catbird::services::push::apns::build_apns_http_client().expect("APNs HTTP/2 client");
    assert_leads_with_hybrid(&capture_client_hello_groups(client).await);
}

/// Clients built outside the hardened builders (`reqwest::Client::new()`, and
/// reqwest clients inside dependencies) share the same rustls build.
#[tokio::test]
async fn default_reqwest_client_sends_hybrid_key_share_first() {
    assert_leads_with_hybrid(&capture_client_hello_groups(reqwest::Client::new()).await);
}
