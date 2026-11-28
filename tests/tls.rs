mod support;

use aws_sigv4_proxy::{client::create_https_client, credentials::CachedCredentialsProvider, proxy};
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Bytes;
use std::time::Duration;
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

#[tokio::test]
async fn custom_ca_trusts_upstream_and_untrusted_certificates_are_rejected() {
    let tls = TestTls::new();
    let upstream = Upstream::start_with_tls(
        |_| async { Response::new(Full::new(Bytes::from_static(b"tls-ok"))) },
        Some(tls.server.clone()),
    )
    .await;
    for (custom_ca, insecure, expected) in [(false, false, 500), (true, false, 200), (false, true, 200)] {
        let mut cfg = config(format!("https://localhost:{}", upstream.server.addr.port()), "s3");
        if custom_ca {
            cfg.ca = Some(tls.files.path().join("cert.pem"));
        }
        cfg.no_verify_ssl = insecure;
        let proxy = start_proxy(&cfg).await;
        let response = request(&proxy, "GET", "/", &[], Bytes::new()).await;
        assert_eq!(
            response.status().as_u16(),
            expected,
            "ca={custom_ca}, insecure={insecure}"
        );
        if expected == 200 {
            assert_eq!(response.body(), "tls-ok");
        }
        proxy.stop().await;
    }
    upstream.stop().await;
}

#[tokio::test]
async fn custom_ca_still_checks_the_upstream_hostname() {
    let tls = TestTls::new();
    let upstream = Upstream::start_with_tls(
        |_| async { Response::new(Full::new(Bytes::new())) },
        Some(tls.server.clone()),
    )
    .await;
    let mut cfg = config(format!("https://{}", upstream.server.addr), "s3"); // Cert only names localhost.
    cfg.ca = Some(tls.files.path().join("cert.pem"));
    let proxy = start_proxy(&cfg).await;
    assert_eq!(request(&proxy, "GET", "/", &[], Bytes::new()).await.status(), 500);
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn stalled_tls_handshake_does_not_block_other_clients_or_shutdown() {
    let upstream = Upstream::echo().await;
    let tls = TestTls::new();
    let mut cfg = config(upstream.server.endpoint(), "s3");
    tls.apply(&mut cfg);
    let proxy = start_proxy(&cfg).await;
    let mut stalled = TcpStream::connect(proxy.addr).await.unwrap();
    // A second connection must finish TLS while the first has sent no ClientHello.
    let mut stream = timeout(
        DEADLINE,
        TlsConnector::from(tls.client.clone()).connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(proxy.addr).await.unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    proxy.stop().await;
    let mut byte = [0];
    assert_eq!(timeout(DEADLINE, stalled.read(&mut byte)).await.unwrap().unwrap(), 0);
    upstream.stop().await;
}

#[tokio::test]
async fn tls_handshake_timeout_closes_an_incomplete_connection() {
    let tls = TestTls::new();
    let mut cfg = config("http://127.0.0.1:1", "s3");
    tls.apply(&mut cfg);
    cfg.connect_timeout = 1;
    let proxy = start_proxy(&cfg).await;
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        timeout(Duration::from_secs(4), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    proxy.stop().await;
}

#[tokio::test]
async fn tls_configuration_errors_are_reported_before_serving() {
    let tls = TestTls::new();
    let other_tls = TestTls::new();
    let provider = credentials();
    let sdk = aws_config(provider.clone()).await;
    for mode in ["missing-key", "bad-key", "mismatched-key", "bad-cert"] {
        let mut cfg = config("https://localhost", "s3");
        tls.apply(&mut cfg);
        match mode {
            "missing-key" => cfg.key = None,
            "bad-key" => cfg.key = Some(tls.files.path().join("does-not-exist")),
            "mismatched-key" => cfg.key = Some(other_tls.files.path().join("key.pem")),
            "bad-cert" => cfg.cert = Some(tls.files.path().join("key.pem")),
            _ => unreachable!(),
        }
        let (_, rx) = watch::channel(false);
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(
            proxy::listener_with_tcp(
                &cfg,
                CachedCredentialsProvider::new(&sdk, provider.clone()).unwrap(),
                rx,
                socket
            )
            .await
            .is_err(),
            "{mode}"
        );
    }
    let invalid = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        invalid.path(),
        b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let mut cfg = config("https://localhost", "s3");
    cfg.ca = Some(invalid.path().into());
    assert!(create_https_client(&cfg).is_err());
    // The insecure option is explicit and takes precedence over a CA file.
    cfg.no_verify_ssl = true;
    let client = create_https_client(&cfg).unwrap();
    drop(client);
}

#[tokio::test]
async fn tls_listener_recovers_after_a_failed_handshake() {
    let upstream = Upstream::echo().await;
    let tls = TestTls::new();
    let mut cfg = config(upstream.server.endpoint(), "s3");
    tls.apply(&mut cfg);
    let proxy = start_proxy(&cfg).await;
    let mut invalid = TcpStream::connect(proxy.addr).await.unwrap();
    invalid
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0; 32];
    let _ = timeout(DEADLINE, invalid.read(&mut buf)).await.unwrap();
    let client_cfg = {
        let mut cfg = config("https://localhost", "s3");
        cfg.ca = Some(tls.files.path().join("cert.pem"));
        cfg
    };
    let response = send(
        &create_https_client(&client_cfg).unwrap(),
        Request::builder()
            .uri(format!("https://localhost:{}/", proxy.addr.port()))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), 200);
    proxy.stop().await;
    upstream.stop().await;
}
