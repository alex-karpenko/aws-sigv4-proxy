mod common;

use aws_sigv4_proxy::proxy::MAX_PENDING_TLS_HANDSHAKES;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use std::{convert::Infallible, fs, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("aws-sigv4-proxy-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Certificates {
    ca: Certificate,
    server: Certificate,
    server_key: KeyPair,
}

fn generate_certificates() -> Certificates {
    let _ = CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider());

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["Test CA".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = server_params
        .signed_by(&server_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();

    Certificates { ca, server, server_key }
}

fn write_pem(path: PathBuf, contents: &str) -> PathBuf {
    fs::write(&path, contents).unwrap();
    path
}

async fn start_tls_upstream(certs: &Certificates) -> (SocketAddr, JoinHandle<()>) {
    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certs.server.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certs.server_key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let stream = acceptor.accept(stream).await.unwrap();
                let service = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    let mut response = Response::new(Full::new(Bytes::from_static(b"ok")));
                    *response.status_mut() = StatusCode::OK;
                    response
                        .headers_mut()
                        .insert(http::header::CONNECTION, http::HeaderValue::from_static("close"));
                    Ok::<_, Infallible>(response)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    (addr, handle)
}

async fn tls_request(addr: SocketAddr, ca: &Certificate, request: &str) -> String {
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("timed out reading TLS response")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn inbound_tls_with_cert_and_key() {
    let certs = generate_certificates();
    let dir = TempDir::new();
    let cert_path = write_pem(dir.path().join("server.pem"), &certs.server.pem());
    let key_path = write_pem(dir.path().join("server.key"), &certs.server_key.serialize_pem());

    let (upstream, _requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "upstream-ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    config.cert = Some(cert_path);
    config.key = Some(key_path);

    let (_shutdown, handle) = start_proxy(&mut config).await;
    let response = tls_request(
        config.listen_on,
        &certs.ca,
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: tls-request\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(header_value(&response, "x-request-id").as_deref(), Some("tls-request"));

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn pending_tls_handshakes_are_bounded() {
    let certs = generate_certificates();
    let dir = TempDir::new();
    let cert_path = write_pem(dir.path().join("server.pem"), &certs.server.pem());
    let key_path = write_pem(dir.path().join("server.key"), &certs.server_key.serialize_pem());

    let (upstream, _requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "upstream-ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    config.cert = Some(cert_path);
    config.key = Some(key_path);
    let (shutdown, handle) = start_proxy(&mut config).await;

    let mut held = Vec::new();
    for _ in 0..MAX_PENDING_TLS_HANDSHAKES {
        held.push(TcpStream::connect(config.listen_on).await.unwrap());
    }
    time::sleep(Duration::from_millis(500)).await;

    let mut excess = TcpStream::connect(config.listen_on).await.unwrap();
    let mut byte = [0_u8; 1];
    let read = time::timeout(Duration::from_secs(2), excess.read(&mut byte))
        .await
        .expect("excess TLS handshake was not rejected")
        .unwrap();
    assert_eq!(read, 0, "excess TLS handshake should be closed immediately");

    // Releasing one held handshake should free a slot for another client.
    drop(held.remove(0));
    time::sleep(Duration::from_millis(500)).await;
    let mut replacement = TcpStream::connect(config.listen_on).await.unwrap();
    assert!(
        time::timeout(Duration::from_millis(200), replacement.read(&mut byte))
            .await
            .is_err(),
        "replacement TLS handshake should remain pending"
    );

    let _ = shutdown.send(true);
    time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("proxy did not shut down with pending handshakes")
        .unwrap()
        .unwrap();
    upstream_handle.abort();
}

#[tokio::test]
async fn outbound_tls_with_custom_ca_succeeds() {
    let certs = generate_certificates();
    let dir = TempDir::new();
    let ca_path = write_pem(dir.path().join("ca.pem"), &certs.ca.pem());
    let (upstream, upstream_handle) = start_tls_upstream(&certs).await;

    let mut config = test_config(format!("https://localhost:{}", upstream.port()));
    config.ca = Some(ca_path);
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("ok"), "{response}");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn outbound_tls_with_disabled_verification_succeeds() {
    let certs = generate_certificates();
    let (upstream, upstream_handle) = start_tls_upstream(&certs).await;

    let mut config = test_config(format!("https://localhost:{}", upstream.port()));
    config.no_verify_ssl = true;
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn outbound_tls_without_trusted_ca_returns_500() {
    let certs = generate_certificates();
    let (upstream, upstream_handle) = start_tls_upstream(&certs).await;

    let mut config = test_config(format!("https://localhost:{}", upstream.port()));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 500 Internal Server Error"), "{response}");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn invalid_ca_bundle_prevents_proxy_startup() {
    let _ = CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider());
    let dir = TempDir::new();
    let ca_path = write_pem(dir.path().join("invalid-ca.pem"), "not a certificate");

    let mut config = test_config("https://localhost:443");
    config.ca = Some(ca_path);

    let (_shutdown, rx) = tokio::sync::watch::channel(false);
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = aws_sigv4_proxy::proxy::listener_with_tcp_listener(
        &config,
        test_credentials_provider().await,
        rx,
        tcp_listener,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("certificate") || error.to_string().contains("pem"),
        "{error:#}"
    );
}

async fn test_credentials_provider() -> aws_sigv4_proxy::credentials::CachedCredentialsProvider {
    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use aws_sigv4_proxy::credentials::CachedCredentialsProvider;

    let provider = SharedCredentialsProvider::new(Credentials::new("test", "test", None, None, "test"));
    let aws_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .credentials_provider(provider.clone())
        .load()
        .await;
    CachedCredentialsProvider::new(&aws_config, provider).unwrap()
}
