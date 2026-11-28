mod common;

use aws_credential_types::{Credentials, credential_fn::provide_credentials_fn, provider::SharedCredentialsProvider};
use common::*;
use http::StatusCode;
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    task::JoinSet,
    time,
};

fn start_raw_upstream(response: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    addr
}

async fn recv_captured(requests: &mut mpsc::Receiver<CapturedRequest>) -> CapturedRequest {
    tokio::time::timeout(Duration::from_secs(3), requests.recv())
        .await
        .expect("timed out waiting for the proxy to forward an upstream request")
        .expect("capture server stopped before the upstream request arrived")
}

#[tokio::test]
async fn client_authorization_is_replaced_with_a_fresh_signature() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key?x=1 HTTP/1.1\r\nHost: client.example\r\nAuthorization: Bearer client-token\r\nX-Amz-Date: 20000101T000000Z\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    let authorization = captured.parts.headers.get("authorization").unwrap().to_str().unwrap();
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 "), "{authorization}");
    assert!(!authorization.contains("Bearer"), "{authorization}");
    assert!(!authorization.contains("authorization"), "{authorization}");
    assert!(captured.parts.headers.contains_key("x-amz-date"));
    assert!(captured.parts.headers.contains_key("x-amz-content-sha256"));
    assert_eq!(
        captured.parts.headers.get("host").unwrap().to_str().unwrap(),
        upstream.to_string()
    );

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn caller_session_token_is_dropped_for_long_lived_proxy_credentials() {
    let provider = SharedCredentialsProvider::new(Credentials::new("proxy-key", "proxy-secret", None, None, "test"));
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy_with_provider(&mut config, provider).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key HTTP/1.1\r\nHost: client.example\r\nX-Amz-Security-Token: caller-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert!(
        !captured.parts.headers.contains_key("x-amz-security-token"),
        "caller's session token was forwarded upstream"
    );
    let authorization = captured.parts.headers.get("authorization").unwrap().to_str().unwrap();
    assert!(authorization.contains("Credential=proxy-key/"), "{authorization}");
    assert!(!authorization.contains("x-amz-security-token"), "{authorization}");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_session_token_replaces_callers_token() {
    let provider = SharedCredentialsProvider::new(Credentials::new(
        "proxy-key",
        "proxy-secret",
        Some("proxy-token".to_owned()),
        Some(SystemTime::now() + Duration::from_secs(3600)),
        "test",
    ));
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy_with_provider(&mut config, provider).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key HTTP/1.1\r\nHost: client.example\r\nX-Amz-Security-Token: caller-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(
        captured.parts.headers.get("x-amz-security-token").unwrap(),
        "proxy-token"
    );
    let authorization = captured.parts.headers.get("authorization").unwrap().to_str().unwrap();
    assert!(authorization.contains("Credential=proxy-key/"), "{authorization}");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn chunked_request_body_is_forwarded_as_identity() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "POST /bucket/key HTTP/1.1\r\nHost: client.example\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nd\r\nhello chunked\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(std::str::from_utf8(&captured.body).unwrap(), "hello chunked");
    assert!(!captured.parts.headers.contains_key("transfer-encoding"));

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn unsupported_request_transfer_coding_is_rejected() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "POST /bucket/key HTTP/1.1\r\nHost: client.example\r\nTransfer-Encoding: gzip, chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n9\r\ngzipbytes\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 501"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("unsupported transfer coding: gzip"),
        "{response}"
    );
    assert!(requests.try_recv().is_err(), "rejected request reached upstream");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn unsupported_request_transfer_coding_is_rejected_before_body_is_sent() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
    stream
        .write_all(
            b"POST /bucket/key HTTP/1.1\r\nHost: client.example\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();

    // No body is sent. The final response must still arrive before the
    // request timeout, proving the coding was rejected from the headers.
    let mut response = Vec::new();
    time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .expect("proxy waited for the body before rejecting its transfer coding")
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 501"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("unsupported transfer coding: gzip"),
        "{response}"
    );
    assert!(requests.try_recv().is_err(), "rejected request reached upstream");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn empty_transfer_coding_elements_are_ignored() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "POST /bucket/key HTTP/1.1\r\nHost: client.example\r\nTransfer-Encoding: , chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("ok"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(captured.parts.uri.path(), "/bucket/key");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn chunked_response_body_is_forwarded_as_identity() {
    let upstream = start_raw_upstream(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nd\r\nhello chunked\r\n0\r\n\r\n",
    );
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        !response.to_ascii_lowercase().contains("transfer-encoding"),
        "{response}"
    );
    assert!(response.ends_with("hello chunked"), "{response}");

    handle.abort();
}

#[tokio::test]
async fn undecoded_chunk_framing_returns_bad_gateway() {
    let upstream = start_raw_upstream(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    );
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;
    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(
        response.split_once("\r\n\r\n").unwrap().1,
        "unsupported upstream transfer coding: chunked"
    );
    handle.abort();
}

#[tokio::test]
async fn unsupported_response_transfer_coding_is_rejected() {
    let upstream = start_raw_upstream(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n9\r\ngzipbytes\r\n0\r\n\r\n",
    );
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("unsupported upstream transfer coding: gzip"),
        "{response}"
    );
    assert!(!response.ends_with("gzipbytes"), "{response}");

    handle.abort();
}

#[tokio::test]
async fn conditional_get_preserves_304_with_residual_transfer_coding() {
    let upstream = start_raw_upstream(
        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n",
    );
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key HTTP/1.1\r\nHost: client.example\r\nIf-None-Match: \"v1\"\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 304"), "{response}");
    assert!(response.to_ascii_lowercase().contains("etag: \"v1\""), "{response}");
    assert!(
        !response.to_ascii_lowercase().contains("transfer-encoding"),
        "{response}"
    );
    assert!(response.ends_with("\r\n\r\n"), "{response}");

    handle.abort();
}

#[tokio::test]
async fn head_response_with_residual_transfer_coding_is_preserved() {
    let upstream = start_raw_upstream(
        "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n",
    );
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "HEAD /bucket/key HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.to_ascii_lowercase().contains("etag: \"v2\""), "{response}");
    assert!(
        !response.to_ascii_lowercase().contains("transfer-encoding"),
        "{response}"
    );
    assert!(response.ends_with("\r\n\r\n"), "{response}");

    handle.abort();
}

#[tokio::test]
async fn proxy_signature_validates_over_the_forwarded_request() {
    let (upstream, mut requests, upstream_handle) = start_signature_validating_upstream().await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let response = client
        .request(
            "POST /bucket/key?x=1 HTTP/1.1\r\nHost: client.example\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world",
        )
        .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("valid"), "{response}");

    let captured = recv_captured(&mut requests).await;
    let authorization = captured
        .parts
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let amz_date = captured
        .parts
        .headers
        .get("x-amz-date")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let checksum = captured
        .parts
        .headers
        .get("x-amz-content-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(authorization.contains("/us-east-1/s3/aws4_request"), "{authorization}");

    // Replay the signed headers against a different path, query and body. The
    // validator must reject this even though the Authorization header itself
    // is unchanged.
    let tampered = format!(
        "POST /bucket/key?x=2 HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: {authorization}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {checksum}\r\nContent-Length: 8\r\n\r\ntampered"
    );
    let wrong_host = format!(
        "POST /bucket/key?x=1 HTTP/1.1\r\nHost: wrong.example\r\nAuthorization: {authorization}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {checksum}\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world"
    );
    let bad_checksum = "0".repeat(64);
    let wrong_checksum = format!(
        "POST /bucket/key?x=1 HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: {authorization}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {bad_checksum}\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world"
    );

    let mut direct = FramedClient::connect(upstream).await;
    let negative_control = direct.request(&tampered).await;
    assert!(
        negative_control.starts_with("HTTP/1.1 403 Forbidden"),
        "{negative_control}"
    );
    let _ = recv_captured(&mut requests).await;

    let wrong_host_response = direct.request(&wrong_host).await;
    assert!(
        wrong_host_response.starts_with("HTTP/1.1 403 Forbidden"),
        "{wrong_host_response}"
    );
    let _ = recv_captured(&mut requests).await;

    // Change only the payload checksum header; the verifier must reject the
    // mismatch even though Authorization, host, path, query and body are intact.
    let wrong_checksum_response = direct.request(&wrong_checksum).await;
    assert!(
        wrong_checksum_response.starts_with("HTTP/1.1 403 Forbidden"),
        "{wrong_checksum_response}"
    );
    let _ = recv_captured(&mut requests).await;

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_signature_validates_s3_uri_rules_for_encoded_keys() {
    let (upstream, mut requests, upstream_handle) = start_signature_validating_upstream().await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let response = client
        .request("GET /bucket/a%20b//c HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("valid"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(
        captured.parts.uri.path_and_query().unwrap().as_str(),
        "/bucket/a%20b//c"
    );
    let authorization = captured
        .parts
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let amz_date = captured
        .parts
        .headers
        .get("x-amz-date")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let checksum = captured
        .parts
        .headers
        .get("x-amz-content-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Generic SigV4 would normalize `//` and double-encode `%20`. Replaying
    // the signature against that transformed path must fail under S3 rules.
    let normalized = format!(
        "GET /bucket/a%2520b/c HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: {authorization}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {checksum}\r\n\r\n"
    );
    let mut direct = FramedClient::connect(upstream).await;
    let negative_control = direct.request(&normalized).await;
    assert!(
        negative_control.starts_with("HTTP/1.1 403 Forbidden"),
        "{negative_control}"
    );
    let _ = recv_captured(&mut requests).await;

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_signature_validates_s3_keys_with_literal_and_escaped_equals() {
    let (upstream, mut requests, upstream_handle) = start_signature_validating_upstream().await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    for path in [
        "/bucket/year=2026/file.parquet",
        "/bucket/year%3D2026/file.parquet",
        "/bucket/year%3d2026/file.parquet",
    ] {
        let mut client = FramedClient::connect(config.listen_on).await;
        let response = client
            .request(&format!("GET {path} HTTP/1.1\r\nHost: client.example\r\n\r\n"))
            .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{path}: {response}");
        assert!(response.ends_with("valid"), "{path}: {response}");

        let captured = recv_captured(&mut requests).await;
        assert_eq!(captured.parts.uri.path_and_query().unwrap().as_str(), path);
    }

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn hop_by_hop_headers_are_not_forwarded_upstream() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nConnection: x-internal\r\nX-Internal: should-be-stripped\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    for name in [
        "connection",
        "x-internal",
        "proxy-authorization",
        "proxy-connection",
        "keep-alive",
        "te",
    ] {
        assert!(
            !captured.parts.headers.contains_key(name),
            "{name} was forwarded upstream"
        );
    }

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn upstream_hop_by_hop_headers_are_not_forwarded_to_client() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream_with_headers(
        StatusCode::OK,
        "ok",
        &[
            ("connection", "close, x-internal"),
            ("x-internal", "upstream-secret"),
            ("proxy-connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("x-multi", "one"),
            ("x-multi", "two"),
        ],
    )
    .await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let first = client
        .request("GET /first HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    for name in ["connection", "x-internal", "proxy-connection", "keep-alive"] {
        assert!(header_value(&first, name).is_none(), "{name} was forwarded to client");
    }
    assert_eq!(header_values(&first, "x-multi"), ["one", "two"]);
    let _ = recv_captured(&mut requests).await;

    // The client connection must remain usable even though the upstream
    // response asked for `Connection: close`.
    let second = client
        .request("GET /second HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    let _ = recv_captured(&mut requests).await;

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn request_id_header_is_forwarded_upstream_and_echoed_back() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    config.request_id_header = "x-correlation-id".parse().unwrap();
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nX-Correlation-Id: correlation-42\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(
        captured.parts.headers.get("x-correlation-id").unwrap(),
        "correlation-42"
    );
    assert_eq!(
        header_value(&response, "x-correlation-id").as_deref(),
        Some("correlation-42")
    );

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn query_string_and_body_are_preserved() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "POST /bucket/key?versionId=7&uploads HTTP/1.1\r\nHost: client.example\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let captured = recv_captured(&mut requests).await;
    assert_eq!(captured.parts.method.as_str(), "POST");
    assert_eq!(
        captured.parts.uri.path_and_query().unwrap().as_str(),
        "/bucket/key?versionId=7&uploads"
    );
    assert_eq!(&captured.body[..], b"hello world");
    assert_eq!(captured.parts.headers.get("content-type").unwrap(), "text/plain");

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn upstream_error_status_and_body_are_passed_through() {
    let body = "<Error><Code>NoSuchKey</Code></Error>";
    let (upstream, _requests, upstream_handle) = start_capture_upstream(StatusCode::NOT_FOUND, body).await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/missing HTTP/1.1\r\nHost: client.example\r\nX-Request-Id: error-request\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 404 Not Found"), "{response}");
    assert!(response.contains(body), "{response}");
    assert_eq!(
        header_value(&response, "x-request-id").as_deref(),
        Some("error-request")
    );

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn signing_failure_returns_500_with_request_id() {
    let provider = SharedCredentialsProvider::new(provide_credentials_fn(|| async {
        Err::<Credentials, _>(aws_credential_types::provider::error::CredentialsError::provider_error(
            std::io::Error::other("credentials unavailable"),
        ))
    }));
    let mut config = test_config("http://127.0.0.1:9");
    let (_shutdown, handle) = start_proxy_with_provider(&mut config, provider).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nX-Request-Id: signing-failure\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 500 Internal Server Error"), "{response}");
    assert_eq!(
        header_value(&response, "x-request-id").as_deref(),
        Some("signing-failure")
    );

    handle.abort();
}

#[tokio::test]
async fn connection_failure_returns_500() {
    let mut config = test_config("http://127.0.0.1:9");
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 500 Internal Server Error"), "{response}");
    assert!(header_value(&response, "x-request-id").is_some());

    handle.abort();
}

#[tokio::test]
async fn concurrent_requests_are_all_forwarded() {
    const REQUESTS: usize = 50;

    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&mut config).await;

    let mut tasks = JoinSet::new();
    for index in 0..REQUESTS {
        let addr = config.listen_on;
        tasks.spawn(async move {
            send_raw(
                addr,
                &format!(
                    "GET /object-{index} HTTP/1.1\r\nHost: client.example\r\nX-Request-Id: request-{index}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await
        });
    }
    let responses = tasks.join_all().await;

    assert!(responses.iter().all(|response| response.starts_with("HTTP/1.1 200")));
    for _ in 0..REQUESTS {
        let captured = tokio::time::timeout(Duration::from_secs(3), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(captured.parts.headers.contains_key("authorization"));
    }

    handle.abort();
    upstream_handle.abort();
}
