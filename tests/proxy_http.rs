mod common;

use aws_credential_types::{Credentials, credential_fn::provide_credentials_fn, provider::SharedCredentialsProvider};
use common::*;
use http::StatusCode;
use std::time::Duration;
use tokio::task::JoinSet;

#[tokio::test]
async fn client_authorization_is_replaced_with_a_fresh_signature() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let response = send_raw(
        config.listen_on,
        "GET /bucket/key?x=1 HTTP/1.1\r\nHost: client.example\r\nAuthorization: Bearer client-token\r\nX-Amz-Date: 20000101T000000Z\r\nConnection: close\r\n\r\n",
    )
    .await;
    let captured = requests.recv().await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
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
async fn proxy_signature_validates_over_the_forwarded_request() {
    let (upstream, mut requests, upstream_handle) = start_signature_validating_upstream().await;
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let response = client
        .request(
            "POST /bucket/key?x=1 HTTP/1.1\r\nHost: client.example\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world",
        )
        .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("valid"), "{response}");

    let captured = requests.recv().await.unwrap();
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
    let _ = requests.recv().await.unwrap();

    let wrong_host_response = direct.request(&wrong_host).await;
    assert!(
        wrong_host_response.starts_with("HTTP/1.1 403 Forbidden"),
        "{wrong_host_response}"
    );
    let _ = requests.recv().await.unwrap();

    // Change only the payload checksum header; the verifier must reject the
    // mismatch even though Authorization, host, path, query and body are intact.
    let wrong_checksum_response = direct.request(&wrong_checksum).await;
    assert!(
        wrong_checksum_response.starts_with("HTTP/1.1 403 Forbidden"),
        "{wrong_checksum_response}"
    );
    let _ = requests.recv().await.unwrap();

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn proxy_signature_validates_s3_uri_rules_for_encoded_keys() {
    let (upstream, mut requests, upstream_handle) = start_signature_validating_upstream().await;
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let response = client
        .request("GET /bucket/a%20b//c HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("valid"), "{response}");

    let captured = requests.recv().await.unwrap();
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
    let _ = requests.recv().await.unwrap();

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn hop_by_hop_headers_are_not_forwarded_upstream() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nConnection: x-internal\r\nX-Internal: should-be-stripped\r\nProxy-Authorization: secret\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    )
    .await;
    let captured = requests.recv().await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    for name in ["connection", "x-internal", "proxy-authorization", "keep-alive", "te"] {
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
            ("keep-alive", "timeout=5"),
            ("x-multi", "one"),
            ("x-multi", "two"),
        ],
    )
    .await;
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let mut client = FramedClient::connect(config.listen_on).await;
    let first = client
        .request("GET /first HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    for name in ["connection", "x-internal", "keep-alive"] {
        assert!(header_value(&first, name).is_none(), "{name} was forwarded to client");
    }
    assert_eq!(header_values(&first, "x-multi"), ["one", "two"]);
    let _ = requests.recv().await.unwrap();

    // The client connection must remain usable even though the upstream
    // response asked for `Connection: close`.
    let second = client
        .request("GET /second HTTP/1.1\r\nHost: client.example\r\n\r\n")
        .await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    let _ = requests.recv().await.unwrap();

    handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn request_id_header_is_forwarded_upstream_and_echoed_back() {
    let (upstream, mut requests, upstream_handle) = start_capture_upstream(StatusCode::OK, "ok").await;
    let mut config = test_config(format!("http://{upstream}"));
    config.request_id_header = "x-correlation-id".parse().unwrap();
    let (_shutdown, handle) = start_proxy(&config).await;

    let response = send_raw(
        config.listen_on,
        "GET / HTTP/1.1\r\nHost: client.example\r\nX-Correlation-Id: correlation-42\r\nConnection: close\r\n\r\n",
    )
    .await;
    let captured = requests.recv().await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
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
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

    let response = send_raw(
        config.listen_on,
        "POST /bucket/key?versionId=7&uploads HTTP/1.1\r\nHost: client.example\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    )
    .await;
    let captured = requests.recv().await.unwrap();

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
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
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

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
    let config = test_config("http://127.0.0.1:9");
    let (_shutdown, handle) = start_proxy_with_provider(&config, provider).await;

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
    let config = test_config("http://127.0.0.1:9");
    let (_shutdown, handle) = start_proxy(&config).await;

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
    let config = test_config(format!("http://{upstream}"));
    let (_shutdown, handle) = start_proxy(&config).await;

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
