mod support;

use aws_credential_types::{
    credential_fn::provide_credentials_fn,
    provider::{SharedCredentialsProvider, error::CredentialsError},
};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use std::sync::Arc;
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};
use uuid::Uuid;

#[tokio::test]
async fn forwards_complete_binary_request_and_replaces_caller_authentication() {
    let mut upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let body: Bytes = (0..=255).cycle().take(128 * 1024).collect::<Vec<u8>>().into();
    let path = "/bucket/a//./b/../c%20d/%25/%E2%98%83?z=2&a=two&a=one&empty=&acl";
    let request = Request::builder()
        .method("PUT")
        .uri(format!("{}{path}", proxy.endpoint()))
        .header("host", "caller.invalid:123")
        .header("authorization", "Bearer caller-token")
        .header("x-amz-date", "20000101T000000Z")
        .header("x-amz-content-sha256", "incorrect")
        .header("x-amz-security-token", "stale-token")
        .header("x-meta", "first")
        .header("x-meta", "second")
        .header("connection", "keep-alive, x-hop")
        .header("x-hop", "must disappear")
        .header("proxy-authorization", "secret")
        .body(Full::new(body.clone()))
        .unwrap();
    let response = send(&client(), request).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), &body);
    let captured = upstream.next_request().await;
    assert_eq!(captured.method(), "PUT");
    assert_eq!(captured.uri().path_and_query().unwrap().as_str(), path);
    assert_eq!(captured.body(), &body);
    assert_eq!(captured.headers()["host"], upstream.server.addr.to_string());
    assert_eq!(
        captured.headers().get_all("x-meta").iter().collect::<Vec<_>>(),
        [&HeaderValue::from_static("first"), &HeaderValue::from_static("second")]
    );
    assert!(
        captured.headers()["authorization"]
            .to_str()
            .unwrap()
            .contains("/us-east-1/s3/aws4_request")
    );
    assert_ne!(captured.headers()["x-amz-date"], "20000101T000000Z");
    assert_eq!(captured.headers()["x-amz-content-sha256"].len(), 64);
    for header in ["x-amz-security-token", "x-hop", "connection", "proxy-authorization"] {
        assert!(!captured.headers().contains_key(header), "{header}");
    }
    let id = response.headers()["x-request-id"].to_str().unwrap();
    assert!(Uuid::parse_str(id).is_ok());
    assert_eq!(captured.headers()["x-request-id"], id);
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn forwards_methods_and_custom_request_ids() {
    let mut upstream = Upstream::echo().await;
    let mut cfg = config(upstream.server.endpoint(), "es");
    cfg.request_id_header = "x-correlation-id".parse().unwrap();
    let proxy = start_proxy(&cfg).await;
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
        let response = request(
            &proxy,
            method,
            "/index/_search",
            &[("x-correlation-id", "  caller-id  ")],
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-correlation-id"], "caller-id");
        let captured = upstream.next_request().await;
        assert_eq!(captured.method(), method);
        assert_eq!(captured.headers()["x-correlation-id"], "caller-id");
        assert!(
            captured.headers()["authorization"]
                .to_str()
                .unwrap()
                .contains("/es/aws4_request")
        );
    }
    for value in [None, Some("   ")] {
        let headers = value.map(|v| vec![("x-correlation-id", v)]).unwrap_or_default();
        let response = request(&proxy, "GET", "/", &headers, Bytes::new()).await;
        let id = response.headers()["x-correlation-id"].to_str().unwrap();
        assert!(Uuid::parse_str(id).is_ok());
        assert_eq!(upstream.next_request().await.headers()["x-correlation-id"], id);
    }
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn rejects_opaque_headers_without_panicking_or_contacting_upstream() {
    let mut upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let response = send(
        &client(),
        Request::builder()
            .uri(proxy.endpoint())
            .header("x-opaque", HeaderValue::from_bytes(&[0xff]).unwrap())
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().contains_key("x-request-id"));
    assert!(upstream.requests.try_recv().is_err());
    assert_eq!(request(&proxy, "GET", "/", &[], Bytes::new()).await.status(), 200);
    upstream.next_request().await;
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn preserves_aws_errors_and_end_to_end_response_headers() {
    let upstream = Upstream::start(|req| async move {
        let status: u16 = req.uri().path().trim_start_matches('/').parse().unwrap();
        Response::builder()
            .status(status)
            .header("content-type", "application/x-amz-json-1.0")
            .header("x-amzn-requestid", "aws-request-123")
            .header("retry-after", "2")
            .header("set-cookie", "a=1")
            .header("set-cookie", "b=2")
            .header("connection", "x-internal")
            .header("x-internal", "remove-me")
            .body(Full::new(Bytes::from_static(b"{\"__type\":\"ServiceError\"}")))
            .unwrap()
    })
    .await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "dynamodb")).await;
    for status in [400, 403, 404, 429, 500] {
        let response = request(
            &proxy,
            "POST",
            &format!("/{status}"),
            &[("x-request-id", "client-id")],
            "{}",
        )
        .await;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.body().as_ref(), b"{\"__type\":\"ServiceError\"}");
        assert_eq!(response.headers()["x-amzn-requestid"], "aws-request-123");
        assert_eq!(response.headers()["retry-after"], "2");
        assert_eq!(response.headers()["x-request-id"], "client-id");
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
        assert!(!response.headers().contains_key("x-internal"));
    }
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn reconstructs_chunked_body_and_removes_connection_headers() {
    let mut upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let response = raw_request(proxy.addr, b"PUT /bucket/key HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer\r\nConnection: close\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: ignored\r\n\r\n").await;
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let captured = upstream.next_request().await;
    assert_eq!(captured.body(), "abcde");
    for header in ["transfer-encoding", "trailer", "x-trailer", "connection"] {
        assert!(!captured.headers().contains_key(header));
    }
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn rejects_aws_chunked_encoding_instead_of_resigning_stale_chunk_signatures() {
    let mut upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let response = request(
        &proxy,
        "PUT",
        "/bucket/key",
        &[("content-encoding", "aws-chunked")],
        "old-signed-chunk",
    )
    .await;
    assert_eq!(response.status(), 400);
    assert!(upstream.requests.try_recv().is_err());
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn incomplete_request_times_out_with_request_id_and_never_reaches_upstream() {
    let mut upstream = Upstream::echo().await;
    let mut cfg = config(upstream.server.endpoint(), "s3");
    cfg.request_timeout = 1;
    let proxy = start_proxy(&cfg).await;
    let response = raw_request(proxy.addr, b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\nX-Request-Id: slow-client\r\n\r\npartial").await;
    assert!(response.starts_with(b"HTTP/1.1 408"));
    assert!(
        String::from_utf8_lossy(&response)
            .to_ascii_lowercase()
            .contains("x-request-id: slow-client")
    );
    assert!(upstream.requests.try_recv().is_err());
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn provider_failure_returns_500_and_provider_stall_returns_504() {
    for stalls in [false, true] {
        let provider = SharedCredentialsProvider::new(provide_credentials_fn(move || async move {
            if stalls {
                std::future::pending::<()>().await;
            }
            Err(CredentialsError::not_loaded("unavailable"))
        }));
        let sdk = aws_config(provider.clone()).await;
        let mut cfg = config("http://127.0.0.1:1", "s3");
        cfg.request_timeout = 1;
        let proxy = start_proxy_with_provider(&cfg, &sdk, provider).await;
        let response = request(
            &proxy,
            "GET",
            "/",
            &[("x-request-id", "provider-failure")],
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status().as_u16(), if stalls { 504 } else { 500 });
        assert_eq!(response.headers()["x-request-id"], "provider-failure");
        assert!(response.body().is_empty());
        proxy.stop().await;
    }
}

#[tokio::test]
async fn upstream_headers_and_body_have_bounded_timeouts() {
    for initial_headers in [
        b"".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".as_slice(),
    ] {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let gate = Arc::new(Notify::new());
        let upstream = tokio::spawn({
            let gate = gate.clone();
            async move {
                let (mut stream, _) = socket.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(stream.read(&mut buf).await.unwrap() > 0);
                stream.write_all(initial_headers).await.unwrap();
                gate.notified().await;
            }
        });
        let mut cfg = config(format!("http://{addr}"), "s3");
        cfg.request_timeout = 1;
        let proxy = start_proxy(&cfg).await;
        let response = request(&proxy, "GET", "/", &[], Bytes::new()).await;
        assert_eq!(response.status(), 504);
        assert!(response.headers().contains_key("x-request-id"));
        gate.notify_one();
        upstream.await.unwrap();
        proxy.stop().await;
    }
}

#[tokio::test]
async fn truncated_or_reset_upstream_returns_a_controlled_error() {
    for bytes in [
        b"".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".as_slice(),
    ] {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            stream.write_all(bytes).await.unwrap();
        });
        let proxy = start_proxy(&config(format!("http://{addr}"), "s3")).await;
        let response = request(&proxy, "GET", "/", &[], Bytes::new()).await;
        assert_eq!(response.status(), 500);
        assert!(response.headers().contains_key("x-request-id"));
        upstream.await.unwrap();
        proxy.stop().await;
    }
}

#[tokio::test]
async fn keep_alive_requests_reuse_connection_and_idle_connection_closes_on_shutdown() {
    let upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    for path in ["/first", "/second"] {
        let req = Request::builder()
            .uri(path)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(req).await.unwrap();
        assert_eq!(response.status(), 200);
        use http_body_util::BodyExt;
        response.into_body().collect().await.unwrap();
    }
    proxy.stop().await;
    timeout(DEADLINE, connection).await.unwrap().unwrap().unwrap();
    upstream.stop().await;
}

#[tokio::test]
async fn shutdown_drains_active_request_and_stops_accepting_connections() {
    let release = Arc::new(Notify::new());
    let mut upstream = Upstream::start({
        let release = release.clone();
        move |_| {
            let release = release.clone();
            async move {
                release.notified().await;
                Response::new(Full::new(Bytes::from_static(b"finished")))
            }
        }
    })
    .await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let endpoint = proxy.endpoint();
    let request_task = tokio::spawn(async move {
        send(
            &client(),
            Request::builder().uri(endpoint).body(Full::new(Bytes::new())).unwrap(),
        )
        .await
    });
    upstream.next_request().await;
    proxy.signal_shutdown();
    release.notify_one();
    assert_eq!(request_task.await.unwrap().body(), "finished");
    let addr = proxy.addr;
    proxy.stop().await;
    assert!(TcpStream::connect(addr).await.is_err());
    upstream.stop().await;
}

use hyper_util::rt::TokioIo;

#[tokio::test]
async fn truncated_client_body_returns_400_without_contacting_upstream() {
    let mut upstream = Upstream::echo().await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\nX-Request-Id: truncated\r\n\r\npartial").await.unwrap();
    stream.shutdown().await.unwrap(); // EOF before the declared body length.
    let mut response = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(String::from_utf8_lossy(&response).contains("truncated"));
    assert!(upstream.requests.try_recv().is_err());
    proxy.stop().await;
    upstream.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_keep_bodies_and_request_ids_isolated() {
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut upstream = Upstream::start({
        let barrier = barrier.clone();
        move |request| {
            let barrier = barrier.clone();
            async move {
                timeout(DEADLINE, barrier.wait())
                    .await
                    .expect("requests were serialized");
                Response::new(Full::new(request.into_body()))
            }
        }
    })
    .await;
    let proxy = start_proxy(&config(upstream.server.endpoint(), "s3")).await;
    let mut requests = tokio::task::JoinSet::new();
    let client = client();
    for n in 0..16 {
        let client = client.clone();
        let endpoint = proxy.endpoint();
        requests.spawn(async move {
            let id = format!("request-{n}");
            let body = Bytes::from(vec![n; 4096]);
            let response = send(
                &client,
                Request::builder()
                    .method("PUT")
                    .uri(format!("{endpoint}/bucket/{n}"))
                    .header("x-request-id", &id)
                    .body(Full::new(body.clone()))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["x-request-id"], id);
            assert_eq!(response.body(), &body);
        });
    }
    while let Some(result) = requests.join_next().await {
        result.unwrap();
    }
    let mut ids = std::collections::HashSet::new();
    for _ in 0..16 {
        let captured = upstream.next_request().await;
        ids.insert(captured.headers()["x-request-id"].clone());
    }
    assert_eq!(ids.len(), 16);
    proxy.stop().await;
    upstream.stop().await;
}
