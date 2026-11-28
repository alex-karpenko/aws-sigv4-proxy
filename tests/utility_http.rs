mod support;

use hyper::body::Bytes;
use support::*;

#[tokio::test]
async fn utility_routes_return_expected_status_body_and_request_id() {
    let mut cfg = config("http://localhost", "s3");
    cfg.request_id_header = "x-correlation-id".parse().unwrap();
    let utility = start_utility(&cfg).await;
    for (method, path, status, body) in [
        ("GET", "/", 200, "OK\n"),
        ("GET", "/health", 200, "OK\n"),
        ("GET", "/health?check=1", 200, "OK\n"),
        ("GET", "/metrics", 501, "Not yet implemented\n"),
        ("GET", "/missing", 404, "Not found\n"),
        ("POST", "/health", 404, "Not found\n"),
    ] {
        let response = request(
            &utility,
            method,
            path,
            &[("x-correlation-id", "utility-id")],
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.body(), body);
        assert_eq!(response.headers()["x-correlation-id"], "utility-id");
    }
    let response = request(&utility, "GET", "/health", &[], Bytes::new()).await;
    assert!(uuid::Uuid::parse_str(response.headers()["x-correlation-id"].to_str().unwrap()).is_ok());
    utility.stop().await;
}
