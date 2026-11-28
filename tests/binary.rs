//! Process-level coverage for CLI configuration, health, and Unix signals.
#![cfg(unix)]
mod support;

use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Bytes;
use std::{net::SocketAddr, process::Stdio};
use support::*;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};

#[tokio::test]
async fn binary_starts_with_isolated_environment_serves_health_and_exits_on_sigterm() {
    let mut upstream = Upstream::start(|_| async { Response::new(Full::new(Bytes::from_static(b"binary-ok"))) }).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_aws-sigv4-proxy"))
        .env_clear()
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_REGION", REGION)
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info")
        .args([
            "--forward-to",
            &upstream.server.endpoint(),
            "--service",
            "s3",
            "--listen-on",
            "127.0.0.1:0",
            "--utility-port",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (proxy_addr, utility_addr) = timeout(DEADLINE, async {
        let (mut proxy, mut utility) = (None, None);
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, addr)) = line.split_once("listen_on=") {
                let addr: SocketAddr = addr.split_whitespace().next().unwrap().parse().unwrap();
                if line.contains("Proxy listener started") {
                    proxy = Some(addr);
                }
                if line.contains("Utility listener started") {
                    utility = Some(addr);
                }
            }
            if let (Some(proxy), Some(utility)) = (proxy, utility) {
                return (proxy, utility);
            }
        }
        panic!("binary exited before both listeners were ready");
    })
    .await
    .unwrap();
    let client = client();
    let health = send(
        &client,
        Request::builder()
            .uri(format!("http://{utility_addr}/health"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(health.status(), 200);
    assert_eq!(health.body(), "OK\n");
    let response = send(
        &client,
        Request::builder()
            .uri(format!("http://{proxy_addr}/bucket/key"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), "binary-ok");
    assert!(
        upstream.next_request().await.headers()["authorization"]
            .to_str()
            .unwrap()
            .contains("/s3/aws4_request")
    );
    // Start idle persistent connections to both listeners before terminating the process.
    let _proxy_idle = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let _utility_idle = tokio::net::TcpStream::connect(utility_addr).await.unwrap();
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().unwrap().to_string()])
            .status()
            .await
            .unwrap()
            .success()
    );
    assert!(
        timeout(DEADLINE, child.wait())
            .await
            .expect("binary did not finish graceful shutdown")
            .unwrap()
            .success()
    );
    upstream.stop().await;
}

#[tokio::test]
async fn invalid_cli_arguments_fail_without_loading_credentials() {
    for args in [
        vec!["--forward-to", "ftp://localhost"],
        vec!["--forward-to", "http://localhost", "--request-timeout", "0"],
        vec!["--forward-to", "http://localhost", "--cert", "missing.pem"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_aws-sigv4-proxy"))
            .env_clear()
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(!output.stderr.is_empty());
    }
}
