#![cfg(unix)]

use std::{io::ErrorKind, net::SocketAddr, process::Command, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream, time};

fn free_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn wait_for_utility(addr: SocketAddr) {
    for _ in 0..100 {
        match TcpStream::connect(addr).await {
            Ok(mut stream) => {
                stream
                    .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                return;
            }
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("unexpected connection error: {err}"),
        }
    }
    panic!("utility listener did not start");
}

#[tokio::test]
async fn sigterm_stops_the_proxy_cleanly() {
    let listen_on = free_addr();
    let utility_port = free_addr().port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_aws-sigv4-proxy"))
        .args([
            "--forward-to",
            "http://127.0.0.1:9",
            "--service",
            "s3",
            "--listen-on",
            &listen_on.to_string(),
            "--utility-port",
            &utility_port.to_string(),
        ])
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .spawn()
        .unwrap();

    wait_for_utility(SocketAddr::new(listen_on.ip(), utility_port)).await;
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);

    let status = child.wait().unwrap();
    assert!(status.success(), "proxy exited with {status}");
}
