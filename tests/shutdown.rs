#![cfg(unix)]

use rcgen::generate_simple_self_signed;
use std::{
    fs,
    io::ErrorKind,
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, ExitStatus},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time,
};
use uuid::Uuid;

fn free_addrs() -> (SocketAddr, SocketAddr) {
    // Bind both at once so the OS cannot hand back the same port twice.
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let utility = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    (proxy.local_addr().unwrap(), utility.local_addr().unwrap())
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("aws-sigv4-proxy-shutdown-{}", Uuid::new_v4()));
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

fn write_self_signed_cert(dir: &TempDir) -> (PathBuf, PathBuf) {
    let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = dir.path().join("server.pem");
    let key = dir.path().join("server.key");
    fs::write(&cert, certified.cert.pem()).unwrap();
    fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    (cert, key)
}

/// Ensures the spawned proxy is killed and reaped if a test fails early.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("proxy child was already reaped")
    }

    async fn wait_bounded(&mut self, timeout: Duration) -> ExitStatus {
        time::timeout(timeout, async {
            loop {
                match self.child().try_wait() {
                    Ok(Some(status)) => return status,
                    Ok(None) => time::sleep(Duration::from_millis(20)).await,
                    Err(err) => panic!("failed to wait for proxy: {err}"),
                }
            }
        })
        .await
        .expect("proxy did not exit after SIGTERM")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn proxy_command(forward_to: &str, listen_on: SocketAddr, utility_port: u16, extra: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aws-sigv4-proxy"));
    command
        .arg("--forward-to")
        .arg(forward_to)
        .arg("--service")
        .arg("s3")
        .arg("--listen-on")
        .arg(listen_on.to_string())
        .arg("--utility-port")
        .arg(utility_port.to_string())
        .args(extra)
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null");
    command
}

/// Checks that the utility listener belongs to a live child and answers the
/// health request. Returns `false` for address collisions or startup failures
/// so the caller can retry with different ports.
async fn wait_for_utility(addr: SocketAddr, child: &mut ChildGuard) -> bool {
    for _ in 0..100 {
        match child.child().try_wait() {
            Ok(None) => {}
            _ => return false,
        }

        match TcpStream::connect(addr).await {
            Ok(mut stream) => {
                if stream
                    .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .is_err()
                {
                    return false;
                }

                let mut response = Vec::new();
                match time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response)).await {
                    Ok(Ok(_)) => {}
                    _ => return false,
                }
                let response = String::from_utf8_lossy(&response);
                return response.starts_with("HTTP/1.1 200")
                    && response.contains("OK\n")
                    && matches!(child.child().try_wait(), Ok(None));
            }
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return false,
        }
    }
    false
}

/// Spawns the proxy with fresh ephemeral ports, retrying when another parallel
/// test claims one between port selection and process startup.
async fn start_proxy_child(forward_to: &str, extra: &[String]) -> (ChildGuard, SocketAddr, u16) {
    let mut last_status = None;
    for attempt in 0..5 {
        let (listen_on, utility_addr) = free_addrs();
        let mut child = ChildGuard::new(
            proxy_command(forward_to, listen_on, utility_addr.port(), extra)
                .spawn()
                .unwrap(),
        );

        if wait_for_utility(utility_addr, &mut child).await {
            return (child, listen_on, utility_addr.port());
        }

        last_status = Some(match child.child().try_wait() {
            Ok(Some(status)) => status.to_string(),
            Ok(None) => "still running".to_owned(),
            Err(err) => err.to_string(),
        });
        time::sleep(Duration::from_millis(50 * (attempt + 1))).await;
    }
    panic!("proxy did not start after 5 attempts; last status: {last_status:?}");
}

async fn start_slow_upstream(delay: Duration) -> (SocketAddr, oneshot::Receiver<()>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (request_received_tx, request_received_rx) = oneshot::channel();

    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0_u8; 1024];
        let _ = stream.read(&mut buffer).await.unwrap();
        let _ = request_received_tx.send(());
        time::sleep(delay).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    (addr, request_received_rx, handle)
}

async fn read_framed_response(stream: &mut TcpStream) -> String {
    let response = time::timeout(Duration::from_secs(10), async {
        let mut response = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
        }

        let headers = String::from_utf8_lossy(&response);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0_u8; content_length];
        stream.read_exact(&mut body).await.unwrap();
        response.extend_from_slice(&body);
        response
    })
    .await
    .expect("timed out reading proxied response");
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn sigterm_waits_for_in_flight_requests_and_exits_cleanly() {
    let (upstream, request_received, upstream_handle) = start_slow_upstream(Duration::from_millis(500)).await;
    let (mut child, listen_on, _) = start_proxy_child(&format!("http://{upstream}"), &[]).await;

    // Deliberately omit `Connection: close` and keep the socket open while the
    // process shuts down. Graceful shutdown must close the connection itself.
    let mut client = TcpStream::connect(listen_on).await.unwrap();
    client
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    time::timeout(Duration::from_secs(5), request_received)
        .await
        .expect("proxy did not forward the in-flight request")
        .unwrap();
    assert_eq!(unsafe { libc::kill(child.child().id() as i32, libc::SIGTERM) }, 0);

    let response = read_framed_response(&mut client).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // `client` is still open here: the proxy must drain it and exit anyway.
    let status = child.wait_bounded(Duration::from_secs(10)).await;
    assert!(status.success(), "proxy exited with {status}");
    upstream_handle.await.unwrap();
}

#[tokio::test]
async fn sigterm_interrupts_incomplete_tls_handshake() {
    let dir = TempDir::new();
    let (cert, key) = write_self_signed_cert(&dir);
    let extra = vec![
        "--cert".to_owned(),
        cert.to_str().unwrap().to_owned(),
        "--key".to_owned(),
        key.to_str().unwrap().to_owned(),
    ];
    let (mut child, listen_on, _) = start_proxy_child("http://127.0.0.1:1", &extra).await;

    // Connect but never send a ClientHello: the listener must not park in the
    // TLS accept future where it cannot observe the shutdown signal.
    let mut client = TcpStream::connect(listen_on).await.unwrap();
    let mut byte = [0_u8; 1];
    assert!(
        time::timeout(Duration::from_millis(200), client.read(&mut byte))
            .await
            .is_err(),
        "incomplete TLS handshake should not produce a response"
    );

    assert_eq!(unsafe { libc::kill(child.child().id() as i32, libc::SIGTERM) }, 0);

    let read = time::timeout(Duration::from_secs(5), client.read(&mut byte))
        .await
        .expect("stalled TLS handshake kept the proxy alive after SIGTERM")
        .unwrap();
    assert_eq!(read, 0, "proxy did not close the stalled TLS connection");

    let status = child.wait_bounded(Duration::from_secs(10)).await;
    assert!(status.success(), "proxy exited with {status}");
}

#[tokio::test]
async fn readiness_check_requires_a_health_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut byte = [0_u8; 1];
        let _ = stream.read(&mut byte).await;
        // Hold the connection open without sending a health response.
        time::sleep(Duration::from_secs(5)).await;
    });
    let mut child = ChildGuard::new(Command::new("sleep").arg("30").spawn().unwrap());

    assert!(!wait_for_utility(addr, &mut child).await);

    accepted.abort();
}
