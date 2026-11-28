#![allow(dead_code)]

pub mod localstack;

use aws_config::BehaviorVersion;
use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
use aws_sigv4_proxy::{config::Config, credentials::CachedCredentialsProvider, proxy};
use clap::Parser;
use http::{HeaderValue, Request, Response, StatusCode, header::CONNECTION, request::Parts};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time,
};

pub struct CapturedRequest {
    pub parts: Parts,
    pub body: Bytes,
}

pub fn free_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

pub fn test_config(forward_to: impl Into<String>) -> Config {
    let forward_to = forward_to.into();
    let mut config = Config::parse_from([
        "test",
        "--forward-to",
        forward_to.as_str(),
        "--service",
        "s3",
        "--region",
        "us-east-1",
    ]);
    config.listen_on = free_addr();
    config
}

pub async fn start_proxy(config: &Config) -> (watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
    let provider = SharedCredentialsProvider::new(Credentials::new("test", "test", None, None, "test"));
    start_proxy_with_provider(config, provider).await
}

pub async fn start_proxy_with_provider(
    config: &Config,
    provider: SharedCredentialsProvider,
) -> (watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
    let aws_config = aws_config::defaults(BehaviorVersion::latest())
        .credentials_provider(provider.clone())
        .load()
        .await;
    let credentials_provider = CachedCredentialsProvider::new(&aws_config, provider).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = proxy::listener(config, credentials_provider, shutdown_rx)
        .await
        .unwrap();
    (shutdown_tx, handle)
}

/// Starts an upstream that records every request and replies with a fixed response.
pub async fn start_capture_upstream(
    status: StatusCode,
    body: &'static str,
) -> (
    SocketAddr,
    mpsc::Receiver<CapturedRequest>,
    JoinHandle<anyhow::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(256);

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await?;
            let tx = tx.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    async move {
                        let (parts, incoming) = req.into_parts();
                        let captured_body = incoming.collect().await.unwrap().to_bytes();
                        tx.send(CapturedRequest {
                            parts,
                            body: captured_body,
                        })
                        .await
                        .ok();

                        let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                        *response.status_mut() = status;
                        response
                            .headers_mut()
                            .insert(CONNECTION, HeaderValue::from_static("close"));
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
        #[allow(unreachable_code)]
        Ok(())
    });

    (addr, rx, handle)
}

pub async fn send_raw(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    let read = time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    assert!(
        read.is_ok(),
        "timed out reading response: {}",
        String::from_utf8_lossy(&response)
    );
    read.unwrap().unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

pub fn header_value(response: &str, name: &str) -> Option<String> {
    response.lines().find_map(|line| {
        let (header, value) = line.split_once(':')?;
        header.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
    })
}
