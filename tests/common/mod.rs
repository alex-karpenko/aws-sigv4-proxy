#![allow(dead_code)]

pub mod localstack;

use aws_config::BehaviorVersion;
use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
use aws_sigv4_proxy::{config::Config, credentials::CachedCredentialsProvider, proxy};
use clap::Parser;
use http::{HeaderValue, Request, Response, StatusCode, request::Parts};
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
    start_capture_upstream_with_headers(status, body, &[("connection", "close")]).await
}

/// Starts an upstream that records every request and replies with fixed headers.
pub async fn start_capture_upstream_with_headers(
    status: StatusCode,
    body: &'static str,
    headers: &[(&'static str, &'static str)],
) -> (
    SocketAddr,
    mpsc::Receiver<CapturedRequest>,
    JoinHandle<anyhow::Result<()>>,
) {
    let response_headers = headers
        .iter()
        .map(|(name, value)| (http::HeaderName::from_static(name), HeaderValue::from_static(value)))
        .collect::<Vec<_>>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(256);

    let handle = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await?;
            let tx = tx.clone();
            let response_headers = response_headers.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    let response_headers = response_headers.clone();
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
                        for (name, value) in response_headers {
                            response.headers_mut().append(name, value);
                        }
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

pub fn header_values(response: &str, name: &str) -> Vec<String> {
    response
        .lines()
        .filter_map(|line| {
            let (header, value) = line.split_once(':')?;
            header.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
        })
        .collect()
}

/// Raw HTTP/1.1 client that reads framed responses so multiple requests can be
/// sent over the same connection.
pub struct FramedClient {
    stream: TcpStream,
}

impl FramedClient {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
        }
    }

    pub async fn request(&mut self, request: &str) -> String {
        self.stream.write_all(request.as_bytes()).await.unwrap();

        let response = time::timeout(Duration::from_secs(5), async {
            let mut response = Vec::new();
            let mut byte = [0_u8; 1];
            loop {
                self.stream.read_exact(&mut byte).await.unwrap();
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
            self.stream.read_exact(&mut body).await.unwrap();
            response.extend_from_slice(&body);
            response
        })
        .await
        .expect("timed out reading framed response");
        String::from_utf8_lossy(&response).into_owned()
    }
}

/// Starts an upstream that validates the SigV4 signature over the request it
/// actually receives, including the forwarded host, method, path, query,
/// signed headers and body.
pub async fn start_signature_validating_upstream() -> (
    SocketAddr,
    mpsc::Receiver<CapturedRequest>,
    JoinHandle<anyhow::Result<()>>,
) {
    use aws_credential_types::Credentials;
    use aws_sigv4::{
        http_request::{
            PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
            UriPathNormalizationMode, sign,
        },
        sign::v4,
    };
    use aws_smithy_runtime_api::client::identity::Identity;
    use aws_smithy_types::{DateTime, date_time::Format};
    use std::{convert::TryFrom, time::SystemTime};

    fn parse_amz_date(value: &str) -> anyhow::Result<SystemTime> {
        anyhow::ensure!(value.len() == 16 && value.ends_with('Z'), "invalid x-amz-date: {value}");
        let iso = format!(
            "{}-{}-{}T{}:{}:{}Z",
            &value[0..4],
            &value[4..6],
            &value[6..8],
            &value[9..11],
            &value[11..13],
            &value[13..15]
        );
        Ok(SystemTime::try_from(DateTime::from_str(&iso, Format::DateTime)?)?)
    }

    /// Returns the recomputed payload checksum when the signature matches.
    fn signature_is_valid(parts: &Parts, body: &[u8]) -> Option<String> {
        let authorization = parts
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())?;
        let signed_headers = authorization
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|rest| rest.split(',').next())?;
        let signed_headers = signed_headers.split(';').collect::<Vec<_>>();
        let amz_date = parts.headers.get("x-amz-date").and_then(|value| value.to_str().ok())?;
        let host = parts
            .headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())?;
        let Ok(signing_time) = parse_amz_date(amz_date) else {
            return None;
        };

        let expiry = signing_time + Duration::from_secs(3600);
        let identity = Identity::new(
            Credentials::new("test", "test", None, Some(expiry), "test"),
            Some(expiry),
        );
        let mut settings = SigningSettings::default();
        settings.expires_in = Some(Duration::from_secs(30));
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        // Match the S3 SDK: sign the URI exactly as received.
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        let Ok(params) = v4::SigningParams::builder()
            .identity(&identity)
            .region("us-east-1")
            .name("s3")
            .time(signing_time)
            .settings(settings)
            .build()
        else {
            return None;
        };
        let params = params.into();

        let path_and_query = parts.uri.path_and_query().map(|value| value.as_str()).unwrap_or("/");
        let uri = format!("http://{host}{path_and_query}");
        let headers = parts.headers.iter().filter(|(name, _)| {
            signed_headers
                .iter()
                .any(|signed| signed.eq_ignore_ascii_case(name.as_str()))
        });
        let Ok(signable) = SignableRequest::new(
            parts.method.as_str(),
            &uri,
            headers.map(|(name, value)| (name.as_str(), std::str::from_utf8(value.as_bytes()).unwrap_or(""))),
            SignableBody::Bytes(body),
        ) else {
            return None;
        };
        let Ok((instructions, _)) = sign(signable, &params).map(|output| output.into_parts()) else {
            return None;
        };

        let authorization_matches = instructions
            .headers()
            .any(|(name, value)| name.eq_ignore_ascii_case("authorization") && value == authorization);
        if !authorization_matches {
            return None;
        }

        instructions
            .headers()
            .find(|(name, _)| name.eq_ignore_ascii_case("x-amz-content-sha256"))
            .map(|(_, value)| value.to_owned())
    }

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
                        let body = incoming.collect().await.unwrap().to_bytes();
                        let received_checksum = parts
                            .headers
                            .get("x-amz-content-sha256")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned);
                        let expected_checksum = signature_is_valid(&parts, &body);
                        // The SDK canonicalization replaces x-amz-content-sha256
                        // with the hash of the received body. Verify that the
                        // header on the wire matches that recomputed value.
                        let valid = expected_checksum.is_some() && expected_checksum == received_checksum;
                        tx.send(CapturedRequest { parts, body }).await.ok();

                        let response_body = if valid { "valid" } else { "invalid signature" };
                        let status = if valid { StatusCode::OK } else { StatusCode::FORBIDDEN };
                        let mut response = Response::new(Full::new(Bytes::from_static(response_body.as_bytes())));
                        *response.status_mut() = status;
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
