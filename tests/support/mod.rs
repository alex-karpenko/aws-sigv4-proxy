#![allow(dead_code)] // Shared by integration targets that use different fixture subsets.

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
use aws_sigv4_proxy::{
    client::{HttpsClient, create_https_client},
    config::Config,
    credentials::CachedCredentialsProvider,
    proxy,
};
use clap::Parser;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, rustls};

pub const REGION: &str = "us-east-1";
pub const DEADLINE: Duration = Duration::from_secs(10);
pub type CapturedRequest = Request<Bytes>;
pub type BufferedResponse = Response<Bytes>;

pub fn config(endpoint: impl AsRef<str>, service: &str) -> Config {
    let mut cfg = Config::parse_from([
        "test",
        "--forward-to",
        endpoint.as_ref(),
        "--service",
        service,
        "--region",
        REGION,
    ]);
    cfg.listen_on = "127.0.0.1:0".parse().unwrap();
    cfg
}

pub async fn aws_config(provider: SharedCredentialsProvider) -> SdkConfig {
    // Disable profile loading: these fixtures must never use a developer's AWS account.
    aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(REGION))
        .profile_files(
            aws_runtime::env_config::file::EnvConfigFiles::builder()
                .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                .build(),
        )
        .credentials_provider(provider)
        .load()
        .await
}

pub fn credentials() -> SharedCredentialsProvider {
    SharedCredentialsProvider::new(Credentials::new("test", "test", None, None, "integration-test"))
}

pub struct Server {
    pub addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Server {
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
    pub async fn stop(mut self) {
        self.signal_shutdown();
        timeout(DEADLINE, self.task.take().unwrap())
            .await
            .expect("server shutdown timed out")
            .unwrap()
            .unwrap();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.signal_shutdown();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub async fn start_proxy(cfg: &Config) -> Server {
    start_proxy_with_provider(cfg, &aws_config(credentials()).await, credentials()).await
}

pub async fn start_proxy_with_provider(cfg: &Config, sdk: &SdkConfig, provider: SharedCredentialsProvider) -> Server {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let cached = CachedCredentialsProvider::new(sdk, provider).unwrap();
    let task = proxy::listener_with_tcp(cfg, cached, rx, socket).await.unwrap();
    Server {
        addr,
        shutdown,
        task: Some(task),
    }
}

pub async fn start_utility(cfg: &Config) -> Server {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let task = aws_sigv4_proxy::utils::listener_with_tcp(cfg, rx, socket)
        .await
        .unwrap();
    Server {
        addr,
        shutdown,
        task: Some(task),
    }
}

pub struct Upstream {
    pub server: Server,
    pub requests: mpsc::UnboundedReceiver<CapturedRequest>,
}

impl Upstream {
    pub async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(CapturedRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        Self::start_with_tls(handler, None).await
    }

    pub async fn start_with_tls<F, Fut>(handler: F, tls: Option<Arc<rustls::ServerConfig>>) -> Self
    where
        F: Fn(CapturedRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (shutdown, mut rx) = watch::channel(false);
        let (tx, requests) = mpsc::unbounded_channel();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => break,
                    accepted = socket.accept() => {
                        let (stream, _) = accepted?;
                        let tx = tx.clone();
                        let handler = handler.clone();
                        let mut rx = rx.clone();
                        let tls = tls.clone();
                        connections.spawn(async move {
                            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                                let tx = tx.clone();
                                let handler = handler.clone();
                                async move {
                                    let (parts, body) = req.into_parts();
                                    let body = body.collect().await?.to_bytes();
                                    let request = Request::from_parts(parts, body);
                                    tx.send(request.clone()).unwrap();
                                    Ok::<_, anyhow::Error>(handler(request).await)
                                }
                            });
                            if let Some(tls) = tls {
                                let stream = tokio::select! {
                                    _ = rx.changed() => return,
                                    result = TlsAcceptor::from(tls).accept(stream) => match result { Ok(s) => s, Err(_) => return },
                                };
                                aws_sigv4_proxy::signals::serve_connection(TokioIo::new(stream), service, rx).await;
                            } else {
                                aws_sigv4_proxy::signals::serve_connection(TokioIo::new(stream), service, rx).await;
                            }
                        });
                    }
                    Some(result) = connections.join_next() => { result.unwrap(); }
                }
            }
            drop(socket);
            while let Some(result) = connections.join_next().await {
                result.unwrap();
            }
            Ok(())
        });
        Self {
            server: Server {
                addr,
                shutdown,
                task: Some(task),
            },
            requests,
        }
    }

    pub async fn echo() -> Self {
        Self::start(|req| async move { Response::new(Full::new(req.into_body())) }).await
    }
    pub async fn next_request(&mut self) -> CapturedRequest {
        timeout(DEADLINE, self.requests.recv())
            .await
            .expect("no request reached upstream")
            .unwrap()
    }
    pub async fn stop(self) {
        self.server.stop().await;
    }
}

pub fn client() -> HttpsClient {
    create_https_client(&config("http://localhost", "s3")).unwrap()
}

pub async fn send(client: &HttpsClient, request: Request<Full<Bytes>>) -> BufferedResponse {
    timeout(DEADLINE, async {
        let response = client.request(request).await.unwrap();
        let (parts, body) = response.into_parts();
        Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
    })
    .await
    .expect("HTTP request timed out")
}

pub async fn request(
    server: &Server,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> BufferedResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{}{path}", server.endpoint()));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    send(&client(), builder.body(Full::new(body.into())).unwrap()).await
}

pub async fn raw_request(addr: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    timeout(DEADLINE, async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .expect("raw HTTP request timed out")
}

pub struct TestTls {
    pub files: tempfile::TempDir,
    pub server: Arc<rustls::ServerConfig>,
    pub client: Arc<rustls::ClientConfig>,
}

impl TestTls {
    pub fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let files = tempfile::tempdir().unwrap();
        std::fs::write(files.path().join("cert.pem"), cert.cert.pem()).unwrap();
        std::fs::write(files.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            files,
            server: Arc::new(server),
            client: Arc::new(client),
        }
    }
    pub fn apply(&self, cfg: &mut Config) {
        cfg.cert = Some(self.files.path().join("cert.pem"));
        cfg.key = Some(self.files.path().join("key.pem"));
    }
}
