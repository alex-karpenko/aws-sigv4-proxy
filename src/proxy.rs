use crate::{
    client::{HttpsClient, create_https_client},
    config::Config,
    credentials::CachedCredentialsProvider,
    request_id,
    signals::ShutdownReceiver,
    signer::ProxySigner,
};
use aws_sigv4::http_request::{SignableBody, SignableRequest};
use http::{
    HeaderName, Request, Response, StatusCode, Uri,
    request::Parts,
    uri::{Authority, PathAndQuery, Scheme},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::Service,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    select,
    task::{self, JoinHandle},
    time,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tracing::{Instrument, debug, debug_span, error, info, warn};

#[derive(Debug, Clone)]
pub struct ProxyHandler {
    signer: ProxySigner,
    target_scheme: Scheme,
    target_authority: Authority,
    client: HttpsClient,
    request_timeout: Duration,
    request_id_header: HeaderName,
}

impl ProxyHandler {
    pub fn new(config: &Config, credentials_provider: CachedCredentialsProvider) -> anyhow::Result<Self> {
        let signer = ProxySigner::new(config, credentials_provider);
        let forward_to = config.forward_to.clone();
        let client = create_https_client(config)?;

        Ok(Self {
            signer,
            target_scheme: forward_to.scheme().unwrap().clone(),
            target_authority: forward_to.authority().unwrap().clone(),
            client,
            request_timeout: Duration::from_secs(config.request_timeout),
            request_id_header: config.request_id_header.clone(),
        })
    }

    async fn handle(self, parts: Parts, body: Bytes) -> anyhow::Result<Response<Full<Bytes>>> {
        let original_path_and_query = parts
            .uri
            .path_and_query()
            .unwrap_or(&PathAndQuery::from_static("/"))
            .clone();
        debug!(?original_path_and_query);

        let uri = Uri::builder()
            .scheme(self.target_scheme)
            .authority(self.target_authority)
            .path_and_query(original_path_and_query)
            .build()?;
        debug!(?uri);

        let headers = parts
            .headers
            .iter()
            .filter(|(n, _v)| *n != http::header::HOST)
            .collect::<Vec<_>>();
        debug!(?headers);

        let method = parts.method;
        let signable_request = SignableRequest::new(
            method.as_str(),
            uri.to_string(),
            headers
                .iter()
                .map(|(k, v)| (k.as_str(), std::str::from_utf8(v.as_bytes()).unwrap())),
            SignableBody::Bytes(&body),
        )?;
        debug!(?signable_request);

        // Sign and then apply the signature to the request.
        let signing_instructions = self.signer.sign(signable_request).await?;
        let mut signed_request = headers
            .iter()
            .fold(http::Request::builder(), |b, (n, v)| b.header(*n, *v))
            .uri(uri)
            .method(method)
            .body(Full::<Bytes>::from(body))?;

        signing_instructions.apply_to_request_http1x(&mut signed_request);
        debug!(?signed_request);

        match time::timeout(self.request_timeout, async {
            let response = self.client.request(signed_request).await?;
            let (parts, body) = response.into_parts();
            let bytes = body.collect().await?.to_bytes();
            Ok::<_, anyhow::Error>(Response::from_parts(parts, Full::new(bytes)))
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                warn!("Upstream request timed out");
                error_response(StatusCode::GATEWAY_TIMEOUT)
            }
        }
    }
}

fn error_response(status: StatusCode) -> anyhow::Result<Response<Full<Bytes>>> {
    Ok(Response::builder()
        .status(status)
        .header(http::header::CONTENT_LENGTH, 0)
        .body(Full::new(Bytes::new()))?)
}

impl Service<Request<Incoming>> for ProxyHandler {
    type Response = Response<Full<Bytes>>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        let handler = self.clone();
        let (parts, body) = req.into_parts();
        let request_id_header = handler.request_id_header.clone();
        let request_id = request_id::from_headers(&parts.headers, &request_id_header);
        let span = debug_span!("request", request_id = %request_id);

        Box::pin(
            async move {
                let response = async {
                    let body = match time::timeout(handler.request_timeout, body.collect()).await {
                        Ok(result) => result?.to_bytes(),
                        Err(_) => {
                            warn!("Timed out reading request body");
                            return error_response(StatusCode::REQUEST_TIMEOUT);
                        }
                    };

                    match handler.handle(parts, body).await {
                        Ok(response) => Ok(response),
                        Err(err) => {
                            error!(error = ?err, "Failed to handle request");
                            error_response(StatusCode::INTERNAL_SERVER_ERROR)
                        }
                    }
                }
                .await;

                response.map(|mut response| {
                    request_id::set_header(&mut response, &request_id_header, &request_id);
                    response
                })
            }
            .instrument(span),
        )
    }
}

pub async fn listener(
    cfg: &Config,
    credentials_provider: CachedCredentialsProvider,
    mut rx: ShutdownReceiver,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let req_handler = Arc::new(ProxyHandler::new(cfg, credentials_provider)?);
    let tcp_listener = TcpListener::bind(cfg.listen_on).await?;
    let tls_acceptor = if let (Some(cert), Some(key)) = (cfg.cert.clone(), cfg.key.clone()) {
        let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(key)?;
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));
        Some(acceptor)
    } else {
        None
    };

    let task = task::spawn(async move {
        let cloned_rx = rx.clone();
        info!("Proxy listener started");

        loop {
            select! {
                accepted = tcp_listener.accept() => {
                    let (stream, addr) = accepted?;
                    debug!(from=%addr, "accepted connection");

                    let handler = req_handler.clone();
                    let rx = cloned_rx.clone();

                    if let Some(tls_acceptor) = tls_acceptor.clone() {
                        let stream = tls_acceptor.accept(stream).await;
                        let stream = match stream {
                            Ok(stream) => stream,
                            Err(err) => {
                                warn!(error = ?err, "Error accepting TLS connection");
                                continue;
                            }
                        };

                        let io = TokioIo::new(stream);
                        task::spawn(async move {
                            let _shutdown_guard = rx.has_changed(); // Guard to wait on request completion after shutdown signal
                            if let Err(err) = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .serve_connection(io, handler)
                                .await
                            {
                                error!(error = ?err, "Error serving connection");
                            }
                        });
                    } else {
                        let io = TokioIo::new(stream);
                        task::spawn(async move {
                            let _shutdown_guard = rx.has_changed(); // Guard to wait on request completion after shutdown signal
                            if let Err(err) = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .serve_connection(io, handler)
                                .await
                            {
                                error!(error = ?err, "Error serving connection");
                            }
                        });
                    }
                }
                _ = rx.changed() => {
                    debug!("shutdown signal received");
                    drop(tcp_listener);
                    break;
                }
            }
        }

        Ok(())
    });

    Ok(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Config, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT},
        credentials::CachedCredentialsProvider,
        tests::LocalStack,
    };
    use aws_config::{BehaviorVersion, SdkConfig};
    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use aws_sdk_s3::primitives::{ByteStream, SdkBody};
    use http::Method;
    use rustls::crypto::CryptoProvider;
    use std::{
        io::{Read, Write},
        net::{Shutdown, SocketAddr},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{OnceCell, watch},
    };
    use uuid::Uuid;

    async fn init() {
        static INITED: OnceCell<()> = OnceCell::const_new();

        INITED
            .get_or_init(async || {
                tracing_subscriber::fmt::init();
                let _ = CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider());
            })
            .await;
    }

    async fn init_localstack() -> anyhow::Result<SdkConfig> {
        static INITED: OnceCell<LocalStack> = OnceCell::const_new();

        let stack = INITED
            .get_or_init(async || LocalStack::new("test", &["sts", "s3", "es"]).await.unwrap())
            .await;

        Ok(stack.get_aws_config().await)
    }

    fn get_raw_test_config(forward_to: impl Into<String>, service: Option<String>, region: Option<String>) -> Config {
        Config {
            forward_to: forward_to.into().parse().unwrap(),
            service,
            region,
            assume_role: None,
            listen_on: "127.0.0.1:8080".parse().unwrap(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            signature_lifetime: None,
            no_verify_ssl: false,
            ca: None,
            cert: None,
            key: None,
            utility_port: 9090,
            request_id_header: crate::request_id::parse_header_name(crate::request_id::REQUEST_ID_HEADER).unwrap(),
        }
    }

    fn free_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    fn start_slow_upstream(delay: Duration) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf);
                std::thread::sleep(delay);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        addr
    }

    fn start_echo_upstream() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        addr
    }

    async fn start_proxy(config: &Config) -> (watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
        let credentials = Credentials::new("test", "test", None, None, "test");
        let provider = SharedCredentialsProvider::new(credentials);
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .credentials_provider(provider.clone())
            .load()
            .await;
        let cached_provider = CachedCredentialsProvider::new(&aws_config, provider).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = listener(config, cached_provider, shutdown_rx).await.unwrap();
        (shutdown_tx, handle)
    }

    async fn read_response(stream: &mut TcpStream) -> String {
        let mut response = Vec::new();
        time::timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    fn header_value(response: &str, name: &str) -> Option<String> {
        response.lines().find_map(|line| {
            let (header, value) = line.split_once(':')?;
            header.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
        })
    }

    pub async fn get_test_local_config(
        service: Option<String>,
        region: Option<String>,
    ) -> anyhow::Result<(Config, SdkConfig)> {
        let aws_config = init_localstack().await?;
        let forward_to = aws_config.endpoint_url().unwrap().to_string();
        let config = get_raw_test_config(forward_to, service, region);
        let config = config.apply_aws_config(&aws_config).await?;

        Ok((config, aws_config))
    }

    async fn setup_test_s3(
        config: &SdkConfig,
        bucket_name: &str,
        key: &str,
        body: ByteStream,
    ) -> anyhow::Result<aws_sdk_s3::Client> {
        let s3_client_config: aws_sdk_s3::Config = aws_sdk_s3::Config::from(config)
            .to_builder()
            .force_path_style(true)
            .build();
        let client = aws_sdk_s3::Client::from_conf(s3_client_config);

        client.create_bucket().bucket(bucket_name).send().await?;
        client
            .put_object()
            .bucket(bucket_name)
            .key(key)
            .body(body)
            .send()
            .await?;

        Ok(client)
    }

    #[tokio::test]
    async fn test_upstream_timeout_returns_504() {
        init().await;

        let upstream_addr = start_slow_upstream(Duration::from_secs(3));
        let mut config = get_raw_test_config(
            format!("http://{upstream_addr}"),
            Some("s3".to_string()),
            Some("us-east-1".to_string()),
        );
        config.listen_on = free_addr();
        config.request_timeout = 1;
        config.connect_timeout = 1;

        let (_shutdown_tx, handle) = start_proxy(&config).await;

        let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 504 Gateway Timeout"), "{response}");

        handle.abort();
    }

    #[tokio::test]
    async fn test_incomplete_body_returns_408() {
        init().await;

        let upstream_addr = start_slow_upstream(Duration::from_secs(3));
        let mut config = get_raw_test_config(
            format!("http://{upstream_addr}"),
            Some("s3".to_string()),
            Some("us-east-1".to_string()),
        );
        config.listen_on = free_addr();
        config.request_timeout = 1;

        let (_shutdown_tx, handle) = start_proxy(&config).await;

        let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial")
            .await
            .unwrap();

        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 408 Request Timeout"), "{response}");

        handle.abort();
    }

    #[tokio::test]
    async fn test_request_id_is_echoed_in_response() {
        init().await;

        let upstream_addr = start_echo_upstream();
        let mut config = get_raw_test_config(
            format!("http://{upstream_addr}"),
            Some("s3".to_string()),
            Some("us-east-1".to_string()),
        );
        config.listen_on = free_addr();

        let (_shutdown_tx, handle) = start_proxy(&config).await;

        let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: client-request-123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert_eq!(
            header_value(&response, "x-request-id").as_deref(),
            Some("client-request-123")
        );

        let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let generated_id = header_value(&response, "x-request-id").expect("request ID header is missing");
        assert!(Uuid::parse_str(&generated_id).is_ok(), "{generated_id}");

        handle.abort();
    }

    #[tokio::test]
    async fn test_custom_request_id_header_is_echoed_in_response() {
        init().await;

        let upstream_addr = start_echo_upstream();
        let mut config = get_raw_test_config(
            format!("http://{upstream_addr}"),
            Some("s3".to_string()),
            Some("us-east-1".to_string()),
        );
        config.listen_on = free_addr();
        config.request_id_header = request_id::parse_header_name("X-Correlation-Id").unwrap();

        let (_shutdown_tx, handle) = start_proxy(&config).await;

        let mut stream = TcpStream::connect(config.listen_on).await.unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Correlation-Id: custom-id-456\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert_eq!(
            header_value(&response, "x-correlation-id").as_deref(),
            Some("custom-id-456")
        );

        handle.abort();
    }

    #[tokio::test]
    async fn test_s3_get_local() {
        const BUCKET_NAME: &str = "test-bucket";
        const FILE_NAME: &str = "some-file-name";

        init().await;

        let (config, aws_config) = get_test_local_config(Some("s3".to_string()), None).await.unwrap();
        let provider = config.get_credentials_provider(&aws_config).await;
        let credentials_provider = CachedCredentialsProvider::new(&aws_config, provider).unwrap();

        let endpoint = aws_config.endpoint_url().unwrap();
        let body = ByteStream::new(SdkBody::from("test-body"));
        let _s3_client = setup_test_s3(&aws_config, BUCKET_NAME, FILE_NAME, body).await.unwrap();

        let (parts, body) = http::Request::builder()
            .uri(format!("{endpoint}/{BUCKET_NAME}/{FILE_NAME}"))
            .method(Method::GET)
            .body(Bytes::default())
            .unwrap()
            .into_parts();

        let proxy = ProxyHandler::new(&config, credentials_provider).unwrap();
        let resp = proxy.handle(parts, body).await.unwrap();
        assert_eq!(resp.status(), 200);

        let (parts, body) = resp.into_parts();
        assert_eq!(parts.status, 200);

        let bytes = body.collect().await.unwrap().to_bytes();
        assert!(!bytes.is_empty());

        assert_eq!(bytes, "test-body");
    }
}
