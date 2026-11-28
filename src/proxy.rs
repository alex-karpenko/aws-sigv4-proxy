use crate::{
    client::{HttpsClient, create_https_client},
    config::Config,
    credentials::CachedCredentialsProvider,
    request_id,
    signals::{ShutdownReceiver, wait_for_shutdown},
    signer::ProxySigner,
};
use aws_sigv4::http_request::{SignableBody, SignableRequest};
use http::{
    HeaderMap, HeaderName, Request, Response, StatusCode, Uri,
    request::Parts,
    uri::{Authority, PathAndQuery, Scheme},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    rt::{Read, Write},
    server::conn::http1,
    service::Service,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{collections::HashSet, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    select,
    sync::Semaphore,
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

/// Maximum time a single TLS handshake may remain incomplete.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of concurrent TLS handshakes; excess connections are closed.
pub const MAX_PENDING_TLS_HANDSHAKES: usize = 64;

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
            .scheme(self.target_scheme.clone())
            .authority(self.target_authority.clone())
            .path_and_query(original_path_and_query.clone())
            .build()?;
        debug!(?uri);

        // Hop-by-hop headers must not be forwarded to the upstream: they apply
        // only to this connection. Names listed in `Connection` are hop-by-hop
        // as well, per RFC 9110.
        let connection_tokens = connection_options(&parts.headers);
        let headers = parts
            .headers
            .iter()
            .filter(|(name, _value)| {
                // The caller's credentials must never leak into the re-signed
                // request. The signer adds a session token only when the proxy's
                // own credentials are temporary.
                name.as_str() != http::header::HOST.as_str()
                    && name.as_str() != http::header::AUTHORIZATION.as_str()
                    && name.as_str() != "x-amz-security-token"
                    && is_forwardable_header(name, &connection_tokens)
            })
            .collect::<Vec<_>>();
        debug!(?headers);

        let method = parts.method;
        let is_head_request = method == http::Method::HEAD;
        // S3's canonical request encodes raw path bytes such as `=` once. The
        // upstream must still receive the original URI so the object key is
        // unchanged; only the signer sees the canonical form.
        let signing_uri = self.signer.canonicalize_path_and_query(&original_path_and_query)?;
        let signable_request = SignableRequest::new(
            method.as_str(),
            format!("{}://{}{}", self.target_scheme, self.target_authority, signing_uri),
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
            let (mut parts, body) = response.into_parts();

            // The same caveat applies to responses: only `chunked` framing is
            // decoded by Hyper. Compressed bytes must not be relabelled as the
            // identity body. HEAD and 304 responses carry no body, so their
            // transfer codings merely describe the corresponding GET and are
            // safe to drop along with the hop-by-hop header.
            if !is_head_request && parts.status != StatusCode::NOT_MODIFIED {
                let codings = remaining_transfer_codings(&parts.headers);
                if !codings.is_empty() {
                    warn!(?codings, "Rejecting upstream response with unsupported transfer coding");
                    return error_response_with_body(
                        StatusCode::BAD_GATEWAY,
                        &format!("unsupported upstream transfer coding: {}", codings.join(", ")),
                    );
                }
            }

            let bytes = body.collect().await?.to_bytes();
            strip_hop_by_hop_headers(&mut parts.headers);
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

/// Returns transfer codings that Hyper does not decode from the body.
///
/// Hyper removes `chunked` framing from HTTP/1 messages, but any earlier
/// coding (for example `gzip`) is still applied to the collected bytes. Those
/// bytes cannot be forwarded as an identity body.
fn remaining_transfer_codings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(http::header::TRANSFER_ENCODING)
        .iter()
        .flat_map(|value| match value.to_str() {
            Ok(value) => value
                .split(',')
                .map(|coding| coding.split(';').next().unwrap_or(coding).trim().to_ascii_lowercase())
                .collect::<Vec<_>>(),
            Err(_) => vec!["<invalid>".to_owned()],
        })
        // RFC 9112 requires recipients to ignore a reasonable number of empty
        // list elements; Hyper already ignores them when framing the body.
        .filter(|coding| !coding.is_empty() && coding != "chunked")
        .collect()
}

/// Returns the header names listed in `Connection` headers, lowercased.
fn connection_options(headers: &HeaderMap) -> HashSet<String> {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .collect()
}

fn is_forwardable_header(name: &HeaderName, connection_tokens: &HashSet<String>) -> bool {
    !is_hop_by_hop(name.as_str()) && !connection_tokens.contains(name.as_str())
}

/// Removes hop-by-hop headers from an upstream response before it is sent to
/// the client. Otherwise an upstream `Connection: close` would also close the
/// client-facing connection.
fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let connection_tokens = connection_options(headers);
    // `HeaderMap::drain` yields `None` for every value after the first one
    // with the same name, so iterate by borrow to preserve repeated headers.
    let retained = headers
        .iter()
        .filter(|(name, _)| is_forwardable_header(name, &connection_tokens))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect::<Vec<_>>();
    headers.clear();
    for (name, value) in retained {
        headers.append(name, value);
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn error_response(status: StatusCode) -> anyhow::Result<Response<Full<Bytes>>> {
    error_response_with_body(status, "")
}

fn error_response_with_body(status: StatusCode, message: &str) -> anyhow::Result<Response<Full<Bytes>>> {
    Ok(Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CONTENT_LENGTH, message.len())
        .body(Full::new(Bytes::copy_from_slice(message.as_bytes())))?)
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
                    // Decide from the headers before collecting the body. RFC 9112
                    // recommends 501 for an unsupported request transfer coding,
                    // and clients must not have to upload a body we will discard.
                    let codings = remaining_transfer_codings(&parts.headers);
                    if !codings.is_empty() {
                        warn!(?codings, "Rejecting request with unsupported transfer coding");
                        return error_response_with_body(
                            StatusCode::NOT_IMPLEMENTED,
                            &format!("unsupported transfer coding: {}", codings.join(", ")),
                        );
                    }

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

async fn serve_connection<I>(io: I, handler: Arc<ProxyHandler>, mut rx: ShutdownReceiver)
where
    I: Read + Write + Unpin + Send + 'static,
{
    let mut connection = Box::pin(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .serve_connection(io, handler),
    );
    select! {
        result = &mut connection => {
            if let Err(err) = result {
                error!(error = ?err, "Error serving connection");
            }
        }
        _ = wait_for_shutdown(&mut rx) => {
            debug!("shutdown signal received; draining connection");
            connection.as_mut().graceful_shutdown();
            if let Err(err) = connection.await {
                error!(error = ?err, "Error serving connection");
            }
        }
    }
}

async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    handshake_timeout: Duration,
    rx: &mut ShutdownReceiver,
) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    select! {
        result = time::timeout(handshake_timeout, acceptor.accept(stream)) => {
            match result {
                Ok(Ok(stream)) => Some(stream),
                Ok(Err(err)) => {
                    warn!(error = ?err, "Error accepting TLS connection");
                    None
                }
                Err(_) => {
                    warn!("TLS handshake timed out; closing connection");
                    None
                }
            }
        }
        _ = wait_for_shutdown(rx) => {
            debug!("shutdown signal received during TLS handshake");
            None
        }
    }
}

pub async fn listener(
    cfg: &Config,
    credentials_provider: CachedCredentialsProvider,
    rx: ShutdownReceiver,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let tcp_listener = TcpListener::bind(cfg.listen_on).await?;
    listener_with_tcp_listener(cfg, credentials_provider, rx, tcp_listener).await
}

/// Starts the proxy on an already-bound listener.
///
/// Tests bind `127.0.0.1:0` themselves so the reserved port cannot be stolen
/// while AWS configuration is loading.
pub async fn listener_with_tcp_listener(
    cfg: &Config,
    credentials_provider: CachedCredentialsProvider,
    mut rx: ShutdownReceiver,
    tcp_listener: TcpListener,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let req_handler = Arc::new(ProxyHandler::new(cfg, credentials_provider)?);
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
    let pending_handshakes = Arc::new(Semaphore::new(MAX_PENDING_TLS_HANDSHAKES));

    let task = task::spawn(async move {
        let cloned_rx = rx.clone();
        info!("Proxy listener started");

        loop {
            select! {
                accepted = tcp_listener.accept() => {
                    let (stream, addr) = accepted?;
                    debug!(from=%addr, "accepted connection");

                    let handler = req_handler.clone();
                    let mut rx = cloned_rx.clone();

                    if let Some(tls_acceptor) = tls_acceptor.clone() {
                        let permit = match pending_handshakes.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                warn!(from=%addr, "Too many pending TLS handshakes; closing connection");
                                continue;
                            }
                        };

                        task::spawn(async move {
                            let Some(stream) =
                                accept_tls(&tls_acceptor, stream, TLS_HANDSHAKE_TIMEOUT, &mut rx).await
                            else {
                                return;
                            };
                            drop(permit);

                            serve_connection(TokioIo::new(stream), handler, rx).await;
                        });
                    } else {
                        task::spawn(serve_connection(TokioIo::new(stream), handler, rx));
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
    use crate::{config::Config, credentials::CachedCredentialsProvider};
    use aws_config::BehaviorVersion;
    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use http::HeaderValue;
    use rcgen::generate_simple_self_signed;
    use rustls::{crypto::CryptoProvider, pki_types::PrivatePkcs8KeyDer};
    use std::{
        io::{Read, Write},
        net::{Shutdown, SocketAddr},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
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

    fn get_raw_test_config(forward_to: impl Into<String>, service: Option<String>, region: Option<String>) -> Config {
        Config::for_tests(forward_to, service.as_deref(), region.as_deref())
    }

    fn start_slow_upstream(delay: Duration) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf);
                std::thread::sleep(delay);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        addr
    }

    async fn start_proxy(config: &mut Config) -> (watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.listen_on = tcp_listener.local_addr().unwrap();

        let credentials = Credentials::new("test", "test", None, None, "test");
        let provider = SharedCredentialsProvider::new(credentials);
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .credentials_provider(provider.clone())
            .load()
            .await;
        let cached_provider = CachedCredentialsProvider::new(&aws_config, provider).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = listener_with_tcp_listener(config, cached_provider, shutdown_rx, tcp_listener)
            .await
            .unwrap();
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

    #[test]
    fn detects_transfer_codings_left_on_the_body() {
        let mut headers = HeaderMap::new();
        assert!(remaining_transfer_codings(&headers).is_empty());

        headers.insert(http::header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        assert!(remaining_transfer_codings(&headers).is_empty());

        headers.insert(http::header::TRANSFER_ENCODING, HeaderValue::from_static(" , chunked"));
        assert!(remaining_transfer_codings(&headers).is_empty());

        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("gzip, chunked"),
        );
        assert_eq!(remaining_transfer_codings(&headers), ["gzip"]);

        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("gzip, , chunked"),
        );
        assert_eq!(remaining_transfer_codings(&headers), ["gzip"]);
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
        config.request_timeout = 1;
        config.connect_timeout = 1;

        let (_shutdown_tx, handle) = start_proxy(&mut config).await;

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
        config.request_timeout = 1;

        let (_shutdown_tx, handle) = start_proxy(&mut config).await;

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

        let (_shutdown_tx, handle) = start_proxy(&mut config).await;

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
        config.request_id_header = request_id::parse_header_name("X-Correlation-Id").unwrap();

        let (_shutdown_tx, handle) = start_proxy(&mut config).await;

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
    async fn tls_handshake_timeout_closes_stalled_connection() {
        init().await;

        let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_shutdown_tx, mut rx) = watch::channel(false);

        let server = task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            accept_tls(&acceptor, stream, Duration::from_millis(200), &mut rx).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0_u8; 1];
        assert!(
            time::timeout(Duration::from_millis(100), client.read(&mut byte))
                .await
                .is_err(),
            "stalled handshake should not produce a response"
        );

        let read = time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .expect("handshake deadline did not close the connection")
            .unwrap();
        assert_eq!(read, 0, "expected the stalled connection to be closed");
        assert!(server.await.unwrap().is_none());
    }
}
