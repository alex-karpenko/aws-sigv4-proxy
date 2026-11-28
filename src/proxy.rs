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
    HeaderMap, HeaderName, Request, Response, StatusCode, Uri,
    request::Parts,
    uri::{Authority, PathAndQuery, Scheme},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    service::Service,
};
use hyper_util::rt::TokioIo;
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    select,
    task::{self, JoinHandle, JoinSet},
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
        Config::parse_forward_to(&config.forward_to.to_string()).map_err(anyhow::Error::msg)?;
        let signer = ProxySigner::new(config, credentials_provider)?;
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

    async fn handle(self, mut parts: Parts, body: Bytes) -> anyhow::Result<Response<Full<Bytes>>> {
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

        // Authentication belongs to this proxy. Never reuse a caller's signing material.
        for name in [
            "host",
            "authorization",
            "x-amz-date",
            "x-amz-security-token",
            "x-amz-content-sha256",
        ] {
            parts.headers.remove(name);
        }
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| Ok((name.as_str(), std::str::from_utf8(value.as_bytes())?)))
            .collect::<Result<Vec<_>, std::str::Utf8Error>>()?;

        let method = parts.method;
        let signable_request = SignableRequest::new(
            method.as_str(),
            uri.to_string(),
            headers.iter().copied(),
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

        let response = self.client.request(signed_request).await?;
        let (mut parts, body) = response.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        let bytes = body.collect().await?.to_bytes();
        Ok(Response::from_parts(parts, Full::new(bytes)))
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
        let (mut parts, body) = req.into_parts();
        let request_id_header = handler.request_id_header.clone();
        let request_id = request_id::from_headers(&parts.headers, &request_id_header);
        let span = debug_span!("request", request_id = %request_id);

        Box::pin(
            async move {
                let response = async {
                    strip_hop_by_hop(&mut parts.headers);
                    parts
                        .headers
                        .insert(request_id_header.clone(), http::HeaderValue::from_str(&request_id)?);
                    if parts
                        .headers
                        .values()
                        .any(|value| std::str::from_utf8(value.as_bytes()).is_err())
                    {
                        return error_response(StatusCode::BAD_REQUEST);
                    }
                    if parts.headers.get("content-encoding").is_some_and(|value| {
                        value
                            .as_bytes()
                            .split(|b| *b == b',')
                            .any(|v| v.trim_ascii().eq_ignore_ascii_case(b"aws-chunked"))
                    }) {
                        return error_response(StatusCode::BAD_REQUEST);
                    }
                    let body = match time::timeout(handler.request_timeout, body.collect()).await {
                        Ok(Ok(result)) => result.to_bytes(),
                        Ok(Err(err)) => {
                            warn!(error = ?err, "Invalid request body");
                            return error_response(StatusCode::BAD_REQUEST);
                        }
                        Err(_) => {
                            warn!("Timed out reading request body");
                            return error_response(StatusCode::REQUEST_TIMEOUT);
                        }
                    };

                    match time::timeout(handler.request_timeout, handler.handle(parts, body)).await {
                        Ok(Ok(response)) => Ok(response),
                        Err(_) => error_response(StatusCode::GATEWAY_TIMEOUT),
                        Ok(Err(err)) => {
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

/// Removes connection-specific fields before signing or forwarding a message.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let nominated = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

pub async fn listener(
    cfg: &Config,
    credentials_provider: CachedCredentialsProvider,
    rx: ShutdownReceiver,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let socket = TcpListener::bind(cfg.listen_on).await?;
    listener_with_tcp(cfg, credentials_provider, rx, socket).await
}

/// Starts a listener using an already-bound socket, including an OS-assigned port.
pub async fn listener_with_tcp(
    cfg: &Config,
    credentials_provider: CachedCredentialsProvider,
    mut rx: ShutdownReceiver,
    tcp_listener: TcpListener,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let req_handler = Arc::new(ProxyHandler::new(cfg, credentials_provider)?);
    let tls_acceptor = if let (Some(cert), Some(key)) = (&cfg.cert, &cfg.key) {
        let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(key)?;
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        Some(TlsAcceptor::from(Arc::new(tls_config)))
    } else if cfg.cert.is_some() || cfg.key.is_some() {
        anyhow::bail!("both certificate and private key are required");
    } else {
        None
    };
    let handshake_timeout = Duration::from_secs(cfg.connect_timeout);
    let local_addr = tcp_listener.local_addr()?;

    Ok(task::spawn(async move {
        let mut connections = JoinSet::new();
        info!(listen_on = %local_addr, "Proxy listener started");
        loop {
            select! {
                biased;
                _ = rx.changed() => break,
                accepted = tcp_listener.accept() => {
                    let (stream, _) = accepted?;
                    let handler = req_handler.clone();
                    let mut rx = rx.clone();
                    let tls_acceptor = tls_acceptor.clone();
                    connections.spawn(async move {
                        if let Some(acceptor) = tls_acceptor {
                            let result = select! {
                                biased;
                                _ = rx.changed() => return,
                                result = time::timeout(handshake_timeout, acceptor.accept(stream)) => result,
                            };
                            match result {
                                Ok(Ok(stream)) => crate::signals::serve_connection(TokioIo::new(stream), handler, rx).await,
                                result => warn!(error = ?result, "TLS handshake failed or timed out"),
                            }
                        } else {
                            crate::signals::serve_connection(TokioIo::new(stream), handler, rx).await;
                        }
                    });
                }
                Some(result) = connections.join_next() => {
                    if let Err(err) = result { error!(error = ?err, "Connection task failed"); }
                }
            }
        }
        drop(tcp_listener);
        while let Some(result) = connections.join_next().await {
            if let Err(err) = result {
                error!(error = ?err, "Connection task failed during shutdown");
            }
        }
        Ok(())
    }))
}
