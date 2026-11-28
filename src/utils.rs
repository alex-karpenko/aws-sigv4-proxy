use std::net::SocketAddr;

use crate::{config::Config, request_id, signals::ShutdownReceiver};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::TcpListener,
    select,
    task::{self, JoinHandle},
};
use tracing::{Instrument, debug, debug_span, error, info};

async fn handler(req: Request<Incoming>) -> anyhow::Result<Response<Full<Bytes>>> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => health(),
        (&Method::GET, "/health") => health(),
        (&Method::GET, "/metrics") => metrics(),
        // Return "404 Not Found" for other routes.
        _ => {
            let mut not_found = Response::new(Full::from("Not found\n"));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            Ok(not_found)
        }
    }
}

#[inline]
fn health() -> anyhow::Result<Response<Full<Bytes>>> {
    Ok(Response::new(Full::from("OK\n")))
}

fn metrics() -> anyhow::Result<Response<Full<Bytes>>> {
    let mut response = Response::new(Full::from("Not yet implemented\n"));
    *response.status_mut() = StatusCode::NOT_IMPLEMENTED;
    Ok(response)
    // Implement metrics logic here
}

pub async fn listener(cfg: &Config, mut rx: ShutdownReceiver) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let addr = SocketAddr::new(cfg.listen_on.ip(), cfg.utility_port);
    let tcp_listener = TcpListener::bind(addr).await?;
    let request_id_header = cfg.request_id_header.clone();

    let task = task::spawn(async move {
        let cloned_rx = rx.clone();
        info!("Utility listener started");

        loop {
            select! {
                accepted = tcp_listener.accept() => {
                    let (stream, addr) = accepted?;
                    debug!(from=%addr, "accepted connection");

                    let rx = cloned_rx.clone();
                    let header_name = request_id_header.clone();
                    let io = TokioIo::new(stream);
                    task::spawn(async move {
                        let _shutdown_guard = rx.has_changed(); // Guard to wait on request completion after shutdown signal
                        let service = service_fn(move |req: Request<Incoming>| {
                            let header_name = header_name.clone();
                            let request_id = request_id::from_headers(req.headers(), &header_name);
                            let span = debug_span!("request", request_id = %request_id);
                            async move {
                                let mut response = handler(req).await?;
                                request_id::set_header(&mut response, &header_name, &request_id);
                                Ok::<_, anyhow::Error>(response)
                            }
                            .instrument(span)
                        });
                        if let Err(err) = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .serve_connection(io, service)
                            .await {
                                error!(error = ?err, "Error serving connection");
                        }
                    });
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
    use crate::config::{Config, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT};
    use std::{net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::watch,
        time,
    };

    fn free_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    #[tokio::test]
    async fn test_utility_request_id_is_echoed_in_response() {
        let utility_port = free_addr().port();
        let config = Config {
            forward_to: "http://localhost".parse().unwrap(),
            service: None,
            region: None,
            assume_role: None,
            listen_on: "127.0.0.1:8080".parse().unwrap(),
            utility_port,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            signature_lifetime: None,
            no_verify_ssl: false,
            ca: None,
            cert: None,
            key: None,
            request_id_header: crate::request_id::parse_header_name(crate::request_id::REQUEST_ID_HEADER).unwrap(),
        };

        let (_shutdown_tx, rx) = watch::channel(false);
        let handle = listener(&config, rx).await.unwrap();

        let mut stream = TcpStream::connect(SocketAddr::new(config.listen_on.ip(), utility_port))
            .await
            .unwrap();
        stream
            .write_all(
                b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: utility-request-123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

        let mut body = Vec::new();
        time::timeout(Duration::from_secs(3), stream.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        let response = String::from_utf8_lossy(&body);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("x-request-id: utility-request-123"),
            "{response}"
        );

        handle.abort();
    }
}
