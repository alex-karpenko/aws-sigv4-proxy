use std::net::SocketAddr;

use crate::{
    config::Config,
    request_id,
    signals::{ShutdownReceiver, wait_for_shutdown},
};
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

pub async fn listener(cfg: &Config, rx: ShutdownReceiver) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let addr = SocketAddr::new(cfg.listen_on.ip(), cfg.utility_port);
    let tcp_listener = TcpListener::bind(addr).await?;
    listener_with_tcp_listener(cfg, rx, tcp_listener).await
}

/// Starts the utility listener on an already-bound socket.
pub async fn listener_with_tcp_listener(
    cfg: &Config,
    mut rx: ShutdownReceiver,
    tcp_listener: TcpListener,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let request_id_header = cfg.request_id_header.clone();

    let task = task::spawn(async move {
        let cloned_rx = rx.clone();
        info!("Utility listener started");

        loop {
            select! {
                accepted = tcp_listener.accept() => {
                    let (stream, addr) = accepted?;
                    debug!(from=%addr, "accepted connection");

                    let mut rx = cloned_rx.clone();
                    let header_name = request_id_header.clone();
                    let io = TokioIo::new(stream);
                    task::spawn(async move {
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
                        let mut connection = Box::pin(
                            http1::Builder::new()
                                .timer(TokioTimer::new())
                                .serve_connection(io, service),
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
    use crate::config::Config;
    use rstest::rstest;
    use std::{net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::watch,
        time,
    };

    async fn start_utility_listener() -> (Config, watch::Sender<bool>, JoinHandle<anyhow::Result<()>>) {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::for_tests("http://localhost", None, None);
        config.utility_port = tcp_listener.local_addr().unwrap().port();

        let (shutdown_tx, rx) = watch::channel(false);
        let handle = listener_with_tcp_listener(&config, rx, tcp_listener).await.unwrap();
        (config, shutdown_tx, handle)
    }

    async fn request(config: &Config, request_line: &str, extra_headers: &str) -> String {
        let mut stream = TcpStream::connect(SocketAddr::new(config.listen_on.ip(), config.utility_port))
            .await
            .unwrap();
        stream
            .write_all(
                format!("{request_line}\r\nHost: localhost\r\n{extra_headers}Connection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();

        let mut body = Vec::new();
        time::timeout(Duration::from_secs(3), stream.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&body).into_owned()
    }

    fn response_body(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or_else(|| panic!("response has no header terminator: {response}"))
    }

    #[rstest]
    #[case("GET / HTTP/1.1", "HTTP/1.1 200", "OK\n")]
    #[case("GET /health HTTP/1.1", "HTTP/1.1 200", "OK\n")]
    #[case("GET /metrics HTTP/1.1", "HTTP/1.1 501", "Not yet implemented\n")]
    #[case("POST /health HTTP/1.1", "HTTP/1.1 404", "Not found\n")]
    #[case("GET /unknown HTTP/1.1", "HTTP/1.1 404", "Not found\n")]
    #[tokio::test]
    async fn utility_routes(#[case] request_line: &str, #[case] status: &str, #[case] body: &str) {
        let (config, _shutdown_tx, handle) = start_utility_listener().await;

        let response = request(&config, request_line, "").await;
        assert!(response.starts_with(status), "{response}");
        assert_eq!(response_body(&response), body, "{response}");
        let request_id = response
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("x-request-id")
                    .then(|| value.trim().to_owned())
            })
            .expect("request ID header is missing");
        assert!(uuid::Uuid::parse_str(&request_id).is_ok(), "{request_id}");

        handle.abort();
    }

    #[tokio::test]
    async fn test_utility_request_id_is_echoed_in_response() {
        let (config, _shutdown_tx, handle) = start_utility_listener().await;

        let response = request(&config, "GET /health HTTP/1.1", "X-Request-Id: utility-request-123\r\n").await;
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
