use std::net::SocketAddr;

use crate::{config::Config, request_id, signals::ShutdownReceiver};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::{
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{
    net::TcpListener,
    select,
    task::{self, JoinHandle, JoinSet},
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
    listener_with_tcp(cfg, rx, tcp_listener).await
}

pub async fn listener_with_tcp(
    cfg: &Config,
    mut rx: ShutdownReceiver,
    tcp_listener: TcpListener,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let request_id_header = cfg.request_id_header.clone();

    let local_addr = tcp_listener.local_addr()?;
    let task = task::spawn(async move {
        let mut connections = JoinSet::new();
        info!(listen_on = %local_addr, "Utility listener started");

        loop {
            select! {
                biased;
                _ = rx.changed() => break,
                accepted = tcp_listener.accept() => {
                    let (stream, addr) = accepted?;
                    debug!(from=%addr, "accepted connection");

                    let rx = rx.clone();
                    let header_name = request_id_header.clone();
                    let io = TokioIo::new(stream);
                    connections.spawn(async move {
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
                        crate::signals::serve_connection(io, service, rx).await;
                    });
                }
                Some(result) = connections.join_next() => {
                    if let Err(err) = result { error!(error = ?err, "Utility connection task failed"); }
                }
            }
        }

        drop(tcp_listener);
        while let Some(result) = connections.join_next().await {
            if let Err(err) = result {
                error!(error = ?err, "Utility connection task failed during shutdown");
            }
        }
        Ok(())
    });

    Ok(task)
}
