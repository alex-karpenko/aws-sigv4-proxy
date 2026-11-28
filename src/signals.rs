//! Unix signals handling
use tokio::{
    select,
    signal::unix::{Signal, SignalKind, signal},
    sync::watch,
};
use tracing::{debug, info};

/// Alias for a shutdown channel receiver type
pub type ShutdownReceiver = watch::Receiver<bool>;
/// Alias for a shutdown channel sender type
pub type ShutdownSender = watch::Sender<bool>;

/// Holds handlers to all expected sources
#[derive(Debug)]
pub struct SignalHandler {
    terminate: Signal,
    interrupt: Signal,
    quit: Signal,
    hangup: Signal,
}

impl SignalHandler {
    /// Init struct by handlers
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    /// Wait for ANY signal
    pub async fn wait_for_signal(&mut self) {
        debug!("installing signal handler");
        let signal = select! {
            _ = self.terminate.recv() => "TERM",
            _ = self.interrupt.recv() => "INT",
            _ = self.quit.recv() => "QUIT",
            _ = self.hangup.recv() => "HANGUP",
        };
        info!(%signal, "Signal has been received");
    }
}

/// Stops accepting requests on shutdown while allowing an active request to finish.
pub async fn serve_connection<I, S>(io: I, service: S, mut rx: ShutdownReceiver)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin,
    S: hyper::service::Service<
            http::Request<hyper::body::Incoming>,
            Response = http::Response<http_body_util::Full<hyper::body::Bytes>>,
            Error = anyhow::Error,
        >,
{
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(30))
        .serve_connection(io, service);
    tokio::pin!(connection);
    let result = select! {
        biased;
        _ = rx.changed() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
        result = &mut connection => result,
    };
    if let Err(err) = result {
        tracing::debug!(error = ?err, "Connection closed with an error");
    }
}
