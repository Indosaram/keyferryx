//! Socket accept loops for the two externally reachable broker surfaces.

use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::broker::Broker;
use super::transport::{BoundEndpoint, Endpoint};

/// Starts all configured listeners on the current Tokio runtime.
///
/// # Errors
/// Returns a bind error if any configured endpoint cannot be created.
pub async fn start_all(
    broker: Arc<Broker>,
    endpoints: Vec<Box<dyn Endpoint>>,
) -> Result<JoinSet<()>, super::broker::BrokerError> {
    let mut tasks = JoinSet::new();
    for endpoint in endpoints {
        let listener = Arc::new(endpoint.bind()?);
        let broker = Arc::clone(&broker);
        let shutdown = broker.shutdown_signal();
        let stop_listener = Arc::clone(&listener);
        let stop_signal = shutdown.clone();
        tasks.spawn(async move {
            watch_stop(stop_signal, stop_listener).await;
        });
        tasks.spawn(async move {
            run_one(broker, listener, shutdown).await;
        });
    }
    Ok(tasks)
}

async fn run_one(
    broker: Arc<Broker>,
    listener: Arc<BoundEndpoint>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok(stream) => {
                        let broker = Arc::clone(&broker);
                        match listener.serve(broker, stream).await {
                            Ok(()) | Err(_) => {}
                        }
                    }
                    Err(error) => {
                        eprintln!("broker socket accept failed: {error}");
                        break;
                    }
                }
            }
        }
    }
}

async fn watch_stop(mut shutdown: watch::Receiver<bool>, listener: Arc<BoundEndpoint>) {
    while !*shutdown.borrow() {
        match shutdown.changed().await {
            Ok(()) => break,
            Err(_) => break,
        }
    }
    drop(listener);
}

/// Stops all listener tasks and waits for their completion.
pub async fn stop_all(mut tasks: JoinSet<()>) {
    while tasks.join_next().await.is_some() {}
}

/// Creates the default Unix sockets on Unix, and loopback TCP sockets elsewhere.
///
/// # Errors
/// Returns endpoint construction failures.
pub fn default_endpoints(
    home: &std::path::Path,
) -> Result<Vec<Box<dyn Endpoint>>, super::broker::BrokerError> {
    #[cfg(unix)]
    {
        Ok(vec![
            Box::new(super::transport::unix_agent(home)?),
            Box::new(super::transport::unix_owner(home)?),
        ])
    }
    #[cfg(not(unix))]
    {
        let token_hex = super::transport::TcpEndpoint::token_hex()?;
        Ok(vec![
            Box::new(super::transport::TcpEndpoint::agent(token_hex.clone())?),
            Box::new(super::transport::TcpEndpoint::owner(token_hex)?),
        ])
    }
}
