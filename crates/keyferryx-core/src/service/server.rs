//! Socket accept loops for the two externally reachable broker surfaces.

use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::agent;
use super::broker::Broker;
use super::owner;
use super::transport::Endpoint;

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
        let broker = Arc::clone(&broker);
        let shutdown = broker.shutdown_signal();
        tasks.spawn(async move {
            run_one(broker, endpoint, shutdown).await;
        });
    }
    Ok(tasks)
}

async fn run_one(
    broker: Arc<Broker>,
    endpoint: Box<dyn Endpoint>,
    mut shutdown: watch::Receiver<bool>,
) {
    let endpoint: Arc<dyn Endpoint> = Arc::from(endpoint);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = endpoint.accept() => {
                match accepted {
                    Ok(stream) => {
                        let broker = Arc::clone(&broker);
                        let endpoint = Arc::clone(&endpoint);
                        tokio::spawn(async move {
                            let _ = endpoint.serve(broker, stream).await;
                        });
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

/// Exposes the agent module name for diagnostics.
#[must_use]
pub const fn agent_surface() -> &'static str {
    "agent"
}

/// Exposes the owner module name for diagnostics.
#[must_use]
pub const fn owner_surface() -> &'static str {
    "owner"
}

/// Keeps the surface-specific handler types in scope for rustdoc and tests.
#[allow(dead_code)]
fn assert_surface_types() {
    let _ = std::any::type_name::<agent::AgentMethod>();
    let _ = std::any::type_name::<owner::RevokeTarget>();
}
