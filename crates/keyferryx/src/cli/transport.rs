//! Broker transports. Owner and agent sockets are never interchangeable.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::{Error, Surface};

/// One newline-delimited JSON exchange with a broker surface.
pub trait ClientTransport: Send + Sync {
    /// Sends `params` under `method` and returns the raw reply.
    ///
    /// # Errors
    /// Returns a transport error when the broker cannot be reached or the
    /// reply is malformed.
    fn call<'a>(
        &'a self,
        surface: Surface,
        method: &'a str,
        params: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>>;
}

/// Connects to the broker's Unix sockets, or its token-guarded loopback TCP
/// ports on non-Unix hosts.
#[derive(Clone, Copy, Debug, Default)]
pub struct SocketTransport;

impl ClientTransport for SocketTransport {
    fn call<'a>(
        &'a self,
        surface: Surface,
        method: &'a str,
        params: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async move { call_socket(surface, method, params).await })
    }
}

async fn call_socket(surface: Surface, method: &str, params: Value) -> Result<Value, Error> {
    let home = super::home()?;
    let request = json!({
        "id": format!("cli-{}", uuid::Uuid::new_v4()),
        "method": method,
        "params": params,
    });
    let line = serde_json::to_string(&request)?;
    #[cfg(unix)]
    let reply = {
        use tokio::net::UnixStream;
        let stream = UnixStream::connect(socket_path(&home, surface))
            .await
            .map_err(|error| Error::BrokerUnavailable(error.to_string()))?;
        exchange_unix(stream, &line).await?
    };
    #[cfg(not(unix))]
    let reply = {
        use tokio::net::TcpStream;
        let token = transport_token(&home, surface)?;
        let port = match surface {
            Surface::Agent => 27_741,
            Surface::Owner => 27_742,
        };
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|error| Error::BrokerUnavailable(error.to_string()))?;
        let mut hello = json!({
            "id": format!("cli-{}", uuid::Uuid::new_v4()),
            "method": "hello",
            "params": { "transport_token": token },
        });
        if matches!(surface, Surface::Agent) {
            if let Some(capability) = super::capability() {
                hello["params"]["capability"] = json!(capability);
            }
        }
        exchange_line(&mut stream, &serde_json::to_string(&hello)?).await?;
        if method != "hello" {
            exchange_line(&mut stream, &line).await?
        } else {
            serde_json::to_string(&hello)?
        }
    };
    let reply: super::Reply = serde_json::from_str(&reply)?;
    match reply.error {
        None => reply.result.ok_or(Error::Broker("empty reply".into())),
        Some(error) => Err(Error::from_code(&error.code, &error.message)),
    }
}

/// Path used for a surface's Unix socket.
#[cfg(unix)]
#[must_use]
pub fn socket_path(home: &Path, surface: Surface) -> PathBuf {
    match surface {
        Surface::Agent => home.join("agent.sock"),
        Surface::Owner => home.join("owner.sock"),
    }
}

/// Path used for a surface's loopback port/token file.
#[cfg(not(unix))]
#[must_use]
pub fn port_path(home: &Path, surface: Surface) -> PathBuf {
    match surface {
        Surface::Agent => home.join("agent.port"),
        Surface::Owner => home.join("owner.port"),
    }
}

#[cfg(not(unix))]
fn transport_token(home: &Path, surface: Surface) -> Result<String, Error> {
    std::fs::read_to_string(port_path(home, surface))
        .map(|text| text.trim().to_owned())
        .map_err(|error| Error::BrokerUnavailable(error.to_string()))
}

#[cfg(unix)]
async fn exchange_unix(stream: tokio::net::UnixStream, request: &str) -> Result<String, Error> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    writer.write_all(request.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    Ok(line)
}

#[cfg(not(unix))]
async fn exchange_line<S>(stream: &mut S, request: &str) -> Result<String, Error>
where
    S: tokio::io::AsyncReadExt + tokio::io::AsyncWriteExt + Unpin,
{
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    let mut line = String::new();
    BufReader::new(&mut *stream).read_line(&mut line).await?;
    Ok(line)
}

/// Maps an I/O failure into the broker-unavailable exit status.
#[must_use]
pub fn broker_error(error: io::Error) -> Error {
    Error::BrokerUnavailable(error.to_string())
}
