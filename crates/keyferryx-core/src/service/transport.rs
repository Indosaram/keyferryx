//! Unix peer credential checks and the abstract socket endpoint used by listeners.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, BufReader};
#[cfg(not(unix))]
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::broker::{Broker, BrokerError};

/// Timeout applied to each NDJSON frame read.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum accepted NDJSON frame size.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Effective uid of the current process.
#[must_use]
pub fn current_uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

/// Pure peer uid check; extracted so it can be unit-tested without a socket.
#[must_use]
pub const fn verify_peer_uid(expected: u32, actual: u32) -> bool {
    expected == actual
}

/// Checks that the peer of a Unix socket owns the broker process uid.
///
/// # Errors
/// Returns an error when peer credentials cannot be read or do not match.
#[cfg(unix)]
pub fn verify_unix_peer(stream: &tokio::net::UnixStream, expected_uid: u32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    #[cfg(target_os = "linux")]
    let peer_uid = {
        use nix::sys::socket::getsockopt;
        let credentials: nix::sys::socket::sockopt::PeerCredentials =
            getsockopt(stream.as_raw_fd())?;
        credentials.uid()
    };
    #[cfg(not(target_os = "linux"))]
    let peer_uid = nix::unistd::getpeereid(stream.as_raw_fd())?.0.as_raw();

    if verify_peer_uid(expected_uid, peer_uid) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unexpected peer uid {peer_uid}"),
        ))
    }
}

/// Reads one bounded, timed NDJSON frame.
///
/// # Errors
/// Returns a timeout, size or transport error.
pub async fn read_frame<R: tokio::io::AsyncReadExt + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> io::Result<String> {
    let mut line = String::new();
    let read = timeout(FRAME_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "frame timeout"))??;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer disconnected",
        ));
    }
    if line.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    Ok(line.trim_end().to_owned())
}

/// Reads one bounded, timed NDJSON frame from an un-buffered TCP stream.
///
/// # Errors
/// Returns a timeout, size or transport error.
#[cfg(not(unix))]
pub async fn read_tcp_frame(stream: &mut TcpStream, max_bytes: usize) -> io::Result<String> {
    let mut reader = BufReader::new(stream);
    read_frame(&mut reader, max_bytes).await
}

/// One accepted socket plus the surface-specific dispatch target it belongs to.
pub enum Accepted {
    #[cfg(unix)]
    Agent(tokio::net::UnixStream),
    #[cfg(unix)]
    Owner(tokio::net::UnixStream),
    #[cfg(not(unix))]
    AgentTcp(tokio::net::TcpStream),
    #[cfg(not(unix))]
    OwnerTcp(tokio::net::TcpStream),
}

/// Object-safe endpoint used by the accept loop.
pub trait Endpoint: Send + Sync {
    /// Name used in log lines.
    fn name(&self) -> &'static str;
    /// Waits for the next accepted connection.
    fn accept(&self) -> Pin<Box<dyn Future<Output = io::Result<Accepted>> + Send + '_>>;
    /// Serves a single accepted connection to completion.
    fn serve(
        &self,
        broker: Arc<Broker>,
        stream: Accepted,
    ) -> Pin<Box<dyn Future<Output = Result<(), BrokerError>> + Send + '_>>;
}

/// Unix endpoint paths, constrained to the broker home.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct UnixEndpoint {
    path: PathBuf,
    agent: bool,
}

#[cfg(unix)]
impl UnixEndpoint {
    /// Creates an endpoint and removes a stale socket at the same path.
    ///
    /// # Errors
    /// Returns path or removal errors.
    pub fn bind(path: PathBuf, agent: bool) -> io::Result<Self> {
        remove_stale(&path)?;
        Ok(Self { path, agent })
    }
}

#[cfg(unix)]
fn remove_stale(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "broker socket path is not a socket",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
impl Endpoint for UnixEndpoint {
    fn name(&self) -> &'static str {
        if self.agent {
            "agent-unix"
        } else {
            "owner-unix"
        }
    }

    fn accept(&self) -> Pin<Box<dyn Future<Output = io::Result<Accepted>> + Send + '_>> {
        let path = self.path.clone();
        let agent = self.agent;
        Box::pin(async move {
            let listener = tokio::net::UnixListener::bind(&path)?;
            let (stream, _) = listener.accept().await?;
            Ok(if agent {
                Accepted::Agent(stream)
            } else {
                Accepted::Owner(stream)
            })
        })
    }

    fn serve(
        &self,
        broker: Arc<Broker>,
        stream: Accepted,
    ) -> Pin<Box<dyn Future<Output = Result<(), BrokerError>> + Send + '_>> {
        Box::pin(async move {
            match stream {
                #[cfg(unix)]
                Accepted::Agent(stream) => super::agent::serve_unix(broker, stream).await,
                #[cfg(unix)]
                Accepted::Owner(stream) => super::owner::serve_unix(broker, stream).await,
                #[cfg(not(unix))]
                _ => unreachable!(),
            }
        })
    }
}

#[cfg(unix)]
/// Agent socket under the broker home.
///
/// # Errors
/// Returns endpoint construction failures.
pub fn unix_agent(home: &Path) -> io::Result<UnixEndpoint> {
    UnixEndpoint::bind(home.join("agent.sock"), true)
}

#[cfg(unix)]
/// Owner socket under the broker home.
///
/// # Errors
/// Returns endpoint construction failures.
pub fn unix_owner(home: &Path) -> io::Result<UnixEndpoint> {
    UnixEndpoint::bind(home.join("owner.sock"), false)
}

/// Loopback TCP endpoint used on non-Unix hosts.
#[cfg(not(unix))]
#[derive(Clone, Debug)]
pub struct TcpEndpoint {
    port: u16,
    token: String,
    agent: bool,
}

#[cfg(not(unix))]
impl TcpEndpoint {
    const fn new(port: u16, token: String, agent: bool) -> Self {
        Self { port, token, agent }
    }

    /// Constructs the agent TCP endpoint.
    pub fn agent(token: String) -> io::Result<Self> {
        Ok(Self::new(27_741, token, true))
    }

    /// Constructs the owner TCP endpoint.
    pub fn owner(token: String) -> io::Result<Self> {
        Ok(Self::new(27_742, token, false))
    }

    /// Generates a transport token hex string.
    ///
    /// # Errors
    /// Returns an OS randomness failure.
    pub fn token_hex() -> io::Result<String> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(hex::encode(bytes))
    }
}

#[cfg(not(unix))]
impl Endpoint for TcpEndpoint {
    fn name(&self) -> &'static str {
        if self.agent {
            "agent-tcp"
        } else {
            "owner-tcp"
        }
    }

    fn accept(&self) -> Pin<Box<dyn Future<Output = io::Result<Accepted>> + Send + '_>> {
        let port = self.port;
        let agent = self.agent;
        Box::pin(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            let (stream, _) = listener.accept().await?;
            Ok(if agent {
                Accepted::AgentTcp(stream)
            } else {
                Accepted::OwnerTcp(stream)
            })
        })
    }

    fn serve(
        &self,
        broker: Arc<Broker>,
        stream: Accepted,
    ) -> Pin<Box<dyn Future<Output = Result<(), BrokerError>> + Send + '_>> {
        let token = self.token.clone();
        Box::pin(async move {
            match stream {
                #[cfg(not(unix))]
                Accepted::AgentTcp(stream) => super::agent::serve_tcp(broker, stream, token).await,
                #[cfg(not(unix))]
                Accepted::OwnerTcp(stream) => super::owner::serve_tcp(broker, stream, token).await,
                #[cfg(unix)]
                _ => unreachable!(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_uid_check_is_exact() {
        assert!(verify_peer_uid(501, 501));
        assert!(!verify_peer_uid(501, 502));
    }
}
